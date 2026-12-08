use anyhow::{Result, bail};
use serde::Deserialize;
use std::collections::{BTreeMap, BinaryHeap, HashSet};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::Path;

use crate::keymap::KeyMapSection;

pub const RECORD_GUARD: usize = 16 * 1024 * 1024;
pub const DEFAULT_BYTES: usize = 16384;
pub const MAX_ENTRIES: usize = 10_000;
const TEMPLATE_PREVIEW: usize = 1024;
const SAMPLE_PREVIEW: usize = 80;
const SAMPLES_SHOWN: usize = 3;
const RECIPE_ROWS: usize = 40;
const COMPACT_TEMPLATE: usize = 64;
const COMPACT_HEAD: usize = 24;
const COMPACT_CONTEXT: usize = 12;

/// The ranked map's sections, in the order it prints them. An event belongs
/// to the first that matches.
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum Section {
    Errors,
    Warnings,
    Changes,
    Rare,
    Frequent,
    OneOff,
}

impl Section {
    pub const ALL: [Section; 6] = [
        Section::Errors,
        Section::Warnings,
        Section::Changes,
        Section::Rare,
        Section::Frequent,
        Section::OneOff,
    ];

    /// The name `--format json` writes in a group's `section`.
    pub fn key(self) -> &'static str {
        match self {
            Section::Errors => "errors",
            Section::Warnings => "warnings",
            Section::Changes => "changes",
            Section::Rare => "rare",
            Section::Frequent => "frequent",
            Section::OneOff => "one-off",
        }
    }

    /// The heading the text map prints.
    pub fn title(self) -> &'static str {
        match self {
            Section::Errors => "errors",
            Section::Warnings => "warnings",
            Section::Changes => "changes over time",
            Section::Rare => "rare",
            Section::Frequent => "frequent",
            Section::OneOff => "one-off runs",
        }
    }

    fn from_key(key: &str) -> Option<Section> {
        Section::ALL.into_iter().find(|s| s.key() == key)
    }

    /// Errors (error, fatal), warnings, a change over time, a singleton in a
    /// run of singletons, rare (3 lines or fewer), else frequent.
    pub fn of(
        level: Option<crate::briefing::Level>,
        count: usize,
        changed: bool,
        one_off: bool,
    ) -> Section {
        use crate::briefing::Level;
        match level {
            Some(Level::Fatal | Level::Error) => Section::Errors,
            Some(Level::Warn) => Section::Warnings,
            _ if changed => Section::Changes,
            _ if one_off && count == 1 => Section::OneOff,
            _ if count <= RARE_MAX => Section::Rare,
            _ => Section::Frequent,
        }
    }
}

/// An event of this many lines or fewer is rare.
pub const RARE_MAX: usize = 3;
/// Singletons whose first lines lie this close make one run ...
const ONE_OFF_GAP: usize = 2;
/// ... and a run of this many is a run of one-offs (a boot sequence, a dump).
const ONE_OFF_RUN: usize = 4;

/// Which of the singletons, given as (source, line number, id), sit in a run
/// of `ONE_OFF_RUN` or more whose consecutive first lines are at most
/// `ONE_OFF_GAP` apart in one source.
pub fn one_off_runs(mut singles: Vec<(u32, usize, usize)>) -> ahash::AHashSet<usize> {
    singles.sort_unstable();
    let mut out = ahash::AHashSet::new();
    let mut start = 0;
    for i in 1..=singles.len() {
        let breaks = i == singles.len()
            || singles[i].0 != singles[i - 1].0
            || singles[i].1 - singles[i - 1].1 > ONE_OFF_GAP;
        if breaks {
            if i - start >= ONE_OFF_RUN {
                out.extend(singles[start..i].iter().map(|s| s.2));
            }
            start = i;
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Entries {
    Count(usize),
    All,
    /// The default: errors, warnings and rare events first, each with its
    /// first raw lines, then the rest of the map, inside `DEFAULT_CHARS`.
    Budgeted,
}

/// The most characters the default output prints (the cut of a common agent
/// shell tool).
pub const DEFAULT_CHARS: usize = 30_000;
/// A raw line longer than this many characters is cut, and the cut marked.
pub const RAW_LINE_CHARS: usize = 300;
/// Raw lines shown after an event's first line.
pub const RAW_FOLLOWING: usize = 3;

#[derive(Clone, Copy)]
enum GroupCounts {
    Known(Counts),
    UnknownPassFailed,
}

#[derive(Clone, Copy)]
struct Counts {
    total: usize,
    selected: usize,
    printed: usize,
    omitted: usize,
    omitted_error_warn: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputState {
    Complete,
    Degraded(Vec<&'static str>),
}

impl InputState {
    pub fn from_degraded_codes(codes: Vec<&'static str>) -> Self {
        if codes.is_empty() {
            Self::Complete
        } else {
            Self::Degraded(codes)
        }
    }
}

impl std::fmt::Display for InputState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Complete => f.write_str("complete"),
            Self::Degraded(codes) => write!(f, "degraded({})", codes.join(",")),
        }
    }
}

pub const NOT_SAVED: &str = "no report saved; --report DIR keeps one";

pub struct Locator<'a> {
    pub path: &'a Path,
    pub saved: bool,
    pub file: crate::report::Finished,
    pub input: InputState,
    pub run_id: &'a str,
    pub size_bytes: u64,
}

impl Locator<'_> {
    fn shown(&self) -> String {
        if self.saved {
            self.path.display().to_string()
        } else {
            NOT_SAVED.to_string()
        }
    }

    fn line(&self, counts: GroupCounts) -> String {
        let groups = match counts {
            GroupCounts::Known(c) if c.omitted_error_warn > 0 => format!(
                "{} total, {} selected, {} printed, {} omitted ({} of them error/warn; --overview all prints every group)",
                c.total, c.selected, c.printed, c.omitted, c.omitted_error_warn
            ),
            GroupCounts::Known(c) => format!(
                "{} total, {} selected, {} printed, {} omitted",
                c.total, c.selected, c.printed, c.omitted
            ),
            GroupCounts::UnknownPassFailed => {
                "unknown (the overview pass could not read the report)".to_string()
            }
        };
        if !self.saved {
            return format!(
                "report: {NOT_SAVED}  input: {}  groups: {groups}\n",
                self.input
            );
        }
        format!(
            "report: {}  file: {}  input: {}  run: {}  size: {} bytes  groups: {groups}\n",
            self.shown(),
            self.file,
            self.input,
            self.run_id,
            self.size_bytes,
        )
    }

    fn render(
        &self,
        total: usize,
        selected: usize,
        printed: usize,
        omitted_error_warn: usize,
    ) -> String {
        self.line(GroupCounts::Known(Counts {
            total,
            selected,
            printed,
            omitted: total - printed,
            omitted_error_warn,
        }))
    }

    fn max_rendered_len(&self, total: usize) -> usize {
        self.line(GroupCounts::Known(Counts {
            total,
            selected: total,
            printed: total,
            omitted: total,
            omitted_error_warn: total,
        }))
        .len()
            + u64::MAX
                .to_string()
                .len()
                .saturating_sub(self.size_bytes.to_string().len())
    }
}

#[derive(Deserialize)]
struct ValidatedRecordHead {
    #[serde(rename = "type")]
    record_type: String,
    #[serde(default)]
    id: usize,
    #[serde(default)]
    count: usize,
    #[serde(default)]
    level: Option<String>,
}

#[derive(Deserialize, Default)]
struct TimeRange {
    /// The group's earliest and latest stamp, when its stamps compare.
    #[serde(default)]
    first_seen: Option<String>,
    #[serde(default)]
    last_seen: Option<String>,
    #[serde(default)]
    first_line: Option<String>,
    #[serde(default)]
    last_line: Option<String>,
    #[serde(default)]
    mixed_clocks: bool,
    #[serde(default)]
    timeline: Option<String>,
}

#[derive(Deserialize)]
struct ChangeRecord {
    kind: String,
    at: String,
    #[serde(default)]
    until: Option<String>,
    #[serde(default)]
    members: Option<u64>,
    #[serde(default)]
    slice: Option<u8>,
    #[serde(default)]
    moment: Option<String>,
    #[serde(default)]
    moment_end: Option<String>,
}

#[derive(Deserialize)]
struct FirstLine {
    line_no: usize,
}

#[derive(Deserialize)]
struct Record {
    id: usize,
    count: usize,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    first: Option<FirstLine>,
    #[serde(default)]
    last: Option<FirstLine>,
    #[serde(default)]
    section: Option<String>,
    #[serde(default)]
    change: Option<ChangeRecord>,
    normalized: String,
    #[serde(default)]
    time_range: TimeRange,
    #[serde(default)]
    variation: BTreeMap<String, Variation>,
}

#[derive(Deserialize)]
struct Variation {
    distinct_count: usize,
    #[serde(default)]
    distinct_count_kind: Option<DistinctCountKind>,
    #[serde(default)]
    samples: Vec<String>,
    #[serde(default)]
    samples_complete: Option<bool>,
    #[serde(default)]
    capped: bool,
    #[serde(default)]
    sample_counts: Vec<usize>,
    #[serde(default)]
    slots: Option<Vec<Variation>>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum DistinctCountKind {
    Exact,
    LowerBound,
    #[serde(other)]
    Unrecognised,
}

impl Variation {
    fn count_text(&self, name: &str) -> String {
        match self.distinct_count_kind {
            Some(DistinctCountKind::Exact) => format!("{name}={}", self.distinct_count),
            Some(DistinctCountKind::LowerBound) => format!("{name}>={}", self.distinct_count),
            _ if self.capped => format!("{name}>={}", self.distinct_count),
            Some(DistinctCountKind::Unrecognised) | None => {
                format!("{name}~{} (kind unstated)", self.distinct_count)
            }
        }
    }

    fn report_held_fewer_values(&self) -> bool {
        match self.samples_complete {
            Some(complete) => !complete,
            None => self.capped || self.samples.len() < self.distinct_count,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct Entry {
    count: usize,
    id: usize,
    offset: u64,
    tier: u8,
}

const ERROR_TIER: u8 = 0;
const WARN_TIER: u8 = 1;
const OTHER_TIER: u8 = 2;

fn tier(level: Option<&str>) -> u8 {
    match level {
        Some("fatal" | "error") => ERROR_TIER,
        Some("warn") => WARN_TIER,
        _ => OTHER_TIER,
    }
}

fn severe_first(a: &Entry, b: &Entry) -> std::cmp::Ordering {
    a.tier.cmp(&b.tier).then(rarest_first(a, b))
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct SevereHeapWorstFirst(Entry);

impl Ord for SevereHeapWorstFirst {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        severe_first(&self.0, &other.0)
    }
}
impl PartialOrd for SevereHeapWorstFirst {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn rarest_first(a: &Entry, b: &Entry) -> std::cmp::Ordering {
    a.count.cmp(&b.count).then(a.id.cmp(&b.id))
}

fn most_frequent_first(a: &Entry, b: &Entry) -> std::cmp::Ordering {
    b.count.cmp(&a.count).then(a.id.cmp(&b.id))
}

fn rare_quota(want: usize) -> usize {
    want.div_ceil(2)
}

impl Ord for Entry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        rarest_first(self, other)
    }
}
impl PartialOrd for Entry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct FrequentHeapWorstFirst(Entry);

impl Ord for FrequentHeapWorstFirst {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        most_frequent_first(&self.0, &other.0)
    }
}
impl PartialOrd for FrequentHeapWorstFirst {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn read_bounded(reader: &mut impl BufRead, buf: &mut Vec<u8>, start: u64) -> Result<usize> {
    buf.clear();
    let mut consumed = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(consumed);
        }
        let (take, done) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (available.len(), false),
        };
        if buf.len() + take > RECORD_GUARD {
            bail!(
                "record too large: > {} MiB at byte offset {start}",
                RECORD_GUARD >> 20
            );
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take + usize::from(done));
        consumed += take + usize::from(done);
        if done {
            return Ok(consumed);
        }
    }
}

fn open(path: &Path) -> Result<BufReader<std::fs::File>> {
    Ok(BufReader::with_capacity(
        256 * 1024,
        std::fs::File::open(path)?,
    ))
}

#[derive(Debug)]
struct Pass1 {
    total: usize,
    severe_total: usize,
    severe: Vec<Entry>,
    rarest: Vec<Entry>,
    frequent: Vec<Entry>,
}

fn scan(
    path: &Path,
    hidden: &ahash::AHashSet<usize>,
    mut visit: impl FnMut(&[u8], usize, usize, u64, Option<&str>) -> Result<()>,
) -> Result<usize> {
    let mut reader = open(path)?;
    let mut buf = Vec::new();
    let mut offset = 0u64;
    let mut total = 0usize;
    let mut saw_summary = false;
    loop {
        let start = offset;
        let n = read_bounded(&mut reader, &mut buf, start)?;
        if n == 0 {
            break;
        }
        offset += n as u64;
        if buf.is_empty() {
            continue;
        }
        if saw_summary {
            bail!("report is damaged: a record follows the summary at byte offset {start}");
        }
        let meta: ValidatedRecordHead = serde_json::from_slice(&buf)
            .map_err(|e| anyhow::anyhow!("parse failed at byte offset {start}: {e}"))?;
        match meta.record_type.as_str() {
            "group" if hidden.contains(&meta.id) => {}
            "group" => {
                total += 1;
                visit(&buf, meta.id, meta.count, start, meta.level.as_deref())?;
            }
            "summary" => saw_summary = true,
            other => {
                bail!("report is damaged: unknown record type {other:?} at byte offset {start}")
            }
        }
    }
    if !saw_summary {
        bail!("report is damaged: no terminal summary record");
    }
    Ok(total)
}

#[derive(Debug, Clone)]
struct Heaps {
    want: usize,
    total: usize,
    severe_total: usize,
    severe: BinaryHeap<SevereHeapWorstFirst>,
    rare: BinaryHeap<Entry>,
    freq: BinaryHeap<FrequentHeapWorstFirst>,
}

impl Heaps {
    fn new(want: usize) -> Self {
        Heaps {
            want,
            total: 0,
            severe_total: 0,
            severe: BinaryHeap::new(),
            rare: BinaryHeap::new(),
            freq: BinaryHeap::new(),
        }
    }

    fn push(&mut self, entry: Entry) {
        self.total += 1;
        if entry.tier < OTHER_TIER {
            self.severe_total += 1;
            if self.want > 0 {
                self.severe.push(SevereHeapWorstFirst(entry));
                if self.severe.len() > MAX_ENTRIES {
                    self.severe.pop();
                }
            }
            return;
        }
        let rare_quota = rare_quota(self.want);
        if rare_quota > 0 {
            self.rare.push(entry.clone());
            if self.rare.len() > rare_quota {
                self.rare.pop();
            }
        }
        if self.want > 0 {
            self.freq.push(FrequentHeapWorstFirst(entry));
            if self.freq.len() > self.want {
                self.freq.pop();
            }
        }
    }

    fn into_pass(self) -> Pass1 {
        let mut rarest = self.rare.into_vec();
        rarest.sort_unstable();
        let mut frequent: Vec<Entry> = self.freq.into_vec().into_iter().map(|w| w.0).collect();
        frequent.sort_unstable_by(most_frequent_first);
        let mut severe: Vec<Entry> = self.severe.into_vec().into_iter().map(|w| w.0).collect();
        severe.sort_unstable_by(severe_first);
        Pass1 {
            total: self.total,
            severe_total: self.severe_total,
            severe,
            rarest,
            frequent,
        }
    }
}

fn pass1(path: &Path, want: usize, hidden: &ahash::AHashSet<usize>) -> Result<Pass1> {
    let mut heaps = Heaps::new(want);
    scan(path, hidden, |_, id, count, offset, level| {
        heaps.push(Entry {
            count,
            id,
            offset,
            tier: tier(level),
        });
        Ok(())
    })?;
    Ok(heaps.into_pass())
}

#[derive(Debug)]
pub struct Index {
    heaps: Heaps,
    saw_summary: bool,
    hidden: ahash::AHashSet<usize>,
}

impl Index {
    pub fn new(want: usize) -> Self {
        Index {
            heaps: Heaps::new(want),
            saw_summary: false,
            hidden: ahash::AHashSet::new(),
        }
    }

    /// Groups the key map shows as kinds, which the index leaves out.
    pub fn hide(&mut self, ids: &ahash::AHashSet<usize>) {
        self.hidden.clone_from(ids);
    }

    pub fn record(&mut self, record: &str, offset: u64) -> Result<()> {
        let (kind, id, count, tier) = if let Some((id, count)) = writer_group_head(record) {
            ("group", id, count, tier(writer_group_level(record)))
        } else {
            let meta: ValidatedRecordHead = serde_json::from_str(record)
                .map_err(|e| anyhow::anyhow!("parse failed at byte offset {offset}: {e}"))?;
            match meta.record_type.as_str() {
                "group" => ("group", meta.id, meta.count, tier(meta.level.as_deref())),
                "summary" => ("summary", 0, 0, OTHER_TIER),
                other => bail!("unknown record type {other:?} at byte offset {offset}"),
            }
        };
        if self.saw_summary {
            bail!("a record follows the summary at byte offset {offset}");
        }
        if kind == "summary" {
            self.saw_summary = true;
        } else if !self.hidden.contains(&id) {
            self.heaps.push(Entry {
                count,
                id,
                offset,
                tier,
            });
        }
        Ok(())
    }
}

pub(crate) fn writer_group_head(record: &str) -> Option<(usize, usize)> {
    let rest = record.strip_prefix(r#"{"type":"group","id":"#)?;
    let (id, rest) = rest.split_once(',')?;
    let (count, _) = rest.strip_prefix(r#""count":"#)?.split_once(',')?;
    Some((id.parse().ok()?, count.parse().ok()?))
}

pub(crate) fn writer_group_level(record: &str) -> Option<&str> {
    let rest = record.strip_prefix(r#"{"type":"group","id":"#)?;
    let (_, rest) = rest.split_once(',')?;
    let (_, rest) = rest.strip_prefix(r#""count":"#)?.split_once(',')?;
    let (level, _) = rest.strip_prefix(r#""level":""#)?.split_once('"')?;
    Some(level)
}

fn select(pass: &Pass1, n: usize) -> Vec<Entry> {
    let mut chosen: Vec<Entry> = if n == 0 {
        Vec::new()
    } else {
        pass.severe.clone()
    };
    let mut others: Vec<Entry> = pass.rarest.iter().take(rare_quota(n)).cloned().collect();
    let taken: HashSet<usize> = others.iter().map(|e| e.id).collect();
    for entry in &pass.frequent {
        if others.len() >= n {
            break;
        }
        if !taken.contains(&entry.id) {
            others.push(entry.clone());
        }
    }
    chosen.extend(others);
    chosen
}

#[derive(Deserialize)]
struct CompactRecord {
    id: usize,
    count: usize,
    #[serde(default)]
    level: Option<String>,
    normalized: String,
}

fn read_compact_at(
    reader: &mut BufReader<std::fs::File>,
    buf: &mut Vec<u8>,
    offset: u64,
) -> Result<CompactRecord> {
    reader.seek(SeekFrom::Start(offset))?;
    if read_bounded(reader, buf, offset)? == 0 {
        bail!("record at byte offset {offset} disappeared between passes");
    }
    serde_json::from_slice(buf)
        .map_err(|e| anyhow::anyhow!("parse failed at byte offset {offset}: {e}"))
}

fn flat_template(record: &CompactRecord) -> String {
    record
        .normalized
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn render_compact(record: &CompactRecord, flat: &str, shared: usize) -> String {
    format!(
        "[{}x] id={} {} {}\n",
        record.count,
        record.id,
        record.level.as_deref().unwrap_or("-"),
        compact_template(flat, shared),
    )
}

/// A template clipped to about `COMPACT_TEMPLATE` bytes. Its first
/// `shared` bytes are the same as another clipped group's: when the cut
/// would fall inside them, the two lines would read alike, so the line keeps
/// a short head and then the text from just before the point where it
/// differs.
fn compact_template(flat: &str, shared: usize) -> String {
    if flat.len() <= COMPACT_TEMPLATE {
        return flat.to_string();
    }
    if shared + COMPACT_CONTEXT <= COMPACT_TEMPLATE {
        return format!("{}…", cut_at_char_boundary(flat, COMPACT_TEMPLATE).0);
    }
    let (head, _) = cut_at_char_boundary(flat, COMPACT_HEAD);
    let (_, rest) = flat.split_at(cut_at_char_boundary(flat, shared - COMPACT_CONTEXT).0.len());
    let (window, was_cut) = cut_at_char_boundary(rest, COMPACT_TEMPLATE - COMPACT_HEAD);
    format!("{head}…{window}{}", if was_cut { "…" } else { "" })
}

/// For each template, how many leading bytes it shares with the template
/// most like it: the nearest neighbour in sorted order.
fn shared_prefixes(flats: &[String]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..flats.len()).collect();
    order.sort_unstable_by(|&a, &b| flats[a].cmp(&flats[b]));
    let mut shared = vec![0; flats.len()];
    for pair in order.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let common = flats[a]
            .bytes()
            .zip(flats[b].bytes())
            .take_while(|(x, y)| x == y)
            .count();
        shared[a] = shared[a].max(common);
        shared[b] = shared[b].max(common);
    }
    shared
}

struct Fitted {
    body: String,
    printed: usize,
    printed_error_warn: usize,
}

fn fit_entries(
    reader: &mut BufReader<std::fs::File>,
    chosen: &[Entry],
    room: usize,
) -> Result<Fitted> {
    let mut buf = Vec::new();
    let severe = chosen.iter().take_while(|e| e.tier < OTHER_TIER).count();
    let mut records = Vec::with_capacity(severe);
    for entry in &chosen[..severe] {
        records.push(read_compact_at(reader, &mut buf, entry.offset)?);
    }
    let flats: Vec<String> = records.iter().map(flat_template).collect();
    let mut compact: Vec<String> = records
        .iter()
        .zip(&flats)
        .zip(shared_prefixes(&flats))
        .map(|((record, flat), shared)| render_compact(record, flat, shared))
        .collect();
    let mut after: Vec<usize> = vec![0; severe + 1];
    for i in (0..severe).rev() {
        after[i] = after[i + 1] + compact[i].len();
    }
    let mut pieces: Vec<(usize, String)> = Vec::new();
    let mut used = 0usize;
    let mut printed_error_warn = 0usize;
    let mut error_warn_left_out = false;
    let mut full_may_fit = true;
    for (i, entry) in chosen.iter().enumerate() {
        let piece = if i < severe {
            if used + compact[i].len() > room {
                error_warn_left_out = true;
                continue;
            }
            let full = if full_may_fit && used + compact[i].len() + after[i + 1] < room {
                let rendered = render_entry(&read_at(reader, &mut buf, entry.offset)?);
                full_may_fit = used + rendered.len() + after[i + 1] <= room;
                full_may_fit.then_some(rendered)
            } else {
                None
            };
            full.unwrap_or_else(|| std::mem::take(&mut compact[i]))
        } else {
            if error_warn_left_out {
                break;
            }
            let rendered = render_entry(&read_at(reader, &mut buf, entry.offset)?);
            if used + rendered.len() > room {
                break;
            }
            rendered
        };
        used += piece.len();
        printed_error_warn += usize::from(i < severe);
        pieces.push((entry.id, piece));
    }
    pieces.sort_unstable_by_key(|(id, _)| *id);
    Ok(Fitted {
        printed: pieces.len(),
        printed_error_warn,
        body: pieces.into_iter().map(|(_, piece)| piece).collect(),
    })
}

fn cut_at_char_boundary(s: &str, max: usize) -> (&str, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

/// One slot's fact: its distinct count, then its first samples. The report
/// lists a counted slot's values most frequent first, so those samples are its
/// top values and carry their counts, unless every value occurs once, the
/// slot holds one value (its count is the group's), or the count is a lower
/// bound (the counts then cover a sample of the values, not the top).
fn variation_fact(
    name: &str,
    v: &Variation,
    slot: bool,
    cut_samples: &mut bool,
    sampled_in_report: &mut Vec<String>,
) -> String {
    let shown = v.samples.len().min(SAMPLES_SHOWN);
    let counts = (v.sample_counts.len() == v.samples.len()
        && v.sample_counts.iter().any(|&n| n > 1)
        && (slot || v.distinct_count > 1)
        && v.distinct_count_kind == Some(DistinctCountKind::Exact))
    .then_some(&v.sample_counts);
    let mut rendered: Vec<String> = Vec::with_capacity(shown);
    for (i, sample) in v.samples.iter().take(shown).enumerate() {
        let (head, was_cut) = cut_at_char_boundary(sample, SAMPLE_PREVIEW);
        if was_cut {
            *cut_samples = true;
        }
        let mut text = head.to_string();
        if let Some(counts) = counts {
            text.push_str(&format!("×{}", counts[i]));
        }
        rendered.push(text);
    }
    let mut fact = v.count_text(name);
    if !rendered.is_empty() {
        fact.push_str(&format!(" [{}]", rendered.join("|")));
    }
    if shown < v.samples.len() {
        *cut_samples = true;
        fact.push_str(&format!(" …[showing {shown} of {}]", v.samples.len()));
    }
    if v.report_held_fewer_values() {
        sampled_in_report.push(name.to_string());
        fact.push_str(&format!(" …[report kept {}]", v.samples.len()));
    }
    fact
}

const NOT_RECORDED: &str = "variation: not recorded (not computed for this group, or none)";

fn span(record: &Record) -> String {
    fn stamp(t: Option<&str>) -> &str {
        t.unwrap_or("-")
    }
    let (first, last) = record.time_range.earliest_and_latest();
    format!("{} → {}", stamp(first), stamp(last))
}

impl TimeRange {
    /// The earliest and the latest stamp of the group when its stamps
    /// compare, else the stamps of its first and last line in file order
    /// when those read on one clock. None when the members' stamps read on
    /// two clocks: no range from one clock to another holds.
    fn earliest_and_latest(&self) -> (Option<&str>, Option<&str>) {
        if self.mixed_clocks {
            return (None, None);
        }
        if let (Some(first), Some(last)) = (self.first_seen.as_deref(), self.last_seen.as_deref()) {
            return (Some(first), Some(last));
        }
        let (first, last) = (self.first_line.as_deref(), self.last_line.as_deref());
        let clock = |s: Option<&str>| s.map(|s| crate::briefing::read_stamp(s).map(|r| r.clock));
        match (clock(first), clock(last)) {
            (Some(a), Some(b)) if a != b => (None, None),
            _ => (first, last),
        }
    }
}

fn variation_text(record: &Record, cut_samples: &mut bool) -> Option<String> {
    if record.variation.is_empty() {
        return None;
    }
    let mut sampled_in_report: Vec<String> = Vec::new();
    let mut facts = Vec::new();
    for (name, v) in &record.variation {
        match v.slots.as_deref() {
            Some(slots) if slots.len() >= 2 => {
                for (i, slot) in slots.iter().enumerate() {
                    let slot_name = format!("{name}#{}", i + 1);
                    facts.push(variation_fact(
                        &slot_name,
                        slot,
                        true,
                        cut_samples,
                        &mut sampled_in_report,
                    ));
                }
            }
            _ => facts.push(variation_fact(
                name,
                v,
                false,
                cut_samples,
                &mut sampled_in_report,
            )),
        }
    }
    let sampled = if sampled_in_report.is_empty() {
        String::new()
    } else {
        format!(
            "  (report-sampled: {} — the report itself holds fewer values than the group had)",
            sampled_in_report.join(", ")
        )
    };
    Some(format!("variation: {}{sampled}", facts.join("  ")))
}

fn render_entry(record: &Record) -> String {
    let mut cut_samples = false;
    let variation = variation_text(record, &mut cut_samples);
    let mut out = format!(
        "[{}x] id={} {}{}\n",
        record.count,
        record.id,
        span(record),
        if variation.is_none() {
            format!("  {NOT_RECORDED}")
        } else {
            String::new()
        },
    );
    let (head, cut_template) = cut_at_char_boundary(&record.normalized, TEMPLATE_PREVIEW);
    out.push_str(head);
    if cut_template {
        out.push_str(&format!(
            " …[template {} bytes; id={} in report]",
            record.normalized.len(),
            record.id
        ));
    }
    out.push('\n');
    if let Some(text) = variation {
        out.push_str(&text);
        out.push('\n');
    }
    let previewed: Vec<&str> = [(cut_template, "template"), (cut_samples, "samples")]
        .into_iter()
        .filter_map(|(yes, name)| yes.then_some(name))
        .collect();
    if !previewed.is_empty() {
        out.push_str(&format!("previewed here: {}\n", previewed.join(", ")));
    }
    out
}

#[cfg(test)]
fn render_line(record: &Record) -> String {
    let mut out = Vec::new();
    write_line(&mut out, record).unwrap();
    String::from_utf8(out).unwrap()
}

/// A slot with this many values or fewer lists them with their counts.
const VALUES_LISTED: usize = 6;

/// The ranked map's variation: per slot that holds values, `SLOT=a×3|b×2`
/// when it holds `VALUES_LISTED` or fewer, else `SLOT=<n> values`.
/// Count-only slots (times, numbers) are left to the JSON.
fn ranked_variation(record: &Record) -> Option<String> {
    fn fact(name: &str, v: &Variation) -> Option<String> {
        if name == "TIMESTAMP" {
            return None;
        }
        let noun = if v.distinct_count == 1 {
            "value"
        } else {
            "values"
        };
        let exact = v.distinct_count_kind == Some(DistinctCountKind::Exact) && !v.capped;
        let counted = v.distinct_count > 1 && v.sample_counts.len() == v.samples.len();
        if !exact {
            return Some(format!("{name}>={} {noun}", v.distinct_count));
        }
        if v.distinct_count > VALUES_LISTED || v.samples.len() < v.distinct_count {
            let mut text = format!("{name}={} {noun}", v.distinct_count);
            if counted
                && let (Some(top), Some(&n)) = (v.samples.first(), v.sample_counts.first())
                && n > 1
            {
                let (head, cut) = cut_at_char_boundary(top, SAMPLE_PREVIEW);
                text.push_str(&format!(", most {head}{}×{n}", if cut { "…" } else { "" }));
            }
            return Some(text);
        }
        let values: Vec<String> = v
            .samples
            .iter()
            .enumerate()
            .map(|(i, sample)| {
                let (head, cut) = cut_at_char_boundary(sample, SAMPLE_PREVIEW);
                let mut text = head.to_string();
                if cut {
                    text.push('…');
                }
                if counted {
                    text.push_str(&format!("×{}", v.sample_counts[i]));
                }
                text
            })
            .collect();
        Some(format!("{name}={}", values.join("|")))
    }
    let mut facts = Vec::new();
    for (name, v) in &record.variation {
        match v.slots.as_deref() {
            Some(slots) if slots.len() >= 2 => {
                for (i, slot) in slots.iter().enumerate() {
                    facts.extend(fact(&format!("{name}#{}", i + 1), slot));
                }
            }
            _ => facts.extend(fact(name, v)),
        }
    }
    (!facts.is_empty()).then(|| facts.join("  "))
}

/// `new from <earliest stamp>[ until <latest>]`, `stopped after <latest
/// stamp>`, `burst <n> of <count> lines in <from>–<to>`: every time is
/// bounded by the event's own lines.
fn change_text(change: &ChangeRecord, count: usize) -> String {
    match (change.kind.as_str(), change.until.as_deref()) {
        ("new", Some(until)) => format!("new from {} until {until}", change.at),
        ("new", None) => format!("new from {}", change.at),
        ("stopped", _) => format!("stopped after {}", change.at),
        ("burst", Some(until)) => match change.members {
            Some(members) => format!("burst {members} of {count} lines in {}–{until}", change.at),
            None => format!("burst in {}–{until}", change.at),
        },
        (kind, _) => format!("{kind} {}", change.at),
    }
}

/// One event of the ranked map:
/// `[<count>x] id=<id> <level|-> L<first>[..L<last>] <first time>[ → <last time>] |<timeline>| [<change>] <template>  <variation>`.
fn write_line(out: &mut Vec<u8>, record: &Record) -> std::io::Result<()> {
    write!(
        out,
        "[{}x] id={} {} L",
        record.count,
        record.id,
        record.level.as_deref().unwrap_or("-"),
    )?;
    match &record.first {
        Some(first) => write!(out, "{}", first.line_no)?,
        None => out.push(b'-'),
    }
    if let (Some(first), Some(last)) = (&record.first, &record.last)
        && last.line_no != first.line_no
    {
        write!(out, "..L{}", last.line_no)?;
    }
    let range = &record.time_range;
    let (first_time, last_time) = range.earliest_and_latest();
    if let Some(first_time) = first_time {
        write!(out, " {first_time}")?;
        if let Some(last_time) = last_time
            && record.count > 1
            && last_time != first_time
        {
            write!(out, " → {last_time}")?;
        }
    }
    if let Some(timeline) = &range.timeline {
        write!(out, " |{timeline}|")?;
    }
    if let Some(change) = &record.change {
        write!(out, " [{}]", change_text(change, record.count))?;
    }
    out.push(b' ');
    for (i, word) in record.normalized.split_whitespace().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(word.as_bytes());
    }
    if let Some(text) = ranked_variation(record) {
        write!(out, "  {text}")?;
    }
    out.push(b'\n');
    Ok(())
}

fn sh_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
}

fn recipes(locator: &Locator<'_>) -> String {
    if !locator.saved {
        return String::new();
    }
    let p = sh_quote(locator.path);
    format!(
        "recipes (the report is JSONL; none of these prints the whole file):\n  \
         top {RECIPE_ROWS} by count:   jq -r 'select(.type==\"group\")|\"\\(.count)\\t\\(.id)\\t\\(.normalized[0:120])\"' -- {p} | sort -rn | head -{RECIPE_ROWS}\n  \
         first {RECIPE_ROWS} singletons: jq -r 'select(.type==\"group\" and .count==1)|\"\\(.id)\\t\\(.normalized[0:120])\"' -- {p} | head -{RECIPE_ROWS}\n  \
         (both stop at {RECIPE_ROWS} rows and preview 120 characters; drop the head or the slice for the rest)\n  \
         what is missing:      jq 'select(.type==\"summary\")|{{completeness,degraded}}' -- {p}\n  \
         one group in full by id (potentially large: a full record can be arbitrarily long):\n                        jq 'select(.type==\"group\" and .id==ID)' -- {p}\n"
    )
}

fn map_line(locator: &Locator<'_>, total: usize, printed: usize, kinds: usize) -> String {
    let events = if printed < total {
        format!("{printed} of {total}")
    } else {
        total.to_string()
    };
    let kinds = if kinds > 0 {
        let noun = if kinds == 1 { "kind" } else { "kinds" };
        format!("{kinds} {noun} of JSON record and ")
    } else {
        String::new()
    };
    format!(
        "map: {kinds}{events} events below, every one on its own line (errors and warnings first); if you cut this output with head, the rest is missing — read it all, or read the raw log at the L<n> line numbers; report: {}\n",
        locator.shown()
    )
}

fn with_map(brief: &str, map: &str) -> String {
    match brief
        .find("--- lessence briefing")
        .and_then(|at| brief[at..].find('\n').map(|nl| at + nl + 1))
    {
        Some(cut) => format!("{}{map}{}", &brief[..cut], &brief[cut..]),
        None => format!("{map}{brief}"),
    }
}

fn over_budget_message(mandatory: usize, budget: usize) -> String {
    let mut over = mandatory.saturating_sub(budget);
    loop {
        let msg = format!("overview: budget exceeded by mandatory text ({over} bytes over)\n");
        let actual = (mandatory + msg.len()).saturating_sub(budget);
        if actual == over {
            return msg;
        }
        over = actual;
    }
}

pub fn render(
    out: &mut impl Write,
    path: &Path,
    locator: &Locator<'_>,
    entries: Entries,
    budget: usize,
    briefing: Option<&str>,
    index: Option<Index>,
) -> Result<()> {
    render_planned(
        out,
        path,
        locator,
        entries,
        budget,
        briefing,
        index,
        None,
        &KeyMapSection::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_planned(
    out: &mut impl Write,
    path: &Path,
    locator: &Locator<'_>,
    entries: Entries,
    budget: usize,
    briefing: Option<&str>,
    index: Option<Index>,
    cached: Option<Plan>,
    key_map: &KeyMapSection,
) -> Result<()> {
    let tail = recipes(locator);
    let brief = briefing.unwrap_or("");

    if entries == Entries::Budgeted {
        return render_default(out, path, locator, briefing, key_map, None);
    }
    if entries == Entries::All {
        check_size(path, locator)?;
        return render_all(out, path, locator, brief, &tail, key_map);
    }

    let Entries::Count(n) = entries else {
        unreachable!("All and Budgeted return above")
    };
    let pass = match index {
        Some(index) => {
            if !index.saw_summary {
                bail!("report is damaged: no terminal summary record");
            }
            let on_disk = std::fs::metadata(path)?.len();
            if on_disk != locator.size_bytes {
                bail!(
                    "report is damaged: {on_disk} bytes on disk, {} written",
                    locator.size_bytes
                );
            }
            index.heaps.into_pass()
        }
        None => pass1(path, n, &key_map.hidden_groups)?,
    };
    let planned = plan(
        path, locator, n, budget, brief, &tail, &pass, cached, key_map,
    )?;
    let (selected, fitted) = match planned.planned {
        Planned::OverBudget {
            selected,
            mandatory,
        } => (selected, Err(mandatory)),
        Planned::Fitted { selected, fitted } => (selected, Ok(fitted)),
    };
    let fitted = match fitted {
        Ok(fitted) => fitted,
        Err(mandatory) => {
            let message = over_budget_message(mandatory, budget);
            let head = locator.render(pass.total, selected, 0, pass.severe_total);
            out.write_all(
                with_map(brief, &map_line(locator, pass.total, 0, key_map.kinds)).as_bytes(),
            )?;
            out.write_all(message.as_bytes())?;
            out.write_all(head.as_bytes())?;
            out.write_all(key_map.text.as_bytes())?;
            out.write_all(head.as_bytes())?;
            out.write_all(tail.as_bytes())?;
            return Ok(());
        }
    };
    let head = locator.render(
        pass.total,
        selected,
        fitted.printed,
        pass.severe_total - fitted.printed_error_warn,
    );
    out.write_all(
        with_map(
            brief,
            &map_line(locator, pass.total, fitted.printed, key_map.kinds),
        )
        .as_bytes(),
    )?;
    out.write_all(head.as_bytes())?;
    out.write_all(key_map.text.as_bytes())?;
    out.write_all(fitted.body.as_bytes())?;
    out.write_all(head.as_bytes())?;
    out.write_all(tail.as_bytes())?;
    Ok(())
}

enum Planned {
    OverBudget { selected: usize, mandatory: usize },
    Fitted { selected: usize, fitted: Fitted },
}

pub struct Plan {
    reserved: usize,
    severe_total: usize,
    planned: Planned,
}

impl Plan {
    pub fn omitted_error_warn(&self) -> usize {
        match &self.planned {
            Planned::OverBudget { .. } => self.severe_total,
            Planned::Fitted { fitted, .. } => self.severe_total - fitted.printed_error_warn,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn plan(
    read_from: &Path,
    locator: &Locator<'_>,
    n: usize,
    budget: usize,
    brief: &str,
    tail: &str,
    pass: &Pass1,
    cached: Option<Plan>,
    key_map: &KeyMapSection,
) -> Result<Plan> {
    let chosen = select(pass, n.min(pass.total));
    let selected = chosen.len();
    let longest_map = format!("{} of {}", pass.total, pass.total).len()
        + map_line(locator, pass.total, pass.total, key_map.kinds).len()
        - pass.total.to_string().len();
    let brief_len = brief.len() + key_map.text.len();
    let reserved = brief_len + longest_map + 2 * locator.max_rendered_len(pass.total) + tail.len();
    let head_zero = locator.render(pass.total, selected, 0, pass.severe_total);
    let mandatory = brief_len
        + map_line(locator, pass.total, 0, key_map.kinds).len()
        + 2 * head_zero.len()
        + tail.len();
    let planned = if mandatory > budget {
        Planned::OverBudget {
            selected,
            mandatory,
        }
    } else {
        match cached {
            Some(Plan {
                reserved: planned_reserved,
                planned: Planned::Fitted { fitted, .. },
                ..
            }) if planned_reserved == reserved => Planned::Fitted { selected, fitted },
            _ => {
                let mut reader = open(read_from)?;
                Planned::Fitted {
                    selected,
                    fitted: fit_entries(&mut reader, &chosen, budget.saturating_sub(reserved))?,
                }
            }
        }
    };
    Ok(Plan {
        reserved,
        severe_total: pass.severe_total,
        planned,
    })
}

pub fn plan_overview(
    read_from: &Path,
    locator: &Locator<'_>,
    entries: Entries,
    budget: usize,
    briefing: Option<&str>,
    index: &Index,
    key_map: &KeyMapSection,
) -> Result<Option<Plan>> {
    let Entries::Count(n) = entries else {
        return Ok(None);
    };
    let pass = index.heaps.clone().into_pass();
    let tail = recipes(locator);
    plan(
        read_from,
        locator,
        n,
        budget,
        briefing.unwrap_or(""),
        &tail,
        &pass,
        None,
        key_map,
    )
    .map(Some)
}

pub fn omitted_error_warn(
    read_from: &Path,
    locator: &Locator<'_>,
    entries: Entries,
    budget: usize,
    briefing: Option<&str>,
    index: &Index,
) -> Result<usize> {
    Ok(plan_overview(
        read_from,
        locator,
        entries,
        budget,
        briefing,
        index,
        &KeyMapSection::default(),
    )?
    .map_or(0, |plan| plan.omitted_error_warn()))
}

fn read_at(
    reader: &mut BufReader<std::fs::File>,
    buf: &mut Vec<u8>,
    offset: u64,
) -> Result<Record> {
    reader.seek(SeekFrom::Start(offset))?;
    let n = read_bounded(reader, buf, offset)?;
    if n == 0 {
        bail!("record at byte offset {offset} disappeared between passes");
    }
    serde_json::from_slice(buf)
        .map_err(|e| anyhow::anyhow!("parse failed at byte offset {offset}: {e}"))
}

/// Where an event sorts inside the ranked map: its section, then a key the
/// section orders by (log order, or most lines first in `frequent`).
type RankKey = (Section, usize, usize);

fn level_named(name: Option<&str>) -> Option<crate::briefing::Level> {
    use crate::briefing::Level;
    match name? {
        "fatal" => Some(Level::Fatal),
        "error" => Some(Level::Error),
        "warn" => Some(Level::Warn),
        "info" => Some(Level::Info),
        "debug" => Some(Level::Debug),
        "trace" => Some(Level::Trace),
        _ => None,
    }
}

fn rank_of(record: &Record) -> RankKey {
    let first = record.first.as_ref().map_or(usize::MAX, |f| f.line_no);
    let section = record
        .section
        .as_deref()
        .and_then(Section::from_key)
        .unwrap_or_else(|| {
            Section::of(
                level_named(record.level.as_deref()),
                record.count,
                record.change.is_some(),
                false,
            )
        });
    match section {
        Section::Frequent => (section, usize::MAX - record.count, first),
        Section::Changes => {
            let at = match record.change.as_ref().map(|c| c.kind.as_str()) {
                Some("stopped") => record.last.as_ref().map_or(first, |l| l.line_no),
                _ => first,
            };
            let slice = record
                .change
                .as_ref()
                .and_then(|c| c.slice)
                .map_or(usize::MAX, usize::from);
            (section, slice, at)
        }
        _ => (section, first, record.id),
    }
}

fn rank_of_kind(kind: &crate::keymap::KindEntry) -> RankKey {
    let section = Section::of(kind.level, kind.count, false, false);
    match section {
        Section::Frequent => (section, usize::MAX - kind.count, kind.first_line),
        _ => (section, kind.first_line, 0),
    }
}

/// A kind of JSON record: `[<count>x] L<first>[..L<last>] <key tree>`. Its
/// level shows in its level key's values.
fn write_kind_line(out: &mut Vec<u8>, kind: &crate::keymap::KindEntry) {
    let _ = write!(out, "[{}x] L{}", kind.count, kind.first_line);
    if kind.last_line != kind.first_line {
        let _ = write!(out, "..L{}", kind.last_line);
    }
    out.push(b' ');
    out.extend_from_slice(kind.text.as_bytes());
    out.push(b'\n');
}

/// The lines the ranked map adds to the briefing: the JSON records' share,
/// when there are any, and what the sections hold.
fn ranked_header(counts: &[usize; 6], key_map: &KeyMapSection, budgeted: bool) -> String {
    let total: usize = counts.iter().sum();
    let mut out = String::new();
    if let Some(head) = key_map.text.lines().next()
        && key_map.kinds > 0
    {
        let noun = if key_map.kinds == 1 { "kind" } else { "kinds" };
        out.push_str(&format!(
            "map: {} {noun} of JSON record and {} events below; {head} each kind is one line\n",
            key_map.kinds,
            total - key_map.kinds,
        ));
    }
    let parts: Vec<String> = Section::ALL
        .iter()
        .zip(counts)
        .map(|(section, n)| format!("{} {n}", section.title()))
        .collect();
    if budgeted {
        out.push_str(&format!(
            "sections: {} — errors, warnings and rare events follow first, each with its first raw line and up to {RAW_FOLLOWING} lines after it, then the rest in this order, within {DEFAULT_CHARS} characters; a last line says what is not shown\n",
            parts.join(", ")
        ));
    } else {
        out.push_str(&format!(
            "sections: {} — all {total} events follow, most useful first; if this output is cut, what is missing is the lower sections\n",
            parts.join(", ")
        ));
    }
    out
}

/// The briefing with `header` before its closing `---` line.
fn with_header(brief: &str, header: &str) -> String {
    match brief.rfind("\n---\n") {
        Some(at) => format!("{}{header}{}", &brief[..=at], &brief[at + 1..]),
        None => format!("{brief}{header}"),
    }
}

/// The headline (its first line included) fits in this many bytes: a tool
/// that saves a long output shows an agent only its first 2 KB.
const HEADLINE_BYTES: usize = 1800;
/// A headline item's template is clipped to this many characters at most.
const HEADLINE_TEMPLATE: usize = 110;
/// The clip a headline that is over its budget falls back to first.
const HEADLINE_TEMPLATE_TIGHT: usize = 80;
const HEADLINE_DOMINANT: usize = 5;
const HEADLINE_SEVERE: usize = 5;
const HEADLINE_MOMENTS: usize = 6;
/// What a headline item keeps of a template, before clipping.
const HEADLINE_KEPT: usize = 4 * HEADLINE_TEMPLATE;

/// An event as the headline names it.
struct HeadItem {
    count: usize,
    first: Option<usize>,
    last: Option<usize>,
    level: Option<String>,
    template: String,
    section: Section,
    /// (slice, the slice's window, kind) of a change over time.
    change: Option<(u8, String, String)>,
}

fn flat_words(text: &str) -> String {
    let mut out = String::new();
    for word in text.split_whitespace() {
        if out.chars().count() > HEADLINE_KEPT {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// Placeholders that say only where and when a line was written, never what
/// happened; a headline item drops them when they lead its template.
const HEADLINE_BOILERPLATE: [&str; 5] = ["<TIMESTAMP>", "<HOST>", "<IP>", "<PID>", "<FQDN>"];

/// `token` is only boilerplate placeholders, maybe bracketed or quoted, maybe
/// ending in `:` or `,`: `<TIMESTAMP>`, `[<TIMESTAMP>]`, `"<IP>",`.
fn is_boilerplate(token: &str) -> bool {
    let mut rest = token
        .trim_end_matches([':', ','])
        .trim_matches(['[', ']', '(', ')', '"']);
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        match HEADLINE_BOILERPLATE.iter().find(|p| rest.starts_with(**p)) {
            Some(p) => rest = &rest[p.len()..],
            None => return false,
        }
    }
    true
}

/// The template as a headline item shows it: leading tokens that are only
/// placeholders, `-`, `key=<TIMESTAMP>` and (when the level word is shown)
/// `level=<word>` dropped; `program[<PID>]:` shortened to `program:` and
/// `[pod/<name>-<SUFFIX>/<container>]` to `[<name>/<container>]`. The full
/// map is unchanged.
fn headline_text(template: &str, level_shown: bool) -> String {
    let mut kept: Vec<String> = Vec::new();
    let mut tokens = template.split(' ').peekable();
    let mut program_seen = false;
    while let Some(token) = tokens.peek() {
        let token = *token;
        let drop = token == "-"
            || is_boilerplate(token)
            || token.split_once('=').is_some_and(|(key, value)| {
                !key.is_empty()
                    && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && (is_boilerplate(value)
                        || (level_shown
                            && key.eq_ignore_ascii_case("level")
                            && !value.is_empty()
                            && value
                                .trim_matches('"')
                                .chars()
                                .all(|c| c.is_ascii_alphabetic())))
            });
        if drop {
            tokens.next();
            continue;
        }
        if !program_seen
            && let Some(program) = token
                .strip_suffix("[<PID>]:")
                .filter(|p| !p.is_empty() && !p.contains(['[', ']', '<', '>']))
        {
            kept.push(format!("{program}:"));
            program_seen = true;
            tokens.next();
            continue;
        }
        if !program_seen
            && let Some(inner) = token
                .strip_prefix("[pod/")
                .and_then(|t| t.strip_suffix(']'))
            && let Some((pod, container)) = inner.rsplit_once('/')
            && !container.is_empty()
        {
            kept.push(format!("[{}/{container}]", pod_name(pod)));
            program_seen = true;
            tokens.next();
            continue;
        }
        break;
    }
    let rest: Vec<&str> = tokens.collect();
    if rest.is_empty() {
        return template.to_string();
    }
    kept.extend(rest.iter().map(ToString::to_string));
    kept.join(" ")
}

/// A pod's name without the suffix its controller generated: trailing
/// `-<PLACEHOLDER>` parts dropped, the name kept whole when nothing else is left.
fn pod_name(pod: &str) -> &str {
    let mut name = pod;
    while let Some((head, tail)) = name.rsplit_once('-')
        && tail.starts_with('<')
        && tail.ends_with('>')
        && !head.is_empty()
    {
        name = head;
    }
    name
}

fn clip_chars(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

impl HeadItem {
    fn of_record(record: &Record, section: Section) -> HeadItem {
        HeadItem {
            count: record.count,
            first: record.first.as_ref().map(|f| f.line_no),
            last: record.last.as_ref().map(|l| l.line_no),
            level: record.level.clone(),
            template: flat_words(&record.normalized),
            section,
            change: record.change.as_ref().map(|c| {
                (
                    c.slice.unwrap_or(u8::MAX),
                    match (&c.moment, &c.moment_end) {
                        (Some(from), Some(to)) if from != to => format!("{from}–{to}"),
                        (Some(from), _) => from.clone(),
                        _ => c.at.clone(),
                    },
                    c.kind.clone(),
                )
            }),
        }
    }

    fn of_kind(kind: &crate::keymap::KindEntry, section: Section) -> HeadItem {
        HeadItem {
            count: kind.count,
            first: Some(kind.first_line),
            last: Some(kind.last_line),
            level: kind.level.map(|l| l.name().to_string()),
            template: flat_words(&kind.text),
            section,
            change: None,
        }
    }

    /// `[<count>x] [<level> ]L<first>[..L<last>] <template clipped to width>`.
    fn line(&self, width: usize, with_level: bool, with_last: bool) -> String {
        let mut out = format!("[{}x] ", self.count);
        if with_level {
            out.push_str(self.level.as_deref().unwrap_or("-"));
            out.push(' ');
        }
        match self.first {
            Some(first) => out.push_str(&format!("L{first}")),
            None => out.push_str("L-"),
        }
        if with_last
            && let (Some(first), Some(last)) = (self.first, self.last)
            && last != first
        {
            out.push_str(&format!("..L{last}"));
        }
        out.push(' ');
        out.push_str(&clip_chars(
            &headline_text(&self.template, with_level),
            width,
        ));
        out
    }
}

/// A moment of the log: the changes that happened in one 24th of its span.
struct Moment<'a> {
    slice: u8,
    time: &'a str,
    kinds: Vec<(&'a str, usize)>,
    lines: usize,
    example: &'a HeadItem,
}

/// The changes grouped by moment. A moment's example is its event with the
/// most lines whose template is not among `dominant`, which the headline
/// already shows; the event with the most lines when all of them are.
fn moments<'a>(items: &'a [HeadItem], dominant: &[&str]) -> Vec<Moment<'a>> {
    let fresh = |item: &HeadItem| !dominant.contains(&item.template.as_str());
    let mut by_slice: BTreeMap<u8, Moment<'_>> = BTreeMap::new();
    for item in items.iter().filter(|i| i.section == Section::Changes) {
        let Some((slice, time, kind)) = &item.change else {
            continue;
        };
        let moment = by_slice.entry(*slice).or_insert_with(|| Moment {
            slice: *slice,
            time,
            kinds: Vec::new(),
            lines: 0,
            example: item,
        });
        moment.lines += item.count;
        let better = match (fresh(item), fresh(moment.example)) {
            (true, false) => true,
            (false, true) => false,
            _ => item.count > moment.example.count,
        };
        if better {
            moment.example = item;
        }
        match moment.kinds.iter_mut().find(|(k, _)| *k == kind.as_str()) {
            Some((_, n)) => *n += 1,
            None => moment.kinds.push((kind, 1)),
        }
    }
    let mut out: Vec<Moment<'_>> = by_slice.into_values().collect();
    if out.len() > HEADLINE_MOMENTS {
        out.sort_by(|a, b| b.lines.cmp(&a.lines).then(a.slice.cmp(&b.slice)));
        out.truncate(HEADLINE_MOMENTS);
        out.sort_by_key(|m| m.slice);
    }
    out
}

fn moment_line(moment: &Moment<'_>, width: usize) -> String {
    let events: usize = moment.kinds.iter().map(|(_, n)| n).sum();
    let noun = if events == 1 { "event" } else { "events" };
    let what = match moment.kinds.as_slice() {
        [(kind, _)] => format!("{events} {noun} {kind}"),
        kinds => {
            let parts: Vec<String> = kinds.iter().map(|(k, n)| format!("{n} {k}")).collect();
            format!("{events} {noun}: {}", parts.join(", "))
        }
    };
    format!(
        "  {}: {what}, e.g. {}",
        moment.time,
        moment.example.line(width, false, false)
    )
}

/// The facts of the briefing's first lines: `<source> <N> lines` and the
/// time line's `<first> → <last> (<span>)`.
fn brief_facts(brief: &str) -> (String, Option<String>) {
    let mut source = String::from("stdin");
    let mut time = None;
    for line in brief.lines() {
        if let Some(rest) = line.strip_prefix("--- lessence briefing: ") {
            source = match rest.rsplit_once(" (") {
                Some((name, lines)) => format!("{name} {}", lines.trim_end_matches(')')),
                None => rest.to_string(),
            };
        } else if let Some(rest) = line.strip_prefix("time:") {
            time = Some(rest.trim().to_string());
        } else if line.starts_with("time (") {
            time = Some(line.trim().to_string());
        }
    }
    (source, time)
}

/// The briefing without its title and time lines, which the headline states.
fn brief_body(brief: &str) -> String {
    brief
        .trim_start_matches('\n')
        .split_inclusive('\n')
        .filter(|l| {
            !l.starts_with("--- lessence briefing")
                && !l.starts_with("time:")
                && !l.starts_with("time (")
        })
        .collect()
}

/// The skeleton of the answer, first in the output: what the log is, its
/// dominant events, its errors and warnings, and when it changed. Fits in
/// `HEADLINE_BYTES`, clipping templates first and dropping items after.
fn headline(brief: &str, items: &[HeadItem], counts: &[usize; 6], budgeted: bool) -> String {
    let (source, time) = brief_facts(brief);
    let total: usize = counts.iter().sum();
    let mut first = format!("--- lessence: {source}");
    if let Some(time) = &time {
        first.push_str(&format!(", {time}"));
    }
    first.push_str(&format!(
        ", {total} events ({} error, {} warning)\n",
        counts[Section::Errors as usize],
        counts[Section::Warnings as usize]
    ));
    let mut dominant: Vec<&HeadItem> = items.iter().collect();
    dominant.sort_by(|a, b| b.count.cmp(&a.count).then(a.first.cmp(&b.first)));
    let mut severe: Vec<&HeadItem> = items
        .iter()
        .filter(|i| matches!(i.section, Section::Errors | Section::Warnings))
        .collect();
    severe.sort_by(|a, b| {
        a.section
            .cmp(&b.section)
            .then(b.count.cmp(&a.count))
            .then(a.first.cmp(&b.first))
    });
    let shown: Vec<&str> = dominant
        .iter()
        .take(HEADLINE_DOMINANT)
        .map(|i| i.template.as_str())
        .collect();
    let all_moments = moments(items, &shown);
    let build = |width: usize, n_dom: usize, n_sev: usize, n_mom: usize| -> String {
        let mut out = first.clone();
        out.push_str("dominant:\n");
        for item in dominant.iter().take(n_dom) {
            out.push_str(&format!("  {}\n", item.line(width, false, true)));
        }
        if severe.is_empty() {
            out.push_str("errors: none\n");
        } else {
            out.push_str("errors:\n");
            for item in severe.iter().take(n_sev) {
                out.push_str(&format!("  {}\n", item.line(width, true, true)));
            }
        }
        if !all_moments.is_empty() {
            out.push_str("moments:\n");
            let kept: Vec<&Moment<'_>> = if n_mom < all_moments.len() {
                let mut by_lines: Vec<&Moment<'_>> = all_moments.iter().collect();
                by_lines.sort_by(|a, b| b.lines.cmp(&a.lines).then(a.slice.cmp(&b.slice)));
                by_lines.truncate(n_mom);
                by_lines.sort_by_key(|m| m.slice);
                by_lines
            } else {
                all_moments.iter().collect()
            };
            for moment in kept {
                out.push_str(&moment_line(moment, width));
                out.push('\n');
            }
        } else if time.is_some() {
            out.push_str("moments: none (no event of 5 or more lines starts, stops or bursts)\n");
        }
        out.push_str(if budgeted {
            "more: below, errors, warnings and rare events with their raw lines, then changes over time, frequent, one-off runs, as many as fit\n"
        } else {
            "more: every event follows below, ranked: errors, warnings, changes over time, rare, frequent, one-off runs\n"
        });
        out
    };
    let (mut width, mut n_dom, mut n_sev, mut n_mom) = (
        HEADLINE_TEMPLATE,
        HEADLINE_DOMINANT,
        HEADLINE_SEVERE,
        HEADLINE_MOMENTS,
    );
    loop {
        let out = build(width, n_dom, n_sev, n_mom);
        if out.len() <= HEADLINE_BYTES {
            return out;
        }
        if width > HEADLINE_TEMPLATE_TIGHT {
            width = HEADLINE_TEMPLATE_TIGHT;
        } else if n_mom > 3 {
            n_mom -= 1;
        } else if n_sev > 3 {
            n_sev -= 1;
        } else if n_dom > 3 {
            n_dom -= 1;
        } else if width > 30 {
            width -= 10;
        } else if n_mom > 1 {
            n_mom -= 1;
        } else if n_sev > 1 {
            n_sev -= 1;
        } else if n_dom > 1 {
            n_dom -= 1;
        } else {
            return out;
        }
    }
}

fn check_size(path: &Path, locator: &Locator<'_>) -> Result<()> {
    let on_disk = std::fs::metadata(path)?.len();
    if on_disk != locator.size_bytes {
        bail!(
            "report is damaged: {on_disk} bytes on disk, {} written",
            locator.size_bytes
        );
    }
    Ok(())
}

/// One event of the ranked map: where it sorts, its line in `Collected::lines`,
/// its first line in the log and how many lines it stands for.
struct Ranked {
    key: RankKey,
    range: std::ops::Range<usize>,
    first: Option<usize>,
    count: usize,
}

/// Every event of the report, rendered as the map prints it, in rank order.
struct Collected {
    lines: Vec<u8>,
    entries: Vec<Ranked>,
    items: Vec<HeadItem>,
    total: usize,
    counts: [usize; 6],
}

fn collect(path: &Path, key_map: &KeyMapSection) -> Result<Collected> {
    let mut lines: Vec<u8> = Vec::new();
    let mut entries: Vec<Ranked> = Vec::new();
    let mut items: Vec<HeadItem> = Vec::new();
    let total = scan(
        path,
        &key_map.hidden_groups,
        |bytes, _id, _count, offset, _level| {
            let record = serde_json::from_slice::<Record>(bytes)
                .map_err(|e| anyhow::anyhow!("parse failed at byte offset {offset}: {e}"))?;
            let start = lines.len();
            write_line(&mut lines, &record)?;
            let key = rank_of(&record);
            items.push(HeadItem::of_record(&record, key.0));
            entries.push(Ranked {
                key,
                range: start..lines.len(),
                first: record.first.as_ref().map(|f| f.line_no),
                count: record.count,
            });
            Ok(())
        },
    )?;
    for kind in &key_map.entries {
        let start = lines.len();
        write_kind_line(&mut lines, kind);
        let key = rank_of_kind(kind);
        items.push(HeadItem::of_kind(kind, key.0));
        entries.push(Ranked {
            key,
            range: start..lines.len(),
            first: Some(kind.first_line),
            count: kind.count,
        });
    }
    entries.sort_unstable_by_key(|e| e.key);
    let mut counts = [0usize; 6];
    for e in &entries {
        counts[e.key.0 as usize] += 1;
    }
    Ok(Collected {
        lines,
        entries,
        items,
        total,
        counts,
    })
}

/// The headline and the briefing with the sections line: everything the map
/// prints before its locator.
fn map_head(brief: &str, collected: &Collected, key_map: &KeyMapSection, budgeted: bool) -> String {
    let header = ranked_header(&collected.counts, key_map, budgeted);
    if brief.trim().is_empty() {
        with_header(brief, &header)
    } else {
        let mut out = headline(brief, &collected.items, &collected.counts, budgeted);
        out.push_str(&with_header(&brief_body(brief), &header));
        out
    }
}

fn render_all(
    out: &mut impl Write,
    path: &Path,
    locator: &Locator<'_>,
    brief: &str,
    tail: &str,
    key_map: &KeyMapSection,
) -> Result<()> {
    let collected = collect(path, key_map)?;
    let total = collected.total;
    out.write_all(map_head(brief, &collected, key_map, false).as_bytes())?;
    let head = locator.render(total, total, total, 0);
    if locator.saved {
        out.write_all(head.as_bytes())?;
    } else if let InputState::Degraded(_) = locator.input {
        writeln!(out, "input: {}", locator.input)?;
    }
    let mut at = 0;
    for section in Section::ALL {
        let n = collected.counts[section as usize];
        if n == 0 {
            continue;
        }
        writeln!(out, "## {} ({n} events)", section.title())?;
        for e in &collected.entries[at..at + n] {
            out.write_all(&collected.lines[e.range.clone()])?;
        }
        at += n;
    }
    if locator.saved {
        out.write_all(head.as_bytes())?;
        out.write_all(tail.as_bytes())?;
    }
    Ok(())
}

/// The default output: `render_budgeted` on a report checked to be whole.
pub fn render_default(
    out: &mut impl Write,
    path: &Path,
    locator: &Locator<'_>,
    briefing: Option<&str>,
    key_map: &KeyMapSection,
    raw: Option<&crate::raw_lines::RawLines>,
) -> Result<()> {
    check_size(path, locator)?;
    let tail = recipes(locator);
    render_budgeted(
        out,
        path,
        locator,
        briefing.unwrap_or(""),
        &tail,
        key_map,
        raw,
        DEFAULT_CHARS,
    )
}

fn chars(text: &str) -> usize {
    text.chars().count()
}

/// A raw line as the default output quotes it: its number, then the line,
/// cut at `RAW_LINE_CHARS` characters with the cut marked.
fn raw_line_text(line_no: usize, text: &str) -> String {
    use std::fmt::Write as _;
    let no_more_chars_than_bytes_allowed = text.len() <= RAW_LINE_CHARS;
    let cut = if no_more_chars_than_bytes_allowed {
        None
    } else if text.as_bytes()[..RAW_LINE_CHARS].is_ascii() {
        Some(RAW_LINE_CHARS)
    } else {
        text.char_indices().nth(RAW_LINE_CHARS).map(|(at, _)| at)
    };
    let mut out = String::with_capacity(text.len().min(RAW_LINE_CHARS * 4) + 64);
    let _ = write!(out, "    L{line_no}| ");
    match cut {
        None => out.push_str(text),
        Some(at) => {
            out.push_str(&text[..at]);
            let _ = write!(
                out,
                "[… cut at {RAW_LINE_CHARS} of {} characters]",
                chars(text)
            );
        }
    }
    out.push('\n');
    out
}

/// An event of the default output's first part with the raw lines it quotes.
struct Quoted {
    entry: usize,
    first: Option<String>,
    following: Vec<String>,
}

fn not_shown_line(events: usize, lines: usize, context: usize) -> String {
    let context = if context > 0 {
        format!(", and {context} raw context lines")
    } else {
        String::new()
    };
    format!(
        "not shown: {events} events ({lines} log lines){context}; --overview all prints the full map\n"
    )
}

/// The default output: after the header, every error, warning and rare
/// event with its first raw line and up to `RAW_FOLLOWING` lines after it,
/// then the rest of the ranked map in rank order, all inside `budget`
/// characters. When the first part alone overruns the budget, context lines
/// go first, from the lowest-ranked event upward, then events. The last line
/// counts what is not shown.
#[allow(clippy::too_many_arguments)]
fn render_budgeted(
    out: &mut impl Write,
    path: &Path,
    locator: &Locator<'_>,
    brief: &str,
    tail: &str,
    key_map: &KeyMapSection,
    raw: Option<&crate::raw_lines::RawLines>,
    budget: usize,
) -> Result<()> {
    let collected = collect(path, key_map)?;
    let total = collected.total;
    let events = collected.entries.len();
    let log_lines: usize = collected.entries.iter().map(|e| e.count).sum();
    let head_text = map_head(brief, &collected, key_map, true);
    let degraded = match (&locator.saved, &locator.input) {
        (false, InputState::Degraded(_)) => format!("input: {}\n", locator.input),
        _ => String::new(),
    };
    let line_of = |i: usize| -> &str {
        std::str::from_utf8(&collected.lines[collected.entries[i].range.clone()]).unwrap_or("")
    };
    let heading = |section: Section| -> String {
        format!(
            "## {} ({} events)\n",
            section.title(),
            collected.counts[section as usize]
        )
    };

    let first_part = |s: Section| matches!(s, Section::Errors | Section::Warnings | Section::Rare);
    let mut quoted: Vec<Quoted> = Vec::new();
    for (i, e) in collected.entries.iter().enumerate() {
        if !first_part(e.key.0) {
            continue;
        }
        let mut q = Quoted {
            entry: i,
            first: None,
            following: Vec::new(),
        };
        if let (Some(raw), Some(first)) = (raw, e.first) {
            let mut got = raw.read(first, 1 + RAW_FOLLOWING).into_iter();
            if let Some((n, text)) = got.next() {
                q.first = Some(raw_line_text(n, &text));
                q.following = got.map(|(n, text)| raw_line_text(n, &text)).collect();
            }
        }
        quoted.push(q);
    }
    let rest: Vec<usize> = (0..events)
        .filter(|&i| !first_part(collected.entries[i].key.0))
        .collect();

    let entry_chars: Vec<usize> = (0..events).map(|i| chars(line_of(i))).collect();
    let heading_chars: Vec<usize> = Section::ALL.iter().map(|&s| chars(&heading(s))).collect();
    let quoted_chars: Vec<(usize, Vec<usize>)> = quoted
        .iter()
        .map(|q| {
            (
                entry_chars[q.entry] + q.first.as_deref().map_or(0, chars),
                q.following.iter().map(|l| chars(l)).collect(),
            )
        })
        .collect();
    let quoted_cost = |k: usize, context: usize| -> usize {
        let (own, following) = &quoted_chars[k];
        own + following.iter().take(context).sum::<usize>()
    };
    let headings_cost = |shown: &mut dyn Iterator<Item = usize>| -> usize {
        let mut last = None;
        let mut cost = 0;
        for i in shown {
            let s = collected.entries[i].key.0;
            if last != Some(s) {
                cost += heading_chars[s as usize];
                last = Some(s);
            }
        }
        cost
    };
    let locator_head =
        |printed: usize| locator.render(total, total, total.saturating_sub(events - printed), 0);
    let fixed = |locator_len: usize| -> usize {
        chars(&head_text)
            + chars(&degraded)
            + if locator.saved {
                2 * locator_len + chars(tail)
            } else {
                0
            }
    };

    let context_total: usize = quoted.iter().map(|q| q.following.len()).sum();
    let everything = fixed(chars(&locator_head(events)))
        + (0..quoted.len())
            .map(|k| quoted_cost(k, RAW_FOLLOWING))
            .sum::<usize>()
        + rest.iter().map(|&i| entry_chars[i]).sum::<usize>()
        + headings_cost(&mut quoted.iter().map(|q| q.entry).chain(rest.iter().copied()));

    let mut context: Vec<usize> = quoted.iter().map(|q| q.following.len()).collect();
    let mut n_quoted = quoted.len();
    let mut n_rest = rest.len();
    if everything > budget {
        let footer_max = chars(&not_shown_line(events, log_lines, context_total));
        let room = budget.saturating_sub(fixed(locator.max_rendered_len(total)) + footer_max);
        let first_cost = |context: &[usize], n: usize| -> usize {
            (0..n).map(|k| quoted_cost(k, context[k])).sum::<usize>()
                + headings_cost(&mut quoted[..n].iter().map(|q| q.entry))
        };
        let mut used = first_cost(&context, n_quoted);
        n_rest = 0;
        if used > room {
            let mut lowest_ranked_first = quoted.len();
            while used > room && lowest_ranked_first > 0 {
                lowest_ranked_first -= 1;
                let at = lowest_ranked_first;
                while used > room && context[at] > 0 {
                    context[at] -= 1;
                    used -= quoted_chars[at].1[context[at]];
                }
            }
            let mut first_part_cost_with_events_shown = Vec::with_capacity(n_quoted + 1);
            first_part_cost_with_events_shown.push(0);
            let mut last = None;
            for (k, q) in quoted.iter().enumerate() {
                let s = collected.entries[q.entry].key.0;
                let heading = if last == Some(s) {
                    0
                } else {
                    heading_chars[s as usize]
                };
                last = Some(s);
                first_part_cost_with_events_shown.push(
                    first_part_cost_with_events_shown[k] + heading + quoted_cost(k, context[k]),
                );
            }
            while used > room && n_quoted > 0 {
                n_quoted -= 1;
                used = first_part_cost_with_events_shown[n_quoted];
            }
        } else {
            let mut last = quoted.last().map(|q| collected.entries[q.entry].key.0);
            for &i in &rest {
                let s = collected.entries[i].key.0;
                let cost = entry_chars[i]
                    + if last == Some(s) {
                        0
                    } else {
                        heading_chars[s as usize]
                    };
                if used + cost > room {
                    break;
                }
                used += cost;
                last = Some(s);
                n_rest += 1;
            }
        }
    }

    let printed = n_quoted + n_rest;
    let shown_lines: usize = quoted[..n_quoted]
        .iter()
        .map(|q| q.entry)
        .chain(rest[..n_rest].iter().copied())
        .map(|i| collected.entries[i].count)
        .sum();
    let context_dropped: usize = quoted[..n_quoted]
        .iter()
        .zip(&context)
        .map(|(q, &c)| q.following.len() - c)
        .sum();

    out.write_all(head_text.as_bytes())?;
    out.write_all(degraded.as_bytes())?;
    let head = locator_head(printed);
    if locator.saved {
        out.write_all(head.as_bytes())?;
    }
    let mut last = None;
    let mut open_section = |out: &mut dyn Write, i: usize| -> std::io::Result<()> {
        let s = collected.entries[i].key.0;
        if last != Some(s) {
            out.write_all(heading(s).as_bytes())?;
            last = Some(s);
        }
        Ok(())
    };
    for (q, &c) in quoted[..n_quoted].iter().zip(&context) {
        open_section(out, q.entry)?;
        out.write_all(line_of(q.entry).as_bytes())?;
        if let Some(first) = &q.first {
            out.write_all(first.as_bytes())?;
        }
        for line in q.following.iter().take(c) {
            out.write_all(line.as_bytes())?;
        }
    }
    for &i in &rest[..n_rest] {
        open_section(out, i)?;
        out.write_all(line_of(i).as_bytes())?;
    }
    if locator.saved {
        out.write_all(head.as_bytes())?;
        out.write_all(tail.as_bytes())?;
    }
    if printed < events || context_dropped > 0 {
        out.write_all(
            not_shown_line(events - printed, log_lines - shown_lines, context_dropped).as_bytes(),
        )?;
    }
    Ok(())
}

pub fn unavailable(locator: &Locator<'_>, error: &str) -> String {
    let head = locator.line(GroupCounts::UnknownPassFailed);
    format!(
        "{head}overview: unavailable ({error})\n{head}{}",
        recipes(locator)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus(records: &[(usize, usize)]) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.jsonl");
        let mut f = std::fs::File::create(&path).unwrap();
        for (id, count) in records {
            writeln!(
                f,
                r#"{{"type":"group","id":{id},"count":{count},"normalized":"t{id}","time_range":{{"first_seen":null,"last_seen":null}},"variation":{{}}}}"#
            )
            .unwrap();
        }
        writeln!(f, r#"{{"type":"summary","complete":true}}"#).unwrap();
        (dir, path)
    }

    #[test]
    fn the_map_line_follows_the_briefing_header_and_names_the_group_total() {
        let (_dir, path) = corpus(&[(1, 5), (2, 3), (3, 1)]);
        let brief = "\n--- lessence briefing: app.log (9 lines)\nspan:    none\n---\n";
        let mut out = Vec::new();
        render(
            &mut out,
            &path,
            &locator(&path),
            Entries::All,
            0,
            Some(brief),
            None,
        )
        .unwrap();
        let out = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[0], "--- lessence: app.log 9 lines, 3 events (0 error, 0 warning)",
            "{out}"
        );
        let more = lines
            .iter()
            .position(|l| l.starts_with("more: "))
            .unwrap_or_else(|| panic!("{out}"));
        assert_eq!(lines[more + 1], "span:    none", "{out}");
        assert!(
            lines[more + 2].starts_with("sections: errors 0, warnings 0, changes over time 0, rare 2, frequent 1, one-off runs 0 — all 3 events follow"),
            "{out}"
        );
        assert_eq!(lines[more + 3], "---");
        assert!(
            lines[more + 4].starts_with(&format!("report: {}", path.display())),
            "{out}"
        );
        assert!(!out.contains("lessence briefing"), "{out}");
        let some = rendered(&path, Entries::Count(2), DEFAULT_BYTES);
        assert!(some.starts_with("map: 2 of 3 events below, "), "{some}");
    }

    fn locator(path: &Path) -> Locator<'_> {
        Locator {
            path,
            saved: true,
            file: crate::report::Finished::Durable,
            input: InputState::Complete,
            run_id: "run-x",
            size_bytes: std::fs::metadata(path).map_or(0, |m| m.len()),
        }
    }

    fn rendered(path: &Path, entries: Entries, budget: usize) -> String {
        let mut loc = locator(path);
        loc.size_bytes = std::fs::metadata(path).unwrap().len();
        let mut out = Vec::new();
        render(&mut out, path, &loc, entries, budget, None, None).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn with_key_map(path: &Path, entries: Entries, index: Option<Index>) -> String {
        let key_map = KeyMapSection {
            text: "2 of 5 lines are JSON records, of 1 kind:\n[2x] L1..L4 {\"a\":\"x2\"}\n".into(),
            kinds: 1,
            hidden_groups: [1].into_iter().collect(),
            records: 2,
            entries: vec![crate::keymap::KindEntry {
                count: 2,
                first_line: 1,
                last_line: 4,
                level: None,
                text: "{\"a\":\"x2\"}".into(),
            }],
        };
        let mut out = Vec::new();
        render_planned(
            &mut out,
            path,
            &locator(path),
            entries,
            DEFAULT_BYTES,
            None,
            index,
            None,
            &key_map,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_key_map_prints_after_the_head_and_its_groups_leave_the_map_and_the_counts() {
        let (_d, path) = corpus(&[(0, 1), (1, 2), (2, 2)]);
        let mut fresh = Index::new(40);
        fresh.hide(&[1].into_iter().collect());
        let mut offset = 0u64;
        for line in std::fs::read_to_string(&path).unwrap().lines() {
            fresh.record(line, offset).unwrap();
            offset += line.len() as u64 + 1;
        }
        let all = with_key_map(&path, Entries::All, None);
        let lines: Vec<&str> = all.lines().collect();
        assert_eq!(
            lines[0],
            "map: 1 kind of JSON record and 2 events below; 2 of 5 lines are JSON records, of 1 kind: each kind is one line",
            "{all}"
        );
        assert!(lines[1].starts_with("sections: "), "{all}");
        assert!(all.contains("\n[2x] L1..L4 {\"a\":\"x2\"}\n"), "{all}");
        assert!(!all.contains(" t1\n"), "{all}");
        assert!(all.contains(" t0\n") && all.contains(" t2\n"), "{all}");
        for out in [
            with_key_map(&path, Entries::Count(40), None),
            with_key_map(&path, Entries::Count(40), Some(fresh)),
        ] {
            let lines: Vec<&str> = out.lines().collect();
            assert!(
                lines[0].starts_with("map: 1 kind of JSON record and 2 events below, "),
                "{out}"
            );
            assert!(
                lines[1].contains("groups: 2 total, 2 selected, 2 printed, 0 omitted"),
                "{out}"
            );
            assert_eq!(
                lines[2], "2 of 5 lines are JSON records, of 1 kind:",
                "{out}"
            );
            assert_eq!(lines[3], r#"[2x] L1..L4 {"a":"x2"}"#, "{out}");
            assert!(!out.contains("id=1 "), "{out}");
            assert!(out.contains("id=0 ") && out.contains("id=2 "), "{out}");
        }
    }

    fn index_of(path: &Path, want: usize) -> Index {
        let mut index = Index::new(want);
        let mut offset = 0u64;
        for line in std::fs::read_to_string(path).unwrap().lines() {
            index.record(line, offset).unwrap();
            offset += line.len() as u64 + 1;
        }
        index
    }

    fn rendered_with(path: &Path, want: usize, index: Option<Index>) -> Result<String> {
        let mut loc = locator(path);
        loc.size_bytes = std::fs::metadata(path).unwrap().len();
        let mut out = Vec::new();
        render(
            &mut out,
            path,
            &loc,
            Entries::Count(want),
            DEFAULT_BYTES,
            None,
            index,
        )?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn an_index_built_while_writing_renders_what_a_read_back_renders() {
        let counts: Vec<(usize, usize)> = (0..60).map(|id| (id, (id * 7919) % 23 + 1)).collect();
        let (_dir, path) = corpus(&counts);
        for want in [0, 1, 5, 40, 60, 100] {
            assert_eq!(
                rendered_with(&path, want, Some(index_of(&path, want))).unwrap(),
                rendered_with(&path, want, None).unwrap(),
                "want={want}"
            );
        }
    }

    #[test]
    fn an_index_refuses_a_report_whose_size_on_disk_is_not_what_was_written() {
        let (_dir, path) = corpus(&[(0, 3), (1, 1)]);
        let index = index_of(&path, 5);
        let mut loc = locator(&path);
        loc.size_bytes = std::fs::metadata(&path).unwrap().len() + 1;
        let err = render(
            &mut Vec::new(),
            &path,
            &loc,
            Entries::Count(5),
            DEFAULT_BYTES,
            None,
            Some(index),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("report is damaged: "), "{err}");
        assert!(err.contains(" bytes on disk, "), "{err}");
    }

    #[test]
    fn an_index_refuses_a_report_without_its_summary() {
        let (_dir, path) = corpus(&[(0, 3)]);
        let mut index = Index::new(5);
        let first = std::fs::read_to_string(&path).unwrap();
        index.record(first.lines().next().unwrap(), 0).unwrap();
        let err = rendered_with(&path, 5, Some(index))
            .unwrap_err()
            .to_string();
        assert!(err.contains("no terminal summary record"), "{err}");
    }

    #[test]
    fn the_head_of_a_group_record_gives_its_id_and_count() {
        assert_eq!(
            writer_group_head(r#"{"type":"group","id":12,"count":3456,"token_types":[]}"#),
            Some((12, 3456))
        );
        assert_eq!(
            writer_group_head(r#"{"type":"summary","id":1,"count":2,"x":0}"#),
            None
        );
        assert_eq!(
            writer_group_head(r#"{"type":"group","count":2,"id":1,"x":0}"#),
            None
        );
    }

    #[test]
    fn a_record_the_head_cannot_read_is_parsed_in_full() {
        let mut index = Index::new(2);
        index
            .record(r#"{"count":9,"type":"group","id":4}"#, 0)
            .unwrap();
        index.record(r#"{"type":"summary"}"#, 40).unwrap();
        assert!(
            index
                .record(r#"{"type":"group","id":5,"count":1,"x":0}"#, 60)
                .is_err()
        );
        let pass = index.heaps.into_pass();
        assert_eq!(pass.total, 1);
        assert_eq!(
            pass.frequent,
            vec![Entry {
                count: 9,
                id: 4,
                offset: 0,
                tier: OTHER_TIER,
            }]
        );
    }

    #[test]
    fn the_record_guard_is_sixteen_mebibytes() {
        assert_eq!(
            RECORD_GUARD, 16_777_216,
            "the guard is the documented single-record bound"
        );
    }

    #[test]
    fn a_capped_variation_without_a_kind_reads_as_a_lower_bound() {
        let mut v = Variation {
            distinct_count: 5,
            distinct_count_kind: None,
            samples: Vec::new(),
            samples_complete: None,
            capped: true,
            sample_counts: Vec::new(),
            slots: None,
        };
        assert_eq!(
            v.count_text("host"),
            "host>=5",
            "a capped rollup is a floor"
        );
        v.distinct_count_kind = Some(DistinctCountKind::LowerBound);
        assert_eq!(v.count_text("host"), "host>=5");
        v.distinct_count_kind = Some(DistinctCountKind::Exact);
        assert_eq!(v.count_text("host"), "host=5");
        v.distinct_count_kind = None;
        v.capped = false;
        assert_eq!(
            v.count_text("host"),
            "host~5 (kind unstated)",
            "without a kind and without a cap the count is unstated"
        );
    }

    #[test]
    fn a_clipped_template_shows_where_it_differs_from_its_nearest_sibling() {
        let stem = r#"[pod/vault-<SUFFIX>/vault] {"level":"warn","ts":"<TIMESTAMP>","caller":"store/apply.go:41","msg":"apply slow","took":"<DURATION>""#;
        let flats: Vec<String> = [
            format!(r#"{stem},"result":"ok"}}"#),
            format!(r#"{stem},"error":"quorum lost"}}"#),
            "short line".to_string(),
        ]
        .into();
        let shared = shared_prefixes(&flats);
        assert_eq!(shared[0], stem.len() + 2, "the two share the stem and ,\"");
        assert_eq!(shared[0], shared[1]);
        assert_eq!(shared[2], 0);
        let ok = compact_template(&flats[0], shared[0]);
        let lost = compact_template(&flats[1], shared[1]);
        assert_eq!(ok, r#"[pod/vault-<SUFFIX>/vaul…DURATION>","result":"ok"}"#);
        assert_eq!(
            lost,
            r#"[pod/vault-<SUFFIX>/vaul…DURATION>","error":"quorum lost"}"#
        );
        assert_eq!(compact_template("short line", 0), "short line");
        let early = format!("{stem}x");
        assert_eq!(
            compact_template(&early, 30),
            format!("{}…", &early[..COMPACT_TEMPLATE]),
            "a difference inside the first bytes keeps the plain head cut"
        );
        assert_eq!(
            compact_template(&early, COMPACT_TEMPLATE - COMPACT_CONTEXT),
            format!("{}…", &early[..COMPACT_TEMPLATE]),
            "the boundary: a difference that still shows with its context"
        );
    }

    #[test]
    fn a_cut_lands_on_the_last_boundary_at_or_below_the_limit() {
        assert_eq!(
            cut_at_char_boundary("ééé", 3),
            ("é", true),
            "ééé has boundaries 0,2,4,6; limit 3 must walk back to 2"
        );
        assert_eq!(cut_at_char_boundary("ééé", 6), ("ééé", false));
    }

    #[test]
    fn selection_takes_half_rarest_and_fills_with_the_most_frequent() {
        let (_d, path) = corpus(&[(0, 100), (1, 1), (2, 50), (3, 2), (4, 70)]);
        let pass = pass1(&path, 4, &ahash::AHashSet::new()).unwrap();
        assert_eq!(pass.total, 5, "the summary record is not a group");
        let chosen = select(&pass, 4);
        let mut ids: Vec<usize> = chosen.iter().map(|e| e.id).collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            vec![0, 1, 3, 4],
            "rarest 2 are ids 1,3; most frequent 2 are ids 0,4"
        );
    }

    #[test]
    fn ties_are_broken_by_ascending_id_and_the_quotas_still_fill() {
        let (_d, path) = corpus(&[(0, 7), (1, 7), (2, 7), (3, 7)]);
        let pass = pass1(&path, 3, &ahash::AHashSet::new()).unwrap();
        let mut ids: Vec<usize> = select(&pass, 3).iter().map(|e| e.id).collect();
        ids.sort_unstable();
        assert_eq!(ids.len(), 3, "all-equal counts must not underfill");
        assert_eq!(ids, vec![0, 1, 2]);
    }

    #[test]
    fn a_tied_population_larger_than_both_heaps_keeps_the_smallest_ids() {
        let (_d, path) = corpus(&[(0, 7), (1, 7), (2, 7), (3, 7), (4, 7)]);
        let pass = pass1(&path, 2, &ahash::AHashSet::new()).unwrap();
        assert_eq!(
            pass.frequent.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![0, 1],
            "the frequent heap must retain the smallest ids at a tied cutoff"
        );
        let mut ids: Vec<usize> = select(&pass, 2).iter().map(|e| e.id).collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            vec![0, 1],
            "evicting by count asc, id asc would select [0, 3]"
        );
    }

    #[test]
    fn n_at_or_above_the_total_selects_every_group() {
        let (_d, path) = corpus(&[(0, 1), (1, 2), (2, 3)]);
        let pass = pass1(&path, 40, &ahash::AHashSet::new()).unwrap();
        assert_eq!(select(&pass, 3).len(), 3);
    }

    #[test]
    fn a_record_over_the_guard_fails_the_pass_naming_its_offset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.jsonl");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, r#"{{"type":"group","id":0,"count":1,"normalized":"x"}}"#).unwrap();
        let offset = f.metadata().unwrap().len();
        f.write_all(&vec![b'a'; RECORD_GUARD + 10]).unwrap();
        f.write_all(b"\n").unwrap();
        drop(f);
        let err = pass1(&path, 40, &ahash::AHashSet::new()).expect_err("the guard must trip");
        assert_eq!(
            err.to_string(),
            format!("record too large: > 16 MiB at byte offset {offset}")
        );
    }

    #[test]
    fn a_truncated_report_fails_the_pass_with_a_parse_error_at_its_offset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.jsonl");
        std::fs::write(&path, "{\"type\":\"group\",\"id\":0,\"co\n").unwrap();
        let err =
            pass1(&path, 40, &ahash::AHashSet::new()).expect_err("a half record must not parse");
        assert!(
            err.to_string().starts_with("parse failed at byte offset 0"),
            "{err}"
        );
    }

    #[test]
    fn a_malformed_middle_in_an_unselected_record_still_fails_the_pass() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.jsonl");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(
            f,
            r#"{{"type":"group","id":0,"count":1,"normalized":"x" garbage "y":}}"#
        )
        .unwrap();
        writeln!(f, r#"{{"type":"summary","complete":true}}"#).unwrap();
        drop(f);
        let err = pass1(&path, 40, &ahash::AHashSet::new())
            .expect_err("a damaged record must fail the pass");
        assert!(
            err.to_string().contains("parse failed"),
            "a prefix check would count this group and move on: {err}"
        );
    }

    #[test]
    fn a_report_cut_at_a_group_boundary_has_no_summary_and_is_damaged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.jsonl");
        std::fs::write(
            &path,
            "{\"type\":\"group\",\"id\":0,\"count\":1,\"normalized\":\"x\"}\n",
        )
        .unwrap();
        let err = pass1(&path, 40, &ahash::AHashSet::new())
            .expect_err("no terminal summary is a damaged report");
        assert_eq!(
            err.to_string(),
            "report is damaged: no terminal summary record"
        );
    }

    #[test]
    fn an_empty_report_is_damaged_not_an_empty_run() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.jsonl");
        std::fs::write(&path, "").unwrap();
        assert!(
            pass1(&path, 40, &ahash::AHashSet::new()).is_err(),
            "an empty report is damaged"
        );
    }

    #[test]
    fn an_unavailable_overview_never_invents_a_total() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.jsonl");
        let out = unavailable(&locator(&path), "record too large");
        assert!(out.contains("groups: unknown"), "{out}");
        assert!(!out.contains("0 total"), "{out}");
    }

    #[test]
    fn the_budget_bounds_stdout_and_the_locator_reports_what_was_not_printed() {
        let records: Vec<(usize, usize)> = (0..200).map(|i| (i, i + 1)).collect();
        let (_d, path) = corpus(&records);
        let out = rendered(&path, Entries::Count(40), DEFAULT_BYTES);
        assert!(out.len() <= DEFAULT_BYTES, "{} bytes", out.len());
        assert!(out.contains("200 total, 40 selected"), "{out}");
        let printed: usize = out
            .split(" printed")
            .next()
            .unwrap()
            .rsplit(", ")
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            out.starts_with(&format!("map: {printed} of 200 events below")),
            "{out}"
        );
        assert!(
            out.lines().nth(1).unwrap().starts_with("report: "),
            "head locator next"
        );
        assert!(out.contains("recipes"), "tail last");
    }

    #[test]
    fn the_written_bytes_never_exceed_the_budget_at_any_size() {
        let records: Vec<(usize, usize)> = (0..120).map(|i| (i, i % 9 + 1)).collect();
        let (_d, path) = corpus(&records);
        let loc = locator(&path);
        let tail = recipes(&loc).len();
        let exact = 2 * loc.max_rendered_len(120) + tail;
        for budget in [
            1,
            9,
            10,
            99,
            100,
            999,
            1000,
            1024,
            4096,
            16384,
            65535,
            exact - 1,
            exact,
            exact + 1,
            exact + 200,
        ] {
            let out = rendered(&path, Entries::Count(40), budget);
            if out.contains("budget exceeded") {
                let over: usize = out
                    .split("mandatory text (")
                    .nth(1)
                    .unwrap()
                    .split(' ')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                assert_eq!(
                    out.len(),
                    budget + over,
                    "the stated overrun must be exact at budget {budget}"
                );
            } else {
                assert!(
                    out.len() <= budget,
                    "budget {budget} (reservation exactly {exact}, probed at ±1 and across digit-width boundaries): wrote {} bytes",
                    out.len()
                );
            }
        }
    }

    #[test]
    fn a_tiny_budget_prints_both_locators_and_says_exactly_how_far_over_it_is() {
        let (_d, path) = corpus(&[(0, 1), (1, 2)]);
        let out = rendered(&path, Entries::Count(40), 1);
        assert!(out.contains("budget exceeded by mandatory text"), "{out}");
        assert!(out.starts_with("map: 0 of 2 events below"), "{out}");
        assert_eq!(
            out.lines().filter(|l| l.starts_with("report: ")).count(),
            2,
            "both locators must print: {out}"
        );
        assert!(!out.contains("[1x] id=0"), "no entries follow: {out}");
    }

    fn leveled_corpus(
        records: &[(usize, usize, Option<&str>, usize)],
    ) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.jsonl");
        let mut f = std::fs::File::create(&path).unwrap();
        for &(id, count, level, width) in records {
            let level = level.map_or(String::new(), |l| format!(r#""level":"{l}","#));
            let template = format!("t{id} {}", "w".repeat(width));
            writeln!(
                f,
                r#"{{"type":"group","id":{id},"count":{count},{level}"normalized":"{template}","time_range":{{"first_seen":null,"last_seen":null}},"variation":{{}}}}"#
            )
            .unwrap();
        }
        writeln!(f, r#"{{"type":"summary","complete":true}}"#).unwrap();
        (dir, path)
    }

    #[test]
    fn the_index_reads_the_level_the_writer_puts_after_the_count() {
        assert_eq!(
            writer_group_level(r#"{"type":"group","id":3,"count":9,"level":"warn","x":0}"#),
            Some("warn")
        );
        assert_eq!(
            writer_group_level(r#"{"type":"group","id":3,"count":9,"token_types":[]}"#),
            None
        );
    }

    #[test]
    fn error_and_warn_groups_are_selected_before_busier_and_rarer_info_groups() {
        let mut records: Vec<(usize, usize, Option<&str>, usize)> = (0..60)
            .map(|id| (id, if id % 2 == 0 { 1 } else { 500 + id }, Some("info"), 4))
            .collect();
        records.push((60, 50, Some("warn"), 4));
        records.push((61, 50, Some("error"), 4));
        records.push((62, 70, Some("fatal"), 4));
        let (_d, path) = leveled_corpus(&records);
        for index in [None, Some(index_of(&path, 4))] {
            let pass = match index {
                Some(index) => index.heaps.into_pass(),
                None => pass1(&path, 4, &ahash::AHashSet::new()).unwrap(),
            };
            let ids: Vec<usize> = select(&pass, 4).iter().map(|e| e.id).collect();
            assert_eq!(
                &ids[..3],
                &[61, 62, 60],
                "error tier rarest first, then warn"
            );
            assert_eq!(ids.len(), 7, "the info quota of 4 is still filled");
        }
        let out = rendered(&path, Entries::Count(4), DEFAULT_BYTES);
        let error = out.find("id=61 ").unwrap();
        let info = out.find("id=0 ").unwrap();
        assert!(
            info < error,
            "printed in report order, not by severity: {out}"
        );
        assert!(
            out.contains("63 total, 7 selected, 7 printed, 56 omitted\n"),
            "{out}"
        );
    }

    #[test]
    fn error_groups_that_do_not_fit_in_full_print_one_line_each_until_the_bound() {
        let mut records: Vec<(usize, usize, Option<&str>, usize)> =
            (0..20).map(|id| (id, 900, Some("info"), 600)).collect();
        records.extend((20..400).map(|id| (id, 2, Some("error"), 300)));
        let (_d, path) = leveled_corpus(&records);
        let out = rendered(&path, Entries::Count(40), DEFAULT_BYTES);
        assert!(out.len() <= DEFAULT_BYTES, "{} bytes", out.len());
        let compact = out
            .lines()
            .filter(|l| l.starts_with("[2x] id=") && l.contains(" error t") && l.ends_with('…'))
            .count();
        assert!(compact > 20, "{compact} one-line error groups: {out}");
        assert!(
            !out.contains("[900x]"),
            "no info group takes room an error group needs: {out}"
        );
        let printed: usize = out
            .split(" selected, ")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            out.contains(&format!(
                "{} omitted ({} of them error/warn; --overview all prints every group)",
                400 - printed,
                380 - printed
            )),
            "{out}"
        );
    }

    #[test]
    fn the_count_planned_before_the_summary_is_the_count_the_overview_prints() {
        let mut records: Vec<(usize, usize, Option<&str>, usize)> =
            (0..30).map(|id| (id, 900, Some("info"), 600)).collect();
        records.extend(
            (30..400).map(|id| (id, 2, Some(if id % 3 == 0 { "warn" } else { "error" }), 200)),
        );
        let (_d, path) = leveled_corpus(&records);
        let loc = locator(&path);
        for (want, budget) in [
            (40, DEFAULT_BYTES),
            (40, 4096),
            (0, DEFAULT_BYTES),
            (40, 10),
        ] {
            let planned = omitted_error_warn(
                &path,
                &loc,
                Entries::Count(want),
                budget,
                None,
                &index_of(&path, want),
            )
            .unwrap();
            let out = rendered(&path, Entries::Count(want), budget);
            assert!(
                out.contains(&format!("({planned} of them error/warn;")),
                "want={want} budget={budget} planned={planned}: {out}"
            );
        }
        assert_eq!(
            omitted_error_warn(
                &path,
                &loc,
                Entries::All,
                DEFAULT_BYTES,
                None,
                &index_of(&path, 40)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn a_plan_is_reused_only_for_the_room_it_was_made_for() {
        let mut records: Vec<(usize, usize, Option<&str>, usize)> = vec![(0, 1, Some("info"), 4)];
        records.extend((1..600).map(|id| (id, 2, Some("error"), 200)));
        let (_d, path) = leveled_corpus(&records);
        let loc = locator(&path);
        let fresh = rendered(&path, Entries::Count(40), DEFAULT_BYTES);
        let with = |briefing: Option<&str>| {
            let plan = plan_overview(
                &path,
                &loc,
                Entries::Count(40),
                DEFAULT_BYTES,
                briefing,
                &index_of(&path, 40),
                &KeyMapSection::default(),
            )
            .unwrap();
            let mut out = Vec::new();
            render_planned(
                &mut out,
                &path,
                &loc,
                Entries::Count(40),
                DEFAULT_BYTES,
                None,
                None,
                plan,
                &KeyMapSection::default(),
            )
            .unwrap();
            String::from_utf8(out).unwrap()
        };
        assert_eq!(
            with(None),
            fresh,
            "a plan for the same room renders the same view"
        );
        let stale = "b".repeat(4000);
        assert_eq!(
            with(Some(&stale)),
            fresh,
            "a plan made for a smaller room is not reused"
        );
    }

    #[test]
    fn no_info_group_is_printed_while_an_error_group_is_left_out() {
        let mut records: Vec<(usize, usize, Option<&str>, usize)> = vec![(0, 1, Some("info"), 4)];
        records.extend((1..600).map(|id| (id, 2, Some("error"), 200)));
        let (_d, path) = leveled_corpus(&records);
        let out = rendered(&path, Entries::Count(40), DEFAULT_BYTES);
        assert!(out.contains("of them error/warn;"), "{out}");
        assert!(
            !out.contains("[1x]"),
            "the info singleton waits for every error group: {out}"
        );
    }

    #[test]
    fn every_error_group_prints_in_full_when_the_bound_has_room() {
        let mut records: Vec<(usize, usize, Option<&str>, usize)> = (0..100)
            .map(|id| (id, 1000 + id, Some("info"), 300))
            .collect();
        records.push((100, 3, Some("error"), 4));
        let (_d, path) = leveled_corpus(&records);
        let out = rendered(&path, Entries::Count(40), DEFAULT_BYTES);
        assert!(out.contains("[3x] id=100 - → -"), "{out}");
        assert!(
            !out.contains("error/warn;"),
            "no error group is left out: {out}"
        );
    }

    #[test]
    fn overview_all_prints_every_group_ranked_with_no_budget() {
        let records: Vec<(usize, usize)> = (0..300).map(|i| (i, i + 1)).collect();
        let (_d, path) = corpus(&records);
        let out = rendered(&path, Entries::All, 1);
        let bounded = rendered(&path, Entries::Count(40), DEFAULT_BYTES);
        assert!(
            out.len() > bounded.len(),
            "a budget of 1 byte must not bound --overview all ({} vs {})",
            out.len(),
            bounded.len()
        );
        assert!(
            out.contains("300 total, 300 selected, 300 printed, 0 omitted"),
            "{out}"
        );
        for i in 0..300 {
            assert!(out.contains(&format!(" - L- t{i}\n")), "group {i} missing");
        }
        let at = |i: usize| out.find(&format!(" - L- t{i}\n")).unwrap();
        assert!(at(2) < at(299), "the rare groups first");
        assert!(at(299) < at(3), "then the frequent ones, most lines first");
        assert!(
            out.contains("## rare (3 events)\n") && out.contains("## frequent (297 events)\n"),
            "{out}"
        );
    }

    #[test]
    fn a_long_template_is_cut_on_a_boundary_and_the_cut_is_declared() {
        let record = Record {
            level: None,
            first: None,
            last: None,
            section: None,
            change: None,
            id: 7,
            count: 3,
            normalized: "é".repeat(2000),
            time_range: TimeRange::default(),
            variation: BTreeMap::new(),
        };
        let out = render_entry(&record);
        assert!(
            out.contains("…[template 4000 bytes; id=7 in report]"),
            "{out}"
        );
        assert!(out.contains("previewed here: template"), "{out}");
        let line = out.lines().nth(1).unwrap();
        let shown = line.split(" …[").next().unwrap();
        assert!(shown.starts_with('é'), "still valid UTF-8");
        assert!(
            shown.len() <= 1024,
            "cut at or before 1024 bytes: {}",
            shown.len()
        );
        assert_eq!(shown.len() % 2, 0, "cut on a char boundary, not mid-é");
    }

    fn variation(
        distinct_count: usize,
        kind: Option<DistinctCountKind>,
        samples: Vec<String>,
        samples_complete: Option<bool>,
        capped: bool,
    ) -> Variation {
        Variation {
            distinct_count,
            distinct_count_kind: kind,
            samples,
            samples_complete,
            capped,
            sample_counts: Vec::new(),
            slots: None,
        }
    }

    #[test]
    fn samples_are_capped_at_three_and_eighty_bytes_each_with_the_count_declared() {
        let mut vars = BTreeMap::new();
        vars.insert(
            "ip".to_string(),
            variation(
                9,
                Some(DistinctCountKind::Exact),
                vec!["x".repeat(200), "b".into(), "c".into(), "d".into()],
                Some(false),
                false,
            ),
        );
        let record = Record {
            level: None,
            first: None,
            last: None,
            section: None,
            change: None,
            id: 1,
            count: 9,
            normalized: "t".into(),
            time_range: TimeRange::default(),
            variation: vars,
        };
        let out = render_entry(&record);
        assert!(out.contains("ip=9"), "{out}");
        assert!(out.contains("…[showing 3 of 4]"), "{out}");
        assert!(!out.contains("|d"), "the fourth sample is cut: {out}");
        assert!(out.contains(&"x".repeat(80)), "{out}");
        assert!(!out.contains(&"x".repeat(81)), "cut at 80 bytes: {out}");
        assert!(out.contains("previewed here: samples"), "{out}");
    }

    #[test]
    fn a_capped_count_is_never_shown_as_exact_and_report_sampling_is_its_own_fact() {
        let mut vars = BTreeMap::new();
        vars.insert(
            "name".to_string(),
            variation(
                64,
                Some(DistinctCountKind::LowerBound),
                vec!["a".into(), "b".into()],
                Some(false),
                true,
            ),
        );
        let record = Record {
            level: None,
            first: None,
            last: None,
            section: None,
            change: None,
            id: 4,
            count: 900,
            normalized: "t".into(),
            time_range: TimeRange::default(),
            variation: vars,
        };
        let out = render_entry(&record);
        assert!(out.contains("name>=64"), "{out}");
        assert!(!out.contains("name=64"), "{out}");
        assert!(
            out.contains("report kept 2") && out.contains("report-sampled: name"),
            "the report's own sampling must survive --overview N: {out}"
        );
        assert!(
            !out.contains("previewed here"),
            "nothing was cut here: {out}"
        );
        let line = render_line(&record);
        assert!(line.contains("  name>=64 values"), "{line}");
        assert!(!line.contains("name=64"), "{line}");
        assert!(
            !line.contains("report kept") && !line.contains("report-sampled"),
            "the ranked map states a lower bound and no report boilerplate: {line}"
        );
    }

    #[test]
    fn a_record_without_a_variation_map_says_so_instead_of_staying_silent() {
        let record = Record {
            level: None,
            first: None,
            last: None,
            section: None,
            change: None,
            id: 2,
            count: 1,
            normalized: "t".into(),
            time_range: TimeRange::default(),
            variation: BTreeMap::new(),
        };
        assert!(
            render_entry(&record)
                .lines()
                .next()
                .unwrap()
                .contains("variation: not recorded"),
            "an uncomputed rollup must not read as 'no variation'"
        );
    }

    #[test]
    fn an_unstated_count_kind_is_labelled_unstated_not_exact() {
        let mut vars = BTreeMap::new();
        vars.insert(
            "ip".to_string(),
            variation(5, None, vec!["a".into()], None, false),
        );
        let record = Record {
            level: None,
            first: None,
            last: None,
            section: None,
            change: None,
            id: 0,
            count: 5,
            normalized: "t".into(),
            time_range: TimeRange::default(),
            variation: vars,
        };
        let out = render_entry(&record);
        assert!(out.contains("ip~5 (kind unstated)"), "{out}");
        assert!(out.contains("report-sampled: ip"), "1 of 5 kept: {out}");
    }

    fn counted(samples: &[(&str, usize)]) -> Variation {
        let mut v = variation(
            samples.len(),
            Some(DistinctCountKind::Exact),
            samples.iter().map(|(s, _)| s.to_string()).collect(),
            Some(true),
            false,
        );
        v.sample_counts = samples.iter().map(|(_, n)| *n).collect();
        v
    }

    fn varies_record(entry: Variation) -> Record {
        let mut vars = BTreeMap::new();
        vars.insert("VARIES".to_string(), entry);
        Record {
            level: None,
            first: None,
            last: None,
            section: None,
            change: None,
            id: 0,
            count: 4,
            normalized: "failed to start <VARIES> on node <VARIES>".into(),
            time_range: TimeRange::default(),
            variation: vars,
        }
    }

    #[test]
    fn a_two_slot_group_prints_each_slot_separately_in_template_order() {
        let mut pooled = counted(&[
            ("\"cache\"", 2),
            ("\"db\"", 2),
            ("\"n1\"", 2),
            ("\"n2\"", 2),
        ]);
        pooled.slots = Some(vec![
            counted(&[("\"cache\"", 2), ("\"db\"", 2)]),
            counted(&[("\"n1\"", 2), ("\"n2\"", 2)]),
        ]);
        let record = varies_record(pooled);
        let slots = r#"variation: VARIES#1=2 ["cache"×2|"db"×2]  VARIES#2=2 ["n1"×2|"n2"×2]"#;
        let out = render_entry(&record);
        assert_eq!(out.lines().nth(2), Some(slots), "{out}");
        let line = render_line(&record);
        assert!(
            line.ends_with("  VARIES#1=\"cache\"×2|\"db\"×2  VARIES#2=\"n1\"×2|\"n2\"×2\n"),
            "{line}"
        );
    }

    #[test]
    fn a_slot_over_the_preview_is_cut_and_sampled_under_its_own_name() {
        let mut first = counted(&[("a", 5), ("b", 3), ("c", 2), ("d", 1)]);
        first.distinct_count = 9;
        first.samples_complete = Some(false);
        let mut pooled = counted(&[("a", 5)]);
        pooled.slots = Some(vec![first, counted(&[("x", 11)])]);
        let out = render_entry(&varies_record(pooled));
        assert!(
            out.contains(
                r"VARIES#1=9 [a×5|b×3|c×2] …[showing 3 of 4] …[report kept 4]  VARIES#2=1 [x×11]"
            ),
            "{out}"
        );
        assert!(out.contains("report-sampled: VARIES#1 —"), "{out}");
        assert!(out.contains("previewed here: samples"), "{out}");
    }

    #[test]
    fn a_slot_whose_values_each_occur_once_prints_no_counts() {
        let mut pooled = counted(&[("down", 1)]);
        pooled.slots = Some(vec![
            counted(&[("down", 1), ("up", 1)]),
            counted(&[("n1", 1), ("n2", 3)]),
        ]);
        let out = render_entry(&varies_record(pooled));
        assert_eq!(
            out.lines().nth(2),
            Some("variation: VARIES#1=2 [down|up]  VARIES#2=2 [n1×1|n2×3]"),
            "{out}"
        );
    }

    #[test]
    fn a_one_slot_group_lists_its_values_with_their_counts() {
        let record = varies_record(counted(&[("\"cache\"", 2), ("\"db\"", 2)]));
        assert_eq!(
            render_entry(&record),
            "[4x] id=0 - → -\nfailed to start <VARIES> on node <VARIES>\nvariation: VARIES=2 [\"cache\"×2|\"db\"×2]\n"
        );
    }

    #[test]
    fn counts_are_left_out_for_one_value_and_for_a_lower_bound() {
        let mut wide = counted(&[("a", 5), ("b", 3)]);
        wide.distinct_count = 64;
        wide.distinct_count_kind = Some(DistinctCountKind::LowerBound);
        let mut record = varies_record(counted(&[("tick", 4)]));
        record.variation.insert("IPV4".to_string(), wide);
        let out = render_entry(&record);
        assert!(
            out.contains("VARIES=1 [tick]"),
            "one value: its count is the group's: {out}"
        );
        assert!(
            out.contains("IPV4>=64 [a|b]"),
            "counts over a sample are no ranking: {out}"
        );
    }

    #[test]
    fn a_missing_timestamp_prints_a_dash() {
        let record = Record {
            level: None,
            first: None,
            last: None,
            section: None,
            change: None,
            id: 1,
            count: 2,
            normalized: "t".into(),
            time_range: TimeRange {
                first_line: Some("12:00".into()),
                last_line: None,
                ..TimeRange::default()
            },
            variation: BTreeMap::new(),
        };
        assert!(render_entry(&record).starts_with("[2x] id=1 12:00 → -  variation: not recorded"));
    }

    #[test]
    fn a_map_line_prints_the_earliest_and_latest_stamp_not_the_first_and_last_line() {
        let record: Record = serde_json::from_str(
            r#"{"type":"group","id":3,"count":3,"normalized":"t","time_range":{"first_seen":"09:59:00","last_seen":"10:00:05","first_line":"10:00:01","last_line":"09:59:00","bunched":{"pct":98,"from":"09:59","to":"10:00","members":2,"first_bucket":0,"last_bucket":0}},"variation":{}}"#,
        )
        .unwrap();
        let line = render_line(&record);
        assert!(
            line.starts_with("[3x] id=3 - L- 09:59:00 → 10:00:05 t"),
            "{line}"
        );
        assert!(!line.contains("% in "), "{line}");
    }

    #[test]
    fn the_map_prints_error_then_warn_then_the_rest_rarest_first() {
        let (_d, path) = leveled_corpus(&[
            (0, 1, Some("info"), 4),
            (1, 9, Some("warn"), 4),
            (2, 5, Some("error"), 4),
            (3, 2, None, 4),
            (4, 7, Some("fatal"), 4),
            (5, 3, Some("warn"), 4),
        ]);
        let out = rendered(&path, Entries::All, 1);
        let order: Vec<&str> = out
            .lines()
            .filter_map(|l| l.split_once(" L- t").map(|(_, rest)| rest))
            .map(|rest| rest.split(' ').next().unwrap())
            .collect();
        assert_eq!(order, ["2", "4", "1", "5", "0", "3"], "{out}");
        assert!(
            out.contains("## errors (2 events)\n[5x] id=2 error ")
                && out.contains("## warnings (2 events)\n[9x] id=1 warn "),
            "{out}"
        );
        assert!(
            out.contains("6 total, 6 selected, 6 printed, 0 omitted\n"),
            "{out}"
        );
        assert!(!out.contains("error/warn;"), "{out}");
    }

    #[test]
    fn a_map_line_holds_count_level_mark_lines_template_and_values_and_no_boilerplate() {
        let mut record = varies_record(counted(&[("\"cache\"", 3), ("\"db\"", 1)]));
        record.level = Some("warn".into());
        record.first = Some(FirstLine { line_no: 1234 });
        record.last = Some(FirstLine { line_no: 1300 });
        assert_eq!(
            render_line(&record),
            "[4x] id=0 warn L1234..L1300 failed to start <VARIES> on node <VARIES>  VARIES=\"cache\"×3|\"db\"×1\n"
        );
        record.level = None;
        record.first = None;
        record.last = None;
        record.variation.clear();
        assert_eq!(
            render_line(&record),
            "[4x] id=0 - L- failed to start <VARIES> on node <VARIES>\n"
        );
    }

    #[test]
    fn an_event_takes_the_first_section_it_matches() {
        use crate::briefing::Level;
        assert_eq!(
            Section::of(Some(Level::Fatal), 900, true, false),
            Section::Errors
        );
        assert_eq!(
            Section::of(Some(Level::Error), 1, false, true),
            Section::Errors
        );
        assert_eq!(
            Section::of(Some(Level::Warn), 5, true, false),
            Section::Warnings
        );
        assert_eq!(
            Section::of(Some(Level::Info), 5, true, false),
            Section::Changes
        );
        assert_eq!(Section::of(None, 1, false, true), Section::OneOff);
        assert_eq!(Section::of(None, 1, false, false), Section::Rare);
        assert_eq!(Section::of(None, RARE_MAX, false, false), Section::Rare);
        assert_eq!(
            Section::of(None, RARE_MAX + 1, false, false),
            Section::Frequent
        );
        assert_eq!(
            Section::of(Some(Level::Debug), 2, false, false),
            Section::Rare
        );
        let keys: Vec<&str> = Section::ALL.iter().map(|s| s.key()).collect();
        assert_eq!(
            keys,
            [
                "errors", "warnings", "changes", "rare", "frequent", "one-off"
            ]
        );
        assert!(
            Section::ALL
                .iter()
                .all(|s| Section::from_key(s.key()) == Some(*s))
        );
    }

    #[test]
    fn singletons_two_lines_apart_or_closer_make_a_run_and_four_make_one_off_runs() {
        let run = |lines: &[usize]| {
            let mut ids: Vec<usize> = one_off_runs(lines.iter().map(|&l| (0, l, l)).collect())
                .into_iter()
                .collect();
            ids.sort_unstable();
            ids
        };
        assert_eq!(run(&[10, 11, 13, 15]), [10, 11, 13, 15]);
        assert!(run(&[10, 11, 12]).is_empty(), "three are no run");
        assert!(
            run(&[10, 11, 12, 16]).is_empty(),
            "a gap of four breaks the run"
        );
        assert_eq!(run(&[1, 50, 51, 52, 53, 90]), [50, 51, 52, 53]);
        let two_sources = one_off_runs(vec![(0, 1, 1), (0, 2, 2), (1, 3, 3), (1, 4, 4)]);
        assert!(two_sources.is_empty(), "a run stays in one source");
    }

    fn head_item(
        count: usize,
        first: usize,
        level: Option<&str>,
        section: Section,
        change: Option<(u8, &str, &str)>,
        template: &str,
    ) -> HeadItem {
        HeadItem {
            count,
            first: Some(first),
            last: Some(first + count),
            level: level.map(str::to_string),
            template: template.to_string(),
            section,
            change: change.map(|(s, t, k)| (s, t.to_string(), k.to_string())),
        }
    }

    #[test]
    fn the_headline_names_the_log_its_dominant_events_its_errors_and_its_moments() {
        let brief = "\n--- lessence briefing: app.log (1,200 lines)\ntime:    10:00 → 12:00 (2h 0m)\nformat:  plain\n---\n";
        let items = [
            head_item(900, 1, None, Section::Frequent, None, "tick"),
            head_item(2, 50, Some("error"), Section::Errors, None, "disk gone"),
            head_item(30, 60, Some("warn"), Section::Warnings, None, "slow"),
            head_item(
                40,
                70,
                None,
                Section::Changes,
                Some((3, "10:15", "new")),
                "joined",
            ),
            head_item(
                8,
                80,
                None,
                Section::Changes,
                Some((3, "10:15", "burst")),
                "retry",
            ),
            head_item(
                9,
                90,
                None,
                Section::Changes,
                Some((1, "10:05", "stopped")),
                "poll",
            ),
        ];
        let counts = [1, 1, 3, 0, 1, 0];
        let out = headline(brief, &items, &counts, false);
        assert_eq!(
            out,
            "--- lessence: app.log 1,200 lines, 10:00 → 12:00 (2h 0m), 6 events (1 error, 1 warning)\n\
             dominant:\n  [900x] L1..L901 tick\n  [40x] L70..L110 joined\n  [30x] L60..L90 slow\n  [9x] L90..L99 poll\n  [8x] L80..L88 retry\n\
             errors:\n  [2x] error L50..L52 disk gone\n  [30x] warn L60..L90 slow\n\
             moments:\n  10:05: 1 event stopped, e.g. [9x] L90 poll\n  10:15: 2 events: 1 new, 1 burst, e.g. [40x] L70 joined\n\
             more: every event follows below, ranked: errors, warnings, changes over time, rare, frequent, one-off runs\n"
        );
        assert_eq!(
            brief_body(brief),
            "format:  plain\n---\n",
            "the headline states the title and the time"
        );
    }

    #[test]
    fn a_headline_item_drops_leading_boilerplate_and_keeps_the_message() {
        let cases = [
            (
                "<TIMESTAMP> <HOST> systemd[<PID>]: containerd.service: Scheduled restart job",
                false,
                "systemd: containerd.service: Scheduled restart job",
            ),
            (
                "<TIMESTAMP> <HOST> rke2[<PID>]: time=\"<TIMESTAMP>\" level=error msg=\"failed\"",
                true,
                "rke2: msg=\"failed\"",
            ),
            (
                "<TIMESTAMP> <HOST> rke2[<PID>]: time=\"<TIMESTAMP>\" level=error msg=\"failed\"",
                false,
                "rke2: level=error msg=\"failed\"",
            ),
            (
                "[pod/web-<SUFFIX>/nginx] <IP> - - [<TIMESTAMP>] \"GET / HTTP/1.1\" 200",
                false,
                "[web/nginx] \"GET / HTTP/1.1\" 200",
            ),
            (
                "<TIMESTAMP> kernel: <VARIES>: link up",
                false,
                "kernel: <VARIES>: link up",
            ),
            (
                "<NUMBER> packets dropped",
                false,
                "<NUMBER> packets dropped",
            ),
            ("<TIMESTAMP> <HOST>", false, "<TIMESTAMP> <HOST>"),
            (
                "plain words [<PID>]: later",
                false,
                "plain words [<PID>]: later",
            ),
        ];
        for (template, level_shown, want) in cases {
            assert_eq!(headline_text(template, level_shown), want, "{template}");
        }
        let full = "<TIMESTAMP> <HOST> systemd[<PID>]: x";
        let item = head_item(3, 1, None, Section::Frequent, None, full);
        assert_eq!(item.line(110, false, false), "[3x] L1 systemd: x");
        assert_eq!(item.template, full, "the map keeps the template as it is");
    }

    #[test]
    fn a_moment_shows_an_event_the_dominant_list_does_not() {
        let brief = "\n--- lessence briefing: app.log (9 lines)\n---\n";
        let mut items: Vec<HeadItem> = (0..5)
            .map(|i| {
                head_item(
                    1000 - i,
                    i + 1,
                    None,
                    Section::Changes,
                    Some((2, "10:10", "burst")),
                    &format!("loud {i}"),
                )
            })
            .collect();
        items.push(head_item(
            7,
            50,
            None,
            Section::Changes,
            Some((2, "10:10", "new")),
            "quiet but new",
        ));
        let out = headline(brief, &items, &[0, 0, 6, 0, 0, 0], false);
        assert!(
            out.contains("e.g. [7x] L50 quiet but new\n"),
            "the example is not one of the dominant lines: {out}"
        );
        items.truncate(5);
        let out = headline(brief, &items, &[0, 0, 5, 0, 0, 0], false);
        assert!(
            out.contains("e.g. [1000x] L1 loud 0\n"),
            "all dominant: the largest stays the example: {out}"
        );
    }

    #[test]
    fn a_headline_over_its_budget_clips_templates_to_eighty_before_dropping_items() {
        let brief = "\n--- lessence briefing: big.log (9 lines)\n---\n";
        let long = "w".repeat(400);
        let mut items: Vec<HeadItem> = (0..5)
            .map(|i| head_item(100 - i, i + 1, Some("error"), Section::Errors, None, &long))
            .collect();
        for slice in 0..4u8 {
            items.push(head_item(
                5,
                200 + usize::from(slice),
                None,
                Section::Changes,
                Some((slice, "t", "new")),
                &long,
            ));
        }
        let out = headline(brief, &items, &[5, 0, 4, 0, 0, 0], false);
        assert!(out.len() <= HEADLINE_BYTES, "{out}");
        let widths: Vec<usize> = out
            .lines()
            .filter(|l| l.ends_with('…'))
            .map(|l| l.rsplit(' ').next().unwrap().chars().count())
            .collect();
        assert_eq!(widths, vec![HEADLINE_TEMPLATE_TIGHT; 14], "{out}");
    }

    #[test]
    fn the_headline_keeps_six_moments_with_the_most_lines_in_time_order_and_fits_its_budget() {
        let brief = "\n--- lessence briefing: big.log (9 lines)\n---\n";
        let long = "w".repeat(400);
        let mut items = Vec::new();
        for slice in 0..10u8 {
            items.push(head_item(
                100 + usize::from(slice),
                usize::from(slice) * 1000,
                None,
                Section::Changes,
                Some((slice, "t", "new")),
                &long,
            ));
            items.push(head_item(5, 1, Some("error"), Section::Errors, None, &long));
        }
        let counts = [10, 0, 10, 0, 0, 0];
        let out = headline(brief, &items, &counts, false);
        assert!(out.len() <= HEADLINE_BYTES, "{} bytes: {out}", out.len());
        assert!(out.lines().all(|l| l.chars().count() < 200), "{out}");
        let moments: Vec<&str> = out
            .lines()
            .skip_while(|l| *l != "moments:")
            .skip(1)
            .take_while(|l| l.starts_with("  "))
            .filter_map(|l| {
                l.split_once(" L")
                    .map(|(_, rest)| rest.split(' ').next().unwrap())
            })
            .collect();
        assert!(
            !moments.is_empty() && moments.len() <= HEADLINE_MOMENTS,
            "{out}"
        );
        let lines: Vec<usize> = moments.iter().map(|m| m.parse().unwrap()).collect();
        assert!(lines.windows(2).all(|w| w[0] < w[1]), "time order: {out}");
        assert!(
            lines.iter().all(|&l| l >= 4000),
            "the moments with the most lines: {out}"
        );
        assert!(out.contains('…'), "templates are clipped: {out}");
    }

    #[test]
    fn the_ranked_map_prints_its_sections_in_order_under_counted_headings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.jsonl");
        let lines = [
            r#"{"type":"group","id":0,"count":1,"section":"one-off","first":{"line_no":1},"normalized":"boot a","variation":{}}"#,
            r#"{"type":"group","id":1,"count":40,"section":"frequent","first":{"line_no":2},"normalized":"tick","variation":{}}"#,
            r#"{"type":"group","id":2,"count":9,"section":"changes","change":{"kind":"stopped","at":"10:00","until":null},"first":{"line_no":3},"last":{"line_no":9},"normalized":"poll","variation":{}}"#,
            r#"{"type":"group","id":3,"count":2,"level":"warn","section":"warnings","first":{"line_no":4},"normalized":"slow","variation":{}}"#,
            r#"{"type":"group","id":4,"count":1,"level":"error","level_inferred":true,"section":"errors","first":{"line_no":5},"normalized":"error: gone","variation":{}}"#,
            r#"{"type":"group","id":5,"count":2,"section":"rare","first":{"line_no":6},"normalized":"odd","variation":{}}"#,
            r#"{"type":"group","id":6,"count":70,"section":"frequent","first":{"line_no":7},"normalized":"tock","variation":{}}"#,
            r#"{"type":"summary"}"#,
        ];
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let mut loc = locator(&path);
        loc.saved = false;
        let mut out = Vec::new();
        render(&mut out, &path, &loc, Entries::All, 0, None, None).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert_eq!(
            out,
            "sections: errors 1, warnings 1, changes over time 1, rare 1, frequent 2, one-off runs 1 — all 7 events follow, most useful first; if this output is cut, what is missing is the lower sections\n\
             ## errors (1 events)\n[1x] id=4 error L5 error: gone\n\
             ## warnings (1 events)\n[2x] id=3 warn L4 slow\n\
             ## changes over time (1 events)\n[9x] id=2 - L3..L9 [stopped after 10:00] poll\n\
             ## rare (1 events)\n[2x] id=5 - L6 odd\n\
             ## frequent (2 events)\n[70x] id=6 - L7 tock\n[40x] id=1 - L2 tick\n\
             ## one-off runs (1 events)\n[1x] id=0 - L1 boot a\n"
        );
    }

    #[test]
    fn a_map_line_marks_errors_shows_its_timeline_and_its_change() {
        let record: Record = serde_json::from_str(
            r#"{"type":"group","id":3,"count":5,"level":"fatal","first":{"line_no":10},"last":{"line_no":90},"section":"errors","change":{"kind":"new","at":"10:40","until":null},"normalized":"disk   gone","time_range":{"first_line":"10:40:00","last_line":"11:00:00","timeline":"      ▁  █ █"},"variation":{}}"#,
        )
        .unwrap();
        assert_eq!(
            render_line(&record),
            "[5x] id=3 fatal L10..L90 10:40:00 → 11:00:00 |      ▁  █ █| [new from 10:40] disk gone\n"
        );
    }

    fn record_of(json: &str) -> Record {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn a_burst_names_its_lines_and_the_window_they_fall_in() {
        let record = record_of(
            r#"{"id":0,"count":43,"first":{"line_no":1},"last":{"line_no":43},"normalized":"post","change":{"kind":"burst","at":"07:30","until":"07:54","members":36,"slice":23,"moment":"05:02","moment_end":"07:56"},"variation":{}}"#,
        );
        assert_eq!(
            render_line(&record),
            "[43x] id=0 - L1..L43 [burst 36 of 43 lines in 07:30–07:54] post\n"
        );
        let item = HeadItem::of_record(&record, Section::Changes);
        let moment = moments(std::slice::from_ref(&item), &[]);
        assert_eq!(
            moment_line(&moment[0], 110),
            "  05:02–07:56: 1 event burst, e.g. [43x] L1 post",
            "a moment is its slice's window, never a point no line has"
        );
    }

    #[test]
    fn a_group_whose_stamps_read_on_two_clocks_prints_no_range() {
        let mixed = record_of(
            r#"{"id":1,"count":3,"first":{"line_no":1},"last":{"line_no":3},"normalized":"scan","time_range":{"first_seen":null,"last_seen":null,"first_line":"2026-08-28T13:19:32Z","last_line":"2026-08-28T14:00:00Z","mixed_clocks":true},"variation":{}}"#,
        );
        assert_eq!(render_line(&mixed), "[3x] id=1 - L1..L3 scan\n");
        let two_clocks = record_of(
            r#"{"id":2,"count":3,"first":{"line_no":1},"last":{"line_no":3},"normalized":"scan","time_range":{"first_seen":null,"last_seen":null,"first_line":"2026-08-28T13:19:32Z","last_line":"2026/08/27 04:14:13"},"variation":{}}"#,
        );
        assert_eq!(
            render_line(&two_clocks),
            "[3x] id=2 - L1..L3 scan\n",
            "a first and a last line on two clocks make no range"
        );
    }

    #[test]
    fn a_headline_pod_keeps_its_name_without_the_generated_suffix() {
        for (template, want) in [
            (
                "[pod/registry-<SUFFIX>/registry] up",
                "[registry/registry] up",
            ),
            ("[pod/db-<NUMBER>-<SUFFIX>/pg] up", "[db/pg] up"),
            ("[pod/<SUFFIX>/pg] up", "[<SUFFIX>/pg] up"),
            ("[pod/etcd/etcd] up", "[etcd/etcd] up"),
        ] {
            assert_eq!(headline_text(template, false), want, "{template}");
        }
    }

    #[test]
    fn a_slot_of_many_values_names_its_count_and_its_most_frequent_value() {
        let record = varies_record(counted(&[
            ("a", 9),
            ("b", 1),
            ("c", 1),
            ("d", 1),
            ("e", 1),
            ("f", 1),
            ("g", 1),
        ]));
        let line = render_line(&record);
        assert!(line.ends_with("  VARIES=7 values, most a×9\n"), "{line}");
    }

    #[test]
    fn a_map_line_keeps_the_whole_template_however_wide() {
        let wide = format!("{}<VARIES> denied", "a".repeat(3000));
        let mut record = varies_record(counted(&[("open", 1), ("connect", 1)]));
        record.normalized.clone_from(&wide);
        let line = render_line(&record);
        assert!(line.contains(&format!(" {wide}  VARIES=")), "{line}");
        assert_eq!(line.lines().count(), 1, "{line}");
    }

    #[test]
    fn a_path_with_shell_metacharacters_is_quoted_in_every_recipe() {
        let path = Path::new("/tmp/re port$(x)/it's/report.jsonl");
        let text = recipes(&locator(path));
        assert!(
            text.contains(r"'/tmp/re port$(x)/it'\''s/report.jsonl'"),
            "{text}"
        );
        assert_eq!(text.matches("jq").count(), 4, "four recipes: {text}");
        assert_eq!(text.matches(" -- ").count(), 4, "jq -- before the file");
    }

    #[test]
    fn an_unsaved_map_names_no_path_and_offers_no_recipe() {
        let (_d, path) = corpus(&[(0, 3), (1, 1)]);
        let mut loc = locator(&path);
        loc.saved = false;
        let mut out = Vec::new();
        render(
            &mut out,
            &path,
            &loc,
            Entries::All,
            DEFAULT_BYTES,
            None,
            None,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        let shown = path.display().to_string();
        assert!(!text.contains(&shown), "{text}");
        assert!(!text.contains("jq"), "{text}");
        assert!(
            !text.contains("report"),
            "a report that is not written is not mentioned: {text}"
        );
        assert!(
            text.lines().next().unwrap().starts_with("sections: "),
            "{text}"
        );
    }
}

#[cfg(test)]
mod budgeted_tests {
    use super::*;
    use crate::raw_lines::RawLines;

    #[test]
    fn a_long_raw_line_is_cut_at_a_count_of_characters_not_bytes() {
        let cut =
            |kept: &str, n: usize| format!("    L4| {kept}[… cut at 300 of {n} characters]\n");
        let a300 = "a".repeat(300);
        assert_eq!(raw_line_text(4, &a300), format!("    L4| {a300}\n"));
        assert_eq!(raw_line_text(4, &"a".repeat(301)), cut(&a300, 301));
        let wide = "é".repeat(300);
        assert_eq!(raw_line_text(4, &wide), format!("    L4| {wide}\n"));
        assert_eq!(raw_line_text(4, &"é".repeat(302)), cut(&wide, 302));
        assert_eq!(raw_line_text(4, &format!("{a300}é")), cut(&a300, 301));
        let mixed = format!("é{}", "a".repeat(299));
        assert_eq!(raw_line_text(4, &format!("{mixed}bc")), cut(&mixed, 302));
    }

    /// (id, count, level, first line, template) per event.
    type Ev<'a> = (usize, usize, &'a str, usize, &'a str);

    fn report(dir: &Path, events: &[Ev<'_>]) -> std::path::PathBuf {
        let path = dir.join("report.jsonl");
        let mut f = std::fs::File::create(&path).unwrap();
        for (id, count, level, first, template) in events {
            let level = if level.is_empty() {
                "null".to_string()
            } else {
                format!("\"{level}\"")
            };
            writeln!(
                f,
                r#"{{"type":"group","id":{id},"count":{count},"level":{level},"first":{{"line_no":{first}}},"normalized":"{template}","time_range":{{}},"variation":{{}}}}"#
            )
            .unwrap();
        }
        writeln!(f, r#"{{"type":"summary","complete":true}}"#).unwrap();
        path
    }

    fn raw(lines: &[String]) -> RawLines {
        let mut raw = RawLines::new(None);
        for line in lines {
            raw.push(line);
        }
        raw
    }

    fn run(path: &Path, raw: &RawLines, budget: usize) -> String {
        let size = std::fs::metadata(path).unwrap().len();
        let locator = Locator {
            path,
            saved: false,
            file: crate::report::Finished::Durable,
            input: InputState::Complete,
            run_id: "run-x",
            size_bytes: size,
        };
        let mut out = Vec::new();
        render_budgeted(
            &mut out,
            path,
            &locator,
            "",
            "",
            &KeyMapSection::default(),
            Some(raw),
            budget,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    }

    fn numbered(n: usize, width: usize) -> Vec<String> {
        (1..=n)
            .map(|i| format!("raw line {i} {}", "x".repeat(width)))
            .collect()
    }

    #[test]
    fn errors_and_warnings_then_rare_then_the_rest_each_quoted_with_the_lines_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = report(
            dir.path(),
            &[
                (1, 50, "info", 1, "frequent-event"),
                (2, 2, "info", 3, "rare-event"),
                (3, 10, "warn", 5, "warn-event"),
                (4, 9, "error", 7, "error-event"),
            ],
        );
        let raw = raw(&numbered(9, 4));
        let out = run(&path, &raw, DEFAULT_CHARS);
        let at = |needle: &str| {
            out.find(needle)
                .unwrap_or_else(|| panic!("{needle}: {out}"))
        };
        assert!(at("error-event") < at("warn-event"), "{out}");
        assert!(at("warn-event") < at("rare-event"), "{out}");
        assert!(at("rare-event") < at("frequent-event"), "{out}");
        let lines: Vec<&str> = out.lines().collect();
        let error = lines
            .iter()
            .position(|l| l.contains("error-event"))
            .unwrap();
        assert_eq!(
            &lines[error + 1..error + 4],
            &[
                "    L7| raw line 7 xxxx",
                "    L8| raw line 8 xxxx",
                "    L9| raw line 9 xxxx",
            ],
            "the first raw line, then the lines that exist after it: {out}"
        );
        let rare = lines.iter().position(|l| l.contains("rare-event")).unwrap();
        assert_eq!(lines[rare + 1], "    L3| raw line 3 xxxx", "{out}");
        assert_eq!(
            lines[rare + 4],
            "    L6| raw line 6 xxxx",
            "three lines after it: {out}"
        );
        let frequent = lines
            .iter()
            .position(|l| l.contains("frequent-event"))
            .unwrap();
        assert_eq!(
            frequent,
            lines.len() - 1,
            "the rest is quoted with no raw line: {out}"
        );
        assert!(
            !out.lines().any(|l| l.starts_with("not shown:")),
            "nothing is left out: {out}"
        );
    }

    #[test]
    fn a_raw_line_over_300_characters_is_cut_at_300_and_the_cut_is_marked() {
        let dir = tempfile::tempdir().unwrap();
        let path = report(dir.path(), &[(1, 1, "error", 1, "boom")]);
        let long = format!("é{}", "y".repeat(499));
        let raw = raw(&[long.clone(), "ok".to_string()]);
        let out = run(&path, &raw, DEFAULT_CHARS);
        let kept: String = long.chars().take(RAW_LINE_CHARS).collect();
        assert!(
            out.contains(&format!(
                "    L1| {kept}[… cut at 300 of 500 characters]\n    L2| ok\n"
            )),
            "{out}"
        );
        assert!(!out.contains(&"y".repeat(300)), "{out}");
    }

    #[test]
    fn context_goes_from_the_lowest_ranked_event_upward_before_any_event_goes() {
        let dir = tempfile::tempdir().unwrap();
        let path = report(
            dir.path(),
            &[
                (1, 4, "error", 1, "first-error"),
                (2, 4, "error", 5, "second-error"),
                (3, 4, "warn", 9, "a-warning"),
                (4, 1, "info", 13, "rare-one"),
                (5, 40, "info", 17, "frequent-one"),
            ],
        );
        let raw = raw(&numbered(20, 60));
        let full = run(&path, &raw, usize::MAX);
        let quoted = ["first-error", "second-error", "a-warning", "rare-one"];
        let mut saw_context_cut = false;
        let mut saw_event_cut = false;
        let full_lines: Vec<&str> = full.lines().collect();
        let header_len = full_lines
            .iter()
            .position(|l| l.starts_with("## "))
            .unwrap();
        let header: usize = full_lines[..header_len].iter().map(|l| chars(l) + 1).sum();
        let footer_max = chars(&not_shown_line(5, 53, 12));
        for budget in (0..=chars(&full)).rev() {
            if header + footer_max > budget {
                break;
            }
            let out = run(&path, &raw, budget);
            let lines: Vec<&str> = out.lines().collect();
            assert!(
                chars(&out) <= budget,
                "{budget}: {} chars\n{out}",
                chars(&out)
            );
            let shown: Vec<usize> = quoted
                .iter()
                .filter_map(|q| lines.iter().position(|l| l.contains(q)))
                .collect();
            let context: Vec<usize> = shown
                .iter()
                .map(|&at| {
                    lines[at + 2..]
                        .iter()
                        .take_while(|l| l.starts_with("    L"))
                        .count()
                })
                .collect();
            for (i, q) in quoted.iter().enumerate().take(shown.len()) {
                assert!(
                    lines[shown[i]].contains(q),
                    "events show as a prefix: {out}"
                );
                assert!(
                    lines[shown[i] + 1].starts_with("    L"),
                    "a shown event keeps its first raw line: {out}"
                );
            }
            let full_then_partial_then_none = context
                .windows(2)
                .all(|w| w[0] >= w[1] && (w[1] == 0 || w[0] == RAW_FOLLOWING));
            assert!(full_then_partial_then_none, "{budget}: {context:?}\n{out}");
            if shown.len() < quoted.len() {
                saw_event_cut = true;
                assert!(
                    context.iter().all(|&c| c == 0),
                    "an event goes only once every context line is gone: {out}"
                );
            } else if context.iter().sum::<usize>() < RAW_FOLLOWING * quoted.len() {
                saw_context_cut = true;
            }
            if out != full {
                let last = lines.last().unwrap();
                assert!(last.starts_with("not shown: "), "{out}");
                assert!(
                    last.ends_with("; --overview all prints the full map"),
                    "{out}"
                );
            }
        }
        assert!(saw_context_cut && saw_event_cut);
    }

    #[test]
    fn the_last_line_counts_the_events_and_log_lines_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let events: Vec<(usize, usize, &str, usize, String)> = (0..400)
            .map(|i| {
                (
                    i,
                    10 + i,
                    "info",
                    i + 1,
                    format!("frequent-{i:03} {}", "w".repeat(80)),
                )
            })
            .collect();
        let refs: Vec<Ev<'_>> = events
            .iter()
            .map(|(id, c, l, f, t)| (*id, *c, *l, *f, t.as_str()))
            .collect();
        let path = report(dir.path(), &refs);
        let raw = raw(&numbered(400, 10));
        let out = run(&path, &raw, DEFAULT_CHARS);
        assert!(chars(&out) <= DEFAULT_CHARS, "{}", chars(&out));
        let shown: Vec<usize> = out
            .lines()
            .filter_map(|l| {
                l.split_once("frequent-")
                    .map(|(_, r)| r[..3].parse().unwrap())
            })
            .collect();
        assert!(!shown.is_empty() && shown.len() < 400);
        let hidden_lines: usize = (0..400)
            .filter(|i| !shown.contains(i))
            .map(|i| 10 + i)
            .sum();
        assert_eq!(
            out.lines().last().unwrap(),
            format!(
                "not shown: {} events ({hidden_lines} log lines); --overview all prints the full map",
                400 - shown.len()
            )
        );
        let by_count: Vec<usize> = (0..400).rev().take(shown.len()).collect();
        assert_eq!(
            shown, by_count,
            "the rest shows in rank order, most lines first"
        );
    }
}
