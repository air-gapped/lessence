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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Entries {
    Count(usize),
    All,
}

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
    #[serde(default)]
    first_line: Option<String>,
    #[serde(default)]
    last_line: Option<String>,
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
    format!(
        "{} → {}",
        stamp(record.time_range.first_line.as_deref()),
        stamp(record.time_range.last_line.as_deref()),
    )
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
    write!(out, " {}  {}  ", span(record), record.normalized)?;
    match variation_text(record, &mut false) {
        Some(text) => out.extend_from_slice(text.as_bytes()),
        None => out.extend_from_slice(NOT_RECORDED.as_bytes()),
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

    if entries == Entries::All {
        let on_disk = std::fs::metadata(path)?.len();
        if on_disk != locator.size_bytes {
            bail!(
                "report is damaged: {on_disk} bytes on disk, {} written",
                locator.size_bytes
            );
        }
        return render_all(out, path, locator, brief, &tail, key_map);
    }

    let n = match entries {
        Entries::Count(n) => n,
        Entries::All => unreachable!(),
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

fn render_all(
    out: &mut impl Write,
    path: &Path,
    locator: &Locator<'_>,
    brief: &str,
    tail: &str,
    key_map: &KeyMapSection,
) -> Result<()> {
    let mut lines: Vec<u8> = Vec::new();
    let mut entries: Vec<(Entry, std::ops::Range<usize>)> = Vec::new();
    let total = scan(
        path,
        &key_map.hidden_groups,
        |bytes, id, count, offset, level| {
            let record = serde_json::from_slice::<Record>(bytes)
                .map_err(|e| anyhow::anyhow!("parse failed at byte offset {offset}: {e}"))?;
            let start = lines.len();
            write_line(&mut lines, &record)?;
            entries.push((
                Entry {
                    count,
                    id,
                    offset,
                    tier: tier(level),
                },
                start..lines.len(),
            ));
            Ok(())
        },
    )?;
    entries.sort_unstable_by(|a, b| severe_first(&a.0, &b.0));
    let head = locator.render(total, total, total, 0);
    out.write_all(with_map(brief, &map_line(locator, total, total, key_map.kinds)).as_bytes())?;
    out.write_all(head.as_bytes())?;
    out.write_all(key_map.text.as_bytes())?;
    for (_, range) in &entries {
        out.write_all(&lines[range.clone()])?;
    }
    out.write_all(head.as_bytes())?;
    out.write_all(tail.as_bytes())?;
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
        assert_eq!(lines[1], "--- lessence briefing: app.log (9 lines)");
        assert!(lines[2].starts_with("map: 3 events below, "), "{out}");
        assert!(
            lines[2].ends_with(&format!("report: {}", path.display())),
            "{out}"
        );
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
        for out in [
            with_key_map(&path, Entries::All, None),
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
    fn overview_all_prints_every_group_rarest_first_with_no_budget() {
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
            assert!(out.contains(&format!("id={i} ")), "group {i} missing");
        }
        let first = out.find("id=0 ").unwrap();
        let last = out.find("id=299 ").unwrap();
        assert!(first < last, "the rarer group first");
    }

    #[test]
    fn a_long_template_is_cut_on_a_boundary_and_the_cut_is_declared() {
        let record = Record {
            level: None,
            first: None,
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
            id: 4,
            count: 900,
            normalized: "t".into(),
            time_range: TimeRange::default(),
            variation: vars,
        };
        for (bounded, out) in [(true, render_entry(&record)), (false, render_line(&record))] {
            assert!(out.contains("name>=64"), "bounded={bounded}: {out}");
            assert!(!out.contains("name=64"), "bounded={bounded}: {out}");
            assert!(
                out.contains("report kept 2") && out.contains("report-sampled: name"),
                "bounded={bounded}: the report's own sampling must survive --overview all: {out}"
            );
            assert!(
                !out.contains("previewed here"),
                "bounded={bounded}: nothing was cut here: {out}"
            );
        }
    }

    #[test]
    fn a_record_without_a_variation_map_says_so_instead_of_staying_silent() {
        let record = Record {
            level: None,
            first: None,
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
        assert!(line.ends_with(&format!("  {slots}\n")), "{line}");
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
            id: 1,
            count: 2,
            normalized: "t".into(),
            time_range: TimeRange {
                first_line: Some("12:00".into()),
                last_line: None,
            },
            variation: BTreeMap::new(),
        };
        assert!(render_entry(&record).starts_with("[2x] id=1 12:00 → -  variation: not recorded"));
    }

    #[test]
    fn a_map_line_prints_the_stamps_of_the_first_and_last_line_not_the_earliest_and_latest() {
        let record: Record = serde_json::from_str(
            r#"{"type":"group","id":3,"count":3,"normalized":"t","time_range":{"first_seen":"09:59:00","last_seen":"10:00:05","first_line":"10:00:01","last_line":"09:59:00","bunched":{"pct":98,"from":"09:59","to":"10:00","members":2,"first_bucket":0,"last_bucket":0}},"variation":{}}"#,
        )
        .unwrap();
        let line = render_line(&record);
        assert!(
            line.starts_with("[3x] id=3 - L- 10:00:01 → 09:59:00  t  "),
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
            .filter_map(|l| l.split_once("x] id=").map(|(_, rest)| rest))
            .map(|rest| rest.split(' ').next().unwrap())
            .collect();
        assert_eq!(order, ["2", "4", "5", "1", "0", "3"], "{out}");
        assert!(
            out.contains("6 total, 6 selected, 6 printed, 0 omitted\n"),
            "{out}"
        );
        assert!(!out.contains("error/warn;"), "{out}");
    }

    #[test]
    fn a_map_line_holds_count_level_first_line_span_template_and_values() {
        let mut record = varies_record(counted(&[("\"cache\"", 3), ("\"db\"", 1)]));
        record.level = Some("warn".into());
        record.first = Some(FirstLine { line_no: 1234 });
        assert_eq!(
            render_line(&record),
            "[4x] id=0 warn L1234 - → -  failed to start <VARIES> on node <VARIES>  variation: VARIES=2 [\"cache\"×3|\"db\"×1]\n"
        );
        record.level = None;
        record.first = None;
        record.variation.clear();
        assert_eq!(
            render_line(&record),
            "[4x] id=0 - L- - → -  failed to start <VARIES> on node <VARIES>  variation: not recorded (not computed for this group, or none)\n"
        );
    }

    #[test]
    fn a_map_line_keeps_the_whole_template_however_wide() {
        let wide = format!("{}<VARIES> denied", "a".repeat(3000));
        let mut record = varies_record(counted(&[("open", 1), ("connect", 1)]));
        record.normalized.clone_from(&wide);
        let line = render_line(&record);
        assert!(line.contains(&format!("  {wide}  variation: ")), "{line}");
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
            text.lines()
                .next()
                .unwrap()
                .ends_with(&format!("report: {NOT_SAVED}")),
            "{text}"
        );
        assert!(
            text.contains(&format!("report: {NOT_SAVED}  input: complete  groups: ")),
            "{text}"
        );
    }
}
