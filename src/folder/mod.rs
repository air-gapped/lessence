use crate::run_metadata::{Count, InputCompleteness, InputFacts, RunMetadata};
use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Write};
use std::time::Duration;

use crate::config::{Config, OutputFormat};
use crate::ingest::IngestReport;
use crate::normalize::{Normalizer, ShownValues};
use crate::patterns::{LogLine, StatsBucket, Token};

pub fn apply_pii_masking(original: &str, tokens: &[Token]) -> String {
    Sanitizer::pii_alias().mask_line(original, tokens)
}

use crate::sanitize::{CREDENTIAL_ASSIGNMENT, JWT, PROVIDER_KEY, Sanitizer};

pub(crate) const MIN_CREDENTIAL_VALUE: usize = 6;

fn is_credential_value(text: &str, match_start: usize, value: &str) -> bool {
    let bare = value
        .strip_prefix(['"', '\''])
        .and_then(|v| v.strip_suffix(['"', '\'']))
        .unwrap_or(value);
    bare.len() >= MIN_CREDENTIAL_VALUE && !key_is_a_url_path_segment(text, match_start)
}

fn key_is_a_url_path_segment(text: &str, key_start: usize) -> bool {
    text[..key_start].ends_with('/')
}

pub(crate) fn credential_spans(text: &str) -> Vec<std::ops::Range<usize>> {
    let mut spans: Vec<std::ops::Range<usize>> = CREDENTIAL_ASSIGNMENT
        .captures_iter(text)
        .filter(|c| {
            let whole = c.get(0).expect("group 0 always present on a match");
            let value = c.get(2).expect("group 2 always present on a match");
            is_credential_value(text, whole.start(), value.as_str())
        })
        .filter_map(|c| c.get(2).map(|m| m.range()))
        .collect();
    for re in [&*JWT, &*PROVIDER_KEY] {
        spans.extend(re.find_iter(text).map(|m| m.range()));
    }
    spans
}

#[cfg(test)]
fn mask_credentials(text: &str) -> String {
    Sanitizer::pii_alias().mask_text(text)
}

/// The units of a line on its way into a group, read once for every group
/// it meets.
#[derive(Debug, Default)]
struct ArrivingUnits {
    spans: Option<Vec<(usize, usize)>>,
    key: UnitsKey,
}

#[derive(Debug, Default, Clone, Copy)]
enum UnitsKey {
    #[default]
    Unread,
    Quoted,
    Plain(u64),
}

impl UnitsKey {
    fn without_quotes(self) -> Option<u64> {
        match self {
            UnitsKey::Plain(key) => Some(key),
            UnitsKey::Unread | UnitsKey::Quoted => None,
        }
    }
}

impl ArrivingUnits {
    /// Whether the line, its units read, holds no quote and reads other unit
    /// texts than `template`: with no quoted value for a slot to take, it
    /// joins through slots only where every unit reads the same.
    fn read_other_units_than(&mut self, line: &LogLine, template: &Template) -> bool {
        self.read_key(line);
        self.reads_other_units_than(template)
    }

    fn reads_other_units_than(&self, template: &Template) -> bool {
        self.key
            .without_quotes()
            .is_some_and(|key| key != template.units_key())
    }

    fn read_key(&mut self, line: &LogLine) {
        if let (UnitsKey::Unread, Some(spans)) = (self.key, &self.spans) {
            self.key = if line.normalized().contains('"') {
                UnitsKey::Quoted
            } else {
                UnitsKey::Plain(unit_texts_key(line.normalized(), spans))
            };
        }
    }

    fn read(line: &LogLine) -> Self {
        let mut units = Self {
            spans: Some(unit_spans(line.normalized())),
            key: UnitsKey::Unread,
        };
        units.read_key(line);
        units
    }

    fn spans(&self) -> &[(usize, usize)] {
        self.spans.as_deref().unwrap_or_default()
    }

    fn units_key_without_quotes(&mut self, line: &LogLine) -> Option<u64> {
        if line.normalized().contains('"') {
            return None;
        }
        self.spans
            .get_or_insert_with(|| unit_spans(line.normalized()));
        self.read_key(line);
        self.key.without_quotes()
    }
}

#[derive(Debug)]
struct PatternGroup {
    lines: Vec<LogLine>,
    template: Template,
    position: usize,
    first_line_no: usize,
    last_line_no: usize,
    /// Ingestion position of the newest member, comparable across sources.
    last_position: usize,
    first_source_id: SourceId,
    last_source_id: SourceId,
    nearest: Option<Nearest>,
    members: Membership,
    timeline: timeline::Timeline,
    /// The source streams (kubectl prefixes) its lines come from.
    sources: timeline::Sources,
    /// Founded by a line an earlier group fit but could not show truly.
    /// Such a group takes exact copies of its founder and lines that differ
    /// from it only in bare numbers (`differs_only_in_numbers`): any other
    /// line it took would be a join the line's first fitting group never made.
    refugee: bool,
    word_family: bool,
    founder_units: std::sync::OnceLock<ArrivingUnits>,
    level: Option<crate::briefing::Level>,
    /// Every member that carries the group's level got it by inference
    /// from the shape of its message.
    level_inferred: bool,
}

#[derive(Debug)]
struct TypeValues {
    values: Accumulator,
    capped: bool,
}

type PerType = BTreeMap<&'static str, TypeValues>;

#[derive(Debug, Default)]
struct VariesCounts {
    counts: HashMap<String, usize>,
    capped: bool,
    /// The held values by rank, the first to give way on top; filled once
    /// the cap is reached.
    by_rank: std::collections::BinaryHeap<(u64, String)>,
}

type SlotCounts = Vec<VariesCounts>;

fn slot_mut(slots: &mut SlotCounts, i: usize) -> &mut VariesCounts {
    if slots.len() <= i {
        slots.resize_with(i + 1, VariesCounts::default);
    }
    &mut slots[i]
}

impl VariesCounts {
    fn rank(value: &str) -> u64 {
        fnv1a(value.as_bytes())
    }

    fn add(&mut self, value: &str, n: usize, cap: usize) {
        if let Some(count) = self.counts.get_mut(value) {
            *count += n;
            return;
        }
        if self.counts.len() < cap {
            self.counts.insert(value.to_string(), n);
            return;
        }
        self.capped = true;
        if self.by_rank.is_empty() {
            let held = self.counts.keys();
            self.by_rank = held.map(|v| (Self::rank(v), v.clone())).collect();
        }
        let Some((rank, held)) = self.by_rank.peek() else {
            return;
        };
        if (Self::rank(value), value) >= (*rank, held.as_str()) {
            return;
        }
        let (_, out) = self.by_rank.pop().expect("just peeked");
        self.counts.remove(&out);
        self.counts.insert(value.to_string(), n);
        self.by_rank.push((Self::rank(value), value.to_string()));
    }
}

fn first_diff(line: &LogLine, rep: &LogLine) -> Option<FirstDiff> {
    let (ours, theirs) = first_diff_ranges(line.normalized(), rep.normalized())?;
    Some(FirstDiff {
        at: ours.start,
        ours: line.normalized()[ours].to_string(),
        theirs: rep.normalized()[theirs].to_string(),
    })
}

fn first_diff_ranges(
    line: &str,
    rep: &str,
) -> Option<(std::ops::Range<usize>, std::ops::Range<usize>)> {
    let span = |text: &str, word: &str| {
        let at = word.as_ptr() as usize - text.as_ptr() as usize;
        at..at + word.len()
    };
    let ours = line.split_whitespace();
    let theirs = rep.split_whitespace();
    for (a, b) in ours.zip(theirs) {
        if a != b {
            return Some((span(line, a), span(rep, b)));
        }
    }
    let ours: Vec<&str> = line.split_whitespace().collect();
    let theirs: Vec<&str> = rep.split_whitespace().collect();
    match ours.len().cmp(&theirs.len()) {
        std::cmp::Ordering::Greater => Some((span(line, ours[theirs.len()]), rep.len()..rep.len())),
        std::cmp::Ordering::Less => Some((line.len()..line.len(), span(rep, theirs[ours.len()]))),
        std::cmp::Ordering::Equal => None,
    }
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct Nearest {
    pub group_line_no: usize,
    pub score: f64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub anchor_mismatch: bool,
    /// The base rules admitted the line, but joining would have made a slot
    /// stand for more than one value, so the line founded its own group.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub slot_refused: bool,
    /// The line says another word than the group's founder
    /// (`same_event_words`), and the word count across the log kept them
    /// apart: the line is another event, not a near miss (lessence-c1p4).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub word_split: bool,
    pub first_diff: Option<FirstDiff>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct FirstDiff {
    pub ours: String,
    pub theirs: String,
    pub at: usize,
}

impl PatternGroup {
    #[cfg(test)]
    fn new(line: LogLine, position: usize) -> Self {
        Self::new_at(
            line,
            position,
            LineLocation::new(SourceId::STDIN, position),
            Recording::Counting,
        )
    }

    fn new_at(
        line: LogLine,
        position: usize,
        location: LineLocation,
        recording: Recording,
    ) -> Self {
        Self {
            template: Template::new(line.normalized()),
            level: line.level,
            level_inferred: line.level_inferred,
            lines: vec![line],
            position,
            first_line_no: location.line_no,
            last_line_no: location.line_no,
            last_position: position,
            first_source_id: location.source_id,
            last_source_id: location.source_id,
            nearest: None,
            members: Membership::founded(recording, location.line_no),
            timeline: timeline::Timeline::default(),
            sources: timeline::Sources::default(),
            refugee: false,
            word_family: false,
            founder_units: std::sync::OnceLock::new(),
        }
    }

    #[cfg(test)]
    fn add_line(&mut self, line: LogLine, line_no: usize) {
        let edits = self
            .edits_for(&line, &mut None, &mut None)
            .unwrap_or_default();
        self.add_line_at(
            line,
            LineLocation::new(SourceId::STDIN, line_no),
            line_no,
            &edits,
        );
    }

    fn edits_for<'l>(
        &self,
        line: &'l LogLine,
        line_units: &mut Option<Vec<(usize, usize)>>,
        line_objects: &mut Option<Members<'l>>,
    ) -> Result<Vec<Edit>, Refused> {
        if line.hash == self.first().hash {
            return Ok(Vec::new());
        }
        self.template.edits_for(
            self.first().normalized(),
            line.normalized(),
            line_units,
            line_objects,
        )
    }

    fn add_line_at(
        &mut self,
        mut line: LogLine,
        location: LineLocation,
        position: usize,
        edits: &[Edit],
    ) {
        self.template.apply(edits);
        self.assert_claim_holds(line.normalized());
        self.merge_level(line.level, line.level_inferred);
        line.discard_comparison_caches();
        self.lines.push(line);
        self.last_line_no = location.line_no;
        self.last_position = position;
        self.last_source_id = location.source_id;
        self.members.add(location.line_no);
        self.assert_members_held();
    }

    /// Takes another member's level: the most severe wins, and it counts as
    /// inferred only while every member that carries it inferred it.
    fn merge_level(&mut self, level: Option<crate::briefing::Level>, inferred: bool) {
        let Some(level) = level else {
            return;
        };
        match self.level {
            Some(mine) if mine == level => self.level_inferred &= inferred,
            _ if crate::briefing::Level::most_severe(self.level, Some(level)) == Some(level) => {
                self.level = Some(level);
                self.level_inferred = inferred;
            }
            _ => {}
        }
    }

    fn is_error_or_warn(&self) -> bool {
        self.level
            .is_some_and(crate::briefing::Level::is_error_or_warn)
    }

    fn assert_members_held(&self) {
        debug_assert_eq!(self.lines.len(), self.count(), "a group holds every member");
    }

    fn absorb(&mut self, mut other: PatternGroup) {
        debug_assert_eq!(self.template.text(), other.template.text());
        self.merge_level(other.level, other.level_inferred);
        self.timeline.absorb(std::mem::take(&mut other.timeline));
        self.sources.absorb(std::mem::take(&mut other.sources));
        let other_is_later = other.last_position > self.last_position;
        let at = self.members.absorb(other.members, other_is_later);
        if other_is_later {
            self.last_line_no = other.last_line_no;
            self.last_position = other.last_position;
            self.last_source_id = other.last_source_id;
            self.lines.append(&mut other.lines);
        } else {
            self.lines.splice(at..at, other.lines);
        }
        self.assert_members_held();
    }

    fn joins_through_slots(
        &self,
        line: &LogLine,
        arriving: &mut ArrivingUnits,
        threshold: u8,
    ) -> bool {
        let Some(units) = self.template.widened_units() else {
            return false;
        };
        if line.anchor != self.first().anchor
            || arriving.read_other_units_than(line, &self.template)
            || !first_difference_may_vary(self.template.text(), line.normalized())
        {
            return false;
        }
        arriving
            .spans
            .get_or_insert_with(|| unit_spans(line.normalized()));
        !arriving.read_other_units_than(line, &self.template)
            && joins_through_slots(
                self.template.text(),
                units,
                line.normalized(),
                arriving.spans.as_deref().expect("read just above"),
                threshold,
            )
    }

    fn founder_units(&self) -> &ArrivingUnits {
        self.founder_units
            .get_or_init(|| ArrivingUnits::read(self.first()))
    }

    fn takes_founder_of(&self, guest: &PatternGroup, threshold: u8) -> bool {
        let founder = guest.first();
        self.template.widened_units().is_some_and(|units| {
            founder.anchor == self.first().anchor
                && !guest.founder_units().reads_other_units_than(&self.template)
                && first_difference_may_vary(self.template.text(), founder.normalized())
                && joins_through_slots(
                    self.template.text(),
                    units,
                    founder.normalized(),
                    guest.founder_units().spans(),
                    threshold,
                )
        })
    }

    fn assert_claim_holds(&self, joined: &str) {
        debug_assert!(
            self.template.holds(joined),
            "the template does not hold for the line that joined:\n  template: {}\n  joined:   {joined}",
            self.template.text()
        );
        debug_assert!(
            self.template.holds(self.lines[0].normalized()),
            "the template no longer holds for the group's first line:\n  template: {}\n  first:    {}",
            self.template.text(),
            self.lines[0].normalized()
        );
    }

    pub(super) fn template(&self) -> &str {
        self.template.text()
    }

    fn should_collapse(&self, min_collapse: usize) -> bool {
        self.count() >= min_collapse
    }

    fn first(&self) -> &LogLine {
        &self.lines[0]
    }

    fn last(&self) -> &LogLine {
        &self.lines[self.lines.len() - 1]
    }

    fn count(&self) -> usize {
        self.members.count()
    }

    fn hidden_members(&self) -> usize {
        self.count() - 2
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceId(u32);

impl SourceId {
    const STDIN: Self = Self(u32::MAX);
}

#[derive(Clone, Copy, Debug)]
struct LineLocation {
    source_id: SourceId,
    line_no: usize,
}

impl LineLocation {
    fn new(source_id: SourceId, line_no: usize) -> Self {
        Self { source_id, line_no }
    }
}

pub struct PatternFolder {
    pub(super) sanitizer: Option<Sanitizer>,
    config: Config,
    normalizer: Normalizer,
    detection: LineDetection,
    list_members: bool,
    buffer: Vec<PatternGroup>,
    group_index: ahash::AHashMap<u64, usize>,
    candidates: candidates::Candidates,
    /// Refugee groups by `number_skeleton` of their founder, as founder
    /// hashes resolved through `group_index`, which stays in step with the
    /// buffer.
    refugee_twins: ahash::AHashMap<u64, Vec<u64>>,
    stats: FoldingStats,
    position_counter: usize,
    batch_buffer: Vec<(String, Option<LineLocation>)>,
    sources: Vec<String>,
    map_sources: crate::overview::MapSources,
    next_json_id: usize,
    input_facts: InputFacts,
    skipped_lines: usize,
    json_groups_emitted: usize,
    json_groups_total: Option<usize>,
    json_omitted_by_top: usize,
    json_omitted_by_summary_cap: usize,
    json_omitted_by_fit: usize,
    json_omitted_error_warn: usize,
    json_capped_entries: usize,
    json_uncomputed_variation_groups: usize,
    json_sampled_entries: usize,
    json_omitted_values_lower_bound: usize,
    rollup_computer: RollupComputer,
    distill_groups: Vec<DistillGroup>,
    pub(crate) skipped_absorption: bool,
    distill_word_lines: HashMap<usize, Vec<usize>>,
    key_map: Option<crate::keymap::KeyMap>,
    key_map_groups: ahash::AHashSet<usize>,
    /// Positions of the singletons in a run of singletons (`mark_one_off_runs`).
    one_off_positions: ahash::AHashSet<usize>,
    #[cfg(any(test, feature = "test-hooks"))]
    reports_members: bool,
}

enum LineDetection {
    Inline,
    GlobalPool,
    SizedPool(rayon::ThreadPool),
}

/// A line as reading it alone leaves it.
struct ReadLine {
    line: LogLine,
    marked: Vec<u64>,
}

const BATCH_LINES: usize = 10_000;

pub const TOP_SHOWS_EVERY_GROUP: usize = 0;

#[derive(Debug, Default)]
pub struct FoldingStats {
    pub total_lines: usize,
    pub continuation_lines_absorbed: usize,
    pub output_lines: usize,
    pub collapsed_groups: usize,
    pub lines_saved: usize,
    pub patterns_detected: usize,
    pub timestamps: usize,
    pub ips: usize,
    pub ports: usize,
    pub fqdns: usize,
    pub hashes: usize,
    pub uuids: usize,
    pub pids: usize,
    pub durations: usize,
    pub cpu_quantities: usize,
    pub http_status: usize,
    pub sizes: usize,
    pub numbers: usize,
    pub paths: usize,
    pub json: usize,
    pub quoted_strings: usize,
    pub names: usize,
    pub brackets: usize,
    pub key_values: usize,
    pub log_modules: usize,
    pub structured: usize,
    pub kubernetes: usize,
    pub emails: usize,
    pub macs: usize,

    pub format_json: usize,
    pub format_logfmt: usize,
    pub format_plain: usize,
    pub level_fatal: usize,
    pub level_error: usize,
    pub level_warn: usize,
    pub level_info: usize,
    pub level_debug: usize,
    pub level_trace: usize,
    pub level_lines_with_level: usize,
    pub span: crate::briefing::SpanBuilder,
    pub template_counts: crate::briefing::TemplateCounts,
    pub(crate) timeline_grid: Option<(crate::briefing::Clock, crate::briefing::Grid)>,
    /// The earliest and the latest stamp on the grid's clock.
    pub(crate) timeline_span: Option<(i64, i64)>,
    /// Each kubectl source stream's own span, when the log has such prefixes.
    pub(crate) sources: timeline::SourceSpans,
    pub(crate) cardinality: ahash::AHashMap<StatsBucket, crate::briefing::ExactThenHll>,
}

fn output_rows(text: &str) -> usize {
    text.split('\n').count()
}

impl FoldingStats {
    fn input_records(&self) -> usize {
        self.total_lines - self.continuation_lines_absorbed
    }

    fn compression_ratio(&self) -> f64 {
        if self.total_lines == 0 {
            0.0
        } else {
            self.lines_saved as f64 / self.total_lines as f64 * 100.0
        }
    }

    fn record_briefing_line(
        &mut self,
        tokens: &[Token],
        line: &str,
    ) -> Option<(crate::briefing::Level, bool)> {
        let format = crate::briefing::format_from_line(tokens, line);
        let detected = crate::briefing::line_level(tokens, line);
        let level = detected.map(|(level, _)| level);
        match format {
            crate::briefing::FormatClass::Json => self.format_json += 1,
            crate::briefing::FormatClass::Logfmt => self.format_logfmt += 1,
            crate::briefing::FormatClass::Plain => self.format_plain += 1,
        }
        if let Some(level) = level {
            self.level_lines_with_level += 1;
            match level {
                crate::briefing::Level::Fatal => self.level_fatal += 1,
                crate::briefing::Level::Error => self.level_error += 1,
                crate::briefing::Level::Warn => self.level_warn += 1,
                crate::briefing::Level::Info => self.level_info += 1,
                crate::briefing::Level::Debug => self.level_debug += 1,
                crate::briefing::Level::Trace => self.level_trace += 1,
            }
        }
        detected
    }

    fn record_span(&mut self, tokens: &[Token], line: &str) -> Option<crate::briefing::Reading> {
        self.span.record(own_timestamp_in(tokens, line)?)
    }

    fn token_classes(&self) -> [(&'static str, StatsBucket, usize); 23] {
        [
            ("timestamps", StatsBucket::Timestamps, self.timestamps),
            ("ips", StatsBucket::Ips, self.ips),
            ("ports", StatsBucket::Ports, self.ports),
            ("fqdns", StatsBucket::Fqdns, self.fqdns),
            ("hashes", StatsBucket::Hashes, self.hashes),
            ("uuids", StatsBucket::Uuids, self.uuids),
            ("pids", StatsBucket::Pids, self.pids),
            ("paths", StatsBucket::Paths, self.paths),
            ("json", StatsBucket::Json, self.json),
            ("durations", StatsBucket::Durations, self.durations),
            (
                "cpu_quantities",
                StatsBucket::CpuQuantities,
                self.cpu_quantities,
            ),
            ("sizes", StatsBucket::Sizes, self.sizes),
            ("numbers", StatsBucket::Numbers, self.numbers),
            (
                "quoted_strings",
                StatsBucket::QuotedStrings,
                self.quoted_strings,
            ),
            ("names", StatsBucket::Names, self.names),
            ("brackets", StatsBucket::Brackets, self.brackets),
            ("key_values", StatsBucket::KeyValues, self.key_values),
            ("log_modules", StatsBucket::LogModules, self.log_modules),
            ("structured", StatsBucket::Structured, self.structured),
            ("kubernetes", StatsBucket::Kubernetes, self.kubernetes),
            ("emails", StatsBucket::Emails, self.emails),
            ("macs", StatsBucket::Macs, self.macs),
            ("http_status", StatsBucket::HttpStatus, self.http_status),
        ]
    }

    fn cardinality_for(&self, bucket: StatsBucket) -> crate::briefing::Distinct {
        self.cardinality.get(&bucket).map_or(
            crate::briefing::Distinct::Exact(0),
            crate::briefing::ExactThenHll::distinct_count,
        )
    }
    fn bump(&mut self, bucket: StatsBucket) {
        match bucket {
            StatsBucket::Timestamps => self.timestamps += 1,
            StatsBucket::Ips => self.ips += 1,
            StatsBucket::Ports => self.ports += 1,
            StatsBucket::Fqdns => self.fqdns += 1,
            StatsBucket::Hashes => self.hashes += 1,
            StatsBucket::Uuids => self.uuids += 1,
            StatsBucket::Pids => self.pids += 1,
            StatsBucket::Durations => self.durations += 1,
            StatsBucket::CpuQuantities => self.cpu_quantities += 1,
            StatsBucket::HttpStatus => self.http_status += 1,
            StatsBucket::Sizes => self.sizes += 1,
            StatsBucket::Numbers => self.numbers += 1,
            StatsBucket::Paths => self.paths += 1,
            StatsBucket::Json => self.json += 1,
            StatsBucket::QuotedStrings => self.quoted_strings += 1,
            StatsBucket::Names => self.names += 1,
            StatsBucket::Brackets => self.brackets += 1,
            StatsBucket::KeyValues => self.key_values += 1,
            StatsBucket::LogModules => self.log_modules += 1,
            StatsBucket::Structured => self.structured += 1,
            StatsBucket::Kubernetes => self.kubernetes += 1,
            StatsBucket::Emails => self.emails += 1,
            StatsBucket::Macs => self.macs += 1,
        }
    }

    fn pattern_hits(&self) -> PatternHits {
        PatternHits {
            timestamps: self.timestamps,
            ips: self.ips,
            ports: self.ports,
            fqdns: self.fqdns,
            hashes: self.hashes,
            uuids: self.uuids,
            pids: self.pids,
            durations: self.durations,
            cpu_quantities: self.cpu_quantities,
            http_status: self.http_status,
            sizes: self.sizes,
            numbers: self.numbers,
            paths: self.paths,
            json: self.json,
            quoted_strings: self.quoted_strings,
            names: self.names,
            brackets: self.brackets,
            key_values: self.key_values,
            log_modules: self.log_modules,
            structured: self.structured,
            kubernetes: self.kubernetes,
            emails: self.emails,
            macs: self.macs,
        }
    }
}

#[derive(Serialize)]
struct StatsJson {
    input_lines: usize,
    output_lines: usize,
    compression_ratio: f64,
    collapsed_groups: usize,
    lines_saved: usize,
    patterns_detected: usize,
    elapsed_ms: u64,
    pattern_hits: PatternHits,
}

#[derive(Serialize)]
struct PatternHits {
    timestamps: usize,
    ips: usize,
    ports: usize,
    fqdns: usize,
    hashes: usize,
    uuids: usize,
    pids: usize,
    durations: usize,
    cpu_quantities: usize,
    http_status: usize,
    sizes: usize,
    numbers: usize,
    paths: usize,
    json: usize,
    quoted_strings: usize,
    names: usize,
    brackets: usize,
    key_values: usize,
    log_modules: usize,
    structured: usize,
    kubernetes: usize,
    emails: usize,
    macs: usize,
}

#[derive(Serialize)]
struct LineRef<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    source_label: Option<&'a str>,
    source: Option<&'a str>,
    line: &'a str,
    line_no: usize,
}

#[derive(Serialize)]
struct TimeRange<'a> {
    first_seen: Option<&'a str>,
    last_seen: Option<&'a str>,
    first_line: Option<&'a str>,
    last_line: Option<&'a str>,
    /// The members' stamps read on more than one clock: no first-to-last
    /// range holds for them.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    mixed_clocks: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    bucket_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    buckets: Option<Vec<u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bunched: Option<timeline::Bunched>,
    /// The group's lines over the log's span in 12 cells, as the text map
    /// draws them.
    #[serde(skip_serializing_if = "Option::is_none")]
    timeline: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename = "group")]
struct GroupRecord<'a> {
    id: usize,
    count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    level: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    level_inferred: Option<bool>,
    section: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    change: Option<timeline::Change>,
    token_types: std::collections::BTreeSet<&'static str>,
    normalized: &'a str,
    first: LineRef<'a>,
    last: LineRef<'a>,
    time_range: TimeRange<'a>,
    variation: MaskedRollup,
    #[serde(skip_serializing_if = "Option::is_none")]
    nearest: Option<&'a Nearest>,
    /// The 1-based line numbers of every input line the group holds, ascending,
    /// so a test reads membership instead of matching templates. Present only
    /// in a build with the `test-hooks` feature run with
    /// `LESSENCE_TEST_MEMBERS=1`; every other build and run prints the record
    /// as before. A record framed from continuation lines (`--frame-continuations`)
    /// is one member, numbered by the line it starts at; numbers count within
    /// the member's own input, so with several inputs they can repeat.
    #[cfg(feature = "test-hooks")]
    #[serde(skip_serializing_if = "Option::is_none")]
    members: Option<Vec<usize>>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename = "summary")]
struct SummaryRecord {
    #[serde(flatten)]
    stats: StatsJson,
    #[serde(flatten)]
    metadata: RunMetadata,
    completeness: Completeness,
    briefing: crate::briefing::Briefing,
}

#[derive(Serialize, Default)]
struct Completeness {
    complete: bool,
    input: InputCompleteness,
    groups: GroupCompleteness,
    variation_values: VariationCompleteness,
}

#[derive(Serialize, Default)]
struct GroupCompleteness {
    complete: bool,
    emitted: usize,
    total: Count,
    omitted_by_top: Count,
    omitted_by_summary_cap: Count,
    omitted_by_fit: Count,
    omitted_error_warn: Count,
    fragmented_by_retention_cap: usize,
}

#[derive(Serialize, Default)]
struct VariationCompleteness {
    complete: bool,
    capped_entries: usize,
    sampled_entries: usize,
    uncomputed_groups: usize,
    omitted_values: Count,
}

fn token_type_name(token: &Token) -> &'static str {
    token.facts().machine_name
}

const TIME_FIELD_KEYS: [&str; 7] = [
    "time",
    "ts",
    "timestamp",
    "@timestamp",
    "@t",
    "datetime",
    "asctime",
];

fn key_before_value(head: &str) -> Option<&str> {
    let head = head.strip_suffix('"').unwrap_or(head).trim_end();
    let head = head
        .strip_suffix(':')
        .or_else(|| head.strip_suffix('='))?
        .trim_end();
    let head = head.strip_suffix('"').unwrap_or(head);
    let start = head
        .char_indices()
        .rev()
        .find(|&(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '.' | '-')))
        .map_or(0, |(at, c)| at + c.len_utf8());
    Some(&head[start..]).filter(|key| !key.is_empty())
}

fn held_by_a_time_field(line: &str, stamp: &str) -> bool {
    line.match_indices(stamp).any(|(at, _)| {
        key_before_value(&line[..at])
            .is_some_and(|key| TIME_FIELD_KEYS.iter().any(|t| t.eq_ignore_ascii_case(key)))
    })
}

fn own_timestamp_in<'t>(tokens: &'t [Token], line: &str) -> Option<&'t str> {
    let mut stamps = tokens.iter().filter_map(|t| match t {
        Token::Timestamp(s) => Some(s.as_str()),
        _ => None,
    });
    let first = stamps.next()?;
    let Some(second) = stamps.next() else {
        return Some(first);
    };
    [first, second]
        .into_iter()
        .chain(stamps)
        .find(|stamp| held_by_a_time_field(line, stamp))
        .or(Some(first))
}

fn line_stamp(line: &LogLine) -> Option<&str> {
    own_timestamp_in(&line.tokens, &line.original)
}

#[derive(Clone, Copy)]
struct StampRange<'g> {
    earliest: &'g str,
    latest: &'g str,
}

fn group_range(group: &PatternGroup) -> Option<(i64, i64, crate::briefing::Clock)> {
    group
        .timeline
        .range()
        .filter(|&(earliest, latest, clock)| crate::briefing::comparable(earliest, latest, clock))
}

fn member_stamp_at<'g>(
    mut members: impl Iterator<Item = &'g LogLine>,
    seconds: i64,
    clock: crate::briefing::Clock,
) -> Option<&'g str> {
    members.find_map(|line| {
        let stamp = own_timestamp_in(&line.tokens, &line.original)?;
        crate::briefing::read_stamp(stamp)
            .filter(|r| r.seconds == seconds && r.clock == clock)
            .map(|_| stamp)
    })
}

fn group_stamp_range(group: &PatternGroup) -> Option<StampRange<'_>> {
    let (earliest_at, latest_at, clock) = group_range(group)?;
    Some(StampRange {
        earliest: member_stamp_at(group.lines.iter(), earliest_at, clock)?,
        latest: member_stamp_at(group.lines.iter().rev(), latest_at, clock)?,
    })
}

const ROLLUP_K: usize = 7;

pub const ROLLUP_DISTINCT_CAP: usize = 64;

pub const DISTILL_FORMS: usize = MAX_EVENT_WORDS + 1;

pub(crate) const DISTILL_CHEAP_LINE_BYTES: usize = 512;

pub(crate) struct DistillGroup {
    pub json_only: bool,
    pub template: String,
    pub token_types: Vec<&'static str>,
    pub all_types: Vec<&'static str>,
    pub anchor: u64,
    pub avg_bytes: usize,
    pub kept: Vec<usize>,
    pub extra_forms: Vec<usize>,
    pub count: usize,
    pub distinct_forms: usize,
}

const ROLLUP_TEXT_SAMPLE_THRESHOLD: usize = 3;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct VariationEntry {
    pub distinct_count: usize,
    pub samples: Vec<String>,
    pub capped: bool,
    pub counts: Option<Vec<usize>>,
    pub slots: Option<Vec<VariationEntry>>,
}

#[derive(Serialize)]
struct JsonVariationEntry<'a> {
    distinct_count: usize,
    distinct_count_kind: &'static str,
    samples: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    sample_counts: Option<&'a [usize]>,
    capped: bool,
    samples_complete: bool,
    omitted_sample_values: Count,
    #[serde(skip_serializing_if = "Option::is_none")]
    slots: Option<&'a [VariationEntry]>,
}

impl Serialize for VariationEntry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        JsonVariationEntry::from(self).serialize(serializer)
    }
}

impl<'a> From<&'a VariationEntry> for JsonVariationEntry<'a> {
    fn from(entry: &'a VariationEntry) -> Self {
        let omitted = entry.distinct_count.saturating_sub(entry.samples.len());
        Self {
            distinct_count: entry.distinct_count,
            distinct_count_kind: if entry.capped { "lower_bound" } else { "exact" },
            samples_complete: !entry.capped && omitted == 0,
            omitted_sample_values: if entry.capped {
                Count::lower_bound(omitted)
            } else {
                Count::exact(omitted)
            },
            samples: &entry.samples,
            capped: entry.capped,
            sample_counts: entry.counts.as_deref(),
            slots: entry.slots.as_deref(),
        }
    }
}

type GroupRollup = BTreeMap<&'static str, VariationEntry>;

fn is_sample_worthy(token: &Token) -> bool {
    token.facts().sample_worthy
}

#[cfg(test)]
fn token_value_string(token: &Token) -> String {
    token.value_string()
}

fn holds_marker(token: &Token) -> bool {
    token.any_text(|text| text.contains('\0'))
}

/// `hash_shown_value` of each token that holds a marker, in token order.
/// It scans the whole line, so it runs where lines are read in parallel.
fn marked_value_hashes(tokens: &[Token], original: &str) -> Vec<u64> {
    let shown = ShownValues::new(original);
    tokens
        .iter()
        .filter(|token| holds_marker(token))
        .map(|token| hash_shown_value(&shown, token))
        .collect()
}

/// `hash_token_value` of the value output shows (`ShownValues`).
fn hash_shown_value(shown: &ShownValues<'_>, token: &Token) -> u64 {
    if holds_marker(token) {
        fnv1a(shown.of(token).as_bytes())
    } else {
        hash_token_value(token)
    }
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h = FNV_OFFSET;
    fnv1a_fold(&mut h, bytes);
    h
}

fn fnv1a_fold(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h ^= u64::from(b);
        *h = h.wrapping_mul(FNV_PRIME);
    }
}

fn fnv1a_fold_decimal(h: &mut u64, n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        let mut rest = n;
        while rest > 0 {
            i -= 1;
            buf[i] = b'0' + (rest % 10) as u8;
            rest /= 10;
        }
    }
    fnv1a_fold(h, &buf[i..]);
}

fn hash_token_value(token: &Token) -> u64 {
    let mut h: u64 = FNV_OFFSET;
    match token {
        Token::Timestamp(s)
        | Token::IPv4(s)
        | Token::IPv6(s)
        | Token::Mac(s)
        | Token::Fqdn(s)
        | Token::SyslogHost(s)
        | Token::Uuid(s)
        | Token::Path(s)
        | Token::EmbeddedJson(s)
        | Token::Duration(s)
        | Token::CpuQuantity(s)
        | Token::Size(s)
        | Token::Number(s)
        | Token::QuotedString(s)
        | Token::Name(s)
        | Token::KubernetesNamespace(s)
        | Token::KubernetesName(s)
        | Token::VolumeName(s)
        | Token::PluginType(s)
        | Token::PodName(s)
        | Token::ThreadID(s)
        | Token::HttpStatusClass(s)
        | Token::Email(s) => fnv1a_fold(&mut h, s.as_bytes()),
        Token::Hash(_, s) => fnv1a_fold(&mut h, s.as_bytes()),
        Token::BracketContext(parts) => {
            for (i, part) in parts.iter().enumerate() {
                if i > 0 {
                    fnv1a_fold(&mut h, b",");
                }
                fnv1a_fold(&mut h, part.as_bytes());
            }
        }
        Token::Port(p) => fnv1a_fold_decimal(&mut h, u64::from(*p)),
        Token::HttpStatus(s) => fnv1a_fold_decimal(&mut h, u64::from(*s)),
        Token::Pid(p) => fnv1a_fold_decimal(&mut h, u64::from(*p)),
        Token::KeyValuePair { key, value, .. } => {
            fnv1a_fold(&mut h, key.as_bytes());
            fnv1a_fold(&mut h, b"=");
            fnv1a_fold(&mut h, value.as_bytes());
        }
        Token::LogWithModule { level, module } => {
            fnv1a_fold(&mut h, level.as_bytes());
            fnv1a_fold(&mut h, b":");
            fnv1a_fold(&mut h, module.as_bytes());
        }
        Token::StructuredMessage { component, level } => {
            fnv1a_fold(&mut h, component.as_bytes());
            fnv1a_fold(&mut h, b":");
            fnv1a_fold(&mut h, level.as_bytes());
        }
    }
    h
}

pub(super) const VARIES: &str = "VARIES";
pub(crate) const VARIES_MARK: &str = "<VARIES>";
const ABSENT: &str = "∅";

/// Whether a JSON object read on both lines at the same path holds a
/// different set of member keys on each: a record with a field the other
/// lacks is another event, whatever the values. An object whose shape the
/// text breaks is not read.
fn converged_rows(groups: &[&PatternGroup]) -> Vec<usize> {
    let mut by_claim: HashMap<(String, u64), usize> = HashMap::with_capacity(groups.len());
    let mut heads: Vec<&PatternGroup> = Vec::with_capacity(groups.len());
    let mut rows = Vec::with_capacity(groups.len());
    for &group in groups {
        let key = (group.template().to_string(), group.first().anchor);
        let joins = (!group.refugee)
            .then(|| by_claim.get(&key).copied())
            .flatten()
            .filter(|&at| {
                !object_members_differ(heads[at].first().normalized(), group.first().normalized())
                    && !quoted_words_differ(heads[at].first(), group.first())
            });
        if let Some(at) = joins {
            rows.push(at);
            continue;
        }
        if !group.refugee {
            by_claim.entry(key).or_insert(heads.len());
        }
        rows.push(heads.len());
        heads.push(group);
    }
    rows
}

fn object_members_differ(founder: &str, member: &str) -> bool {
    object_members_differ_from(founder, member, &mut None)
}

type Members<'a> = BTreeMap<String, ObjectMembers<'a>>;

/// `object_members_differ` with the member's objects read once per line
/// and kept in `theirs` for the next group it is compared with.
fn object_members_differ_from<'m>(
    founder: &str,
    member: &'m str,
    theirs: &mut Option<Members<'m>>,
) -> bool {
    if !member.contains('{') {
        return false;
    }
    let ours = object_members(founder);
    let theirs = theirs.get_or_insert_with(|| object_members(member));
    ours.iter().any(|(path, a)| {
        theirs.get(path).is_some_and(|b| {
            !a.unreadable && !b.unreadable && (a.keys != b.keys || a.elements != b.elements)
        })
    })
}

#[derive(Default)]
struct ObjectMembers<'a> {
    keys: std::collections::BTreeSet<&'a str>,
    elements: usize,
    unreadable: bool,
}

/// The members of each JSON object in `s`, wherever one starts, by the
/// path of keys leading to it (`/user/extra`; the outermost is ``). The
/// i-th object in an array is at `/[i]` and the array counts its objects in
/// `elements`; an array inside an array is at `/[]`, and containers at one
/// path pool. Text inside a quoted string is never read as
/// an object. A normalizer token such as `<ESCAPED_JSON>` may stand as a
/// key or a value. Where the text breaks the shape of an
/// object (a member that is not `"key":value` followed by `,` or the
/// closer, a closer that does not match, a string or object left open at
/// the end), every object open there is unreadable: its boundaries cannot
/// be trusted. Objects closed before it stay readable, and reading resumes.
fn object_members(s: &str) -> BTreeMap<String, ObjectMembers<'_>> {
    const STRUCTURE: &[u8] = b"{}[],:";
    let b = s.as_bytes();
    let mut walk = MemberWalk::default();
    let mut i = 0;
    while i < b.len() {
        let byte = b[i];
        if byte.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let mut end = i + 1;
        if byte == b'"' {
            while end < b.len() && b[end] != b'"' {
                end += if b[end] == b'\\' { 2 } else { 1 };
            }
            if end >= b.len() {
                break;
            }
            end += 1;
        } else if !STRUCTURE.contains(&byte) {
            while end < b.len()
                && !b[end].is_ascii_whitespace()
                && b[end] != b'"'
                && !STRUCTURE.contains(&b[end])
            {
                end += 1;
            }
        }
        let text = &s[i..end];
        let after = end
            + b[end..]
                .iter()
                .take_while(|c| c.is_ascii_whitespace())
                .count();
        let colon = !STRUCTURE.contains(&byte) && b.get(after) == Some(&b':');
        walk.step(byte, text, colon);
        i = if colon { after + 1 } else { end };
    }
    walk.break_shape();
    while !walk.frames.is_empty() {
        walk.close();
    }
    walk.found
}

#[derive(Clone, Copy, PartialEq)]
enum Expect {
    Key,
    Value,
    After,
    Lost,
}

struct Frame {
    object: bool,
    path: String,
    expect: Expect,
    objects: usize,
    unreadable: bool,
}

#[derive(Default)]
struct MemberWalk<'a> {
    found: BTreeMap<String, ObjectMembers<'a>>,
    frames: Vec<Frame>,
    last_key: &'a str,
}

impl<'a> MemberWalk<'a> {
    fn break_shape(&mut self) {
        for frame in &mut self.frames {
            frame.unreadable = true;
        }
        if let Some(top) = self.frames.last_mut() {
            top.expect = Expect::Lost;
        }
    }

    fn step(&mut self, byte: u8, text: &'a str, colon: bool) {
        let quoted = byte == b'"';
        let key = if quoted {
            &text[1..text.len() - 1]
        } else {
            text
        };
        let named = colon && (quoted || (key.starts_with('<') && key.ends_with('>')));
        if named {
            self.last_key = key;
        }
        let Some(top) = self.frames.last_mut() else {
            if byte == b'{' || byte == b'[' {
                self.open(byte);
            }
            return;
        };
        if !top.object {
            match byte {
                b'{' | b'[' => self.open(byte),
                b']' => self.close(),
                b'}' => self.break_shape(),
                _ => {}
            }
            return;
        }
        let expect = top.expect;
        let next = match (byte, expect) {
            (b'{' | b'[', Expect::Value) => Some(Expect::Value),
            (b'}', Expect::Key | Expect::After) => Some(expect),
            (b',', Expect::After) => Some(Expect::Key),
            (b'{' | b'[' | b'}' | b']' | b',' | b':', _) => None,
            (_, Expect::Key) if named => Some(Expect::Value),
            (_, Expect::Value | Expect::After) if !colon => Some(Expect::After),
            _ => None,
        };
        match next {
            Some(next) => top.expect = next,
            None => self.break_shape(),
        }
        match byte {
            b'{' | b'[' => self.open(byte),
            b'}' => self.close(),
            _ if next == Some(Expect::Value) => {
                if let Some(top) = self.frames.last() {
                    self.found
                        .entry(top.path.clone())
                        .or_default()
                        .keys
                        .insert(key);
                }
            }
            _ => {}
        }
    }

    fn open(&mut self, byte: u8) {
        let object = byte == b'{';
        let path = match self.frames.last_mut() {
            Some(parent) if parent.object => format!("{}/{}", parent.path, self.last_key),
            Some(parent) if object => {
                let at = parent.objects;
                parent.objects += 1;
                format!("{}/[{at}]", parent.path)
            }
            Some(parent) => format!("{}/[]", parent.path),
            None => String::new(),
        };
        self.frames.push(Frame {
            object,
            path,
            expect: if object { Expect::Key } else { Expect::After },
            objects: 0,
            unreadable: false,
        });
    }

    fn close(&mut self) {
        let Some(frame) = self.frames.pop() else {
            return;
        };
        let members = self.found.entry(frame.path).or_default();
        members.unreadable |= frame.unreadable;
        members.elements += frame.objects;
        if let Some(parent) = self.frames.last_mut()
            && parent.expect == Expect::Value
        {
            parent.expect = Expect::After;
        }
    }
}

struct VariesSlots<'t> {
    words: Vec<&'t str>,
    slots: Vec<(usize, usize, usize)>,
}

impl<'t> VariesSlots<'t> {
    fn new(template: &'t str, units: &[(usize, usize)]) -> Self {
        let words: Vec<&str> = units
            .iter()
            .map(|&(at, len)| &template[at..at + len])
            .collect();
        let slots = words
            .iter()
            .enumerate()
            .filter_map(|(i, w)| {
                w.find(VARIES_MARK)
                    .map(|k| (i, k, w.len() - k - VARIES_MARK.len()))
            })
            .collect();
        Self { words, slots }
    }
}

fn quoted_value(w: &str) -> Option<(&str, &str)> {
    let opened = w.trim_start_matches(['(', '[', '{']);
    let core = opened.trim_end_matches([')', ']', '}', ',', ';']);
    let inner = if core.len() >= 4 && core.starts_with("\\\"") && core.ends_with("\\\"") {
        &core[2..core.len() - 2]
    } else if core.len() >= 2 && core.starts_with('"') && core.ends_with('"') {
        &core[1..core.len() - 1]
    } else {
        return None;
    };
    if inner.contains('"') {
        return None;
    }
    let at = w.len() - opened.len();
    Some((&w[..at], &w[at + core.len()..]))
}

fn first_difference_may_vary(template: &str, line: &str) -> bool {
    let mut quotes = 0usize;
    let mut words = template.split_ascii_whitespace();
    for m in line.split_ascii_whitespace() {
        let Some(t) = words.next() else {
            return true;
        };
        if t != m {
            return t.contains('"') || t.contains(VARIES_MARK) || quotes % 2 == 1;
        }
        quotes += t.bytes().filter(|&b| b == b'"').count();
    }
    true
}

enum SlotReading {
    Same,
    QuotedValueInsideSlot,
    OtherQuotedValue,
}

fn read_through_slots(template_unit: &str, line_unit: &str) -> Option<SlotReading> {
    if template_unit == line_unit {
        return Some(SlotReading::Same);
    }
    let around = quoted_value(line_unit)?;
    match slot_affix(template_unit) {
        Some(kept) => (around == kept).then_some(SlotReading::QuotedValueInsideSlot),
        None => {
            (quoted_value(template_unit) == Some(around)).then_some(SlotReading::OtherQuotedValue)
        }
    }
}

fn joins_through_slots(
    template: &str,
    template_units: &[(usize, usize)],
    line: &str,
    line_units: &[(usize, usize)],
    threshold: u8,
) -> bool {
    if template_units.len() != line_units.len() || template_units.is_empty() {
        return false;
    }
    let mut diffs = 0usize;
    for (&(ta, tl), &(la, ll)) in template_units.iter().zip(line_units) {
        match read_through_slots(&template[ta..ta + tl], &line[la..la + ll]) {
            None => return false,
            Some(SlotReading::OtherQuotedValue) => diffs += 1,
            Some(SlotReading::Same | SlotReading::QuotedValueInsideSlot) => {}
        }
    }
    let n = template_units.len();
    let agree = (n - diffs) as f64 / n as f64 * 100.0;
    agree >= f64::from(threshold)
}

/// Whether two lines read the same but for number-shaped tokens: a run of
/// ASCII digits, or `<NUMBER>`, with no letter, digit, `.`, `_` or `-`
/// glued to either side (`v1`, `1.2`, `sda1` are words, not numbers). A
/// word that differs, however short, makes them differ.
fn differs_only_in_numbers(ours: &str, theirs: &str) -> bool {
    let (mut ours, mut theirs) = (ours.as_bytes(), theirs.as_bytes());
    let (mut before_ours, mut before_theirs) = (None, None);
    loop {
        let (Some(&our_byte), Some(&their_byte)) = (ours.first(), theirs.first()) else {
            return ours.is_empty() && theirs.is_empty();
        };
        let (our_len, their_len) = match (
            number_len(before_ours, ours),
            number_len(before_theirs, theirs),
        ) {
            (Some(our_len), Some(their_len)) => (our_len.max(1), their_len.max(1)),
            _ if our_byte == their_byte => (1, 1),
            _ => return false,
        };
        let (our_taken, our_rest) = ours.split_at(our_len);
        let (their_taken, their_rest) = theirs.split_at(their_len);
        (before_ours, before_theirs) = (our_taken.last().copied(), their_taken.last().copied());
        (ours, theirs) = (our_rest, their_rest);
    }
}

/// The length of the number-shaped token that `rest` opens with, if it
/// opens with one, `before` being the byte ahead of it
/// (`differs_only_in_numbers`).
fn number_len(before: Option<u8>, rest: &[u8]) -> Option<usize> {
    const MARK: &[u8] = b"<NUMBER>";
    fn glued(c: u8) -> bool {
        c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')
    }
    if before.is_some_and(glued) {
        return None;
    }
    let len = if rest.starts_with(MARK) {
        MARK.len()
    } else {
        rest.iter().take_while(|c| c.is_ascii_digit()).count()
    };
    (len > 0 && rest.get(len).is_none_or(|&c| !glued(c))).then_some(len)
}

/// A hash of the line with every number-shaped token read as one mark:
/// lines that `differs_only_in_numbers` reads as twins share it.
fn number_skeleton(line: &str) -> u64 {
    let mut rest = line.as_bytes();
    let mut before = None;
    let mut hash = FNV_OFFSET;
    while let Some(plain_len) = rest.iter().position(|&c| c.is_ascii_digit() || c == b'<') {
        let (plain, from) = rest.split_at(plain_len);
        let number = number_len(plain.last().copied().or(before), from);
        let (taken, after) = from.split_at(number.unwrap_or(1).max(1));
        fnv1a_fold(&mut hash, plain);
        fnv1a_fold(&mut hash, if number.is_some() { &[0] } else { taken });
        before = taken.last().copied();
        rest = after;
    }
    fnv1a_fold(&mut hash, rest);
    hash
}

/// Whether every edit opens a slot over exactly one number-shaped token of
/// the template (or keeps a slot already there): a twin join may never
/// widen a slot over the text beside the number.
fn edits_vary_only_numbers(template: &str, edits: &[Edit]) -> bool {
    let bytes = template.as_bytes();
    edits.iter().all(|edit| match *edit {
        Edit::Vary { at, len } => {
            template.get(at..at + len) == Some(VARIES_MARK)
                || number_len(bytes[..at].last().copied(), &bytes[at..]) == Some(len)
        }
        _ => false,
    })
}

/// The host's template widened, one edit at a time, to hold every distinct
/// member of `guest`; None when one of them cannot be held truly.
fn widened_to_take(host: &PatternGroup, guest: &PatternGroup) -> Option<String> {
    widened_over(host.template.text(), host.first().normalized(), guest)
}

/// `template` widened, one edit at a time, to hold every distinct member of
/// `guest` against the host's founder; None when one cannot be held truly.
fn widened_over(template: &str, founder: &str, guest: &PatternGroup) -> Option<String> {
    let mut template = Template::new(template);
    let mut seen: HashSet<u64> = HashSet::with_capacity(guest.lines.len());
    for line in &guest.lines {
        if seen.insert(line.hash) {
            template.admit(founder, line.normalized()).ok()?;
        }
    }
    Some(template.into_text())
}

fn render_compact_marker(
    count: usize,
    rollup: &GroupRollup,
    first_ts: Option<&str>,
    last_ts: Option<&str>,
    inline_threshold: usize,
) -> String {
    let mut out = format!("[+{count} similar");

    if let (Some(a), Some(b)) = (first_ts, last_ts) {
        out.push_str(" | ");
        out.push_str(a);
        out.push_str(" → ");
        out.push_str(b);
    }

    let worthy: Vec<(&&'static str, &VariationEntry)> = rollup
        .iter()
        .filter(|(_, entry)| !entry.samples.is_empty() || entry.distinct_count <= inline_threshold)
        .filter(|(_, entry)| entry.distinct_count > 0)
        .collect();

    if !worthy.is_empty() {
        const SAMPLE_MAX_LEN: usize = 50;
        fn truncate_sample(s: &str) -> String {
            if s.len() <= SAMPLE_MAX_LEN {
                s.to_string()
            } else {
                let mut out = s.chars().take(SAMPLE_MAX_LEN - 1).collect::<String>();
                out.push('…');
                out
            }
        }

        fn push_entry(
            out: &mut String,
            name: &str,
            entry: &VariationEntry,
            inline_threshold: usize,
            counted: bool,
        ) {
            out.push_str(name);
            out.push('×');
            out.push_str(&entry.distinct_count.to_string());
            if entry.capped {
                out.push('+');
            }
            if let Some(counts) = entry.counts.as_ref().filter(|_| counted) {
                out.push_str(" {");
                let picked = most_frequent_and_rarest(entry.samples.len(), ROLLUP_K);
                let shown: Vec<String> = picked
                    .iter()
                    .map(|&i| format!("{}×{}", truncate_sample(&entry.samples[i]), counts[i]))
                    .collect();
                out.push_str(&shown.join(", "));
                if entry.distinct_count > picked.len() {
                    out.push_str(", …");
                }
                out.push('}');
            } else if entry.distinct_count <= inline_threshold
                && !entry.capped
                && !entry.samples.is_empty()
            {
                out.push_str(" {");
                let mut sorted: Vec<&String> = entry.samples.iter().collect();
                sorted.sort_unstable();
                let truncated: Vec<String> =
                    sorted.into_iter().map(|s| truncate_sample(s)).collect();
                out.push_str(&truncated.join(", "));
                out.push('}');
            }
        }

        out.push_str(" | ");
        let mut first = true;
        for (name, entry) in &worthy {
            if !first {
                out.push_str(", ");
            }
            first = false;
            let counted = **name == VARIES;
            let name = name.to_lowercase();
            match &entry.slots {
                Some(slots) => {
                    for (i, slot) in slots.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        push_entry(&mut out, &name, slot, inline_threshold, counted);
                    }
                }
                None => push_entry(&mut out, &name, entry, inline_threshold, counted),
            }
        }
    }

    out.push(']');
    out
}

/// What a type's rollup keeps: a sample-worthy type counts every value, as
/// a `<VARIES>` slot does, so the report can name its most frequent values;
/// a count-only type keeps hashes up to the distinct cap.
#[derive(Debug)]
enum Accumulator {
    Values(VariesCounts),
    Hashes(HashSet<u64>),
}

fn insert_within_cap<T: Eq + std::hash::Hash>(set: &mut HashSet<T>, value: T, cap: usize) -> bool {
    if set.len() >= cap && !set.contains(&value) {
        return false;
    }
    set.insert(value);
    true
}

/// How many distinct values a counted slot holds before it stops admitting
/// new ones. Under it every value is counted on every line, so the distinct
/// count is exact and the most frequent values are the true ones; past it the
/// slot is `capped` and its counts cover a sample of the values only.
const ROLLUP_COUNT_CAP: usize = 1 << 14;

struct RollupComputer {
    k: usize,
    distinct_cap: usize,
    count_cap: usize,
}

impl RollupComputer {
    fn new(k: usize, distinct_cap: usize) -> Self {
        Self {
            k,
            distinct_cap,
            count_cap: ROLLUP_COUNT_CAP.max(distinct_cap),
        }
    }

    fn with_defaults() -> Self {
        Self::new(ROLLUP_K, ROLLUP_DISTINCT_CAP)
    }

    #[cfg(test)]
    fn with_count_cap(count_cap: usize) -> Self {
        Self {
            count_cap,
            ..Self::with_defaults()
        }
    }

    fn accumulate_tokens(&self, lines: &[LogLine], per_type: &mut PerType) {
        self.accumulate_weighted(lines, per_type, 1);
    }

    fn accumulate_weighted(&self, lines: &[LogLine], per_type: &mut PerType, weight: usize) {
        let capacity_hint = lines.len().min(self.distinct_cap);
        let mut seen = Vec::new();
        let mut seen_hashes = ahash::AHashSet::new();
        let hasher = ahash::RandomState::with_seeds(1, 2, 3, 4);

        for line in lines {
            seen.clear();
            seen_hashes.clear();
            let shown = ShownValues::new(&line.original);
            for token in &line.tokens {
                let name = token_type_name(token);
                let sample_worthy = is_sample_worthy(token);

                let TypeValues { values, capped } =
                    per_type.entry(name).or_insert_with(|| TypeValues {
                        values: if sample_worthy {
                            Accumulator::Values(VariesCounts::default())
                        } else {
                            Accumulator::Hashes(HashSet::with_capacity(capacity_hint))
                        },
                        capped: false,
                    });

                match values {
                    Accumulator::Values(counts) => {
                        let value = shown.of(token);
                        if line.tokens.len() == 1 {
                            counts.add(&value, weight, self.count_cap);
                        } else if line.tokens.len() > 32 {
                            if seen_hashes.insert(hasher.hash_one((name, &value))) {
                                counts.add(&value, weight, self.count_cap);
                            }
                        } else if !seen.iter().any(|(kind, v)| *kind == name && *v == value) {
                            counts.add(&value, weight, self.count_cap);
                            seen.push((name, value));
                        }
                    }
                    Accumulator::Hashes(_) if *capped => {}
                    Accumulator::Hashes(s) => {
                        *capped = !insert_within_cap(
                            s,
                            hash_shown_value(&shown, token),
                            self.distinct_cap,
                        );
                    }
                }
            }
        }
    }

    fn accumulate_varies(&self, lines: &[LogLine], template: &str, varies: &mut SlotCounts) {
        self.accumulate_varies_counted(
            lines.iter().map(|line| (line.normalized(), 1)),
            template,
            varies,
        );
    }

    fn accumulate_varies_counted<S: AsRef<str>>(
        &self,
        lines: impl Iterator<Item = (S, usize)>,
        template: &str,
        varies: &mut SlotCounts,
    ) {
        if !template.contains(VARIES_MARK) {
            return;
        }
        let template = VariesSlots::new(template, &unit_spans(template));
        if template.slots.is_empty() {
            return;
        }
        for (normalized, count) in lines {
            let normalized = normalized.as_ref();
            let units = unit_spans(normalized);
            self.accumulate_member_varies(&template, normalized, &units, count, varies);
        }
    }

    fn accumulate_member_varies(
        &self,
        template: &VariesSlots<'_>,
        normalized: &str,
        units: &[(usize, usize)],
        count: usize,
        varies: &mut SlotCounts,
    ) {
        read_slot_values(
            &template.words,
            &template.slots,
            normalized,
            units,
            |s, value| slot_mut(varies, s).add(value.unwrap_or(ABSENT), count, self.count_cap),
        );
    }

    fn compute(&self, group: &PatternGroup) -> GroupRollup {
        let mut per_type = PerType::new();
        self.accumulate_tokens(&group.lines, &mut per_type);
        let mut varies = SlotCounts::new();
        let template = group.template();
        self.accumulate_varies(&group.lines, template, &mut varies);
        self.finalize(per_type, varies, template)
    }

    fn finalize(&self, per_type: PerType, varies: SlotCounts, template: &str) -> GroupRollup {
        let mut out: GroupRollup = BTreeMap::new();
        for (name, TypeValues { values, capped }) in per_type {
            let entry = match values {
                Accumulator::Values(c) => counted_entry(c.counts, c.capped, self.k),
                Accumulator::Hashes(s) => VariationEntry {
                    distinct_count: s.len(),
                    samples: Vec::new(),
                    capped,
                    counts: None,
                    slots: None,
                },
            };
            out.insert(name, entry);
        }
        if template.contains(VARIES_MARK) {
            let mut slots = varies;
            slots.resize_with(slot_count(template).max(1), VariesCounts::default);
            let entry = if slots.len() == 1 {
                let only = slots.pop().expect("one slot");
                self.varies_entry(only.counts, only.capped)
            } else {
                let mut pooled = VariesCounts::default();
                let mut capped = false;
                for slot in &slots {
                    capped |= slot.capped;
                    for (value, &n) in &slot.counts {
                        pooled.add(value, n, self.count_cap);
                    }
                }
                let mut entry = self.varies_entry(pooled.counts, capped || pooled.capped);
                entry.slots = Some(
                    slots
                        .into_iter()
                        .map(|slot| self.varies_entry(slot.counts, slot.capped))
                        .collect(),
                );
                entry
            };
            out.insert(VARIES, entry);
        }
        out
    }
}

impl RollupComputer {
    fn varies_entry(&self, counts: HashMap<String, usize>, capped: bool) -> VariationEntry {
        counted_entry(counts, capped, self.distinct_cap)
    }
}

/// A counted slot's entry: the distinct count, and at most `keep` values with
/// their counts, most frequent first, ties in byte order. A slot with more
/// values keeps its `keep - 1` most frequent and its rarest, last.
fn counted_entry(counts: HashMap<String, usize>, capped: bool, keep: usize) -> VariationEntry {
    let distinct_count = counts.len();
    let mut by_count: Vec<(String, usize)> = counts.into_iter().collect();
    let order =
        |a: &(String, usize), b: &(String, usize)| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0));
    if by_count.len() > keep {
        let rarest = (0..by_count.len())
            .max_by(|&i, &j| order(&by_count[i], &by_count[j]))
            .expect("more values than kept");
        let rarest = by_count.swap_remove(rarest);
        by_count.select_nth_unstable_by(keep - 1, order);
        by_count.truncate(keep - 1);
        by_count.sort_unstable_by(order);
        by_count.push(rarest);
    } else {
        by_count.sort_unstable_by(order);
    }
    let (samples, counts) = by_count.into_iter().unzip();
    VariationEntry {
        distinct_count,
        samples,
        capped,
        counts: Some(counts),
        slots: None,
    }
}

/// The text line names at most `k` of a slot's words: the `k - 1` most
/// frequent and the rarest. `len` words sorted most frequent first; the JSON
/// keeps all of them.
fn most_frequent_and_rarest(len: usize, k: usize) -> Vec<usize> {
    if len <= k {
        return (0..len).collect();
    }
    (0..k - 1).chain(std::iter::once(len - 1)).collect()
}

fn slot_count(template: &str) -> usize {
    unit_spans(template)
        .iter()
        .filter(|&&(at, len)| template[at..at + len].contains(VARIES_MARK))
        .count()
}

type MemberIndexes = std::collections::BTreeSet<usize>;

fn members_that_moved_the_template(group: &PatternGroup) -> MemberIndexes {
    let mut chosen = MemberIndexes::new();
    let mut template = Template::new(group.lines[0].normalized());
    chosen.insert(0);
    for (idx, line) in group.lines.iter().enumerate().skip(1) {
        if line.hash == group.lines[0].hash {
            continue;
        }
        if template.admit(group.lines[0].normalized(), line.normalized()) != Ok(true) {
            continue;
        }
        chosen.insert(idx);
    }
    chosen
}

struct DistinctForms {
    count: usize,
    past_the_kept_forms: Vec<usize>,
}

fn one_member_per_form(group: &PatternGroup, chosen: &mut MemberIndexes) -> DistinctForms {
    let mut seen: HashSet<u64> = HashSet::new();
    let mut past_the_kept_forms: Vec<usize> = Vec::new();
    for idx in group.members.indices_in_input_order() {
        if !seen.insert(group.lines[idx].hash) {
            continue;
        }
        if seen.len() <= DISTILL_FORMS {
            chosen.insert(idx);
        } else if seen.len() <= ROLLUP_DISTINCT_CAP + 1 {
            past_the_kept_forms.push(idx);
        } else {
            break;
        }
    }
    DistinctForms {
        count: seen.len(),
        past_the_kept_forms,
    }
}

fn keep_members_with_unseen_token_types(group: &PatternGroup, chosen: &mut MemberIndexes) {
    let mut types_seen: std::collections::BTreeSet<&'static str> = chosen
        .iter()
        .flat_map(|&i| group.lines[i].tokens.iter().map(token_type_name))
        .collect();
    for (idx, line) in group.lines.iter().enumerate() {
        if line
            .tokens
            .iter()
            .any(|t| !types_seen.contains(token_type_name(t)))
        {
            types_seen.extend(line.tokens.iter().map(token_type_name));
            chosen.insert(idx);
        }
    }
}

fn keep_earliest_members_until(held: usize, members: usize, chosen: &mut MemberIndexes) {
    for idx in 0..held {
        if chosen.len() >= members {
            break;
        }
        chosen.insert(idx);
    }
}

struct SummaryRows {
    display: Vec<(usize, String)>,
    total_patterns: usize,
    was_capped: bool,
    fit_truncated: usize,
}

pub struct TopGroups {
    pub shown: Vec<(usize, String)>,
    pub total_groups: usize,
    pub coverage_pct: usize,
    pub fit_truncated: usize,
}

impl PatternFolder {
    pub fn new(config: Config) -> Self {
        let sanitizer = config.sanitizer();
        let normalizer = Normalizer::new(config.clone());
        let detection = match config.thread_count {
            Some(1) => LineDetection::Inline,
            Some(requested) if requested > 1 => {
                let cores = std::thread::available_parallelism().map_or(8, usize::from);
                let n = requested.min(cores);
                if n < requested {
                    eprintln!(
                        "lessence: capping --threads {requested} at {n} (available parallelism)"
                    );
                }
                match rayon::ThreadPoolBuilder::new().num_threads(n).build() {
                    Ok(pool) => LineDetection::SizedPool(pool),
                    Err(e) => {
                        eprintln!(
                            "lessence: could not create a {n}-thread pool ({e}); \
                             falling back to the default thread pool"
                        );
                        LineDetection::GlobalPool
                    }
                }
            }
            _ => LineDetection::GlobalPool,
        };
        let key_map = config
            .key_map
            .then(|| crate::keymap::KeyMap::new(config.clone()));

        Self {
            config,
            normalizer,
            detection,
            list_members: false,
            buffer: Vec::new(),
            group_index: ahash::AHashMap::new(),
            candidates: candidates::Candidates::default(),
            refugee_twins: ahash::AHashMap::new(),
            stats: FoldingStats::default(),
            position_counter: 0,
            batch_buffer: Vec::new(),
            sources: Vec::new(),
            map_sources: crate::overview::MapSources::default(),
            next_json_id: 0,
            input_facts: InputFacts::default(),
            skipped_lines: 0,
            json_groups_emitted: 0,
            json_groups_total: None,
            json_omitted_by_top: 0,
            json_omitted_by_summary_cap: 0,
            json_omitted_by_fit: 0,
            json_omitted_error_warn: 0,
            json_capped_entries: 0,
            json_uncomputed_variation_groups: 0,
            json_sampled_entries: 0,
            json_omitted_values_lower_bound: 0,
            rollup_computer: RollupComputer::with_defaults(),
            sanitizer,
            distill_groups: Vec::new(),
            skipped_absorption: false,
            distill_word_lines: HashMap::new(),
            key_map,
            key_map_groups: ahash::AHashSet::new(),
            one_off_positions: ahash::AHashSet::new(),
            #[cfg(any(test, feature = "test-hooks"))]
            reports_members: std::env::var_os("LESSENCE_TEST_MEMBERS").is_some_and(|v| v == "1"),
        }
    }

    fn member_recording(&self) -> Recording {
        #[cfg(any(test, feature = "test-hooks"))]
        if self.reports_members {
            return Recording::Listing;
        }
        if self.list_members || self.config.group_sink.is_distilling() {
            Recording::Listing
        } else {
            Recording::Counting
        }
    }

    pub(crate) fn take_distilled(&mut self) -> Vec<DistillGroup> {
        std::mem::take(&mut self.distill_groups)
    }

    pub fn absorb_ingest_report(&mut self, report: &IngestReport, failed_sources: usize) {
        self.record_ingest_metadata(report, failed_sources);
        self.stats.total_lines += report.continuation_lines_to_add_back;
        self.stats.continuation_lines_absorbed += report.continuation_lines_to_add_back;
        self.stats.lines_saved += report.continuation_lines_to_add_back;
    }

    pub fn record_ingest_metadata(&mut self, report: &IngestReport, failed_sources: usize) {
        self.input_facts.absorb(report, failed_sources);
        self.skipped_lines += report.overlong_lines_skipped;
    }

    pub fn register_source(&mut self, source: String) -> SourceId {
        let id = u32::try_from(self.sources.len()).expect("too many input files");
        self.sources.push(source);
        SourceId(id)
    }

    pub fn map_sources(&self) -> &crate::overview::MapSources {
        &self.map_sources
    }

    pub fn prepare_source_labels(&mut self) {
        self.map_sources = crate::overview::MapSources::new(&self.sources);
    }

    fn source_name(&self, source_id: SourceId) -> Option<&str> {
        if source_id == SourceId::STDIN {
            None
        } else {
            self.sources
                .get(source_id.0 as usize)
                .map(String::as_str)
                .filter(|s| *s != "-")
        }
    }

    fn is_json_output(&self) -> bool {
        self.config.output_format == OutputFormat::Json
    }

    fn is_markdown_output(&self) -> bool {
        self.config.output_format == OutputFormat::Markdown
    }

    pub fn process_line(&mut self, line: &str) -> Result<()> {
        self.process_line_impl(line, None)
    }

    pub fn process_line_at(
        &mut self,
        line: &str,
        source_id: Option<SourceId>,
        line_no: usize,
    ) -> Result<()> {
        let location = LineLocation::new(source_id.unwrap_or(SourceId::STDIN), line_no);
        self.process_line_impl(line, Some(location))
    }

    fn process_line_impl(&mut self, line: &str, location: Option<LineLocation>) -> Result<()> {
        self.stats.total_lines += 1;
        if matches!(self.detection, LineDetection::Inline) {
            let read = self.read_line(line.to_string())?;
            return self.place_line(read, location);
        }
        self.batch_buffer.push((line.to_string(), location));
        if self.batch_buffer.len() >= BATCH_LINES {
            self.process_batch()?;
        }
        Ok(())
    }

    /// All work on a line that needs no other line: it runs in parallel.
    fn read_line(&self, line: String) -> Result<ReadLine> {
        let line = self.ingest(line)?;
        let marked = marked_value_hashes(&line.tokens, &line.original);
        Ok(ReadLine { line, marked })
    }

    fn ingest(&self, line: String) -> Result<LogLine> {
        let raw = self.normalizer.normalize_line(line)?;
        let Some(z) = &self.sanitizer else {
            return Ok(raw);
        };
        let Some(masked) = z.mask_for_folding(&raw.original, &raw.tokens) else {
            return Ok(raw);
        };
        let mut line = self.normalizer.normalize_line(masked.normalizable)?;
        line.tokens.extend(masked.tokens);
        line.original = masked.shown;
        Ok(line)
    }

    fn nearest_group(&self, line: &LogLine, refused_by: Option<usize>) -> Option<Nearest> {
        let idx = match refused_by {
            Some(idx) => idx,
            None => {
                self.buffer
                    .iter()
                    .enumerate()
                    .map(|(i, g)| (i, self.normalizer.similarity_score(line, g.first())))
                    .max_by(|a, b| a.1.total_cmp(&b.1))?
                    .0
            }
        };
        let nearest = &self.buffer[idx];
        let score = self.normalizer.similarity_score(line, nearest.first());
        Some(Nearest {
            group_line_no: nearest.first_line_no,
            score: (score * 10.0).round() / 10.0,
            anchor_mismatch: line.anchor != nearest.first().anchor,
            slot_refused: refused_by.is_some(),
            word_split: !same_event_words(line, nearest.first()),
            first_diff: first_diff(line, nearest.first()),
        })
    }

    /// The refugee group whose founder differs from `line` only in bare
    /// numbers, with the edits that let the line join it. Asked only for a
    /// line a group refused, so it costs nothing on the common path.
    fn numeric_twin_refugee(&self, line: &LogLine) -> Option<(usize, Vec<Edit>)> {
        if self.refugee_twins.is_empty() {
            return None;
        }
        let founders = self
            .refugee_twins
            .get(&number_skeleton(line.normalized()))?;
        founders.iter().find_map(|hash| {
            let at = *self.group_index.get(hash)?;
            let group = &self.buffer[at];
            differs_only_in_numbers(line.normalized(), group.first().normalized())
                .then(|| group.edits_for(line, &mut None, &mut None).ok())
                .flatten()
                .filter(|edits| edits_vary_only_numbers(group.template(), edits))
                .map(|edits| (at, edits))
        })
    }

    fn cluster_line_timed(
        &mut self,
        normalized_line: LogLine,
        location: Option<LineLocation>,
        epoch: Option<crate::briefing::Reading>,
        source: Option<u32>,
    ) {
        let mut edits = Vec::new();
        let mut false_claim = false;
        let mut refused_by = None;
        let match_index = if let Some(&idx) = self.group_index.get(&normalized_line.hash) {
            Some(idx)
        } else {
            let mut arriving = ArrivingUnits::default();
            let mut line_objects = None;
            let threshold = self.config.threshold;
            let candidates =
                self.candidates
                    .for_buffer(&self.buffer, &normalized_line, threshold, || {
                        arriving.widened_key(&normalized_line)
                    });
            let mut takes = |group: &PatternGroup| {
                if group.refugee {
                    return false;
                }
                let first = group.first();
                let similar = self.normalizer.are_similar(&normalized_line, first)
                    || (group.template.widened_units().is_some()
                        && group.joins_through_slots(&normalized_line, &mut arriving, threshold));
                similar
                    && same_event_words(&normalized_line, first)
                    && match group.edits_for(
                        &normalized_line,
                        &mut arriving.spans,
                        &mut line_objects,
                    ) {
                        Ok(found) => {
                            edits = found;
                            true
                        }
                        Err(Refused::FalseClaim) => {
                            false_claim = true;
                            true
                        }
                        Err(Refused::Unfit) => false,
                    }
            };
            let found = match candidates {
                None => self.buffer.iter().position(takes),
                Some(positions) => candidates::live_indices(&self.buffer, positions)
                    .find(|&at| takes(&self.buffer[at])),
            };
            refused_by = found.filter(|_| false_claim);
            match found.filter(|_| !false_claim) {
                None if false_claim => {
                    self.numeric_twin_refugee(&normalized_line).map(|(at, e)| {
                        edits = e;
                        false_claim = false;
                        at
                    })
                }
                host => host,
            }
        };

        if let Some(index) = match_index {
            if let Some(epoch) = epoch {
                self.buffer[index]
                    .timeline
                    .record(epoch.seconds, epoch.clock);
            }
            self.buffer[index].sources.add(source);
            let location = location
                .unwrap_or_else(|| LineLocation::new(SourceId::STDIN, self.position_counter));
            self.buffer[index].add_line_at(
                normalized_line,
                location,
                self.position_counter,
                &edits,
            );
            if !edits.is_empty() {
                let widened = &self.buffer[index];
                self.candidates.widened(widened);
                if !self.config.group_sink.is_distilling() {
                    self.absorb_groups_the_slots_cover(index);
                } else if !self.skipped_absorption {
                    self.skipped_absorption = (0..self.buffer.len())
                        .any(|at| at != index && self.template_covering(index, at).is_some());
                }
            }
        } else {
            let nearest = self
                .config
                .explain
                .then(|| self.nearest_group(&normalized_line, refused_by))
                .flatten();

            let rep_hash = normalized_line.hash;
            if false_claim {
                self.refugee_twins
                    .entry(number_skeleton(normalized_line.normalized()))
                    .or_default()
                    .push(rep_hash);
            }
            let location = location
                .unwrap_or_else(|| LineLocation::new(SourceId::STDIN, self.position_counter));
            let mut group = PatternGroup::new_at(
                normalized_line,
                self.position_counter,
                location,
                self.member_recording(),
            );
            group.nearest = nearest;
            group.refugee = false_claim;
            if let Some(epoch) = epoch {
                group.timeline.record(epoch.seconds, epoch.clock);
            }
            group.sources.add(source);
            self.candidates.found_group(&mut group);
            self.buffer.push(group);
            let prev = self.group_index.insert(rep_hash, self.buffer.len() - 1);
            debug_assert!(prev.is_none(), "duplicate representative hash in buffer");
        }
    }

    fn absorb_groups_the_slots_cover(&mut self, mut widened: usize) {
        let mut at = 0;
        while at < self.buffer.len() {
            let Some(template) = (at != widened)
                .then(|| self.template_covering(widened, at))
                .flatten()
            else {
                at += 1;
                continue;
            };
            let (keep, gone) = (at.min(widened), at.max(widened));
            let mut merged = self.buffer.remove(gone);
            let template = Template::widened(template);
            merged.template.clone_from(&template);
            let survivor = &mut self.buffer[keep];
            survivor.template = template;
            survivor.absorb(merged);
            self.candidates.widened(survivor);
            for index in self.group_index.values_mut() {
                if *index == gone {
                    *index = keep;
                } else if *index > gone {
                    *index -= 1;
                }
            }
            widened = keep;
            at = 0;
        }
    }

    fn template_covering(&self, widened: usize, other: usize) -> Option<String> {
        let host = &self.buffer[widened];
        let guest = &self.buffer[other];
        if host.refugee || guest.refugee {
            return None;
        }
        let covered = host.takes_founder_of(guest, self.config.threshold)
            && same_event_words(guest.first(), host.first());
        if !covered {
            return None;
        }
        widened_to_take(host, guest)
    }

    /// The groups one word apart folded into one wherever that word's slot
    /// holds more than `MAX_EVENT_WORDS` different words across the log
    /// (docs/decisions/lessence-c1p4.md); a slot with fewer keeps one group
    /// per word, each with its own count, lines, times and variation. The
    /// census (`census.rs`) decides which founders share a slot, whether the
    /// slot holds enough words and which founder hosts each family; this
    /// applies its answer. `groups` come in founding order.
    fn fold_word_families(&mut self, groups: Vec<PatternGroup>) -> Vec<PatternGroup> {
        self.candidates = candidates::Candidates::default();
        let families =
            Census::of(groups.iter().map(|g| (!g.refugee).then(|| g.first()))).families();
        if families.is_empty() {
            return groups;
        }
        let mut seated: Vec<Option<PatternGroup>> = groups.into_iter().map(Some).collect();
        let retry_short = self.config.threshold <= crate::config::DEFAULT_THRESHOLD;
        let retries = families.iter().take_while(|_| retry_short);
        for (family, retry) in families
            .iter()
            .map(|f| (f, false))
            .chain(retries.map(|f| (f, true)))
        {
            let Some((host, template, mut taken, proof)) = family
                .hosts(|at| {
                    seated[at]
                        .as_ref()
                        .is_some_and(|g| !retry || !g.word_family)
                })
                .find_map(|host| {
                    let host_group = seated[host.0].as_ref().expect("a host is seated");
                    let mut template = host_group.template().to_string();
                    let open = |at: usize| seated[at].as_ref().is_some_and(|g| !g.word_family);
                    let joins = |at: usize| {
                        let guest = seated[at].as_ref().expect("an open guest is seated");
                        let widened =
                            self.word_family_template(host_group, &template, guest, retry);
                        widened.map(|widened| template = widened).is_some()
                    };
                    let mut proof = self.config.group_sink.is_distilling().then(Vec::new);
                    let keep = |at: usize| {
                        if let Some(lines) = &mut proof {
                            let founder = seated[at].as_ref().expect("a founder is seated");
                            lines.push(founder.first_line_no);
                        }
                    };
                    let taken = family.fold(host, open, joins, keep)?;
                    Some((host.0, template, taken, proof))
                })
            else {
                continue;
            };
            let mut first = host;
            let earlier = taken
                .binary_search(&host)
                .expect_err("a host is never a guest");
            for at in taken[..earlier].iter_mut().rev() {
                std::mem::swap(&mut first, at);
            }
            if let Some(mut lines) = proof {
                let position =
                    |at: usize| seated[at].as_ref().expect("a founder is seated").position;
                if let Some(previous) = self.distill_word_lines.remove(&position(host)) {
                    lines.extend(previous);
                }
                self.distill_word_lines.insert(position(first), lines);
            }
            let mut merged = seated[first].take().expect("the earliest member is seated");
            let template = Template::widened(template);
            merged.template.clone_from(&template);
            merged.word_family = true;
            for at in taken {
                let mut guest = seated[at].take().expect("a taken guest is seated");
                guest.template.clone_from(&template);
                for line in &guest.lines {
                    merged.assert_claim_holds(line.normalized());
                }
                merged.absorb(guest);
            }
            seated[first] = Some(merged);
        }
        seated.into_iter().flatten().collect()
    }

    /// The end-of-run fold of word families applied to the buffer, in
    /// founding order.
    fn fold_word_families_in_buffer(&mut self) {
        let mut founded = std::mem::take(&mut self.buffer);
        founded.sort_by_key(|group| group.position);
        self.buffer = self.fold_word_families(founded);
    }

    /// `template`, the host's template as the family has widened it so far,
    /// widened further to take every member of `guest`: a group whose
    /// founder joins as on arrival or, after all ordinary folds, shares
    /// enough message text to identify a short event. Only the members that
    /// pass this count toward the cutoff: a word whose line cannot join is no
    /// word of the slot that folds.
    fn word_family_template(
        &self,
        host: &PatternGroup,
        template: &str,
        guest: &PatternGroup,
        retry: bool,
    ) -> Option<String> {
        let founder = guest.first();
        let joins = if retry {
            census::shared_message(host.first(), founder)
        } else {
            self.normalizer.are_similar(founder, host.first())
                || host.takes_founder_of(guest, self.config.threshold)
        };
        if !joins || !within_plain_word_allowance(founder, host.first()) {
            return None;
        }
        widened_over(template, host.first().normalized(), guest)
    }

    fn distill_take(&mut self, group: &PatternGroup, members: usize) {
        let mut all_types: std::collections::BTreeSet<&'static str> =
            std::collections::BTreeSet::new();
        for line in &group.lines {
            for t in &line.tokens {
                all_types.insert(token_type_name(t));
            }
        }
        let structure: std::collections::BTreeSet<&'static str> =
            group.first().tokens.iter().map(token_type_name).collect();

        let mut record = DistillGroup {
            json_only: group.lines.iter().all(|l| l.json_record),
            template: group.template().to_string(),
            token_types: structure.into_iter().collect(),
            all_types: all_types.into_iter().collect(),
            anchor: group.first().anchor,
            avg_bytes: group.lines.iter().map(|l| l.original.len()).sum::<usize>()
                / group.lines.len().max(1),
            kept: Vec::new(),
            extra_forms: Vec::new(),
            count: group.count(),
            distinct_forms: 0,
        };

        if !group.should_collapse(self.config.min_collapse) {
            record.distinct_forms = group
                .lines
                .iter()
                .map(|l| l.hash)
                .collect::<HashSet<u64>>()
                .len();
            record.kept = group.members.line_nos().to_vec();
            record.kept.sort_unstable();
            self.distill_groups.push(record);
            return;
        }

        let mut chosen = members_that_moved_the_template(group);
        let forms = one_member_per_form(group, &mut chosen);
        keep_members_with_unseen_token_types(group, &mut chosen);
        keep_earliest_members_until(group.lines.len(), members, &mut chosen);

        record.distinct_forms = forms.count;
        record.kept = chosen
            .iter()
            .filter_map(|i| group.members.line_nos().get(*i).copied())
            .collect();
        if let Some(proof) = self.distill_word_lines.remove(&group.position) {
            record.kept.extend(proof);
        }
        record.kept.sort_unstable();
        record.kept.dedup();

        if forms.count > DISTILL_FORMS && record.avg_bytes <= DISTILL_CHEAP_LINE_BYTES {
            record.extra_forms = forms
                .past_the_kept_forms
                .iter()
                .filter_map(|i| group.members.line_nos().get(*i).copied())
                .collect();
            record.extra_forms.sort_unstable();
        }

        self.distill_groups.push(record);
    }

    fn prepare_summary(
        &mut self,
        top_n: Option<usize>,
        fit_budget: Option<usize>,
    ) -> Result<SummaryRows> {
        if !self.batch_buffer.is_empty() {
            self.process_batch()?;
        }

        self.group_index.clear();
        self.refugee_twins.clear();
        self.fold_word_families_in_buffer();
        let groups: Vec<&PatternGroup> = self.buffer.iter().collect();
        let mut sorted: Vec<(usize, String)> = Vec::with_capacity(groups.len());
        for (group, row) in groups.iter().zip(converged_rows(&groups)) {
            if let Some((count, _)) = sorted.get_mut(row) {
                *count += group.count();
            } else {
                sorted.push((group.count(), group.first().original.clone()));
            }
        }

        sorted.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let total_patterns = sorted.len();
        use crate::config::DEFAULT_SUMMARY_TOP;

        let (limit, was_capped, fit_truncated) = match (top_n, fit_budget) {
            (Some(n), _) if n != TOP_SHOWS_EVERY_GROUP => (n, false, 0),
            (_, Some(budget)) if total_patterns > budget => {
                let show = budget.saturating_sub(1);
                (show, false, total_patterns - show)
            }
            (Some(TOP_SHOWS_EVERY_GROUP), _) | (_, Some(_)) => (total_patterns, false, 0),
            _ => (DEFAULT_SUMMARY_TOP, total_patterns > DEFAULT_SUMMARY_TOP, 0),
        };
        for (count, _) in sorted.iter().skip(limit) {
            self.account_count(*count);
        }
        sorted.truncate(limit);

        Ok(SummaryRows {
            display: sorted,
            total_patterns,
            was_capped,
            fit_truncated,
        })
    }

    fn fix_timeline_grid(&mut self) {
        self.stats.timeline_grid = self.stats.span.grid();
        self.stats.timeline_span = self.stats.span.grid_range();
    }

    /// Marks the singletons that sit in a run of singletons (the ranked
    /// map's one-off runs), by group position.
    fn mark_one_off_runs(&mut self, groups: &[PatternGroup]) {
        let singles = groups
            .iter()
            .filter(|g| g.count() == 1 && !g.is_error_or_warn())
            .map(|g| (g.first_source_id.0, g.first_line_no, g.position))
            .collect();
        self.one_off_positions = crate::overview::one_off_runs(singles);
    }

    pub fn finish(&mut self) -> Result<Vec<String>> {
        debug_assert!(
            !self.is_markdown_output(),
            "a markdown run finishes with finish_markdown: its entries become one document"
        );
        Ok(self
            .drain_rendered()?
            .into_iter()
            .map(|rendered| rendered.text)
            .collect())
    }

    pub fn drain_into_briefing(&mut self) -> Result<()> {
        self.drain_rendered().map(drop)
    }

    pub fn finish_markdown(&mut self) -> Result<Vec<MarkdownEntry>> {
        debug_assert!(
            self.is_markdown_output(),
            "finish_markdown is the finish of a markdown run"
        );
        Ok(self
            .drain_rendered()?
            .into_iter()
            .map(Self::markdown_entry)
            .collect())
    }

    pub(crate) fn json_kinds(&self) -> usize {
        self.key_map
            .as_ref()
            .map_or(0, crate::keymap::KeyMap::key_sets)
    }

    pub(crate) fn finish_templates(&mut self) -> Result<std::collections::BTreeMap<String, bool>> {
        let mut templates = std::collections::BTreeMap::new();
        for g in self.drain_groups()? {
            *templates.entry(g.template().to_owned()).or_insert(true) &=
                g.lines.iter().all(|l| l.json_record);
        }
        Ok(templates)
    }

    fn drain_groups(&mut self) -> Result<Vec<PatternGroup>> {
        if !self.batch_buffer.is_empty() {
            self.process_batch()?;
        }

        self.fix_timeline_grid();

        self.group_index.clear();
        self.refugee_twins.clear();
        let mut groups: Vec<PatternGroup> = std::mem::take(&mut self.buffer);
        groups.sort_by_key(|group| group.position);
        let groups = self.merge_converged(groups);
        self.mark_one_off_runs(&groups);
        Ok(groups)
    }

    fn drain_rendered(&mut self) -> Result<Vec<Rendered>> {
        let mut output = Vec::new();
        for group in self.drain_groups()? {
            if let Dispatched::Shown(rendered) = self.format_group_dispatch(&group)? {
                output.push(rendered);
            }
        }
        if self.is_json_output() {
            self.json_groups_emitted += output.len();
        }

        Ok(output)
    }

    fn merge_converged(&mut self, groups: Vec<PatternGroup>) -> Vec<PatternGroup> {
        let groups = self.fold_word_families(groups);
        if self.config.group_sink.is_distilling() || groups.len() < 2 {
            return groups;
        }
        let rows = converged_rows(&groups.iter().collect::<Vec<_>>());
        let mut out: Vec<PatternGroup> = Vec::with_capacity(groups.len());
        for (group, row) in groups.into_iter().zip(rows) {
            if let Some(into) = out.get_mut(row) {
                into.absorb(group);
            } else {
                out.push(group);
            }
        }
        out
    }

    pub fn finish_top_n(
        &mut self,
        n: usize,
        fit_budget: Option<usize>,
        cap_is_summary: bool,
    ) -> Result<TopGroups> {
        if !self.batch_buffer.is_empty() {
            self.process_batch()?;
        }
        let n = if n == TOP_SHOWS_EVERY_GROUP {
            usize::MAX
        } else {
            n
        };
        self.fix_timeline_grid();

        let previously_formatted = self.next_json_id;

        self.group_index.clear();
        self.refugee_twins.clear();
        let mut all_groups: Vec<PatternGroup> = std::mem::take(&mut self.buffer);
        all_groups.sort_by_key(|group| group.position);
        let all_groups = self.merge_converged(all_groups);
        self.mark_one_off_runs(&all_groups);
        let mut groups_with_counts: Vec<(usize, PatternGroup)> =
            all_groups.into_iter().map(|g| (g.count(), g)).collect();

        groups_with_counts.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.template().cmp(b.1.template()))
        });

        let total_groups = groups_with_counts.len();
        let total_records = self.stats.input_records() + self.skipped_lines;

        let mut top_groups: Vec<(usize, PatternGroup)> = Vec::with_capacity(n.min(total_groups));
        for (i, (count, group)) in groups_with_counts.into_iter().enumerate() {
            if i < n {
                top_groups.push((count, group));
            } else {
                self.json_omitted_error_warn += usize::from(group.is_error_or_warn());
                self.account_savings(&group);
                let range = group_range(&group);
                self.stats
                    .template_counts
                    .record(group.template(), group.count(), range);
            }
        }

        let mut output = Vec::new();
        let mut error_warn_shown = Vec::new();
        for (count, group) in top_groups {
            if let Dispatched::Shown(rendered) = self.format_group_dispatch(&group)? {
                output.push((count, rendered.text));
                error_warn_shown.push(group.is_error_or_warn());
            }
        }

        let rows = |(_, text): &(usize, String)| output_rows(text);
        let fit_truncated = match fit_budget {
            Some(budget) if output.iter().map(rows).sum::<usize>() > budget => {
                let mut left = budget.saturating_sub(1);
                let show = output
                    .iter()
                    .map(rows)
                    .take_while(|&n| {
                        if n > left {
                            return false;
                        }
                        left -= n;
                        true
                    })
                    .count()
                    .max(1);
                let truncated = output.len() - show;
                self.stats.output_lines -= output[show..].iter().map(rows).sum::<usize>();
                output.truncate(show);
                self.json_omitted_error_warn += error_warn_shown[show..]
                    .iter()
                    .filter(|&&severe| severe)
                    .count();
                truncated
            }
            _ => 0,
        };
        let records_covered: usize = output.iter().map(|(c, _)| c).sum();

        if self.is_json_output() {
            let all_groups = total_groups + previously_formatted;
            let omitted_before_fit = all_groups.saturating_sub(output.len() + fit_truncated);
            self.json_groups_emitted += output.len();
            self.json_groups_total = Some(all_groups);
            if cap_is_summary {
                self.json_omitted_by_summary_cap += omitted_before_fit;
            } else {
                self.json_omitted_by_top += omitted_before_fit;
            }
            self.json_omitted_by_fit += fit_truncated;
        }

        Ok(TopGroups {
            shown: output,
            total_groups,
            coverage_pct: if total_records > 0 {
                (records_covered as f64 / total_records as f64 * 100.0) as usize
            } else {
                0
            },
            fit_truncated,
        })
    }

    #[cfg(test)]
    fn count_pattern_types(&mut self, tokens: &[Token]) {
        self.count_line_pattern_types(tokens, &marked_value_hashes(tokens, ""));
    }

    /// Counts each token of a line in its stats bucket, its value as output
    /// shows it. `marked` is the line's `marked_value_hashes`.
    fn count_line_pattern_types(&mut self, tokens: &[Token], marked: &[u64]) {
        let mut marked = marked.iter().copied();
        for token in tokens {
            let bucket = token.facts().stats_bucket;
            self.stats.bump(bucket);
            self.stats
                .cardinality
                .entry(bucket)
                .or_default()
                .insert(if holds_marker(token) {
                    marked.next().expect("one hash per marked token")
                } else {
                    hash_token_value(token)
                });
        }
    }

    /// Collect one result per input so Rayon can fill a single indexed vector.
    /// Check the whole batch for errors before placing any lines.
    fn process_batch(&mut self) -> Result<()> {
        use rayon::prelude::*;

        let mut batch = std::mem::take(&mut self.batch_buffer);
        let ingest = |(line, location)| self.read_line(line).map(|line| (line, location));
        let mut detect = || batch.par_drain(..).map(ingest).collect::<Vec<_>>();
        let results = match &self.detection {
            LineDetection::SizedPool(pool) => pool.install(detect),
            LineDetection::GlobalPool => detect(),
            LineDetection::Inline => batch.drain(..).map(ingest).collect(),
        };
        self.batch_buffer = batch;
        let processed = results.into_iter().collect::<Result<Vec<_>>>()?;
        for (line, location) in processed {
            self.place_line(line, location)?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn sequential_clustering(&mut self, normalized_line: LogLine) -> Result<()> {
        let marked = marked_value_hashes(&normalized_line.tokens, &normalized_line.original);
        self.place_line(
            ReadLine {
                line: normalized_line,
                marked,
            },
            None,
        )
    }

    fn place_line(
        &mut self,
        ReadLine {
            line: mut normalized_line,
            marked,
        }: ReadLine,
        location: Option<LineLocation>,
    ) -> Result<()> {
        self.position_counter += 1;
        if !normalized_line.tokens.is_empty() {
            self.stats.patterns_detected += 1;
            self.count_line_pattern_types(&normalized_line.tokens, &marked);
        }
        let detected = self
            .stats
            .record_briefing_line(&normalized_line.tokens, &normalized_line.original);
        normalized_line.level = detected.map(|(level, _)| level);
        normalized_line.level_inferred = detected.is_some_and(|(_, inferred)| inferred);
        if let Some(key_map) = &mut self.key_map {
            let line_no = location.map_or(self.position_counter, |l| {
                self.map_sources.position(l.source_id.0 as usize, l.line_no)
            });
            normalized_line.json_record =
                key_map.observe_with(&normalized_line, line_no, &self.normalizer);
        }
        let epoch = self
            .stats
            .record_span(&normalized_line.tokens, &normalized_line.original);
        let source = timeline::source_prefix(&normalized_line.original)
            .map(|prefix| self.stats.sources.record(prefix, epoch));

        self.cluster_line_timed(normalized_line, location, epoch, source);
        Ok(())
    }

    pub fn set_overview_omitted_error_warn(&mut self, omitted: usize) {
        self.json_omitted_error_warn = omitted;
    }

    /// The key map's section of the default map, once `finish` has run.
    pub fn key_map_section(&mut self) -> crate::keymap::KeyMapSection {
        let Some(key_map) = &self.key_map else {
            return crate::keymap::KeyMapSection::default();
        };
        let entries = key_map.entries();
        let mut text = key_map.render_entries(self.stats.total_lines, &entries);
        self.map_sources.label_kinds(&mut text, &entries);
        crate::keymap::KeyMapSection {
            text,
            kinds: entries.len(),
            records: key_map.records(),
            entries,
            hidden_groups: std::mem::take(&mut self.key_map_groups),
        }
    }

    pub fn get_stats(&self) -> &FoldingStats {
        &self.stats
    }

    pub fn input_degraded_codes(&self) -> Vec<&'static str> {
        self.input_facts.degraded_codes()
    }
}

mod candidates;
mod census;
mod members;
mod render;
mod template;
mod timeline;
mod words;
pub(crate) use words::is_status_class;

#[derive(Debug, Default)]
pub(crate) struct PrefixValues(PerType, usize);

impl PrefixValues {
    pub(crate) fn record(&mut self, line: &LogLine) {
        self.1 += 1;
        RollupComputer::with_defaults().accumulate_tokens(std::slice::from_ref(line), &mut self.0);
    }

    fn extend(&mut self, other: &Self) {
        for (&name, incoming) in &other.0 {
            let held = self.0.entry(name).or_insert_with(|| TypeValues {
                values: match incoming.values {
                    Accumulator::Values(_) => Accumulator::Values(VariesCounts::default()),
                    Accumulator::Hashes(_) => Accumulator::Hashes(HashSet::new()),
                },
                capped: false,
            });
            held.capped |= incoming.capped;
            match (&mut held.values, &incoming.values) {
                (Accumulator::Values(a), Accumulator::Values(b)) => {
                    a.capped |= b.capped;
                    for (value, &count) in &b.counts {
                        a.add(value, count, ROLLUP_COUNT_CAP);
                    }
                }
                (Accumulator::Hashes(a), Accumulator::Hashes(b)) => {
                    for &hash in b {
                        held.capped |= !insert_within_cap(a, hash, ROLLUP_DISTINCT_CAP);
                    }
                }
                _ => unreachable!(),
            }
        }
    }
}

pub(crate) fn fold_prefixes<'a>(
    mut config: Config,
    prefixes: impl Iterator<Item = (usize, &'a str)>,
    data: impl Fn(usize) -> (usize, Option<&'a PrefixValues>),
    mut emit: impl FnMut(&[usize], &str, Vec<u8>),
) {
    config.key_map = false;
    config.thread_count = Some(1);
    let mut folder = PatternFolder::new(config);
    folder.list_members = true;
    for (id, raw) in prefixes {
        let line = folder
            .normalizer
            .normalize_line(format!("{raw}done"))
            .expect("prefix normalization");
        folder.position_counter += 1;
        folder.cluster_line_timed(
            line,
            Some(LineLocation::new(SourceId::STDIN, id)),
            None,
            None,
        );
    }
    for group in folder.drain_groups().expect("no pending batch") {
        let ids = group.members.line_nos();
        let mut values = PrefixValues::default();
        let mut varies = SlotCounts::new();
        let forms = group
            .lines
            .iter()
            .zip(ids)
            .map(|(line, &id)| (line.normalized(), data(id).0));
        folder
            .rollup_computer
            .accumulate_varies_counted(forms, group.template(), &mut varies);
        for (line, &id) in group.lines.iter().zip(ids) {
            let (mut weight, extra) = data(id);
            if let Some(extra) = extra {
                values.extend(extra);
                weight -= extra.1;
            }
            folder.rollup_computer.accumulate_weighted(
                std::slice::from_ref(line),
                &mut values.0,
                weight,
            );
        }
        let rollup = folder
            .rollup_computer
            .finalize(values.0, varies, group.template());
        let mut tail = Vec::new();
        crate::overview::write_prefix_values(&mut tail, rollup);
        emit(
            ids,
            group
                .template()
                .strip_suffix("done")
                .unwrap_or(group.template()),
            tail,
        );
    }
}

pub(crate) use census::MAX_EVENT_WORDS;
use census::{Census, within_plain_word_allowance};
use members::{Membership, Recording};

use render::{Dispatched, MaskedRollup, Rendered};
pub use render::{MarkdownEntry, SummaryRequest};
use template::{Edit, Refused, Template, read_slot_values, slot_affix, unit_spans, unit_texts_key};
use words::{quoted_words_differ, same_event_words};

#[cfg(test)]
mod test_view;
#[cfg(test)]
mod tests;
