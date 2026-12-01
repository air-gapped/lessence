use crate::run_metadata::{Count, InputCompleteness, InputFacts, RunMetadata};
use anyhow::Result;
use rand::prelude::*;
use rand_chacha::ChaCha8Rng;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Write};
use std::time::Duration;

use crate::config::{Config, OutputFormat};
use crate::ingest::IngestReport;
use crate::normalize::Normalizer;
use crate::patterns::{LogLine, StatsBucket, Token, word_spans};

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

#[derive(Debug)]
struct PatternGroup {
    lines: Vec<LogLine>,
    template: String,
    position: usize,
    first_line_no: usize,
    last_line_no: usize,
    /// Ingestion position of the newest member, comparable across sources.
    last_position: usize,
    first_source_id: SourceId,
    last_source_id: SourceId,
    nearest: Option<Nearest>,
    member_line_nos: Vec<usize>,
    count: usize,
    slot_units: Option<Vec<(usize, usize)>>,
    timeline: timeline::Timeline,
    /// Founded by a line an earlier group fit but could not show truly.
    /// Such a group takes exact copies of its founder and lines that differ
    /// from it only in bare numbers (`differs_only_in_numbers`): any other
    /// line it took would be a join the line's first fitting group never made.
    refugee: bool,
    level: Option<crate::briefing::Level>,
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
    ceiling: Option<(u64, String)>,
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
        if self.ceiling.is_none() {
            self.ceiling = self
                .counts
                .keys()
                .map(|held| (Self::rank(held), held))
                .max()
                .map(|(rank, held)| (rank, held.clone()));
        }
        let Some((rank, held)) = &self.ceiling else {
            return;
        };
        if (Self::rank(value), value) >= (*rank, held.as_str()) {
            return;
        }
        let (_, out) = self.ceiling.take().expect("checked above");
        self.counts.remove(&out);
        self.counts.insert(value.to_string(), n);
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
    fn new(line: LogLine, position: usize) -> Self {
        Self::new_at(line, position, LineLocation::new(SourceId::STDIN, position))
    }

    fn new_at(line: LogLine, position: usize, location: LineLocation) -> Self {
        Self {
            template: line.normalized().to_string(),
            level: line.level,
            lines: vec![line],
            position,
            first_line_no: location.line_no,
            last_line_no: location.line_no,
            last_position: position,
            first_source_id: location.source_id,
            last_source_id: location.source_id,
            nearest: None,
            member_line_nos: Vec::new(),
            count: 1,
            slot_units: None,
            timeline: timeline::Timeline::default(),
            refugee: false,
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
        let computed;
        let units = if let Some(units) = &self.slot_units {
            units.as_slice()
        } else {
            computed = unit_spans(&self.template);
            computed.as_slice()
        };
        let member_units = line_units.get_or_insert_with(|| unit_spans(line.normalized()));
        admitted_edits_over(
            &self.template,
            units,
            self.first().normalized(),
            line.normalized(),
            member_units,
            line_objects,
        )
    }

    fn add_line_at(
        &mut self,
        line: LogLine,
        location: LineLocation,
        position: usize,
        edits: &[Edit],
    ) {
        self.apply_template_edits(edits);
        self.assert_claim_holds(line.normalized());
        self.level = crate::briefing::Level::most_severe(self.level, line.level);
        self.lines.push(line);
        self.last_line_no = location.line_no;
        self.last_position = position;
        self.last_source_id = location.source_id;
        self.count += 1;
        self.assert_members_held();
    }

    fn is_error_or_warn(&self) -> bool {
        self.level
            .is_some_and(crate::briefing::Level::is_error_or_warn)
    }

    fn assert_members_held(&self) {
        debug_assert_eq!(self.lines.len(), self.count, "a group holds every member");
    }

    fn absorb(&mut self, mut other: PatternGroup) {
        debug_assert_eq!(self.template, other.template);
        self.count += other.count;
        self.level = crate::briefing::Level::most_severe(self.level, other.level);
        self.timeline.absorb(std::mem::take(&mut other.timeline));
        let other_is_later = other.last_position > self.last_position;
        if other_is_later {
            self.last_line_no = other.last_line_no;
            self.last_position = other.last_position;
            self.last_source_id = other.last_source_id;
            self.lines.append(&mut other.lines);
            self.member_line_nos.append(&mut other.member_line_nos);
        } else {
            let after_founder_before_newest = (self.lines.len() - 1).max(1);
            self.lines.splice(
                after_founder_before_newest..after_founder_before_newest,
                other.lines,
            );
            let at = after_founder_before_newest.min(self.member_line_nos.len());
            self.member_line_nos.splice(at..at, other.member_line_nos);
        }
        self.assert_members_held();
    }

    fn apply_template_edits(&mut self, edits: &[Edit]) {
        if edits.is_empty() {
            return;
        }
        apply_edits(&mut self.template, edits);
        self.slot_units = Some(unit_spans(&self.template));
    }

    fn joins_through_slots(
        &self,
        line: &LogLine,
        line_units: &mut Option<Vec<(usize, usize)>>,
        threshold: u8,
    ) -> bool {
        self.slot_units.as_ref().is_some_and(|units| {
            line.anchor == self.first().anchor
                && first_difference_may_vary(&self.template, line.normalized())
                && joins_through_slots(
                    &self.template,
                    units,
                    line.normalized(),
                    line_units.get_or_insert_with(|| unit_spans(line.normalized())),
                    threshold,
                )
        })
    }

    fn assert_claim_holds(&self, joined: &str) {
        debug_assert!(
            template_holds(&self.template, joined),
            "the template does not hold for the line that joined:\n  template: {}\n  joined:   {joined}",
            self.template
        );
        debug_assert!(
            template_holds(&self.template, self.lines[0].normalized()),
            "the template no longer holds for the group's first line:\n  template: {}\n  first:    {}",
            self.template,
            self.lines[0].normalized()
        );
    }

    pub(super) fn template(&self) -> &str {
        &self.template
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
        self.count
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
    buffer: Vec<PatternGroup>,
    group_index: ahash::AHashMap<u64, usize>,
    /// Refugee groups by `number_skeleton` of their founder, as founder
    /// hashes resolved through `group_index`, which stays in step with the
    /// buffer.
    refugee_twins: ahash::AHashMap<u64, Vec<u64>>,
    stats: FoldingStats,
    position_counter: usize,
    batch_buffer: Vec<(String, Option<LineLocation>)>,
    sources: Vec<String>,
    next_json_id: usize,
    input_facts: InputFacts,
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
    #[cfg(feature = "test-hooks")]
    reports_members: bool,
}

enum LineDetection {
    Inline,
    GlobalPool,
    SizedPool(rayon::ThreadPool),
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
    pub(crate) cardinality: ahash::AHashMap<StatsBucket, crate::briefing::ExactThenHll>,
}

impl FoldingStats {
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
    ) -> Option<crate::briefing::Level> {
        let format = crate::briefing::format_from_line(tokens, line);
        let level = crate::briefing::level_from_tokens(tokens, line);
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
        level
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
struct LineRef {
    source: Option<String>,
    line: String,
    line_no: usize,
}

#[derive(Serialize)]
struct TimeRange {
    first_seen: Option<String>,
    last_seen: Option<String>,
    first_line: Option<String>,
    last_line: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bucket_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    buckets: Option<Vec<u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bunched: Option<timeline::Bunched>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename = "group")]
struct GroupRecord {
    id: usize,
    count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    level: Option<&'static str>,
    token_types: Vec<&'static str>,
    normalized: String,
    first: LineRef,
    last: LineRef,
    time_range: TimeRange,
    variation: MaskedRollup,
    #[serde(skip_serializing_if = "Option::is_none")]
    nearest: Option<Nearest>,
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

fn line_stamp(line: &LogLine) -> Option<String> {
    own_timestamp_in(&line.tokens, &line.original).map(str::to_string)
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

pub const DISTILL_FORMS: usize = 6;

pub(crate) const DISTILL_CHEAP_LINE_BYTES: usize = 512;

pub(crate) struct DistillGroup {
    pub template: String,
    pub token_types: Vec<&'static str>,
    pub all_types: Vec<&'static str>,
    pub anchor: u64,
    pub avg_bytes: usize,
    pub kept: Vec<usize>,
    pub capping_extra: Vec<usize>,
    pub count: usize,
    pub distinct_forms: usize,
}

const ROLLUP_TEXT_SAMPLE_THRESHOLD: usize = 3;

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(into = "JsonVariationEntry")]
struct VariationEntry {
    pub distinct_count: usize,
    pub samples: Vec<String>,
    pub capped: bool,
    pub counts: Option<Vec<usize>>,
    pub slots: Option<Vec<VariationEntry>>,
}

#[derive(Serialize)]
struct JsonVariationEntry {
    distinct_count: usize,
    distinct_count_kind: &'static str,
    samples: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sample_counts: Option<Vec<usize>>,
    capped: bool,
    samples_complete: bool,
    omitted_sample_values: Count,
    #[serde(skip_serializing_if = "Option::is_none")]
    slots: Option<Vec<JsonVariationEntry>>,
}

impl From<VariationEntry> for JsonVariationEntry {
    fn from(entry: VariationEntry) -> Self {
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
            samples: entry.samples,
            sample_counts: entry.counts,
            capped: entry.capped,
            slots: entry
                .slots
                .map(|slots| slots.into_iter().map(Self::from).collect()),
        }
    }
}

type GroupRollup = BTreeMap<&'static str, VariationEntry>;

fn is_sample_worthy(token: &Token) -> bool {
    token.facts().sample_worthy
}

fn token_value_string(token: &Token) -> String {
    token.value_string()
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
        Token::KeyValuePair { key, value_type } => {
            fnv1a_fold(&mut h, key.as_bytes());
            fnv1a_fold(&mut h, b"=");
            fnv1a_fold(&mut h, value_type.as_str().as_bytes());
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

pub(super) fn template_holds(template: &str, member: &str) -> bool {
    reads_as(template, member)
        || (shows_every_unit(template, member) && separators_beside_slots_hold(template, member))
}

fn separators_beside_slots_hold(template: &str, member: &str) -> bool {
    let spans = unit_spans(template);
    let member_spans = unit_spans(member);
    for (i, &(at, len)) in spans.iter().enumerate() {
        if &template[at..at + len] != VARIES_MARK {
            continue;
        }
        let beside: String = [i, i + 1]
            .iter()
            .map(|&g| &template[gap_between(&spans, template.len(), g)])
            .collect();
        if separator_bytes(&beside).next().is_none() {
            continue;
        }
        let prev = i
            .checked_sub(1)
            .map(|p| range_text(template, &spans, (p, i)));
        let next = (i + 1 < spans.len()).then(|| range_text(template, &spans, (i + 1, i + 2)));
        for c in 0..=member_spans.len() {
            let prev_here = match prev {
                None => c == 0,
                Some(p) => c > 0 && range_text(member, &member_spans, (c - 1, c)) == p,
            };
            let next_here = match next {
                None => c == member_spans.len(),
                Some(n) => {
                    c < member_spans.len() && range_text(member, &member_spans, (c, c + 1)) == n
                }
            };
            let gap = &member[gap_between(&member_spans, member.len(), c)];
            if prev_here
                && next_here
                && !takes_every_separator(&mut separator_bytes(gap).collect(), &beside)
            {
                return false;
            }
        }
    }
    true
}

fn shows_every_unit(template: &str, member: &str) -> bool {
    let words: Vec<&str> = unit_spans(member)
        .iter()
        .map(|&(at, len)| &member[at..at + len])
        .collect();
    let n = words.len();
    let mut read_shows_from = vec![false; n + 1];
    read_shows_from[n] = true;
    let mut unit_shows_from = vec![false; n + 1];
    for &(at, len) in unit_spans(template).iter().rev() {
        let unit = &template[at..at + len];
        if unit == VARIES_MARK {
            bare_slot_shows(&read_shows_from, &mut unit_shows_from);
        } else if let Some((first, last)) = unit.find(VARIES_MARK).zip(unit.rfind(VARIES_MARK)) {
            let (before, after) = (&unit[..first], &unit[last + VARIES_MARK.len()..]);
            slot_with_text_shows(
                &words,
                before,
                after,
                &read_shows_from,
                &mut unit_shows_from,
            );
        } else {
            literal_shows(&words, unit, &read_shows_from, &mut unit_shows_from);
        }
        std::mem::swap(&mut read_shows_from, &mut unit_shows_from);
    }
    read_shows_from[0]
}

fn bare_slot_shows(read_shows_from: &[bool], unit_shows_from: &mut [bool]) {
    let n = read_shows_from.len() - 1;
    unit_shows_from[n] = read_shows_from[n];
    for j in (0..n).rev() {
        unit_shows_from[j] = read_shows_from[j] || unit_shows_from[j + 1];
    }
}

fn slot_with_text_shows(
    words: &[&str],
    before: &str,
    after: &str,
    read_shows_from: &[bool],
    unit_shows_from: &mut [bool],
) {
    let n = words.len();
    let mut later = false;
    unit_shows_from[n] = false;
    for j in (0..n).rev() {
        let word = words[j];
        let ends_here = word.len() >= before.len() + after.len()
            && word.ends_with(after)
            && read_shows_from[j + 1];
        unit_shows_from[j] = word.starts_with(before) && (ends_here || later);
        later |= word.ends_with(after) && read_shows_from[j + 1];
    }
}

fn literal_shows(
    words: &[&str],
    unit: &str,
    read_shows_from: &[bool],
    unit_shows_from: &mut [bool],
) {
    let n = words.len();
    unit_shows_from[n] = false;
    for j in (0..n).rev() {
        unit_shows_from[j] = words[j] == unit && read_shows_from[j + 1];
    }
}

fn reads_as(template: &str, member: &str) -> bool {
    let mut parts = template.split(VARIES_MARK);
    let Some(mut rest) = member.strip_prefix(parts.next().unwrap_or("")) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

const MAX_PLAIN_WORD_DIFFS: usize = 1;

/// The most different words one slot may hold across the log and still
/// split into one line per word (docs/decisions/lessence-c1p4.md): a few
/// recurring words name different events, many name values of one event.
/// Dev knob: the hidden `LESSENCE_DEV_EVENT_WORDS` overrides it, read once,
/// so a cutoff sweep needs no rebuild.
const MAX_EVENT_WORDS: usize = 6;

fn max_event_words() -> usize {
    static CUTOFF: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CUTOFF.get_or_init(|| {
        std::env::var("LESSENCE_DEV_EVENT_WORDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(MAX_EVENT_WORDS)
    })
}

const MAX_ALIGN_WORDS: usize = 256;

const ALIGN_BAND: usize = 8;

fn alignable(left: usize, right: usize) -> bool {
    left == right
        || (left <= MAX_ALIGN_WORDS && right <= MAX_ALIGN_WORDS)
        || left.abs_diff(right) <= ALIGN_BAND
}

pub(super) fn align_words(left: &[&str], right: &[&str]) -> Vec<Option<usize>> {
    if left.len() == right.len() || !alignable(left.len(), right.len()) {
        return (0..left.len())
            .map(|i| (i < right.len()).then_some(i))
            .collect();
    }
    if left.len() > MAX_ALIGN_WORDS || right.len() > MAX_ALIGN_WORDS {
        return align_banded(left, right, ALIGN_BAND);
    }
    align_exact(left, right)
}

fn align_exact(left: &[&str], right: &[&str]) -> Vec<Option<usize>> {
    let (rows, cols) = (left.len(), right.len());
    let mut lcs = vec![0u16; (rows + 1) * (cols + 1)];
    let idx = |i: usize, j: usize| i * (cols + 1) + j;
    for i in (0..rows).rev() {
        for j in (0..cols).rev() {
            lcs[idx(i, j)] = if left[i] == right[j] {
                lcs[idx(i + 1, j + 1)] + 1
            } else {
                lcs[idx(i + 1, j)].max(lcs[idx(i, j + 1)])
            };
        }
    }
    let mut out = vec![None; rows];
    let (mut i, mut j) = (0, 0);
    while i < rows && j < cols {
        if left[i] == right[j] {
            out[i] = Some(j);
            i += 1;
            j += 1;
        } else if lcs[idx(i + 1, j)] >= lcs[idx(i, j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

const OUTSIDE_BAND: i32 = -1;

struct Band {
    low: isize,
    width: usize,
    cols: usize,
}

impl Band {
    fn new(rows: usize, cols: usize, band: usize) -> Self {
        Self {
            low: cols.min(rows) as isize - rows as isize - band as isize,
            width: rows.abs_diff(cols) + 2 * band + 1,
            cols,
        }
    }

    fn diagonal(&self, i: usize, j: usize) -> Option<usize> {
        let k = j as isize - i as isize - self.low;
        (0..self.width as isize).contains(&k).then_some(k as usize)
    }

    fn cell_in_row(&self, i: usize, j: usize) -> usize {
        debug_assert!(self.columns(i).contains(&j));
        (j as isize - i as isize - self.low) as usize
    }

    fn columns(&self, i: usize) -> std::ops::RangeInclusive<usize> {
        let first = (i as isize + self.low).max(0) as usize;
        let last =
            (i as isize + self.low + self.width as isize - 1).min(self.cols as isize) as usize;
        first..=last
    }
}

fn align_banded(left: &[&str], right: &[&str], band: usize) -> Vec<Option<usize>> {
    let (rows, cols) = (left.len(), right.len());
    debug_assert!(rows.abs_diff(cols) <= band && (rows != cols || band > 0));
    let band = Band::new(rows, cols, band);
    let width = band.width;
    let mut below = vec![OUTSIDE_BAND; width];
    let mut here = vec![OUTSIDE_BAND; width];
    for j in band.columns(rows) {
        below[band.cell_in_row(rows, j)] = 0;
    }
    let mut down = vec![0u64; (rows * width).div_ceil(64)];
    let value =
        |row: &[i32], i: usize, j: usize| band.diagonal(i, j).map_or(OUTSIDE_BAND, |k| row[k]);
    for i in (0..rows).rev() {
        here.fill(OUTSIDE_BAND);
        for j in band.columns(i).rev() {
            let k = band.cell_in_row(i, j);
            here[k] = if j == cols {
                0
            } else if left[i] == right[j] {
                value(&below, i + 1, j + 1) + 1
            } else {
                let (drop_left, drop_right) = (value(&below, i + 1, j), value(&here, i, j + 1));
                if drop_left >= drop_right {
                    let bit = i * width + k;
                    down[bit / 64] |= 1 << (bit % 64);
                }
                drop_left.max(drop_right)
            };
        }
        std::mem::swap(&mut below, &mut here);
    }
    let mut out = vec![None; rows];
    let (mut i, mut j) = (0, 0);
    while i < rows && j < cols {
        if left[i] == right[j] {
            out[i] = Some(j);
            i += 1;
            j += 1;
        } else {
            let bit = i * width + band.diagonal(i, j).expect("the walk stays inside the band");
            if (down[bit / 64] >> (bit % 64)) & 1 == 1 {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    out
}

fn is_field_delimiter(b: u8) -> bool {
    matches!(b, b'=' | b':' | b'[' | b'(')
}

fn is_closing_bracket(b: u8) -> bool {
    matches!(b, b']' | b')')
}

/// A byte both words end with that stays beside the slot, never in it.
fn ends_a_field(b: u8) -> bool {
    is_closing_bracket(b) || b == b':' || b == b';'
}

fn after_last_field_delimiter(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .rposition(|&b| is_field_delimiter(b))
        .map_or(0, |i| i + 1)
}

fn shared_affixes(r: &str, w: &str) -> (usize, usize) {
    let (rb, wb) = (r.as_bytes(), w.as_bytes());
    let common = rb.iter().zip(wb).take_while(|(x, y)| x == y).count();
    let common = common.min(r.len() - 1).min(w.len() - 1);
    let prefix = rb[..common]
        .iter()
        .rposition(|&b| {
            is_field_delimiter(b) || b.is_ascii_whitespace() || matches!(b, b',' | b'{')
        })
        .map_or(0, |i| i + 1);
    let mut suffix = 0;
    while prefix + suffix + 1 < rb.len()
        && prefix + suffix + 1 < wb.len()
        && rb[rb.len() - 1 - suffix] == wb[wb.len() - 1 - suffix]
        && ends_a_field(rb[rb.len() - 1 - suffix])
    {
        suffix += 1;
    }
    let mut shared = suffix;
    while prefix + shared + 1 < rb.len()
        && prefix + shared + 1 < wb.len()
        && rb[rb.len() - 1 - shared] == wb[wb.len() - 1 - shared]
    {
        shared += 1;
    }
    let tail = suffix.max(from_the_first_boundary(rb, shared));
    (prefix, tail.max(after_a_number(rb, wb, prefix, shared)))
}

/// The shared tail kept beside a slot whose two values are each one
/// number-shaped token (`number_len`): all of it but the digits that end
/// the numbers, so `36\nStack` against `112\nStack` varies the number only.
fn after_a_number(rb: &[u8], wb: &[u8], prefix: usize, shared: usize) -> usize {
    let digits = rb[rb.len() - shared..]
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let tail = shared - digits;
    let one_number = |b: &[u8]| number_len(None, &b[prefix..]) == Some(b.len() - prefix - tail);
    if one_number(rb) && one_number(wb) {
        tail
    } else {
        0
    }
}

/// A byte inside one unit that ends a word: a unit may hold a quoted run of
/// words, or a quoted list whose commas and braces did not split it.
fn ends_a_word_inside_a_unit(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b',' | b';' | b'{' | b'}' | b']')
}

/// The shared tail kept beside the slot: from its first word boundary on,
/// so the slot ends where the varying word ends.
fn from_the_first_boundary(bytes: &[u8], shared: usize) -> usize {
    bytes[bytes.len() - shared..]
        .iter()
        .position(|&b| ends_a_word_inside_a_unit(b))
        .map_or(0, |at| shared - at)
}

fn words_at_the_end(bytes: &[u8], shared: usize) -> usize {
    bytes[bytes.len() - shared..]
        .iter()
        .position(u8::is_ascii_whitespace)
        .map_or(0, |at| shared - at)
}

fn kept_affixes(prefix: &str, suffix: &str, w: &str) -> (usize, usize) {
    let (pb, sb, wb) = (prefix.as_bytes(), suffix.as_bytes(), w.as_bytes());
    let common = pb.iter().zip(wb).take_while(|(x, y)| x == y).count();
    let field_prefix = || after_last_field_delimiter(&pb[..common.min(wb.len().saturating_sub(1))]);
    let mut p = if common == pb.len() && wb.len() > pb.len() {
        pb.len()
    } else {
        field_prefix()
    };
    let mut q = 0;
    while q < sb.len() && p + q + 1 < wb.len() && sb[sb.len() - 1 - q] == wb[wb.len() - 1 - q] {
        q += 1;
    }
    while !suffix.is_char_boundary(sb.len() - q) {
        q -= 1;
    }
    if q < sb.len() && sb.iter().any(u8::is_ascii_whitespace) {
        p = field_prefix();
        let brackets = sb[sb.len() - q..]
            .iter()
            .rev()
            .take_while(|&&b| is_closing_bracket(b))
            .count();
        q = brackets.max(words_at_the_end(sb, q));
    }
    (p, q)
}

fn unpaired_quote(r: &str, from: usize, to: usize) -> bool {
    let b = r.as_bytes();
    let (mut every, mut unescaped) = (0usize, 0usize);
    for (i, &c) in b.iter().enumerate().take(to).skip(from) {
        if c == b'"' {
            every += 1;
            if i == 0 || b[i - 1] != b'\\' {
                unescaped += 1;
            }
        }
    }
    every % 2 == 1 || unescaped % 2 == 1
}

fn balance_quotes(r: &str, w: &str, p: usize, q: usize) -> (usize, usize) {
    if !unpaired_quote(r, p, r.len() - q) {
        return (p, q);
    }
    closing_quote_joins_suffix(r, w, p, q)
        .or_else(|| opening_quote_joins_prefix(r, w, p, q))
        .unwrap_or_else(|| slot_covers_quoted_value(r, p, q))
}

fn closing_quote_joins_suffix(r: &str, w: &str, p: usize, q: usize) -> Option<(usize, usize)> {
    let odd = |p: usize, q: usize| unpaired_quote(r, p, r.len() - q);
    let (rb, wb) = (r.as_bytes(), w.as_bytes());
    let mut inner = q;
    while let Some(quote) = r[p..r.len() - inner].rfind('"').map(|at| p + at) {
        let quote = if quote > p && rb[quote - 1] == b'\\' {
            quote - 1
        } else {
            quote
        };
        let keep = r.len() - quote;
        if quote == p || wb.len() <= p + keep || !w.ends_with(&r[quote..]) {
            return None;
        }
        inner = keep;
        if !odd(p, inner) {
            while p + inner + 1 < rb.len()
                && p + inner + 1 < wb.len()
                && rb[rb.len() - 1 - inner] == wb[wb.len() - 1 - inner]
                && is_closing_bracket(rb[rb.len() - 1 - inner])
            {
                inner += 1;
            }
            return Some((p, inner));
        }
    }
    None
}

fn opening_quote_joins_prefix(r: &str, w: &str, p: usize, q: usize) -> Option<(usize, usize)> {
    let odd = |p: usize, q: usize| unpaired_quote(r, p, r.len() - q);
    let wb = w.as_bytes();
    let mut inner = p;
    while let Some(quote) = r[inner..r.len() - q].find('"').map(|at| inner + at) {
        let keep = quote + 1;
        if keep >= r.len() - q || wb.len() <= keep + q || !w.starts_with(&r[..keep]) {
            return None;
        }
        inner = keep;
        if !odd(inner, q) {
            return Some((inner, q));
        }
    }
    None
}

fn slot_covers_quoted_value(r: &str, p: usize, q: usize) -> (usize, usize) {
    let odd = |p: usize, q: usize| unpaired_quote(r, p, r.len() - q);
    let mut outer = p;
    while odd(outer, q) {
        let Some(quote) = r[..outer].rfind('"') else {
            break;
        };
        outer = after_last_field_delimiter(&r.as_bytes()[..quote]);
    }
    if !odd(outer, q) {
        (outer, q)
    } else if !odd(outer, 0) {
        (outer, 0)
    } else {
        (p, q)
    }
}

fn slot_affix(r: &str) -> Option<(&str, &str)> {
    let k = r.find(VARIES_MARK)?;
    Some((&r[..k], &r[k + VARIES_MARK.len()..]))
}

type MemberUnits = (usize, usize);

#[derive(Debug, PartialEq)]
struct UnshownRun {
    before_unit: usize,
    member_units: MemberUnits,
}

#[derive(Debug, Default, PartialEq)]
struct UnitRanges {
    stands_for: Vec<Option<MemberUnits>>,
    unshown: Vec<UnshownRun>,
}

fn unit_ranges(tmpl: &[&str], mem: &[&str], aligned: &[Option<usize>]) -> UnitRanges {
    fn resolve(
        tmpl: &[&str],
        mem: &[&str],
        (t0, t1): (usize, usize),
        (m0, m1): MemberUnits,
        out: &mut [Option<MemberUnits>],
        unshown: &mut Vec<UnshownRun>,
    ) {
        if t0 == t1 {
            if m0 < m1 {
                unshown.push(UnshownRun {
                    before_unit: t0,
                    member_units: (m0, m1),
                });
            }
            return;
        }
        if m0 == m1 {
            out[t0..t1].fill(Some((m0, m0)));
        } else if t1 - t0 == 1 {
            out[t0] = Some((m0, m1));
        } else if t1 - t0 == m1 - m0 {
            for (i, j) in (t0..t1).zip(m0..m1) {
                out[i] = Some((j, j + 1));
            }
        } else {
            let anchor = (t0..t1).find_map(|i| {
                let (prefix, suffix) = slot_affix(tmpl[i])
                    .filter(|(prefix, suffix)| !prefix.is_empty() || !suffix.is_empty())?;
                (m0..m1)
                    .find(|&j| kept_affixes(prefix, suffix, mem[j]) == (prefix.len(), suffix.len()))
                    .map(|j| (i, j))
            });
            if let Some((i, j)) = anchor {
                out[i] = Some((j, j + 1));
                resolve(tmpl, mem, (t0, i), (m0, j), out, unshown);
                resolve(tmpl, mem, (i + 1, t1), (j + 1, m1), out, unshown);
            } else if tmpl[t0..t1].iter().all(|&r| r == VARIES_MARK) {
                read_in_order_into_bare_slots((t0, t1), (m0, m1), out);
            }
        }
    }
    let mut out: Vec<Option<MemberUnits>> = aligned.iter().map(|a| a.map(|j| (j, j + 1))).collect();
    let mut unshown = Vec::new();
    let mut i = 0;
    let mut from = 0;
    while i < aligned.len() {
        if let Some(j) = aligned[i] {
            if from < j {
                unshown.push(UnshownRun {
                    before_unit: i,
                    member_units: (from, j),
                });
            }
            from = j + 1;
            i += 1;
            continue;
        }
        let start = i;
        while i < aligned.len() && aligned[i].is_none() {
            i += 1;
        }
        let to = aligned
            .get(i)
            .copied()
            .flatten()
            .unwrap_or(mem.len())
            .max(from);
        resolve(tmpl, mem, (start, i), (from, to), &mut out, &mut unshown);
        from = to;
    }
    if from < mem.len() {
        unshown.push(UnshownRun {
            before_unit: aligned.len(),
            member_units: (from, mem.len()),
        });
    }
    UnitRanges {
        stands_for: out,
        unshown,
    }
}

fn read_in_order_into_bare_slots(
    (t0, t1): (usize, usize),
    (m0, m1): MemberUnits,
    out: &mut [Option<MemberUnits>],
) {
    for (n, i) in (t0..t1).enumerate() {
        let from = (m0 + n).min(m1);
        let to = if i + 1 == t1 { m1 } else { (from + 1).min(m1) };
        out[i] = Some((from, to));
    }
}

fn range_text<'m>(member: &'m str, spans: &[(usize, usize)], (c, d): (usize, usize)) -> &'m str {
    if c == d {
        return "";
    }
    let (start, _) = spans[c];
    let (at, len) = spans[d - 1];
    &member[start..at + len]
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Edit {
    Vary {
        at: usize,
        len: usize,
    },
    Open {
        at: usize,
        unit_with_separator: String,
    },
    Respace {
        at: usize,
        len: usize,
        with: String,
    },
}

fn gap_between(units: &[(usize, usize)], len: usize, i: usize) -> std::ops::Range<usize> {
    let from = i.checked_sub(1).map_or(0, |b| units[b].0 + units[b].1);
    let to = units.get(i).map_or(len, |&(at, _)| at);
    from..to
}

fn separator_bytes(gap: &str) -> impl Iterator<Item = u8> + '_ {
    gap.bytes()
        .filter(|&b| crate::patterns::is_word_sep(b) && !b.is_ascii_whitespace())
}

fn takes_every_separator(held: &mut Vec<u8>, gap: &str) -> bool {
    let mut left = held.clone();
    for b in separator_bytes(gap) {
        match left.iter().position(|&h| h == b) {
            Some(k) => {
                left.swap_remove(k);
            }
            None => return false,
        }
    }
    *held = left;
    true
}

fn respaced_gap(template: &str, spans: &[(usize, usize)], gap: usize) -> Option<Edit> {
    let range = gap_between(spans, template.len(), gap);
    let with = if gap == 0 || gap == spans.len() {
        ""
    } else {
        " "
    };
    (template[range.clone()] != *with).then(|| Edit::Respace {
        at: range.start,
        len: range.len(),
        with: with.to_string(),
    })
}

#[cfg(test)]
fn template_edits(template: &str, member: &str) -> Option<Vec<Edit>> {
    template_edits_over(template, &unit_spans(template), member, &unit_spans(member))
}

/// `template_edits` with the units of both lines already read.
fn template_edits_over(
    template: &str,
    spans: &[(usize, usize)],
    member: &str,
    member_spans: &[(usize, usize)],
) -> Option<Vec<Edit>> {
    let tmpl: Vec<&str> = spans
        .iter()
        .map(|&(at, len)| &template[at..at + len])
        .collect();
    let mem: Vec<&str> = member_spans
        .iter()
        .map(|&(at, len)| &member[at..at + len])
        .collect();
    if !alignable(tmpl.len(), mem.len()) {
        return None;
    }
    let aligned = align_words(&tmpl, &mem);
    let UnitRanges {
        stands_for: ranges,
        unshown,
    } = if tmpl.len() == mem.len() {
        UnitRanges::default()
    } else {
        unit_ranges(&tmpl, &mem, &aligned)
    };
    let mut unshown = unshown.into_iter().peekable();
    let mut edits = Vec::new();
    let mut shared_atoms = SharedAtoms::new(template, member);
    let mut gap_after: Option<Edit> = None;
    let mut touched_gap: Option<usize> = None;
    for i in 0..=spans.len() {
        if let Some(edit) = gap_after.take() {
            edits.push(edit);
            touched_gap = Some(i);
        }
        while let Some(run) = unshown.next_if(|run| run.before_unit == i) {
            edits.push(slot_opening(
                template,
                spans,
                member,
                member_spans,
                i,
                run.member_units,
            )?);
            touched_gap = Some(i);
        }
        let Some(&(at, len)) = spans.get(i) else {
            break;
        };
        let absent_at = |k: usize| {
            ranges
                .get(k)
                .copied()
                .flatten()
                .is_some_and(|(c, d)| c == d)
        };
        let absent = absent_at(i);
        if absent
            && tmpl[i] != VARIES_MARK
            && absent_run_is_glued_to_a_kept_unit(spans, template.len(), i, absent_at)
        {
            return None;
        }
        let beside_has_separator = |gap: usize| {
            separator_bytes(&template[gap_between(spans, template.len(), gap)])
                .next()
                .is_some()
        };
        if absent && (beside_has_separator(i) || beside_has_separator(i + 1)) {
            if touched_gap != Some(i) {
                edits.extend(respaced_gap(template, spans, i));
            }
            gap_after = respaced_gap(template, spans, i + 1);
        }
        let r = tmpl[i];
        if aligned[i].is_some_and(|j| mem[j] == r) {
            continue;
        }
        if let Some((prefix, suffix)) = slot_affix(r) {
            if prefix.is_empty() && suffix.is_empty() {
                continue;
            }
            let range = match aligned[i] {
                Some(j) => Some((j, j + 1)),
                None => ranges[i],
            };
            let (p, q) = range.map_or((0, 0), |range| {
                let w = range_text(member, member_spans, range);
                let (p, q) = kept_affixes(prefix, suffix, w);
                let (p, q) = balance_quotes(r, w, p, q);
                (p.min(prefix.len()), q.min(suffix.len()))
            });
            if p < prefix.len() || q < suffix.len() {
                edits.push(Edit::Vary {
                    at: at + p,
                    len: len - p - q,
                });
            }
            continue;
        }
        if shared_atoms.keeps(r) {
            continue;
        }
        let partner = aligned[i].or_else(|| match ranges.get(i).copied().flatten() {
            Some((c, d)) if d == c + 1 => Some(c),
            _ => None,
        });
        let (p, q) = partner.map_or((0, 0), |j| {
            let (p, q) = shared_affixes(r, mem[j]);
            balance_quotes(r, mem[j], p, q)
        });
        edits.push(Edit::Vary {
            at: at + p,
            len: len - p - q,
        });
    }
    Some(edits)
}

/// The edits that let `member` join a group with this template and this
/// founder (the group's first line), or `None` when it cannot join. Keys are
/// read off the founder, never off the template, whose slots may hide them.
/// The widened template must still read one value per slot on both the
/// member and the founder, so no edit can hide a key, a separator or a
/// neighbouring word, and no literal can stand that the member lacks.
fn admitted_edits(template: &str, founder: &str, member: &str) -> Option<Vec<Edit>> {
    admitted_edits_over(
        template,
        &unit_spans(template),
        founder,
        member,
        &unit_spans(member),
        &mut None,
    )
    .ok()
}

/// `admitted_edits` with the units of the template and the member already
/// read; the widened template is built in one reused buffer.
fn admitted_edits_over<'m>(
    template: &str,
    spans: &[(usize, usize)],
    founder: &str,
    member: &'m str,
    member_spans: &[(usize, usize)],
    member_objects: &mut Option<Members<'m>>,
) -> Result<Vec<Edit>, Refused> {
    thread_local! {
        static WIDENED: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    }
    let edits = template_edits_over(template, spans, member, member_spans).ok_or(Refused::Unfit)?;
    if object_members_differ_from(founder, member, member_objects) {
        return Err(Refused::Unfit);
    }
    if sign_flipped(founder, member) {
        return Err(Refused::FalseClaim);
    }
    let holds = if edits.is_empty() {
        slots_read_one_value(template, member)
    } else {
        WIDENED.with_borrow_mut(|widened| {
            widened.clear();
            widened.push_str(template);
            apply_edits(widened, &edits);
            slots_read_one_value(widened, member) && slots_read_one_value(widened, founder)
        })
    };
    if holds {
        Ok(edits)
    } else {
        Err(Refused::FalseClaim)
    }
}

/// Whether the two lines hold, at the same word, one word marked `+` and
/// the same word marked `-` (`+sdown` and `-sdown`): a sign flip names the
/// opposite event, never another value of the same one. A line that opens
/// with a lone sign (`+  key: v` and `-  key: v`, a diff's added and
/// removed line) is flipped the same way; a lone sign inside a line
/// (`a + b`) is an operator, not a mark.
fn sign_flipped(founder: &str, member: &str) -> bool {
    fn lead(l: &str) -> Option<&[u8]> {
        l.split_ascii_whitespace().next().map(str::as_bytes)
    }
    if matches!(
        (lead(founder), lead(member)),
        (Some(b"+"), Some(b"-")) | (Some(b"-"), Some(b"+"))
    ) {
        return true;
    }
    founder
        .split_ascii_whitespace()
        .zip(member.split_ascii_whitespace())
        .any(|(a, b)| {
            let (a, b) = (a.as_bytes(), b.as_bytes());
            a.len() == b.len()
                && a.len() > 1
                && matches!((a[0], b[0]), (b'+', b'-') | (b'-', b'+'))
                && a[1].is_ascii_alphabetic()
                && a[1..] == b[1..]
        })
}

/// Why a line does not join a group: it does not fit the group at all, or
/// it fits but the widened template would say something false of a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    Unfit,
    FalseClaim,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Piece<'t> {
    Literal(&'t [u8]),
    Space,
    Slot,
}

/// The template read as literals, whitespace runs and slots, in order,
/// without collecting them.
#[derive(Clone)]
struct Pieces<'t> {
    b: &'t [u8],
    at: usize,
}

impl<'t> Iterator for Pieces<'t> {
    type Item = Piece<'t>;

    fn next(&mut self) -> Option<Piece<'t>> {
        let (b, start) = (self.b, self.at);
        if start >= b.len() {
            return None;
        }
        let mark = VARIES_MARK.as_bytes();
        if b[start..].starts_with(mark) {
            self.at += mark.len();
            return Some(Piece::Slot);
        }
        let space = b[start].is_ascii_whitespace();
        let mut i = start + 1;
        while i < b.len()
            && b[i].is_ascii_whitespace() == space
            && (space || !b[i..].starts_with(mark))
        {
            i += 1;
        }
        self.at = i;
        Some(if space {
            Piece::Space
        } else {
            Piece::Literal(&b[start..i])
        })
    }
}

/// A small set of member positions; it spills to the heap only past its
/// inline room, which one-value slots almost never reach.
struct Positions {
    inline: [usize; 8],
    len: usize,
    spill: Vec<usize>,
}

impl Positions {
    fn new() -> Self {
        Self {
            inline: [0; 8],
            len: 0,
            spill: Vec::new(),
        }
    }

    fn insert(&mut self, at: usize) {
        if self.contains(at) {
            return;
        }
        if self.len < self.inline.len() {
            self.inline[self.len] = at;
            self.len += 1;
        } else {
            self.spill.push(at);
        }
    }

    fn contains(&self, at: usize) -> bool {
        self.inline[..self.len].contains(&at) || self.spill.contains(&at)
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn clear(&mut self) {
        self.len = 0;
        self.spill.clear();
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.inline[..self.len].iter().chain(&self.spill).copied()
    }
}

/// A byte a slot's value never holds outside quotes: whitespace (the next
/// word), a structural separator, or a quote that opens another value.
fn ends_a_bare_value(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b',' | b':' | b';' | b'=' | b'[' | b']' | b'{' | b'}' | b'"'
        )
}

/// Where one value read from `at` may end: nowhere (the slot reads
/// nothing), the close of one quoted string, or anywhere inside one bare
/// word that holds no separator. A colon between digits (`10:30:01`) is
/// part of the number, and a bracket pair glued to the word (`Unknown[13]`)
/// is part of the word, not a list.
fn value_ends(m: &[u8], at: usize, mut end: impl FnMut(usize)) {
    end(at);
    let escaped = m[at..].starts_with(b"\\\"");
    if escaped || m.get(at) == Some(&b'"') {
        let open = if escaped { 2 } else { 1 };
        let mut i = at + open;
        while i < m.len() {
            if escaped && m[i..].starts_with(b"\\\"") {
                end(i + 2);
                return;
            }
            if !escaped && m[i] == b'"' && m[i - 1] != b'\\' {
                end(i + 1);
                return;
            }
            i += 1;
        }
        return;
    }
    let mut depth = 0usize;
    let mut i = at;
    while i < m.len() {
        let digit = |k: usize| m.get(k).is_some_and(u8::is_ascii_digit);
        let inside_a_number = m[i] == b':' && i > at && digit(i - 1) && digit(i + 1);
        let opens_an_index = m[i] == b'[' && i > at;
        let closes_an_index = m[i] == b']' && depth > 0;
        if ends_a_bare_value(m[i]) && !inside_a_number && !opens_an_index && !closes_an_index {
            return;
        }
        if opens_an_index {
            depth += 1;
        } else if closes_an_index {
            depth -= 1;
        }
        i += 1;
        if !inside_a_number && depth == 0 {
            end(i);
        }
    }
}

fn space_run(m: &[u8], at: usize) -> usize {
    m[at..]
        .iter()
        .take_while(|b| b.is_ascii_whitespace())
        .count()
}

/// Whether a slot's value may end at `end`, judged by the piece after the
/// slot: an end the next piece cannot continue from is dropped at once,
/// unless the piece after that is a slot an empty reading may skip to.
fn end_can_continue(
    m: &[u8],
    end: usize,
    after: Option<Piece<'_>>,
    after2: Option<Piece<'_>>,
) -> bool {
    match after {
        None => end == m.len(),
        Some(Piece::Literal(text)) => m[end..].starts_with(text),
        Some(Piece::Space) => {
            after2 == Some(Piece::Slot) || m.get(end).is_some_and(u8::is_ascii_whitespace)
        }
        Some(Piece::Slot) => true,
    }
}

/// Whether two texts are equal once every run of whitespace counts as one:
/// what the slot reading below decides for a template without a slot.
fn same_but_for_space_runs(t: &[u8], m: &[u8]) -> bool {
    let (mut i, mut j) = (0, 0);
    while i < t.len() && j < m.len() {
        let (ts, ms) = (t[i].is_ascii_whitespace(), m[j].is_ascii_whitespace());
        if ts != ms {
            return false;
        }
        if ts {
            i += space_run(t, i);
            j += space_run(m, j);
        } else if t[i] == m[j] {
            i += 1;
            j += 1;
        } else {
            return false;
        }
    }
    i == t.len() && j == m.len()
}

/// Whether `template` reads true on `member` with every slot holding one
/// value: each literal is on the member in order (a run of whitespace
/// stands for any run), and each slot reads one quoted string, one bare
/// word without a separator, or nothing where whitespace stands beside it.
pub(super) fn slots_read_one_value(template: &str, member: &str) -> bool {
    if template == member {
        return true;
    }
    if !template.contains(VARIES_MARK) {
        return same_but_for_space_runs(template.as_bytes(), member.as_bytes());
    }
    let m = member.as_bytes();
    let mut pieces = Pieces {
        b: template.as_bytes(),
        at: 0,
    };
    let mut before_prev = Positions::new();
    let mut prev = Positions::new();
    prev.insert(0);
    let mut next = Positions::new();
    let mut carry = false;
    let mut last: Option<Piece<'_>> = None;
    while let Some(piece) = pieces.next() {
        next.clear();
        if std::mem::take(&mut carry) {
            next.insert(0);
        }
        match piece {
            Piece::Literal(text) => {
                for at in prev.iter() {
                    if m[at..].starts_with(text) {
                        next.insert(at + text.len());
                    }
                }
            }
            Piece::Space => {
                for at in prev.iter() {
                    let run = space_run(m, at);
                    if run > 0 {
                        next.insert(at + run);
                    }
                }
            }
            Piece::Slot => {
                let mut ahead = pieces.clone();
                let (after, after2) = (ahead.next(), ahead.next());
                for at in prev.iter() {
                    value_ends(m, at, |end| {
                        if end_can_continue(m, end, after, after2) {
                            next.insert(end);
                        }
                    });
                }
                if last == Some(Piece::Space) {
                    for at in before_prev.iter() {
                        next.insert(at);
                    }
                } else if last.is_none() && after == Some(Piece::Space) {
                    carry = true;
                }
            }
        }
        if next.is_empty() && prev.is_empty() {
            return false;
        }
        std::mem::swap(&mut before_prev, &mut prev);
        std::mem::swap(&mut prev, &mut next);
        last = Some(piece);
    }
    prev.contains(m.len())
}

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

struct SharedAtoms<'a> {
    template: &'a str,
    member: &'a str,
    same_pci_addresses: Option<bool>,
    same_option_names: Option<bool>,
}

impl<'a> SharedAtoms<'a> {
    fn new(template: &'a str, member: &'a str) -> Self {
        Self {
            template,
            member,
            same_pci_addresses: None,
            same_option_names: None,
        }
    }

    fn keeps(&mut self, unit: &str) -> bool {
        use crate::normalize::{cli_option_names, pci_addresses};
        let (template, member) = (self.template, self.member);
        (is_whole_atom(pci_addresses(unit), unit)
            && *self
                .same_pci_addresses
                .get_or_insert_with(|| same_atoms(pci_addresses(template), pci_addresses(member))))
            || (is_whole_atom(cli_option_names(unit), unit)
                && *self.same_option_names.get_or_insert_with(|| {
                    same_atoms(cli_option_names(template), cli_option_names(member))
                }))
    }
}

fn is_whole_atom<'s>(mut atoms: impl Iterator<Item = regex::Match<'s>>, unit: &str) -> bool {
    atoms
        .next()
        .is_some_and(|m| m.start() == 0 && m.end() == unit.len())
}

fn same_atoms<'s>(
    ours: impl Iterator<Item = regex::Match<'s>>,
    theirs: impl Iterator<Item = regex::Match<'s>>,
) -> bool {
    ours.map(|m| m.as_str()).eq(theirs.map(|m| m.as_str()))
}

fn open_gap(units: &[(usize, usize)], len: usize, i: usize) -> Option<std::ops::Range<usize>> {
    let range = gap_between(units, len, i);
    (i == 0 || i == units.len() || !range.is_empty()).then_some(range)
}

fn absent_run_is_glued_to_a_kept_unit(
    units: &[(usize, usize)],
    len: usize,
    i: usize,
    absent: impl Fn(usize) -> bool,
) -> bool {
    let glued = |gap: usize| open_gap(units, len, gap).is_none();
    (glued(i) && !absent(i - 1)) || (glued(i + 1) && !absent(i + 1))
}

fn slot_opening(
    template: &str,
    spans: &[(usize, usize)],
    member: &str,
    member_spans: &[(usize, usize)],
    t: usize,
    (m0, m1): (usize, usize),
) -> Option<Edit> {
    if spans.is_empty() {
        return None;
    }
    let between = open_gap(spans, template.len(), t)?;
    let before = &member[open_gap(member_spans, member.len(), m0)?];
    let after = &member[open_gap(member_spans, member.len(), m1)?];
    let text = &template[between.clone()];
    if separator_bytes(text).next().is_some() {
        let with = if t == 0 {
            format!("{VARIES_MARK} ")
        } else if t == spans.len() {
            format!(" {VARIES_MARK}")
        } else {
            format!(" {VARIES_MARK} ")
        };
        return Some(Edit::Respace {
            at: between.start,
            len: between.len(),
            with,
        });
    }
    let parts_apart = (t == 0 || !before.is_empty()) && (t == spans.len() || !after.is_empty());
    Some(if parts_apart && text.strip_prefix(before) == Some(after) {
        Edit::Open {
            at: between.start + before.len(),
            unit_with_separator: VARIES_MARK.to_string(),
        }
    } else if t == 0 {
        Edit::Open {
            at: between.end,
            unit_with_separator: format!("{VARIES_MARK}{}", space_beside_slot(text, after)),
        }
    } else {
        Edit::Open {
            at: between.start,
            unit_with_separator: format!("{}{VARIES_MARK}", space_beside_slot(text, before)),
        }
    })
}

fn space_beside_slot<'m>(template_gap: &str, member_gap: &'m str) -> &'m str {
    if template_gap.is_empty()
        && !member_gap.is_empty()
        && separator_bytes(member_gap).next().is_none()
    {
        member_gap
    } else {
        " "
    }
}

fn apply_edits(template: &mut String, edits: &[Edit]) {
    for edit in edits.iter().rev() {
        match edit {
            Edit::Vary { at, len } => template.replace_range(*at..at + len, VARIES_MARK),
            Edit::Open {
                at,
                unit_with_separator,
            } => template.insert_str(*at, unit_with_separator),
            Edit::Respace { at, len, with } => template.replace_range(*at..at + len, with),
        }
    }
}

fn word_unit_spans(s: &str) -> Vec<(usize, usize)> {
    const VALUE_WORDS: usize = 3;
    let mut units: Vec<(usize, usize)> = Vec::with_capacity(16);
    let mut open: Vec<(usize, usize)> = Vec::new();
    let close = |units: &mut Vec<(usize, usize)>, open: &mut Vec<(usize, usize)>| {
        if open.len() <= VALUE_WORDS {
            let (start, _) = open[0];
            let (at, len) = open[open.len() - 1];
            units.push((start, at + len - start));
        } else {
            units.extend(open.iter().copied());
        }
        open.clear();
    };
    for (at, len) in word_spans(s) {
        let quotes = s[at..at + len].bytes().filter(|&b| b == b'"').count();
        if open.is_empty() {
            if quotes % 2 == 1 {
                open.push((at, len));
            } else {
                units.push((at, len));
            }
        } else {
            open.push((at, len));
            if quotes % 2 == 1 {
                close(&mut units, &mut open);
            }
        }
    }
    if !open.is_empty() {
        close(&mut units, &mut open);
    }
    units
}

fn cli_option_units(s: &str, units: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    let options: Vec<_> = crate::normalize::cli_option_names(s).collect();
    if options.is_empty() {
        return units;
    }
    let mut ranges: Vec<_> = options.iter().map(regex::Match::range).collect();
    let mut boundaries: Vec<_> = options.iter().flat_map(|m| [m.start(), m.end()]).collect();
    let (mut opening, mut escaped, mut option_index) = (None, false, 0);
    for (at, byte) in s.bytes().enumerate() {
        if byte == b'"' && !escaped {
            if let Some(start) = opening.take() {
                while option_index < options.len() && options[option_index].start() < start {
                    option_index += 1;
                }
                if option_index < options.len() && options[option_index].end() <= at {
                    ranges.push(start..at + 1);
                    boundaries.extend([start, start + 1, at, at + 1]);
                }
            } else {
                opening = Some(at);
            }
        }
        escaped = byte == b'\\' && !escaped;
    }
    ranges.sort_unstable_by_key(|range| range.start);
    boundaries.sort_unstable();
    boundaries.dedup();
    split_units_at(s, units, &ranges, &boundaries)
}

fn split_units_at(
    s: &str,
    units: Vec<(usize, usize)>,
    ranges: &[std::ops::Range<usize>],
    boundaries: &[usize],
) -> Vec<(usize, usize)> {
    let mut split = Vec::with_capacity(units.len() + boundaries.len());
    let (mut range_index, mut boundary_index) = (0, 0);
    for (at, len) in units {
        while range_index < ranges.len() && ranges[range_index].end <= at {
            range_index += 1;
        }
        if range_index == ranges.len() || ranges[range_index].start >= at + len {
            split.push((at, len));
            continue;
        }
        for (word_at, word_len) in word_spans(&s[at..at + len]) {
            let start = at + word_at;
            let end = start + word_len;
            let mut cursor = start;
            while boundary_index < boundaries.len() && boundaries[boundary_index] <= start {
                boundary_index += 1;
            }
            while boundary_index < boundaries.len() && boundaries[boundary_index] < end {
                let boundary = boundaries[boundary_index];
                split.push((cursor, boundary - cursor));
                cursor = boundary;
                boundary_index += 1;
            }
            split.push((cursor, end - cursor));
        }
    }
    split
}

pub(super) fn unit_spans(s: &str) -> Vec<(usize, usize)> {
    let mut units = word_unit_spans(s);
    if s.contains("HTTP/") {
        let requests: Vec<_> = crate::normalize::quoted_request_templates(s).collect();
        if !requests.is_empty() {
            let mut boundaries: Vec<_> = requests
                .iter()
                .flat_map(|(request, protocol)| {
                    let quote = usize::from(request.as_str().ends_with('"'));
                    [request.start() + 1, protocol.end(), request.end() - quote]
                })
                .collect();
            boundaries.dedup();
            let ranges: Vec<_> = requests
                .iter()
                .map(|(request, _)| request.range())
                .collect();
            units = split_units_at(s, units, &ranges, &boundaries);
        }
    }
    units = cli_option_units(s, units);
    units = number_before_bracket_units(s, units);
    let mut pci = crate::normalize::pci_addresses(s).peekable();
    if pci.peek().is_none() {
        return units;
    }
    let mut split = Vec::with_capacity(units.len() + 4);
    for (at, len) in units {
        let end = at + len;
        let mut cursor = at;
        while let Some(address) = pci.peek() {
            if address.start() >= end {
                break;
            }
            debug_assert!(address.start() >= cursor && address.end() <= end);
            if cursor < address.start() {
                split.push((cursor, address.start() - cursor));
            }
            split.push((address.start(), address.len()));
            cursor = address.end();
            pci.next();
        }
        if cursor < end {
            split.push((cursor, end - cursor));
        }
    }
    split
}

/// A unit that opens with a number glued to a bracket (`1(enp3s0)`) is two
/// units: the number and the bracketed name, so a slot over the number never
/// takes the bracket that separates them.
fn number_before_bracket_units(s: &str, units: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(units.len());
    for (at, len) in units {
        let unit = &s.as_bytes()[at..at + len];
        let digits = unit.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 && digits < len && unit[digits] == b'(' {
            out.push((at, digits));
            out.push((at + digits, len - digits));
        } else {
            out.push((at, len));
        }
    }
    out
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

/// The plain words two lines differ in (`plain_word_diffs_valued`), for two lines that name some of their words as
/// values (`shown_as_a_value`): such a word is a value here too, so the
/// join and the word families read one word test.
fn line_word_diffs(a: &LogLine, b: &LogLine) -> Option<usize> {
    plain_word_diffs_valued(quoted_words_shown(a), quoted_words_shown(b), &|word| {
        shown_as_a_value(a, word) || shown_as_a_value(b, word)
    })
}

fn plain_word_diffs_valued(a: &str, b: &str, value: &dyn Fn(&str) -> bool) -> Option<usize> {
    let mark = |w: &str| !w.bytes().any(|b| b.is_ascii_alphanumeric());
    let numbers_differ = |x: &str, y: &str| {
        matches!(
            (named_number(a, x), named_number(b, y)),
            (Some(p), Some(q)) if p != q
        )
    };
    let differs = |x: &str, y: &str| {
        (mark(x) && mark(y)) || token_words_differ(x, y, value) || numbers_differ(x, y)
    };
    let lone = |x: &str| {
        let is_word = |atom: &str| atom_word(atom).is_some_and(|word| !value(word));
        if one_atom(x) {
            is_word(x)
        } else {
            atoms(x).iter().any(|atom| is_word(atom))
        }
    };
    let ua: Vec<&str> = word_unit_spans(a)
        .into_iter()
        .map(|(at, len)| &a[at..at + len])
        .collect();
    let ub: Vec<&str> = word_unit_spans(b)
        .into_iter()
        .map(|(at, len)| &b[at..at + len])
        .collect();
    if !alignable(ua.len(), ub.len()) {
        return None;
    }
    let aligned = align_words(&ua, &ub);
    let unit_diffs = |x: &str, y: &str| -> usize {
        let xs: Vec<&str> = x.split_whitespace().collect();
        let ys: Vec<&str> = y.split_whitespace().collect();
        let n = xs.len().min(ys.len());
        let mut d = xs
            .iter()
            .zip(&ys)
            .filter(|(p, q)| p != q && differs(p, q))
            .count();
        if xs.len() != ys.len() {
            d += usize::from(xs[n..].iter().chain(&ys[n..]).any(|w| lone(w)));
        }
        d
    };
    let lone_unit = |u: &str, other: &[&str]| {
        u.split_whitespace()
            .any(|w| lone(w) && !other.iter().any(|o| o.split_whitespace().any(|x| x == w)))
    };
    let mut matched_b = vec![false; ub.len()];
    let mut diffs = 0;
    for (i, &x) in ua.iter().enumerate() {
        match aligned[i] {
            Some(j) => {
                matched_b[j] = true;
                if x != ub[j] {
                    if component_names_differ(x, ub[j]) {
                        return None;
                    }
                    diffs += unit_diffs(x, ub[j]);
                }
            }
            None if lone_unit(x, &ub) => diffs += 1,
            None => {}
        }
    }
    Some(
        diffs
            + ub.iter()
                .zip(&matched_b)
                .filter(|(u, m)| !**m && lone_unit(u, &ua))
                .count(),
    )
}

fn named_component(w: &str) -> Option<(&str, &str)> {
    let at = w.rfind("-<")?;
    let (component, tail) = (&w[..at], &w[at + 1..]);
    let close = tail.find('>')?;
    let placeholder = &tail[1..close];
    let is_placeholder = !placeholder.is_empty()
        && placeholder
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'_');
    let bare = component
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
        && component
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    (is_placeholder && bare).then_some((component, tail))
}

fn component_names_differ(a: &str, b: &str) -> bool {
    match (named_component(a), named_component(b)) {
        (Some((ours, our_tail)), Some((theirs, their_tail))) => {
            our_tail == their_tail && ours != theirs
        }
        _ => false,
    }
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

fn within_plain_word_allowance(a: &LogLine, b: &LogLine) -> bool {
    line_word_diffs(a, b).is_some_and(|diffs| diffs <= MAX_PLAIN_WORD_DIFFS)
}

/// Whether one line is the other with one more token of only marks at its
/// end (`tidy.sh[1]:     ---` against an empty `tidy.sh[1]:`): a slot never
/// takes a whole message, so the mark is another message.
fn ends_in_another_mark(a: &str, b: &str) -> bool {
    let (xs, ys): (Vec<&str>, Vec<&str>) = (
        a.split_ascii_whitespace().collect(),
        b.split_ascii_whitespace().collect(),
    );
    let (short, long) = if xs.len() < ys.len() {
        (xs, ys)
    } else {
        (ys, xs)
    };
    long.len() == short.len() + 1
        && long[..short.len()] == short[..]
        && long
            .last()
            .is_some_and(|w| !w.bytes().any(|b| b.is_ascii_alphanumeric()))
}

/// Whether two lines say the same words, so a line may join a group as it
/// arrives: no plain word differs (`line_word_diffs`) and no atom holds
/// another word (`atom_word`). Lines one word apart found a group each; `fold_word_families`
/// folds them back once the log shows that slot holds more than
/// `MAX_EVENT_WORDS` different words.
fn same_event_words(a: &LogLine, b: &LogLine) -> bool {
    line_word_diffs(a, b) == Some(0)
        && !event_words_differ(a, b)
        && !ends_in_another_mark(a.normalized(), b.normalized())
}

/// The atoms of a whitespace word: its pieces between `,` `;` `|`,
/// brackets of every kind, and a joint (`Joints::joins`). A lessence
/// placeholder (`<IP>`) is no bracket:
/// it stays inside its atom, so text glued to it (`embed-<HASH>-mzqtb`) is
/// one value, never words.
/// `{"kind":"Event","verb":"get"}` is the atoms `"kind":"Event"` and
/// `"verb":"get"`; `[mpm_prefork:notice]` is `mpm_prefork:notice`;
/// `active+clean+laggy` is three atoms and `<PATH>+json` two.
fn atoms(w: &str) -> Vec<&str> {
    let bytes = w.as_bytes();
    if !bytes.iter().any(|&b| splits_atoms(b)) && !holds_a_joint(bytes) {
        return if w.is_empty() { Vec::new() } else { vec![w] };
    }
    let mut out = Vec::new();
    let mut start = 0;
    let (mut inside_placeholder_until, mut joints) = (0, Joints::new(bytes));
    for (i, &b) in bytes.iter().enumerate() {
        if i < inside_placeholder_until {
            continue;
        }
        if b == b'<'
            && let Some(len) = placeholder_len(&bytes[i..])
        {
            inside_placeholder_until = i + len;
            continue;
        }
        if splits_atoms(b) || (is_joint_byte(b) && joints.joins(i)) {
            if start < i {
                out.push(&w[start..i]);
            }
            start = i + 1;
        }
    }
    if start < bytes.len() {
        out.push(&w[start..]);
    }
    out
}

/// Whether a whitespace word is one atom, read without splitting it.
fn one_atom(w: &str) -> bool {
    let bytes = w.as_bytes();
    !w.is_empty() && !bytes.iter().any(|&b| splits_atoms(b)) && !holds_a_joint(bytes)
}

/// Whether byte `i` sits in a run of base64 alphabet (`A-Z a-z 0-9 + / =`)
/// of 16 bytes or more that holds a digit, an upper and a lower case letter
/// (`bBRsk29cztUX1kmObfEjdpyHGfY5PBNaNKNY+d7pMCa=`): one encoded value.
#[cfg(test)]
fn in_base64_run(bytes: &[u8], i: usize) -> bool {
    base64_run(bytes, i).1
}

/// The end of the base64-alphabet run byte `i` sits in, and whether that
/// run is one encoded value (`in_base64_run`).
fn base64_run(bytes: &[u8], i: usize) -> (usize, bool) {
    const MIN_RUN: usize = 16;
    let alphabet = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
    let start = bytes[..i]
        .iter()
        .rposition(|b| !alphabet(b))
        .map_or(0, |at| at + 1);
    let end = bytes[i..]
        .iter()
        .position(|b| !alphabet(b))
        .map_or(bytes.len(), |at| i + at);
    let run = &bytes[start..end];
    let encoded = run.len() >= MIN_RUN
        && run.iter().any(u8::is_ascii_digit)
        && run.iter().any(u8::is_ascii_uppercase)
        && run.iter().any(u8::is_ascii_lowercase);
    (end, encoded)
}

fn is_joint_byte(b: u8) -> bool {
    matches!(b, b'+' | b'#' | b'&' | b'?') || is_glue_byte(b)
}

/// A separator that joins a word to a value only where one side is a
/// placeholder's edge (`Joints::joins`): a backtick, `/` `*` `:` `~` `%`.
fn is_glue_byte(b: u8) -> bool {
    matches!(b, b'`' | b'/' | b'*' | b':' | b'~' | b'%')
}

/// Whether a word holds a joint (`Joints::joins`) anywhere.
fn holds_a_joint(bytes: &[u8]) -> bool {
    let mut joints = Joints::new(bytes);
    bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| is_joint_byte(b) && joints.joins(i))
}

/// The joints of one word, read left to right: the base64 verdict of a run
/// is taken once and reused for every `+` inside that run.
struct Joints<'a> {
    bytes: &'a [u8],
    run_end: usize,
    run_is_base64: bool,
}

impl<'a> Joints<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            run_end: 0,
            run_is_base64: false,
        }
    }

    /// A `+` `#` `&` or `?` between two pieces of text, each side a
    /// letter, a digit or a placeholder's edge (`active+clean`,
    /// `<PATH>+json`, `md/pyimpl#CPython`, `timeout=60&watch=True`): the
    /// pieces are read one by one, so a word joined to values is still a
    /// word. A sign that opens a number (`+0000`) or stands alone (`"+`)
    /// joins nothing, and neither does a `+` inside a base64 run
    /// (`in_base64_run`).
    ///
    /// A glue byte (`is_glue_byte`) joins only a placeholder to a letter:
    /// `<IP>:renew`, `<IP>/renew`, `renew~<IP>`. A `:` joins only a
    /// placeholder to the letter after it, since a word before `:<IP>` is
    /// a key (`keys_differ`). Two values glued (`<IP>:<PORT>`,
    /// `<IP>/24`), digits (`12:34`), text between two letters
    /// (`"kind":"Event"`, `a/b`) and a `/` in a word of more than one
    /// (a path or a URL: `/var/<UUID>/volumes`) join nothing.
    fn joins(&mut self, i: usize) -> bool {
        let bytes = self.bytes;
        let b = bytes[i];
        if is_glue_byte(b) {
            let (Some(&before), Some(&after)) = (
                i.checked_sub(1).and_then(|at| bytes.get(at)),
                bytes.get(i + 1),
            ) else {
                return false;
            };
            let only_slash = || {
                let at = |found: Option<usize>| found == Some(i);
                at(bytes.iter().position(|&c| c == b'/'))
                    && at(bytes.iter().rposition(|&c| c == b'/'))
            };
            if b == b'/' && !only_slash() {
                return false;
            }
            let value_then_word = before == b'>' && after.is_ascii_alphabetic();
            let word_then_value = b != b':' && before.is_ascii_alphabetic() && after == b'<';
            return value_then_word || word_then_value;
        }
        let between_pieces = is_joint_byte(b)
            && i > 0
            && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'>')
            && bytes
                .get(i + 1)
                .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'<');
        if !between_pieces || b != b'+' {
            return between_pieces;
        }
        if i >= self.run_end {
            (self.run_end, self.run_is_base64) = base64_run(bytes, i);
        }
        !self.run_is_base64
    }
}

fn splits_atoms(b: u8) -> bool {
    matches!(
        b,
        b',' | b';' | b'|' | b'{' | b'}' | b'[' | b']' | b'(' | b')' | b'<' | b'>'
    )
}

/// The length of the placeholder `<UPPER_1>` that `bytes` opens with.
fn placeholder_len(bytes: &[u8]) -> Option<usize> {
    let name = bytes[1..]
        .iter()
        .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || **b == b'_')
        .count();
    (name > 0 && bytes.get(name + 1) == Some(&b'>')).then_some(name + 2)
}

/// The word an atom holds for the count of a slot (lessence-c1p4), the one
/// definition the join and the word families share: punctuation, quotes and
/// marks stripped from both ends, then the value after its keys
/// (`op=login`, `"kind":"Event"`, `mpm_prefork:notice`,
/// `"x.io/decision":"allow"`), when that value is a plain letter word
/// (`plain_letter_word`). A placeholder, a number, a path, an id or a host
/// is a value: None. A bare number that names an action is a word of its
/// line, not of its atom (`named_number`).
fn atom_word(atom: &str) -> Option<&str> {
    if atom.contains('<') {
        return None;
    }
    if let Some(mark) = sign_mark(atom) {
        return Some(mark);
    }
    let (key, value) = key_and_value(atom);
    let lead = atom.len()
        - atom
            .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
            .len();
    let after_key = if key.is_empty() {
        atom
    } else {
        &atom[lead + key.len()..]
    };
    let unescaped;
    let readable = if value.contains('\\') {
        unescaped = value.replace('\\', "");
        unescaped.as_str()
    } else {
        value
    };
    let word = if after_key.contains('/') {
        let raw = after_key.trim_start_matches([':', '=', '"', '\'']);
        key.is_empty() && !raw.starts_with('/') && slashed_letter_word(readable)
    } else {
        plain_letter_word(readable)
    };
    word.then_some(value)
}

/// A bare number after `key=`, read with its key as one word (`syscall=59`,
/// `exit=-2`). A number under a `key:` (JSON, `count:0`), a quoted one
/// (`"arguments":"5"`), one glued to letters (`osd.4`, a copy of one
/// program, decision 5) or one without a key stays a value.
fn keyed_number(atom: &str) -> Option<&str> {
    let (key, value) = key_and_value(atom);
    if key.is_empty() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let start = key.as_ptr() as usize - atom.as_ptr() as usize;
    let at = value.as_ptr() as usize - atom.as_ptr() as usize;
    atom[..at]
        .trim_end_matches('-')
        .ends_with('=')
        .then(|| &atom[start..at + value.len()])
}

/// Whether a whitespace word holds a number as its value at the side that
/// faces its neighbour: `Sys=<NUMBER>`, `lag=12`, `5`.
fn holds_a_number(atom: &str) -> bool {
    let value = atom
        .rsplit(['=', ':'])
        .next()
        .unwrap_or(atom)
        .trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '\\' | ',' | ';' | '{' | '}' | '[' | ']' | '(' | ')'
            )
        });
    let digits = value.strip_prefix('-').unwrap_or(value);
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        || value == "<NUMBER>"
        || value == "<DECIMAL>"
}

/// The word a whitespace word of `text` holds as a number naming an
/// action (decision 6 of docs/decisions/lessence-c1p4.md), if it is one: a
/// bare number after `key=` (`keyed_number`) that stands between two words,
/// neither a number (`arch=c000003e syscall=59 success=yes`). Such a number
/// is a word of the line, so the count across the log decides it as it
/// decides any word: a few that recur split, many fold. A number beside
/// another number is a measurement in a run of them (`Sys=<NUMBER> NumGC=10
/// Goroutines=<NUMBER>`, lessence-ssz) and stays a value, and so does one
/// that opens or closes the line (`request failed id=3`), the place of an id
/// or a result. `word` is a slice of `text` that starts where one of its
/// whitespace words starts; only that word and its two neighbours are read,
/// so a line is never split into a list of words for this.
fn named_number<'a>(text: &str, word: &'a str) -> Option<&'a str> {
    if !ends_in_a_keyed_number(word) {
        return None;
    }
    let space = |c: char| c.is_ascii_whitespace();
    let bytes = text.as_bytes();
    let at = (word.as_ptr() as usize).checked_sub(text.as_ptr() as usize)?;
    if at == 0 || at >= bytes.len() || !bytes[at - 1].is_ascii_whitespace() {
        return None;
    }
    let end = bytes[at..]
        .iter()
        .position(u8::is_ascii_whitespace)
        .map_or(bytes.len(), |n| at + n);
    let whole = &text[at..end];
    if !one_atom(whole) || keyed_number(whole).is_none() {
        return None;
    }
    let before = text[..at].trim_end_matches(space);
    let previous = &before[before.rfind(space).map_or(0, |i| i + 1)..];
    let after = text[end..].trim_start_matches(space);
    let next = &after[..after.find(space).unwrap_or(after.len())];
    let numeric_end = atoms(previous).last().is_some_and(|a| holds_a_number(a));
    let numeric_start = atoms(next).first().is_some_and(|a| holds_a_number(a));
    (!previous.is_empty() && !next.is_empty() && !numeric_end && !numeric_start)
        .then(|| keyed_number(word))
        .flatten()
}

/// Whether a word ends the way every `keyed_number` ends: `=`, any `-`,
/// digits, then only marks (`syscall=59`, `exit=-2"`). Read from the end
/// without splitting the word, so most words are passed over at once.
fn ends_in_a_keyed_number(word: &str) -> bool {
    let bytes = word.as_bytes();
    let mut i = bytes.len();
    while i > 0 && !bytes[i - 1].is_ascii_alphanumeric() {
        i -= 1;
    }
    let digits_end = i;
    while i > 0 && bytes[i - 1].is_ascii_digit() {
        i -= 1;
    }
    if i == digits_end {
        return false;
    }
    while i > 0 && bytes[i - 1] == b'-' {
        i -= 1;
    }
    i > 0 && bytes[i - 1] == b'='
}

/// The offsets in `text` of each whitespace word that is a number naming an
/// action (`named_number`).
#[cfg(test)]
fn named_numbers(text: &str) -> Vec<usize> {
    text.split_ascii_whitespace()
        .filter(|w| named_number(text, w).is_some())
        .map(|w| w.as_ptr() as usize - text.as_ptr() as usize)
        .collect()
}

/// Two or more parts joined by `/` that name the event: compact letter
/// parts, digits inside allowed (`text/rodata`, `k8s/app`), or a label key
/// or plugin path that holds a dotted name (`apps.kubernetes.io/pod-index`,
/// `kubernetes.io/configmap`). A path that opens with `/`, a part that
/// opens or closes with a digit, and a plain `namespace/name` with dashes
/// (`system/serving-cert`, a resource) are values, and so is any value
/// under a key (`PVC="grafana/grafana"`).
fn slashed_letter_word(v: &str) -> bool {
    let compact = |part: &str| {
        part.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
            && part.bytes().last().is_some_and(|b| b.is_ascii_alphabetic())
            && part.bytes().all(|b| b.is_ascii_alphanumeric())
    };
    let qualified = |part: &str| part.contains('.') && plain_letter_word(part);
    v.contains('/')
        && (v.split('/').all(compact)
            || (v.split('/').any(qualified) && v.split('/').all(plain_letter_word)))
}

/// The sign a keyed value holds when it is only sign marks
/// (`"msg":"- f:x"` against `"msg":"+ f:x"`): a removed and an added line
/// are two events, so the mark is a word of the line, never a value.
fn sign_mark(atom: &str) -> Option<&str> {
    let at = atom.rfind([':', '='])?;
    let mark = atom[at + 1..].trim_matches(['"', '\'']);
    let key = atom[..at].trim_matches(|c: char| !c.is_ascii_alphanumeric());
    (!mark.is_empty()
        && mark
            .bytes()
            .all(|b| matches!(b, b'+' | b'-' | b'*' | b'>' | b'!' | b'~'))
        && key_like(key))
    .then_some(mark)
}

/// The key an atom's value sits under, when it is a plain letter word:
/// `"worker count"=1` and `"worker topaz"=1` hold one value under two keys,
/// so they say other words.
fn atom_key(atom: &str) -> Option<&str> {
    if atom.contains('<') {
        return None;
    }
    let (key, _) = key_and_value(atom);
    let last = key.rsplit([':', '=']).next().unwrap_or(key);
    let last = last.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    (!last.contains('/') && plain_letter_word(last)).then_some(last)
}

/// The last key before an atom's first placeholder, when the text before
/// it holds a key's `:` or `=` and that key is a plain letter word
/// (`"JTI=<UUID>"`, `"unix:<PATH>"`, `"url":"grpc:<IP>` holds `grpc`,
/// `a3="TERM=xterm-<SUFFIX>"` holds `TERM`): the value holds the
/// placeholder, the key is a word.
fn key_before_a_placeholder(atom: &str) -> Option<&str> {
    let before = &atom[..atom.find('<')?];
    let keys = &before[..before.rfind([':', '='])?];
    let last = keys.rsplit([':', '=']).next().unwrap_or(keys);
    let last = last.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    plain_letter_word(last).then_some(last)
}

/// Whether two atoms hold their values under two different plain keys:
/// both values literal (`atom_key`), or both placeholders
/// (`key_before_a_placeholder`).
fn keys_differ(ours: &str, theirs: &str) -> bool {
    matches!((atom_key(ours), atom_key(theirs)), (Some(a), Some(b)) if a != b)
        || matches!(
            (key_before_a_placeholder(ours), key_before_a_placeholder(theirs)),
            (Some(a), Some(b)) if a != b
        )
}

/// An atom split into the keys in front and the value after them, both
/// stripped of quotes and marks: `msg='op=login` is (`msg='op`, `login`),
/// `a::b::c` (a qualified name, not keys) is (``, `a::b::c`).
fn key_and_value(atom: &str) -> (&str, &str) {
    let outside = |c: char| !c.is_ascii_alphanumeric();
    let trimmed = atom.trim_matches(outside);
    let bytes = trimmed.as_bytes();
    let mut value_at = 0;
    for (at, &b) in bytes.iter().enumerate() {
        let separates = match b {
            b'=' => true,
            b':' => !bytes[at..].starts_with(b"::") && !bytes[..at].ends_with(b":"),
            _ => false,
        };
        if separates {
            if !key_like(trimmed[value_at..at].trim_matches(outside)) {
                break;
            }
            value_at = at;
        }
    }
    (
        trimmed[..value_at].trim_matches(outside),
        trimmed[value_at..].trim_matches(outside),
    )
}

/// A key in front of a value: no space, opening with a letter or `_`,
/// made of letters, digits and `_ - . /` (`x.io/decision`).
fn key_like(k: &str) -> bool {
    k.bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
}

/// A plain letter word: letters with `-`, `_` or `'` inside and no digit
/// (`can't`, `judge's`), or a qualified name joined by `.` or `::` whose
/// parts each open and close with a letter and hold two characters or more,
/// digits inside allowed (`org.infinispan.cluster`, `io.k8s.pod`,
/// `Gitlab::Memory::Watchdog`; `x.y`, `v1.2.3`, `img.v2` and
/// `br0.IPv6` are values); a host the detectors recognised is a placeholder
/// by now.
fn plain_letter_word(v: &str) -> bool {
    let part = |p: &str| {
        let b = p.as_bytes();
        b.first().is_some_and(u8::is_ascii_alphabetic)
            && b.last().is_some_and(u8::is_ascii_alphabetic)
            && b.iter()
                .all(|c| c.is_ascii_alphabetic() || matches!(c, b'-' | b'_' | b'\''))
    };
    let qualified_part = |p: &str| {
        let b = p.as_bytes();
        b.len() >= 2
            && b[0].is_ascii_alphabetic()
            && b[b.len() - 1].is_ascii_alphabetic()
            && b.iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'\''))
    };
    if v.contains(':') {
        v.split("::").flat_map(|p| p.split('.')).all(qualified_part)
    } else if v.contains('.') {
        v.split('.').all(qualified_part)
    } else {
        part(v)
    }
}

/// Whether two whitespace words say other words (`atom_word`, the one word
/// test of the join and the word families): at one atom a word against
/// another word or against a value. Two values never differ here, so a
/// token with a digit (`caja01`, `v1beta1`, `lxc0a1b:`) folds as a value.
fn token_words_differ(x: &str, y: &str, value: &dyn Fn(&str) -> bool) -> bool {
    if one_atom(x) && one_atom(y) {
        return valued_word(x, value) != valued_word(y, value)
            || keys_differ(x, y)
            || name_against_placeholder(x, y);
    }
    let (xs, ys) = (atoms(x), atoms(y));
    if xs.len() == ys.len() {
        xs.iter().zip(&ys).any(|(ours, theirs)| {
            ours != theirs
                && (valued_word(ours, value) != valued_word(theirs, value)
                    || keys_differ(ours, theirs)
                    || name_against_placeholder(ours, theirs))
        })
    } else {
        !xs.iter()
            .filter_map(|atom| valued_word(atom, value))
            .eq(ys.iter().filter_map(|atom| valued_word(atom, value)))
    }
}

/// `atom_word`, unless `value` names that word a value.
/// Whether two values read as two names: a literal value that opens with a
/// letter (`serial8250`) against a placeholder a detector made of the other
/// (`<FQDN>`). Literal values against literal values, and numbers against
/// placeholders, stay one value (`caja01`/`cf1c22`, `9f0600`/`<HASH>`).
fn name_against_placeholder(ours: &str, theirs: &str) -> bool {
    let class = |atom: &str| {
        let bare = atom.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '<' && c != '>');
        if bare.starts_with('<') && placeholder_len(bare.as_bytes()) == Some(bare.len()) {
            return Some(false);
        }
        let named = !atom.contains('<')
            && bare.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
            && bare.bytes().all(|b| b.is_ascii_alphanumeric());
        named.then_some(true)
    };
    matches!((class(ours), class(theirs)), (Some(a), Some(b)) if a != b)
}

fn valued_word<'a>(atom: &'a str, value: &dyn Fn(&str) -> bool) -> Option<&'a str> {
    atom_word(atom).filter(|word| !value(word))
}

/// Whether `word` is a value `line` itself shows as a recognised
/// name-class value elsewhere: a name, namespace, pod name, host, email or
/// UUID token holds it, whole or as the segment the detector replaced
/// (`/namespaces/<NAME>/` beside `"namespace":"orchard"`). A path that
/// merely ends in the word says nothing about it: when in doubt, split.
fn shown_as_a_value(line: &LogLine, word: &str) -> bool {
    let marks = line.value_marks(value_segment_marks);
    if marks.binary_search(&segment_mark(word)).is_err() {
        return false;
    }
    value_segments(line).any(|segment| segment == word)
}

/// The segments `shown_as_a_value` compares a word with: each name-class
/// token's text, split at `/ : = " '`.
fn value_segments(line: &LogLine) -> impl Iterator<Item = &str> {
    line.tokens
        .iter()
        .filter_map(|token| match token {
            Token::Name(held)
            | Token::KubernetesNamespace(held)
            | Token::KubernetesName(held)
            | Token::PodName(held)
            | Token::Fqdn(held)
            | Token::SyslogHost(held)
            | Token::Email(held)
            | Token::Uuid(held) => Some(held.as_str()),
            _ => None,
        })
        .flat_map(|held| held.split(['/', ':', '=', '"', '\'']))
}

/// `segment_mark` of every value segment of the line, sorted: a word whose
/// mark is missing is no segment, so most words are ruled out without
/// reading the tokens again. A mark that is found is checked against the
/// segments themselves.
fn value_segment_marks(line: &LogLine) -> Box<[u64]> {
    let mut marks: Vec<u64> = value_segments(line).map(segment_mark).collect();
    marks.sort_unstable();
    marks.dedup();
    marks.into_boxed_slice()
}

fn segment_mark(segment: &str) -> u64 {
    segment.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// `atom_word` for an atom of `line`, unless the line shows that word as a
/// recognised value elsewhere.
fn line_word<'a>(line: &LogLine, atom: &'a str) -> Option<&'a str> {
    atom_word(atom).filter(|word| !shown_as_a_value(line, word))
}

/// Whether two whitespace words of as many atoms hold, at one atom, two
/// different words.
fn atoms_differ(ours: &str, our_line: &LogLine, theirs: &str, their_line: &LogLine) -> bool {
    let (our_atoms, their_atoms) = (atoms(ours), atoms(theirs));
    our_atoms.len() == their_atoms.len()
        && our_atoms.iter().zip(&their_atoms).any(|(mine, other)| {
            mine != other
                && (keys_differ(mine, other)
                    || matches!(
                        (line_word(our_line, mine), line_word(their_line, other)),
                        (Some(left), Some(right)) if left != right
                    ))
        })
}

/// Whether two lines of as many words hold, at one atom, two different
/// words (`line_word`). Lines of other lengths are left to
/// `line_word_diffs`, which aligns them: read by position, an inserted
/// value would set every later word against its neighbour.
fn event_words_differ(a: &LogLine, b: &LogLine) -> bool {
    let (ours, theirs) = (quoted_words_shown(a), quoted_words_shown(b));
    let (xs, ys) = (
        ours.split_ascii_whitespace(),
        theirs.split_ascii_whitespace(),
    );
    xs.clone().count() == ys.clone().count()
        && xs.zip(ys).any(|(x, y)| {
            x != y
                && (atoms_differ(x, a, y, b)
                    || matches!(
                        (named_number(ours, x), named_number(theirs, y)),
                        (Some(p), Some(q)) if p != q
                    ))
        })
}

/// The line as the word test reads it: each `<QUOTED_STRING>` whose original
/// quoted text is one word (`"kubernetes.io/host-path"`, `"cache"`) shown
/// as that text, since a quoted value is a slot like any other
/// (docs/decisions/lessence-c1p4.md, #3). Quoted text with a space, or one
/// that reads as a value, stays the placeholder. The quoted tokens a line
/// kept literal are passed over in order; when the rest do not pair one to
/// one with the placeholders, the line is read as it is.
fn quoted_words_shown(line: &LogLine) -> &str {
    line.word_view(restored_words)
}

/// `quoted_words_shown` built: `None` when no placeholder is restored.
fn restored_words(line: &LogLine) -> Option<String> {
    const PLACEHOLDER: &str = "<QUOTED_STRING>";
    let words = placeholder_words(line)?;
    if words.iter().all(Option::is_none) {
        return None;
    }
    let text = line.normalized();
    let mut shown = String::with_capacity(text.len());
    let mut pieces = text.split(PLACEHOLDER);
    shown.push_str(pieces.next().unwrap_or_default());
    for (piece, word) in pieces.zip(words) {
        shown.push_str(word.unwrap_or(PLACEHOLDER));
        shown.push_str(piece);
    }
    Some(shown)
}

/// The original text behind each `<QUOTED_STRING>` of the line, in order,
/// where that text is one word (`quoted_words_shown`); `None` for one that
/// stays a value. `None` overall when the line has no such placeholder, or
/// when its quoted tokens, the ones it kept literal passed over, do not
/// pair one to one with its placeholders.
fn placeholder_words(line: &LogLine) -> Option<Vec<Option<&str>>> {
    const PLACEHOLDER: &str = "<QUOTED_STRING>";
    let text = line.normalized();
    if !text.contains(PLACEHOLDER) {
        return None;
    }
    let word_without_a_space = |raw: &str| atom_word(raw).is_some();
    let quoted = || {
        line.tokens.iter().filter_map(|token| match token {
            Token::QuotedString(raw) => Some(raw.as_str()),
            _ => None,
        })
    };
    if !quoted().any(word_without_a_space) {
        return None;
    }
    let mut words = Vec::new();
    let mut rest = text;
    for raw in quoted() {
        let Some(at) = rest.find(PLACEHOLDER) else {
            break;
        };
        if let Some(kept) = rest[..at].find(raw) {
            rest = &rest[kept + raw.len()..];
            continue;
        }
        let one_word = word_without_a_space(raw) && line_word(line, raw).is_some();
        words.push(one_word.then_some(raw));
        rest = &rest[at + PLACEHOLDER.len()..];
    }
    (words.len() == text.matches(PLACEHOLDER).count()).then_some(words)
}

/// Whether two lines name different words behind the same
/// `<QUOTED_STRING>` (`placeholder_words`): two groups that converged on
/// one template are still two events when one says
/// `"kubernetes.io/host-path"` where the other says `"kubernetes.io/empty-dir"`,
/// unless the line shows that word as a value elsewhere (`line_word`).
fn quoted_words_differ(a: &LogLine, b: &LogLine) -> bool {
    let (Some(ours), Some(theirs)) = (placeholder_words(a), placeholder_words(b)) else {
        return false;
    };
    ours.len() == theirs.len()
        && ours.iter().zip(&theirs).any(|(x, y)| {
            let x = x.and_then(|x| line_word(a, x));
            let y = y.and_then(|y| line_word(b, y));
            matches!((x, y), (Some(x), Some(y)) if x != y)
        })
}

/// What an atom of a founder must equal for two founders to be one word
/// apart: a word itself, a value any value, a mark itself.
fn atom_skeleton(atom: &str, word: Option<&str>) -> u64 {
    const A_VALUE: u64 = 0;
    const A_NAME_VALUE: u64 = 1;
    match word {
        Some(word) => fnv1a(word.as_bytes()),
        None if atom.bytes().any(|b| b.is_ascii_alphanumeric()) => {
            let (_, value) = key_and_value(atom);
            let a_name = !atom.contains('<')
                && value
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic());
            if a_name { A_NAME_VALUE } else { A_VALUE }
        }
        None => fnv1a(atom.as_bytes()),
    }
}

/// The word of a value seat: a family's members that hold a value where
/// the others hold words. It is no word of the count.
const A_VALUE_SEAT: u64 = 0;

/// One seat per distinct word of `line`: (the line with every atom that
/// holds the word masked, the word, the group). A slot is every place a
/// line shows its word (`"name":"orbit"` and `\"orbit\" not found`), so
/// founders that share the first differ in that slot only, and the seats
/// of a family count its distinct words. A whitespace word that is one
/// value (`caja01`, `PF_INET6`) takes a value seat at its place, so once
/// the words of that slot fold, the founders holding a value there fold
/// with them. The masked line is a sum over the atoms, so masking costs
/// only the atoms masked: O(atoms).
fn word_seats(line: &LogLine, group: u32, seats: &mut Vec<(u64, u64, u32)>) {
    const ODD: u64 = 0x9e37_79b9_7f4a_7c15;
    const MASKED: u64 = 0x5bd1_e995_c3a5_c85c;
    let mut atom_count = 0usize;
    let mut whole: u64 = 0;
    let mut weight: u64 = 1;
    let mut masks: ahash::AHashMap<&str, u64> = ahash::AHashMap::new();
    let mut values: Vec<u64> = Vec::new();
    let text = quoted_words_shown(line);
    for token in text.split_ascii_whitespace() {
        let parts = atoms(token);
        let lone_value = parts.len() == 1;
        let named_word = named_number(text, token);
        for part in parts {
            let word = line_word(line, part).or(named_word);
            let skeleton = atom_skeleton(part, word);
            whole = whole.wrapping_add(skeleton.wrapping_mul(weight));
            let delta = MASKED.wrapping_sub(skeleton).wrapping_mul(weight);
            match word {
                Some(word) => {
                    let at = masks.entry(word).or_insert(0);
                    *at = at.wrapping_add(delta);
                }
                None if lone_value && part.bytes().any(|b| b.is_ascii_alphanumeric()) => {
                    values.push(delta);
                }
                None => {}
            }
            weight = weight.wrapping_mul(ODD);
            atom_count += 1;
        }
    }
    let seat = |delta: u64| {
        let mut key = FNV_OFFSET;
        for piece in [line.anchor, atom_count as u64, whole.wrapping_add(delta)] {
            fnv1a_fold(&mut key, &piece.to_le_bytes());
        }
        key
    };
    let mut words: Vec<(&str, u64)> = masks.into_iter().collect();
    words.sort_unstable();
    for (word, delta) in words {
        seats.push((seat(delta), fnv1a(word.as_bytes()), group));
    }
    for delta in values {
        seats.push((seat(delta), A_VALUE_SEAT, group));
    }
}

/// The host's template widened, one edit at a time, to hold every distinct
/// member of `guest`; None when one of them cannot be held truly.
fn widened_to_take(host: &PatternGroup, guest: &PatternGroup) -> Option<String> {
    widened_over(&host.template, host.first().normalized(), guest)
}

/// `template` widened, one edit at a time, to hold every distinct member of
/// `guest` against the host's founder; None when one cannot be held truly.
fn widened_over(template: &str, founder: &str, guest: &PatternGroup) -> Option<String> {
    let mut template = template.to_string();
    let mut seen: HashSet<u64> = HashSet::with_capacity(guest.lines.len());
    for line in &guest.lines {
        if seen.insert(line.hash) {
            let edits = admitted_edits(&template, founder, line.normalized())?;
            apply_edits(&mut template, &edits);
        }
    }
    Some(template)
}

fn seed_for_group(normalized: &str) -> u64 {
    fnv1a(normalized.as_bytes())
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
        ) {
            out.push_str(name);
            out.push('×');
            out.push_str(&entry.distinct_count.to_string());
            if entry.capped {
                out.push('+');
            }
            if let Some(counts) = &entry.counts {
                out.push_str(" {");
                let shown: Vec<String> = entry
                    .samples
                    .iter()
                    .zip(counts)
                    .map(|(s, n)| format!("{}×{n}", truncate_sample(s)))
                    .collect();
                out.push_str(&shown.join(", "));
                if entry.distinct_count > entry.samples.len() {
                    out.push_str(", …");
                }
                out.push('}');
            } else if entry.distinct_count <= inline_threshold
                && !entry.capped
                && !entry.samples.is_empty()
            {
                out.push_str(" {");
                let truncated: Vec<String> =
                    entry.samples.iter().map(|s| truncate_sample(s)).collect();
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
            let name = name.to_lowercase();
            match &entry.slots {
                Some(slots) => {
                    for (i, slot) in slots.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        push_entry(&mut out, &name, slot, inline_threshold);
                    }
                }
                None => push_entry(&mut out, &name, entry, inline_threshold),
            }
        }
    }

    out.push(']');
    out
}

#[derive(Debug)]
enum Accumulator {
    Values(HashSet<String>),
    Hashes(HashSet<u64>),
}

impl Accumulator {
    fn len(&self) -> usize {
        match self {
            Self::Values(s) => s.len(),
            Self::Hashes(s) => s.len(),
        }
    }
}

fn insert_within_cap<T: Eq + std::hash::Hash>(set: &mut HashSet<T>, value: T, cap: usize) -> bool {
    if set.len() >= cap && !set.contains(&value) {
        return false;
    }
    set.insert(value);
    true
}

struct RollupComputer {
    k: usize,
    distinct_cap: usize,
}

impl RollupComputer {
    fn new(k: usize, distinct_cap: usize) -> Self {
        Self { k, distinct_cap }
    }

    fn with_defaults() -> Self {
        Self::new(ROLLUP_K, ROLLUP_DISTINCT_CAP)
    }

    fn accumulate_tokens(&self, lines: &[LogLine], per_type: &mut PerType) {
        let capacity_hint = lines.len().min(self.distinct_cap);

        for line in lines {
            for token in &line.tokens {
                let name = token_type_name(token);
                let sample_worthy = is_sample_worthy(token);

                let entry = per_type.entry(name).or_insert_with(|| TypeValues {
                    values: if sample_worthy {
                        Accumulator::Values(HashSet::with_capacity(capacity_hint))
                    } else {
                        Accumulator::Hashes(HashSet::with_capacity(capacity_hint))
                    },
                    capped: false,
                });

                if entry.capped {
                    continue;
                }

                let kept = match &mut entry.values {
                    Accumulator::Values(s) => {
                        insert_within_cap(s, token_value_string(token), self.distinct_cap)
                    }
                    Accumulator::Hashes(s) => {
                        insert_within_cap(s, hash_token_value(token), self.distinct_cap)
                    }
                };
                entry.capped = !kept;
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
        let tmpl_words = &template.words;
        let member: Vec<&str> = units
            .iter()
            .map(|&(at, len)| &normalized[at..at + len])
            .collect();
        let aligned = align_words(tmpl_words, &member);
        let mut ranges = None;
        for (s, &(i, k, q)) in template.slots.iter().enumerate() {
            let range = match aligned[i] {
                Some(j) => Some((j, j + 1)),
                None => ranges
                    .get_or_insert_with(|| unit_ranges(tmpl_words, &member, &aligned).stands_for)
                    [i],
            };
            let value = match range.filter(|&(from, to)| from < to) {
                Some(range) => {
                    let w = range_text(normalized, units, range);
                    let prefix = &tmpl_words[i][..k];
                    let suffix = &tmpl_words[i][tmpl_words[i].len() - q..];
                    w.strip_prefix(prefix)
                        .and_then(|v| v.strip_suffix(suffix))
                        .unwrap_or(w)
                }
                None => ABSENT,
            };
            slot_mut(varies, s).add(value, count, self.distinct_cap);
        }
    }

    fn compute(&self, group: &PatternGroup) -> GroupRollup {
        let mut per_type = PerType::new();
        self.accumulate_tokens(&group.lines, &mut per_type);
        let mut varies = SlotCounts::new();
        let template = group.template();
        self.accumulate_varies(&group.lines, template, &mut varies);
        self.finalize(per_type, varies, template, group.first().normalized())
    }

    fn finalize(
        &self,
        per_type: PerType,
        varies: SlotCounts,
        template: &str,
        seed_key: &str,
    ) -> GroupRollup {
        let mut rng = ChaCha8Rng::seed_from_u64(seed_for_group(seed_key));
        let mut out: GroupRollup = BTreeMap::new();
        for (name, TypeValues { values, capped }) in per_type {
            let distinct_count = values.len();
            let samples = match values {
                Accumulator::Values(s) => {
                    let mut distinct: Vec<String> = s.into_iter().collect();
                    distinct.sort();
                    let drawn_refs: Vec<&String> =
                        distinct.choose_multiple(&mut rng, self.k).collect();
                    let mut drawn: Vec<String> = drawn_refs.into_iter().cloned().collect();
                    drawn.sort();
                    drawn
                }
                Accumulator::Hashes(_) => Vec::new(),
            };
            out.insert(
                name,
                VariationEntry {
                    distinct_count,
                    samples,
                    capped,
                    counts: None,
                    slots: None,
                },
            );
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
                        pooled.add(value, n, self.distinct_cap);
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
        let distinct_count = counts.len();
        let mut by_count: Vec<(String, usize)> = counts.into_iter().collect();
        by_count.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        if by_count.len() > self.k {
            let rarest = by_count.pop().expect("more than k");
            by_count.truncate(self.k - 1);
            by_count.push(rarest);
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
    let mut template = group.lines[0].normalized().to_string();
    chosen.insert(0);
    for (idx, line) in group.lines.iter().enumerate().skip(1) {
        if line.hash == group.lines[0].hash {
            continue;
        }
        let edits = admitted_edits(&template, group.lines[0].normalized(), line.normalized())
            .unwrap_or_default();
        if edits.is_empty() {
            continue;
        }
        apply_edits(&mut template, &edits);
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
    for (idx, line) in group.lines.iter().enumerate() {
        if !seen.insert(line.hash) {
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

        Self {
            config,
            normalizer,
            detection,
            buffer: Vec::new(),
            group_index: ahash::AHashMap::new(),
            refugee_twins: ahash::AHashMap::new(),
            stats: FoldingStats::default(),
            position_counter: 0,
            batch_buffer: Vec::new(),
            sources: Vec::new(),
            next_json_id: 0,
            input_facts: InputFacts::default(),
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
            #[cfg(feature = "test-hooks")]
            reports_members: std::env::var_os("LESSENCE_TEST_MEMBERS").is_some_and(|v| v == "1"),
        }
    }

    fn keeps_member_line_nos(&self) -> bool {
        #[cfg(feature = "test-hooks")]
        if self.reports_members {
            return true;
        }
        self.config.group_sink.is_distilling()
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
    }

    pub fn register_source(&mut self, source: String) -> SourceId {
        let id = u32::try_from(self.sources.len()).expect("too many input files");
        self.sources.push(source);
        SourceId(id)
    }

    fn source_name(&self, source_id: SourceId) -> Option<String> {
        if source_id == SourceId::STDIN {
            None
        } else {
            self.sources.get(source_id.0 as usize).cloned()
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
            let normalized_line = self.ingest(line.to_string())?;
            return self.place_line(normalized_line, location);
        }
        self.batch_buffer.push((line.to_string(), location));
        if self.batch_buffer.len() >= BATCH_LINES {
            self.process_batch()?;
        }
        Ok(())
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
    ) {
        let mut edits = Vec::new();
        let mut false_claim = false;
        let mut refused_by = None;
        let match_index = if let Some(&idx) = self.group_index.get(&normalized_line.hash) {
            Some(idx)
        } else {
            let mut line_units: Option<Vec<(usize, usize)>> = None;
            let mut line_objects = None;
            let threshold = self.config.threshold;
            let found = self.buffer.iter().position(|group| {
                if group.refugee {
                    return false;
                }
                let first = group.first();
                let similar = self.normalizer.are_similar(&normalized_line, first)
                    || (group.slot_units.is_some()
                        && group.joins_through_slots(&normalized_line, &mut line_units, threshold));
                similar
                    && same_event_words(&normalized_line, first)
                    && match group.edits_for(&normalized_line, &mut line_units, &mut line_objects) {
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
            });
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

        let member_line_no = self
            .keeps_member_line_nos()
            .then(|| location.map_or(self.position_counter, |l| l.line_no));

        if let Some(index) = match_index {
            if let Some(epoch) = epoch {
                self.buffer[index]
                    .timeline
                    .record(epoch.seconds, epoch.clock);
            }
            let location = location
                .unwrap_or_else(|| LineLocation::new(SourceId::STDIN, self.position_counter));
            self.buffer[index].add_line_at(
                normalized_line,
                location,
                self.position_counter,
                &edits,
            );
            if let Some(line_no) = member_line_no {
                self.buffer[index].member_line_nos.push(line_no);
            }
            if !edits.is_empty() && !self.config.group_sink.is_distilling() {
                self.absorb_groups_the_slots_cover(index);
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
            let mut group = if let Some(location) = location {
                PatternGroup::new_at(normalized_line, self.position_counter, location)
            } else {
                PatternGroup::new(normalized_line, self.position_counter)
            };
            group.nearest = nearest;
            group.refugee = false_claim;
            if let Some(epoch) = epoch {
                group.timeline.record(epoch.seconds, epoch.clock);
            }
            if let Some(line_no) = member_line_no {
                group.member_line_nos.push(line_no);
            }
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
            merged.template.clone_from(&template);
            let survivor = &mut self.buffer[keep];
            survivor.slot_units = Some(unit_spans(&template));
            survivor.template = template;
            survivor.absorb(merged);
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
        let founder = guest.first();
        let mut founder_units = None;
        let covered = host.joins_through_slots(founder, &mut founder_units, self.config.threshold)
            && same_event_words(founder, host.first());
        if !covered {
            return None;
        }
        widened_to_take(host, guest)
    }

    /// The groups one word apart folded into one wherever that word's slot
    /// holds more than `MAX_EVENT_WORDS` different words across the log
    /// (docs/decisions/lessence-c1p4.md); a slot with fewer keeps one group
    /// per word, each with its own count, lines, times and variation.
    /// `groups` come in founding order and the earliest founder of a family
    /// hosts it, so the result does not depend on the order of the input
    /// beyond who founded first. One seat per event word of each founder,
    /// sorted: O(W log W) in the words of the founders.
    fn fold_word_families(&self, groups: Vec<PatternGroup>) -> Vec<PatternGroup> {
        let cutoff = max_event_words();
        let mut seats: Vec<(u64, u64, u32)> = Vec::new();
        for (i, group) in groups.iter().enumerate() {
            if !group.refugee {
                word_seats(group.first(), i as u32, &mut seats);
            }
        }
        seats.sort_unstable();
        let mut families: Vec<Vec<(usize, u64)>> = seats
            .chunk_by(|a, b| a.0 == b.0)
            .filter(|family| {
                family
                    .chunk_by(|a, b| a.1 == b.1)
                    .filter(|word| word[0].1 != A_VALUE_SEAT)
                    .count()
                    > cutoff
            })
            .map(|family| {
                let mut members: Vec<(usize, u64)> =
                    family.iter().map(|s| (s.2 as usize, s.1)).collect();
                members.sort_unstable();
                members.dedup_by_key(|member| member.0);
                members
            })
            .collect();
        if families.is_empty() {
            return groups;
        }
        families.sort_unstable();
        let mut seated: Vec<Option<PatternGroup>> = groups.into_iter().map(Some).collect();
        let mut hosted = vec![false; seated.len()];
        for family in &families {
            let Some(&(host, host_word)) = family.iter().find(|m| seated[m.0].is_some()) else {
                continue;
            };
            let host_group = seated[host].as_ref().expect("a host is seated");
            let mut template = host_group.template.clone();
            let mut taken: Vec<usize> = Vec::new();
            let mut words: HashSet<u64> = HashSet::new();
            words.insert(host_word);
            for &(at, word) in family {
                if at == host || hosted[at] {
                    continue;
                }
                let Some(guest) = seated[at].as_ref() else {
                    continue;
                };
                if let Some(widened) = self.word_family_template(host_group, &template, guest) {
                    template = widened;
                    taken.push(at);
                    words.insert(word);
                }
            }
            words.remove(&A_VALUE_SEAT);
            if words.len() <= cutoff {
                continue;
            }
            hosted[host] = true;
            let mut host_group = seated[host].take().expect("a host stays seated");
            host_group.slot_units = Some(unit_spans(&template));
            host_group.template.clone_from(&template);
            for at in taken {
                let mut guest = seated[at].take().expect("a taken guest is seated");
                guest.template.clone_from(&template);
                for line in &guest.lines {
                    host_group.assert_claim_holds(line.normalized());
                }
                host_group.absorb(guest);
            }
            seated[host] = Some(host_group);
        }
        seated.into_iter().flatten().collect()
    }

    /// `template`, the host's template as the family has widened it so far,
    /// widened further to take every member of `guest`: a group whose
    /// founder is one plain word from the host's and joins it as a line
    /// would have on arrival (`MAX_PLAIN_WORD_DIFFS`). Only the members that
    /// pass this count toward the cutoff: a word whose line cannot join is no
    /// word of the slot that folds.
    fn word_family_template(
        &self,
        host: &PatternGroup,
        template: &str,
        guest: &PatternGroup,
    ) -> Option<String> {
        let founder = guest.first();
        let joins = self.normalizer.are_similar(founder, host.first())
            || host.joins_through_slots(founder, &mut None, self.config.threshold);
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
            template: group.template().to_string(),
            token_types: structure.into_iter().collect(),
            all_types: all_types.into_iter().collect(),
            anchor: group.first().anchor,
            avg_bytes: group.lines.iter().map(|l| l.original.len()).sum::<usize>()
                / group.lines.len().max(1),
            kept: Vec::new(),
            capping_extra: Vec::new(),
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
            record.kept.clone_from(&group.member_line_nos);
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
            .filter_map(|i| group.member_line_nos.get(*i).copied())
            .collect();
        record.kept.sort_unstable();

        if forms.count > ROLLUP_DISTINCT_CAP && record.avg_bytes <= DISTILL_CHEAP_LINE_BYTES {
            record.capping_extra = forms
                .past_the_kept_forms
                .iter()
                .filter_map(|i| group.member_line_nos.get(*i).copied())
                .collect();
            record.capping_extra.sort_unstable();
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
        let mut founded = std::mem::take(&mut self.buffer);
        founded.sort_by_key(|group| group.position);
        self.buffer = self.fold_word_families(founded);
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

    fn drain_rendered(&mut self) -> Result<Vec<Rendered>> {
        if !self.batch_buffer.is_empty() {
            self.process_batch()?;
        }

        let mut output = Vec::new();
        self.fix_timeline_grid();

        self.group_index.clear();
        self.refugee_twins.clear();
        let mut groups: Vec<PatternGroup> = std::mem::take(&mut self.buffer);
        groups.sort_by_key(|group| group.position);
        let groups = self.merge_converged(groups);

        for group in groups {
            if let Dispatched::Shown(rendered) = self.format_group_dispatch(&group)? {
                output.push(rendered);
            }
        }
        if self.is_json_output() {
            self.json_groups_emitted += output.len();
        }

        Ok(output)
    }

    fn merge_converged(&self, groups: Vec<PatternGroup>) -> Vec<PatternGroup> {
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
        let mut groups_with_counts: Vec<(usize, PatternGroup)> =
            all_groups.into_iter().map(|g| (g.count(), g)).collect();

        groups_with_counts.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.template().cmp(b.1.template()))
        });

        let total_groups = groups_with_counts.len();
        let total_input_lines = self.stats.total_lines;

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

        let fit_truncated = match fit_budget {
            Some(budget) if output.len() > budget => {
                let show = budget.saturating_sub(1);
                let truncated = output.len() - show;
                output.truncate(show);
                self.json_omitted_error_warn += error_warn_shown[show..]
                    .iter()
                    .filter(|&&severe| severe)
                    .count();
                truncated
            }
            _ => 0,
        };
        let lines_covered: usize = output.iter().map(|(c, _)| c).sum();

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
            coverage_pct: if total_input_lines > 0 {
                (lines_covered as f64 / total_input_lines as f64 * 100.0) as usize
            } else {
                0
            },
            fit_truncated,
        })
    }

    fn count_pattern_types(&mut self, tokens: &[Token]) {
        for token in tokens {
            let bucket = token.facts().stats_bucket;
            self.stats.bump(bucket);
            self.stats
                .cardinality
                .entry(bucket)
                .or_default()
                .insert(hash_token_value(token));
        }
    }

    fn process_batch(&mut self) -> Result<()> {
        let batch = std::mem::take(&mut self.batch_buffer);
        let processed_lines = self.parallel_pattern_detection(&batch)?;
        for (processed_line, (_, location)) in processed_lines.into_iter().zip(&batch) {
            self.place_line(processed_line, *location)?;
        }
        Ok(())
    }

    fn parallel_pattern_detection(
        &self,
        lines: &[(String, Option<LineLocation>)],
    ) -> Result<Vec<LogLine>> {
        use rayon::prelude::*;

        let detect = || {
            lines
                .par_iter()
                .map(|(line, _)| self.ingest(line.clone()))
                .collect::<Result<Vec<_>, _>>()
        };
        let processed_lines: Vec<LogLine> = match &self.detection {
            LineDetection::SizedPool(pool) => pool.install(detect)?,
            LineDetection::GlobalPool => detect()?,
            LineDetection::Inline => lines
                .iter()
                .map(|(line, _)| self.ingest(line.clone()))
                .collect::<Result<Vec<_>, _>>()?,
        };

        Ok(processed_lines)
    }

    #[cfg(test)]
    fn sequential_clustering(&mut self, normalized_line: LogLine) -> Result<()> {
        self.place_line(normalized_line, None)
    }

    fn place_line(
        &mut self,
        mut normalized_line: LogLine,
        location: Option<LineLocation>,
    ) -> Result<()> {
        self.position_counter += 1;
        if !normalized_line.tokens.is_empty() {
            self.stats.patterns_detected += 1;
            self.count_pattern_types(&normalized_line.tokens);
        }
        normalized_line.level = self
            .stats
            .record_briefing_line(&normalized_line.tokens, &normalized_line.original);
        let epoch = self
            .stats
            .record_span(&normalized_line.tokens, &normalized_line.original);

        self.cluster_line_timed(normalized_line, location, epoch);
        Ok(())
    }

    pub fn set_overview_omitted_error_warn(&mut self, omitted: usize) {
        self.json_omitted_error_warn = omitted;
    }

    pub fn get_stats(&self) -> &FoldingStats {
        &self.stats
    }

    pub fn input_degraded_codes(&self) -> Vec<&'static str> {
        self.input_facts.degraded_codes()
    }
}

mod render;
mod timeline;

use render::{Dispatched, MaskedRollup, Rendered};
pub use render::{MarkdownEntry, SummaryRequest};

#[cfg(test)]
mod tests;
