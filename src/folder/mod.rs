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
    members: Membership,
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
            members: Membership::founded(recording, location.line_no),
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
        self.members.add(location.line_no);
        self.assert_members_held();
    }

    fn is_error_or_warn(&self) -> bool {
        self.level
            .is_some_and(crate::briefing::Level::is_error_or_warn)
    }

    fn assert_members_held(&self) {
        debug_assert_eq!(self.lines.len(), self.count(), "a group holds every member");
    }

    fn absorb(&mut self, mut other: PatternGroup) {
        debug_assert_eq!(self.template, other.template);
        self.level = crate::briefing::Level::most_severe(self.level, other.level);
        self.timeline.absorb(std::mem::take(&mut other.timeline));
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
    #[cfg(any(test, feature = "test-hooks"))]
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
            #[cfg(any(test, feature = "test-hooks"))]
            reports_members: std::env::var_os("LESSENCE_TEST_MEMBERS").is_some_and(|v| v == "1"),
        }
    }

    fn member_recording(&self) -> Recording {
        #[cfg(any(test, feature = "test-hooks"))]
        if self.reports_members {
            return Recording::Listing;
        }
        if self.config.group_sink.is_distilling() {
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
    /// per word, each with its own count, lines, times and variation. The
    /// census (`census.rs`) decides which founders share a slot, whether the
    /// slot holds enough words and which founder hosts each family; this
    /// applies its answer. `groups` come in founding order.
    fn fold_word_families(&self, groups: Vec<PatternGroup>) -> Vec<PatternGroup> {
        let families =
            Census::of(groups.iter().map(|g| (!g.refugee).then(|| g.first()))).families();
        if families.is_empty() {
            return groups;
        }
        let mut seated: Vec<Option<PatternGroup>> = groups.into_iter().map(Some).collect();
        let mut hosted = vec![false; seated.len()];
        for family in &families {
            let Some(host) = family.host(|at| seated[at].is_some()) else {
                continue;
            };
            let host_group = seated[host.0].as_ref().expect("a host is seated");
            let mut template = host_group.template.clone();
            let open = |at: usize| !hosted[at] && seated[at].is_some();
            let joins = |at: usize| {
                let guest = seated[at].as_ref().expect("an open guest is seated");
                let widened = self.word_family_template(host_group, &template, guest);
                widened.map(|widened| template = widened).is_some()
            };
            let Some(taken) = family.fold(host, open, joins) else {
                continue;
            };
            let host = host.0;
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

    /// The end-of-run fold of word families applied to the buffer, in
    /// founding order.
    fn fold_word_families_in_buffer(&mut self) {
        let mut founded = std::mem::take(&mut self.buffer);
        founded.sort_by_key(|group| group.position);
        self.buffer = self.fold_word_families(founded);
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
        record.kept.sort_unstable();

        if forms.count > ROLLUP_DISTINCT_CAP && record.avg_bytes <= DISTILL_CHEAP_LINE_BYTES {
            record.capping_extra = forms
                .past_the_kept_forms
                .iter()
                .filter_map(|i| group.members.line_nos().get(*i).copied())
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

mod census;
mod members;
mod render;
mod template;
mod timeline;
mod words;

#[cfg(test)]
use census::MAX_EVENT_WORDS;
use census::{Census, within_plain_word_allowance};
use members::{Membership, Recording};

use render::{Dispatched, MaskedRollup, Rendered};
pub use render::{MarkdownEntry, SummaryRequest};
#[cfg(test)]
use template::{ALIGN_BAND, marked, slots_read_one_value, template_edits};
use template::{
    Edit, Refused, admitted_edits, admitted_edits_over, align_words, alignable, apply_edits,
    range_text, slot_affix, template_holds, unit_ranges, unit_spans, word_unit_spans,
};
use words::{atoms, event_words_differ, line_word, named_number, one_atom};

#[cfg(test)]
mod test_view;
#[cfg(test)]
mod tests;
