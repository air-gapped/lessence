use ahash::{AHashMap, AHashSet};
use serde::Serialize;

use crate::patterns::Token;

const TOP_TEMPLATES_TRACKED_CAP: usize = 8192;

const LEVEL_FALLBACK_SCAN_BYTES: usize = 64;

const TOP_TEMPLATES_SHOWN: usize = 10;

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Briefing {
    pub source: Option<String>,
    pub lines: usize,
    pub span: Span,
    pub format: FormatSniff,
    pub levels: Levels,
    pub templates: TopTemplates,
    pub tokens: Vec<TokenClass>,
    pub histogram: Option<Histogram>,
}

/// The log's time span. `first` and `last` are the earliest and the latest
/// stamp, as written, among the lines whose stamps read on one clock (the
/// clock most stamped lines read on); `first_line` and `last_line` are the
/// stamps on the first and the last stamped line, whatever their order.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Span {
    pub first: Option<String>,
    pub last: Option<String>,
    pub first_line: Option<String>,
    pub last_line: Option<String>,
    pub duration_seconds: Option<u64>,
    pub lines_per_second: Option<f64>,
    pub stamped_lines: usize,
    pub compared_lines: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_time_order: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub year_known: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_known: Option<bool>,
    /// Stamps read on another clock than the span's, which are never
    /// compared with it (a stamp with no zone or no year cannot be placed
    /// against one that states it): each clock's own earliest and latest.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_clocks: Vec<OtherClock>,
}

/// The stamps of one clock the span is not read on.
#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct OtherClock {
    pub lines: usize,
    pub first: Option<String>,
    pub last: Option<String>,
    pub year_known: bool,
    pub zone_known: bool,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Histogram {
    pub bucket_seconds: u64,
    pub buckets: Vec<u64>,
    pub lines: u64,
    pub busiest_index: usize,
    pub busiest_count: u64,
    pub busiest_pct: f64,
}

#[derive(Debug, Default)]
pub struct HistogramBuilder {
    bucket_seconds: u64,
    buckets: AHashMap<i64, u64>,
}

pub(crate) const HISTOGRAM_BUCKET_CAP: usize = 4096;

impl HistogramBuilder {
    pub fn record(&mut self, epoch: i64) {
        if self.bucket_seconds == 0 {
            self.bucket_seconds = 1;
        }
        let key = epoch.div_euclid(self.bucket_seconds as i64);
        *self.buckets.entry(key).or_insert(0) += 1;
        while self.buckets.len() > HISTOGRAM_BUCKET_CAP {
            let old = std::mem::take(&mut self.buckets);
            self.bucket_seconds *= 2;
            for (k, v) in old {
                *self.buckets.entry(k.div_euclid(2)).or_insert(0) += v;
            }
        }
    }

    pub(crate) fn grid(&self, first_epoch: i64, last_epoch: i64) -> Option<Grid> {
        if self.buckets.is_empty() {
            return None;
        }
        const DISPLAY_BUCKETS: i64 = 24;
        let span = (last_epoch - first_epoch).max(0);
        let display_bucket_seconds = (span / DISPLAY_BUCKETS + 1).max(self.bucket_seconds as i64);
        let num_buckets = (span / display_bucket_seconds + 1).clamp(1, DISPLAY_BUCKETS) as usize;
        Some(Grid {
            origin: first_epoch,
            bucket_seconds: display_bucket_seconds,
            len: num_buckets,
            collected_seconds: self.bucket_seconds,
        })
    }

    /// The buckets between the earliest and the latest stamp; the busiest
    /// share is out of every input line, stamped or not.
    pub fn build(
        &self,
        first_epoch: i64,
        last_epoch: i64,
        total_lines: usize,
    ) -> Option<Histogram> {
        let grid = self.grid(first_epoch, last_epoch)?;
        let mut buckets = vec![0u64; grid.len];
        for (&key, &count) in &self.buckets {
            buckets[grid.index(key)] += count;
        }

        let (busiest_index, &busiest_count) = buckets
            .iter()
            .enumerate()
            .max_by_key(|&(_, &c)| c)
            .unwrap_or((0, &0));
        let lines: u64 = buckets.iter().sum();

        Some(Histogram {
            bucket_seconds: grid.bucket_seconds as u64,
            buckets,
            lines,
            busiest_index,
            busiest_count,
            busiest_pct: pct(busiest_count as usize, total_lines),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Grid {
    pub origin: i64,
    pub bucket_seconds: i64,
    pub len: usize,
    pub collected_seconds: u64,
}

impl Grid {
    pub(crate) fn index(&self, key: i64) -> usize {
        self.index_at(key * self.collected_seconds as i64)
    }

    pub(crate) fn index_at(&self, start: i64) -> usize {
        let offset = (start - self.origin).max(0);
        ((offset / self.bucket_seconds) as usize).min(self.len - 1)
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct FormatSniff {
    pub json: usize,
    pub logfmt: usize,
    pub plain: usize,
    pub dominant: &'static str,
    pub mixed: bool,
}

#[derive(Serialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Levels {
    pub fatal: usize,
    pub error: usize,
    pub warn: usize,
    pub info: usize,
    pub debug: usize,
    pub trace: usize,
    pub lines_with_level: usize,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct TopTemplates {
    pub total_groups: usize,
    pub shown: Vec<TemplateEntry>,
    pub shown_share_pct: f64,
    pub truncated: bool,
    pub singletons: usize,
    pub singleton_pct: f64,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct TemplateEntry {
    pub count: usize,
    pub pct: f64,
    pub template: String,
    pub first_epoch: Option<i64>,
    pub last_epoch: Option<i64>,
    pub span_seconds: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TokenClass {
    pub class: &'static str,
    pub occurrences: usize,
    pub distinct: Distinct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Distinct {
    Exact(u64),
    Estimated(u64),
}

impl Distinct {
    pub fn value(self) -> u64 {
        match self {
            Self::Exact(n) | Self::Estimated(n) => n,
        }
    }

    pub fn is_exact(self) -> bool {
        matches!(self, Self::Exact(_))
    }
}

impl Serialize for TokenClass {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut record = serializer.serialize_struct("TokenClass", 4)?;
        record.serialize_field("class", self.class)?;
        record.serialize_field("occurrences", &self.occurrences)?;
        record.serialize_field("distinct", &self.distinct.value())?;
        record.serialize_field("distinct_exact", &self.distinct.is_exact())?;
        record.end()
    }
}

pub(crate) fn token_classes_by_occurrence(
    classes: impl IntoIterator<Item = TokenClass>,
) -> Vec<TokenClass> {
    let mut tokens: Vec<TokenClass> = classes.into_iter().filter(|t| t.occurrences > 0).collect();
    tokens.sort_by(|a, b| {
        b.occurrences
            .cmp(&a.occurrences)
            .then_with(|| a.class.cmp(b.class))
    });
    tokens
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatClass {
    Json,
    Logfmt,
    Plain,
}

fn is_json_line(line: &str) -> bool {
    let t = line.trim();
    let b = t.as_bytes();
    matches!(
        (b.first(), b.last()),
        (Some(b'{'), Some(b'}')) | (Some(b'['), Some(b']'))
    ) && serde_json::from_str::<serde::de::IgnoredAny>(t).is_ok()
}

pub(crate) fn format_from_line(tokens: &[Token], line: &str) -> FormatClass {
    if is_json_line(line)
        || tokens
            .iter()
            .any(|t| matches!(t, Token::EmbeddedJson(payload) if is_json_line(payload)))
    {
        return FormatClass::Json;
    }
    const LOGFMT_MIN_KEY_VALUE_TOKENS: usize = 2;
    let kv_pairs = tokens
        .iter()
        .filter(|t| matches!(t, Token::KeyValuePair { .. }))
        .count();
    if kv_pairs >= LOGFMT_MIN_KEY_VALUE_TOKENS {
        FormatClass::Logfmt
    } else {
        FormatClass::Plain
    }
}

#[cfg(test)]
pub(crate) fn level_from_tokens(tokens: &[Token], line: &str) -> Option<Level> {
    line_level(tokens, line).map(|(level, _)| level)
}

/// The line's level, and whether it was inferred from the shape of the
/// message (`level_from_message_shape`) rather than read from a level field
/// or word the line states where levels are written.
pub(crate) fn line_level(tokens: &[Token], line: &str) -> Option<(Level, bool)> {
    if let Some((prefix, level)) = json_prefix_and_level(line) {
        let level = klog_letter_in_a_timestamp_token(tokens, prefix).unwrap_or(level);
        return Some((level, false));
    }
    klog_letter_in_a_timestamp_token(tokens, line)
        .or_else(|| level_field_of_a_module_or_structured_token(tokens))
        .or_else(|| level_word_in_a_bracket_context(tokens))
        .or_else(|| level_word_after_the_timestamp(tokens, line))
        .or_else(|| classify_level(line))
        .map(|level| (level, false))
        .or_else(|| level_from_message_shape(tokens, line).map(|level| (level, true)))
        .or_else(|| bracketed_level_anywhere(line).map(|level| (level, false)))
}

/// The level word a logger writes right after the line's timestamp, with at
/// most one integer (a pid or thread id) between them: `<stamp> 2931 WARNING
/// …`. Anchored on the first timestamp token rather than a byte offset, so a
/// prefix before the timestamp (a source file name) does not hide the level,
/// and a level word further into the message does not count.
fn level_word_after_the_timestamp(tokens: &[Token], line: &str) -> Option<Level> {
    let stamp = tokens.iter().find_map(|token| match token {
        Token::Timestamp(s) => Some(s.as_str()),
        _ => None,
    })?;
    let at = line.find(stamp)?;
    let rest = &line[at + stamp.len()..];
    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return None;
    }
    let mut words = rest.split_ascii_whitespace();
    let mut word = words.next()?;
    if word.bytes().all(|b| b.is_ascii_digit()) {
        word = words.next()?;
    }
    let word = word.strip_suffix(':').unwrap_or(word);
    if !word.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    word_to_level(word.as_bytes())
}

/// The upper-case level tokens a logger writes in brackets anywhere on its
/// line (Ceph: `... log [WRN] : 256 slow requests`). Only the bracketed,
/// upper-case form counts: a plain word such as "error" inside a sentence
/// is what the message talks about, never its level.
const BRACKETED_LEVELS: [(&str, Level); 8] = [
    ("[ERR]", Level::Error),
    ("[ERROR]", Level::Error),
    ("[WRN]", Level::Warn),
    ("[WARN]", Level::Warn),
    ("[WARNING]", Level::Warn),
    ("[FTL]", Level::Fatal),
    ("[FATAL]", Level::Fatal),
    ("[CRIT]", Level::Fatal),
];

/// The first bracketed upper-case level token on the line, if any.
fn bracketed_level_anywhere(line: &str) -> Option<Level> {
    line.match_indices('[').find_map(|(at, _)| {
        let rest = &line[at..];
        BRACKETED_LEVELS
            .iter()
            .find(|(token, _)| rest.starts_with(token))
            .map(|&(_, level)| level)
    })
}

/// How far into a line its message start is looked for.
const MESSAGE_PREFIX_SCAN_BYTES: usize = 256;

/// The level a line's message states by its shape when no level field or
/// level word marks it: a level word that opens the message followed by `:`
/// (`error:`, `Warning:`, `error[E0308]:`, `fatal error:`), a bracketed level
/// or a `level=` field past the first bytes, GitHub Actions `##[error]`, a test
/// runner's `FAILED`, `FAIL:`, `--- FAIL`, a Rust `thread '…' panicked at`, a
/// Python `Traceback (most recent call last)`, or an exception name
/// (`ValueError:`, `java.io.IOException:`) opening the message. The message
/// starts after leading brackets, a timestamp, and, after a timestamp, a
/// syslog `host tag:` header. A level word inside a sentence is what the
/// message talks about, never its level.
fn level_from_message_shape(tokens: &[Token], line: &str) -> Option<Level> {
    let line = whole_prefix(line, MESSAGE_PREFIX_SCAN_BYTES);
    let (message, stamped) = match message_start(tokens, line) {
        Ok(found) => found,
        Err(level) => return Some(level),
    };
    if let Some(level) = shape_level(message) {
        return Some(level);
    }
    if let Some(level) = explicit_level_field(line) {
        return Some(level);
    }
    if !stamped {
        return None;
    }
    skip_word_ending_in_colon(message)
        .and_then(shape_level)
        .or_else(|| {
            let (_, after_host) = message.split_once(' ')?;
            shape_level(skip_word_ending_in_colon(after_host)?)
        })
}

fn whole_prefix(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    if !s[end..].starts_with(char::is_alphanumeric) {
        return &s[..end];
    }
    while end > 0 && s.as_bytes()[end - 1].is_ascii_alphabetic() {
        end -= 1;
    }
    &s[..end]
}

/// The text where the message opens: past leading whitespace, `[...]`
/// prefixes and a timestamp, at most a few of them; whether a timestamp was
/// passed. A bracketed level word met on the way is the level (`Err`).
fn message_start<'a>(tokens: &[Token], line: &'a str) -> Result<(&'a str, bool), Level> {
    let mut rest = line;
    let mut stamped = false;
    if let Some((at, stamp)) = tokens.iter().find_map(|token| match token {
        Token::Timestamp(s) => line.find(s.as_str()).map(|at| (at, s.as_str())),
        _ => None,
    }) && at > 0
        && line[..at].ends_with('\t')
    {
        rest = &line[at + stamp.len()..];
        stamped = true;
    }
    for _ in 0..6 {
        let t = rest.trim_start();
        if t.starts_with('[')
            && let Some(close) = t.find(']')
        {
            if let Some(level) = word_to_level(t[1..close].trim().as_bytes()) {
                return Err(level);
            }
            rest = &t[close + 1..];
            continue;
        }
        if let Some(stamp) = tokens.iter().find_map(|token| match token {
            Token::Timestamp(s) if !s.is_empty() && t.starts_with(s.as_str()) => Some(s),
            _ => None,
        }) {
            rest = &t[stamp.len()..];
            stamped = true;
            continue;
        }
        return Ok((t, stamped));
    }
    Ok((rest.trim_start(), stamped))
}

/// The text after a first word that ends in `:` (a syslog tag, `sshd[42]:`).
fn skip_word_ending_in_colon(s: &str) -> Option<&str> {
    let (word, rest) = s.split_once(' ')?;
    (word.len() > 1 && word.ends_with(':')).then(|| rest.trim_start())
}

/// A `level=`, `severity=` or `"level":` field anywhere in the scanned prefix.
fn explicit_level_field(line: &str) -> Option<Level> {
    let window = line.as_bytes();
    let mut scan = LevelScan::default();
    for (i, &b) in window.iter().enumerate() {
        if !matches!(b, b'l' | b'L' | b's' | b'S' | b'"') {
            continue;
        }
        scan_level_at(window, i, b, None, &mut scan);
        if let Some(level) = scan.level_eq.or(scan.severity_eq).or(scan.level_key) {
            return Some(level);
        }
    }
    None
}

fn starts_with_ignore_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// The level the shape of a message's opening states, if any.
fn shape_level(message: &str) -> Option<Level> {
    let m = message.trim_start();
    for (marker, level) in [
        ("##[error]", Level::Error),
        ("##[warning]", Level::Warn),
        ("::error", Level::Error),
        ("::warning", Level::Warn),
        ("fatal error:", Level::Fatal),
        ("Traceback (most recent call last)", Level::Error),
        ("--- FAIL", Level::Error),
    ] {
        if starts_with_ignore_case(m, marker) {
            return Some(level);
        }
    }
    let word_end = m
        .bytes()
        .position(|b| !b.is_ascii_alphabetic())
        .unwrap_or(m.len());
    let word = &m[..word_end];
    let after = &m[word_end..];
    if word == "FAILED" && (after.is_empty() || after.starts_with([' ', ':', '\t'])) {
        return Some(Level::Error);
    }
    if word == "FAIL" && (after.is_empty() || after.starts_with([' ', ':', '\t'])) {
        return Some(Level::Error);
    }
    if let Some(level) = word_to_level(word.as_bytes()) {
        let after = match after.strip_prefix('[') {
            Some(code) => code.find(']').map_or(after, |close| &code[close + 1..]),
            None => after,
        };
        if after.starts_with(':') {
            return Some(level);
        }
    }
    if m.strip_prefix("thread '")
        .is_some_and(|name| name.contains("' panicked at"))
    {
        return Some(Level::Fatal);
    }
    exception_name_level(m)
}

/// `ValueError:`, `java.lang.IllegalStateException:` opening a message.
fn exception_name_level(m: &str) -> Option<Level> {
    let end = m
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$')))
        .unwrap_or(m.len());
    let name = &m[..end];
    if !m[end..].starts_with(':') || !name.bytes().next().is_some_and(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let last = name.rsplit('.').next().unwrap_or(name);
    let named = |suffix: &str| last.len() >= suffix.len() && last.ends_with(suffix);
    (named("Error") || named("Exception")).then_some(Level::Error)
}

fn klog_letter_in_a_timestamp_token(tokens: &[Token], line: &str) -> Option<Level> {
    tokens.iter().find_map(|token| match token {
        Token::Timestamp(s) => {
            klog_header_level(s.as_bytes()).filter(|_| opens_the_message(line, s))
        }
        _ => None,
    })
}

fn without_a_trailing_terminal_escape(text: &[u8]) -> Option<&[u8]> {
    let (last, params) = text.split_last()?;
    if !last.is_ascii_alphabetic() {
        return None;
    }
    let digits = params
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_digit() || **b == b';')
        .count();
    params[..params.len() - digits].strip_suffix(b"\x1b[")
}

/// A klog stamp states the line's level only where it opens the message: at
/// the start of the line, or after a prefix that ends in `]`, `]:`, `)` or
/// an outer timestamp's digit, colour escapes aside. Quoted inside the text it
/// is something the message talks about.
fn opens_the_message(line: &str, stamp: &str) -> bool {
    if line.starts_with(stamp) {
        return true;
    }
    line.match_indices(stamp).any(|(at, _)| {
        let mut before = &line.as_bytes()[..at];
        loop {
            let trimmed = before.trim_ascii_end();
            if let Some(rest) = without_a_trailing_terminal_escape(trimmed) {
                before = rest;
            } else {
                before = trimmed;
                break;
            }
        }
        let separated = before.len() < at;
        match before {
            [] => true,
            [.., b']' | b')'] | [.., b']', b':'] => separated,
            [.., d] => separated && d.is_ascii_digit(),
        }
    })
}

/// How many `{` a line may offer as the start of its JSON record: a prefix
/// such as `[pod/name/container] ` rarely holds a brace of its own.
pub(crate) const JSON_RECORD_START_ATTEMPTS: usize = 4;

/// The level a JSON record states in its own top-level level field, and the
/// text before the record: the object that runs from a `{` to the end of the
/// line. `None` when the record states no recognised level of its own.
fn json_prefix_and_level(line: &str) -> Option<(&str, Level)> {
    let line = line.trim_end();
    if !line.ends_with('}') {
        return None;
    }
    let (at, record) = line
        .match_indices('{')
        .take(JSON_RECORD_START_ATTEMPTS)
        .find_map(|(at, _)| {
            let record = serde_json::from_str::<JsonRecordLevel>(&line[at..]).ok()?;
            Some((at, record))
        })?;
    Some((&line[..at], record.0?))
}

/// Top-level keys that name a record's level, compared without case.
pub(crate) const JSON_LEVEL_KEYS: [&str; 6] = [
    "level",
    "lvl",
    "severity",
    "levelname",
    "log.level",
    "severitytext",
];

/// A JSON object read only for its level field; every other value is skipped
/// without being built.
struct JsonRecordLevel(Option<Level>);

struct JsonLevelKey(bool);

impl<'de> serde::Deserialize<'de> for JsonLevelKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl serde::de::Visitor<'_> for KeyVisitor {
            type Value = JsonLevelKey;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object key")
            }
            fn visit_str<E: serde::de::Error>(self, key: &str) -> Result<JsonLevelKey, E> {
                Ok(JsonLevelKey(
                    JSON_LEVEL_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k)),
                ))
            }
        }
        deserializer.deserialize_str(KeyVisitor)
    }
}

impl<'de> serde::Deserialize<'de> for JsonRecordLevel {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RecordVisitor;
        impl<'de> serde::de::Visitor<'de> for RecordVisitor {
            type Value = JsonRecordLevel;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<JsonRecordLevel, A::Error> {
                let mut level = None;
                while let Some(JsonLevelKey(is_level)) = map.next_key()? {
                    if is_level && level.is_none() {
                        let value: serde_json::Value = map.next_value()?;
                        level = value
                            .as_str()
                            .and_then(|word| word_to_level(word.trim().as_bytes()));
                    } else {
                        map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(JsonRecordLevel(level))
            }
        }
        deserializer.deserialize_map(RecordVisitor)
    }
}

fn level_field_of_a_module_or_structured_token(tokens: &[Token]) -> Option<Level> {
    tokens.iter().find_map(|token| match token {
        Token::LogWithModule { level, .. } | Token::StructuredMessage { level, .. } => {
            word_to_level(level.as_bytes())
        }
        _ => None,
    })
}

fn level_word_in_a_bracket_context(tokens: &[Token]) -> Option<Level> {
    tokens.iter().find_map(|token| match token {
        Token::BracketContext(parts) => {
            parts.iter().find_map(|part| word_to_level(part.as_bytes()))
        }
        _ => None,
    })
}

#[derive(Default)]
struct LevelScan {
    bracket_level: Option<Level>,
    level_eq: Option<Level>,
    severity_eq: Option<Level>,
    level_key: Option<Level>,
    caps_level: Option<Level>,
}

impl LevelScan {
    fn in_priority_order(&self) -> [Option<Level>; 5] {
        [
            self.bracket_level,
            self.level_eq,
            self.severity_eq,
            self.level_key,
            self.caps_level,
        ]
    }

    fn found(&self) -> bool {
        self.in_priority_order().iter().any(Option::is_some)
    }

    fn level(&self) -> Option<Level> {
        self.in_priority_order().into_iter().flatten().next()
    }
}

fn scan_level_at(window: &[u8], i: usize, b: u8, after: Option<u8>, scan: &mut LevelScan) {
    if scan.bracket_level.is_none()
        && b == b'['
        && let Some(close) = window[i + 1..].iter().position(|&c| c == b']')
    {
        let inner = &window[i + 1..i + 1 + close];
        scan.bracket_level = word_to_level(inner);
    }

    let starts_a_field =
        i == 0 || !(window[i - 1].is_ascii_alphanumeric() || window[i - 1] == b'_');
    if scan.level_eq.is_none() && starts_a_field {
        let key = b"level=";
        if i + key.len() <= window.len()
            && window[i..i + key.len()].eq_ignore_ascii_case(key)
            && let Some(level) = word_at(&window[i + key.len()..])
        {
            scan.level_eq = Some(level);
        }
    }
    if scan.severity_eq.is_none() && starts_a_field {
        let key = b"severity=";
        if i + key.len() <= window.len()
            && window[i..i + key.len()].eq_ignore_ascii_case(key)
            && let Some(level) = word_at(&window[i + key.len()..])
        {
            scan.severity_eq = Some(level);
        }
    }
    if scan.level_key.is_none() {
        let key = b"\"level\":";
        if i + key.len() <= window.len() && window[i..i + key.len()].eq_ignore_ascii_case(key) {
            let mut rest = &window[i + key.len()..];
            while rest.first().is_some_and(u8::is_ascii_whitespace) {
                rest = &rest[1..];
            }
            if let Some(level) = word_at(rest) {
                scan.level_key = Some(level);
            }
        }
    }

    if scan.caps_level.is_none() && b.is_ascii_uppercase() {
        let start = i;
        let mut j = i;
        let mut all_upper = true;
        while j < window.len() && window[j].is_ascii_alphabetic() {
            if !window[j].is_ascii_uppercase() {
                all_upper = false;
            }
            j += 1;
        }
        let start_ok = start == 0 || window[start - 1].is_ascii_whitespace();
        let end_ok = window
            .get(j)
            .copied()
            .or(after)
            .is_none_or(|b| b.is_ascii_whitespace() || b == b':');
        if all_upper && start_ok && end_ok {
            scan.caps_level = word_to_level(&window[start..j]);
        }
    }
}

fn scan_level(window: &[u8], after: Option<u8>) -> Option<Level> {
    let mut scan = LevelScan::default();
    let mut i = 0usize;
    while i < window.len() && !scan.found() {
        scan_level_at(window, i, window[i], after, &mut scan);
        i += 1;
    }
    scan.level()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Fatal,
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Fatal => "fatal",
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
            Level::Trace => "trace",
        }
    }

    pub fn is_error_or_warn(self) -> bool {
        matches!(self, Level::Fatal | Level::Error | Level::Warn)
    }

    pub fn most_severe(a: Option<Level>, b: Option<Level>) -> Option<Level> {
        match (a, b) {
            (Some(x), Some(y)) => Some(if (x as u8) <= (y as u8) { x } else { y }),
            (x, None) => x,
            (None, y) => y,
        }
    }
}

pub fn classify_level(line: &str) -> Option<Level> {
    let window = whole_prefix(line, LEVEL_FALLBACK_SCAN_BYTES).as_bytes();
    klog_header_level(window)
        .or_else(|| scan_level(window, line.as_bytes().get(window.len()).copied()))
}

fn klog_header_level(window: &[u8]) -> Option<Level> {
    if window.len() < 5 {
        return None;
    }
    let c = window[0];
    if !window[1..5].iter().all(u8::is_ascii_digit) {
        return None;
    }
    match c {
        b'E' => Some(Level::Error),
        b'W' => Some(Level::Warn),
        b'I' => Some(Level::Info),
        b'F' => Some(Level::Fatal),
        _ => None,
    }
}

fn word_at(rest: &[u8]) -> Option<Level> {
    let rest = if rest.first() == Some(&b'"') {
        &rest[1..]
    } else {
        rest
    };
    let end = rest
        .iter()
        .position(|b| !b.is_ascii_alphabetic())
        .unwrap_or(rest.len());
    if end == 0
        || rest.get(end).is_some_and(|b| {
            b.is_ascii_digit()
                || (!b.is_ascii()
                    && std::str::from_utf8(&rest[end..])
                        .is_ok_and(|s| s.starts_with(char::is_alphanumeric)))
        })
    {
        return None;
    }
    word_to_level(&rest[..end])
}

pub(crate) fn word_to_level(word: &[u8]) -> Option<Level> {
    const FATAL: &[&[u8]] = &[
        b"FATAL",
        b"CRIT",
        b"CRITICAL",
        b"EMERG",
        b"EMERGENCY",
        b"PANIC",
    ];
    const ERROR: &[&[u8]] = &[b"ERROR", b"ERR"];
    const WARN: &[&[u8]] = &[b"WARN", b"WARNING", b"WRN"];
    const INFO: &[&[u8]] = &[b"INFO", b"NOTICE", b"INFORMATION"];
    const DEBUG: &[&[u8]] = &[b"DEBUG"];
    const TRACE: &[&[u8]] = &[b"TRACE"];

    let matches = |list: &[&[u8]]| list.iter().any(|w| word.eq_ignore_ascii_case(w));
    if matches(FATAL) {
        Some(Level::Fatal)
    } else if matches(ERROR) {
        Some(Level::Error)
    } else if matches(WARN) {
        Some(Level::Warn)
    } else if matches(INFO) {
        Some(Level::Info)
    } else if matches(DEBUG) {
        Some(Level::Debug)
    } else if matches(TRACE) {
        Some(Level::Trace)
    } else {
        None
    }
}

const CARDINALITY_EXACT_CAP: usize = 2048;

const HLL_P: u32 = 10;
const HLL_M: usize = 1 << HLL_P;

#[derive(Debug, Clone)]
enum CardinalityState {
    Exact(AHashSet<u64>),
    Hll(Box<[u8; HLL_M]>),
}

#[derive(Debug, Clone)]
pub struct ExactThenHll {
    state: CardinalityState,
}

impl Default for ExactThenHll {
    fn default() -> Self {
        Self {
            state: CardinalityState::Exact(AHashSet::new()),
        }
    }
}

impl ExactThenHll {
    pub fn insert(&mut self, hash: u64) {
        match &mut self.state {
            CardinalityState::Exact(set) => {
                if set.contains(&hash) {
                    return;
                }
                if set.len() < CARDINALITY_EXACT_CAP {
                    set.insert(hash);
                } else {
                    let mut registers = Box::new([0u8; HLL_M]);
                    for &h in set.iter() {
                        hll_add(&mut registers, h);
                    }
                    hll_add(&mut registers, hash);
                    self.state = CardinalityState::Hll(registers);
                }
            }
            CardinalityState::Hll(registers) => hll_add(registers, hash),
        }
    }

    pub fn is_exact(&self) -> bool {
        matches!(self.state, CardinalityState::Exact(_))
    }

    pub fn distinct(&self) -> u64 {
        self.distinct_count().value()
    }

    pub fn distinct_count(&self) -> Distinct {
        match &self.state {
            CardinalityState::Exact(set) => Distinct::Exact(set.len() as u64),
            CardinalityState::Hll(registers) => Distinct::Estimated(hll_estimate(registers)),
        }
    }
}

fn hll_add(registers: &mut [u8; HLL_M], hash: u64) {
    let idx = (hash >> (64 - HLL_P)) as usize;
    let rest = hash << HLL_P;
    let rank = (rest.leading_zeros() + 1) as u8;
    if rank > registers[idx] {
        registers[idx] = rank;
    }
}

const _: () = assert!(HLL_M >= 128, "hll_alpha's formula holds only for m >= 128");

fn hll_alpha(m: f64) -> f64 {
    0.7213 / (1.0 + 1.079 / m)
}

fn hll_estimate(registers: &[u8; HLL_M]) -> u64 {
    let m = HLL_M as f64;
    let alpha = hll_alpha(m);
    let sum: f64 = registers.iter().map(|&r| 2f64.powi(-(i32::from(r)))).sum();
    let raw = alpha * m * m / sum;

    let zero_registers = registers
        .iter()
        .fold(0usize, |acc, &r| acc + usize::from(r == 0));
    let estimate = if raw <= 2.5 * m && zero_registers > 0 {
        m * (m / zero_registers as f64).ln()
    } else {
        raw
    };

    (estimate.round() as u64).max(CARDINALITY_EXACT_CAP as u64 + 1)
}

fn bare_epoch_units_per_second(digits: usize) -> Option<i64> {
    match digits {
        10 => Some(1),
        13 => Some(1_000),
        16 => Some(1_000_000),
        19 => Some(1_000_000_000),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Clock {
    pub year: bool,
    pub zone: bool,
}

impl Clock {
    pub(crate) const COUNT: usize = 4;
    const ALL: [Clock; Clock::COUNT] = [
        Clock {
            year: false,
            zone: false,
        },
        Clock {
            year: false,
            zone: true,
        },
        Clock {
            year: true,
            zone: false,
        },
        Clock {
            year: true,
            zone: true,
        },
    ];

    pub(crate) fn index(self) -> usize {
        usize::from(self.year) * 2 + usize::from(self.zone)
    }

    /// What a stamp on this clock leaves out, for a reader.
    fn missing(self) -> &'static str {
        match (self.year, self.zone) {
            (true, true) => "a year and a zone stated",
            (true, false) => "no zone",
            (false, true) => "no year",
            (false, false) => "no year or zone",
        }
    }

    pub(crate) fn states_an_instant(self) -> bool {
        self.year && self.zone
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reading {
    pub seconds: i64,
    pub clock: Clock,
}

const YEAR_OF_A_STAMP_WITHOUT_ONE: i32 = 2000;

const YEARLESS_STAMPS_COMPARE_WITHIN_SECONDS: i64 = 182 * 86_400;

pub(crate) fn comparable(earliest: i64, latest: i64, clock: Clock) -> bool {
    clock.year || latest - earliest <= YEARLESS_STAMPS_COMPARE_WITHIN_SECONDS
}

pub(crate) fn read_stamp(ts: &str) -> Option<Reading> {
    let trimmed = ts.trim();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return None;
    }

    let Some(end) = bytes.iter().position(|b| !b.is_ascii_digit()) else {
        let Some(units) = bare_epoch_units_per_second(bytes.len()) else {
            return parse_compact(bytes);
        };
        let n: i64 = trimmed.parse().ok()?;
        return Some(reading(n / units, true, Some(0)));
    };

    if bytes[end] == b'.'
        && let Some(reading) = fractional_epoch(&trimmed[..end], &bytes[end + 1..])
    {
        return Some(reading);
    }

    parse_klog(bytes)
        .or_else(|| parse_iso(bytes))
        .or_else(|| parse_unpadded_utc(trimmed))
        .or_else(|| parse_slash_date(bytes))
        .or_else(|| parse_clf(bytes))
        .or_else(|| parse_compact(bytes))
        .or_else(|| parse_syslog_or_asctime(trimmed))
}

/// An epoch with a fraction, `1787739884.1907396` (seconds) or
/// `1787739884190.5` (milliseconds): the whole part reads as a bare epoch.
fn fractional_epoch(whole: &str, fraction: &[u8]) -> Option<Reading> {
    let units = bare_epoch_units_per_second(whole.len())?;
    if fraction.is_empty() || !fraction.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n: i64 = whole.parse().ok()?;
    Some(reading(n / units, true, Some(0)))
}

fn d2(b: &[u8]) -> Option<u32> {
    if b.len() == 2 && b[0].is_ascii_digit() && b[1].is_ascii_digit() {
        Some(u32::from(b[0] - b'0') * 10 + u32::from(b[1] - b'0'))
    } else {
        None
    }
}

fn d4(b: &[u8]) -> Option<i32> {
    if b.len() == 4 && b.iter().all(u8::is_ascii_digit) {
        Some(
            b.iter()
                .fold(0i32, |acc, &c| acc * 10 + i32::from(c - b'0')),
        )
    } else {
        None
    }
}

fn month_abbrev(w: &[u8]) -> Option<u32> {
    const NAMES: [&[u8]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    if w.len() != 3 {
        return None;
    }
    NAMES
        .iter()
        .position(|n| n.eq_ignore_ascii_case(w))
        .map(|i| i as u32 + 1)
}

thread_local! {
    static LAST_DATE_MIDNIGHT: std::cell::Cell<Option<(i32, u32, u32, i64)>> =
        const { std::cell::Cell::new(None) };
}

fn ymd_hms_to_epoch(year: i32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<i64> {
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let midnight = LAST_DATE_MIDNIGHT.with(|cell| {
        if let Some((y, m, d, epoch)) = cell.get()
            && (y, m, d) == (year, month, day)
        {
            return Some(epoch);
        }
        let date = jiff::civil::Date::new(
            i16::try_from(year).ok()?,
            i8::try_from(month).ok()?,
            i8::try_from(day).ok()?,
        )
        .ok()?;
        let epoch = jiff::tz::Offset::UTC
            .to_timestamp(date.to_datetime(jiff::civil::Time::midnight()))
            .ok()?
            .as_second();
        cell.set(Some((year, month, day, epoch)));
        Some(epoch)
    })?;
    Some(midnight + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec))
}

fn reading(seconds: i64, year: bool, zone: Option<i64>) -> Reading {
    Reading {
        seconds: seconds - zone.unwrap_or(0),
        clock: Clock {
            year,
            zone: zone.is_some(),
        },
    }
}

fn parse_klog(b: &[u8]) -> Option<Reading> {
    if b.len() < 14 || !matches!(b[0], b'E' | b'W' | b'I' | b'F') {
        return None;
    }
    let month = d2(&b[1..3])?;
    let day = d2(&b[3..5])?;
    if b[5] != b' ' {
        return None;
    }
    let hour = d2(&b[6..8])?;
    if b[8] != b':' {
        return None;
    }
    let min = d2(&b[9..11])?;
    if b[11] != b':' {
        return None;
    }
    let sec = d2(&b[12..14])?;
    let seconds = ymd_hms_to_epoch(YEAR_OF_A_STAMP_WITHOUT_ONE, month, day, hour, min, sec)?;
    Some(reading(seconds, false, None))
}

fn parse_unpadded_utc(stamp: &str) -> Option<Reading> {
    let (date, time) = stamp.strip_suffix(" UTC")?.split_once(' ')?;
    let (year, rest) = date.split_once('-')?;
    let (month, day) = rest.split_once('-')?;
    let (hour, rest) = time.split_once(':')?;
    let (minute, second) = rest.split_once(':')?;
    let field = |s: &str| match s.as_bytes() {
        [d] if d.is_ascii_digit() => Some(u32::from(d - b'0')),
        pair => d2(pair),
    };
    let seconds = ymd_hms_to_epoch(
        d4(year.as_bytes())?,
        field(month)?,
        field(day)?,
        field(hour)?,
        field(minute)?,
        field(second)?,
    )?;
    Some(reading(seconds, true, Some(0)))
}

fn parse_iso(b: &[u8]) -> Option<Reading> {
    if b.len() < 19 {
        return None;
    }
    let year = d4(&b[0..4])?;
    if b[4] != b'-' {
        return None;
    }
    let month = d2(&b[5..7])?;
    if b[7] != b'-' {
        return None;
    }
    let day = d2(&b[8..10])?;
    if b[10] != b'T' && b[10] != b' ' {
        return None;
    }
    let hour = d2(&b[11..13])?;
    if b[13] != b':' {
        return None;
    }
    let min = d2(&b[14..16])?;
    if b[16] != b':' {
        return None;
    }
    let sec = d2(&b[17..19])?;
    let seconds = ymd_hms_to_epoch(year, month, day, hour, min, sec)?;
    Some(reading(seconds, true, utc_offset_seconds(&b[19..])))
}

fn utc_offset_seconds(rest: &[u8]) -> Option<i64> {
    let mut rest = rest;
    if rest.first() == Some(&b'.') || rest.first() == Some(&b',') {
        let digits = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        rest = &rest[1 + digits..];
    }
    while rest.first() == Some(&b' ') {
        rest = &rest[1..];
    }
    let sign = match rest.first() {
        Some(b'Z' | b'z') => return Some(0),
        Some(b'+') => 1,
        Some(b'-') => -1,
        _ if rest.starts_with(b"UTC") || rest.starts_with(b"GMT") => return Some(0),
        _ => return None,
    };
    let hours = d2(rest.get(1..3)?)?;
    let minutes = match &rest[3..] {
        [] => 0,
        tail => d2(tail.strip_prefix(b":").unwrap_or(tail).get(..2)?)?,
    };
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some(sign * (i64::from(hours) * 3600 + i64::from(minutes) * 60))
}

fn parse_slash_date(b: &[u8]) -> Option<Reading> {
    if b.len() < 19 {
        return None;
    }
    let year = d4(&b[0..4])?;
    if b[4] != b'/' {
        return None;
    }
    let month = d2(&b[5..7])?;
    if b[7] != b'/' {
        return None;
    }
    let day = d2(&b[8..10])?;
    if b[10] != b' ' {
        return None;
    }
    let hour = d2(&b[11..13])?;
    if b[13] != b':' {
        return None;
    }
    let min = d2(&b[14..16])?;
    if b[16] != b':' {
        return None;
    }
    let sec = d2(&b[17..19])?;
    let seconds = ymd_hms_to_epoch(year, month, day, hour, min, sec)?;
    Some(reading(seconds, true, utc_offset_seconds(&b[19..])))
}

fn parse_clf(bracketed: &[u8]) -> Option<Reading> {
    let b = bracketed.strip_prefix(b"[").unwrap_or(bracketed);
    let b = b.strip_suffix(b"]").unwrap_or(b);
    if b.len() < 20 {
        return None;
    }
    let day = d2(&b[0..2])?;
    if b[2] != b'/' {
        return None;
    }
    let month = month_abbrev(&b[3..6])?;
    if b[6] != b'/' {
        return None;
    }
    let year = d4(&b[7..11])?;
    if b[11] != b':' {
        return None;
    }
    let hour = d2(&b[12..14])?;
    if b[14] != b':' {
        return None;
    }
    let min = d2(&b[15..17])?;
    if b[17] != b':' {
        return None;
    }
    let sec = d2(&b[18..20])?;
    let seconds = ymd_hms_to_epoch(year, month, day, hour, min, sec)?;
    Some(reading(seconds, true, utc_offset_seconds(&b[20..])))
}

fn parse_compact(b: &[u8]) -> Option<Reading> {
    let time = match b.len() {
        14 if b.starts_with(b"20") => &b[8..],
        15 if b[8] == b'T' => &b[9..],
        _ => return None,
    };
    let year = d4(&b[0..4])?;
    let month = d2(&b[4..6])?;
    let day = d2(&b[6..8])?;
    let hour = d2(&time[..2])?;
    let min = d2(&time[2..4])?;
    let sec = d2(&time[4..])?;
    let seconds = ymd_hms_to_epoch(year, month, day, hour, min, sec)?;
    Some(reading(seconds, true, None))
}

fn parse_syslog_or_asctime(s: &str) -> Option<Reading> {
    let mut fields = s.split_ascii_whitespace();
    let mut first = fields.next()?;
    let month = if let Some(m) = month_abbrev(first.as_bytes()) {
        m
    } else {
        first = fields.next()?;
        month_abbrev(first.as_bytes())?
    };
    let day: u32 = fields.next()?.parse().ok()?;
    let time = fields.next()?;
    let tb = time.as_bytes();
    if tb.len() != 8 || tb[2] != b':' || tb[5] != b':' {
        return None;
    }
    let hour = d2(&tb[0..2])?;
    let min = d2(&tb[3..5])?;
    let sec = d2(&tb[6..8])?;
    let stated_year = match fields.next() {
        Some(y) if y.len() == 4 && y.bytes().all(|c| c.is_ascii_digit()) => Some(y.parse().ok()?),
        _ => None,
    };
    let year = stated_year.unwrap_or(YEAR_OF_A_STAMP_WITHOUT_ONE);
    let seconds = ymd_hms_to_epoch(year, month, day, hour, min, sec)?;
    Some(reading(seconds, stated_year.is_some(), None))
}

fn replace_text(buf: &mut String, text: &str) {
    buf.clear();
    buf.push_str(text);
}

#[derive(Debug, Default)]
struct ClockSpan {
    lines: usize,
    earliest: Option<i64>,
    earliest_text: String,
    latest: Option<i64>,
    latest_text: String,
    previous: Option<i64>,
    backwards: bool,
    histogram: HistogramBuilder,
}

impl ClockSpan {
    fn record(&mut self, seconds: i64, stamp: &str) {
        self.lines += 1;
        if self.previous.is_some_and(|p| seconds < p) {
            self.backwards = true;
        }
        self.previous = Some(seconds);
        if self.earliest.is_none_or(|e| seconds < e) {
            self.earliest = Some(seconds);
            replace_text(&mut self.earliest_text, stamp);
        }
        if self.latest.is_none_or(|l| seconds >= l) {
            self.latest = Some(seconds);
            replace_text(&mut self.latest_text, stamp);
        }
        self.histogram.record(seconds);
    }

    fn range(&self, clock: Clock) -> Option<(i64, i64)> {
        let (earliest, latest) = (self.earliest?, self.latest?);
        comparable(earliest, latest, clock).then_some((earliest, latest))
    }
}

#[derive(Debug, Default)]
pub struct SpanBuilder {
    first_line: Option<String>,
    last_line: String,
    stamped_lines: usize,
    by_clock: [ClockSpan; Clock::COUNT],
}

impl SpanBuilder {
    pub(crate) fn record(&mut self, stamp: &str) -> Option<Reading> {
        self.stamped_lines += 1;
        if self.first_line.is_none() {
            self.first_line = Some(stamp.to_string());
        }
        replace_text(&mut self.last_line, stamp);
        let reading = read_stamp(stamp)?;
        self.by_clock[reading.clock.index()].record(reading.seconds, stamp);
        Some(reading)
    }

    fn compared(&self) -> Option<(Clock, &ClockSpan)> {
        Clock::ALL
            .into_iter()
            .map(|clock| (clock, &self.by_clock[clock.index()]))
            .filter(|(_, span)| span.lines > 0)
            .max_by_key(|(clock, span)| (span.lines, clock.index()))
    }

    /// The earliest and the latest stamp on the clock the grid is drawn on.
    pub(crate) fn grid_range(&self) -> Option<(i64, i64)> {
        let (clock, span) = self.compared()?;
        span.range(clock)
    }

    pub(crate) fn grid(&self) -> Option<(Clock, Grid)> {
        let (clock, span) = self.compared()?;
        let (earliest, latest) = span.range(clock)?;
        span.histogram
            .grid(earliest, latest)
            .map(|grid| (clock, grid))
    }

    pub fn build(&self, total_lines: usize) -> (Span, Option<Histogram>) {
        let mut out = Span {
            first_line: self.first_line.clone(),
            last_line: (self.stamped_lines > 0).then(|| self.last_line.clone()),
            stamped_lines: self.stamped_lines,
            ..Span::default()
        };
        let Some((clock, span)) = self.compared() else {
            return (out, None);
        };
        out.compared_lines = span.lines;
        out.other_clocks = Clock::ALL
            .into_iter()
            .filter(|&other| other != clock)
            .filter_map(|other| {
                let theirs = &self.by_clock[other.index()];
                let stated = theirs.range(other).is_some();
                (theirs.lines > 0).then(|| OtherClock {
                    lines: theirs.lines,
                    first: stated.then(|| theirs.earliest_text.clone()),
                    last: stated.then(|| theirs.latest_text.clone()),
                    year_known: other.year,
                    zone_known: other.zone,
                })
            })
            .collect();
        out.year_known = Some(clock.year);
        out.zone_known = Some(clock.zone);
        out.in_time_order = Some(!span.backwards);
        let Some((earliest, latest)) = span.range(clock) else {
            return (out, None);
        };
        out.first = Some(span.earliest_text.clone());
        out.last = Some(span.latest_text.clone());
        let duration = u64::try_from(latest - earliest).ok();
        out.duration_seconds = duration;
        out.lines_per_second = duration
            .filter(|&d| d > 0)
            .map(|d| span.lines as f64 / d as f64);
        (out, span.histogram.build(earliest, latest, total_lines))
    }
}

#[derive(Debug, Default)]
struct TemplateAcc {
    count: usize,
    range: Option<(i64, i64)>,
    clock: Option<Clock>,
    mixed: bool,
}

impl TemplateAcc {
    fn absorb(&mut self, range: Option<(i64, i64, Clock)>) {
        let Some((earliest, latest, clock)) = range else {
            return;
        };
        if self.clock.is_some_and(|c| c != clock) {
            self.mixed = true;
            return;
        }
        self.clock = Some(clock);
        self.range = Some(match self.range {
            Some((e, l)) => (e.min(earliest), l.max(latest)),
            None => (earliest, latest),
        });
    }

    fn stated_range(&self) -> Option<(i64, i64, Clock)> {
        let (earliest, latest) = self.range.filter(|_| !self.mixed)?;
        let clock = self.clock?;
        comparable(earliest, latest, clock).then_some((earliest, latest, clock))
    }
}

#[derive(Debug, Default)]
pub struct TemplateCounts {
    map: AHashMap<String, TemplateAcc>,
    truncated: bool,
}

impl TemplateCounts {
    pub(crate) fn record(
        &mut self,
        template: &str,
        count: usize,
        range: Option<(i64, i64, Clock)>,
    ) {
        if let Some(existing) = self.map.get_mut(template) {
            existing.count += count;
            existing.absorb(range);
        } else if self.map.len() < TOP_TEMPLATES_TRACKED_CAP {
            let mut acc = TemplateAcc {
                count,
                ..TemplateAcc::default()
            };
            acc.absorb(range);
            self.map.insert(template.to_string(), acc);
        } else {
            self.truncated = true;
        }
    }

    pub fn total_members(&self) -> usize {
        self.map.values().map(|a| a.count).sum()
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn build(&self, total_lines: usize) -> TopTemplates {
        let mut entries: Vec<(&String, &TemplateAcc)> = self.map.iter().collect();
        entries.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(b.0)));

        let shown: Vec<TemplateEntry> = entries
            .into_iter()
            .take(TOP_TEMPLATES_SHOWN)
            .map(|(template, acc)| {
                let range = acc.stated_range();
                let instant = range.filter(|&(_, _, clock)| clock.states_an_instant());
                TemplateEntry {
                    count: acc.count,
                    pct: pct(acc.count, total_lines),
                    template: template.clone(),
                    first_epoch: instant.map(|(e, _, _)| e),
                    last_epoch: instant.map(|(_, l, _)| l),
                    span_seconds: range.and_then(|(e, l, _)| u64::try_from(l - e).ok()),
                }
            })
            .collect();
        let shown_sum: usize = shown.iter().map(|e| e.count).sum();

        let singletons = self.map.values().filter(|a| a.count == 1).count();

        TopTemplates {
            total_groups: self.map.len(),
            shown_share_pct: pct(shown_sum, total_lines),
            shown,
            truncated: self.truncated,
            singletons,
            singleton_pct: pct(singletons, total_lines),
        }
    }
}

fn pct(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        part as f64 / total as f64 * 100.0
    }
}

fn fmt_count(n: usize) -> String {
    let digits = n.to_string();
    let bytes = digits.as_bytes();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(*b as char);
    }
    out
}

fn render_format_line(f: &FormatSniff) -> String {
    let mut parts = Vec::new();
    let mut classes: Vec<(&str, usize)> =
        vec![("json", f.json), ("logfmt", f.logfmt), ("plain", f.plain)];
    classes.sort_by_key(|c| std::cmp::Reverse(c.1));
    let total = f.json + f.logfmt + f.plain;
    for (name, count) in classes {
        if count > 0 {
            let ratio = if total == 0 {
                0.0
            } else {
                count as f64 / total as f64 * 100.0
            };
            parts.push(format!(
                "{name} {} ({})",
                fmt_count(count),
                fmt_pct_whole(ratio)
            ));
        }
    }
    let mut line = format!("format:  {}", parts.join(", "));
    if f.mixed {
        line.push_str(" — mixed");
    }
    line
}

fn fmt_pct_whole(value: f64) -> String {
    format!("{value:.0}%")
}

fn render_levels_line(levels: &Levels, total_lines: usize) -> String {
    if levels.lines_with_level == 0 {
        return "levels:  none detected".to_string();
    }
    let mut parts = Vec::new();
    for (name, count) in [
        ("fatal", levels.fatal),
        ("error", levels.error),
        ("warn", levels.warn),
        ("info", levels.info),
        ("debug", levels.debug),
        ("trace", levels.trace),
    ] {
        if count > 0 {
            parts.push(format!("{name} {}", fmt_count(count)));
        }
    }
    let total_lines = total_lines.max(levels.lines_with_level);
    let mut line = format!(
        "levels:  {} of {} lines carry a level: {}",
        fmt_count(levels.lines_with_level),
        fmt_count(total_lines),
        parts.join(", ")
    );
    let without_a_level = total_lines - levels.lines_with_level;
    if without_a_level > 0 {
        line.push_str(&format!(
            "; the other {} carry none",
            fmt_count(without_a_level)
        ));
    }
    line
}

/// `time:    <earliest> → <latest> (<duration>)`, when every line's stamp
/// reads on the span's clock; `time (stamps of <n> of <total> lines): …`
/// when some lines carry no stamp lessence reads or one on another clock,
/// so the span is never taken for the whole log's.
fn render_time_line(span: &Span, total_lines: usize) -> Option<String> {
    let (first, last) = (span.first.as_deref()?, span.last.as_deref()?);
    let (first, last) = (readable_stamp(first), readable_stamp(last));
    let mut line = if span.compared_lines < total_lines {
        format!(
            "time (stamps of {} of {} lines): {first} → {last}",
            fmt_count(span.compared_lines),
            fmt_count(total_lines)
        )
    } else {
        format!("time:    {first} → {last}")
    };
    if let Some(seconds) = span.duration_seconds {
        line.push_str(&format!(" ({})", fmt_duration(seconds)));
    }
    for other in &span.other_clocks {
        let (Some(first), Some(last)) = (other.first.as_deref(), other.last.as_deref()) else {
            continue;
        };
        let clock = Clock {
            year: other.year_known,
            zone: other.zone_known,
        };
        line.push_str(&format!(
            "; {} lines on another clock ({}), not compared: {first}",
            other.lines,
            clock.missing()
        ));
        if last != first {
            line.push_str(&format!(" → {last}"));
        }
    }
    Some(line)
}

/// A stamp as a reader takes it in: an epoch (`1787739884.1907396`) as
/// its UTC time, any other stamp as written.
fn readable_stamp(stamp: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = stamp.trim();
    let is_numeric = trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && trimmed.bytes().filter(|&b| b == b'.').count() <= 1;
    match is_numeric
        .then(|| read_stamp(trimmed))
        .flatten()
        .filter(|r| r.clock.zone)
        .and_then(|r| jiff::Timestamp::from_second(r.seconds).ok())
    {
        Some(at) => std::borrow::Cow::Owned(at.to_string()),
        None => std::borrow::Cow::Borrowed(stamp),
    }
}

fn fmt_duration(seconds: u64) -> String {
    let (d, h, m, s) = (
        seconds / 86_400,
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60,
    );
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

pub fn render_text(b: &Briefing) -> String {
    let mut out = String::new();
    out.push('\n');
    out.push_str(&format!(
        "--- lessence briefing: {} ({} lines)\n",
        b.source.as_deref().unwrap_or("stdin"),
        fmt_count(b.lines)
    ));
    if let Some(line) = render_time_line(&b.span, b.lines) {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&render_format_line(&b.format));
    out.push('\n');
    out.push_str(&render_levels_line(&b.levels, b.lines));
    out.push('\n');
    out.push_str("---\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_builder_doubles_until_under_the_cap() {
        let mut builder = HistogramBuilder::default();
        for i in 0..=HISTOGRAM_BUCKET_CAP as i64 {
            builder.record(i * 4);
        }
        assert!(builder.buckets.len() <= HISTOGRAM_BUCKET_CAP);
        assert_eq!(
            builder.bucket_seconds, 8,
            "the same width a group's counts reach"
        );
    }

    #[test]
    fn ymd_hms_to_epoch_rejects_31_april() {
        assert_eq!(ymd_hms_to_epoch(2025, 4, 31, 0, 0, 0), None);
    }

    #[test]
    fn ymd_hms_to_epoch_rejects_29_february_in_a_non_leap_year() {
        assert_eq!(ymd_hms_to_epoch(2025, 2, 29, 0, 0, 0), None);
    }

    #[test]
    fn ymd_hms_to_epoch_accepts_29_february_in_a_leap_year() {
        assert_eq!(ymd_hms_to_epoch(2024, 2, 29, 0, 0, 0), Some(1_709_164_800));
    }

    #[test]
    fn format_from_line_top_level_json_object_without_json_token() {
        let line = r#"{"level":"info","msg":"Loading TLS configuration"}"#;
        assert_eq!(
            format_from_line(&[], line),
            FormatClass::Json,
            "a well-formed JSON record yields no Token::EmbeddedJson and used to sniff as plain"
        );
    }

    #[test]
    fn format_from_line_top_level_json_array() {
        assert_eq!(format_from_line(&[], r"[1,2,3]"), FormatClass::Json);
    }

    #[test]
    fn format_from_line_json_line_tolerates_surrounding_whitespace() {
        assert_eq!(format_from_line(&[], "  {\"a\":1}  "), FormatClass::Json);
    }

    #[test]
    fn format_from_line_open_brace_without_close_is_not_json() {
        assert_eq!(format_from_line(&[], "{ unterminated"), FormatClass::Plain);
    }

    #[test]
    fn format_from_line_close_brace_without_open_is_not_json() {
        assert_eq!(format_from_line(&[], "trailing }"), FormatClass::Plain);
    }

    #[test]
    fn format_from_line_mismatched_brackets_are_not_json() {
        assert_eq!(format_from_line(&[], "{1,2]"), FormatClass::Plain);
    }

    #[test]
    fn format_from_line_json_object() {
        let tokens = vec![Token::EmbeddedJson(r#"{"level":"error"}"#.to_string())];
        assert_eq!(format_from_line(&tokens, ""), FormatClass::Json);
    }

    #[test]
    fn format_from_line_json_array() {
        let tokens = vec![Token::EmbeddedJson("[1, 2, 3]".to_string())];
        assert_eq!(format_from_line(&tokens, ""), FormatClass::Json);
    }

    #[test]
    fn format_from_line_json_wins_regardless_of_token_order() {
        let tokens = vec![
            Token::Number("1".to_string()),
            Token::EmbeddedJson(r#"{"a":1}"#.to_string()),
        ];
        assert_eq!(format_from_line(&tokens, ""), FormatClass::Json);
    }

    #[test]
    fn format_from_line_logfmt_two_pairs() {
        let tokens = vec![
            Token::KeyValuePair {
                key: "time".to_string(),
                value: "v".to_string(),
                value_type: crate::patterns::ValueType::Number,
            },
            Token::KeyValuePair {
                key: "level".to_string(),
                value: "v".to_string(),
                value_type: crate::patterns::ValueType::Text,
            },
        ];
        assert_eq!(format_from_line(&tokens, ""), FormatClass::Logfmt);
    }

    #[test]
    fn format_from_line_logfmt_needs_two_pairs_not_one() {
        let tokens = vec![Token::KeyValuePair {
            key: "level".to_string(),
            value: "v".to_string(),
            value_type: crate::patterns::ValueType::Text,
        }];
        assert_eq!(format_from_line(&tokens, ""), FormatClass::Plain);
    }

    #[test]
    fn format_from_line_quoted_equals_not_counted_as_pairs() {
        let tokens = vec![Token::QuotedString("x=y z=w".to_string())];
        assert_eq!(format_from_line(&tokens, ""), FormatClass::Plain);
    }

    #[test]
    fn format_from_line_plain_prose() {
        let tokens = vec![Token::Name("connection".to_string())];
        assert_eq!(format_from_line(&tokens, ""), FormatClass::Plain);
    }

    #[test]
    fn format_from_line_no_tokens_is_plain() {
        assert_eq!(format_from_line(&[], "plain prose"), FormatClass::Plain);
    }

    #[test]
    fn classify_level_klog_error() {
        assert_eq!(
            classify_level("E0909 13:07:09.181236    1 pod_workers.go:1301]"),
            Some(Level::Error)
        );
    }

    #[test]
    fn classify_level_klog_warn() {
        assert_eq!(classify_level("W0920 14:52:55.728948"), Some(Level::Warn));
    }

    #[test]
    fn classify_level_klog_info() {
        assert_eq!(classify_level("I0909 00:00:00.000000"), Some(Level::Info));
    }

    #[test]
    fn classify_level_klog_fatal() {
        assert_eq!(classify_level("F0909 00:00:00.000000"), Some(Level::Fatal));
    }

    #[test]
    fn classify_level_bracketed() {
        assert_eq!(
            classify_level("[ERROR] connection refused"),
            Some(Level::Error)
        );
    }

    #[test]
    fn classify_level_bracketed_case_insensitive() {
        assert_eq!(classify_level("[warn] retrying"), Some(Level::Warn));
    }

    #[test]
    fn classify_level_field_level_equals() {
        assert_eq!(
            classify_level("time=2024 level=debug msg=hi"),
            Some(Level::Debug)
        );
    }

    #[test]
    fn classify_level_field_severity_equals() {
        assert_eq!(classify_level("severity=CRITICAL x=1"), Some(Level::Fatal));
    }

    #[test]
    fn classify_level_field_json_level_key() {
        assert_eq!(
            classify_level(r#"{"level":"info","msg":"ok"}"#),
            Some(Level::Info)
        );
    }

    #[test]
    fn classify_level_standalone_caps() {
        assert_eq!(
            classify_level("something bad happened ERROR during startup"),
            Some(Level::Error)
        );
    }

    #[test]
    fn classify_level_caps_word_prefixing_the_message_with_a_colon() {
        assert_eq!(
            classify_level("2026/01/02 03:04:05 WARNING: [net] link is closing"),
            Some(Level::Warn)
        );
        assert_eq!(
            classify_level("ERROR: disk quota reached"),
            Some(Level::Error)
        );
        assert_eq!(
            classify_level("INFO:root:worker started"),
            Some(Level::Info)
        );
    }

    #[test]
    fn classify_level_counts_and_negations_of_level_words_are_not_levels() {
        for line in [
            "build finished with 0 errors and 0 warnings",
            "sweep done error_count=0 warn_count=0",
            "no warnings: config accepted",
            "summary: 0 ERRORS: none",
            "url=/api/ERROR: path segment",
            "an Error: occurred here today",
        ] {
            assert_eq!(classify_level(line), None, "{line}");
        }
    }

    #[test]
    fn a_klog_stamp_opens_the_message_after_a_prefix_or_at_the_start() {
        let stamp = "W0412 08:15:02.120044";
        for line in [
            "W0412 08:15:02.120044 7 probe.go:41] slow",
            "[pod/a/b] W0412 08:15:02.120044 7 probe.go:41] slow",
            "Apr 12 08:15:02 node kubelet[77]: W0412 08:15:02.120044 7 probe.go:41] slow",
            "2026-04-12 08:15:02.120 W0412 08:15:02.120044 7 probe.go:41] slow",
            "\x1b[0;33mW0412 08:15:02.120044 7 probe.go:41] slow",
            "\x1b[1;36m(Engine pid=9)\x1b[0;0m W0412 08:15:02.120044 7 probe.go:41] slow",
        ] {
            assert!(opens_the_message(line, stamp), "{line}");
        }
    }

    #[test]
    fn a_klog_stamp_quoted_inside_the_message_does_not_open_it() {
        let stamp = "W0412 08:15:02.120044";
        for line in [
            "node notes.sh[9]: seen twice: `W0412 08:15:02.120044 7 probe.go:41] slow`",
            "node notes.sh[9]: the operator said W0412 08:15:02.120044 7 probe.go:41] slow",
            "node notes.sh[9]: \"W0412 08:15:02.120044 7 probe.go:41] slow\"",
        ] {
            assert!(!opens_the_message(line, stamp), "{line}");
        }
    }

    #[test]
    fn classify_level_standalone_caps_rejects_mixed_case() {
        assert_eq!(classify_level("an Error occurred here today"), None);
    }

    #[test]
    fn classify_level_none_when_no_shape_matches() {
        assert_eq!(classify_level("connection refused by peer"), None);
    }

    #[test]
    fn classify_level_only_scans_first_64_bytes() {
        let padding = "x".repeat(100);
        let line = format!("{padding} ERROR");
        assert_eq!(classify_level(&line), None);
    }

    #[test]
    fn classify_level_fatal_word_variants() {
        for word in ["FATAL", "CRIT", "CRITICAL", "EMERG", "EMERGENCY", "PANIC"] {
            assert_eq!(
                classify_level(&format!("[{word}]")),
                Some(Level::Fatal),
                "word {word} should map to Fatal"
            );
        }
    }

    #[test]
    fn classify_level_trace_word() {
        assert_eq!(classify_level("[TRACE]"), Some(Level::Trace));
    }

    #[test]
    fn level_from_tokens_klog_letter_in_timestamp_token() {
        let tokens = vec![Token::Timestamp("E0909 13:07:09.181236".to_string())];
        assert_eq!(
            level_from_tokens(&tokens, "E0909 13:07:09.181236 1 pod_workers.go:1301]"),
            Some(Level::Error),
            "the raw line carries no scannable level, so Some proves the token path"
        );
    }

    #[test]
    fn level_from_tokens_klog_letter_covers_all_four() {
        for (letter, level) in [
            ('E', Level::Error),
            ('W', Level::Warn),
            ('I', Level::Info),
            ('F', Level::Fatal),
        ] {
            let ts = format!("{letter}0920 14:52:55.728948");
            let line = format!("{ts} 7 probe.go:41] no level word here");
            let tokens = vec![Token::Timestamp(ts)];
            assert_eq!(
                level_from_tokens(&tokens, &line),
                Some(level),
                "the raw line carries no scannable level, so Some proves the token path"
            );
        }
    }

    #[test]
    fn level_from_tokens_log_with_module() {
        let tokens = vec![Token::LogWithModule {
            level: "WARN".to_string(),
            module: "transport".to_string(),
        }];
        assert_eq!(
            level_from_tokens(&tokens, "no scannable level"),
            Some(Level::Warn),
            "the raw line carries no scannable level, so Some proves the token path"
        );
    }

    #[test]
    fn level_from_tokens_structured_message() {
        let tokens = vec![Token::StructuredMessage {
            component: "web".to_string(),
            level: "debug".to_string(),
        }];
        assert_eq!(
            level_from_tokens(&tokens, "no scannable level"),
            Some(Level::Debug),
            "the raw line carries no scannable level, so Some proves the token path"
        );
    }

    #[test]
    fn level_from_tokens_bracket_context() {
        let tokens = vec![Token::BracketContext(vec![
            "worker-1".to_string(),
            "CRITICAL".to_string(),
        ])];
        assert_eq!(
            level_from_tokens(&tokens, "no scannable level"),
            Some(Level::Fatal),
            "the raw line carries no scannable level, so Some proves the token path"
        );
    }

    #[test]
    fn level_from_tokens_falls_back_to_byte_scan() {
        let tokens = vec![Token::Path("/var/log/app.log".to_string())];
        assert_eq!(
            level_from_tokens(&tokens, "[ERROR] connection refused"),
            Some(Level::Error)
        );
    }

    #[test]
    fn level_from_tokens_level_word_after_the_timestamp_of_a_prefixed_line() {
        let stamp = "2031-03-04 02:10:11.123";
        for (word, level) in [
            ("WARNING", Level::Warn),
            ("ERROR", Level::Error),
            ("CRITICAL", Level::Fatal),
        ] {
            let line = format!(
                "ledger-sync-worker.log.1.2031-03-04_05:06:07 {stamp} 4172 {word} billing.ledger.sync [-] lag above budget"
            );
            assert!(line.find(word).unwrap() > LEVEL_FALLBACK_SCAN_BYTES);
            let tokens = vec![Token::Timestamp(stamp.to_string())];
            assert_eq!(level_from_tokens(&tokens, &line), Some(level), "{line}");
        }
    }

    #[test]
    fn level_from_tokens_level_word_after_the_timestamp_without_a_pid() {
        let stamp = "2031-03-04 02:10:11.123";
        let line = format!(
            "ledger-sync-worker.log.1.2031-03-04_05:06:07 {stamp} ERROR billing.ledger.sync boom"
        );
        let tokens = vec![Token::Timestamp(stamp.to_string())];
        assert_eq!(level_from_tokens(&tokens, &line), Some(Level::Error));
    }

    #[test]
    fn level_from_tokens_level_word_inside_the_message_is_not_the_level() {
        let stamp = "2031-03-04 02:10:11.123";
        for message in [
            "4172 billing.ledger.sync failed with ERROR in step",
            "4172 17 ERROR billing.ledger.sync two integers before the word",
            "4172 Error billing.ledger.sync the word as a sentence writes it",
        ] {
            let line = format!("ledger-sync-worker.log.1.2031-03-04_05:06:07 {stamp} {message}");
            let tokens = vec![Token::Timestamp(stamp.to_string())];
            assert_eq!(level_from_tokens(&tokens, &line), None, "{line}");
        }
    }

    #[test]
    fn level_from_tokens_none_anywhere_is_none() {
        let tokens = vec![Token::Path("/var/log/app.log".to_string())];
        assert_eq!(
            level_from_tokens(&tokens, "connection refused by peer"),
            None
        );
    }

    #[test]
    fn cardinality_exact_below_boundary() {
        let mut est = ExactThenHll::default();
        for i in 0..500u64 {
            est.insert(i);
        }
        assert!(est.is_exact());
        assert_eq!(est.distinct(), 500);
    }

    #[test]
    fn cardinality_duplicates_do_not_inflate_exact_count() {
        let mut est = ExactThenHll::default();
        for _ in 0..10 {
            est.insert(42);
        }
        assert!(est.is_exact());
        assert_eq!(est.distinct(), 1);
    }

    #[test]
    fn cardinality_conversion_at_boundary_preserves_count() {
        let mut est = ExactThenHll::default();
        for i in 0..CARDINALITY_EXACT_CAP as u64 {
            est.insert(i);
        }
        assert!(est.is_exact());
        assert_eq!(est.distinct(), CARDINALITY_EXACT_CAP as u64);

        est.insert(CARDINALITY_EXACT_CAP as u64);
        assert!(!est.is_exact());
        assert_eq!(
            est.distinct(),
            CARDINALITY_EXACT_CAP as u64 + 1,
            "the hll_estimate clamp guarantees cap+1 exactly"
        );
    }

    #[test]
    fn cardinality_large_set_estimates_within_a_few_percent() {
        let mut est = ExactThenHll::default();
        let true_count = 100_000u64;
        for i in 0..true_count {
            est.insert(splitmix64(i));
        }
        assert!(!est.is_exact());
        let estimate = est.distinct();
        let error = (estimate as f64 - true_count as f64).abs() / true_count as f64;
        assert!(
            error < 0.05,
            "estimate {estimate} vs true {true_count}, error {error:.4}"
        );
    }

    #[test]
    fn cardinality_deterministic_across_runs() {
        let make = || {
            let mut est = ExactThenHll::default();
            for i in 0..10_000u64 {
                est.insert(splitmix64(i));
            }
            est.distinct()
        };
        assert_eq!(make(), make());
    }

    fn splitmix64(seed: u64) -> u64 {
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[test]
    fn template_counts_sums_a_template_recorded_twice() {
        let mut tc = TemplateCounts::default();
        tc.record("connection <VARIES>", 5, None);
        tc.record("connection <VARIES>", 7, None);
        let top = tc.build(12);
        assert_eq!(top.total_groups, 1);
        assert_eq!(
            top.shown[0].count, 12,
            "two groups sharing a template under different anchors must sum"
        );
        assert_eq!(tc.total_members(), 12);
    }

    #[test]
    fn template_counts_cap_truncates_new_templates() {
        let mut tc = TemplateCounts::default();
        for i in 0..TOP_TEMPLATES_TRACKED_CAP {
            tc.record(&format!("template-{i}"), 1, None);
        }
        assert!(!tc.is_truncated());
        tc.record("one-too-many", 1, None);
        assert!(tc.is_truncated(), "new template dropped, sets truncated");
        assert_eq!(
            tc.build(TOP_TEMPLATES_TRACKED_CAP + 1).total_groups,
            TOP_TEMPLATES_TRACKED_CAP
        );
    }

    #[test]
    fn template_counts_cap_keeps_updating_existing_keys() {
        let mut tc = TemplateCounts::default();
        for i in 0..TOP_TEMPLATES_TRACKED_CAP {
            tc.record(&format!("template-{i}"), 1, None);
        }
        tc.record("one-too-many", 1, None);
        tc.record("template-0", 41, None);
        assert_eq!(
            tc.build(TOP_TEMPLATES_TRACKED_CAP + 42).total_groups,
            TOP_TEMPLATES_TRACKED_CAP,
            "new template dropped"
        );
        assert_eq!(
            tc.total_members(),
            TOP_TEMPLATES_TRACKED_CAP + 41,
            "existing key still accumulates"
        );
    }

    #[test]
    fn template_counts_ties_break_by_template_ascending() {
        let mut tc = TemplateCounts::default();
        tc.record("zzz", 3, None);
        tc.record("aaa", 3, None);
        let top = tc.build(6);
        assert_eq!(top.shown[0].template, "aaa");
        assert_eq!(top.shown[1].template, "zzz");
    }

    fn fixture_briefing() -> Briefing {
        Briefing {
            source: Some("kubelet.log".to_string()),
            lines: 3951,
            span: Span {
                first: Some("E0909 13:07:09.181236".to_string()),
                last: Some("E0920 14:52:55.728948".to_string()),
                compared_lines: 3951,
                ..Span::default()
            },
            format: FormatSniff {
                json: 0,
                logfmt: 0,
                plain: 3951,
                dominant: "plain",
                mixed: false,
            },
            levels: Levels {
                fatal: 0,
                error: 2190,
                warn: 412,
                info: 1349,
                debug: 0,
                trace: 0,
                lines_with_level: 3951,
            },
            templates: TopTemplates {
                total_groups: 205,
                shown: vec![
                    TemplateEntry {
                        count: 1205,
                        pct: 1205.0 / 3951.0 * 100.0,
                        template: "E<TIMESTAMP> <PID> pod_workers.go:1301] \"Error syncing pod, skipping\" err=…".to_string(),
                        first_epoch: None,
                        last_epoch: None,
                        span_seconds: None,
                    },
                    TemplateEntry {
                        count: 320,
                        pct: 320.0 / 3951.0 * 100.0,
                        template: "W<TIMESTAMP> <PID> transport.go:356] Unable to cancel request for …".to_string(),
                        first_epoch: None,
                        last_epoch: None,
                        span_seconds: None,
                    },
                ],
                shown_share_pct: 71.2,
                truncated: false,
                singletons: 0,
                singleton_pct: 0.0,
            },
            tokens: vec![
                TokenClass {
                    class: "timestamps",
                    occurrences: 6063,
                    distinct: Distinct::Exact(3940),
                },
                TokenClass {
                    class: "uuids",
                    occurrences: 5352,
                    distinct: Distinct::Estimated(3000),
                },
            ],
            histogram: None,
        }
    }

    #[test]
    fn render_text_includes_header_with_source_and_lines() {
        let out = render_text(&fixture_briefing());
        assert!(out.contains("--- lessence briefing: kubelet.log (3,951 lines)"));
    }

    #[test]
    fn render_text_format_all_plain_hundred_percent_no_decimal() {
        let out = render_text(&fixture_briefing());
        assert!(out.contains("format:  plain 3,951 (100%)"));
    }

    #[test]
    fn render_text_levels_line_matches_expected_shape() {
        let out = render_text(&fixture_briefing());
        assert!(out.contains(
            "levels:  3,951 of 3,951 lines carry a level: error 2,190, warn 412, info 1,349\n"
        ));
    }

    #[test]
    fn render_text_levels_line_says_how_many_lines_carry_no_level() {
        let mut b = fixture_briefing();
        b.lines = 46_285;
        b.levels = Levels {
            warn: 1,
            lines_with_level: 1,
            ..Levels::default()
        };
        let out = render_text(&b);
        assert!(
            out.contains(
                "levels:  1 of 46,285 lines carry a level: warn 1; the other 46,284 carry none\n"
            ),
            "{out}"
        );
    }

    #[test]
    fn render_text_levels_none_detected() {
        let mut b = fixture_briefing();
        b.levels = Levels::default();
        let out = render_text(&b);
        assert!(out.contains("levels:  none detected"));
    }

    #[test]
    fn render_text_keeps_delimiters() {
        let out = render_text(&fixture_briefing());
        assert!(out.starts_with("\n---"));
        assert!(out.trim_end().ends_with("---"));
    }

    #[test]
    fn fmt_count_groups_thousands() {
        assert_eq!(fmt_count(3951), "3,951");
        assert_eq!(fmt_count(999), "999");
        assert_eq!(fmt_count(1_000_000), "1,000,000");
    }

    #[test]
    fn epoch_seconds_bare_10_digit_is_seconds() {
        assert_eq!(
            secs("1757423229"),
            Some(1_757_423_229),
            "2025-09-09T13:07:09Z"
        );
    }

    #[test]
    fn epoch_seconds_bare_13_digit_is_millis() {
        assert_eq!(secs("1757423229000"), Some(1_757_423_229));
    }

    #[test]
    fn epoch_seconds_bare_16_digit_is_micros() {
        assert_eq!(secs("1757423229000000"), Some(1_757_423_229));
    }

    #[test]
    fn epoch_seconds_bare_19_digit_is_nanos() {
        assert_eq!(secs("1757423229000000000"), Some(1_757_423_229));
    }

    #[test]
    fn epoch_seconds_iso8601_t_separator() {
        assert_eq!(
            secs("2025-09-09T13:07:09"),
            ymd_hms_to_epoch(2025, 9, 9, 13, 7, 9)
        );
    }

    #[test]
    fn epoch_seconds_iso8601_space_separator() {
        assert_eq!(
            secs("2025-09-09 13:07:09"),
            ymd_hms_to_epoch(2025, 9, 9, 13, 7, 9)
        );
    }

    #[test]
    fn epoch_seconds_slash_date() {
        assert_eq!(
            secs("2025/09/09 13:07:09"),
            ymd_hms_to_epoch(2025, 9, 9, 13, 7, 9)
        );
    }

    #[test]
    fn epoch_seconds_apache_clf() {
        assert_eq!(
            secs("09/Sep/2025:13:07:09"),
            ymd_hms_to_epoch(2025, 9, 9, 13, 7, 9)
        );
    }

    #[test]
    fn epoch_seconds_asctime_with_weekday_and_year() {
        assert_eq!(
            secs("Tue Sep 9 13:07:09 2025"),
            ymd_hms_to_epoch(2025, 9, 9, 13, 7, 9)
        );
    }

    #[test]
    fn epoch_seconds_compact() {
        assert_eq!(
            secs("20250909T130709"),
            ymd_hms_to_epoch(2025, 9, 9, 13, 7, 9)
        );
    }

    #[test]
    fn epoch_seconds_rejects_unrecognized_shape() {
        assert_eq!(secs("not a timestamp"), None);
    }

    #[test]
    fn epoch_seconds_rejects_empty_string() {
        assert_eq!(secs(""), None);
    }

    #[test]
    fn epoch_seconds_rejects_bad_all_digit_length() {
        assert_eq!(
            secs("12345678901"),
            None,
            "11 digits matches none of 10/13/16/19"
        );
    }

    #[test]
    fn epoch_seconds_rejects_invalid_calendar_date() {
        assert_eq!(secs("2025-13-09T13:07:09"), None, "month 13");
    }

    #[test]
    fn tokens_zero_count_class_is_absent() {
        let tokens = token_classes_by_occurrence(vec![
            TokenClass {
                class: "timestamps",
                occurrences: 5,
                distinct: Distinct::Exact(5),
            },
            TokenClass {
                class: "uuids",
                occurrences: 0,
                distinct: Distinct::Exact(0),
            },
        ]);
        assert!(tokens.iter().all(|t| t.class != "uuids"));
        assert_eq!(tokens.len(), 1);
    }

    #[test]
    fn tokens_ordered_by_occurrences_descending_then_class_ascending() {
        let tokens = token_classes_by_occurrence(vec![
            TokenClass {
                class: "uuids",
                occurrences: 5,
                distinct: Distinct::Exact(5),
            },
            TokenClass {
                class: "paths",
                occurrences: 5,
                distinct: Distinct::Exact(5),
            },
            TokenClass {
                class: "timestamps",
                occurrences: 10,
                distinct: Distinct::Exact(10),
            },
        ]);
        assert_eq!(
            tokens.iter().map(|t| t.class).collect::<Vec<_>>(),
            vec!["timestamps", "paths", "uuids"]
        );
    }

    #[test]
    fn template_counts_singletons_counted_and_percented() {
        let mut tc = TemplateCounts::default();
        tc.record("a", 1, None);
        tc.record("b", 1, None);
        tc.record("c", 3, None);
        let top = tc.build(5);
        assert_eq!(top.singletons, 2);
        assert!((top.singleton_pct - 40.0).abs() < f64::EPSILON);
    }

    #[test]
    fn epoch_seconds_iso8601_applies_numeric_offset() {
        assert_eq!(
            secs("2025-09-09T15:07:09+02:00"),
            secs("2025-09-09T13:07:09Z")
        );
        assert_eq!(
            secs("2025-09-09T15:07:09.123+0200"),
            secs("2025-09-09T13:07:09Z")
        );
    }

    #[test]
    fn signed_hour_offsets_compare_on_the_utc_clock_across_midnight() {
        for (local, utc) in [
            ("2025-03-01T01:07:09.123+02", "2025-02-28T23:07:09Z"),
            ("2025-12-31 22:07:09 -03", "2026-01-01T01:07:09Z"),
            ("2025-03-01T01:07:09+02:30", "2025-02-28T22:37:09Z"),
            ("2025-12-31T22:07:09-0330", "2026-01-01T01:37:09Z"),
        ] {
            assert_eq!(read_stamp(local), read_stamp(utc), "{local}");
        }
    }

    #[test]
    fn malformed_offsets_do_not_state_a_zone() {
        for suffix in ["+24", "+03:", "-036", "+02:60"] {
            let stamp = format!("2025-03-01T01:07:09{suffix}");
            assert_eq!(clock_of(&stamp), YEAR_NO_ZONE, "{stamp}");
        }
    }

    #[test]
    fn epoch_seconds_bracketed_clf_applies_offset() {
        assert_eq!(
            secs("[09/Sep/2025:13:07:09 -0700]"),
            ymd_hms_to_epoch(2025, 9, 9, 20, 7, 9)
        );
    }

    #[test]
    fn epoch_seconds_rejects_hour_past_23() {
        assert_eq!(secs("2025-09-09T25:00:00Z"), None);
    }

    #[test]
    fn format_from_line_bracket_or_brace_prose_is_not_json() {
        assert_eq!(format_from_line(&[], "[ERROR]"), FormatClass::Plain);
        assert_eq!(
            format_from_line(&[], "{worker stopped}"),
            FormatClass::Plain
        );
    }

    #[test]
    fn format_from_line_go_event_struct_token_is_not_json() {
        let tokens = vec![Token::EmbeddedJson(
            "&Event{ObjectMeta:{web-a.17f3  default    0 map[] []}".to_string(),
        )];
        assert_eq!(format_from_line(&tokens, ""), FormatClass::Plain);
    }

    #[test]
    fn level_from_tokens_reads_the_level_field_of_a_json_record_behind_a_prefix() {
        let cases = [
            (
                r#"[pod/shop-api-7d9f/api] {"component":"checkout","order":"o-1","took_ms":12,"level":"error","msg":"declined"}"#,
                Some(Level::Error),
            ),
            (
                r#"[pod/shop-api-7d9f/api] {"severity":"WARN","msg":"slow"}"#,
                Some(Level::Warn),
            ),
            (
                r#"2026-03-01T10:00:00Z {"Level":"Debug","msg":"tick"}  "#,
                Some(Level::Debug),
            ),
            (
                r#"[pod/a/b] {"msg":"retry after ERROR from upstream","lvl":"info"}"#,
                Some(Level::Info),
            ),
            (
                r#"{"component":"gitaly","subcomponent":"gitaly","pid":27,"time":"t","level":"warning"}"#,
                Some(Level::Warn),
            ),
        ];
        for (line, want) in cases {
            assert_eq!(level_from_tokens(&[], line), want, "{line}");
        }
    }

    #[test]
    fn a_json_record_level_word_in_a_value_or_nested_field_is_not_its_level() {
        let level_field_of_a_json_record =
            |line: &str| json_prefix_and_level(line).map(|(_, level)| level);
        assert_eq!(
            level_field_of_a_json_record(
                r#"[pod/a/b] {"msg":"level error seen","extra":{"level":"error"}}"#
            ),
            None
        );
        assert_eq!(
            level_field_of_a_json_record(r#"[pod/a/b] {"level":42,"severity":"error"}"#),
            Some(Level::Error),
            "a number is no level word, so the next level field speaks"
        );
        assert_eq!(
            level_field_of_a_json_record(r#"[pod/{x}/b] {"level":"error"}"#),
            Some(Level::Error),
            "a brace in the prefix is passed over"
        );
        assert_eq!(
            level_field_of_a_json_record(r#"[pod/a/b] {"level":"error"} trailing"#),
            None,
            "the record must run to the end of the line"
        );
        assert_eq!(level_field_of_a_json_record("Foo{level=error}"), None);
    }

    #[test]
    fn a_json_record_without_its_own_level_keeps_the_level_its_message_or_nested_field_states() {
        let stamp = Token::Timestamp("2026-03-01T10:00:00Z".into());
        for (tokens, line, want) in [
            (
                vec![stamp],
                r#"{"log":"2026-03-01T10:00:00Z ERROR payment refused\n","stream":"stderr"}"#,
                Level::Error,
            ),
            (
                vec![],
                r#"{"MESSAGE":"time=2026-03-01T10:00:00Z level=warning msg=\"slow\"","_PID":"7"}"#,
                Level::Warn,
            ),
            (
                vec![],
                r#"{"log":{"level":"error","logger":"app"},"message":"boom"}"#,
                Level::Error,
            ),
            (
                vec![],
                r#"{"jsonPayload":{"level":"error","msg":"boom"}}"#,
                Level::Error,
            ),
            (
                vec![],
                r#"[pod/a/b] {"msg":"level=error boom"}"#,
                Level::Error,
            ),
        ] {
            assert_eq!(level_from_tokens(&tokens, line), Some(want), "{line}");
        }
    }

    #[test]
    fn a_json_records_own_level_wins_over_a_klog_stamp_its_message_quotes() {
        let stamp = Token::Timestamp("W0909 13:07:09.181236".into());
        for line in [
            r#"{"level":"info","msg":"[job] W0909 13:07:09.181236 ready"}"#,
            r#"[pod/a/b] {"level":"info","msg":"[job] W0909 13:07:09.181236 ready"}"#,
        ] {
            assert_eq!(
                line_level(std::slice::from_ref(&stamp), line),
                Some((Level::Info, false)),
                "{line}"
            );
        }
    }

    #[test]
    fn json_line_level_keeps_the_prefix_and_top_level_precedence() {
        for (line, want) in [
            (r#"[INFO] {"extra":{"level":"error"}}"#, Level::Info),
            (r#"level=warn {"msg":"[ERROR] retry"}"#, Level::Warn),
            (r#"[WARN] {"severity":"debug"}"#, Level::Debug),
            ("job {level=error}", Level::Error),
        ] {
            assert_eq!(line_level(&[], line), Some((want, false)), "{line}");
        }
        let stamp = Token::Timestamp("I0909 13:07:09.181236".into());
        assert_eq!(
            line_level(&[stamp], r#"I0909 13:07:09.181236 {"level":"error"}"#),
            Some((Level::Info, false))
        );
    }

    #[test]
    fn json_line_level_reads_module_and_logfmt_tokens_behind_a_long_prefix() {
        let prefix = format!("[pod/{}/app]", "a".repeat(70));
        let module = Token::LogWithModule {
            module: "hibernate_sql".into(),
            level: "error".into(),
        };
        let line = format!(r#"{prefix} ERROR [hibernate_sql] {{"msg":"retry"}}"#);
        assert_eq!(line_level(&[module], &line), Some((Level::Error, false)));

        let structured = Token::StructuredMessage {
            component: "web".into(),
            level: "warn".into(),
        };
        let line = format!(r#"{prefix} level=warn component=web {{"msg":"retry"}}"#);
        assert_eq!(line_level(&[structured], &line), Some((Level::Warn, false)));
    }

    #[test]
    fn classify_level_ignores_level_key_suffixes() {
        assert_eq!(classify_level("start loglevel=debug done"), None);
        assert_eq!(classify_level("start min_severity=warn done"), None);
        assert_eq!(
            classify_level("cfg loglevel=debug level=error"),
            Some(Level::Error)
        );
    }

    fn secs(ts: &str) -> Option<i64> {
        read_stamp(ts).map(|r| r.seconds)
    }

    fn clock_of(ts: &str) -> Clock {
        read_stamp(ts).unwrap_or_else(|| panic!("{ts} reads")).clock
    }

    const NO_YEAR_NO_ZONE: Clock = Clock {
        year: false,
        zone: false,
    };
    const YEAR_NO_ZONE: Clock = Clock {
        year: true,
        zone: false,
    };
    const YEAR_AND_ZONE: Clock = Clock {
        year: true,
        zone: true,
    };

    #[test]
    fn a_klog_or_syslog_stamp_states_no_year_and_no_zone() {
        for ts in ["E0909 13:07:09.181236", "Sep  9 13:07:09"] {
            assert_eq!(clock_of(ts), NO_YEAR_NO_ZONE, "{ts}");
        }
    }

    #[test]
    fn a_stamp_without_a_year_is_never_placed_on_the_current_one() {
        let fixed = ymd_hms_to_epoch(YEAR_OF_A_STAMP_WITHOUT_ONE, 9, 9, 13, 7, 9);
        assert_eq!(secs("E0909 13:07:09.181236"), fixed);
        assert_eq!(secs("Sep  9 13:07:09"), fixed);
        assert_eq!(
            secs("Feb 29 10:00:00"),
            ymd_hms_to_epoch(2000, 2, 29, 10, 0, 0),
            "29 February reads without a year"
        );
    }

    #[test]
    fn a_stamp_states_its_zone_only_when_it_writes_one() {
        assert_eq!(clock_of("2025-09-09T13:07:09Z"), YEAR_AND_ZONE);
        assert_eq!(clock_of("2025-09-09T13:07:09.5+02:00"), YEAR_AND_ZONE);
        assert_eq!(clock_of("2025-09-09 13:07:09 UTC"), YEAR_AND_ZONE);
        assert_eq!(clock_of("1757423229"), YEAR_AND_ZONE);
        assert_eq!(clock_of("[17/May/2015:08:05:32 +0000]"), YEAR_AND_ZONE);
        assert_eq!(clock_of("2025-09-09 13:07:09"), YEAR_NO_ZONE);
        assert_eq!(clock_of("2025-09-09 13:07:09,194"), YEAR_NO_ZONE);
        assert_eq!(clock_of("2025-09-09 13:07:09 - started"), YEAR_NO_ZONE);
        assert_eq!(clock_of("2025/09/09 13:07:09"), YEAR_NO_ZONE);
        assert_eq!(clock_of("20250909T130709"), YEAR_NO_ZONE);
        assert_eq!(clock_of("Tue Sep 9 13:07:09 2025"), YEAR_NO_ZONE);
    }

    fn span_of(stamps: &[&str], total_lines: usize) -> (Span, Option<Histogram>) {
        let mut b = SpanBuilder::default();
        for s in stamps {
            b.record(s);
        }
        b.build(total_lines)
    }

    #[test]
    fn compact_digits_compare_as_wall_time_across_leap_day() {
        let (span, _) = span_of(&["20240229235802", "20240301000302"], 2);
        assert_eq!(span.compared_lines, 2);
        assert_eq!(span.duration_seconds, Some(300));
        assert_eq!(span.year_known, Some(true));
        assert_eq!(span.zone_known, Some(false));
        assert_eq!(
            render_time_line(&span, 2).as_deref(),
            Some("time:    20240229235802 → 20240301000302 (5m 0s)")
        );
        assert_eq!(secs("20230229235802"), None);
        assert_eq!(secs("20240301000302"), secs("20240301T000302"));
    }

    #[test]
    fn the_span_runs_from_the_earliest_to_the_latest_stamp_not_the_first_and_last_line() {
        let (span, _) = span_of(
            &[
                "2025-09-09T13:07:09Z",
                "2025-09-09T13:06:00Z",
                "2025-09-09T13:08:00Z",
                "2025-09-09T13:07:30Z",
            ],
            4,
        );
        assert_eq!(span.first.as_deref(), Some("2025-09-09T13:06:00Z"));
        assert_eq!(span.last.as_deref(), Some("2025-09-09T13:08:00Z"));
        assert_eq!(span.first_line.as_deref(), Some("2025-09-09T13:07:09Z"));
        assert_eq!(span.last_line.as_deref(), Some("2025-09-09T13:07:30Z"));
        assert_eq!(span.duration_seconds, Some(120));
        assert_eq!(span.in_time_order, Some(false));
        assert_eq!(span.lines_per_second, Some(4.0 / 120.0));
    }

    #[test]
    fn stamps_in_time_order_say_so() {
        let (span, _) = span_of(
            &[
                "2025-09-09T13:07:09Z",
                "2025-09-09T13:07:09Z",
                "2025-09-09T13:08:00Z",
            ],
            3,
        );
        assert_eq!(span.in_time_order, Some(true));
        assert_eq!(span.duration_seconds, Some(51));
        assert_eq!(span.year_known, Some(true));
        assert_eq!(span.zone_known, Some(true));
    }

    #[test]
    fn a_yearless_span_is_never_rolled_into_a_next_year() {
        let (span, _) = span_of(&["I0829 01:12:02.473461", "I0828 06:31:20.695206"], 2);
        assert_eq!(span.first.as_deref(), Some("I0828 06:31:20.695206"));
        assert_eq!(span.last.as_deref(), Some("I0829 01:12:02.473461"));
        assert_eq!(span.duration_seconds, Some(67_242));
        assert_eq!(span.year_known, Some(false));
        assert_eq!(span.zone_known, Some(false));
    }

    #[test]
    fn a_yearless_span_longer_than_half_a_year_is_unknown_since_it_may_cross_a_year_end() {
        let (span, hist) = span_of(&["Jan  1 01:01:19", "Aug 29 05:26:17"], 2);
        assert_eq!(span.first, None);
        assert_eq!(span.last, None);
        assert_eq!(span.duration_seconds, None);
        assert!(hist.is_none(), "{hist:?}");
        assert_eq!(span.first_line.as_deref(), Some("Jan  1 01:01:19"));
        assert_eq!(span.compared_lines, 2);
        let (within, _) = span_of(&["Jan  1 01:01:19", "Jul  1 01:01:19"], 2);
        assert_eq!(within.duration_seconds, Some(182 * 86_400));
    }

    #[test]
    fn stamps_on_two_clocks_are_not_compared_and_the_span_is_the_clock_most_lines_read_on() {
        let (span, _) = span_of(
            &[
                "2026-08-29T01:14:22Z",
                "2026/08/28 01:15:18",
                "2026/08/28 01:15:40",
            ],
            3,
        );
        assert_eq!(span.first.as_deref(), Some("2026/08/28 01:15:18"));
        assert_eq!(span.last.as_deref(), Some("2026/08/28 01:15:40"));
        assert_eq!(span.compared_lines, 2);
        assert_eq!(span.stamped_lines, 3);
        assert_eq!(span.zone_known, Some(false));
        assert_eq!(span.first_line.as_deref(), Some("2026-08-29T01:14:22Z"));
    }

    #[test]
    fn the_busiest_share_is_out_of_every_line_not_only_the_stamped_ones() {
        let (_, hist) = span_of(
            &[
                "2026-08-26 17:21:55,194",
                "2026-08-26 17:21:56,000",
                "2026-08-29 01:11:46,011",
            ],
            10,
        );
        let hist = hist.expect("three stamps on one clock make a histogram");
        assert_eq!(hist.lines, 3);
        assert_eq!(hist.busiest_count, 2);
        assert!((hist.busiest_pct - 20.0).abs() < 1e-9, "{hist:?}");
    }

    #[test]
    fn stamps_that_run_backwards_are_bucketed_between_the_earliest_and_the_latest() {
        let (_, hist) = span_of(
            &[
                "2026-08-29T01:14:22Z",
                "2026-08-28T01:15:18Z",
                "2026-08-28T01:15:40Z",
            ],
            3,
        );
        let hist = hist.expect("a histogram");
        assert_eq!(hist.buckets.len(), 24, "{hist:?}");
        assert_eq!(hist.buckets[0], 2, "{hist:?}");
        assert_eq!(hist.buckets[23], 1, "{hist:?}");
        assert_eq!(hist.busiest_count, 2);
    }

    #[test]
    fn a_log_without_stamps_has_no_clock_facts() {
        let (span, hist) = span_of(&[], 3);
        assert_eq!(span, Span::default());
        assert!(hist.is_none());
        let json = serde_json::to_value(&span).unwrap();
        assert!(json.get("year_known").is_none(), "{json}");
        assert!(json.get("in_time_order").is_none(), "{json}");
    }

    #[test]
    fn an_unread_stamp_is_kept_as_written_and_compared_with_nothing() {
        let (span, hist) = span_of(&["01:11:59.623"], 1);
        assert_eq!(span.first_line.as_deref(), Some("01:11:59.623"));
        assert_eq!(span.last_line.as_deref(), Some("01:11:59.623"));
        assert_eq!(span.first, None);
        assert_eq!(span.stamped_lines, 1);
        assert_eq!(span.compared_lines, 0);
        assert!(hist.is_none());
    }

    #[test]
    fn a_template_states_epochs_only_for_stamps_with_a_year_and_a_zone() {
        let mut tc = TemplateCounts::default();
        tc.record("a", 2, Some((100, 160, NO_YEAR_NO_ZONE)));
        tc.record("b", 2, Some((1_000, 1_007, YEAR_AND_ZONE)));
        tc.record("c", 2, Some((1_000, 1_009, YEAR_NO_ZONE)));
        let top = tc.build(6);
        let entry = |t: &str| top.shown.iter().find(|e| e.template == t).unwrap().clone();
        let a = entry("a");
        assert_eq!(
            (a.first_epoch, a.last_epoch, a.span_seconds),
            (None, None, Some(60))
        );
        let b = entry("b");
        assert_eq!(
            (b.first_epoch, b.last_epoch, b.span_seconds),
            (Some(1_000), Some(1_007), Some(7))
        );
        let c = entry("c");
        assert_eq!(
            (c.first_epoch, c.last_epoch, c.span_seconds),
            (None, None, Some(9))
        );
    }

    #[test]
    fn a_template_seen_on_two_clocks_states_no_range() {
        let mut tc = TemplateCounts::default();
        tc.record("a", 1, Some((100, 100, NO_YEAR_NO_ZONE)));
        tc.record("a", 1, Some((5, 5, YEAR_AND_ZONE)));
        tc.record("b", 1, Some((100, 100, YEAR_AND_ZONE)));
        tc.record("b", 1, Some((90, 130, YEAR_AND_ZONE)));
        let top = tc.build(4);
        assert_eq!(top.shown[0].template, "a");
        assert_eq!(top.shown[0].span_seconds, None);
        assert_eq!(top.shown[1].span_seconds, Some(40));
        assert_eq!(top.shown[1].first_epoch, Some(90));
    }

    #[test]
    fn the_text_briefing_states_its_time_span_and_no_tables() {
        let out = render_text(&fixture_briefing());
        for gone in ["span:", "shape:", "top templates", "rare:", "tokens:"] {
            assert!(!out.contains(gone), "{gone} left the text briefing: {out}");
        }
        let b = fixture_briefing();
        let time = out
            .lines()
            .find(|l| l.starts_with("time:"))
            .unwrap_or_else(|| panic!("{out}"));
        assert!(
            time.contains(&format!(
                "{} → {}",
                b.span.first.as_deref().unwrap(),
                b.span.last.as_deref().unwrap()
            )),
            "{out}"
        );
        assert_eq!(out.lines().count(), 6, "{out}");
    }

    fn inferred(tokens: &[Token], line: &str) -> Option<(Level, bool)> {
        line_level(tokens, line)
    }

    #[test]
    fn a_level_is_inferred_from_the_shape_that_opens_the_message() {
        for (line, want) in [
            ("error: could not compile `app`", Level::Error),
            ("error[E0308]: mismatched types", Level::Error),
            ("warning: unused variable: `x`", Level::Warn),
            ("Warning: deprecated option", Level::Warn),
            (
                "fatal error: stdio.h: No such file or directory",
                Level::Fatal,
            ),
            (
                "FAILED tests/test_io.py::test_read - AssertionError",
                Level::Error,
            ),
            ("FAIL: test_parse (tests.test_x.TestX)", Level::Error),
            ("FAIL\tgithub.com/acme/app\t0.012s", Level::Error),
            ("--- FAIL: TestParse (0.00s)", Level::Error),
            ("thread 'main' panicked at src/main.rs:3:5:", Level::Fatal),
            ("Traceback (most recent call last):", Level::Error),
            ("ValueError: invalid literal for int()", Level::Error),
            ("java.lang.IllegalStateException: closed", Level::Error),
            ("Exception: boom", Level::Error),
            ("panic: runtime error: index out of range", Level::Fatal),
        ] {
            assert_eq!(inferred(&[], line), Some((want, true)), "{line}");
        }
    }

    #[test]
    fn the_message_opens_after_brackets_a_stamp_a_ci_prefix_or_a_syslog_header() {
        let stamp = |s: &str| vec![Token::Timestamp(s.into())];
        let long_prefix = format!("[pod/{}/app] [warn] slow request", "n".repeat(70));
        assert_eq!(
            inferred(&[], &long_prefix),
            Some((Level::Warn, true)),
            "a bracketed level past the first bytes"
        );
        assert_eq!(
            inferred(
                &stamp("Dec 07 10:00:00"),
                "Dec 07 10:00:00 host sshd[42]: error: PAM authentication failure"
            ),
            Some((Level::Error, true))
        );
        assert_eq!(
            inferred(
                &stamp("2025-01-02T03:04:05.1234567Z"),
                "build\tRun tests\t2025-01-02T03:04:05.1234567Z Error: Process completed with exit code 1."
            ),
            Some((Level::Error, true))
        );
        assert_eq!(
            inferred(
                &stamp("2025-01-02T03:04:05Z"),
                "[pod/a-1/app] 2025-01-02T03:04:05Z Traceback (most recent call last):"
            ),
            Some((Level::Error, true))
        );
        assert_eq!(
            inferred(&[], "##[error]Process completed with exit code 1.").map(|(l, _)| l),
            Some(Level::Error)
        );
    }

    #[test]
    fn a_level_word_inside_a_sentence_is_no_level() {
        for line in [
            "the request failed with error: timeout",
            "an error occurred while reading the socket",
            "retrying after Error in handler",
            "no warnings: config 7 accepted",
            "Disk error: retrying",
            "FAILEDX is a test name",
            "FAILURES were counted",
            "checked 3 tests, 0 FAIL",
            "MyErrorHandler started",
            "thread 'main' started",
            "Errors: 0",
        ] {
            assert_eq!(inferred(&[], line), None, "{line}");
        }
    }

    #[test]
    fn a_level_the_line_states_is_not_inferred() {
        assert_eq!(
            inferred(&[], "[ERROR] connection refused"),
            Some((Level::Error, false))
        );
        assert_eq!(
            inferred(&[], "WRN: disk almost full"),
            Some((Level::Warn, false))
        );
        assert_eq!(
            inferred(&[], "time=1 level=warn msg=\"error: x\""),
            Some((Level::Warn, false))
        );
    }

    #[test]
    fn a_bracketed_upper_case_level_anywhere_on_the_line_is_its_level() {
        for (line, want) in [
            (
                "debug 2026-08-29T01:10:39.842+0000 7df74e9e0640  0 log_channel(cluster) log [WRN] : 256 slow requests",
                Level::Warn,
            ),
            (
                "mon.a scrub log [ERR] : 1 inconsistent object",
                Level::Error,
            ),
            ("osd.3 heartbeat [ERROR] no reply", Level::Error),
            ("agent poll [WARN] retrying", Level::Warn),
            ("agent poll [WARNING] retrying", Level::Warn),
            ("worker 7 [FTL] cannot continue", Level::Fatal),
            ("worker 7 [FATAL] cannot continue", Level::Fatal),
            ("disk check [CRIT] array degraded", Level::Fatal),
        ] {
            assert_eq!(inferred(&[], line), Some((want, false)), "{line}");
        }
    }

    #[test]
    fn a_level_word_in_a_sentence_or_a_lower_case_bracket_is_no_level() {
        for line in [
            "mon.a scrub found an error in pg 2.1",
            "the request saw a warning from upstream",
            "mon.a scrub log [ERRORS] : 3 counted",
            "mon.a scrub log [DBG] : from admin socket",
        ] {
            assert_eq!(inferred(&[], line), None, "{line}");
        }
    }

    #[test]
    fn a_fractional_epoch_reads_as_its_whole_seconds_on_a_clock_that_states_an_instant() {
        let r = read_stamp("1787739884.1907396").unwrap();
        assert_eq!(r.seconds, 1_787_739_884);
        assert!(r.clock.states_an_instant());
        assert_eq!(
            read_stamp("1787739884190.5").unwrap().seconds,
            1_787_739_884
        );
        assert_eq!(read_stamp("12.5"), None, "a short decimal is no epoch");
        assert_eq!(read_stamp("1787739884."), None);
        assert_eq!(read_stamp("1787739884.1a"), None);
    }

    #[test]
    fn stamps_on_another_clock_are_stated_beside_the_span_never_inside_it() {
        let (span, _) = span_of(
            &[
                "2026-08-27T00:14:04.985+0000",
                "2026-08-26 10:18:03.800708",
                "2026-08-29T07:51:34.420+0000",
                "2026-08-26 11:00:00.000001",
                "2026-08-28T01:00:00.000+0000",
            ],
            5,
        );
        assert_eq!(span.first.as_deref(), Some("2026-08-27T00:14:04.985+0000"));
        assert_eq!(span.last.as_deref(), Some("2026-08-29T07:51:34.420+0000"));
        assert_eq!(span.compared_lines, 3);
        assert_eq!(
            span.other_clocks,
            vec![OtherClock {
                lines: 2,
                first: Some("2026-08-26 10:18:03.800708".to_string()),
                last: Some("2026-08-26 11:00:00.000001".to_string()),
                year_known: true,
                zone_known: false,
            }]
        );
        assert_eq!(
            render_time_line(&span, 5).as_deref(),
            Some(
                "time (stamps of 3 of 5 lines): 2026-08-27T00:14:04.985+0000 → 2026-08-29T07:51:34.420+0000 (2d 7h); \
                 2 lines on another clock (no zone), not compared: \
                 2026-08-26 10:18:03.800708 → 2026-08-26 11:00:00.000001"
            )
        );
        let (one_clock, _) = span_of(&["2026-08-27T00:14:04Z", "2026-08-27T00:15:04Z"], 2);
        assert!(one_clock.other_clocks.is_empty());
        assert!(
            !serde_json::to_string(&one_clock)
                .unwrap()
                .contains("other_clocks")
        );
    }

    #[test]
    fn the_time_line_states_an_epoch_as_its_utc_time() {
        let (span, _) = span_of(&["1787739884.1907396", "1787990197"], 2);
        assert_eq!(
            render_time_line(&span, 2).as_deref(),
            Some("time:    2026-08-26T10:24:44Z → 2026-08-29T07:56:37Z (2d 21h)")
        );
    }

    #[test]
    fn a_fractional_epoch_field_joins_the_span_of_iso_stamps() {
        let (span, _) = span_of(
            &[
                "2026-08-27T15:01:21.521Z",
                "1787739884.1907396",
                "2026-08-29T07:54:42.690Z",
            ],
            3,
        );
        assert_eq!(span.first.as_deref(), Some("1787739884.1907396"));
        assert_eq!(span.last.as_deref(), Some("2026-08-29T07:54:42.690Z"));
        assert_eq!(span.zone_known, Some(true));
    }

    #[test]
    fn a_duration_reads_in_its_two_largest_units() {
        assert_eq!(fmt_duration(42), "42s");
        assert_eq!(fmt_duration(3 * 60 + 5), "3m 5s");
        assert_eq!(fmt_duration(2 * 3600 + 7 * 60 + 9), "2h 7m");
        assert_eq!(fmt_duration(3 * 86_400 + 4 * 3600 + 1), "3d 4h");
    }
}
