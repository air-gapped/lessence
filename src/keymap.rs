//! The key map: the default text map of the lines that are JSON object
//! records (lessence-qyf5, `docs/decisions/lessence-qyf5.md`). One line per
//! kind of record (same top-level keys and normalized prefix) with its count, its
//! first and last line, and every key of that kind merged into one JSON tree.
//! A key whose one value every record carries shows that value; a key with
//! few values shows each with its count; a key with more shows how many.

use crate::briefing::Level;
use crate::folder::PrefixValues;
use crate::normalize::Normalizer;
use crate::patterns::{LogLine, Token};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::Write as _;

/// The most different values a key may hold and still show each with its
/// count: the slot split's own cutoff, where a few recurring words name
/// different events and many name values of one event.
const VALUES_SHOWN: usize = crate::folder::MAX_EVENT_WORDS;

/// Distinct values are counted exactly up to this many per key path; past
/// it the count prints as a lower bound and the stored hashes are dropped.
pub const DISTINCT_CAP: usize = 16_384;

type Pairs<'a> = Vec<(Cow<'a, str>, Json<'a>)>;

/// The JSON object record a line holds, after an optional prefix such as
/// `[pod/name/container] `: the object that runs from a `{` to the end of the
/// line. Only a line that ends in `}` is parsed at all. A prefix is metadata
/// set off by whitespace and holds no quoted text: an object glued to a key
/// (`nodeConfig={...}`) or after a quoted message is a value the line's
/// message carries, and the line stays in the map with its message.
fn json_record_of<'a>(line: &'a str, previous: Option<&Node>) -> Option<(&'a str, Pairs<'a>)> {
    let line = line.trim_end();
    if !line.ends_with('}') {
        return None;
    }
    line.match_indices('{')
        .take(crate::briefing::JSON_RECORD_START_ATTEMPTS)
        .take_while(|&(at, _)| !line[..at].contains('"'))
        .filter(|&(at, _)| {
            line[..at]
                .chars()
                .next_back()
                .is_none_or(char::is_whitespace)
        })
        .find_map(|(at, _)| {
            Parser::new(&line[at..])
                .record(previous)
                .map(|pairs| (&line[..at], pairs))
        })
}

/// A parsed value whose objects keep their keys in the order the record
/// wrote them; an array or a scalar is one leaf value.
enum Json<'a> {
    Object(Vec<(Cow<'a, str>, Json<'a>)>),
    Leaf(Scalar<'a>),
}

/// A leaf as the record wrote it: its JSON text without the whitespace
/// between tokens, and for a string its decoded text. Numbers keep their
/// digits as written, so a value shown is a value the log holds.
struct Scalar<'a> {
    text: Cow<'a, str>,
    is_string: bool,
}

/// Nesting deeper than this is not read as a record.
const MAX_DEPTH: usize = 128;

/// A strict JSON (RFC 8259) reader over one candidate record.
struct Parser<'a> {
    text: &'a str,
    at: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Parser {
            text,
            at: 0,
            depth: 0,
        }
    }

    fn record(mut self, previous: Option<&Node>) -> Option<Vec<(Cow<'a, str>, Json<'a>)>> {
        let Json::Object(pairs) = self.value::<true>(previous)? else {
            return None;
        };
        self.skip_ws();
        (self.at == self.text.len()).then_some(pairs)
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Option<()> {
        self.skip_ws();
        (self.peek()? == byte).then(|| self.at += 1)
    }

    /// An array is a single leaf. Validate its elements without building
    /// trees or compacting nested arrays that would be discarded.
    fn value<const KEEP: bool>(&mut self, previous: Option<&Node>) -> Option<Json<'a>> {
        self.skip_ws();
        let start = self.at;
        let byte = self.peek()?;
        let text = match byte {
            b'{' => return self.object::<KEEP>(previous),
            b'[' => {
                self.array()?;
                if KEEP {
                    compact(&self.text[start..self.at])
                } else {
                    Cow::Borrowed("")
                }
            }
            b'"' => self.string()?,
            _ => {
                self.literal_or_number()?;
                Cow::Borrowed(&self.text[start..self.at])
            }
        };
        Some(Json::Leaf(Scalar {
            text,
            is_string: byte == b'"',
        }))
    }

    fn nest(&mut self) -> Option<()> {
        self.depth += 1;
        (self.depth <= MAX_DEPTH).then_some(())
    }

    /// Up to the first mismatch the keys match a prefix of a merged object,
    /// so they are unique. After that, check every key for repeats as usual.
    fn object<const KEEP: bool>(&mut self, mut previous: Option<&Node>) -> Option<Json<'a>> {
        self.nest()?;
        self.at += 1;
        let mut pairs = Vec::with_capacity(previous.map_or(0, |node| node.keys.len().min(64)));
        self.skip_ws();
        if self.peek()? == b'}' {
            self.at += 1;
        } else {
            loop {
                self.skip_ws();
                if self.peek()? != b'"' {
                    return None;
                }
                let key = self.string()?;
                self.eat(b':')?;
                let expected = previous
                    .and_then(|node| node.keys.get(pairs.len()))
                    .filter(|(k, _)| **k == *key);
                if let Some((_, child)) = expected {
                    let nested = match child {
                        Child::Object(node) => Some(node),
                        Child::Leaf(_) => None,
                    };
                    pairs.push((key, self.value::<KEEP>(nested)?));
                } else {
                    previous = None;
                    let value = self.value::<KEEP>(None)?;
                    if KEEP {
                        match pairs.iter_mut().find(|(held, _)| *held == key) {
                            Some(repeated) => repeated.1 = value,
                            None => pairs.push((key, value)),
                        }
                    }
                }
                self.skip_ws();
                match self.peek()? {
                    b',' => self.at += 1,
                    b'}' => {
                        self.at += 1;
                        break;
                    }
                    _ => return None,
                }
            }
        }
        self.depth -= 1;
        Some(Json::Object(pairs))
    }

    fn array(&mut self) -> Option<()> {
        self.nest()?;
        self.at += 1;
        self.skip_ws();
        if self.peek()? == b']' {
            self.at += 1;
        } else {
            loop {
                self.value::<false>(None)?;
                self.skip_ws();
                match self.peek()? {
                    b',' => self.at += 1,
                    b']' => {
                        self.at += 1;
                        break;
                    }
                    _ => return None,
                }
            }
        }
        self.depth -= 1;
        Some(())
    }

    fn string(&mut self) -> Option<Cow<'a, str>> {
        self.at += 1;
        let start = self.at;
        let bytes = self.text.as_bytes();
        loop {
            match *bytes.get(self.at)? {
                b'"' => {
                    self.at += 1;
                    return Some(Cow::Borrowed(&self.text[start..self.at - 1]));
                }
                b'\\' => break,
                b if b < 0x20 => return None,
                _ => self.at += 1,
            }
        }
        let mut out = self.text[start..self.at].to_string();
        loop {
            match *bytes.get(self.at)? {
                b'"' => {
                    self.at += 1;
                    return Some(Cow::Owned(out));
                }
                b'\\' => {
                    self.at += 1;
                    let escaped = match *bytes.get(self.at)? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            self.at += 1;
                            let unit = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&unit) {
                                if bytes.get(self.at..self.at + 2)? != b"\\u" {
                                    return None;
                                }
                                self.at += 2;
                                let low = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return None;
                                }
                                0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                            } else {
                                unit
                            };
                            out.push(char::from_u32(code)?);
                            continue;
                        }
                        _ => return None,
                    };
                    out.push(escaped);
                    self.at += 1;
                }
                b if b < 0x20 => return None,
                _ => {
                    let ch = self.text[self.at..].chars().next()?;
                    out.push(ch);
                    self.at += ch.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let digits = self.text.get(self.at..self.at + 4)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.at += 4;
        u32::from_str_radix(digits, 16).ok()
    }

    fn literal_or_number(&mut self) -> Option<()> {
        let rest = &self.text.as_bytes()[self.at..];
        for word in [&b"true"[..], b"false", b"null"] {
            if rest.starts_with(word) {
                self.at += word.len();
                return Some(());
            }
        }
        let digits = |p: &mut Self| {
            let from = p.at;
            while p.peek().is_some_and(|b| b.is_ascii_digit()) {
                p.at += 1;
            }
            p.at > from
        };
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek()? {
            b'0' => self.at += 1,
            b'1'..=b'9' => {
                digits(self);
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            digits(self).then_some(())?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            digits(self).then_some(())?;
        }
        Some(())
    }
}

fn outside_strings(json: &[u8]) -> impl Iterator<Item = (usize, u8)> + '_ {
    let (mut quoted, mut escaped) = (false, false);
    json.iter().copied().enumerate().filter(move |&(_, c)| {
        if escaped {
            escaped = false;
        } else if c == b'"' {
            quoted = !quoted;
        } else if quoted {
            escaped = c == b'\\';
        } else {
            return true;
        }
        false
    })
}

/// JSON text with the whitespace between its tokens removed.
fn compact(text: &str) -> Cow<'_, str> {
    let mut spaces = outside_strings(text.as_bytes())
        .filter(|(_, c)| c.is_ascii_whitespace())
        .peekable();
    if spaces.peek().is_none() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut start = 0;
    for (i, _) in spaces {
        out.push_str(&text[start..i]);
        start = i + 1;
    }
    out.push_str(&text[start..]);
    Cow::Owned(out)
}

fn write_json_string(out: &mut Vec<u8>, s: &str) {
    serde_json::to_writer(out, s).expect("a string always serializes to a byte buffer");
}

/// Keep counts while they fit. Once there are too many to show, only
/// distinct hashes matter, and only up to the cap.
#[derive(Debug, Clone)]
struct Leaf {
    carried: usize,
    values: Values,
}

#[derive(Debug, Clone)]
enum Values {
    Counted(Vec<ValueCount>),
    Distinct(ahash::AHashSet<u64>),
    Capped,
}

/// A value as the log wrote it, a string without its quotes.
#[derive(Debug, Clone)]
struct ValueCount {
    hash: u64,
    shown: String,
    is_string: bool,
    count: usize,
}

impl Leaf {
    fn new() -> Self {
        Leaf {
            carried: 0,
            values: Values::Counted(Vec::new()),
        }
    }

    fn add(&mut self, value: Scalar<'_>, hasher: &ahash::RandomState) {
        self.carried += 1;
        if matches!(self.values, Values::Capped) {
            return;
        }
        let hash = value_hash(&value, hasher);
        match &mut self.values {
            Values::Counted(counts) => {
                if let Some(held) = counts.iter_mut().find(|c| c.hash == hash) {
                    held.count += 1;
                } else if counts.len() < VALUES_SHOWN {
                    counts.push(ValueCount {
                        hash,
                        is_string: value.is_string,
                        shown: value.text.into_owned(),
                        count: 1,
                    });
                } else {
                    let mut distinct: ahash::AHashSet<_> = counts.iter().map(|c| c.hash).collect();
                    distinct.insert(hash);
                    self.values = Values::Distinct(distinct);
                }
            }
            Values::Distinct(distinct) => {
                if distinct.len() < DISTINCT_CAP {
                    distinct.insert(hash);
                } else if !distinct.contains(&hash) {
                    self.values = Values::Capped;
                }
            }
            Values::Capped => {}
        }
    }

    fn absorb(&mut self, other: &Self) {
        self.carried += other.carried;
        if matches!(self.values, Values::Capped) || matches!(other.values, Values::Capped) {
            self.values = Values::Capped;
            return;
        }
        if let (Values::Counted(left), Values::Counted(right)) = (&mut self.values, &other.values) {
            for value in right {
                if let Some(old) = left.iter_mut().find(|c| c.hash == value.hash) {
                    old.count += value.count;
                } else {
                    left.push(value.clone());
                }
            }
            if left.len() > VALUES_SHOWN {
                self.values = Values::Distinct(left.iter().map(|c| c.hash).collect());
            }
            return;
        }
        if let Values::Counted(left) = &self.values {
            self.values = Values::Distinct(left.iter().map(|c| c.hash).collect());
        }
        if let Values::Distinct(left) = &mut self.values {
            match &other.values {
                Values::Distinct(right) => left.extend(right.iter().copied()),
                Values::Counted(right) => left.extend(right.iter().map(|c| c.hash)),
                Values::Capped => unreachable!(),
            }
            if left.len() > DISTINCT_CAP {
                self.values = Values::Capped;
            }
        }
    }

    /// Renders the key's value for a kind of `records` records.
    fn render(&self, out: &mut Vec<u8>, records: usize) {
        match &self.values {
            Values::Counted(counts) if counts.len() == 1 && self.carried == records => {
                let only = &counts[0];
                if only.is_string {
                    write_json_string(out, &only.shown);
                } else {
                    out.extend_from_slice(only.shown.as_bytes());
                }
            }
            Values::Counted(counts) => {
                let mut ranked: Vec<&ValueCount> = counts.iter().collect();
                ranked.sort_by(|a, b| {
                    b.count
                        .cmp(&a.count)
                        .then_with(|| a.shown.as_bytes().cmp(b.shown.as_bytes()))
                });
                let mut joined = String::new();
                for (i, c) in ranked.iter().enumerate() {
                    if i != 0 {
                        joined.push('|');
                    }
                    let _ = write!(joined, "{}×{}", c.shown, c.count);
                }
                write_json_string(out, &joined);
            }
            Values::Capped => {
                let _ = write!(out, r#""{DISTINCT_CAP}+ values""#);
            }
            Values::Distinct(distinct) => {
                let _ = write!(out, r#""{} values""#, distinct.len());
            }
        }
    }
}

fn value_hash(value: &Scalar<'_>, hasher: &ahash::RandomState) -> u64 {
    let mut h = hasher.build_hasher();
    (if value.is_string { b's' } else { b'v' }).hash(&mut h);
    value.text.hash(&mut h);
    h.finish()
}

/// One object of a kind's merged tree: its keys in the order first seen.
#[derive(Debug, Default, Clone)]
struct Node {
    keys: Vec<(String, Child)>,
}

#[derive(Debug, Clone)]
enum Child {
    Object(Node),
    Leaf(Leaf),
}

impl Node {
    fn absorb(&mut self, other: &Self) {
        for (key, value) in &other.keys {
            let Some((_, child)) = self.keys.iter_mut().find(|(k, _)| k == key) else {
                self.keys.push((key.clone(), value.clone()));
                continue;
            };
            match (child, value) {
                (Child::Object(a), Child::Object(b)) => a.absorb(b),
                (Child::Leaf(a), Child::Leaf(b)) => a.absorb(b),
                (a @ Child::Leaf(_), Child::Object(_)) => *a = value.clone(),
                (Child::Object(_), Child::Leaf(_)) => {}
            }
        }
    }

    /// Merges one record's object into the tree. A key that is an object in
    /// one record and a scalar in another stays the object.
    fn merge(&mut self, pairs: Vec<(Cow<'_, str>, Json<'_>)>, hasher: &ahash::RandomState) {
        for (i, (key, value)) in pairs.into_iter().enumerate() {
            let at = if self.keys.get(i).is_some_and(|(k, _)| **k == *key) {
                i
            } else if let Some(at) = self.keys.iter().position(|(k, _)| **k == *key) {
                at
            } else {
                let child = match &value {
                    Json::Object(_) => Child::Object(Node::default()),
                    Json::Leaf(_) => Child::Leaf(Leaf::new()),
                };
                self.keys.push((key.into_owned(), child));
                self.keys.len() - 1
            };
            let child = &mut self.keys[at].1;
            match (child, value) {
                (Child::Object(node), Json::Object(pairs)) => node.merge(pairs, hasher),
                (child @ Child::Leaf(_), Json::Object(pairs)) => {
                    let mut node = Node::default();
                    node.merge(pairs, hasher);
                    *child = Child::Object(node);
                }
                (Child::Object(_), Json::Leaf(_)) => {}
                (Child::Leaf(leaf), Json::Leaf(value)) => leaf.add(value, hasher),
            }
        }
    }

    fn render(&self, out: &mut Vec<u8>, records: usize) {
        out.push(b'{');
        for (i, (key, child)) in self.keys.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            write_json_string(out, key);
            out.push(b':');
            match child {
                Child::Object(node) => node.render(out, records),
                Child::Leaf(leaf) => leaf.render(out, records),
            }
        }
        out.push(b'}');
    }
}

#[derive(Debug, Default)]
struct Spacing {
    colon: Box<str>,
    comma: Box<str>,
}

impl Spacing {
    fn of(json: &str) -> Self {
        let mut marks = outside_strings(json.as_bytes());
        let mut after = |mark| {
            marks
                .find(|&(_, c)| c == mark)
                .map(|(i, _)| {
                    let tail = &json[i + 1..];
                    tail[..tail.len() - tail.trim_start().len()].into()
                })
                .unwrap_or_default()
        };
        Self {
            colon: after(b':'),
            comma: after(b','),
        }
    }

    fn render(&self, out: &mut Vec<u8>, tree: &Node, count: usize) {
        if self.colon.is_empty() && self.comma.is_empty() {
            tree.render(out, count);
            return;
        }
        let mut json = Vec::new();
        tree.render(&mut json, count);
        let mut start = 0;
        for (i, c) in outside_strings(&json) {
            let space = match c {
                b':' => &self.colon,
                b',' => &self.comma,
                _ => continue,
            };
            out.extend_from_slice(&json[start..=i]);
            out.extend_from_slice(space.as_bytes());
            start = i + 1;
        }
        out.extend_from_slice(&json[start..]);
    }
}

#[derive(Debug)]
struct Kind {
    raw: String,
    prefix: Option<u64>,
    spaces: Spacing,
    values: Option<Box<PrefixValues>>,
    count: usize,
    first_line: usize,
    last_line: usize,
    last_position: usize,
    level: Option<Level>,
    tree: Node,
}

/// One kind of record as the ranked map places it: its count, line range,
/// the most severe level among its records, and its merged key tree.
#[derive(Debug, Clone)]
pub struct KindEntry {
    pub count: usize,
    pub first_line: usize,
    pub last_line: usize,
    pub level: Option<crate::briefing::Level>,
    pub text: String,
}

/// Every JSON object record of a run, by kind.
#[derive(Debug)]
pub struct KeyMap {
    kinds: Vec<Kind>,
    last_kind: Option<usize>,
    by_keys: ahash::AHashMap<String, ahash::AHashMap<Option<u64>, usize>>,
    config: crate::Config,
    /// The last texts read, each with its times cut out and
    /// followed by its form in the whole line, and what they read as.
    cached: std::collections::VecDeque<(String, LogLine)>,
    #[cfg(test)]
    prefix_misses: usize,
    records: usize,
    hasher: ahash::RandomState,
}

impl Default for KeyMap {
    fn default() -> Self {
        KeyMap {
            kinds: Vec::new(),
            last_kind: None,
            by_keys: ahash::AHashMap::new(),
            config: crate::Config::default(),
            cached: std::collections::VecDeque::new(),
            #[cfg(test)]
            prefix_misses: 0,
            records: 0,
            hasher: ahash::RandomState::with_seeds(
                0x6c65_7373_656e_6365,
                0x6b65_796d_6170_0001,
                0x9e37_79b9_7f4a_7c15,
                0x2545_f491_4f6c_dd1d,
            ),
        }
    }
}

impl KeyMap {
    /// Takes the line into its kind when it is a JSON object record, and says
    /// whether it was.
    pub fn observe(&mut self, line: &str, line_no: usize) -> bool {
        self.observe_leveled(line, line_no, None)
    }

    /// `observe`, with the level the line carries (the kind keeps the most
    /// severe of its records').
    pub fn observe_leveled(
        &mut self,
        line: &str,
        line_no: usize,
        level: Option<crate::briefing::Level>,
    ) -> bool {
        let normalizer = Normalizer::new(self.config.clone());
        self.take_record(line, line_no, level, None, &normalizer)
    }

    pub(crate) fn new(config: crate::Config) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    pub(crate) fn observe_with(
        &mut self,
        line: &LogLine,
        line_no: usize,
        normalizer: &Normalizer,
    ) -> bool {
        self.take_record(&line.original, line_no, line.level, Some(line), normalizer)
    }

    fn take_record(
        &mut self,
        line: &str,
        line_no: usize,
        level: Option<Level>,
        read: Option<&LogLine>,
        normalizer: &Normalizer,
    ) -> bool {
        let previous = self.last_kind.map(|at| &self.kinds[at].tree);
        let Some((raw, pairs)) = json_record_of(line, previous) else {
            return false;
        };
        let cached = if raw.is_empty() {
            None
        } else {
            const CAPACITY: usize = 8;
            let text = read.map_or_else(|| raw.to_owned(), |line| without_times(raw, line));
            if let Some(i) = self.cached.iter().position(|(held, _)| *held == text) {
                Some(i)
            } else {
                let Ok(form) = normalizer.normalize_line(format!("{raw}done")) else {
                    return false;
                };
                #[cfg(test)]
                {
                    self.prefix_misses += 1;
                }
                if self.cached.len() == CAPACITY {
                    self.cached.pop_back();
                }
                self.cached.push_front((text, form));
                Some(0)
            }
        };
        let prefix = cached.map(|i| self.cached[i].1.hash);
        let at = self
            .last_kind
            .filter(|&at| {
                let kind = &self.kinds[at];
                kind.prefix == prefix
                    && kind
                        .tree
                        .keys
                        .iter()
                        .map(|(k, _)| k.as_str())
                        .eq(pairs.iter().map(|(k, _)| k.as_ref()))
            })
            .unwrap_or_else(|| self.kind_for(&pairs, line_no, prefix, raw, &line[raw.len()..]));
        self.last_kind = Some(at);
        let kind = &mut self.kinds[at];
        if let Some(form) = cached.map(|i| &self.cached[i].1)
            && form.original.strip_suffix("done") != Some(&kind.raw)
            && !form.tokens.is_empty()
        {
            kind.values
                .get_or_insert_with(Default::default)
                .record(form);
        }
        kind.count += 1;
        kind.last_line = line_no;
        kind.last_position = self.records;
        kind.level = Level::most_severe(kind.level, level);
        kind.tree.merge(pairs, &self.hasher);
        self.records += 1;
        true
    }

    fn kind_for(
        &mut self,
        pairs: &[(Cow<'_, str>, Json<'_>)],
        line_no: usize,
        prefix: Option<u64>,
        raw: &str,
        json: &str,
    ) -> usize {
        let mut keys: Vec<&str> = pairs.iter().map(|(k, _)| &**k).collect();
        keys.sort_unstable();
        let mut signature = String::new();
        for key in keys {
            let _ = write!(signature, "{}:{key}", key.len());
        }
        let family = self.by_keys.entry(signature).or_default();
        if let Some(&at) = family.get(&prefix) {
            at
        } else {
            self.kinds.push(Kind {
                prefix,
                raw: raw.to_owned(),
                spaces: Spacing::of(json),
                values: None,
                last_position: 0,
                count: 0,
                first_line: line_no,
                last_line: line_no,
                level: None,
                tree: Node::default(),
            });
            family.insert(prefix, self.kinds.len() - 1);
            self.kinds.len() - 1
        }
    }

    pub fn records(&self) -> usize {
        self.records
    }

    pub fn kinds(&self) -> usize {
        self.entries().len()
    }

    /// How many different sets of top-level keys the records have, whatever
    /// text stands in front of them.
    pub(crate) fn key_sets(&self) -> usize {
        self.by_keys.len()
    }

    pub fn entries(&self) -> Vec<KindEntry> {
        let mut rows = Vec::new();
        let mut emit = |ids: &[usize], prefix: &str, tail: Vec<u8>| {
            let mut ids = ids.to_vec();
            ids.sort_unstable();
            let first = &self.kinds[ids[0]];
            let mut tree = Cow::Borrowed(&first.tree);
            let mut level = first.level;
            let mut count = first.count;
            let mut last = first;
            for &id in &ids[1..] {
                let other = &self.kinds[id];
                count += other.count;
                level = Level::most_severe(level, other.level);
                if other.last_position > last.last_position {
                    last = other;
                }
                tree.to_mut().absorb(&other.tree);
            }
            let mut text = prefix.as_bytes().to_vec();
            first.spaces.render(&mut text, &tree, count);
            text.extend(tail);
            rows.push((
                ids[0],
                KindEntry {
                    count,
                    first_line: first.first_line,
                    last_line: last.last_line,
                    level,
                    text: String::from_utf8(text).expect("JSON is UTF-8"),
                },
            ));
        };
        for family in self.by_keys.values() {
            if let Some(id) = family.get(&None) {
                emit(&[*id], "", Vec::new());
            }
            let mut ids: Vec<_> = family.iter().filter_map(|(p, &id)| p.map(|_| id)).collect();
            if ids.is_empty() {
                continue;
            }
            ids.sort_unstable();
            crate::folder::fold_prefixes(
                self.config.clone(),
                ids.into_iter().map(|i| (i, self.kinds[i].raw.as_str())),
                |i| (self.kinds[i].count, self.kinds[i].values.as_deref()),
                &mut emit,
            );
        }
        rows.sort_unstable_by_key(|r| r.0);
        rows.into_iter().map(|r| r.1).collect()
    }

    pub fn render(&self, total_lines: usize) -> String {
        self.render_entries(total_lines, &self.entries())
    }

    pub(crate) fn render_entries(&self, total_lines: usize, entries: &[KindEntry]) -> String {
        if self.records == 0 {
            return String::new();
        }
        let noun = if entries.len() == 1 { "kind" } else { "kinds" };
        let mut out = format!(
            "{} of {total_lines} lines are JSON records, of {} {noun}:\n",
            self.records,
            entries.len()
        );
        let mut order: Vec<&KindEntry> = entries.iter().collect();
        order.sort_by_key(|kind| std::cmp::Reverse(kind.count));
        for kind in order {
            let _ = write!(out, "[{}x] L{}", kind.count, kind.first_line);
            if kind.last_line != kind.first_line {
                let _ = write!(out, "..L{}", kind.last_line);
            }
            out.push(' ');
            out.push_str(&kind.text);
            out.push('\n');
        }
        out
    }
}

/// What the default map takes from the key map: the section it prints, how
/// many kinds that section lists, and the ids of the report's groups whose
/// every member is a JSON record, which the map no longer lists one by one.
/// The text `raw` in front of a line's JSON, each time cut out that the line
/// shows as a whole word `<TIMESTAMP>` at the same place, and then the text as
/// the line shows it. Texts equal here differ in nothing but those times.
fn without_times(raw: &str, line: &LogLine) -> String {
    let shown = line.normalized().split('{').next().unwrap_or_default();
    let mut text = raw.to_owned();
    for (word, _) in shown
        .split_whitespace()
        .enumerate()
        .filter(|(_, w)| *w == "<TIMESTAMP>")
    {
        let whole = |&(at, time): &(usize, &str)| {
            let (before, after) = (&text[..at], &text[at + time.len()..]);
            before.split_whitespace().count() == word
                && before.chars().next_back().is_none_or(char::is_whitespace)
                && after.chars().next().is_none_or(char::is_whitespace)
        };
        let found = line.tokens.iter().find_map(|token| match token {
            Token::Timestamp(time) => text.match_indices(time.as_str()).find(whole),
            _ => None,
        });
        if let Some((at, len)) = found.map(|(at, time)| (at, time.len())) {
            text.replace_range(at..at + len, "\0");
        }
    }
    text + shown
}

#[derive(Debug, Default)]
pub struct KeyMapSection {
    pub text: String,
    pub kinds: usize,
    /// How many lines are JSON records, and every kind, for the ranked map.
    pub records: usize,
    pub entries: Vec<KindEntry>,
    pub hidden_groups: ahash::AHashSet<usize>,
}

/// The key map as a view with a byte budget prints it.
#[derive(Debug, Default)]
pub struct FittedKinds {
    pub text: String,
    pub shown: usize,
}

/// What a kind's line gets at least where lines are cut: its count, its
/// lines and its first keys.
const LEAST_KIND_BYTES: usize = 240;

impl KeyMapSection {
    /// The section in `room` bytes. When it does not fit, kinds with errors
    /// or warnings come before others, short lines stay whole, long ones
    /// share what is left, and one line says what was cut and left out.
    pub fn within(&self, room: usize) -> FittedKinds {
        if self.text.len() <= room {
            return FittedKinds {
                text: self.text.clone(),
                shown: self.kinds,
            };
        }
        let mut lines = self.text.lines();
        let head = lines.next().unwrap_or_default();
        let lines: Vec<&str> = lines.collect();
        let mut by_count: Vec<&KindEntry> = self.entries.iter().collect();
        by_count.sort_by_key(|kind| std::cmp::Reverse(kind.count));
        let severe = |i: usize| {
            use crate::briefing::Level;
            matches!(
                by_count[i].level,
                Some(Level::Fatal | Level::Error | Level::Warn)
            )
        };
        let mut order: Vec<usize> = (0..lines.len()).collect();
        order.sort_by_key(|&i| !severe(i));

        let most_note = self.cut_note(self.kinds, self.kinds, self.kinds).len();
        let mut room = room.saturating_sub(head.len() + 1 + most_note);
        let mut limits = vec![0; lines.len()];
        let mut taken = Vec::new();
        for i in order {
            let least = (lines[i].len() + 1).min(LEAST_KIND_BYTES);
            if least <= room {
                room -= least;
                limits[i] = least;
                taken.push(i);
            }
        }
        taken.sort_by_key(|&i| lines[i].len());
        for (at, &i) in taken.iter().enumerate() {
            let more = (lines[i].len() + 1 - limits[i]).min(room / (taken.len() - at));
            limits[i] += more;
            room -= more;
        }

        let mut kinds = String::new();
        let mut cut = 0;
        for (line, &limit) in lines.iter().zip(&limits).filter(|(_, limit)| **limit > 0) {
            if line.len() < limit {
                kinds.push_str(line);
            } else {
                cut += 1;
                kinds.push_str(&cut_line(line, limit - 1));
            }
            kinds.push('\n');
        }
        let severe_out = (0..lines.len())
            .filter(|&i| limits[i] == 0 && severe(i))
            .count();
        let note = self.cut_note(taken.len(), cut, severe_out);
        let text = format!("{head}\n{note}{kinds}");
        if self.text.len() <= text.len() {
            return FittedKinds {
                text: self.text.clone(),
                shown: self.kinds,
            };
        }
        FittedKinds {
            text,
            shown: taken.len(),
        }
    }

    fn cut_note(&self, shown: usize, cut: usize, severe_out: usize) -> String {
        let mut note = format!("kinds: {shown} of {} below", self.kinds);
        if cut > 0 {
            let _ = write!(note, ", {cut} of them cut");
        }
        if severe_out > 0 {
            let _ = write!(note, ", {severe_out} left out hold errors or warnings");
        }
        note.push_str("; --overview all shows every kind whole\n");
        note
    }
}

/// The start of `line` and how many characters follow, in `max` bytes.
fn cut_line(line: &str, max: usize) -> String {
    let marker = |more: usize| format!(" …[{more} more characters]");
    let room = max.saturating_sub(marker(line.chars().count()).len());
    let end = (0..=room)
        .rev()
        .find(|&at| line.is_char_boundary(at))
        .unwrap_or_default();
    format!("{}{}", &line[..end], marker(line[end..].chars().count()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map_of(lines: &[&str]) -> String {
        let mut map = KeyMap::default();
        for (i, line) in lines.iter().enumerate() {
            map.observe(line, i + 1);
        }
        map.render(lines.len())
    }

    fn kind_lines(lines: &[&str]) -> Vec<String> {
        map_of(lines).lines().skip(1).map(str::to_string).collect()
    }

    #[test]
    fn alternating_klog_texts_are_normalized_once_each() {
        let mut map = KeyMap::default();
        let normalizer = Normalizer::new(crate::Config::default());
        for i in 0..400 {
            let action = ["GetSize", "GetName", "GetAge", "GetTime"][i % 4];
            let line=normalizer.normalize_line(format!("[pod/relay-1/relay] I0417 08:00:00.{i:06} 7 server.go:42] call: /relay/{action} requests {{\"id\":{i}}}")).unwrap();
            assert!(map.observe_with(&line, i + 1, &normalizer));
        }
        assert_eq!(map.prefix_misses, 4);
        let entries = map.entries();
        assert_eq!(entries.iter().map(|e| e.count).sum::<usize>(), 400);
        let out = map.render(400);
        assert!(out.contains("/relay/GetSize×100"), "{out}");
        for n in 1..=64 {
            assert!(map.observe(&format!("retry {n} {{}}"), 400 + n));
        }
        assert_eq!(map.cached.len(), 8);
    }

    #[test]
    fn a_time_the_text_does_not_show_as_one_keeps_its_text_apart() {
        let mut map = KeyMap::default();
        let normalizer = Normalizer::new(crate::Config::default());
        let day = |d: usize| format!("2031-02-0{d}T04:05:01Z");
        for d in 3..6 {
            let (time, no) = (day(d), d - 2);
            let text = format!("ERROR restore of db_{time} failed {{\"time\":\"{time}\"}}");
            let line = normalizer.normalize_line(text).unwrap();
            assert!(map.observe_with(&line, no, &normalizer));
        }
        let out = map.render(3);
        assert!(
            out.contains(&format!("db_{}×1|db_{}×1", day(4), day(5))),
            "{out}"
        );
        let mut map = KeyMap::default();
        for d in 3..6 {
            let text = format!(
                "GET https://fir.example.org/a?from={0} ok {{\"time\":\"{0}\"}}",
                day(d)
            );
            let line = normalizer.normalize_line(text).unwrap();
            assert!(map.observe_with(&line, d - 2, &normalizer));
        }
        let out = map.render(3);
        assert!(
            (3..6).all(|d| out.contains(&format!("from={}", day(d)))),
            "{out}"
        );
        for (no, text) in [
            (4, format!("{} INFO x {{}}", day(6))),
            (5, "\0 INFO x {}".into()),
        ] {
            let line = normalizer.normalize_line(text).unwrap();
            assert!(map.observe_with(&line, no, &normalizer));
        }
        assert_eq!(map.entries().len(), 3, "{}", map.render(5));
    }

    #[test]
    fn first_separators_apply_to_arrays_and_new_nested_keys() {
        let rows = kind_lines(&[
            r#"{"a:,": [1,  2], "b":{}}"#,
            r#"{"a:,":[1,2],"b":{"c":3,"d":4}}"#,
        ]);
        assert_eq!(
            rows,
            [r#"[2x] L1..L2 {"a:,": [1,  2],  "b": {"c": "3×1",  "d": "4×1"}}"#]
        );
    }

    #[test]
    fn a_prefixed_record_is_a_record_and_plain_text_is_not() {
        let mut map = KeyMap::default();
        assert!(map.observe(r#"[pod/a-1/app] {"level":"info","msg":"up"}"#, 1));
        assert!(map.observe(r#"{"level":"info","msg":"up"}  "#, 2));
        assert!(!map.observe("plain text {not json}", 3));
        assert!(!map.observe(r#"{"level":"info"} trailing"#, 4));
        assert!(!map.observe(r#"["an","array"]"#, 5));
        assert!(!map.observe(r#"{"open":"never closed""#, 6));
        assert_eq!(map.records(), 2);
        assert_eq!(map.kinds(), 2);
    }

    #[test]
    fn a_brace_inside_the_prefix_is_passed_over() {
        let mut map = KeyMap::default();
        assert!(map.observe(r#"I1201 {worker} ready: {"msg":"go"}"#, 1));
    }

    #[test]
    fn an_object_a_message_carries_is_not_a_record() {
        let mut map = KeyMap::default();
        assert!(!map.observe(
            r#"I1201 sync.go:9] "Failed to stop" sandbox={"id":"a1"}"#,
            1
        ));
        assert!(!map.observe(r#"I1201 sync.go:9] "Failed to stop" {"id":"a1"}"#, 2));
        assert!(!map.observe(r#"loaded config={"id":"a1"}"#, 3));
        assert!(!map.observe(r#"[pod/a/b]   "limits": {"cpu":"2"}"#, 4));
        assert!(map.observe(r#"web-1 app[42]: {"id":"a1"}"#, 5));
        assert_eq!(map.records(), 1);
    }

    #[test]
    fn kinds_are_sets_of_top_level_keys_and_print_most_records_first() {
        let lines = [
            r#"{"a":1,"b":2}"#,
            r#"{"c":1}"#,
            r#"{"b":3,"a":1}"#,
            r#"{"c":1}"#,
            r#"{"c":1}"#,
        ];
        let out = map_of(&lines);
        assert_eq!(
            out,
            "5 of 5 lines are JSON records, of 2 kinds:\n\
             [3x] L2..L5 {\"c\":1}\n\
             [2x] L1..L3 {\"a\":1,\"b\":\"2×1|3×1\"}\n"
        );
    }

    #[test]
    fn a_kind_of_one_record_names_one_line() {
        assert_eq!(kind_lines(&[r#"{"a":1}"#]), vec![r#"[1x] L1 {"a":1}"#]);
    }

    #[test]
    fn nested_keys_merge_in_first_seen_order_and_an_object_wins_over_a_scalar() {
        let lines = [
            r#"{"k":{"z":1,"y":2},"o":"flat"}"#,
            r#"{"k":{"x":3,"z":1},"o":{"deep":true}}"#,
            r#"{"k":{"y":2,"z":1,"x":3},"o":"flat again"}"#,
        ];
        assert_eq!(
            kind_lines(&lines),
            vec![r#"[3x] L1..L3 {"k":{"z":1,"y":"2×2","x":"3×2"},"o":{"deep":"true×1"}}"#]
        );
    }

    #[test]
    fn a_value_some_records_lack_shows_its_count_not_itself() {
        assert_eq!(
            kind_lines(&[r#"{"e":{"code":7}}"#, r#"{"e":{}}"#, r#"{"e":{"code":7}}"#]),
            vec![r#"[3x] L1..L3 {"e":{"code":"7×2"}}"#]
        );
    }

    #[test]
    fn few_values_show_with_counts_most_frequent_first_ties_in_byte_order() {
        let lines = [
            r#"{"Level":"warn","status":0}"#,
            r#"{"Level":"info","status":0}"#,
            r#"{"Level":"info","status":127}"#,
            r#"{"Level":"error","status":0}"#,
            r#"{"Level":"debug","status":255}"#,
            r#"{"Level":"debug","status":0}"#,
        ];
        assert_eq!(
            kind_lines(&lines),
            vec![
                r#"[6x] L1..L6 {"Level":"debug×2|info×2|error×1|warn×1","status":"0×4|127×1|255×1"}"#
            ]
        );
    }

    #[test]
    fn a_value_every_record_carries_shows_bare_at_any_length() {
        let long = "v".repeat(300);
        let lines = [
            format!(
                r#"{{"severity":"INFO","s":"same","n":7,"b":false,"z":null,"arr":[1,2],"long":"{long}","msg":"a"}}"#
            ),
            format!(
                r#"{{"severity":"INFO","s":"same","n":7,"b":false,"z":null,"arr":[1,2],"long":"{long}","msg":"b"}}"#
            ),
        ];
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        assert_eq!(
            kind_lines(&refs),
            vec![format!(
                r#"[2x] L1..L2 {{"severity":"INFO","s":"same","n":7,"b":false,"z":null,"arr":[1,2],"long":"{long}","msg":"a×1|b×1"}}"#
            )]
        );
    }

    #[test]
    fn past_the_slot_cutoff_a_key_shows_how_many_values_it_holds() {
        let lines: Vec<String> = (0..=VALUES_SHOWN)
            .map(|i| format!(r#"{{"msg":"m{i}"}}"#))
            .collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let n = VALUES_SHOWN + 1;
        assert_eq!(
            kind_lines(&refs),
            vec![format!(r#"[{n}x] L1..L{n} {{"msg":"{n} values"}}"#)]
        );
        let at_cutoff = kind_lines(&refs[..VALUES_SHOWN]);
        assert_eq!(
            at_cutoff[0].matches("×1").count(),
            VALUES_SHOWN,
            "{at_cutoff:?}"
        );
    }

    #[test]
    fn a_value_shown_is_the_value_as_the_log_wrote_it() {
        assert_eq!(
            kind_lines(&[
                r#"{ "ts" : 1787965945.1462533, "a" : [ 1, "x y" ], "e" : "caf\u00e9\n" }"#
            ]),
            vec![r#"[1x] L1 {"ts": 1787965945.1462533, "a": [1, "x y"], "e": "café\n"}"#]
        );
    }

    #[test]
    fn only_strict_json_is_a_record() {
        let mut map = KeyMap::default();
        for not_json in [
            r#"{"a":01}"#,
            r#"{"a":1.}"#,
            r#"{"a":NaN}"#,
            r"{'a':1}",
            r#"{"a":1,}"#,
            r#"{"a":"\x"}"#,
            r#"{"a":"\ud800"}"#,
            "{\"a\":\"tab\there\"}",
            r#"{"a" 1}"#,
            r#"{"a":tru}"#,
        ] {
            assert!(!map.observe(not_json, 1), "{not_json}");
        }
        let deep = format!(
            "{}{}",
            "{\"a\":".repeat(MAX_DEPTH + 1),
            "}".repeat(MAX_DEPTH + 1)
        );
        assert!(!map.observe(&deep, 1));
        assert!(map.observe(r#"{"a":-0.5e+3,"b":"\ud83d\ude00","c":[],"d":{}}"#, 1));
    }

    #[test]
    fn a_repeated_key_holds_its_last_value_at_its_first_place_as_jq_reads_it() {
        assert_eq!(
            kind_lines(&[
                r#"{"c":"outer","m":1,"c":"inner"}"#,
                r#"{"c":"x","m":2,"c":"inner"}"#
            ]),
            vec![r#"[2x] L1..L2 {"c":"inner","m":"1×1|2×1"}"#]
        );
    }

    #[test]
    fn repeated_keys_after_a_matching_prefix_still_replace_the_first_value() {
        let lines = [
            r#"{"a":{"x":1,"y":2},"b":3,"c":4}"#,
            r#"{"a":{"x":1,"y":0,"\u0079":2},"c":0,"b":3,"c":4}"#,
            r#"{"c":4,"b":3,"a":{"y":2,"x":1}}"#,
        ];
        assert_eq!(
            kind_lines(&lines),
            vec![r#"[3x] L1..L3 {"a":{"x":1,"y":2},"b":3,"c":4}"#]
        );
    }

    #[test]
    fn arrays_keep_their_full_spelling_and_validate_even_discarded_objects() {
        let mut map = KeyMap::default();
        assert!(map.observe(r#"{"a":[ { "b": [ "x y", 2 ], "b": 3 } ]}"#, 1));
        assert!(!map.observe(r#"{"a":[{"b":[1,]}]}"#, 2));
        assert!(!map.observe(r#"{"a":[{"b":"\ud800"}]}"#, 3));
        assert_eq!(map.entries()[0].text, r#"{"a":[{"b":["x y", 2], "b":3}]}"#);
    }

    #[test]
    fn a_number_and_its_string_are_two_values() {
        assert_eq!(
            kind_lines(&[r#"{"a":1}"#, r#"{"a":"1"}"#, r#"{"a":"1"}"#]),
            vec![r#"[3x] L1..L3 {"a":"1×2|1×1"}"#]
        );
    }

    #[test]
    fn distinct_values_are_exact_to_the_cap_then_a_lower_bound() {
        let mut map = KeyMap::default();
        for i in 0..DISTINCT_CAP {
            map.observe(&format!(r#"{{"id":{i}}}"#), i + 1);
        }
        assert!(
            map.render(DISTINCT_CAP)
                .contains(&format!(r#""id":"{DISTINCT_CAP} values""#))
        );
        map.observe(r#"{"id":0}"#, DISTINCT_CAP + 1);
        assert!(
            map.render(DISTINCT_CAP)
                .contains(&format!(r#""id":"{DISTINCT_CAP} values""#))
        );
        map.observe(&format!(r#"{{"id":{DISTINCT_CAP}}}"#), DISTINCT_CAP + 2);
        assert!(
            map.render(DISTINCT_CAP)
                .contains(&format!(r#""id":"{DISTINCT_CAP}+ values""#))
        );
    }

    #[test]
    fn no_records_render_nothing() {
        assert_eq!(map_of(&["plain", "lines"]), "");
    }
}
