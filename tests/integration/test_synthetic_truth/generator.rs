//! Synthetic logs whose correct fold is known before lessence runs: a
//! deterministic PRNG, one value generator per kind written from the kinds'
//! public formats (never from lessence's detectors), and the case builders.

use std::collections::BTreeSet;

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0, "below(0)");
        self.next_u64() % n
    }

    pub fn range(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        lo + self.below(hi_inclusive - lo + 1)
    }

    pub fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }

    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    pub fn shuffle<T>(&mut self, xs: &mut [T]) {
        for i in (1..xs.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            xs.swap(i, j);
        }
    }

    pub fn zipf_count(&mut self, lo: u64, hi: u64) -> usize {
        let u = (self.below(1_000_000) as f64 + 1.0) / 1_000_001.0;
        let span = (hi - lo) as f64;
        (lo as f64 + span * u.powi(3)).round() as usize
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Ip,
    Ipv6,
    IpPort,
    Port,
    Mac,
    Uuid,
    Ulid,
    Md5,
    Sha1,
    Sha256,
    TsIso,
    TsIsoZone,
    TsSyslog,
    TsApache,
    TsKlog,
    TsEpoch,
    Path,
    Url,
    Fqdn,
    Host,
    Email,
    Pod,
    Namespace,
    Duration,
    Cpu,
    Size,
    Status,
    Decimal,
    Percent,
    Pid,
    Quoted,
    Bracket,
    KeyValue,
    EventObject,
    JsonHead,
    Logfmt,
    Module,
    Number,
    ContainerName,
    UnitInstance,
}

pub const KINDS: &[(&str, Kind)] = &[
    ("ip", Kind::Ip),
    ("ipv6", Kind::Ipv6),
    ("ipport", Kind::IpPort),
    ("port", Kind::Port),
    ("mac", Kind::Mac),
    ("uuid", Kind::Uuid),
    ("ulid", Kind::Ulid),
    ("md5", Kind::Md5),
    ("sha1", Kind::Sha1),
    ("sha256", Kind::Sha256),
    ("ts:iso", Kind::TsIso),
    ("ts:isoz", Kind::TsIsoZone),
    ("ts:syslog", Kind::TsSyslog),
    ("ts:apache", Kind::TsApache),
    ("ts:klog", Kind::TsKlog),
    ("ts:epoch", Kind::TsEpoch),
    ("path", Kind::Path),
    ("url", Kind::Url),
    ("fqdn", Kind::Fqdn),
    ("host", Kind::Host),
    ("email", Kind::Email),
    ("pod", Kind::Pod),
    ("ns", Kind::Namespace),
    ("dur", Kind::Duration),
    ("cpu", Kind::Cpu),
    ("size", Kind::Size),
    ("status", Kind::Status),
    ("dec", Kind::Decimal),
    ("pct", Kind::Percent),
    ("pid", Kind::Pid),
    ("quoted", Kind::Quoted),
    ("bracket", Kind::Bracket),
    ("kv", Kind::KeyValue),
    ("evobj", Kind::EventObject),
    ("jsonhead", Kind::JsonHead),
    ("logfmt", Kind::Logfmt),
    ("module", Kind::Module),
    ("num", Kind::Number),
    ("cname", Kind::ContainerName),
    ("unit", Kind::UnitInstance),
];

pub fn kind_named(name: &str) -> Option<Kind> {
    KINDS.iter().find(|(n, _)| *n == name).map(|(_, k)| *k)
}

pub fn kind_name(kind: Kind) -> &'static str {
    KINDS
        .iter()
        .find(|(_, k)| *k == kind)
        .map(|(n, _)| *n)
        .expect("every kind is named")
}

/// Which generated kinds are meant to set off each recogniser in lessence's
/// DETECTOR_ORDER. The coverage test requires an entry for every name there.
pub const DETECTOR_GENERATORS: &[(&str, &[Kind])] = &[
    ("cpu-quantity", &[Kind::Cpu]),
    (
        "timestamp",
        &[
            Kind::TsIso,
            Kind::TsIsoZone,
            Kind::TsSyslog,
            Kind::TsApache,
            Kind::TsKlog,
            Kind::TsEpoch,
        ],
    ),
    ("email", &[Kind::Email]),
    ("path", &[Kind::Path, Kind::Url]),
    ("json", &[Kind::EventObject]),
    ("uuid", &[Kind::Uuid, Kind::Ulid]),
    (
        "network",
        &[Kind::Ip, Kind::Ipv6, Kind::IpPort, Kind::Mac, Kind::Fqdn],
    ),
    ("hash", &[Kind::Md5, Kind::Sha1, Kind::Sha256]),
    ("process", &[Kind::Pid]),
    ("syslog-host", &[Kind::Host]),
    ("kubernetes", &[Kind::Pod, Kind::Namespace]),
    ("http-status", &[Kind::Status]),
    ("bracket", &[Kind::Bracket]),
    ("key-value", &[Kind::KeyValue]),
    ("log-module", &[Kind::Module]),
    ("structured-json", &[Kind::JsonHead]),
    ("structured-logfmt", &[Kind::Logfmt]),
    (
        "duration",
        &[Kind::Duration, Kind::Size, Kind::Decimal, Kind::Percent],
    ),
    ("name", &[Kind::ContainerName, Kind::UnitInstance]),
    ("quoted", &[Kind::Quoted]),
];

const SYLLABLES: &[&str] = &[
    "ba", "ko", "ri", "ve", "lu", "ta", "mi", "no", "se", "du", "fa", "gi", "po", "ze", "ny",
    "qua", "tor", "mel", "vik", "dra", "sol", "pen", "rax", "lim", "gor",
];

pub fn invented_word(rng: &mut Rng) -> String {
    let n = rng.range(2, 4);
    (0..n).map(|_| *rng.pick(SYLLABLES)).collect()
}

fn capitalized(word: &str) -> String {
    let mut c = word.chars();
    c.next()
        .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
        .unwrap_or_default()
}

const MONTHS: &[&str] = &[
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn civil(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

struct Clock {
    year: i64,
    month: u32,
    day: u32,
    hour: u64,
    minute: u64,
    second: u64,
}

fn clock_at(epoch: u64) -> Clock {
    let (year, month, day) = civil((epoch / 86_400) as i64);
    let rem = epoch % 86_400;
    Clock {
        year,
        month,
        day,
        hour: rem / 3600,
        minute: rem % 3600 / 60,
        second: rem % 60,
    }
}

fn hex(rng: &mut Rng, len: usize) -> String {
    (0..len)
        .map(|_| char::from_digit(rng.below(16) as u32, 16).unwrap())
        .collect()
}

fn from_alphabet(rng: &mut Rng, alphabet: &[u8], len: usize) -> String {
    (0..len).map(|_| char::from(*rng.pick(alphabet))).collect()
}

const K8S_SUFFIX_ALPHABET: &[u8] = b"bcdfghjklmnpqrstvwxz2456789";
const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CONTEXT_WORDS: &[&str] = &[
    "proxy",
    "upstream",
    "cache",
    "auth",
    "worker",
    "scheduler",
    "http",
    "grpc",
    "db",
    "api",
];
const LEVELS: &[&str] = &["INFO", "WARN", "ERROR", "DEBUG"];

fn ipv4(rng: &mut Rng) -> String {
    format!(
        "{}.{}.{}.{}",
        rng.range(11, 223),
        rng.below(256),
        rng.below(256),
        rng.range(1, 254)
    )
}

fn fqdn(rng: &mut Rng) -> String {
    let labels = rng.range(2, 3);
    let mut parts: Vec<String> = (0..labels).map(|_| invented_word(rng)).collect();
    parts.push((*rng.pick(&["com", "net", "org", "io", "dev"])).to_string());
    parts.join(".")
}

fn path(rng: &mut Rng) -> String {
    let depth = rng.range(2, 4);
    let mut p = String::new();
    for _ in 0..depth {
        p.push('/');
        p.push_str(&invented_word(rng));
    }
    if rng.chance(1, 2) {
        p.push_str(rng.pick(&[".log", ".db", ".conf", ".json"]));
    }
    p
}

fn namespace(rng: &mut Rng) -> String {
    format!("{}-{}", invented_word(rng), invented_word(rng))
}

/// One value of a kind. `k` is the line's index inside its event, so kinds
/// with a small value space (status, percent) still give distinct values;
/// `fixed` seeds the parts that stay the same for the whole event.
pub fn value(kind: Kind, rng: &mut Rng, fixed: u64, k: usize, epoch: u64) -> String {
    let mut ev = Rng::new(fixed);
    let c = clock_at(epoch);
    let mon = MONTHS[(c.month - 1) as usize];
    match kind {
        Kind::Ip => ipv4(rng),
        Kind::Ipv6 => format!(
            "2001:db8:{:x}:{:x}::{:x}",
            rng.below(0x10000),
            rng.below(0x10000),
            rng.range(1, 0xffff)
        ),
        Kind::IpPort => format!("{}:{}", ipv4(rng), rng.range(1024, 65_000)),
        Kind::Port => rng.range(1024, 65_000).to_string(),
        Kind::Mac => (0..6)
            .map(|_| format!("{:02x}", rng.below(256)))
            .collect::<Vec<_>>()
            .join(":"),
        Kind::Uuid => format!(
            "{}-{}-4{}-{}{}-{}",
            hex(rng, 8),
            hex(rng, 4),
            hex(rng, 3),
            rng.pick(&["8", "9", "a", "b"]),
            hex(rng, 3),
            hex(rng, 12)
        ),
        Kind::Ulid => format!("0{}", from_alphabet(rng, CROCKFORD, 25)),
        Kind::Md5 => hex(rng, 32),
        Kind::Sha1 => hex(rng, 40),
        Kind::Sha256 => hex(rng, 64),
        Kind::TsIso => format!(
            "{}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}",
            c.year,
            c.month,
            c.day,
            c.hour,
            c.minute,
            c.second,
            rng.below(1000)
        ),
        Kind::TsIsoZone => format!(
            "{}-{:02}-{:02}T{:02}:{:02}:{:02}{}",
            c.year,
            c.month,
            c.day,
            c.hour,
            c.minute,
            c.second,
            ev.pick(&["Z", "+02:00", "-05:00"])
        ),
        Kind::TsSyslog => format!(
            "{mon} {:>2} {:02}:{:02}:{:02}",
            c.day, c.hour, c.minute, c.second
        ),
        Kind::TsApache => format!(
            "[{:02}/{mon}/{}:{:02}:{:02}:{:02} +0000]",
            c.day, c.year, c.hour, c.minute, c.second
        ),
        Kind::TsKlog => format!(
            "I{:02}{:02} {:02}:{:02}:{:02}.{:06}",
            c.month,
            c.day,
            c.hour,
            c.minute,
            c.second,
            rng.below(1_000_000)
        ),
        Kind::TsEpoch => epoch.to_string(),
        Kind::Path => path(rng),
        Kind::Url => format!(
            "https://{}{}?page={}",
            fqdn(rng),
            path(rng),
            rng.range(1, 999)
        ),
        Kind::Fqdn => fqdn(rng),
        Kind::Host => format!("{}{:02}", invented_word(rng), rng.range(1, 99)),
        Kind::Email => format!(
            "{}.{}@{}",
            invented_word(rng),
            invented_word(rng),
            fqdn(rng)
        ),
        Kind::Pod => format!(
            "{}-{}-{}-{}",
            invented_word(&mut ev),
            invented_word(&mut ev),
            from_alphabet(rng, K8S_SUFFIX_ALPHABET, 10),
            from_alphabet(rng, K8S_SUFFIX_ALPHABET, 5)
        ),
        Kind::Namespace => namespace(rng),
        Kind::Duration => match rng.below(3) {
            0 => format!("{}ms", rng.range(1, 999)),
            1 => format!("{}.{}s", rng.range(1, 59), rng.below(10)),
            _ => format!("{}m{}s", rng.range(1, 59), rng.range(0, 59)),
        },
        Kind::Cpu => format!("{}m", rng.range(10, 3999)),
        Kind::Size => format!(
            "{}{}",
            rng.range(1, 999),
            rng.pick(&["KiB", "MiB", "GiB", "KB", "MB"])
        ),
        Kind::Status => {
            const OK: &[u16] = &[200, 201, 202, 203, 204, 205, 206, 207, 208, 226];
            OK[(k + ev.below(OK.len() as u64) as usize) % OK.len()].to_string()
        }
        Kind::Decimal => format!("{}.{:02}", rng.below(1000), rng.below(100)),
        Kind::Percent => format!("{}%", (ev.below(101) as usize + k * 37) % 101),
        Kind::Pid => rng.range(100, 65_000).to_string(),
        Kind::Quoted => format!("\"{}-{}\"", invented_word(rng), invented_word(rng)),
        Kind::Bracket => format!(
            "[{}] [{}]",
            rng.pick(CONTEXT_WORDS),
            rng.pick(CONTEXT_WORDS)
        ),
        Kind::KeyValue => {
            let keys: Vec<String> = (0..3)
                .map(|_| {
                    capitalized(&invented_word(&mut ev)) + &capitalized(&invented_word(&mut ev))
                })
                .collect();
            keys.iter()
                .map(|key| format!("{key}={}", rng.range(1, 999_999)))
                .collect::<Vec<_>>()
                .join(" ")
        }
        Kind::EventObject => format!(
            "&Event{{ObjectMeta:{{{}-{}.{}  {}    0 map[] []}},Reason:{},}}",
            invented_word(&mut ev),
            from_alphabet(rng, K8S_SUFFIX_ALPHABET, 5),
            hex(rng, 16),
            namespace(rng),
            capitalized(&invented_word(&mut ev))
        ),
        Kind::JsonHead => format!(
            "\"component\":\"{}-{}\",\"level\":\"{}\"",
            invented_word(&mut ev),
            invented_word(&mut ev),
            ev.pick(&["info", "warn", "error"])
        ),
        Kind::Logfmt => format!(
            "level={} component={}-{}",
            ev.pick(&["info", "warn", "error"]),
            invented_word(&mut ev),
            invented_word(&mut ev)
        ),
        Kind::Module => format!(
            "{} [org.{}.{}]",
            ev.pick(LEVELS),
            invented_word(&mut ev),
            invented_word(&mut ev)
        ),
        Kind::Number => rng.range(0, 999_999).to_string(),
        Kind::ContainerName => format!("{}-{}", invented_word(&mut ev), hex(rng, 6)),
        Kind::UnitInstance => format!(
            "{}@{}.service",
            invented_word(&mut ev),
            rng.range(1000, 60_000)
        ),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    Lit(String),
    Hole(Kind),
}

#[derive(Clone, Debug)]
pub struct Shape {
    pub id: String,
    pub pieces: Vec<Piece>,
}

impl Shape {
    pub fn kinds(&self) -> BTreeSet<Kind> {
        self.pieces
            .iter()
            .filter_map(|p| match p {
                Piece::Hole(k) => Some(*k),
                Piece::Lit(_) => None,
            })
            .collect()
    }
}

pub fn parse_template(text: &str) -> Result<Vec<Piece>, String> {
    let mut pieces = Vec::new();
    let mut lit = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        lit.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        if let Some(tail) = after.strip_prefix('$') {
            lit.push('$');
            rest = tail;
        } else if let Some(open) = after.strip_prefix('{') {
            let close = open
                .find('}')
                .ok_or_else(|| format!("unclosed hole in {text}"))?;
            let name = &open[..close];
            let kind = kind_named(name).ok_or_else(|| format!("unknown hole {name} in {text}"))?;
            if !lit.is_empty() {
                pieces.push(Piece::Lit(std::mem::take(&mut lit)));
            }
            pieces.push(Piece::Hole(kind));
            rest = &open[close + 1..];
        } else {
            lit.push('$');
            rest = after;
        }
    }
    lit.push_str(rest);
    if !lit.is_empty() {
        pieces.push(Piece::Lit(lit));
    }
    Ok(pieces)
}

pub fn parse_shapes(fixture: &str) -> Vec<Shape> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (n, raw) in fixture.lines().enumerate() {
        if raw.starts_with('#') || raw.trim().is_empty() {
            continue;
        }
        let (id, template) = raw
            .split_once('\t')
            .unwrap_or_else(|| panic!("synthetic_shapes.txt line {}: want id<TAB>template", n + 1));
        assert!(seen.insert(id.to_string()), "duplicate shape id {id}");
        let template = template.replace("\\t", "\t");
        let pieces = parse_template(&template)
            .unwrap_or_else(|e| panic!("synthetic_shapes.txt line {}: {e}", n + 1));
        out.push(Shape {
            id: id.to_string(),
            pieces,
        });
    }
    out
}

/// Placeholders of a golden template that a generator can fill.
const GOLDEN_FILL: &[(&str, Kind)] = &[
    ("TIMESTAMP", Kind::TsIso),
    ("IP", Kind::Ip),
    ("PORT", Kind::Port),
    ("NUMBER", Kind::Number),
    ("PID", Kind::Pid),
    ("HOST", Kind::Host),
    ("QUOTED_STRING", Kind::Quoted),
    ("DECIMAL", Kind::Decimal),
    ("PATH", Kind::Path),
    ("HASH", Kind::Md5),
    ("UUID", Kind::Uuid),
    ("ULID", Kind::Ulid),
    ("DURATION", Kind::Duration),
    ("HTTP_STATUS_2XX", Kind::Status),
    ("STATUS_2XX", Kind::Status),
    ("HTTP_STATUS", Kind::Status),
    ("SIZE", Kind::Size),
    ("EMAIL", Kind::Email),
    ("MAC", Kind::Mac),
    ("FQDN", Kind::Fqdn),
    ("PCT", Kind::Percent),
    ("NAMESPACE", Kind::Namespace),
    ("POD_NAME", Kind::Pod),
];

/// A golden line `count<TAB>template` as a shape, or None when the template
/// varies, holds a placeholder no generator fills, has two placeholders with
/// nothing between them, or has no placeholder at all.
pub fn shape_from_golden(id: String, line: &str) -> Option<Shape> {
    let (_, template) = line.split_once('\t')?;
    if template.contains("<VARIES>") || template.contains("><") {
        return None;
    }
    let mut pieces = Vec::new();
    let mut lit = String::new();
    let mut rest = template;
    while let Some(at) = rest.find('<') {
        lit.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let end = after
            .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
            .unwrap_or(after.len());
        let name = &after[..end];
        if name.is_empty() || !after[end..].starts_with('>') {
            lit.push('<');
            rest = after;
            continue;
        }
        let kind = GOLDEN_FILL.iter().find(|(n, _)| *n == name)?.1;
        if !lit.is_empty() {
            pieces.push(Piece::Lit(std::mem::take(&mut lit)));
        }
        pieces.push(Piece::Hole(kind));
        rest = &after[end + 1..];
    }
    lit.push_str(rest);
    if !lit.is_empty() {
        pieces.push(Piece::Lit(lit));
    }
    pieces
        .iter()
        .any(|p| matches!(p, Piece::Hole(_)))
        .then_some(Shape { id, pieces })
}

/// Roughness switched on for a run: values wrapped in punctuation, odd
/// separators between words.
#[derive(Clone, Copy, Debug)]
pub struct Roughness {
    pub glue: bool,
    pub odd_separators: bool,
}

const WRAPS: &[(&str, &str)] = &[("(", ")"), ("", ","), ("", ";"), ("<", ">"), ("'", "'")];
const SEPARATORS: &[&str] = &[" | ", "\t", "  ", " :: "];

/// The same rough version of a shape for every line of an event.
pub fn roughen(shape: &Shape, rough: Roughness, rng: &mut Rng) -> Shape {
    let sep = *rng.pick(SEPARATORS);
    let mut pieces = Vec::new();
    for p in &shape.pieces {
        match p {
            Piece::Hole(k) if rough.glue && rng.chance(1, 4) => {
                let (open, close) = *rng.pick(WRAPS);
                pieces.push(Piece::Lit(open.to_string()));
                pieces.push(Piece::Hole(*k));
                pieces.push(Piece::Lit(close.to_string()));
            }
            Piece::Lit(s) if rough.odd_separators => {
                pieces.push(Piece::Lit(s.replace(' ', sep)));
            }
            other => pieces.push(other.clone()),
        }
    }
    let mut merged: Vec<Piece> = Vec::new();
    for p in pieces {
        match (merged.last_mut(), p) {
            (_, Piece::Lit(s)) if s.is_empty() => {}
            (Some(Piece::Lit(a)), Piece::Lit(b)) => a.push_str(&b),
            (_, p) => merged.push(p),
        }
    }
    Shape {
        id: shape.id.clone(),
        pieces: merged,
    }
}

/// Where a near-miss changes a word: a free-standing word, or a word glued
/// to a hole by punctuation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissAt {
    PlainWord,
    GluedWord,
}

fn letter_runs(s: &str) -> Vec<(usize, usize)> {
    let mut runs = Vec::new();
    let mut start = None;
    for (i, c) in s.char_indices().chain(std::iter::once((s.len(), ' '))) {
        match (c.is_ascii_alphabetic(), start) {
            (true, None) => start = Some(i),
            (false, Some(st)) => {
                runs.push((st, i));
                start = None;
            }
            _ => {}
        }
    }
    runs
}

/// A copy of the shape with one word changed to an invented word, or None
/// when the shape has no word of that sort.
pub fn near_miss(shape: &Shape, at: MissAt, rng: &mut Rng) -> Option<(Shape, String, String)> {
    let mut candidates = Vec::new();
    for (pi, p) in shape.pieces.iter().enumerate() {
        let Piece::Lit(s) = p else { continue };
        let prev_hole = pi > 0 && matches!(shape.pieces[pi - 1], Piece::Hole(_));
        let next_hole = matches!(shape.pieces.get(pi + 1), Some(Piece::Hole(_)));
        for (a, b) in letter_runs(s) {
            if b - a < 3 {
                continue;
            }
            let before = s[..a].chars().next_back();
            let after = s[b..].chars().next();
            let space_or_edge = |c: Option<char>, hole: bool| match c {
                None => !hole,
                Some(c) => c == ' ',
            };
            let plain = space_or_edge(before, a == 0 && prev_hole)
                && space_or_edge(after, b == s.len() && next_hole);
            let glued = (a == 0 && prev_hole && after.is_none_or(|c| c == ' '))
                || (b == s.len() && next_hole && before.is_none_or(|c| c == ' '))
                || (a > 0
                    && b < s.len()
                    && matches!(before, Some(':' | '/' | '=' | '*' | '~' | '%' | '`'))
                    && after == Some(' '));
            let wanted = match at {
                MissAt::PlainWord => plain,
                MissAt::GluedWord => glued && !plain,
            };
            if wanted {
                candidates.push((pi, a, b));
            }
        }
    }
    if candidates.is_empty() {
        return None;
    }
    let (pi, a, b) = *rng.pick(&candidates);
    let Piece::Lit(s) = &shape.pieces[pi] else {
        unreachable!()
    };
    let old = s[a..b].to_string();
    let mut new = invented_word(rng);
    while new.eq_ignore_ascii_case(&old) {
        new = invented_word(rng);
    }
    let mut pieces = shape.pieces.clone();
    pieces[pi] = Piece::Lit(format!("{}{}{}", &s[..a], new, &s[b..]));
    Some((
        Shape {
            id: shape.id.clone(),
            pieces,
        },
        old,
        new,
    ))
}

/// The lines of several events interleaved in random order, each tagged with
/// its event: `events[i] = (shape, line count)`.
pub fn interleave(events: &[(Shape, usize)], rng: &mut Rng) -> (Vec<String>, Vec<usize>) {
    let mut order: Vec<usize> = events
        .iter()
        .enumerate()
        .flat_map(|(e, (_, n))| std::iter::repeat_n(e, *n))
        .collect();
    rng.shuffle(&mut order);
    in_order(events, order, rng)
}

/// The lines of several events in the given order of event indices, each
/// tagged with its event.
pub fn in_order(
    events: &[(Shape, usize)],
    order: Vec<usize>,
    rng: &mut Rng,
) -> (Vec<String>, Vec<usize>) {
    let fixed: Vec<u64> = events.iter().map(|_| rng.next_u64()).collect();
    let mut k = vec![0usize; events.len()];
    let mut epoch = 1_780_000_000 + rng.below(20_000_000);
    let mut lines = Vec::with_capacity(order.len());
    for &e in &order {
        epoch += rng.below(3);
        let mut line = String::new();
        for (hi, p) in events[e].0.pieces.iter().enumerate() {
            match p {
                Piece::Lit(s) => line.push_str(s),
                Piece::Hole(kind) => line.push_str(&value(
                    *kind,
                    rng,
                    fixed[e] ^ (hi as u64).wrapping_mul(0x9E37),
                    k[e],
                    epoch,
                )),
            }
        }
        k[e] += 1;
        lines.push(line);
    }
    (lines, order)
}
