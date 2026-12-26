//! The event words of a line, read once. A line is cut at whitespace into
//! spots, each spot into atoms (`atoms`, with its joints and glue), and each
//! atom is read as a word, a value or a mark. The arrival test
//! (`event_words_differ`) and the word families (`word_seats`) both read a
//! line through `EventWords`, so the two cannot disagree on what a word is.

use super::template::{comparable_word_units, word_unit_spans};
use crate::patterns::{LogLine, Token};

/// A line read into its event words: the text the word test reads
/// (`quoted_words_shown`) and the line that says which of its words are
/// values (`line_word`).
#[derive(Clone, Copy)]
pub(super) struct EventWords<'a> {
    line: &'a LogLine,
    text: &'a str,
}

impl<'a> EventWords<'a> {
    /// Equal masks and unequal hashes imply a difference in event_words_differ.
    pub(super) fn word_key(self) -> (Vec<bool>, u64) {
        use std::hash::{Hash, Hasher};
        let mut hash = ahash::AHasher::default();
        let mask = self
            .spots()
            .map(|spot| {
                if (one_atom(spot.token) || port_word(spot.token).is_some())
                    && let Some(word) = spot.atom_word(spot.token)
                {
                    word.hash(&mut hash);
                    true
                } else {
                    false
                }
            })
            .collect();
        (mask, hash.finish())
    }

    pub(super) fn of(line: &'a LogLine) -> Self {
        Self {
            line,
            text: quoted_words_shown(line),
        }
    }

    fn units(self) -> Vec<&'a str> {
        self.line
            .word_units(|| word_unit_spans(self.text))
            .iter()
            .map(|&(at, len)| &self.text[at..at + len])
            .collect()
    }

    /// The whitespace words of the line, in order.
    pub(super) fn spots(self) -> impl Iterator<Item = Spot<'a>> + Clone {
        self.text
            .split_ascii_whitespace()
            .map(move |token| Spot { words: self, token })
    }
}

/// One whitespace word of a line.
#[derive(Clone, Copy)]
pub(super) struct Spot<'a> {
    words: EventWords<'a>,
    token: &'a str,
}

/// What an atom of a line is to the event: a word (its own, `line_word`,
/// or the number its whitespace word names, `named_number`), a value, or
/// a mark (no letter, no digit).
pub(super) enum EventWord<'a> {
    Word(&'a str),
    Value(&'a str),
    Mark(&'a str),
}

impl<'a> Spot<'a> {
    /// The atoms of this whitespace word, each read as an `EventWord`.
    pub(super) fn words(self) -> impl ExactSizeIterator<Item = EventWord<'a>> {
        let named = self.named_number();
        atoms(self.token)
            .into_iter()
            .map(move |atom| match self.atom_word(atom).or(named) {
                Some(word) => EventWord::Word(word),
                None if atom.contains(char::is_alphanumeric) => EventWord::Value(atom),
                None => EventWord::Mark(atom),
            })
    }

    fn atom_word(self, atom: &'a str) -> Option<&'a str> {
        line_word(self.words.line, atom)
    }

    fn named_number(self) -> Option<&'a str> {
        named_number(self.words.text, self.token)
    }

    /// Whether two whitespace words say other words: at one atom of as
    /// many, two different keys or two different words (`line_word`), or
    /// two different numbers that name an action (`named_number`).
    fn says_other_words(self, other: Spot<'_>) -> bool {
        self.token != other.token
            && (self.atoms_differ(other)
                || matches!(
                    (self.named_number(), other.named_number()),
                    (Some(p), Some(q)) if p != q
                ))
    }

    /// Whether two whitespace words of as many atoms hold, at one atom, two
    /// different words.
    fn atoms_differ(self, other: Spot<'_>) -> bool {
        let (ours, theirs) = (atoms(self.token), atoms(other.token));
        ours.len() == theirs.len()
            && ours.iter().zip(&theirs).any(|(&mine, &their)| {
                mine != their
                    && (keys_differ(mine, their)
                        || matches!(
                            (self.atom_word(mine), other.atom_word(their)),
                            (Some(left), Some(right)) if left != right
                        ))
            })
    }
}

/// Whether two lines of as many words hold, at one atom, two different
/// words (`Spot::says_other_words`). Lines of other lengths are left to
/// `line_word_diffs`. An inserted value would otherwise set every later
/// word against its neighbour.
fn event_words_differ(a: &LogLine, b: &LogLine) -> bool {
    let (xs, ys) = (EventWords::of(a).spots(), EventWords::of(b).spots());
    xs.clone().count() == ys.clone().count() && xs.zip(ys).any(|(x, y)| x.says_other_words(y))
}

/// Whether one line is the other with one more token of only marks at its
/// end (`tidy.sh[1]:     ---` against an empty `tidy.sh[1]:`): a slot never
/// takes a whole message, so the mark is another message.
fn ends_in_another_mark(a: &str, b: &str) -> bool {
    let mut xs = a.split_ascii_whitespace();
    let mut ys = b.split_ascii_whitespace();
    let mark = |w: &str| !w.contains(char::is_alphanumeric);
    loop {
        match (xs.next(), ys.next()) {
            (Some(x), Some(y)) if x == y => {}
            (Some(x), None) => return xs.next().is_none() && mark(x),
            (None, Some(y)) => return ys.next().is_none() && mark(y),
            _ => return false,
        }
    }
}

/// Whether two lines say the same words, so a line may join a group as it
/// arrives: no plain word differs (`line_word_diffs`) and no atom holds
/// another word (`atom_word`). Lines one word apart found a group each; `fold_word_families`
/// folds them back once the log shows that slot holds more than
/// `MAX_EVENT_WORDS` different words.
pub(super) fn same_event_words(a: &LogLine, b: &LogLine) -> bool {
    compare_words::<false>(a, b).is_some()
        && !event_words_differ(a, b)
        && !ends_in_another_mark(a.normalized(), b.normalized())
}

/// The plain words two lines differ in, for two lines that name some of their words as
/// values (`shown_as_a_value`): such a word is a value here too, so the
/// join and the word families read one word test.
pub(super) fn line_word_diffs(a: &LogLine, b: &LogLine) -> Option<usize> {
    compare_words::<true>(a, b)
}

/// Count every difference for the census, or return None on the first for a join.
/// At equal lengths we compare by position. At unequal lengths the template
/// alignment only pairs identical units. Every word in such a pair is already
/// present on both sides, so the count of units with a new word is independent
/// of which identical units the alignment pairs.
fn compare_words<const COUNT: bool>(a: &LogLine, b: &LogLine) -> Option<usize> {
    let value = |word: &str| shown_as_a_value(a, word) || shown_as_a_value(b, word);
    let (a, b) = (EventWords::of(a), EventWords::of(b));
    let mark = |w: &str| !w.contains(char::is_alphanumeric);
    let numbers_differ = |x: &str, y: &str| {
        matches!(
            (named_number(a.text, x), named_number(b.text, y)),
            (Some(p), Some(q)) if p != q
        )
    };
    let differs = |x: &str, y: &str| {
        (mark(x) && mark(y)) || token_words_differ(x, y, &value) || numbers_differ(x, y)
    };
    let lone = |x: &str| {
        let is_word = |atom: &str| atom_word(atom).is_some_and(|word| !value(word));
        if one_atom(x) {
            is_word(x)
        } else {
            atoms(x).iter().any(|atom| is_word(atom))
        }
    };
    let (ua, ub) = comparable_word_units(a.units(), b.units())?;
    let mut diffs = 0;
    let mut record = |different: bool| {
        if different {
            if !COUNT {
                return None;
            }
            diffs += 1;
        }
        Some(())
    };
    let mut compare_unit = |x: &str, y: &str| {
        let mut xs = x.split_whitespace();
        let mut ys = y.split_whitespace();
        loop {
            match (xs.next(), ys.next()) {
                (Some(p), Some(q)) => record(p != q && differs(p, q))?,
                (None, None) => return Some(()),
                (Some(w), None) => return record(lone(w) || xs.any(lone)),
                (None, Some(w)) => return record(lone(w) || ys.any(lone)),
            }
        }
    };
    if ua.len() == ub.len() {
        for (x, y) in ua.into_iter().zip(ub) {
            if x != y {
                if component_names_differ(x, y) {
                    return None;
                }
                compare_unit(x, y)?;
            }
        }
        return Some(diffs);
    }

    let (mut left, mut right) = (ua.as_slice(), ub.as_slice());
    while let ([x, xs @ ..], [y, ys @ ..]) = (left, right)
        && x == y
    {
        (left, right) = (xs, ys);
    }
    while let ([xs @ .., x], [ys @ .., y]) = (left, right)
        && x == y
    {
        (left, right) = (xs, ys);
    }
    for (units, other) in [(left, &ub), (right, &ua)] {
        if units.is_empty() {
            continue;
        }
        let mut words = ahash::AHashSet::with_capacity(other.len());
        words.extend(other.iter().flat_map(|u| u.split_whitespace()));
        for unit in units {
            record(
                unit.split_whitespace()
                    .any(|w| !words.contains(w) && lone(w)),
            )?;
        }
    }
    Some(diffs)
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

/// The length of the placeholder `<UPPER_1>` that `bytes` opens with.
fn placeholder_len(bytes: &[u8]) -> Option<usize> {
    let name = bytes[1..]
        .iter()
        .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || **b == b'_')
        .count();
    (name > 0 && bytes.get(name + 1) == Some(&b'>')).then_some(name + 2)
}

pub(crate) fn is_status_class(atom: &str) -> bool {
    atom_word(atom).is_some_and(is_status_class_value)
}

fn is_status_class_value(value: &str) -> bool {
    matches!(value.as_bytes(), [b'1'..=b'5', b'x' | b'X', b'x' | b'X'])
}

/// The word an atom holds for the count of a slot (lessence-c1p4), the one
/// definition the join and the word families share: punctuation, quotes and
/// marks stripped from both ends, then the value after its keys
/// (`op=login`, `"kind":"Event"`, `mpm_prefork:notice`,
/// `"x.io/decision":"allow"`), when it is a status class (`5xx`) or passes
/// `plain_letter_word`. A bare number naming an action is a word of its
/// line, not of its atom (`named_number`).
fn atom_word(atom: &str) -> Option<&str> {
    if let Some((name, _)) = port_word(atom) {
        return Some(name);
    }
    if atom.contains('<') {
        return None;
    }
    if let Some(mark) = sign_mark(atom) {
        return Some(mark);
    }
    let (key, value) = key_and_value(atom);
    let lead = atom.len()
        - atom
            .trim_start_matches(|c: char| !c.is_alphanumeric())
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
        is_status_class_value(value) || plain_letter_word(readable)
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

fn combining_mark(c: char) -> bool {
    static MARK: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\p{M}").unwrap());
    !c.is_ascii() && MARK.is_match(c.encode_utf8(&mut [0; 4]))
}

/// An atom split into the keys in front and the value after them, both
/// stripped of quotes and marks: `msg='op=login` is (`msg='op`, `login`),
/// `a::b::c` (a qualified name, not keys) is (``, `a::b::c`).
pub(super) fn key_and_value(atom: &str) -> (&str, &str) {
    let outside = |c: char| !c.is_alphanumeric() && !combining_mark(c);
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
        if !p.is_ascii() {
            return p.starts_with(char::is_alphabetic)
                && p.ends_with(|c: char| c.is_alphabetic() || combining_mark(c))
                && p.chars().all(|c| {
                    c.is_alphabetic() || combining_mark(c) || matches!(c, '-' | '_' | '\'')
                });
        }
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
pub(super) fn quoted_words_differ(a: &LogLine, b: &LogLine) -> bool {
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

/// `atom_word` for an atom of `line`, unless the line shows that word as a
/// recognised value elsewhere.
fn line_word<'a>(line: &LogLine, atom: &'a str) -> Option<&'a str> {
    atom_word(atom).filter(|word| !shown_as_a_value(line, word))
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
    if port_word(w).is_some() {
        return vec![w];
    }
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

pub(super) fn port_word(w: &str) -> Option<(&str, &str)> {
    let len = match w.as_bytes() {
        [.., b':', b'0'..=b'9'] => 2,
        _ if w.ends_with(":<PORT>") => ":<PORT>".len(),
        _ => return None,
    };
    let (wrapped, suffix) = w.split_at(w.len() - len);
    let name = wrapped.trim_matches(['[', ']', '(', ')', '"', '\'']);
    crate::patterns::network::NetworkDetector::is_dotted_port_name(name).then_some((name, suffix))
}

pub(super) fn shared_port(x: &str, y: &str) -> Option<usize> {
    let (_, suffix) = port_word(x)?;
    (port_word(y)?.1 == suffix).then_some(suffix.len())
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
/// bare number after `key=` (`keyed_number`), alone or in brackets
/// (`(syscall=59)`, lessence-8rw7), that stands between two words,
/// neither a number (`arch=c000003e syscall=59 success=yes`). Such a number
/// is a word of the line, so the count across the log decides it as it
/// decides any word: a few that recur split, many fold. A number beside
/// another number is a measurement in a run of them (`Sys=<NUMBER> NumGC=10
/// Goroutines=<NUMBER>`, lessence-ssz) and stays a value, and so does one
/// that opens or closes the line (`request failed id=3`), the place of an id
/// or a result. A bare number is a named one only as a command's argument
/// after a flag and its number (`command_argument_number`). `word` is a slice of `text` that starts where one of its
/// whitespace words starts; only that word and its two neighbours are read,
/// so a line is never split into a list of words for this.
fn named_number<'a>(text: &str, word: &'a str) -> Option<&'a str> {
    let keyed = ends_in_a_keyed_number(word);
    if !keyed && !word.as_bytes().first().is_some_and(u8::is_ascii_digit) {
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
    if !keyed {
        return command_argument_number(&text[..at], whole, &text[end..])
            .then(|| &word[..whole.len()]);
    }
    let inside = whole
        .trim_start_matches(['(', '[', '{'])
        .trim_end_matches([')', ']', '}']);
    if !one_atom(inside) || keyed_number(inside).is_none() {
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

/// Whether the bare number `whole`, between `before` and `after` of its
/// line, is a command's positional argument that follows a flag and its
/// number (`timeout -s 15 4 redis-cli`, lessence-19te): the number then
/// names which command ran (a probe's timeout) and is a word of the line,
/// decided by the count across the log like any word. The flag (`-s`,
/// `--signal`, also at the start of a quoted value, `"arguments":"-s`)
/// and the number after it are read, and the next word must not be a
/// number. A number right after a flag is that flag's value (`-n 40`, a
/// measurement), and a bare number anywhere else (`2 of 5 Mode S`,
/// `interval 41 -> 42`) is a value: read as words, those split hundreds
/// of measurements across the corpora.
fn command_argument_number(before: &str, whole: &str, after: &str) -> bool {
    let space = |c: char| c.is_ascii_whitespace();
    let digits = |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) {
        return false;
    }
    let before = before.trim_end_matches(space);
    let (rest, value) = before.split_at(before.rfind(space).map_or(0, |i| i + 1));
    if !digits(value) {
        return false;
    }
    let after = after.trim_start_matches(space);
    let next = &after[..after.find(space).unwrap_or(after.len())];
    if next.is_empty() || atoms(next).first().is_some_and(|a| holds_a_number(a)) {
        return false;
    }
    let rest = rest.trim_end_matches(space);
    let flag = &rest[rest.rfind(space).map_or(0, |i| i + 1)..];
    let tail = flag.rsplit(['"', '\'', ':', '=']).next().unwrap_or(flag);
    let name = tail.trim_start_matches('-');
    matches!(tail.len() - name.len(), 1 | 2)
        && !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphabetic())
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

#[cfg(test)]
mod tests {
    use super::super::template::ALIGN_BAND;
    use super::*;

    fn make_line(normalized: &str, tokens: Vec<Token>) -> LogLine {
        LogLine::new(normalized.to_string(), normalized.to_string(), tokens, 0)
    }

    /// The join's word count (`line_word_diffs`) for two lines with no tokens.
    fn plain_word_diffs(a: &str, b: &str) -> Option<usize> {
        line_word_diffs(&make_line(a, vec![]), &make_line(b, vec![]))
    }

    /// The line as the folder reads it in, tokens and all.
    fn ingested(text: &str) -> LogLine {
        super::super::PatternFolder::new(crate::config::Config {
            thread_count: Some(1),
            min_collapse: 3,
            ..crate::config::Config::default()
        })
        .ingest(text.to_string())
        .unwrap()
    }

    #[test]
    fn a_joint_between_two_pieces_splits_a_word_into_atoms() {
        assert_eq!(atoms("active+clean+laggy"), ["active", "clean", "laggy"]);
        assert_eq!(atoms("<PATH>+json"), ["<PATH>", "json"]);
        assert_eq!(atoms("md/pyimpl#CPython"), ["md/pyimpl", "CPython"]);
        assert_eq!(atoms("x?a=1&watch=True"), ["x", "a=1", "watch=True"]);
        assert_eq!(atoms("json+<HASH>"), ["json", "<HASH>"]);
        assert!(!one_atom("a+b"));
        assert!(
            one_atom("+0000"),
            "a sign that opens a number joins nothing"
        );
        assert!(one_atom("a+"), "a sign at the end joins nothing");
        assert!(one_atom("a+-b"), "a joint needs text on both sides");
        assert!(one_atom("a-+b"), "a joint needs text on both sides");
        assert!(one_atom("C++"));
        assert!(one_atom("a/b"), "a slash is no joint");
    }

    #[test]
    fn a_plus_inside_a_base64_run_joins_nothing() {
        let encoded = "bBRsk29cztUX1kmObfEjdpyHGfY5PBNaNKNY+d7pMCa=";
        assert!(one_atom(encoded), "one encoded value");
        assert!(one_atom(&format!("value=\"{encoded}\"")));
        assert!(
            in_base64_run(b"Ab0cdefghijklm+n", 14),
            "sixteen bytes is a run"
        );
        assert!(
            !in_base64_run(b"Ab0cdefghijkl+n", 13),
            "fifteen bytes is not"
        );
        assert!(
            !in_base64_run(b"abcdefghijklmnop+qrst", 16),
            "no digit, no upper case"
        );
        assert!(!in_base64_run(b"Abcdefghijklmnop+qrst", 16), "no digit");
        assert!(
            !in_base64_run(b"a0cdefghijklmnop+qrst", 16),
            "no upper case"
        );
        assert!(
            !in_base64_run(b"A0CDEFGHIJKLMNOP+QRST", 16),
            "no lower case"
        );
        assert!(
            !in_base64_run(b"x.A0bcdefghi+lmno", 12),
            "the run stops at a byte outside the alphabet: fifteen bytes"
        );
        assert!(
            !in_base64_run(b"A0bcdefghi+lmno.x", 10),
            "the run stops at a byte outside the alphabet on the right too"
        );
        assert!(in_base64_run(b"x.A0bcdefghijkl+mno=", 15));
        assert!(
            in_base64_run(b"A0bcdefghijklmn+opq.x", 15),
            "a run that ends before the word does is measured to its own end"
        );
        assert!(!one_atom("Ab0cdefghi+lmn.x"), "a short run still splits");
        assert_eq!(
            atoms("active+clean+scrubbing+deep"),
            ["active", "clean", "scrubbing", "deep"]
        );
    }

    #[test]
    fn atoms_keep_a_joint_byte_that_joins_nothing() {
        let encoded = "bBRsk29cztUX1kmObfEjdpyHGfY5PBNaNKNY+d7pMCa=";
        assert_eq!(
            atoms(&format!("value={encoded},peer")),
            [format!("value={encoded}").as_str(), "peer"],
            "a + inside a base64 run stays inside its atom"
        );
        assert_eq!(
            atoms("[01:30:17.196,+0000]"),
            ["01:30:17.196", "+0000"],
            "a sign that opens a number stays on it"
        );
        assert_eq!(atoms("a,#1"), ["a", "#1"]);
    }

    #[test]
    fn a_glue_byte_joins_a_placeholder_to_a_word_both_ways() {
        for glue in ['`', '/', '*', '~', '%'] {
            assert_eq!(
                atoms(&format!("<IP>{glue}renew")),
                ["<IP>", "renew"],
                "a value then a word, joined by {glue}"
            );
            assert_eq!(
                atoms(&format!("renew{glue}<IP>")),
                ["renew", "<IP>"],
                "a word then a value, joined by {glue}"
            );
            assert!(
                atoms(&format!("<IP>{glue}<PORT>")).len() == 1,
                "two values glued by {glue} are one value"
            );
            assert!(
                atoms(&format!("<IP>{glue}24")).len() == 1,
                "a value and digits glued by {glue} are one value"
            );
            assert!(
                one_atom(&format!("abc{glue}def")),
                "two letters glued by {glue} join nothing"
            );
        }
        assert_eq!(atoms("<IP>:renew"), ["<IP>", "renew"]);
        assert_eq!(
            atoms("<IP>:<PORT>"),
            ["<IP>:<PORT>"],
            "an address and its port are one value"
        );
        assert_eq!(atoms("<IP>:8080"), ["<IP>:8080"]);
        assert_eq!(
            atoms("renew:<IP>"),
            ["renew:<IP>"],
            "a word before a colon is a key"
        );
        assert!(one_atom("12:34"));
        assert!(one_atom("\"kind\":\"Event\""));
        assert_eq!(
            atoms("http://<HOST>/x"),
            ["http://<HOST>/x"],
            "a slash inside a URL joins nothing"
        );
        assert_eq!(
            atoms("/var/lib/<UUID>/volumes"),
            ["/var/lib/<UUID>/volumes"],
            "a slash inside a path joins nothing"
        );
        assert_eq!(atoms("kube-system/<NAME>"), ["kube-system", "<NAME>"]);
    }

    #[test]
    fn a_bare_number_after_key_equals_is_read_with_its_key() {
        assert_eq!(keyed_number("syscall=59"), Some("syscall=59"));
        assert_eq!(keyed_number("exit=-2"), Some("exit=-2"));
        assert_eq!(
            keyed_number(r#""code":3"#),
            None,
            "a key: number is JSON or a count"
        );
        assert_eq!(
            keyed_number(r#""arguments":"5""#),
            None,
            "a quoted number is text"
        );
        assert_eq!(keyed_number(r#"response="count:0"#), None);
        assert_eq!(
            keyed_number("59"),
            None,
            "a number without a key is a value"
        );
        assert_eq!(keyed_number("osd.4"), None, "a numbered copy is a value");
        assert_eq!(
            keyed_number("=59"),
            None,
            "an equals sign without a key names nothing"
        );
        assert_eq!(
            keyed_number("syscall=59a"),
            None,
            "a number glued to letters"
        );
    }

    #[test]
    fn a_command_number_after_a_flag_and_its_value_names_the_command() {
        fn named(text: &str) -> Vec<&str> {
            named_numbers(text)
                .into_iter()
                .map(|at| text[at..].split_ascii_whitespace().next().unwrap())
                .collect()
        }
        let none = Vec::<&str>::new();
        assert_eq!(named("exec timeout -s 15 4 probe ping"), ["4"]);
        assert_eq!(named("exec --signal 15 4 probe ping"), ["4"], "a long flag");
        assert_eq!(
            named(r#""binary":"/usr/bin/timeout","arguments":"-s 15 10 probe -h"#),
            ["10"],
            "a flag that opens a quoted value"
        );
        let text = "exec timeout -s 15 4 probe";
        let word = text.split_ascii_whitespace().nth(4).unwrap();
        assert_eq!(named_number(text, word), Some("4"));
        assert_eq!(named("exec tail -n 40 file"), none, "a flag's own value");
        assert_eq!(named("exec timeout x 15 4 probe"), none, "no flag");
        assert_eq!(named("exec timeout ---s 15 4 probe"), none, "three dashes");
        assert_eq!(named("exec timeout - 15 4 probe"), none, "a dash alone");
        assert_eq!(
            named("exec timeout -s2 15 4 probe"),
            none,
            "a flag with a digit"
        );
        assert_eq!(
            named("exec timeout -s x 4 probe"),
            none,
            "no value before it"
        );
        assert_eq!(
            named("exec timeout -s 15 4 7 probe"),
            none,
            "a number after it"
        );
        assert_eq!(named("exec timeout -s 15 4"), none, "it closes the line");
        assert_eq!(
            named("exec timeout -s 15 4x probe"),
            none,
            "not bare digits"
        );
        assert_eq!(named("-s 15 4 probe"), ["4"], "the flag opens the line");
        assert_eq!(named("2 of 5 Mode S, 9 of 9 used"), none, "prose numbers");
    }

    #[test]
    fn a_keyed_number_among_words_names_and_one_among_numbers_measures() {
        fn named(text: &str) -> Vec<&str> {
            named_numbers(text)
                .into_iter()
                .map(|at| text[at..].split_ascii_whitespace().next().unwrap())
                .collect()
        }
        assert_eq!(
            named("arch=c000003e syscall=59 success=yes exit=0 pid=<PID>"),
            ["syscall=59", "exit=0"]
        );
        assert_eq!(
            named("Alloc=<NUMBER> Sys=<NUMBER> NumGC=10 Goroutines=<NUMBER>"),
            Vec::<&str>::new(),
            "a run of numbers is a metrics dump (lessence-ssz)"
        );
        assert_eq!(
            named("lag=12 NumGC=10 ok"),
            Vec::<&str>::new(),
            "a number before it"
        );
        assert_eq!(
            named("ok NumGC=10 7"),
            Vec::<&str>::new(),
            "a number after it"
        );
        assert_eq!(named("osd.4 down"), Vec::<&str>::new());
        assert_eq!(
            named("request failed id=3"),
            Vec::<&str>::new(),
            "a number that closes the line is a value"
        );
        assert_eq!(named("id=3 request failed"), Vec::<&str>::new());
        let text = "call syscall=59 done";
        let word = text.split_ascii_whitespace().nth(1).unwrap();
        assert_eq!(named_number(text, word), Some("syscall=59"));
        let other = text.split_ascii_whitespace().next().unwrap();
        assert_eq!(named_number(text, other), None);
        assert_eq!(
            named("gc 5 NumGC=10 next"),
            Vec::<&str>::new(),
            "a bare number before it, past the first word"
        );
        assert_eq!(
            named("call (syscall=59) done [exit=2] ok"),
            ["(syscall=59)", "[exit=2]"],
            "a keyed number in brackets names as the bare one does (lessence-8rw7)"
        );
        let bracketed = "call (syscall=59) done";
        let word = bracketed.split_ascii_whitespace().nth(1).unwrap();
        assert_eq!(named_number(bracketed, word), Some("syscall=59"));
        assert_eq!(
            named("lag=12 (NumGC=10) ok"),
            Vec::<&str>::new(),
            "in brackets, a number beside a number still measures"
        );
        assert_eq!(
            named("call (59) done"),
            Vec::<&str>::new(),
            "a number in brackets without a key stays a value"
        );
        assert_eq!(
            named("call (a,syscall=59) done"),
            Vec::<&str>::new(),
            "brackets around more than one atom name nothing"
        );
        let comma = "call (syscall=59,) done";
        let word = comma.split_ascii_whitespace().nth(1).unwrap();
        assert_eq!(
            named_number(comma, word),
            None,
            "a keyed number with a comma inside the brackets is no word of one atom"
        );
        let glued = "op x,syscall=59 done";
        assert_eq!(
            named_number(glued, &glued[5..15]),
            None,
            "a slice that does not start a whitespace word"
        );
    }

    #[test]
    fn a_keyed_number_ends_in_equals_dashes_digits_and_marks() {
        assert!(ends_in_a_keyed_number("syscall=59"));
        assert!(ends_in_a_keyed_number("exit=-2"));
        assert!(ends_in_a_keyed_number("exit=-2\","));
        assert!(!ends_in_a_keyed_number("59"));
        assert!(!ends_in_a_keyed_number("v59"));
        assert!(!ends_in_a_keyed_number("syscall="));
    }

    #[test]
    fn a_component_name_is_a_bare_name_before_a_placeholder() {
        assert_eq!(
            named_component("nginx-<SUFFIX>"),
            Some(("nginx", "<SUFFIX>"))
        );
        assert_eq!(
            named_component("kube-proxy-<POD_ID>"),
            Some(("kube-proxy", "<POD_ID>"))
        );
        assert_eq!(named_component("nginx-<abc>"), None, "no placeholder");
        assert_eq!(named_component("nginx-<>"), None);
        assert_eq!(
            named_component("9nginx-<SUFFIX>"),
            None,
            "a name opens with a letter"
        );
        assert_eq!(named_component("a.b-<SUFFIX>"), None);
        assert!(!component_names_differ("nginx-<SUFFIX>", "nginx-<HASH>"));
        assert!(
            !component_names_differ("nginx-<SUFFIX>", "redis-<HASH>"),
            "names before two kinds of placeholder are not compared"
        );
    }

    #[test]
    fn a_word_is_what_an_atom_holds_after_its_punctuation_and_key() {
        assert_eq!(atom_word(r#""cache""#), Some("cache"));
        assert_eq!(
            atom_word(r#"name="cache""#),
            Some("cache"),
            "a keyed word is a word"
        );
        assert_eq!(atom_word(r#"\"alpha\""#), Some("alpha"));
        assert_eq!(atom_word("mpm_prefork:notice"), Some("notice"));
        assert_eq!(atom_word(r#""kind":"Event""#), Some("Event"));
        assert_eq!(atom_word("msg='op=login"), Some("login"));
        assert_eq!(atom_word("**VERDICT:"), Some("VERDICT"));
        assert_eq!(atom_word("there..."), Some("there"));
        assert_eq!(atom_word("cart-sidecar"), Some("cart-sidecar"));
        assert_eq!(
            atom_word(r#""arguments":"5""#),
            None,
            "a quoted number is a value"
        );
        assert_eq!(
            atom_word("syscall=59"),
            None,
            "a number is a word of its line, not of its atom"
        );
        assert_eq!(atom_word("n1"), None, "a digit makes a value");
        assert_eq!(atom_word("ea879e28fb07e6b"), None);
        assert_eq!(atom_word(r#""/var/lib/x""#), None);
        assert_eq!(
            atom_word("<FQDN>"),
            None,
            "a host the detectors recognised is a placeholder"
        );
        assert_eq!(atom_word("/a"), None, "a path segment is a value");
        assert_eq!(atom_word("http://h:8080/x"), None);
        assert_eq!(atom_word("<PATH>"), None, "a placeholder is a value");
        assert_eq!(atom_word("-"), None);
        assert_eq!(atom_word(""), None);
        assert_eq!(atoms("[mpm_prefork:notice]"), ["mpm_prefork:notice"]);
        assert_eq!(
            atoms("<msg>"),
            ["msg"],
            "an angle-bracketed word is no placeholder"
        );
        assert_eq!(atoms("x<IP>:<PORT>,y"), ["x<IP>:<PORT>", "y"]);
        assert_eq!(
            atoms("pod=nginx-<SUFFIX>"),
            ["pod=nginx-<SUFFIX>"],
            "text glued to a placeholder is one value"
        );
        assert_eq!(atom_word("pod=nginx-<SUFFIX>"), None);
        assert_eq!(
            atoms(r#"{"kind":"Event","verb":"get"}"#),
            [r#""kind":"Event""#, r#""verb":"get""#]
        );
    }

    #[test]
    fn lines_that_differ_in_a_word_at_one_atom_say_other_words() {
        let same =
            |a: &str, b: &str| same_event_words(&make_line(a, vec![]), &make_line(b, vec![]));
        let differ =
            |a: &str, b: &str| event_words_differ(&make_line(a, vec![]), &make_line(b, vec![]));
        assert!(!same(
            r#"failed to start "db" on node "n1""#,
            r#"failed to start "cache" on node "n1""#
        ));
        assert!(
            same(
                r#"failed to start "db" on node "n1""#,
                r#"failed to start "db" on node "n2""#
            ),
            "n1 and n2 are values: they hold a digit"
        );
        assert!(differ("[core:notice] up", "[core:error] up"));
        assert!(differ(
            r#"{"kind":"Event","n":1}"#,
            r#"{"kind":"Audit","n":1}"#
        ));
        assert!(differ("audit op=login ok", "audit op=logout ok"));
        assert!(
            !differ(r#"start "db" now"#, r#"start soon "cache" now"#),
            "lines of other lengths are left to plain_word_diffs, which aligns them"
        );
        assert!(
            !differ("served 8 | done", "served | done"),
            "an inserted value does not set later words against their neighbours"
        );
        assert!(!differ(r#"start "db" now"#, r#"start "db" now"#));
        assert!(!differ(r#"start "db" now"#, "start db now"));
        assert!(!differ(
            r#"{"kind":"Event","n":1}"#,
            r#"{"kind":"Event","n":2}"#
        ));
    }

    #[test]
    fn the_join_and_the_word_families_read_one_word_test() {
        assert_eq!(
            plain_word_diffs(
                "Invalid user caja01 from <IP>",
                "Invalid user db2 from <IP>"
            ),
            Some(0),
            "a token with a digit is a value: it joins as it did before lessence-c1p4"
        );
        assert_eq!(
            plain_word_diffs("Adding group apps v1 now", "Adding group apps v1beta1 now"),
            Some(0)
        );
        assert_eq!(
            plain_word_diffs("Invalid user admin from <IP>", "Invalid user db2 from <IP>"),
            Some(1),
            "a word against a value is a difference"
        );
        let no_values = |_: &str| false;
        assert!(!token_words_differ("lxc0a1b2c:", "bond0:", &no_values));
        assert!(token_words_differ(
            "[core:notice]",
            "[core:error]",
            &no_values
        ));
        assert!(token_words_differ("Unknown[13]", "Unreachable", &no_values));
        assert!(
            !token_words_differ("ns=orchard", "ns=tundra", &|w| w == "orchard"
                || w == "tundra"),
            "a word the line names a value is a value"
        );
        assert_eq!(
            atom_word("org.infinispan.cluster"),
            Some("org.infinispan.cluster")
        );
        assert_eq!(
            atom_word("ace_reporter.reporter_fail():"),
            Some("ace_reporter.reporter_fail"),
            "a qualified name of letter parts is a word"
        );
        assert_eq!(
            atom_word("v1.Node"),
            None,
            "a part with a digit makes a value"
        );
        assert_eq!(atom_word("a..b"), None);
        assert!(
            component_names_differ("nginx-<SUFFIX>", "redis-<SUFFIX>"),
            "component names still split whatever the word test says"
        );
    }

    #[test]
    fn a_word_the_line_shows_as_a_recognised_value_is_a_value() {
        let line = |text: &str, ns: &str| {
            make_line(text, vec![Token::Name(format!("/namespaces/{ns}/limits"))])
        };
        let orchard = line(
            r#"{"uri":"/namespaces/<NAME>/limits","namespace":"orchard"}"#,
            "orchard",
        );
        let tundra = line(
            r#"{"uri":"/namespaces/<NAME>/limits","namespace":"tundra"}"#,
            "tundra",
        );
        assert!(shown_as_a_value(&orchard, "orchard"));
        assert!(!shown_as_a_value(&orchard, "tundra"));
        assert!(!shown_as_a_value(&orchard, "limits/x"));
        let mount = make_line(
            r#"Mount done for volume "cfg-dir" (Source: "host/opt/cfg-dir")"#,
            vec![Token::Path("host/opt/cfg-dir".into())],
        );
        assert!(
            !shown_as_a_value(&mount, "cfg-dir"),
            "a path that ends in the word says nothing about it: the volume stays a word"
        );
        assert!(
            !event_words_differ(&orchard, &tundra),
            "the namespace field holds what the route holds: a value"
        );
        assert!(event_words_differ(
            &make_line(r#"{"namespace":"orchard"}"#, vec![]),
            &make_line(r#"{"namespace":"tundra"}"#, vec![])
        ));
    }

    #[test]
    fn shared_ends_still_supply_words_to_the_middle_of_unequal_lines() {
        for (short, long, count) in [
            ("start end", "start end start end", 0),
            ("start 1 end", "start end start end", 0),
            ("start 1 end", "start end retry end", 1),
            ("start retry end", "start skip again end", 3),
            ("retry end", "skip again end", 3),
            ("start retry", "start skip again", 3),
        ] {
            let a = make_line(short, vec![]);
            let b = make_line(long, vec![]);
            for (x, y) in [(&a, &b), (&b, &a)] {
                assert_eq!(line_word_diffs(x, y), Some(count), "{short} vs {long}");
                assert_eq!(same_event_words(x, y), count == 0, "{short} vs {long}");
            }
        }
    }

    #[test]
    fn long_lines_count_plain_word_diffs_through_the_band() {
        let words: Vec<String> = (0..300).map(|i| format!("w{i}")).collect();
        let line = words.join(" ");
        let with = |extra: &[&str]| {
            let mut w: Vec<&str> = words.iter().map(String::as_str).collect();
            for (n, e) in extra.iter().enumerate() {
                w.insert(150 + n, e);
            }
            w.join(" ")
        };
        assert_eq!(plain_word_diffs(&line, &with(&["zone=k2/west"])), Some(0));
        assert_eq!(plain_word_diffs(&with(&["zone=k2/west"]), &line), Some(0));
        assert_eq!(plain_word_diffs(&line, &with(&["stalled"])), Some(1));
        let values: Vec<String> = (0..=ALIGN_BAND).map(|i| format!("t{i}=v/{i}")).collect();
        let values: Vec<&str> = values.iter().map(String::as_str).collect();
        assert_eq!(
            plain_word_diffs(&line, &with(&values[..ALIGN_BAND])),
            Some(0)
        );
        assert_eq!(plain_word_diffs(&line, &with(&values)), None);
        assert_eq!(plain_word_diffs(&with(&values), &line), None);
    }

    #[test]
    fn a_placeholder_is_an_upper_case_name_in_angle_brackets() {
        assert_eq!(placeholder_len(b"<IP>"), Some(4));
        assert_eq!(
            placeholder_len(b"<K8S_NAME>-x"),
            Some(10),
            "digits and _ inside"
        );
        assert_eq!(
            placeholder_len(b"<>"),
            None,
            "an empty name is no placeholder"
        );
        assert_eq!(
            placeholder_len(b"<msg>"),
            None,
            "lower case is a bracketed word"
        );
        assert_eq!(placeholder_len(b"<IP"), None);
        assert_eq!(
            atoms("a<IP>:<PORT>,b"),
            ["a<IP>:<PORT>", "b"],
            "a placeholder's closing bracket splits nothing"
        );
        assert_eq!(atoms("a<msg>b"), ["a", "msg", "b"]);
    }

    #[test]
    fn keys_and_values_are_read_left_to_right_and_a_double_colon_is_no_key() {
        assert_eq!(key_and_value("a::b::c"), ("", "a::b::c"));
        assert_eq!(key_and_value("msg='op=login"), ("msg='op", "login"));
        assert_eq!(key_and_value("k=v"), ("k", "v"));
        assert_eq!(
            key_and_value("9k=v"),
            ("", "9k=v"),
            "a key opens with a letter"
        );
        assert!(key_like("_k"));
        assert!(key_like("x.io/decision"));
        assert!(!key_like("9k"));
        assert!(!key_like(""));
        assert!(!key_like("a b"));
        assert_eq!(
            atom_word("x=y/z:allow"),
            Some("allow"),
            "a slash in the keys is no path in the value"
        );
        assert_eq!(atom_key("count=1"), Some("count"));
        assert_eq!(atom_key(r#""count"=1"#), Some("count"));
        assert_eq!(atom_key("k1=v"), None, "a key with a digit is no word");
        assert_eq!(
            atom_key("x.io/decision:allow"),
            None,
            "a key with a slash is no word"
        );
        assert_eq!(atom_key("plain"), None, "no key at all");
        assert!(keys_differ("count=1", "topaz=1"));
        assert!(!keys_differ("count=1", "count=2"));
        assert!(
            token_words_differ("count=1", "topaz=1", &|_| false),
            "one value under two keys says other words"
        );
        assert!(
            token_words_differ("[count=1]", "[topaz=1]", &|_| false),
            "the same inside brackets"
        );
        assert!(
            !token_words_differ("ready", "ready,1", &|_| false),
            "a word beside a value is the same word: atoms are read apart"
        );
        assert!(
            token_words_differ("a,b", "a,c", &|_| false),
            "two atoms each: the second atom holds another word"
        );
    }

    #[test]
    fn a_word_either_line_shows_as_a_value_is_a_value_for_both() {
        let orchard = make_line("ns=orchard ok", vec![Token::Name("orchard".into())]);
        let tundra = make_line("ns=tundra ok", vec![Token::Name("tundra".into())]);
        assert_eq!(line_word_diffs(&orchard, &tundra), Some(0));
    }

    #[test]
    fn a_value_of_only_sign_marks_is_a_word() {
        assert_eq!(atom_word(r#""msg":"-"#), Some("-"));
        assert_eq!(atom_word(r#""msg":"+"#), Some("+"));
        assert_eq!(sign_mark("msg:-"), Some("-"));
        assert_eq!(sign_mark("k=+"), Some("+"));
        assert_eq!(sign_mark("k=-2"), None, "a sign before a digit is a number");
        assert_eq!(sign_mark("-"), None, "a bare mark has no key");
        assert_eq!(sign_mark("9=-"), None, "a key opens with a letter");
        assert!(event_words_differ(
            &make_line(r#"{"msg":"-      f:quota: {}"}"#, vec![]),
            &make_line(r#"{"msg":"+      f:quota: {}"}"#, vec![])
        ));
    }

    #[test]
    fn a_line_with_one_more_trailing_mark_is_another_message() {
        assert!(ends_in_another_mark("a b", "a b ---"));
        assert!(ends_in_another_mark("a b ---", "a b"), "either order");
        assert!(!ends_in_another_mark("a b", "a b c"), "a word is no mark");
        assert!(
            !ends_in_another_mark("a b", "a b -- --"),
            "one more token only"
        );
        assert!(
            !ends_in_another_mark("a x", "a y ---"),
            "the rest must match"
        );
        assert!(!ends_in_another_mark("a b -- --", "a b"));
        assert!(!ends_in_another_mark("a b c", "a b"));
        assert!(!ends_in_another_mark("a b", "a b"));
    }

    #[test]
    fn a_name_against_a_placeholder_is_two_names() {
        assert!(name_against_placeholder("serial8250:", "<FQDN>:"));
        assert!(name_against_placeholder("<FQDN>:", "serial8250:"));
        assert!(
            !name_against_placeholder("caja01", "cf1c22"),
            "two literal names"
        );
        assert!(
            !name_against_placeholder("9f0600", "<HASH>"),
            "a number against a placeholder"
        );
        assert!(
            !name_against_placeholder("serial-8250", "<FQDN>"),
            "punctuation: no plain name"
        );
        assert!(!name_against_placeholder("<IP>", "<FQDN>"));
    }

    #[test]
    fn a_qualified_name_may_hold_digits_inside_its_parts() {
        assert!(plain_letter_word("io.k8s.pod.namespace"));
        assert!(plain_letter_word("k8s.app"));
        assert!(plain_letter_word("Gitlab::Mem2ory::Watchdog"));
        assert!(
            !plain_letter_word("img.v2"),
            "a part closing with a digit is a version"
        );
        assert!(!plain_letter_word("br0.IPv6"));
        assert!(!plain_letter_word("v1.2.3"), "a part opening with a digit");
        assert!(!plain_letter_word("10.0.0.1"));
        assert!(!plain_letter_word("x.y"), "one-character parts");
        assert!(!plain_letter_word("io.k8s!.pod"));
        assert!(!plain_letter_word("k8s"), "a plain word holds no digit");
        assert!(slashed_letter_word("k8s/app"));
        assert!(
            !slashed_letter_word("app/9k"),
            "a part opening with a digit"
        );
        assert!(
            !slashed_letter_word("app/serving-cert"),
            "a part with a dash"
        );
        assert!(
            !slashed_letter_word("app/v2"),
            "a part closing with a digit"
        );
        assert!(slashed_letter_word("kubernetes.io/secret"), "a plugin path");
        assert!(
            slashed_letter_word("apps.kubernetes.io/pod-index"),
            "a label key"
        );
        assert!(
            !slashed_letter_word("apps.kubernetes.io/pod9"),
            "a label key closing with a digit"
        );
        assert!(
            !slashed_letter_word("io/pod-index"),
            "dashes need a dotted part"
        );
        assert!(!slashed_letter_word("text"), "no slash");
    }

    #[test]
    fn slashed_and_escaped_names_are_words() {
        assert_eq!(atom_word("text/rodata"), Some("text/rodata"));
        assert_eq!(atom_word("(rodata/data"), Some("rodata/data"));
        assert_eq!(atom_word("/var/run"), None, "a path is a value");
        assert_eq!(atom_word("a/1b"), None, "a part with a digit");
        assert_eq!(
            atom_word("system/serving-cert"),
            None,
            "a resource name is a value"
        );
        assert!(slashed_letter_word("text/rodata"));
        assert!(!slashed_letter_word("text"), "no slash");
        assert!(!slashed_letter_word("text/"));
        assert_eq!(
            atom_word(r":io\\.kubernetes\\.pod"),
            Some(r"io\\.kubernetes\\.pod"),
            "escaped dots read as dots"
        );
        assert_eq!(
            atom_word(r"io\\.k8s"),
            Some(r"io\\.k8s"),
            "a digit inside a part"
        );
        assert_eq!(atom_word(r"io\\.v2"), None, "a part closing with a digit");
    }

    #[test]
    fn a_keyed_value_is_read_after_its_key() {
        assert_eq!(atom_word("k=ready"), Some("ready"));
        assert_eq!(atom_word("k:ready"), Some("ready"));
        assert_eq!(atom_word("_k=ready"), Some("ready"));
        assert_eq!(atom_word(r#""k":ready"#), Some("ready"));
        assert_eq!(atom_word("ready"), Some("ready"));
        assert_eq!(atom_word("k=v1"), None, "a digit makes a value");
        assert_eq!(atom_word("k=/var/run"), None, "a path is a value");
        assert_eq!(
            atom_word("p.q"),
            None,
            "one-letter parts make no qualified name"
        );
    }

    #[test]
    fn status_classes_are_event_words() {
        for value in [
            "osd.1", "osd.4", "worker-3", "node2", "eth0", "4xlarge", "0xx", "6xx", "12xx", "2xy",
            "/2xx",
        ] {
            assert_eq!(atom_word(value), None, "{value}");
        }
        assert_eq!(atom_word("DownstreamStatus=2xx"), Some("2xx"));
        assert_eq!(atom_word("2XX"), Some("2XX"));
        assert_eq!(atom_word("status:5xx"), Some("5xx"));
        assert_eq!(atom_word(r#"code="5xx""#), Some("5xx"));
    }

    #[test]
    fn a_word_that_opens_with_a_digit_or_has_no_letter_is_a_value() {
        assert_eq!(plain_word_diffs("took 4min now", "took 3s now"), Some(0));
        assert_eq!(
            plain_word_diffs("rate 96 now", "rate <NUMBER> now"),
            Some(0)
        );
        assert_eq!(
            plain_word_diffs("load % now", "load <NUMBER> now"),
            Some(0),
            "a mark against a value is a value"
        );
        assert_eq!(
            plain_word_diffs("Server Busy now", "Server Reject now"),
            Some(1)
        );
    }

    #[test]
    fn the_method_of_a_quoted_request_is_a_word() {
        assert_eq!(
            plain_word_diffs(r#"x "GET /a HTTP/1.1" 200"#, r#"x "POST /a HTTP/1.1" 200"#),
            Some(1),
            "GET and POST are two requests: the count across the log decides (lessence-c1p4)"
        );
        assert_eq!(
            plain_word_diffs(r#"x "GET /a HTTP/1.1" 200"#, r#"x "GET /b HTTP/1.1" 200"#),
            Some(0),
            "the target is a value"
        );
    }

    #[test]
    fn plain_word_diffs_count_sentence_words_not_values() {
        assert_eq!(plain_word_diffs("user alice", "user bob"), Some(1));
        assert_eq!(plain_word_diffs("user alice", "user 10.0.0.1"), Some(1));
        assert_eq!(plain_word_diffs("peer 10.0.0.1", "peer 10.0.0.2"), Some(0));
        assert_eq!(plain_word_diffs("p q", "p q x.y"), Some(0));
        assert_eq!(plain_word_diffs("p q", "p q q"), Some(0));
        assert_eq!(plain_word_diffs("p q", "p q r"), Some(1));
        assert_eq!(plain_word_diffs(r#"m="a b""#, r#"m="a b c""#), Some(1));
        assert_eq!(plain_word_diffs(r#"m="a b c""#, r#"m="a b""#), Some(1));
        assert_eq!(plain_word_diffs(r#"m="a b""#, r#"m="a c""#), Some(1));
        assert_eq!(
            plain_word_diffs("Fork CoW for RDB", "Fork CoW for AOF rewrite"),
            Some(3)
        );
    }

    #[test]
    fn several_new_words_in_one_added_unit_count_once() {
        let with_note = r#"x "first second third" y"#;
        assert_eq!(plain_word_diffs("x y", with_note), Some(1));
        assert_eq!(plain_word_diffs(with_note, "x y"), Some(1));
    }

    #[test]
    fn a_repeated_word_inside_another_unit_counts_only_as_a_whole_word() {
        let quoted = r#"a "go ready now" b"#;
        assert_eq!(
            plain_word_diffs(quoted, r#"a "go ready now" b ready"#),
            Some(0)
        );
        assert_eq!(
            plain_word_diffs(quoted, r#"a "go ready now" b read"#),
            Some(1)
        );
    }

    #[test]
    fn a_repeated_left_unit_is_not_a_plain_word_diff() {
        assert_eq!(plain_word_diffs("p q q", "p q"), Some(0));
        assert_eq!(plain_word_diffs("p q x.y", "p q"), Some(0));
    }

    #[test]
    fn quoted_words_are_compared_only_between_lines_with_as_many_placeholders() {
        let one = ingested(r#"mount done plugin "kubernetes.io/host-path" ok"#);
        let two =
            ingested(r#"mount done plugin "kubernetes.io/host-path" ok "kubernetes.io/host-path""#);
        let other = ingested(r#"mount done plugin "kubernetes.io/empty-dir" ok"#);
        assert_eq!(placeholder_words(&one).map(|w| w.len()), Some(1));
        assert_eq!(placeholder_words(&two).map(|w| w.len()), Some(2));
        assert!(!quoted_words_differ(&one, &two));
        let shifted =
            ingested(r#"mount done plugin "kubernetes.io/empty-dir" ok "kubernetes.io/host-path""#);
        assert!(
            !quoted_words_differ(&one, &shifted),
            "placeholders that do not pair one to one are not compared"
        );
        assert!(quoted_words_differ(&one, &other));
    }

    #[test]
    fn placeholder_words_pair_each_placeholder_with_its_own_quoted_text() {
        let host = Some(r#""kubernetes.io/host-path""#);
        let kept_before = ingested(
            r#"mount "1b2c3d4e-0000-4a5b-8c9d-111111111111" by "kubernetes.io/host-path" size "9f3a77c1x" from "2c3d4e5f-0000-4a5b-8c9d-222222222222""#,
        );
        assert_eq!(placeholder_words(&kept_before), Some(vec![host]));
        let kept_after =
            ingested(r#"by "kubernetes.io/host-path" from "2c3d4e5f-0000-4a5b-8c9d-222222222222""#);
        assert_eq!(placeholder_words(&kept_after), Some(vec![host]));
        let shown_elsewhere = ingested(
            r#"teardown (OuterVolumeSpecName: "scratch-vol") InnerVolumeSpecName "scratch-vol". PluginName "kubernetes.io/host-path""#,
        );
        assert_eq!(placeholder_words(&shown_elsewhere), Some(vec![None, host]));
    }

    #[test]
    fn comparisons_index_the_restored_word_and_the_words_after_it() {
        let mut quoted = make_line(
            "open <QUOTED_STRING> now",
            vec![Token::QuotedString("cache".into())],
        );
        let literal = make_line("open cache now", vec![]);
        let later = make_line("open cache later", vec![]);
        assert_eq!(quoted_words_shown(&quoted), "open cache now");
        assert_eq!(line_word_diffs(&quoted, &literal), Some(0));
        assert_eq!(line_word_diffs(&later, &quoted), Some(1));
        quoted.discard_comparison_caches();
        assert!(same_event_words(&literal, &quoted));
        assert!(!same_event_words(&quoted, &later));
    }

    #[test]
    fn two_quoted_plugin_names_are_two_event_words() {
        let host = ingested(r#"teardown done PluginName "kubernetes.io/host-path", gid """#);
        let empty = ingested(r#"teardown done PluginName "kubernetes.io/empty-dir", gid """#);
        assert_eq!(
            quoted_words_shown(&host),
            r#"teardown done PluginName "kubernetes.io/host-path", gid """#
        );
        assert!(!same_event_words(&host, &empty));
    }

    #[test]
    fn a_key_in_front_of_a_placeholder_is_a_word() {
        assert_eq!(key_before_a_placeholder("\"JTI=<UUID>\""), Some("JTI"));
        assert_eq!(key_before_a_placeholder("\"unix:<PATH>\""), Some("unix"));
        assert_eq!(
            key_before_a_placeholder("\"url\":\"grpc:<IP>//x"),
            Some("grpc")
        );
        assert_eq!(
            key_before_a_placeholder("time=\"<TIMESTAMP>\""),
            Some("time")
        );
        assert_eq!(
            key_before_a_placeholder("embed-<HASH>"),
            None,
            "glued, no key"
        );
        assert_eq!(key_before_a_placeholder("<IP>:<PORT>"), None);
        assert_eq!(
            key_before_a_placeholder("v1:<NUMBER>"),
            None,
            "a key with a digit is no word"
        );
        assert_eq!(key_before_a_placeholder("plain"), None);
        assert!(keys_differ("\"JTI=<UUID>\"", "\"SIMAP=<UUID>\""));
        assert_eq!(
            key_before_a_placeholder("a3=\"TERM=xterm-<SUFFIX>\""),
            Some("TERM"),
            "the key of a value that only holds a placeholder further on"
        );
        assert!(keys_differ(
            "a3=\"TERM=xterm-<SUFFIX>\"",
            "a3=\"MUTOK=xterm-<SUFFIX>\""
        ));
        assert!(!keys_differ("\"JTI=<UUID>\"", "\"JTI=<UUID>\""));
        assert!(
            !keys_differ(
                "\"name\":<QUOTED_STRING>",
                "\"name\":\"system:aggregate-to-orbit\""
            ),
            "a placeholder against a literal value is left to the word test"
        );
        assert!(keys_differ("\"worker\"=1", "\"topaz\"=1"));
    }

    #[test]
    fn a_word_glued_to_a_value_is_its_own_event() {
        for glue in [':', '/', '*', '~', '%', '`'] {
            let renew = ingested(&format!("lease 10.1.2.3{glue}renew granted"));
            let taluse = ingested(&format!("lease 10.4.5.6{glue}taluse granted"));
            let again = ingested(&format!("lease 10.7.8.9{glue}renew granted"));
            assert!(
                !same_event_words(&renew, &taluse),
                "renew against taluse after {glue}"
            );
            assert!(
                same_event_words(&renew, &again),
                "the same word after {glue} is one event"
            );
        }
        let port = ingested("lease 10.1.2.3:8080 granted");
        let other = ingested("lease 10.4.5.6:9090 granted");
        assert!(same_event_words(&port, &other), "ports are values");
        let one = ingested("mount /var/lib/7f3c2a10-1111-4222-8333-944455556666/volumes ok");
        let two = ingested("mount /var/lib/9a8b7c6d-1111-4222-8333-944455556666/plugins ok");
        assert!(same_event_words(&one, &two), "paths are values");
    }
}
