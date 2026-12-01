//! The event words of a line, read once. A line is cut at whitespace into
//! spots, each spot into atoms (`atoms`, with its joints and glue), and each
//! atom is read as a word, a value or a mark. The arrival test
//! (`event_words_differ`) and the word families (`word_seats`) both read a
//! line through `EventWords`, so the two cannot disagree on what a word is.

use super::{
    atom_word, key_and_value, keys_differ, placeholder_len, quoted_words_shown, shown_as_a_value,
};
use crate::patterns::LogLine;

/// A line read into its event words: the text the word test reads
/// (`quoted_words_shown`) and the line that says which of its words are
/// values (`line_word`).
#[derive(Clone, Copy)]
pub(super) struct EventWords<'a> {
    line: &'a LogLine,
    text: &'a str,
}

impl<'a> EventWords<'a> {
    pub(super) fn of(line: &'a LogLine) -> Self {
        Self {
            line,
            text: quoted_words_shown(line),
        }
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
                None if atom.bytes().any(|b| b.is_ascii_alphanumeric()) => EventWord::Value(atom),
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
/// `line_word_diffs`, which aligns them: read by position, an inserted
/// value would set every later word against its neighbour.
pub(super) fn event_words_differ(a: &LogLine, b: &LogLine) -> bool {
    let (xs, ys) = (EventWords::of(a).spots(), EventWords::of(b).spots());
    xs.clone().count() == ys.clone().count() && xs.zip(ys).any(|(x, y)| x.says_other_words(y))
}

/// `atom_word` for an atom of `line`, unless the line shows that word as a
/// recognised value elsewhere.
pub(super) fn line_word<'a>(line: &LogLine, atom: &'a str) -> Option<&'a str> {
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
pub(super) fn atoms(w: &str) -> Vec<&str> {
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
pub(super) fn one_atom(w: &str) -> bool {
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
pub(super) fn named_number<'a>(text: &str, word: &'a str) -> Option<&'a str> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
            keyed_number("syscall=59a"),
            None,
            "a number glued to letters"
        );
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
    }
}
