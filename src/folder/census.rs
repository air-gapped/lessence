//! The slot census (docs/decisions/lessence-c1p4.md, decisions 2, 4 and 5):
//! founders one word apart share a slot, and a slot that holds
//! `MAX_EVENT_WORDS` or fewer different words across the log keeps one
//! line per word; more fold into one line. The cutoff is decided here
//! (`holds_many_words`), and so is who can host a family (`Family::hosts`). The
//! folder brings the founders and the join test, and applies the answer.

use std::collections::HashSet;

use super::words::{EventWord, EventWords, key_and_value, line_word_diffs};
use super::{FNV_OFFSET, fnv1a, fnv1a_fold};
use crate::patterns::{LogLine, Token};

/// The most different words one slot may hold across the log and still
/// split into one line per word (docs/decisions/lessence-c1p4.md): a few
/// recurring words name different events, many name values of one event.
/// Dev knob: the hidden `LESSENCE_DEV_EVENT_WORDS` overrides it, read once,
/// so a cutoff sweep needs no rebuild.
pub(crate) const MAX_EVENT_WORDS: usize = 6;

fn max_event_words() -> usize {
    static CUTOFF: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CUTOFF.get_or_init(|| {
        std::env::var("LESSENCE_DEV_EVENT_WORDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(MAX_EVENT_WORDS)
    })
}

/// The cutoff, in one place: whether a slot of `words` different words
/// folds.
fn holds_many_words(words: usize) -> bool {
    words > max_event_words()
}

const MAX_PLAIN_WORD_DIFFS: usize = 1;

/// Whether two founders are at most one plain word apart, the allowance a
/// guest's founder must keep to the host's to join its family.
pub(super) fn within_plain_word_allowance(a: &LogLine, b: &LogLine) -> bool {
    line_word_diffs(a, b).is_some_and(|diffs| diffs <= MAX_PLAIN_WORD_DIFFS)
}

/// The values a line holds beside its words. The time, the host and the
/// process number are left to the caller: they are the header's until the
/// message has begun.
fn message_values(line: &LogLine) -> impl Iterator<Item = &Token> {
    line.tokens.iter().filter(|token| {
        !matches!(
            token,
            Token::Timestamp(_) | Token::SyslogHost(_) | Token::Pid(_)
        )
    })
}

/// One name may vary if two plain words still identify the message. It is
/// the only thing that varies: with a second value the line says which
/// value belongs to which name, and a fold would lose that.
pub(super) fn shared_message(a: &LogLine, b: &LogLine) -> bool {
    if !message_values(a).eq(message_values(b)) {
        return false;
    }
    let mut left = a.normalized().split_ascii_whitespace();
    let mut right = b.normalized().split_ascii_whitespace();
    let mut fixed = 0;
    let mut changed = false;
    loop {
        let (x, y) = match (left.next(), right.next()) {
            (Some(x), Some(y)) => (x, y),
            (None, None) => return changed && fixed >= 2,
            _ => return false,
        };
        let field = |w: &str| w.contains(['=', '"']);
        let shared_port = super::words::shared_port(x, y).is_some();
        if !shared_port && (field(x) || field(y)) {
            return false;
        }
        if x == y {
            let replaced = ["<TIMESTAMP>", "<HOST>", "<PID>"];
            let in_message = changed || fixed > 0;
            if in_message && !x.ends_with(':') && replaced.iter().any(|r| x.contains(r)) {
                return false;
            }
            let word = x.trim_end_matches(['.', ':']);
            let level = crate::briefing::word_to_level(word.as_bytes()).is_some();
            if level || (!changed && x.ends_with(':')) {
                fixed = 0;
            } else if !word.is_empty() && word.chars().all(char::is_alphabetic) {
                fixed += 1;
            }
        } else {
            let label = x.ends_with(':') && y.ends_with(':');
            let setting = label && left.clone().take(2).count() < 2;
            let action = fixed == 0 && !label;
            if changed || setting || action {
                return false;
            }
            if shared_port {
                fixed += 1;
            }
            changed = true;
        }
    }
}

/// (the slot, the word, the founder).
type Seat = (u64, u64, u32);

/// The seats of every founder, sorted so a slot's seats sit together.
pub(super) struct Census {
    seats: Vec<Seat>,
}

impl Census {
    /// The census of `founders`, in founding order; `None` for a founder
    /// that takes no part (a refugee). One seat per event word of each
    /// founder, sorted: O(W log W) in the words of the founders.
    pub(super) fn of<'a>(founders: impl IntoIterator<Item = Option<&'a LogLine>>) -> Self {
        let mut seats: Vec<Seat> = Vec::new();
        for (i, founder) in founders.into_iter().enumerate() {
            if let Some(line) = founder {
                word_seats(line, i as u32, &mut seats);
            }
        }
        seats.sort_unstable();
        Self { seats }
    }

    /// Every slot of the census.
    pub(super) fn slots(&self) -> impl Iterator<Item = Slot<'_>> {
        self.seats.chunk_by(|a, b| a.0 == b.0).map(Slot)
    }

    /// The families whose slot holds more words than the cutoff, in order of
    /// their earliest founder. Whether a family folds is decided again on
    /// the words of the founders that join (`Family::fold`): those are a
    /// subset of the slot's words, so a slot under the cutoff here can never
    /// fold there, and this count only spares the join tests.
    pub(super) fn families(&self) -> Vec<Family> {
        let mut families: Vec<Family> = self
            .slots()
            .filter(|slot| holds_many_words(slot.words()))
            .map(Slot::family)
            .collect();
        families.sort_unstable();
        families
    }
}

/// The founders that hold one word each at one place, alike elsewhere.
#[derive(Clone, Copy)]
pub(super) struct Slot<'a>(&'a [Seat]);

impl Slot<'_> {
    /// How many different words the slot holds; a value is no word.
    pub(super) fn words(self) -> usize {
        self.0
            .chunk_by(|a, b| a.1 == b.1)
            .filter(|word| word[0].1 != A_VALUE_SEAT)
            .count()
    }

    /// The founders one slot apart here, each once, in founding order.
    #[cfg(test)]
    pub(super) fn founders(self) -> Vec<usize> {
        self.family().0.iter().map(|m| m.0).collect()
    }

    fn family(self) -> Family {
        let mut members: Vec<(usize, u64)> = self.0.iter().map(|s| (s.2 as usize, s.1)).collect();
        members.sort_unstable();
        members.dedup_by_key(|member| member.0);
        Family(members)
    }
}

/// A slot's founders, each with its word, in founding order.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Family(Vec<(usize, u64)>);

impl Family {
    /// Each attempt scans the family. To keep the search linear we try
    /// seven seated founders in order and miss any viable host after them.
    /// The first success ends the search, so a second cluster of long
    /// names in this family stays unfolded.
    pub(super) fn hosts(
        &self,
        seated: impl Fn(usize) -> bool,
    ) -> impl Iterator<Item = (usize, u64)> {
        const MAX_HOST_ATTEMPTS: usize = 7;
        self.0
            .iter()
            .copied()
            .filter(move |m| seated(m.0))
            .take(MAX_HOST_ATTEMPTS)
    }

    /// The guests that fold into `host`, or None when the words of the
    /// founders that join (`joins`, asked in founding order of every member
    /// `open` lets in) are not more than the cutoff. Only those words count:
    /// a word whose line cannot join is no word of the slot that folds.
    /// `keep` receives the founders proving the cutoff for this attempt.
    pub(super) fn fold(
        &self,
        (host, host_word): (usize, u64),
        open: impl Fn(usize) -> bool,
        mut joins: impl FnMut(usize) -> bool,
        mut keep: impl FnMut(usize),
    ) -> Option<Vec<usize>> {
        let mut taken: Vec<usize> = Vec::new();
        let mut words: HashSet<u64> = HashSet::new();
        let mut count = |at, word| {
            if word != A_VALUE_SEAT && !holds_many_words(words.len()) && words.insert(word) {
                keep(at);
            }
        };
        count(host, host_word);
        for &(at, word) in &self.0 {
            if at == host || !open(at) {
                continue;
            }
            if joins(at) {
                taken.push(at);
                count(at, word);
            }
        }
        holds_many_words(words.len()).then_some(taken)
    }
}

/// What an atom of a founder must equal for two founders to be one word
/// apart: a word itself, a value any value, a mark itself.
fn atom_skeleton(word: &EventWord) -> u64 {
    const A_VALUE: u64 = 0;
    const A_NAME_VALUE: u64 = 1;
    match *word {
        EventWord::Word(word) => fnv1a(word.as_bytes()),
        EventWord::Value(atom) => {
            let (_, value) = key_and_value(atom);
            let a_name = !atom.contains('<')
                && value
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic());
            if a_name { A_NAME_VALUE } else { A_VALUE }
        }
        EventWord::Mark(atom) => fnv1a(atom.as_bytes()),
    }
}

/// The word of a value seat: a family's members that hold a value where
/// the others hold words. It is no word of the count.
pub(super) const A_VALUE_SEAT: u64 = 0;

/// One seat per distinct word of `line`: (the line with every atom that
/// holds the word masked, the word, the group). A slot is every place a
/// line shows its word (`"name":"orbit"` and `\"orbit\" not found`), so
/// founders that share the first differ in that slot only, and the seats
/// of a family count its distinct words; a word in several atoms also takes
/// a seat at each (`invalid user user`). A whitespace word that is one
/// value (`caja01`, `PF_INET6`) takes a value seat at its place, counted
/// as a word when it is a name (`value_word`), so once the words of that
/// slot fold, the founders holding a value there fold with them. The masked line is a sum over the atoms, so masking costs
/// only the atoms masked: O(atoms).
pub(super) fn word_seats(line: &LogLine, group: u32, seats: &mut Vec<(u64, u64, u32)>) {
    const ODD: u64 = 0x9e37_79b9_7f4a_7c15;
    const MASKED: u64 = 0x5bd1_e995_c3a5_c85c;
    let mut atom_count = 0usize;
    let mut whole: u64 = 0;
    let mut weight: u64 = 1;
    let mut masks: ahash::AHashMap<&str, (u64, usize)> = ahash::AHashMap::new();
    let mut singles: Vec<(&str, u64)> = Vec::new();
    let mut values: Vec<(u64, u64)> = Vec::new();
    for spot in EventWords::of(line).spots() {
        let words = spot.words();
        let lone_value = words.len() == 1;
        for word in words {
            let skeleton = atom_skeleton(&word);
            whole = whole.wrapping_add(skeleton.wrapping_mul(weight));
            let delta = MASKED.wrapping_sub(skeleton).wrapping_mul(weight);
            match word {
                EventWord::Word(word) => {
                    let at = masks.entry(word).or_insert((0, 0));
                    *at = (at.0.wrapping_add(delta), at.1 + 1);
                    singles.push((word, delta));
                }
                EventWord::Value(atom) if lone_value => {
                    values.push((delta, value_word(atom, skeleton)));
                }
                EventWord::Value(_) | EventWord::Mark(_) => {}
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
    let mut words: Vec<(&str, (u64, usize))> = masks.iter().map(|(&w, &m)| (w, m)).collect();
    words.sort_unstable();
    for (word, (delta, _)) in words {
        seats.push((seat(delta), fnv1a(word.as_bytes()), group));
    }
    for &(word, delta) in &singles {
        if masks[word].1 > 1 {
            seats.push((seat(delta), fnv1a(word.as_bytes()), group));
        }
    }
    for (delta, word) in values {
        seats.push((seat(delta), word, group));
    }
}

/// The word a lone value counts as in its slot: a name (`probe1`) by its
/// letters, so numbered copies of one name count once (decision 5); any
/// other value, none.
fn value_word(atom: &str, skeleton: u64) -> u64 {
    if skeleton == A_VALUE_SEAT {
        return A_VALUE_SEAT;
    }
    let (_, value) = key_and_value(atom);
    let mut key = FNV_OFFSET;
    fnv1a_fold(&mut key, b"\0name ");
    for b in value.bytes().filter(|b| !b.is_ascii_digit()) {
        fnv1a_fold(&mut key, &[b]);
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folder::PatternFolder;

    fn make_line(normalized: &str, tokens: Vec<crate::patterns::Token>) -> LogLine {
        LogLine::new(normalized.to_string(), normalized.to_string(), tokens, 0)
    }

    #[test]
    fn a_short_message_requires_exactly_one_changed_name_on_both_sides() {
        let line = |s| make_line(s, vec![]);
        let base = line("a b c d");
        for other in ["a b c d", "a b x", "a b x y", "a b id=x d"] {
            assert!(!shared_message(&base, &line(other)));
            assert!(!shared_message(&line(other), &base));
        }
    }

    /// The founders the folder makes of `lines` on arrival.
    fn founders(lines: &[String]) -> Vec<LogLine> {
        let mut f = PatternFolder::new(crate::config::Config {
            thread_count: Some(1),
            min_collapse: 3,
            ..crate::config::Config::default()
        });
        for l in lines {
            f.process_line(l).unwrap();
        }
        f.buffer.iter().map(|g| g.first().clone()).collect()
    }

    /// The events left once every family the census folds is folded, with
    /// every founder joining: the census's own decision, no join test.
    fn events(census: &Census, founders: usize) -> usize {
        let mut seated = vec![true; founders];
        for family in census.families() {
            let Some(host) = family.hosts(|at| seated[at]).next() else {
                continue;
            };
            if let Some(taken) = family.fold(host, |at| seated[at], |_| true, |_| {}) {
                for at in taken {
                    seated[at] = false;
                }
            }
        }
        seated.iter().filter(|s| **s).count()
    }

    #[test]
    fn a_slot_splits_up_to_the_cutoff_words_and_folds_past_it() {
        const NAMES: [&str; 7] = [
            "marlo", "tessa", "quillon", "brannoc", "ysolde", "perrin", "wendell",
        ];
        assert_eq!(NAMES.len(), MAX_EVENT_WORDS + 1);
        let login = |names: &[&str]| -> Vec<String> {
            names
                .iter()
                .map(|name| format!("login refused for user {name} on console tty"))
                .collect()
        };
        let osd: Vec<String> = [
            "ceph-mon: osd.1 reported failed by osd.9",
            "ceph-mon: osd.4 reported failed by osd.9",
            "ceph-mon: osd.1 reported failed by osd.9",
        ]
        .map(String::from)
        .to_vec();
        struct Row {
            case: &'static str,
            lines: Vec<String>,
            founders_on_arrival: usize,
            widest_slot_words: usize,
            events_after_census: usize,
        }
        let row = |case, lines, founders_on_arrival, widest_slot_words, events_after_census| Row {
            case,
            lines,
            founders_on_arrival,
            widest_slot_words,
            events_after_census,
        };
        let table = [
            row("five words split", login(&NAMES[..5]), 5, 5, 5),
            row("six words split", login(&NAMES[..6]), 6, 6, 6),
            row("seven words fold", login(&NAMES), 7, 7, 1),
            row("osd.1 and osd.4 are one event", osd, 1, 1, 1),
        ];
        for Row {
            case,
            lines,
            founders_on_arrival: want_founders,
            widest_slot_words: want_words,
            events_after_census: want_events,
        } in table
        {
            let founders = founders(&lines);
            assert_eq!(founders.len(), want_founders, "{case}");
            let census = Census::of(founders.iter().map(Some));
            let widest = census.slots().map(Slot::words).max().unwrap_or(0);
            assert_eq!(widest, want_words, "{case}");
            if want_founders > 1 {
                let slot = census
                    .slots()
                    .find(|slot| slot.words() == widest)
                    .expect("the widest slot");
                assert_eq!(
                    slot.founders(),
                    (0..want_founders).collect::<Vec<_>>(),
                    "{case}: every founder is one slot apart from the others"
                );
            }
            assert_eq!(events(&census, founders.len()), want_events, "{case}");
        }
    }

    #[test]
    fn only_the_first_seven_distinct_words_prove_the_fold() {
        let family = Family(
            [A_VALUE_SEAT, 1, 1, 2, 3, 4, 5, 6, 7, 8]
                .into_iter()
                .enumerate()
                .collect(),
        );
        let mut kept = Vec::new();
        let taken = family.fold((0, A_VALUE_SEAT), |_| true, |_| true, |at| kept.push(at));
        assert_eq!(kept, [1, 3, 4, 5, 6, 7, 8]);
        assert_eq!(taken.unwrap().len(), 9);
    }

    #[test]
    fn the_earliest_founder_still_seated_hosts() {
        let family = Family(vec![(2, 7), (4, 8), (9, 9)]);
        assert_eq!(family.hosts(|_| true).next(), Some((2, 7)));
        assert_eq!(family.hosts(|at| at != 2).next(), Some((4, 8)));
        assert_eq!(family.hosts(|_| false).next(), None);
    }

    #[test]
    fn a_large_family_tries_only_the_first_seven_seated_hosts() {
        let family = Family((0..10_000).map(|at| (at, at as u64)).collect());
        let hosts = family.hosts(|at| at >= 100).map(|m| m.0);
        assert!(hosts.eq(100..107));
    }

    #[test]
    fn a_value_where_the_others_hold_words_takes_a_value_seat() {
        let seats_of = |text: &str| {
            let mut seats = Vec::new();
            word_seats(&make_line(text, vec![]), 0, &mut seats);
            seats
        };
        let word = seats_of("Invalid user admin from host");
        let value = seats_of("Invalid user db2 from host");
        let admin = word
            .iter()
            .find(|s| s.1 == fnv1a(b"admin"))
            .expect("a seat for the word")
            .0;
        assert!(
            value
                .iter()
                .any(|s| s.1 == value_word("db2", 1) && s.0 == admin),
            "the value sits in the word's slot: {value:?}"
        );
    }

    #[test]
    fn numbered_copies_of_a_name_count_once_and_a_repeated_word_shares_the_slot() {
        let seats_of = |text: &str| {
            let mut seats = Vec::new();
            word_seats(&make_line(text, vec![]), 0, &mut seats);
            seats
        };
        assert_eq!(value_word("probe1", 1), value_word("probe27", 1));
        assert_ne!(value_word("probe1", 1), fnv1a(b"probe"));
        assert_ne!(value_word("probe1", 1), value_word("relay1", 1));
        assert_eq!(value_word("9f0600", 0), A_VALUE_SEAT);
        let marlo = seats_of("from invalid user marlo port 22");
        let user = seats_of("from invalid user user port 22");
        let slot = marlo.iter().find(|s| s.1 == fnv1a(b"marlo")).unwrap().0;
        assert!(
            user.iter().any(|s| s.0 == slot && s.1 == fnv1a(b"user")),
            "the name user sits in the name's slot: {user:?}"
        );
    }

    #[test]
    fn only_a_value_alone_in_its_whitespace_word_takes_a_value_seat() {
        let value_seats = |text: &str| {
            let mut seats = Vec::new();
            word_seats(&make_line(text, vec![]), 0, &mut seats);
            seats.iter().filter(|s| s.1 == value_word("db2", 1)).count()
        };
        assert_eq!(value_seats("Invalid user db2 from host"), 1);
        assert_eq!(value_seats("Invalid user db2,admin from host"), 0);
    }

    #[test]
    fn founders_one_word_apart_share_a_seat_and_a_mark_or_another_word_breaks_it() {
        let seats_of = |text: &str| {
            let mut seats = Vec::new();
            word_seats(&make_line(text, vec![]), 0, &mut seats);
            seats
        };
        let seat = |seats: &[(u64, u64, u32)], word: &str| {
            seats
                .iter()
                .find(|s| s.1 == fnv1a(word.as_bytes()))
                .unwrap_or_else(|| panic!("no seat for {word}: {seats:?}"))
                .0
        };
        let marlo = seats_of("user marlo left - now");
        let tessa = seats_of("user tessa left - now");
        let other_mark = seats_of("user tessa left + now");
        let other_verb = seats_of("user tessa went - now");
        let tessa_ip = seats_of("user tessa left - <IP>");
        let marlo_ip = seats_of("user marlo left - <IP>");
        assert_eq!(
            marlo.len(),
            4,
            "user, the name, left and now are words; the mark is not: {marlo:?}"
        );
        assert_eq!(
            seat(&marlo, "marlo"),
            seat(&tessa, "tessa"),
            "one word apart at the name"
        );
        assert_ne!(
            seat(&marlo, "marlo"),
            seat(&other_mark, "tessa"),
            "a different mark is another line"
        );
        assert_ne!(
            seat(&marlo, "marlo"),
            seat(&other_verb, "tessa"),
            "a second different word is another line"
        );
        assert_eq!(
            seat(&tessa_ip, "tessa"),
            seat(&marlo_ip, "marlo"),
            "placeholders match any placeholder"
        );
        assert_ne!(
            seat(&marlo, "marlo"),
            seat(&marlo_ip, "marlo"),
            "a value does not match a word"
        );
        assert_ne!(
            seat(&marlo, "marlo"),
            seat(&tessa, "user"),
            "another word is another slot"
        );
        let longer = seats_of("user tessa left - now 10.0.0.9");
        assert_ne!(
            seat(&marlo, "marlo"),
            seat(&longer, "tessa"),
            "a line with one more value is another line"
        );
        assert_ne!(
            seat(&seats_of("user tessa left - now"), "tessa"),
            seat(&seats_of("user tessa left - now <IP>"), "tessa"),
            "a line with one more placeholder is another line"
        );

        let twice_marlo = seats_of(r#"user marlo left name="marlo""#);
        let twice_tessa = seats_of(r#"user tessa left name="tessa""#);
        let mixed = seats_of(r#"user tessa left name="marlo""#);
        assert_eq!(
            twice_marlo.len(),
            5,
            "a word in two atoms is one slot, and one more at each atom: {twice_marlo:?}"
        );
        assert_eq!(
            seat(&twice_marlo, "marlo"),
            seat(&twice_tessa, "tessa"),
            "the same name in two places is one slot"
        );
        assert_ne!(
            seat(&twice_marlo, "marlo"),
            seat(&mixed, "tessa"),
            "two names in two places are two words apart"
        );
    }

    #[test]
    fn a_value_seat_keeps_names_apart_from_numbers_and_placeholders() {
        let seats_of = |text: &str| {
            let mut seats = Vec::new();
            word_seats(&make_line(text, vec![]), 0, &mut seats);
            seats
        };
        let seat = |seats: &[(u64, u64, u32)], word: &str| {
            seats
                .iter()
                .find(|s| s.1 == fnv1a(word.as_bytes()))
                .unwrap()
                .0
        };
        assert_eq!(
            seat(&seats_of("user marlo left <HASH>"), "marlo"),
            seat(&seats_of("user tessa left 9f0600"), "tessa"),
            "a placeholder and a number are one kind of value"
        );
        assert_ne!(
            seat(&seats_of("user marlo left x9a"), "marlo"),
            seat(&seats_of("user tessa left 9f0"), "tessa"),
            "a letter-led name and a number are two kinds"
        );
    }
}
