//! The groups an arriving line could join, found without reading every
//! group. A line joins a group through `are_similar` or through the
//! group's slots (`joins_through_slots`); each way has a necessary
//! condition this index answers from a hash lookup, so every group left out
//! would have refused the line. The folder reads the candidates in founding
//! order, the order of its buffer, and the first that takes the line wins,
//! as when it read them all.

use super::{ArrivingUnits, PatternGroup, unit_spans};
use crate::patterns::LogLine;
use std::collections::BTreeSet;

/// Below this threshold `are_similar` may pass two lines on their lengths
/// alone, sharing no token, so the token index cannot rule a group out.
const LOWEST_INDEXED_THRESHOLD: u8 = 71;

/// Below this many groups every group is read: the scan costs less than
/// keeping the index.
pub(super) const GROUPS_BEFORE_INDEXING: usize = 512;

/// Past this many widened groups a line reads its units once to look
/// up the groups that could take it through their slots.
const WIDENED_READ_ONE_BY_ONE: usize = 16;

/// After an exact-hash miss both join paths require equal anchors.
/// Read up to this many groups of a nonzero anchor directly. One more
/// position marks the list as incomplete, so the token index takes over.
const MAX_ANCHOR_GROUPS: usize = 16;

#[derive(Debug, Default)]
pub(super) struct Candidates {
    by_anchor: ahash::AHashMap<u64, Vec<usize>>,
    by_token: ahash::AHashMap<(usize, u64), Vec<usize>>,
    founder_sizes: BTreeSet<usize>,
    tokenless: Vec<usize>,
    widened: BTreeSet<usize>,
    by_units_key: ahash::AHashMap<WidenedKey, Vec<usize>>,
    engaged: bool,
}

impl Candidates {
    /// Starts indexing once, from every group founded so far.
    pub(super) fn engage(&mut self, groups: &[PatternGroup]) {
        self.engaged = true;
        for group in groups {
            self.found(group.position, group.first());
            self.widened(group);
        }
    }

    pub(super) fn engaged(&self) -> bool {
        self.engaged
    }

    /// A group founded at `position` by `founder`.
    pub(super) fn found(&mut self, position: usize, founder: &LogLine) {
        if !self.engaged {
            return;
        }
        if founder.anchor != 0 {
            let positions = self.by_anchor.entry(founder.anchor).or_default();
            if positions.len() <= MAX_ANCHOR_GROUPS {
                positions.push(position);
                positions.sort_unstable();
            }
        }
        let tokens = founder.sim().sorted_hashes();
        if tokens.is_empty() {
            self.tokenless.push(position);
            return;
        }
        self.founder_sizes.insert(tokens.len());
        let mut last = None;
        for &token in tokens {
            if last != Some(token) {
                self.by_token
                    .entry((tokens.len(), token))
                    .or_default()
                    .push(position);
                last = Some(token);
            }
        }
    }

    pub(super) fn widened(&mut self, group: &PatternGroup) {
        if !self.engaged {
            return;
        }
        let Some(units) = group.template.widened_units() else {
            return;
        };
        self.widened.insert(group.position);
        for key in [
            WidenedKey::Exact(group.template.units_key()),
            WidenedKey::Count(units.len()),
        ] {
            self.by_units_key
                .entry(key)
                .or_default()
                .push(group.position);
        }
    }

    /// The founding positions of the groups `line` could join, in order,
    /// some perhaps gone; None when every group must be read.
    pub(super) fn for_line(
        &self,
        line: &LogLine,
        threshold: u8,
        widened_key: impl FnOnce() -> WidenedKey,
    ) -> Option<Vec<usize>> {
        if !self.engaged || !(LOWEST_INDEXED_THRESHOLD..=100).contains(&threshold) {
            return None;
        }
        if line.anchor != 0 {
            let Some(founders) = self.by_anchor.get(&line.anchor) else {
                return Some(Vec::new());
            };
            if founders.len() <= MAX_ANCHOR_GROUPS {
                return Some(founders.clone());
            }
        }
        let tokens = line.sim().sorted_hashes();
        if tokens.is_empty() {
            return None;
        }
        let mut positions = self.sharing_a_token(tokens, threshold);
        positions.extend_from_slice(&self.tokenless);
        match widened_key_if_many(self.widened.len(), widened_key) {
            Some(key) => {
                positions.extend(self.by_units_key.get(&key).into_iter().flatten());
            }
            None => positions.extend(&self.widened),
        }
        positions.sort_unstable();
        positions.dedup();
        Some(positions)
    }

    /// Every group whose founder holds one token of a set no line similar
    /// to `tokens` can miss entirely: per founder size, the rarest tokens,
    /// enough of them that missing them all leaves fewer shared tokens than
    /// the threshold needs.
    fn sharing_a_token(&self, tokens: &[u64], threshold: u8) -> Vec<usize> {
        let mut distinct: Vec<(u64, usize)> = Vec::with_capacity(tokens.len());
        for &token in tokens {
            match distinct.last_mut() {
                Some((last, count)) if *last == token => *count += 1,
                _ => distinct.push((token, 1)),
            }
        }
        let mut positions = Vec::new();
        let mut rarest = Vec::with_capacity(distinct.len());
        'sizes: for &size in &self.founder_sizes {
            let Some(mut may_miss) = most_tokens_missed(tokens.len(), size, threshold) else {
                continue;
            };
            rarest.clear();
            for &(token, count) in &distinct {
                if let Some(holders) = self.by_token.get(&(size, token)) {
                    rarest.push((holders, count));
                } else if count > may_miss {
                    continue 'sizes;
                } else {
                    may_miss -= count;
                }
            }
            rarest.sort_by_key(|(holders, _)| holders.len());
            for &(holders, count) in &rarest {
                if !positions.ends_with(holders) {
                    positions.extend_from_slice(holders);
                }
                if count > may_miss {
                    break;
                }
                may_miss -= count;
            }
        }
        positions
    }
}

/// Read each live group once in founding order. Search after the last
/// hit, even for a repeated position. Dense lists often hit nearby,
/// while positions left by absorbed groups can be missing altogether.
pub(super) fn live_indices(
    groups: &[PatternGroup],
    positions: Vec<usize>,
) -> impl Iterator<Item = usize> + '_ {
    let mut cursor = 0;
    positions.into_iter().filter_map(move |position| {
        let tail = &groups[cursor..];
        let offset = tail
            .iter()
            .take(4)
            .position(|group| group.position == position)
            .or_else(|| {
                tail.binary_search_by_key(&position, |group| group.position)
                    .ok()
            })?;
        let at = cursor + offset;
        cursor = at + 1;
        Some(at)
    })
}

/// A line without quotes must match every unit exactly. A quoted value
/// may vary, but `joins_through_slots` still needs the same unit count.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub(super) enum WidenedKey {
    Exact(u64),
    Count(usize),
}

impl ArrivingUnits {
    pub(super) fn widened_key(&mut self, line: &LogLine) -> WidenedKey {
        if let Some(key) = self.units_key_without_quotes(line) {
            return WidenedKey::Exact(key);
        }
        let units = self
            .spans
            .get_or_insert_with(|| unit_spans(line.normalized()));
        WidenedKey::Count(units.len())
    }
}

fn widened_key_if_many(
    widened: usize,
    widened_key: impl FnOnce() -> WidenedKey,
) -> Option<WidenedKey> {
    (widened > WIDENED_READ_ONE_BY_ONE).then(widened_key)
}

/// How many of its `tokens` a line may share with none of a founder of
/// `size` tokens and still pass `are_similar`, which needs
/// `200 * shared >= threshold * (tokens + size)`; None when no share passes.
pub(super) fn most_tokens_missed(tokens: usize, size: usize, threshold: u8) -> Option<usize> {
    let needed = (usize::from(threshold) * (tokens + size)).div_ceil(200);
    (needed <= tokens.min(size)).then(|| tokens - needed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folder::Template;

    fn word(i: usize) -> String {
        let mut s = String::from("q");
        let mut x = i;
        for _ in 0..4 {
            s.push(char::from(b'a' + (x % 26) as u8));
            x /= 26;
        }
        s
    }

    fn line_of(words: &[usize]) -> LogLine {
        let text: Vec<String> = words.iter().map(|&i| word(i)).collect();
        let text = text.join(" ");
        LogLine::new(text.clone(), text, vec![], 0)
    }

    fn widened(position: usize, text: &str) -> PatternGroup {
        let mut group = PatternGroup::new(line_of(&[21, 22, 23]), position);
        group.template = Template::widened(text.to_owned());
        group
    }

    fn engaged() -> Candidates {
        let mut candidates = Candidates::default();
        candidates.engage(&[]);
        candidates
    }

    #[test]
    fn the_index_answers_only_once_engaged_and_only_for_what_it_saw_since() {
        let a = line_of(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let b = line_of(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 10]);
        let mut candidates = Candidates::default();
        candidates.found(2, &a);
        candidates.widened(&widened(3, "one"));
        assert_eq!(candidates.for_line(&a, 83, || unreachable!()), None);
        candidates.engage(&[PatternGroup::new(b, 5)]);
        assert_eq!(
            candidates.for_line(&a, 83, || unreachable!()),
            Some(vec![5])
        );
    }

    #[test]
    fn a_line_reads_the_groups_sharing_its_rare_tokens_every_tokenless_and_widened_group() {
        let a = line_of(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let b = line_of(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 10]);
        let unrelated = line_of(&[20, 21, 22, 23, 24, 25, 26, 27, 28, 29]);
        let tokenless = LogLine::new(String::new(), String::new(), vec![], 0);
        let mut candidates = engaged();
        candidates.found(5, &b);
        candidates.found(2, &a);
        candidates.found(7, &unrelated);
        candidates.found(9, &tokenless);
        candidates.widened(&widened(11, "two"));
        assert_eq!(
            candidates.for_line(&a, 83, || unreachable!()),
            Some(vec![2, 5, 9, 11])
        );
        assert_eq!(candidates.for_line(&a, 70, || unreachable!()), None);
        assert_eq!(candidates.for_line(&tokenless, 83, || unreachable!()), None);
    }

    #[test]
    fn short_anchor_lists_cover_every_join_path_and_keep_founding_order() {
        let line = line_of(&[0, 1, 2]).anchored(7);
        let tokenless = line_of(&[]).anchored(7);
        let other = line_of(&[0, 1, 2]).anchored(9);
        let mut group = PatternGroup::new(line_of(&[3, 4, 5]).anchored(7), 3);
        group.template = Template::widened("read <VARIES>".to_owned());
        let mut candidates = Candidates::default();
        candidates.engage(&[PatternGroup::new(other, 2), group]);
        assert_eq!(
            candidates.for_line(&line, 83, || unreachable!()),
            Some(vec![3])
        );
        candidates.found(8, &line);
        candidates.found(5, &tokenless);
        assert_eq!(
            candidates.for_line(&line, 83, || unreachable!()),
            Some(vec![3, 5, 8])
        );
        let unseen = line_of(&[0, 1, 2]).anchored(11);
        assert_eq!(
            candidates.for_line(&unseen, 83, || unreachable!()),
            Some(vec![])
        );
    }

    #[test]
    fn a_long_anchor_list_falls_back_to_tokens_without_losing_late_groups() {
        let line = line_of(&[0, 1, 2]).anchored(7);
        let unrelated = line_of(&[3, 4, 5]).anchored(7);
        let mut candidates = engaged();
        for position in 0..MAX_ANCHOR_GROUPS {
            candidates.found(position, &unrelated);
        }
        assert_eq!(
            candidates.for_line(&line, 83, || unreachable!()),
            Some((0..MAX_ANCHOR_GROUPS).collect())
        );
        candidates.found(51, &line);
        assert_eq!(
            candidates.for_line(&line, 83, || unreachable!()),
            Some(vec![51])
        );
        candidates.found(57, &line);
        assert_eq!(
            candidates.for_line(&line, 83, || unreachable!()),
            Some(vec![51, 57])
        );
    }

    #[test]
    fn widened_groups_match_plain_lines_by_text_and_quoted_lines_by_unit_count() {
        let line = LogLine::new(String::new(), "read <VARIES>".into(), vec![], 0);
        let mut candidates = Candidates::default();
        let groups: Vec<_> = (20..=WIDENED_READ_ONE_BY_ONE + 21)
            .map(|position| {
                let text = match position {
                    30 => "read <VARIES>",
                    31 => "write <VARIES>",
                    _ => "closed",
                };
                widened(position, text)
            })
            .collect();
        candidates.engage(&groups);
        let mut arriving = ArrivingUnits::default();
        assert_eq!(
            candidates.for_line(&line, 83, || arriving.widened_key(&line)),
            Some(vec![30])
        );
        let quoted = LogLine::new(String::new(), r#"read "meal""#.to_string(), vec![], 0);
        let mut arriving = ArrivingUnits::default();
        assert_eq!(
            candidates.for_line(&quoted, 83, || arriving.widened_key(&quoted)),
            Some(vec![30, 31])
        );
        assert_eq!(
            candidates
                .for_line(&line, 83, || WidenedKey::Count(1))
                .map(|found| found.len()),
            Some(WIDENED_READ_ONE_BY_ONE)
        );
    }

    fn sharing(candidates: &Candidates, line: &LogLine) -> Vec<usize> {
        let mut found = candidates.sharing_a_token(line.sim().sorted_hashes(), 83);
        found.sort_unstable();
        found.dedup();
        found
    }

    #[test]
    fn groups_holding_the_same_rare_tokens_are_copied_once_before_sorting() {
        let line = line_of(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let mut candidates = engaged();
        candidates.found(5, &line);
        candidates.found(9, &line);
        assert_eq!(
            candidates.sharing_a_token(line.sim().sorted_hashes(), 83),
            vec![5, 9]
        );
    }

    #[test]
    fn dense_and_sparse_candidates_skip_repeats_and_absorbed_groups_in_order() {
        let groups: Vec<_> = (1..=16)
            .map(|i| PatternGroup::new(line_of(&[i]), i * 10))
            .collect();
        let positions = vec![3, 20, 20, 30, 45, 70, 135, 140, 140, 160, 160, 170];
        assert_eq!(
            live_indices(&groups, positions).collect::<Vec<_>>(),
            vec![1, 2, 6, 13, 15]
        );
    }

    #[test]
    fn the_rarest_tokens_are_read_until_missing_them_all_would_fail_the_threshold() {
        let mut candidates = engaged();
        candidates.found(4, &line_of(&[0, 40, 41, 42, 43, 44, 45, 46, 47, 48]));
        candidates.found(1, &line_of(&[1, 50, 51, 52, 53, 54, 55, 56, 57, 58]));
        candidates.found(6, &line_of(&[2, 3, 4, 5, 6, 7, 8, 9, 60, 61]));
        candidates.found(7, &line_of(&[2, 3, 4, 5, 6, 7, 8, 9, 70, 71]));
        let line = line_of(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(sharing(&candidates, &line), vec![1, 4]);
    }

    #[test]
    fn missing_tokens_use_up_the_allowance_before_the_rarest_hit() {
        let mut candidates = engaged();
        candidates.found(3, &line_of(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]));
        candidates.found(8, &line_of(&[2, 3, 4, 5, 6, 7, 8, 9, 11, 12]));
        let one = line_of(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let two = line_of(&[0, 0, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(sharing(&candidates, &one), vec![3]);
        assert!(sharing(&candidates, &two).is_empty());
    }

    #[test]
    fn both_keys_follow_the_group_when_it_widens_again() {
        let mut candidates = engaged();
        for pos in 1..=WIDENED_READ_ONE_BY_ONE + 1 {
            candidates.widened(&widened(pos, "old"));
        }
        let mut group = widened(2, "read <VARIES> done");
        candidates.widened(&group);
        group.template = Template::widened("open <VARIES>".to_owned());
        candidates.widened(&group);
        let line = line_of(&[0, 1, 2]);
        for key in [
            WidenedKey::Exact(group.template.units_key()),
            WidenedKey::Count(2),
        ] {
            assert_eq!(candidates.for_line(&line, 83, || key), Some(vec![2]));
        }
    }

    #[test]
    fn a_token_the_line_repeats_covers_as_many_misses_as_it_holds() {
        let mut candidates = engaged();
        candidates.found(4, &line_of(&[0, 40, 41, 42, 43, 44, 45, 46, 47, 48]));
        candidates.found(1, &line_of(&[1, 50, 51, 52, 53, 54, 55, 56, 57, 58]));
        candidates.found(2, &line_of(&[1, 2, 3, 4, 5, 6, 7, 8, 60, 61]));
        candidates.found(6, &line_of(&[2, 3, 4, 5, 6, 7, 8, 70, 71, 72]));
        candidates.found(7, &line_of(&[2, 3, 4, 5, 6, 7, 8, 80, 81, 82]));
        let line = line_of(&[0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(sharing(&candidates, &line), vec![4]);
    }

    #[test]
    fn a_line_may_miss_only_the_tokens_the_threshold_leaves() {
        assert_eq!(most_tokens_missed(14, 14, 83), Some(2));
        assert_eq!(most_tokens_missed(14, 10, 83), Some(4));
        assert_eq!(most_tokens_missed(14, 9, 83), None);
        assert_eq!(most_tokens_missed(10, 10, 100), Some(0));
    }

    #[test]
    fn many_widened_groups_are_looked_up_by_key_few_are_read_one_by_one() {
        assert_eq!(
            widened_key_if_many(WIDENED_READ_ONE_BY_ONE, || WidenedKey::Exact(7)),
            None
        );
        assert_eq!(
            widened_key_if_many(WIDENED_READ_ONE_BY_ONE + 1, || WidenedKey::Exact(7)),
            Some(WidenedKey::Exact(7))
        );
    }
}
