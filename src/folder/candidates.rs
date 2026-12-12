//! The groups an arriving line could join, found without reading every
//! group. A line joins a group through `are_similar` or through the
//! group's slots (`joins_through_slots`); each way has a necessary
//! condition this index answers from a hash lookup, so every group left out
//! would have refused the line. The folder reads the candidates in founding
//! order, the order of its buffer, and the first that takes the line wins,
//! as when it read them all.

use crate::patterns::LogLine;
use std::collections::BTreeSet;

/// Below this threshold `are_similar` may pass two lines on their lengths
/// alone, sharing no token, so the token index cannot rule a group out.
const LOWEST_INDEXED_THRESHOLD: u8 = 71;

/// Below this many groups every group is read: the scan costs less than
/// keeping the index.
pub(super) const GROUPS_BEFORE_INDEXING: usize = 512;

/// Up to this many widened groups are read one by one; past it a line
/// without quotes reads its units once and looks its key up.
const WIDENED_READ_ONE_BY_ONE: usize = 16;

#[derive(Debug, Default)]
pub(super) struct Candidates {
    by_token: ahash::AHashMap<(usize, u64), Vec<usize>>,
    founder_sizes: BTreeSet<usize>,
    tokenless: Vec<usize>,
    widened: BTreeSet<usize>,
    by_units_key: ahash::AHashMap<u64, Vec<usize>>,
    engaged: bool,
}

impl Candidates {
    /// Starts indexing once, from every group founded so far.
    pub(super) fn engage<'g>(
        &mut self,
        groups: impl Iterator<Item = (usize, &'g LogLine, Option<u64>)>,
    ) {
        self.engaged = true;
        for (position, founder, widened_key) in groups {
            self.found(position, founder);
            if let Some(key) = widened_key {
                self.widened(position, key);
            }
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

    /// The group founded at `position` widened its template to units read
    /// as `units_key`.
    pub(super) fn widened(&mut self, position: usize, units_key: u64) {
        if !self.engaged {
            return;
        }
        self.widened.insert(position);
        self.by_units_key
            .entry(units_key)
            .or_default()
            .push(position);
    }

    /// The founding positions of the groups `line` could join, in order,
    /// some perhaps gone; None when every group must be read.
    /// `units_key_without_quotes` reads the line's units key, None when the
    /// line holds a quote.
    pub(super) fn for_line(
        &self,
        line: &LogLine,
        threshold: u8,
        units_key_without_quotes: impl FnOnce() -> Option<u64>,
    ) -> Option<Vec<usize>> {
        if !self.engaged || !(LOWEST_INDEXED_THRESHOLD..=100).contains(&threshold) {
            return None;
        }
        let tokens = line.sim().sorted_hashes();
        if tokens.is_empty() {
            return None;
        }
        let mut positions = self.sharing_a_token(tokens, threshold);
        positions.extend_from_slice(&self.tokenless);
        match units_key_without_quotes_if_many(self.widened.len(), units_key_without_quotes) {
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
                positions.extend_from_slice(holders);
                if count > may_miss {
                    break;
                }
                may_miss -= count;
            }
        }
        positions
    }
}

fn units_key_without_quotes_if_many(
    widened: usize,
    units_key_without_quotes: impl FnOnce() -> Option<u64>,
) -> Option<u64> {
    (widened > WIDENED_READ_ONE_BY_ONE)
        .then(units_key_without_quotes)
        .flatten()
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

    fn engaged() -> Candidates {
        let mut candidates = Candidates::default();
        candidates.engage(std::iter::empty());
        candidates
    }

    #[test]
    fn the_index_answers_only_once_engaged_and_only_for_what_it_saw_since() {
        let a = line_of(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let b = line_of(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 10]);
        let mut candidates = Candidates::default();
        candidates.found(2, &a);
        candidates.widened(3, 42);
        assert_eq!(candidates.for_line(&a, 83, || None), None);
        candidates.engage([(5, &b, None)].into_iter());
        assert_eq!(candidates.for_line(&a, 83, || None), Some(vec![5]));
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
        candidates.widened(11, 42);
        assert_eq!(
            candidates.for_line(&a, 83, || None),
            Some(vec![2, 5, 9, 11])
        );
        assert_eq!(candidates.for_line(&a, 70, || None), None);
        assert_eq!(candidates.for_line(&tokenless, 83, || None), None);
    }

    #[test]
    fn past_a_few_widened_groups_a_line_without_quotes_reads_those_of_its_key() {
        let line = line_of(&[0, 1, 2]);
        let mut candidates = engaged();
        for position in 20..=WIDENED_READ_ONE_BY_ONE + 21 {
            candidates.widened(position, if position == 30 { 42 } else { 1 });
        }
        assert_eq!(candidates.for_line(&line, 83, || Some(42)), Some(vec![30]));
        assert_eq!(
            candidates
                .for_line(&line, 83, || None)
                .map(|found| found.len()),
            Some(WIDENED_READ_ONE_BY_ONE + 2)
        );
    }

    fn sharing(candidates: &Candidates, line: &LogLine) -> Vec<usize> {
        let mut found = candidates.sharing_a_token(line.sim().sorted_hashes(), 83);
        found.sort_unstable();
        found.dedup();
        found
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
            units_key_without_quotes_if_many(WIDENED_READ_ONE_BY_ONE, || Some(7)),
            None
        );
        assert_eq!(
            units_key_without_quotes_if_many(WIDENED_READ_ONE_BY_ONE + 1, || Some(7)),
            Some(7)
        );
    }
}
