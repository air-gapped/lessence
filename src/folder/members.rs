//! Which input lines a group holds. Each group owns one `Membership`, and
//! every line that joins a group, and every group one absorbs, passes
//! through it, so the count and the list of line numbers cannot drift apart.
//! Two adapters sit behind it: counting, the default run, which keeps only
//! the count and allocates nothing; and listing, which also keeps every
//! member's 1-based line number, for `--distill` and for a `test-hooks`
//! build run with `LESSENCE_TEST_MEMBERS=1`. The folder picks the adapter
//! once per run (`Recording`), and a group keeps the one it was founded with.

/// Which adapter a new group's `Membership` uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Recording {
    Counting,
    Listing,
}

#[derive(Debug)]
pub(super) struct Membership {
    count: usize,
    line_nos: Option<Vec<usize>>,
}

impl Membership {
    /// A group's membership with its founder, the line numbered `line_no`.
    pub(super) fn founded(recording: Recording, line_no: usize) -> Self {
        Self {
            count: 1,
            line_nos: match recording {
                Recording::Counting => None,
                Recording::Listing => Some(vec![line_no]),
            },
        }
    }

    pub(super) fn add(&mut self, line_no: usize) {
        self.count += 1;
        if let Some(line_nos) = &mut self.line_nos {
            line_nos.push(line_no);
        }
    }

    /// Takes in every member of `other` and returns where its members now
    /// start in member order, so the group puts its lines at the same place:
    /// after the newest member when `other` holds a later line, else after
    /// the founder and before the newest member.
    pub(super) fn absorb(&mut self, other: Self, other_is_later: bool) -> usize {
        let at = if other_is_later {
            self.count
        } else {
            (self.count - 1).max(1)
        };
        self.count += other.count;
        if let Some(line_nos) = &mut self.line_nos {
            let mut theirs = other.line_nos.unwrap_or_default();
            if other_is_later {
                line_nos.append(&mut theirs);
            } else {
                let at = at.min(line_nos.len());
                line_nos.splice(at..at, theirs);
            }
        }
        at
    }

    pub(super) fn count(&self) -> usize {
        self.count
    }

    pub(super) fn indices_in_input_order(&self) -> impl Iterator<Item = usize> {
        let numbers = self.line_nos();
        let mut order = Vec::new();
        if !numbers.is_sorted() {
            order.extend(0..numbers.len());
            order.sort_unstable_by_key(|&i| numbers[i]);
        }
        let remaining = order.len()..self.count;
        order.into_iter().chain(remaining)
    }

    /// Every member's line number in member order; empty under counting.
    pub(super) fn line_nos(&self) -> &[usize] {
        self.line_nos.as_deref().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::{Membership, Recording};

    fn listing(line_nos: &[usize]) -> Membership {
        let mut members = Membership::founded(Recording::Listing, line_nos[0]);
        for &line_no in &line_nos[1..] {
            members.add(line_no);
        }
        members
    }

    #[test]
    fn listing_keeps_every_added_line_in_arrival_order() {
        let members = listing(&[4, 9, 2]);
        assert_eq!(members.line_nos(), &[4, 9, 2]);
        assert_eq!(members.count(), 3);
    }

    #[test]
    fn a_later_group_is_appended_after_the_newest_member() {
        let mut members = listing(&[1, 2, 3]);
        let at = members.absorb(listing(&[7, 8]), true);
        assert_eq!(at, 3);
        assert_eq!(members.line_nos(), &[1, 2, 3, 7, 8]);
        assert_eq!(members.count(), 5);
    }

    #[test]
    fn an_earlier_group_goes_after_the_founder_and_before_the_newest_member() {
        let mut members = listing(&[10, 11, 12]);
        let at = members.absorb(listing(&[5, 6]), false);
        assert_eq!(at, 2);
        assert_eq!(members.line_nos(), &[10, 11, 5, 6, 12]);
        assert_eq!(members.count(), 5);
    }

    #[test]
    fn an_earlier_group_absorbed_by_a_lone_founder_goes_after_it() {
        let mut members = listing(&[10]);
        let at = members.absorb(listing(&[5, 6]), false);
        assert_eq!(at, 1);
        assert_eq!(members.line_nos(), &[10, 5, 6]);
    }

    #[test]
    fn counting_counts_every_member_and_records_no_line() {
        let mut members = Membership::founded(Recording::Counting, 1);
        members.add(2);
        let mut other = Membership::founded(Recording::Counting, 3);
        other.add(4);
        assert_eq!(members.absorb(other, true), 2);
        assert_eq!(members.count(), 4);
        assert!(members.line_nos().is_empty());
        assert!(members.line_nos.is_none(), "counting allocates no list");
    }

    #[test]
    fn counting_adds_no_bytes_to_a_count() {
        assert_eq!(
            std::mem::size_of::<Membership>(),
            std::mem::size_of::<usize>() + std::mem::size_of::<Vec<usize>>()
        );
    }
}
