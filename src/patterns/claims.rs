//! The claim ledger: which recogniser owns a whole value. A recogniser that
//! answers for a shape implements [`Claimant`]; one that runs later asks
//! here, never the owner's own checks, before it folds a value its own way.

use super::duration::DurationDetector;

/// A recogniser that owns every value of some shape, whichever pass meets it.
pub(crate) trait Claimant {
    /// Whether `value`, taken whole, is one of the shapes this recogniser folds.
    fn claims(value: &str) -> bool;
}

/// Whether the duration detector owns `value`: one duration (`250ms`, `5s`)
/// or one size in any unit (`555KB`, `2G`), so a key-value pass leaves it to
/// `<DURATION>` and `<SIZE>` and every unit reads alike.
#[inline]
pub(crate) fn owned_by_a_measurement(value: &str) -> bool {
    DurationDetector::claims(value)
}

/// Whether `value` reads as one duration with a unit suffix, the part of the
/// measurement claim a key-value pair also reports as its value type.
#[inline]
pub(crate) fn is_one_duration(value: &str) -> bool {
    DurationDetector::is_one_duration(value)
}
