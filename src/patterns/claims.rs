//! The measurement shapes a whole value can take: one duration or one size.
//! The duration detector folds them in running text; a key-value pass asks
//! here before it folds a value its own way, so the shape is written once.

use regex::Regex;
use std::sync::LazyLock;

pub(super) const SIZE_WITH_A_UNIT_WORD: &str = r"\b\d+(?:\.\d+)?\s*(?:bytes?|[KMGT]?i?B)\b";
pub(super) const SIZE_WITH_A_BARE_UNIT_LETTER: &str = r"\b\d+(?:\.\d+)?[KMGT]i?\b";

static WHOLE_SIZE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        "^(?:{SIZE_WITH_A_UNIT_WORD}|{SIZE_WITH_A_BARE_UNIT_LETTER})$"
    ))
    .unwrap()
});

/// Whether `value` is one duration (`250ms`, `5s`) or one size in any unit
/// (`555KB`, `2G`), so a key-value pass leaves it to `<DURATION>` and
/// `<SIZE>` and every unit reads alike.
#[inline]
pub(crate) fn owned_by_a_measurement(value: &str) -> bool {
    is_one_duration(value) || WHOLE_SIZE_REGEX.is_match(value)
}

/// Whether `value` ends in a digit and then `ms`, `us`, `ns` or `s`.
#[inline]
pub(crate) fn is_one_duration(value: &str) -> bool {
    let digit_before = |unit: &str| {
        value
            .strip_suffix(unit)
            .and_then(|rest| rest.chars().next_back())
            .is_some_and(|c| c.is_ascii_digit())
    };
    ["ms", "us", "ns", "s"].into_iter().any(digit_before)
}
