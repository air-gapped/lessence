use super::{Members, VARIES_MARK, number_len, object_members_differ_from};
use crate::patterns::word_spans;

/// A group's template: its text and, once an edit has widened it, the units
/// it reads as, kept in step by every change.
#[derive(Debug, Clone)]
pub(super) struct Template {
    text: String,
    units: Option<Vec<(usize, usize)>>,
    units_key: u64,
}

impl Template {
    /// A template that is still its founder's line.
    pub(super) fn new(founder: &str) -> Self {
        Self {
            text: founder.to_string(),
            units: None,
            units_key: 0,
        }
    }

    /// A widened template, its units read now.
    pub(super) fn widened(text: String) -> Self {
        let units = unit_spans(&text);
        let units_key = unit_texts_key(&text, &units);
        Self {
            text,
            units: Some(units),
            units_key,
        }
    }

    pub(super) fn text(&self) -> &str {
        &self.text
    }

    pub(super) fn into_text(self) -> String {
        self.text
    }

    /// The units of a widened template; None while it is its founder's line.
    pub(super) fn widened_units(&self) -> Option<&[(usize, usize)]> {
        self.units.as_deref()
    }

    /// `unit_texts_key` of the widened template's units.
    pub(super) fn units_key(&self) -> u64 {
        self.units_key
    }

    pub(super) fn holds(&self, member: &str) -> bool {
        template_holds(&self.text, member)
    }

    /// The edits that let `member` join a group with this template and this
    /// `founder` (`admitted_edits_over`); the member's units and objects are
    /// read once, into the caller's slots, and kept for the next group.
    pub(super) fn edits_for<'m>(
        &self,
        founder: &str,
        member: &'m str,
        member_units: &mut Option<Vec<(usize, usize)>>,
        member_objects: &mut Option<Members<'m>>,
    ) -> Result<Vec<Edit>, Refused> {
        let computed;
        let units = if let Some(units) = &self.units {
            units.as_slice()
        } else {
            computed = unit_spans(&self.text);
            computed.as_slice()
        };
        let member_units = member_units.get_or_insert_with(|| unit_spans(member));
        admitted_edits_over(
            &self.text,
            units,
            founder,
            member,
            member_units,
            member_objects,
        )
    }

    /// Applies `edits` and reads the units again; no edit leaves it as it is.
    pub(super) fn apply(&mut self, edits: &[Edit]) {
        if edits.is_empty() {
            return;
        }
        apply_edits(&mut self.text, edits);
        let units = unit_spans(&self.text);
        self.units_key = unit_texts_key(&self.text, &units);
        self.units = Some(units);
    }

    /// Widens the template to hold `member` against `founder` in one step;
    /// true when it changed.
    pub(super) fn admit(&mut self, founder: &str, member: &str) -> Result<bool, Refused> {
        let edits = self.edits_for(founder, member, &mut None, &mut None)?;
        self.apply(&edits);
        Ok(!edits.is_empty())
    }
}

#[cfg(test)]
impl Template {
    /// The edits that show `member`, before any founder is consulted.
    pub(super) fn edits_to_show(&self, member: &str) -> Option<Vec<Edit>> {
        template_edits(&self.text, member)
    }

    pub(super) fn marked(&self, member: &str) -> String {
        marked(&self.text, member)
    }

    pub(super) fn reads_one_value_per_slot(&self, member: &str) -> bool {
        slots_read_one_value(&self.text, member)
    }
}

fn template_holds(template: &str, member: &str) -> bool {
    reads_as(template, member)
        || (shows_every_unit(template, member) && separators_beside_slots_hold(template, member))
}

fn separators_beside_slots_hold(template: &str, member: &str) -> bool {
    let spans = unit_spans(template);
    let member_spans = unit_spans(member);
    for (i, &(at, len)) in spans.iter().enumerate() {
        if &template[at..at + len] != VARIES_MARK {
            continue;
        }
        let beside: String = [i, i + 1]
            .iter()
            .map(|&g| &template[gap_between(&spans, template.len(), g)])
            .collect();
        if separator_bytes(&beside).next().is_none() {
            continue;
        }
        let prev = i
            .checked_sub(1)
            .map(|p| range_text(template, &spans, (p, i)));
        let next = (i + 1 < spans.len()).then(|| range_text(template, &spans, (i + 1, i + 2)));
        for c in 0..=member_spans.len() {
            let prev_here = match prev {
                None => c == 0,
                Some(p) => c > 0 && range_text(member, &member_spans, (c - 1, c)) == p,
            };
            let next_here = match next {
                None => c == member_spans.len(),
                Some(n) => {
                    c < member_spans.len() && range_text(member, &member_spans, (c, c + 1)) == n
                }
            };
            let gap = &member[gap_between(&member_spans, member.len(), c)];
            if prev_here
                && next_here
                && !takes_every_separator(&mut separator_bytes(gap).collect(), &beside)
            {
                return false;
            }
        }
    }
    true
}

fn shows_every_unit(template: &str, member: &str) -> bool {
    let words: Vec<&str> = unit_spans(member)
        .iter()
        .map(|&(at, len)| &member[at..at + len])
        .collect();
    let n = words.len();
    let mut read_shows_from = vec![false; n + 1];
    read_shows_from[n] = true;
    let mut unit_shows_from = vec![false; n + 1];
    for &(at, len) in unit_spans(template).iter().rev() {
        let unit = &template[at..at + len];
        if unit == VARIES_MARK {
            bare_slot_shows(&read_shows_from, &mut unit_shows_from);
        } else if let Some((first, last)) = unit.find(VARIES_MARK).zip(unit.rfind(VARIES_MARK)) {
            let (before, after) = (&unit[..first], &unit[last + VARIES_MARK.len()..]);
            slot_with_text_shows(
                &words,
                before,
                after,
                &read_shows_from,
                &mut unit_shows_from,
            );
        } else {
            literal_shows(&words, unit, &read_shows_from, &mut unit_shows_from);
        }
        std::mem::swap(&mut read_shows_from, &mut unit_shows_from);
    }
    read_shows_from[0]
}

fn bare_slot_shows(read_shows_from: &[bool], unit_shows_from: &mut [bool]) {
    let n = read_shows_from.len() - 1;
    unit_shows_from[n] = read_shows_from[n];
    for j in (0..n).rev() {
        unit_shows_from[j] = read_shows_from[j] || unit_shows_from[j + 1];
    }
}

fn slot_with_text_shows(
    words: &[&str],
    before: &str,
    after: &str,
    read_shows_from: &[bool],
    unit_shows_from: &mut [bool],
) {
    let n = words.len();
    let mut later = false;
    unit_shows_from[n] = false;
    for j in (0..n).rev() {
        let word = words[j];
        let ends_here = word.len() >= before.len() + after.len()
            && word.ends_with(after)
            && read_shows_from[j + 1];
        unit_shows_from[j] = word.starts_with(before) && (ends_here || later);
        later |= word.ends_with(after) && read_shows_from[j + 1];
    }
}

fn literal_shows(
    words: &[&str],
    unit: &str,
    read_shows_from: &[bool],
    unit_shows_from: &mut [bool],
) {
    let n = words.len();
    unit_shows_from[n] = false;
    for j in (0..n).rev() {
        unit_shows_from[j] = words[j] == unit && read_shows_from[j + 1];
    }
}

fn reads_as(template: &str, member: &str) -> bool {
    let mut parts = template.split(VARIES_MARK);
    let Some(mut rest) = member.strip_prefix(parts.next().unwrap_or("")) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

const MAX_ALIGN_WORDS: usize = 256;

pub(super) const ALIGN_BAND: usize = 8;

fn alignable(left: usize, right: usize) -> bool {
    left == right
        || (left <= MAX_ALIGN_WORDS && right <= MAX_ALIGN_WORDS)
        || left.abs_diff(right) <= ALIGN_BAND
}

/// Keep the same length limits as template alignment, even when comparing by membership.
pub(super) fn comparable_word_units<'a, 'b>(
    a: &'a str,
    b: &'b str,
) -> Option<(Vec<&'a str>, Vec<&'b str>)> {
    fn units(s: &str) -> Vec<&str> {
        word_unit_spans(s)
            .into_iter()
            .map(|(at, len)| &s[at..at + len])
            .collect()
    }
    let (ua, ub) = (units(a), units(b));
    alignable(ua.len(), ub.len()).then_some((ua, ub))
}

fn align_words(left: &[&str], right: &[&str]) -> Vec<Option<usize>> {
    if left.len() == right.len() || !alignable(left.len(), right.len()) {
        return (0..left.len())
            .map(|i| (i < right.len()).then_some(i))
            .collect();
    }
    if left.len() > MAX_ALIGN_WORDS || right.len() > MAX_ALIGN_WORDS {
        return align_banded(left, right, ALIGN_BAND);
    }
    align_exact(left, right)
}

fn align_exact(left: &[&str], right: &[&str]) -> Vec<Option<usize>> {
    let (rows, cols) = (left.len(), right.len());
    let mut lcs = vec![0u16; (rows + 1) * (cols + 1)];
    let idx = |i: usize, j: usize| i * (cols + 1) + j;
    for i in (0..rows).rev() {
        for j in (0..cols).rev() {
            lcs[idx(i, j)] = if left[i] == right[j] {
                lcs[idx(i + 1, j + 1)] + 1
            } else {
                lcs[idx(i + 1, j)].max(lcs[idx(i, j + 1)])
            };
        }
    }
    let mut out = vec![None; rows];
    let (mut i, mut j) = (0, 0);
    while i < rows && j < cols {
        if left[i] == right[j] {
            out[i] = Some(j);
            i += 1;
            j += 1;
        } else if lcs[idx(i + 1, j)] >= lcs[idx(i, j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

const OUTSIDE_BAND: i32 = -1;

struct Band {
    low: isize,
    width: usize,
    cols: usize,
}

impl Band {
    fn new(rows: usize, cols: usize, band: usize) -> Self {
        Self {
            low: cols.min(rows) as isize - rows as isize - band as isize,
            width: rows.abs_diff(cols) + 2 * band + 1,
            cols,
        }
    }

    fn diagonal(&self, i: usize, j: usize) -> Option<usize> {
        let k = j as isize - i as isize - self.low;
        (0..self.width as isize).contains(&k).then_some(k as usize)
    }

    fn cell_in_row(&self, i: usize, j: usize) -> usize {
        debug_assert!(self.columns(i).contains(&j));
        (j as isize - i as isize - self.low) as usize
    }

    fn columns(&self, i: usize) -> std::ops::RangeInclusive<usize> {
        let first = (i as isize + self.low).max(0) as usize;
        let last =
            (i as isize + self.low + self.width as isize - 1).min(self.cols as isize) as usize;
        first..=last
    }
}

fn align_banded(left: &[&str], right: &[&str], band: usize) -> Vec<Option<usize>> {
    let (rows, cols) = (left.len(), right.len());
    debug_assert!(rows.abs_diff(cols) <= band && (rows != cols || band > 0));
    let band = Band::new(rows, cols, band);
    let width = band.width;
    let mut below = vec![OUTSIDE_BAND; width];
    let mut here = vec![OUTSIDE_BAND; width];
    for j in band.columns(rows) {
        below[band.cell_in_row(rows, j)] = 0;
    }
    let mut down = vec![0u64; (rows * width).div_ceil(64)];
    let value =
        |row: &[i32], i: usize, j: usize| band.diagonal(i, j).map_or(OUTSIDE_BAND, |k| row[k]);
    for i in (0..rows).rev() {
        here.fill(OUTSIDE_BAND);
        for j in band.columns(i).rev() {
            let k = band.cell_in_row(i, j);
            here[k] = if j == cols {
                0
            } else if left[i] == right[j] {
                value(&below, i + 1, j + 1) + 1
            } else {
                let (drop_left, drop_right) = (value(&below, i + 1, j), value(&here, i, j + 1));
                if drop_left >= drop_right {
                    let bit = i * width + k;
                    down[bit / 64] |= 1 << (bit % 64);
                }
                drop_left.max(drop_right)
            };
        }
        std::mem::swap(&mut below, &mut here);
    }
    let mut out = vec![None; rows];
    let (mut i, mut j) = (0, 0);
    while i < rows && j < cols {
        if left[i] == right[j] {
            out[i] = Some(j);
            i += 1;
            j += 1;
        } else {
            let bit = i * width + band.diagonal(i, j).expect("the walk stays inside the band");
            if (down[bit / 64] >> (bit % 64)) & 1 == 1 {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    out
}

fn is_field_delimiter(b: u8) -> bool {
    matches!(b, b'=' | b':' | b'[' | b'(')
}

fn is_closing_bracket(b: u8) -> bool {
    matches!(b, b']' | b')')
}

/// A byte both words end with that stays beside the slot, never in it.
fn ends_a_field(b: u8) -> bool {
    is_closing_bracket(b) || b == b':' || b == b';'
}

fn after_last_field_delimiter(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .rposition(|&b| is_field_delimiter(b))
        .map_or(0, |i| i + 1)
}

fn shared_affixes(r: &str, w: &str) -> (usize, usize) {
    let (rb, wb) = (r.as_bytes(), w.as_bytes());
    let common = rb.iter().zip(wb).take_while(|(x, y)| x == y).count();
    let common = common.min(r.len() - 1).min(w.len() - 1);
    let prefix = rb[..common]
        .iter()
        .rposition(|&b| {
            is_field_delimiter(b) || b.is_ascii_whitespace() || matches!(b, b',' | b'{')
        })
        .map_or(0, |i| i + 1);
    let mut suffix = 0;
    while prefix + suffix + 1 < rb.len()
        && prefix + suffix + 1 < wb.len()
        && rb[rb.len() - 1 - suffix] == wb[wb.len() - 1 - suffix]
        && ends_a_field(rb[rb.len() - 1 - suffix])
    {
        suffix += 1;
    }
    let mut shared = suffix;
    while prefix + shared + 1 < rb.len()
        && prefix + shared + 1 < wb.len()
        && rb[rb.len() - 1 - shared] == wb[wb.len() - 1 - shared]
    {
        shared += 1;
    }
    let tail = suffix.max(from_the_first_boundary(rb, shared));
    (prefix, tail.max(after_a_number(rb, wb, prefix, shared)))
}

/// The shared tail kept beside a slot whose two values are each one
/// number-shaped token (`number_len`): all of it but the digits that end
/// the numbers, so `36\nStack` against `112\nStack` varies the number only.
fn after_a_number(rb: &[u8], wb: &[u8], prefix: usize, shared: usize) -> usize {
    let digits = rb[rb.len() - shared..]
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let tail = shared - digits;
    let one_number = |b: &[u8]| number_len(None, &b[prefix..]) == Some(b.len() - prefix - tail);
    if one_number(rb) && one_number(wb) {
        tail
    } else {
        0
    }
}

/// A byte inside one unit that ends a word: a unit may hold a quoted run of
/// words, or a quoted list whose commas and braces did not split it.
fn ends_a_word_inside_a_unit(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b',' | b';' | b'{' | b'}' | b']')
}

/// The shared tail kept beside the slot: from its first word boundary on,
/// so the slot ends where the varying word ends.
fn from_the_first_boundary(bytes: &[u8], shared: usize) -> usize {
    bytes[bytes.len() - shared..]
        .iter()
        .position(|&b| ends_a_word_inside_a_unit(b))
        .map_or(0, |at| shared - at)
}

fn words_at_the_end(bytes: &[u8], shared: usize) -> usize {
    bytes[bytes.len() - shared..]
        .iter()
        .position(u8::is_ascii_whitespace)
        .map_or(0, |at| shared - at)
}

fn kept_affixes(prefix: &str, suffix: &str, w: &str) -> (usize, usize) {
    let (pb, sb, wb) = (prefix.as_bytes(), suffix.as_bytes(), w.as_bytes());
    let common = pb.iter().zip(wb).take_while(|(x, y)| x == y).count();
    let field_prefix = || after_last_field_delimiter(&pb[..common.min(wb.len().saturating_sub(1))]);
    let mut p = if common == pb.len() && wb.len() > pb.len() {
        pb.len()
    } else {
        field_prefix()
    };
    let mut q = 0;
    while q < sb.len() && p + q + 1 < wb.len() && sb[sb.len() - 1 - q] == wb[wb.len() - 1 - q] {
        q += 1;
    }
    while !suffix.is_char_boundary(sb.len() - q) {
        q -= 1;
    }
    if q < sb.len() && sb.iter().any(u8::is_ascii_whitespace) {
        p = field_prefix();
        let brackets = sb[sb.len() - q..]
            .iter()
            .rev()
            .take_while(|&&b| is_closing_bracket(b))
            .count();
        q = brackets.max(words_at_the_end(sb, q));
    }
    (p, q)
}

fn unpaired_quote(r: &str, from: usize, to: usize) -> bool {
    let b = r.as_bytes();
    let (mut every, mut unescaped) = (0usize, 0usize);
    for (i, &c) in b.iter().enumerate().take(to).skip(from) {
        if c == b'"' {
            every += 1;
            if i == 0 || b[i - 1] != b'\\' {
                unescaped += 1;
            }
        }
    }
    every % 2 == 1 || unescaped % 2 == 1
}

fn balance_quotes(r: &str, w: &str, p: usize, q: usize) -> (usize, usize) {
    if !unpaired_quote(r, p, r.len() - q) {
        return (p, q);
    }
    closing_quote_joins_suffix(r, w, p, q)
        .or_else(|| opening_quote_joins_prefix(r, w, p, q))
        .unwrap_or_else(|| slot_covers_quoted_value(r, p, q))
}

fn closing_quote_joins_suffix(r: &str, w: &str, p: usize, q: usize) -> Option<(usize, usize)> {
    let odd = |p: usize, q: usize| unpaired_quote(r, p, r.len() - q);
    let (rb, wb) = (r.as_bytes(), w.as_bytes());
    let mut inner = q;
    while let Some(quote) = r[p..r.len() - inner].rfind('"').map(|at| p + at) {
        let quote = if quote > p && rb[quote - 1] == b'\\' {
            quote - 1
        } else {
            quote
        };
        let keep = r.len() - quote;
        if quote == p || wb.len() <= p + keep || !w.ends_with(&r[quote..]) {
            return None;
        }
        inner = keep;
        if !odd(p, inner) {
            while p + inner + 1 < rb.len()
                && p + inner + 1 < wb.len()
                && rb[rb.len() - 1 - inner] == wb[wb.len() - 1 - inner]
                && is_closing_bracket(rb[rb.len() - 1 - inner])
            {
                inner += 1;
            }
            return Some((p, inner));
        }
    }
    None
}

fn opening_quote_joins_prefix(r: &str, w: &str, p: usize, q: usize) -> Option<(usize, usize)> {
    let odd = |p: usize, q: usize| unpaired_quote(r, p, r.len() - q);
    let wb = w.as_bytes();
    let mut inner = p;
    while let Some(quote) = r[inner..r.len() - q].find('"').map(|at| inner + at) {
        let keep = quote + 1;
        if keep >= r.len() - q || wb.len() <= keep + q || !w.starts_with(&r[..keep]) {
            return None;
        }
        inner = keep;
        if !odd(inner, q) {
            return Some((inner, q));
        }
    }
    None
}

fn slot_covers_quoted_value(r: &str, p: usize, q: usize) -> (usize, usize) {
    let odd = |p: usize, q: usize| unpaired_quote(r, p, r.len() - q);
    let mut outer = p;
    while odd(outer, q) {
        let Some(quote) = r[..outer].rfind('"') else {
            break;
        };
        outer = after_last_field_delimiter(&r.as_bytes()[..quote]);
    }
    if !odd(outer, q) {
        (outer, q)
    } else if !odd(outer, 0) {
        (outer, 0)
    } else {
        (p, q)
    }
}

pub(super) fn slot_affix(r: &str) -> Option<(&str, &str)> {
    let k = r.find(VARIES_MARK)?;
    Some((&r[..k], &r[k + VARIES_MARK.len()..]))
}

type MemberUnits = (usize, usize);

#[derive(Debug, PartialEq)]
struct UnshownRun {
    before_unit: usize,
    member_units: MemberUnits,
}

#[derive(Debug, Default, PartialEq)]
struct UnitRanges {
    stands_for: Vec<Option<MemberUnits>>,
    unshown: Vec<UnshownRun>,
}

fn unit_ranges(tmpl: &[&str], mem: &[&str], aligned: &[Option<usize>]) -> UnitRanges {
    fn resolve(
        tmpl: &[&str],
        mem: &[&str],
        (t0, t1): (usize, usize),
        (m0, m1): MemberUnits,
        out: &mut [Option<MemberUnits>],
        unshown: &mut Vec<UnshownRun>,
    ) {
        if t0 == t1 {
            if m0 < m1 {
                unshown.push(UnshownRun {
                    before_unit: t0,
                    member_units: (m0, m1),
                });
            }
            return;
        }
        if m0 == m1 {
            out[t0..t1].fill(Some((m0, m0)));
        } else if t1 - t0 == 1 {
            out[t0] = Some((m0, m1));
        } else if t1 - t0 == m1 - m0 {
            for (i, j) in (t0..t1).zip(m0..m1) {
                out[i] = Some((j, j + 1));
            }
        } else {
            let anchor = (t0..t1).find_map(|i| {
                let (prefix, suffix) = slot_affix(tmpl[i])
                    .filter(|(prefix, suffix)| !prefix.is_empty() || !suffix.is_empty())?;
                (m0..m1)
                    .find(|&j| kept_affixes(prefix, suffix, mem[j]) == (prefix.len(), suffix.len()))
                    .map(|j| (i, j))
            });
            if let Some((i, j)) = anchor {
                out[i] = Some((j, j + 1));
                resolve(tmpl, mem, (t0, i), (m0, j), out, unshown);
                resolve(tmpl, mem, (i + 1, t1), (j + 1, m1), out, unshown);
            } else if tmpl[t0..t1].iter().all(|&r| r == VARIES_MARK) {
                read_in_order_into_bare_slots((t0, t1), (m0, m1), out);
            }
        }
    }
    let mut out: Vec<Option<MemberUnits>> = aligned.iter().map(|a| a.map(|j| (j, j + 1))).collect();
    let mut unshown = Vec::new();
    let mut i = 0;
    let mut from = 0;
    while i < aligned.len() {
        if let Some(j) = aligned[i] {
            if from < j {
                unshown.push(UnshownRun {
                    before_unit: i,
                    member_units: (from, j),
                });
            }
            from = j + 1;
            i += 1;
            continue;
        }
        let start = i;
        while i < aligned.len() && aligned[i].is_none() {
            i += 1;
        }
        let to = aligned
            .get(i)
            .copied()
            .flatten()
            .unwrap_or(mem.len())
            .max(from);
        resolve(tmpl, mem, (start, i), (from, to), &mut out, &mut unshown);
        from = to;
    }
    if from < mem.len() {
        unshown.push(UnshownRun {
            before_unit: aligned.len(),
            member_units: (from, mem.len()),
        });
    }
    UnitRanges {
        stands_for: out,
        unshown,
    }
}

fn read_in_order_into_bare_slots(
    (t0, t1): (usize, usize),
    (m0, m1): MemberUnits,
    out: &mut [Option<MemberUnits>],
) {
    for (n, i) in (t0..t1).enumerate() {
        let from = (m0 + n).min(m1);
        let to = if i + 1 == t1 { m1 } else { (from + 1).min(m1) };
        out[i] = Some((from, to));
    }
}

/// What `member`, read as `units`, puts in each slot `(unit, prefix length,
/// suffix length)` of a template read as `words`, handed to `each` with the
/// slot's index; None where the member has nothing there.
pub(super) fn read_slot_values<'m>(
    words: &[&str],
    slots: &[(usize, usize, usize)],
    member: &'m str,
    units: &[(usize, usize)],
    mut each: impl FnMut(usize, Option<&'m str>),
) {
    let member_words: Vec<&str> = units
        .iter()
        .map(|&(at, len)| &member[at..at + len])
        .collect();
    let aligned = align_words(words, &member_words);
    let mut ranges = None;
    for (s, &(i, k, q)) in slots.iter().enumerate() {
        let range = match aligned[i] {
            Some(j) => Some((j, j + 1)),
            None => ranges
                .get_or_insert_with(|| unit_ranges(words, &member_words, &aligned).stands_for)[i],
        };
        let value = range.filter(|&(from, to)| from < to).map(|range| {
            let w = range_text(member, units, range);
            let prefix = &words[i][..k];
            let suffix = &words[i][words[i].len() - q..];
            w.strip_prefix(prefix)
                .and_then(|v| v.strip_suffix(suffix))
                .unwrap_or(w)
        });
        each(s, value);
    }
}

fn range_text<'m>(member: &'m str, spans: &[(usize, usize)], (c, d): (usize, usize)) -> &'m str {
    if c == d {
        return "";
    }
    let (start, _) = spans[c];
    let (at, len) = spans[d - 1];
    &member[start..at + len]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Edit {
    Vary {
        at: usize,
        len: usize,
    },
    Open {
        at: usize,
        unit_with_separator: String,
    },
    Respace {
        at: usize,
        len: usize,
        with: String,
    },
}

fn gap_between(units: &[(usize, usize)], len: usize, i: usize) -> std::ops::Range<usize> {
    let from = i.checked_sub(1).map_or(0, |b| units[b].0 + units[b].1);
    let to = units.get(i).map_or(len, |&(at, _)| at);
    from..to
}

fn separator_bytes(gap: &str) -> impl Iterator<Item = u8> + '_ {
    gap.bytes()
        .filter(|&b| crate::patterns::is_word_sep(b) && !b.is_ascii_whitespace())
}

fn takes_every_separator(held: &mut Vec<u8>, gap: &str) -> bool {
    let mut left = held.clone();
    for b in separator_bytes(gap) {
        match left.iter().position(|&h| h == b) {
            Some(k) => {
                left.swap_remove(k);
            }
            None => return false,
        }
    }
    *held = left;
    true
}

fn respaced_gap(template: &str, spans: &[(usize, usize)], gap: usize) -> Option<Edit> {
    let range = gap_between(spans, template.len(), gap);
    let with = if gap == 0 || gap == spans.len() {
        ""
    } else {
        " "
    };
    (template[range.clone()] != *with).then(|| Edit::Respace {
        at: range.start,
        len: range.len(),
        with: with.to_string(),
    })
}

#[cfg(test)]
fn template_edits(template: &str, member: &str) -> Option<Vec<Edit>> {
    template_edits_over(template, &unit_spans(template), member, &unit_spans(member))
}

#[cfg(test)]
fn marked(template: &str, member: &str) -> String {
    let mut t = template.to_string();
    apply_edits(&mut t, &template_edits(template, member).unwrap());
    t
}

/// `template_edits` with the units of both lines already read.
fn template_edits_over(
    template: &str,
    spans: &[(usize, usize)],
    member: &str,
    member_spans: &[(usize, usize)],
) -> Option<Vec<Edit>> {
    let tmpl: Vec<&str> = spans
        .iter()
        .map(|&(at, len)| &template[at..at + len])
        .collect();
    let mem: Vec<&str> = member_spans
        .iter()
        .map(|&(at, len)| &member[at..at + len])
        .collect();
    if !alignable(tmpl.len(), mem.len()) {
        return None;
    }
    let aligned = align_words(&tmpl, &mem);
    let UnitRanges {
        stands_for: ranges,
        unshown,
    } = if tmpl.len() == mem.len() {
        UnitRanges::default()
    } else {
        unit_ranges(&tmpl, &mem, &aligned)
    };
    let mut unshown = unshown.into_iter().peekable();
    let mut edits = Vec::new();
    let mut shared_atoms = SharedAtoms::new(template, member);
    let mut gap_after: Option<Edit> = None;
    let mut touched_gap: Option<usize> = None;
    for i in 0..=spans.len() {
        if let Some(edit) = gap_after.take() {
            edits.push(edit);
            touched_gap = Some(i);
        }
        while let Some(run) = unshown.next_if(|run| run.before_unit == i) {
            edits.push(slot_opening(
                template,
                spans,
                member,
                member_spans,
                i,
                run.member_units,
            )?);
            touched_gap = Some(i);
        }
        let Some(&(at, len)) = spans.get(i) else {
            break;
        };
        let absent_at = |k: usize| {
            ranges
                .get(k)
                .copied()
                .flatten()
                .is_some_and(|(c, d)| c == d)
        };
        let absent = absent_at(i);
        if absent
            && tmpl[i] != VARIES_MARK
            && absent_run_is_glued_to_a_kept_unit(spans, template.len(), i, absent_at)
        {
            return None;
        }
        let beside_has_separator = |gap: usize| {
            separator_bytes(&template[gap_between(spans, template.len(), gap)])
                .next()
                .is_some()
        };
        if absent && (beside_has_separator(i) || beside_has_separator(i + 1)) {
            if touched_gap != Some(i) {
                edits.extend(respaced_gap(template, spans, i));
            }
            gap_after = respaced_gap(template, spans, i + 1);
        }
        let r = tmpl[i];
        if aligned[i].is_some_and(|j| mem[j] == r) {
            continue;
        }
        if let Some((prefix, suffix)) = slot_affix(r) {
            if prefix.is_empty() && suffix.is_empty() {
                continue;
            }
            let range = match aligned[i] {
                Some(j) => Some((j, j + 1)),
                None => ranges[i],
            };
            let (p, q) = range.map_or((0, 0), |range| {
                let w = range_text(member, member_spans, range);
                let (p, q) = kept_affixes(prefix, suffix, w);
                let (p, q) = balance_quotes(r, w, p, q);
                (p.min(prefix.len()), q.min(suffix.len()))
            });
            if p < prefix.len() || q < suffix.len() {
                edits.push(Edit::Vary {
                    at: at + p,
                    len: len - p - q,
                });
            }
            continue;
        }
        if shared_atoms.keeps(r) {
            continue;
        }
        let partner = aligned[i].or_else(|| match ranges.get(i).copied().flatten() {
            Some((c, d)) if d == c + 1 => Some(c),
            _ => None,
        });
        let (p, q) = partner.map_or((0, 0), |j| {
            let (p, q) = shared_affixes(r, mem[j]);
            balance_quotes(r, mem[j], p, q)
        });
        edits.push(Edit::Vary {
            at: at + p,
            len: len - p - q,
        });
    }
    Some(edits)
}

/// The edits that let `member` join a group with this template and this
/// founder (the group's first line), or `None` when it cannot join. Keys are
/// read off the founder, never off the template, whose slots may hide them.
/// The widened template must still read one value per slot on both the
/// member and the founder, so no edit can hide a key, a separator or a
/// neighbouring word, and no literal can stand that the member lacks.
#[cfg(test)]
fn admitted_edits(template: &str, founder: &str, member: &str) -> Option<Vec<Edit>> {
    admitted_edits_over(
        template,
        &unit_spans(template),
        founder,
        member,
        &unit_spans(member),
        &mut None,
    )
    .ok()
}

/// `admitted_edits` with the units of the template and the member already
/// read; the widened template is built in one reused buffer.
fn admitted_edits_over<'m>(
    template: &str,
    spans: &[(usize, usize)],
    founder: &str,
    member: &'m str,
    member_spans: &[(usize, usize)],
    member_objects: &mut Option<Members<'m>>,
) -> Result<Vec<Edit>, Refused> {
    thread_local! {
        static WIDENED: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    }
    let edits = template_edits_over(template, spans, member, member_spans).ok_or(Refused::Unfit)?;
    if object_members_differ_from(founder, member, member_objects) {
        return Err(Refused::Unfit);
    }
    if sign_flipped(founder, member) {
        return Err(Refused::FalseClaim);
    }
    let holds = if edits.is_empty() {
        slots_read_one_value(template, member)
    } else {
        WIDENED.with_borrow_mut(|widened| {
            widened.clear();
            widened.push_str(template);
            apply_edits(widened, &edits);
            slots_read_one_value(widened, member) && slots_read_one_value(widened, founder)
        })
    };
    if holds {
        Ok(edits)
    } else {
        Err(Refused::FalseClaim)
    }
}

/// Whether the two lines hold, at the same word, one word marked `+` and
/// the same word marked `-` (`+sdown` and `-sdown`): a sign flip names the
/// opposite event, never another value of the same one. A line that opens
/// with a lone sign (`+  key: v` and `-  key: v`, a diff's added and
/// removed line) is flipped the same way; a lone sign inside a line
/// (`a + b`) is an operator, not a mark.
fn sign_flipped(founder: &str, member: &str) -> bool {
    fn lead(l: &str) -> Option<&[u8]> {
        l.split_ascii_whitespace().next().map(str::as_bytes)
    }
    if matches!(
        (lead(founder), lead(member)),
        (Some(b"+"), Some(b"-")) | (Some(b"-"), Some(b"+"))
    ) {
        return true;
    }
    founder
        .split_ascii_whitespace()
        .zip(member.split_ascii_whitespace())
        .any(|(a, b)| {
            let (a, b) = (a.as_bytes(), b.as_bytes());
            a.len() == b.len()
                && a.len() > 1
                && matches!((a[0], b[0]), (b'+', b'-') | (b'-', b'+'))
                && a[1].is_ascii_alphabetic()
                && a[1..] == b[1..]
        })
}

/// Why a line does not join a group: it does not fit the group at all, or
/// it fits but the widened template would say something false of a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    Unfit,
    FalseClaim,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Piece<'t> {
    Literal(&'t [u8]),
    Space,
    Slot,
}

/// The template read as literals, whitespace runs and slots, in order,
/// without collecting them.
#[derive(Clone)]
struct Pieces<'t> {
    b: &'t [u8],
    at: usize,
}

impl<'t> Iterator for Pieces<'t> {
    type Item = Piece<'t>;

    fn next(&mut self) -> Option<Piece<'t>> {
        let (b, start) = (self.b, self.at);
        if start >= b.len() {
            return None;
        }
        let mark = VARIES_MARK.as_bytes();
        if b[start..].starts_with(mark) {
            self.at += mark.len();
            return Some(Piece::Slot);
        }
        let space = b[start].is_ascii_whitespace();
        let mut i = start + 1;
        while i < b.len()
            && b[i].is_ascii_whitespace() == space
            && (space || !b[i..].starts_with(mark))
        {
            i += 1;
        }
        self.at = i;
        Some(if space {
            Piece::Space
        } else {
            Piece::Literal(&b[start..i])
        })
    }
}

/// A small set of member positions; it spills to the heap only past its
/// inline room, which one-value slots almost never reach.
struct Positions {
    inline: [usize; 8],
    len: usize,
    spill: Vec<usize>,
}

impl Positions {
    fn new() -> Self {
        Self {
            inline: [0; 8],
            len: 0,
            spill: Vec::new(),
        }
    }

    fn insert(&mut self, at: usize) {
        if self.contains(at) {
            return;
        }
        if self.len < self.inline.len() {
            self.inline[self.len] = at;
            self.len += 1;
        } else {
            self.spill.push(at);
        }
    }

    fn contains(&self, at: usize) -> bool {
        self.inline[..self.len].contains(&at) || self.spill.contains(&at)
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn clear(&mut self) {
        self.len = 0;
        self.spill.clear();
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.inline[..self.len].iter().chain(&self.spill).copied()
    }
}

/// A byte a slot's value never holds outside quotes: whitespace (the next
/// word), a structural separator, or a quote that opens another value.
fn ends_a_bare_value(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b',' | b':' | b';' | b'=' | b'[' | b']' | b'{' | b'}' | b'"'
        )
}

/// Where one value read from `at` may end: nowhere (the slot reads
/// nothing), the close of one quoted string, or anywhere inside one bare
/// word that holds no separator. A colon between digits (`10:30:01`) is
/// part of the number, and a bracket pair glued to the word (`Unknown[13]`)
/// is part of the word, not a list.
fn value_ends(m: &[u8], at: usize, mut end: impl FnMut(usize)) {
    end(at);
    let escaped = m[at..].starts_with(b"\\\"");
    if escaped || m.get(at) == Some(&b'"') {
        let open = if escaped { 2 } else { 1 };
        let mut i = at + open;
        while i < m.len() {
            if escaped && m[i..].starts_with(b"\\\"") {
                end(i + 2);
                return;
            }
            if !escaped && m[i] == b'"' && m[i - 1] != b'\\' {
                end(i + 1);
                return;
            }
            i += 1;
        }
        return;
    }
    let mut depth = 0usize;
    let mut i = at;
    while i < m.len() {
        let digit = |k: usize| m.get(k).is_some_and(u8::is_ascii_digit);
        let inside_a_number = m[i] == b':' && i > at && digit(i - 1) && digit(i + 1);
        let opens_an_index = m[i] == b'[' && i > at;
        let closes_an_index = m[i] == b']' && depth > 0;
        if ends_a_bare_value(m[i]) && !inside_a_number && !opens_an_index && !closes_an_index {
            return;
        }
        if opens_an_index {
            depth += 1;
        } else if closes_an_index {
            depth -= 1;
        }
        i += 1;
        if !inside_a_number && depth == 0 {
            end(i);
        }
    }
}

fn space_run(m: &[u8], at: usize) -> usize {
    m[at..]
        .iter()
        .take_while(|b| b.is_ascii_whitespace())
        .count()
}

/// Whether a slot's value may end at `end`, judged by the piece after the
/// slot: an end the next piece cannot continue from is dropped at once,
/// unless the piece after that is a slot an empty reading may skip to.
fn end_can_continue(
    m: &[u8],
    end: usize,
    after: Option<Piece<'_>>,
    after2: Option<Piece<'_>>,
) -> bool {
    match after {
        None => end == m.len(),
        Some(Piece::Literal(text)) => m[end..].starts_with(text),
        Some(Piece::Space) => {
            after2 == Some(Piece::Slot) || m.get(end).is_some_and(u8::is_ascii_whitespace)
        }
        Some(Piece::Slot) => true,
    }
}

/// Whether two texts are equal once every run of whitespace counts as one:
/// what the slot reading below decides for a template without a slot.
fn same_but_for_space_runs(t: &[u8], m: &[u8]) -> bool {
    let (mut i, mut j) = (0, 0);
    while i < t.len() && j < m.len() {
        let (ts, ms) = (t[i].is_ascii_whitespace(), m[j].is_ascii_whitespace());
        if ts != ms {
            return false;
        }
        if ts {
            i += space_run(t, i);
            j += space_run(m, j);
        } else if t[i] == m[j] {
            i += 1;
            j += 1;
        } else {
            return false;
        }
    }
    i == t.len() && j == m.len()
}

/// Whether `template` reads true on `member` with every slot holding one
/// value: each literal is on the member in order (a run of whitespace
/// stands for any run), and each slot reads one quoted string, one bare
/// word without a separator, or nothing where whitespace stands beside it.
fn slots_read_one_value(template: &str, member: &str) -> bool {
    if template == member {
        return true;
    }
    if !template.contains(VARIES_MARK) {
        return same_but_for_space_runs(template.as_bytes(), member.as_bytes());
    }
    let m = member.as_bytes();
    let mut pieces = Pieces {
        b: template.as_bytes(),
        at: 0,
    };
    let mut before_prev = Positions::new();
    let mut prev = Positions::new();
    prev.insert(0);
    let mut next = Positions::new();
    let mut carry = false;
    let mut last: Option<Piece<'_>> = None;
    while let Some(piece) = pieces.next() {
        next.clear();
        if std::mem::take(&mut carry) {
            next.insert(0);
        }
        match piece {
            Piece::Literal(text) => {
                for at in prev.iter() {
                    if m[at..].starts_with(text) {
                        next.insert(at + text.len());
                    }
                }
            }
            Piece::Space => {
                for at in prev.iter() {
                    let run = space_run(m, at);
                    if run > 0 {
                        next.insert(at + run);
                    }
                }
            }
            Piece::Slot => {
                let mut ahead = pieces.clone();
                let (after, after2) = (ahead.next(), ahead.next());
                for at in prev.iter() {
                    value_ends(m, at, |end| {
                        if end_can_continue(m, end, after, after2) {
                            next.insert(end);
                        }
                    });
                }
                if last == Some(Piece::Space) {
                    for at in before_prev.iter() {
                        next.insert(at);
                    }
                } else if last.is_none() && after == Some(Piece::Space) {
                    carry = true;
                }
            }
        }
        if next.is_empty() && prev.is_empty() {
            return false;
        }
        std::mem::swap(&mut before_prev, &mut prev);
        std::mem::swap(&mut prev, &mut next);
        last = Some(piece);
    }
    prev.contains(m.len())
}

struct SharedAtoms<'a> {
    template: &'a str,
    member: &'a str,
    same_pci_addresses: Option<bool>,
    same_option_names: Option<bool>,
}

impl<'a> SharedAtoms<'a> {
    fn new(template: &'a str, member: &'a str) -> Self {
        Self {
            template,
            member,
            same_pci_addresses: None,
            same_option_names: None,
        }
    }

    fn keeps(&mut self, unit: &str) -> bool {
        use crate::normalize::{cli_option_names, pci_addresses};
        let (template, member) = (self.template, self.member);
        (is_whole_atom(pci_addresses(unit), unit)
            && *self
                .same_pci_addresses
                .get_or_insert_with(|| same_atoms(pci_addresses(template), pci_addresses(member))))
            || (is_whole_atom(cli_option_names(unit), unit)
                && *self.same_option_names.get_or_insert_with(|| {
                    same_atoms(cli_option_names(template), cli_option_names(member))
                }))
    }
}

fn is_whole_atom<'s>(mut atoms: impl Iterator<Item = regex::Match<'s>>, unit: &str) -> bool {
    atoms
        .next()
        .is_some_and(|m| m.start() == 0 && m.end() == unit.len())
}

fn same_atoms<'s>(
    ours: impl Iterator<Item = regex::Match<'s>>,
    theirs: impl Iterator<Item = regex::Match<'s>>,
) -> bool {
    ours.map(|m| m.as_str()).eq(theirs.map(|m| m.as_str()))
}

fn open_gap(units: &[(usize, usize)], len: usize, i: usize) -> Option<std::ops::Range<usize>> {
    let range = gap_between(units, len, i);
    (i == 0 || i == units.len() || !range.is_empty()).then_some(range)
}

fn absent_run_is_glued_to_a_kept_unit(
    units: &[(usize, usize)],
    len: usize,
    i: usize,
    absent: impl Fn(usize) -> bool,
) -> bool {
    let glued = |gap: usize| open_gap(units, len, gap).is_none();
    (glued(i) && !absent(i - 1)) || (glued(i + 1) && !absent(i + 1))
}

fn slot_opening(
    template: &str,
    spans: &[(usize, usize)],
    member: &str,
    member_spans: &[(usize, usize)],
    t: usize,
    (m0, m1): (usize, usize),
) -> Option<Edit> {
    if spans.is_empty() {
        return None;
    }
    let between = open_gap(spans, template.len(), t)?;
    let before = &member[open_gap(member_spans, member.len(), m0)?];
    let after = &member[open_gap(member_spans, member.len(), m1)?];
    let text = &template[between.clone()];
    if separator_bytes(text).next().is_some() {
        let with = if t == 0 {
            format!("{VARIES_MARK} ")
        } else if t == spans.len() {
            format!(" {VARIES_MARK}")
        } else {
            format!(" {VARIES_MARK} ")
        };
        return Some(Edit::Respace {
            at: between.start,
            len: between.len(),
            with,
        });
    }
    let parts_apart = (t == 0 || !before.is_empty()) && (t == spans.len() || !after.is_empty());
    Some(if parts_apart && text.strip_prefix(before) == Some(after) {
        Edit::Open {
            at: between.start + before.len(),
            unit_with_separator: VARIES_MARK.to_string(),
        }
    } else if t == 0 {
        Edit::Open {
            at: between.end,
            unit_with_separator: format!("{VARIES_MARK}{}", space_beside_slot(text, after)),
        }
    } else {
        Edit::Open {
            at: between.start,
            unit_with_separator: format!("{}{VARIES_MARK}", space_beside_slot(text, before)),
        }
    })
}

fn space_beside_slot<'m>(template_gap: &str, member_gap: &'m str) -> &'m str {
    if template_gap.is_empty()
        && !member_gap.is_empty()
        && separator_bytes(member_gap).next().is_none()
    {
        member_gap
    } else {
        " "
    }
}

fn apply_edits(template: &mut String, edits: &[Edit]) {
    for edit in edits.iter().rev() {
        match edit {
            Edit::Vary { at, len } => template.replace_range(*at..at + len, VARIES_MARK),
            Edit::Open {
                at,
                unit_with_separator,
            } => template.insert_str(*at, unit_with_separator),
            Edit::Respace { at, len, with } => template.replace_range(*at..at + len, with),
        }
    }
}

fn word_unit_spans(s: &str) -> Vec<(usize, usize)> {
    const VALUE_WORDS: usize = 3;
    let mut units: Vec<(usize, usize)> = Vec::with_capacity(16);
    let mut open = None;
    let close = |units: &mut Vec<(usize, usize)>, first: usize| {
        let quoted = &mut units[first..];
        if quoted.len() <= VALUE_WORDS {
            let &(at, len) = quoted.last().unwrap();
            quoted[0].1 = at + len - quoted[0].0;
            units.truncate(first + 1);
        }
    };
    for (at, len, odd_raw_quotes) in crate::patterns::word_spans_with_quote_parity(s) {
        units.push((at, len));
        if odd_raw_quotes {
            if let Some(first) = open.take() {
                close(&mut units, first);
            } else {
                open = Some(units.len() - 1);
            }
        }
    }
    if let Some(first) = open {
        close(&mut units, first);
    }
    units
}

fn cli_option_units(s: &str, units: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    let options: Vec<_> = crate::normalize::cli_option_names(s).collect();
    if options.is_empty() {
        return units;
    }
    let mut ranges: Vec<_> = options.iter().map(regex::Match::range).collect();
    let mut boundaries: Vec<_> = options.iter().flat_map(|m| [m.start(), m.end()]).collect();
    let (mut opening, mut escaped, mut option_index) = (None, false, 0);
    for (at, byte) in s.bytes().enumerate() {
        if byte == b'"' && !escaped {
            if let Some(start) = opening.take() {
                while option_index < options.len() && options[option_index].start() < start {
                    option_index += 1;
                }
                if option_index < options.len() && options[option_index].end() <= at {
                    ranges.push(start..at + 1);
                    boundaries.extend([start, start + 1, at, at + 1]);
                }
            } else {
                opening = Some(at);
            }
        }
        escaped = byte == b'\\' && !escaped;
    }
    ranges.sort_unstable_by_key(|range| range.start);
    boundaries.sort_unstable();
    boundaries.dedup();
    split_units_at(s, units, &ranges, &boundaries)
}

fn split_units_at(
    s: &str,
    units: Vec<(usize, usize)>,
    ranges: &[std::ops::Range<usize>],
    boundaries: &[usize],
) -> Vec<(usize, usize)> {
    let mut split = Vec::with_capacity(units.len() + boundaries.len());
    let (mut range_index, mut boundary_index) = (0, 0);
    for (at, len) in units {
        while range_index < ranges.len() && ranges[range_index].end <= at {
            range_index += 1;
        }
        if range_index == ranges.len() || ranges[range_index].start >= at + len {
            split.push((at, len));
            continue;
        }
        for (word_at, word_len) in word_spans(&s[at..at + len]) {
            let start = at + word_at;
            let end = start + word_len;
            let mut cursor = start;
            while boundary_index < boundaries.len() && boundaries[boundary_index] <= start {
                boundary_index += 1;
            }
            while boundary_index < boundaries.len() && boundaries[boundary_index] < end {
                let boundary = boundaries[boundary_index];
                split.push((cursor, boundary - cursor));
                cursor = boundary;
                boundary_index += 1;
            }
            split.push((cursor, end - cursor));
        }
    }
    split
}

/// A hash of the texts of `units` in order: two unit lists that read the
/// same text unit by unit have the same key.
pub(super) fn unit_texts_key(s: &str, units: &[(usize, usize)]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = ahash::AHasher::default();
    for &(at, len) in units {
        s[at..at + len].hash(&mut hasher);
    }
    hasher.finish()
}

pub(super) fn unit_spans(s: &str) -> Vec<(usize, usize)> {
    let mut units = word_unit_spans(s);
    if s.contains("HTTP/") {
        let requests: Vec<_> = crate::normalize::quoted_request_templates(s).collect();
        if !requests.is_empty() {
            let mut boundaries: Vec<_> = requests
                .iter()
                .flat_map(|(request, protocol)| {
                    let quote = usize::from(request.as_str().ends_with('"'));
                    [request.start() + 1, protocol.end(), request.end() - quote]
                })
                .collect();
            boundaries.dedup();
            let ranges: Vec<_> = requests
                .iter()
                .map(|(request, _)| request.range())
                .collect();
            units = split_units_at(s, units, &ranges, &boundaries);
        }
    }
    units = cli_option_units(s, units);
    if s.contains('(') {
        units = number_before_bracket_units(s, units);
    }
    let mut pci = crate::normalize::pci_addresses(s).peekable();
    if pci.peek().is_none() {
        return units;
    }
    let mut split = Vec::with_capacity(units.len() + 4);
    for (at, len) in units {
        let end = at + len;
        let mut cursor = at;
        while let Some(address) = pci.peek() {
            if address.start() >= end {
                break;
            }
            debug_assert!(address.start() >= cursor && address.end() <= end);
            if cursor < address.start() {
                split.push((cursor, address.start() - cursor));
            }
            split.push((address.start(), address.len()));
            cursor = address.end();
            pci.next();
        }
        if cursor < end {
            split.push((cursor, end - cursor));
        }
    }
    split
}

/// A unit that opens with a number glued to a bracket (`1(enp3s0)`) is two
/// units: the number and the bracketed name, so a slot over the number never
/// takes the bracket that separates them.
fn number_before_bracket_units(s: &str, units: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(units.len());
    for (at, len) in units {
        let unit = &s.as_bytes()[at..at + len];
        let digits = unit.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 && digits < len && unit[digits] == b'(' {
            out.push((at, digits));
            out.push((at + digits, len - digits));
        } else {
            out.push((at, len));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shifted_lines(
        left_len: usize,
        right_len: usize,
        shift: isize,
    ) -> (Vec<String>, Vec<String>) {
        let lead = |n: usize| (0..n).map(|i| format!("new{i}"));
        let word = |i: usize| format!("w{i}");
        let k = shift.unsigned_abs();
        if shift >= 0 {
            let left = (0..left_len).map(word).collect();
            let right = lead(k).chain((0..right_len - k).map(word)).collect();
            (left, right)
        } else {
            let left = lead(k).chain((0..left_len - k).map(word)).collect();
            let right = (0..right_len).map(word).collect();
            (left, right)
        }
    }

    #[test]
    fn a_template_holds_when_it_reads_true_character_by_character() {
        let template = r#"{"req":"put >> <VARIES>,"size":"22"}"#;
        let member = r#"{"req":"put >> range > >>","size":"22"}"#;
        assert!(
            template_holds(template, member),
            "the slot swallowed a quote, so the units differ, but read as text the template is true"
        );
        assert!(!template_holds(
            template,
            r#"{"req":"put >> range > >>","size":"23"}"#
        ));
        assert!(reads_as("a <VARIES> c <VARIES> e", "a b c d e"));
        assert!(!reads_as("a <VARIES> c <VARIES> e", "a b d c"));
        assert!(!reads_as("a <VARIES> c", "b a c"));
        assert!(reads_as("abc", "abc"));
        assert!(!reads_as("abc", "abcd"));
    }

    #[test]
    fn every_member_unit_is_shown_read_unit_by_unit() {
        assert!(
            shows_every_unit("x msg=<VARIES> y", "x msg=hello y"),
            "the unit reading alone, without the character reading beside it"
        );
        assert!(!shows_every_unit("x msg=<VARIES> y", "x text=hello y"));
        assert!(
            !shows_every_unit("x ab<VARIES>b y", "x ab y"),
            "the kept text on both sides needs room in one word, overlapping none"
        );
        assert!(
            shows_every_unit("x q=[<VARIES>] done", "x q=[a] done"),
            "a run of one unit"
        );
        assert!(
            shows_every_unit("x q=[<VARIES>] done", "x q=[a b c] done"),
            "a run of several units"
        );
        assert!(shows_every_unit("q=[<VARIES>] done", "q=[a b] done"));
        assert!(!shows_every_unit("x q=[<VARIES>] done", "x q=[a b] c done"));
        assert!(!shows_every_unit("x q=[<VARIES>]", "x q=[a b] c"));
        assert!(
            shows_every_unit("a <VARIES> b", "a b"),
            "a bare slot shows any run or none"
        );
        assert!(shows_every_unit("a <VARIES> b", "a x y b"));
        assert!(shows_every_unit("a <VARIES>", "a x y"));
        assert!(
            !shows_every_unit("a b", "a b c"),
            "nothing past the template's end is shown"
        );
        assert!(!shows_every_unit("a b", "a"));
    }

    #[test]
    fn kept_suffix_ends_on_a_char_boundary() {
        assert_eq!(
            kept_affixes("v=\"", ",é\"", "v=\"blue,©\""),
            (3, 1),
            "`é` and `©` share their last byte; the kept suffix must not split them"
        );
    }

    #[test]
    fn kept_affixes_keep_only_what_the_member_shares() {
        assert_eq!(kept_affixes("msg=", "", "msg=Connected"), (4, 0));
        assert_eq!(kept_affixes("10:", "", "11:08:43"), (0, 0));
        assert_eq!(
            kept_affixes("k8s:app.kubernetes.io/component=", "", "k8s:app=rook"),
            (4, 0),
            "cut back to the last delimiter the two share"
        );
        assert_eq!(kept_affixes("a=b:", ")", "a=c)"), (2, 1));
        assert_eq!(kept_affixes("slot[", "]", "slot[2]"), (5, 1));
        assert_eq!(kept_affixes("slot[", "]", "slot[2"), (5, 0));
        assert_eq!(
            kept_affixes("key=", "", "key="),
            (0, 0),
            "a member that is the prefix alone leaves no byte for the slot"
        );
    }

    #[test]
    fn a_slot_keeps_both_quotes_of_a_pair_or_neither() {
        assert_eq!(
            marked(
                r#"pull image="cache:8.2.1" node=n1"#,
                r#"pull image="cache:8.2.7" node=n1"#
            ),
            r#"pull image="cache:<VARIES>" node=n1"#,
            "the closing quote stays out of the slot, paired with the opening one"
        );
        assert_eq!(
            marked(
                r#"x msg="Failed to sync the pod now" y"#,
                r#"x msg="Passed to sync the pod now" y"#
            ),
            r#"x msg="<VARIES> to sync the pod now" y"#,
            "a quoted sentence's opening quote stays beside the slot"
        );
        assert_eq!(
            marked(
                r#"x msg="sync failed for [alpha]" y"#,
                r#"x msg="sync failed for [beta]" y"#
            ),
            r#"x msg="sync failed for [<VARIES>]" y"#,
            "and its closing quote, with the closers before it"
        );
        assert_eq!(
            marked(
                r#"x err="failed for pod=a1(u)\"" pod="n/p""#,
                r#"x err="failed for pod=b2(u)\"" pod="n/p""#
            ),
            r#"x err="failed for pod=<VARIES>)\"" pod="n/p""#,
            "a backslash travels with the quote it escapes"
        );
        assert_eq!(
            marked(r#"x key="v1" y"#, r#"x key="v2" y"#),
            "x key=<VARIES> y",
            "a whole quoted value is covered whole"
        );
        assert_eq!(
            marked(r#"x image="cache:<VARIES>" y"#, r#"x image="other" y"#),
            r#"x image="<VARIES>" y"#,
            "a slot that widens keeps its quotes paired too"
        );
        assert_eq!(
            balance_quotes("[a]\"", "[b]", 1, 0),
            (1, 0),
            "a unit whose own quote has no partner, against a member without it, is left as it was"
        );
        assert!(!unpaired_quote(r#"a\"b\""#, 0, 6));
        assert!(unpaired_quote(r#"a\"b""#, 0, 5));
    }

    #[test]
    fn word_alignment_drops_a_left_word_to_reach_a_later_match() {
        assert_eq!(
            align_words(&["a", "a"], &["b", "a", "a"]),
            vec![Some(1), Some(2)]
        );
        assert_eq!(
            align_words(&["a", "a"], &["b", "a", "b"]),
            vec![None, Some(1)]
        );
        assert_eq!(align_words(&["a"], &["b", "b", "a"]), vec![Some(2)]);
        assert_eq!(
            align_words(&["a", "z", "b"], &["b", "a"]),
            vec![None, None, Some(0)]
        );
        assert_eq!(
            align_words(&["a", "b"], &["x", "a", "b", "a", "b"]),
            vec![Some(1), Some(2)]
        );
    }

    #[test]
    fn word_alignment_is_an_lcs_with_its_documented_tie_break() {
        let same = align_words(&["a", "b"], &["a", "b"]);
        assert_eq!(same, vec![Some(0), Some(1)]);
        let skip = align_words(&["a", "b", "c", "d"], &["a", "c", "d"]);
        assert_eq!(skip, vec![Some(0), None, Some(1), Some(2)]);
        let insert = align_words(&["x", "b", "y"], &["b"]);
        assert_eq!(insert, vec![None, Some(0), None]);
        let tie = align_words(&["a", "b"], &["b", "a", "c"]);
        assert_eq!(
            tie,
            vec![None, Some(0)],
            "a tie drops the left word first, the documented choice"
        );
        let rep = align_words(&["k", "v", "k", "w"], &["k", "w"]);
        assert_eq!(
            rep,
            vec![Some(0), None, None, Some(1)],
            "repeated words align in order, never crossing"
        );
        assert!(
            alignable(MAX_ALIGN_WORDS, MAX_ALIGN_WORDS - 1),
            "the cap is inclusive on both sides"
        );
        assert!(alignable(MAX_ALIGN_WORDS, 1));
        assert!(alignable(1, MAX_ALIGN_WORDS));
        assert!(!alignable(MAX_ALIGN_WORDS + 1, 1));
        assert!(!alignable(1, MAX_ALIGN_WORDS + 1));
        let bigger: Vec<&str> = std::iter::repeat_n("w", MAX_ALIGN_WORDS + 1).collect();
        let mut by_position = vec![None; MAX_ALIGN_WORDS + 1];
        by_position[0] = Some(0);
        assert_eq!(
            align_words(&bigger, &["v"]),
            by_position,
            "past the cap and outside the band, units pair by position"
        );
        assert_eq!(align_words(&["v"], &bigger), vec![Some(0)]);
    }

    #[test]
    fn long_lines_align_within_the_band_and_no_further() {
        let over = MAX_ALIGN_WORDS + 1;
        assert!(alignable(over, over));
        assert!(alignable(over + 40, over + 40));
        assert!(alignable(over, over + ALIGN_BAND));
        assert!(alignable(over + ALIGN_BAND, over));
        assert!(!alignable(over, over + ALIGN_BAND + 1));
        assert!(!alignable(over + ALIGN_BAND + 1, over));
        assert!(
            alignable(MAX_ALIGN_WORDS, MAX_ALIGN_WORDS + ALIGN_BAND),
            "one side at the cap, the other past it: the band decides"
        );
        assert!(!alignable(
            MAX_ALIGN_WORDS,
            MAX_ALIGN_WORDS + ALIGN_BAND + 1
        ));
        assert!(
            alignable(MAX_ALIGN_WORDS, MAX_ALIGN_WORDS - ALIGN_BAND - 1),
            "both inside the cap: exact, whatever the difference"
        );
        let words: Vec<String> = (0..MAX_ALIGN_WORDS).map(|i| format!("w{i}")).collect();
        let full: Vec<&str> = words.iter().map(String::as_str).collect();
        let short: Vec<&str> = full[ALIGN_BAND + 1..].to_vec();
        let aligned = align_words(&full, &short);
        assert_eq!(
            aligned[..=ALIGN_BAND],
            vec![None; ALIGN_BAND + 1],
            "inside the cap the exact table runs, not the band"
        );
        for (i, slot) in aligned.iter().enumerate().skip(ALIGN_BAND + 1) {
            assert_eq!(*slot, Some(i - ALIGN_BAND - 1));
        }
    }

    #[test]
    fn a_long_line_with_inserted_units_pairs_every_other_unit() {
        let words: Vec<String> = (0..400).map(|i| format!("u{i}")).collect();
        let line: Vec<&str> = words.iter().map(String::as_str).collect();
        for at in [0, 1, 199, 398, 399] {
            let mut shorter = line.clone();
            shorter.remove(at);
            let expect: Vec<Option<usize>> = (0..400)
                .map(|i| match i.cmp(&at) {
                    std::cmp::Ordering::Less => Some(i),
                    std::cmp::Ordering::Equal => None,
                    std::cmp::Ordering::Greater => Some(i - 1),
                })
                .collect();
            assert_eq!(align_words(&line, &shorter), expect, "dropped at {at}");
            let back: Vec<Option<usize>> =
                (0..399).map(|i| Some(i + usize::from(i >= at))).collect();
            assert_eq!(align_words(&shorter, &line), back, "inserted at {at}");
        }
        let mut gap = line.clone();
        gap.drain(100..100 + ALIGN_BAND);
        let aligned = align_words(&line, &gap);
        assert_eq!(
            aligned.iter().filter(|a| a.is_none()).count(),
            ALIGN_BAND,
            "the band's whole width gone from one place leaves exactly those units unpaired"
        );
        assert!(aligned[100..100 + ALIGN_BAND].iter().all(Option::is_none));
        assert_eq!(aligned[100 + ALIGN_BAND], Some(100));
    }

    #[test]
    fn shared_affixes_keep_the_field_name_and_the_closing_brackets_only() {
        assert_eq!(shared_affixes("msg=Connecting", "msg=Connected"), (4, 0));
        assert_eq!(shared_affixes("slot[1]", "slot[2]"), (5, 1));
        assert_eq!(shared_affixes("on(1)", "on(22)"), (3, 1));
        assert_eq!(
            shared_affixes(r#""NodeName":"a""#, r#""NodeName":"b""#),
            (11, 0)
        );
        assert_eq!(shared_affixes("alpha", "beta"), (0, 0));
        assert_eq!(
            shared_affixes("k=", "k="),
            (0, 0),
            "the prefix stops one short of the whole word, so a value is never empty"
        );
        assert_eq!(shared_affixes("a=x", "a=x"), (2, 0));
        assert_eq!(
            shared_affixes("]]]", "]]]"),
            (0, 2),
            "the suffix stops one short too, even when every byte is a bracket"
        );
        assert_eq!(shared_affixes("x]]", "y]]"), (0, 2));
    }

    #[test]
    fn shared_affixes_keep_the_text_glued_after_a_number() {
        assert_eq!(
            shared_affixes(r"a.php:36\nStack", r"a.php:112\nStack"),
            (6, 7),
            "the escaped newline and the word after it stay beside the number"
        );
        assert_eq!(
            shared_affixes(r"a.php:112\nStack", r"a.php:42\nStack"),
            (6, 7),
            "a last digit both numbers share stays in the slot"
        );
        assert_eq!(
            shared_affixes(r"a.php:<NUMBER>\nStack", r"a.php:36\nStack"),
            (6, 7)
        );
        assert_eq!(
            shared_affixes("at:36Stack", "at:112Stack"),
            (3, 0),
            "a letter glued to the digits makes a word, not a number"
        );
        assert_eq!(
            shared_affixes(r"at:36\nStack", r"at:x6\nStack"),
            (3, 0),
            "both values must be numbers"
        );
        assert_eq!(
            shared_affixes("ra0", "rai0"),
            (0, 0),
            "an interface name ending in a shared digit is a word: no tail is kept"
        );
    }

    #[test]
    fn short_quoted_runs_share_one_unit_even_when_the_last_is_unclosed() {
        let s = r#"x y "a b c" "d e f g" "h i"#;
        let words: Vec<_> = word_unit_spans(s)
            .into_iter()
            .map(|(at, len)| &s[at..at + len])
            .collect();
        assert_eq!(
            words,
            [
                "x",
                "y",
                r#""a b c""#,
                r#""d"#,
                "e",
                "f",
                r#"g""#,
                r#""h i"#
            ]
        );
    }

    #[test]
    fn a_number_glued_to_a_bracket_is_a_unit_of_its_own() {
        let s = "port 1(enp3s0f1) up";
        assert_eq!(unit_spans(s), [(0, 4), (5, 1), (6, 10), (17, 2)]);
        assert_eq!(
            number_before_bracket_units(s, vec![(0, 4), (5, 11), (17, 2)]),
            vec![(0, 4), (5, 1), (6, 10), (17, 2)]
        );
        let s = "x (eth0) 12 y";
        assert_eq!(
            number_before_bracket_units(s, vec![(0, 1), (2, 6), (9, 2), (12, 1)]),
            vec![(0, 1), (2, 6), (9, 2), (12, 1)],
            "a bracket without a number, and a number without a bracket, stay whole"
        );
    }

    #[test]
    fn shared_affix_bounds_bind_on_the_shorter_side() {
        assert!(alignable(MAX_ALIGN_WORDS - 1, MAX_ALIGN_WORDS));
        assert_eq!(
            shared_affixes("k=", "k=x"),
            (0, 0),
            "the whole shorter word is never a prefix"
        );
        assert_eq!(shared_affixes("k=x", "k="), (0, 0));
        assert_eq!(
            shared_affixes("]]", "]]]"),
            (0, 1),
            "brackets stop one short of the shorter word"
        );
        assert_eq!(shared_affixes("]]]", "]]"), (0, 1));
        assert_eq!(
            shared_affixes("f(())", "f((x))"),
            (3, 1),
            "prefix and suffix are kept together"
        );
        assert_eq!(shared_affixes("f((x))", "f(())"), (3, 1));
    }

    mod alignment_properties {
        use super::*;
        use proptest::collection::vec as pvec;
        use proptest::prelude::*;

        fn exact_with_path(left: &[&str], right: &[&str]) -> (Vec<Option<usize>>, Vec<isize>) {
            let (rows, cols) = (left.len(), right.len());
            let mut lcs = vec![vec![0usize; cols + 1]; rows + 1];
            for i in (0..rows).rev() {
                for j in (0..cols).rev() {
                    lcs[i][j] = if left[i] == right[j] {
                        lcs[i + 1][j + 1] + 1
                    } else {
                        lcs[i + 1][j].max(lcs[i][j + 1])
                    };
                }
            }
            let mut out = vec![None; rows];
            let mut path = vec![0isize];
            let (mut i, mut j) = (0, 0);
            while i < rows && j < cols {
                if left[i] == right[j] {
                    out[i] = Some(j);
                    i += 1;
                    j += 1;
                } else if lcs[i + 1][j] >= lcs[i][j + 1] {
                    i += 1;
                } else {
                    j += 1;
                }
                path.push(j as isize - i as isize);
            }
            (out, path)
        }

        fn arb_pair() -> impl Strategy<Value = (Vec<&'static str>, Vec<&'static str>)> {
            const WORDS: [&str; 3] = ["a", "b", "c"];
            (
                pvec(0..3usize, 0..24),
                pvec((0..3u8, any::<prop::sample::Index>(), 0..3usize), 0..5),
            )
                .prop_map(|(base, edits)| {
                    let left: Vec<&str> = base.iter().map(|&w| WORDS[w]).collect();
                    let mut right = left.clone();
                    for (op, at, w) in edits {
                        let n = right.len();
                        match op {
                            0 => right.insert(at.index(n + 1), WORDS[w]),
                            1 if n > 0 => {
                                right.remove(at.index(n));
                            }
                            _ if n > 0 => right[at.index(n)] = WORDS[w],
                            _ => {}
                        }
                    }
                    (left, right)
                })
        }

        proptest! {
            #[test]
            fn banded_alignment_is_the_exact_one_whenever_its_path_fits(
                (left, right) in arb_pair(),
                band in 1..4usize,
            ) {
                prop_assume!(left.len().abs_diff(right.len()) <= band);
                let (exact, path) = exact_with_path(&left, &right);
                prop_assert_eq!(&align_exact(&left, &right), &exact);
                let d = right.len() as isize - left.len() as isize;
                let (lo, hi) = (d.min(0) - band as isize, d.max(0) + band as isize);
                let banded = align_banded(&left, &right, band);
                if path.iter().all(|k| (lo..=hi).contains(k)) {
                    prop_assert_eq!(&banded, &exact);
                }
                let mut last = None;
                for (i, slot) in banded.iter().enumerate() {
                    if let Some(j) = *slot {
                        prop_assert_eq!(left[i], right[j], "any band pairs only equal words");
                        prop_assert!(last.is_none_or(|l| j > l), "any band pairs words in order");
                        last = Some(j);
                    }
                }
            }

            #[test]
            fn a_band_as_wide_as_the_table_is_the_exact_alignment((left, right) in arb_pair()) {
                let band = left.len().max(right.len()).max(1);
                prop_assert_eq!(align_banded(&left, &right, band), align_exact(&left, &right));
            }
        }
    }

    #[test]
    fn a_kept_prefix_the_member_carries_whole_stays_whole_without_a_delimiter() {
        assert_eq!(
            kept_affixes("ab", "", "abc"),
            (2, 0),
            "the member has the whole prefix and a byte more, so the prefix stays whole with no delimiter to cut back to"
        );
    }

    #[test]
    fn a_kept_suffix_leaves_the_slot_at_least_one_byte_of_the_member() {
        assert_eq!(
            kept_affixes("a=", "bc", "a=bc"),
            (2, 1),
            "a= and bc would cover all of a=bc: the suffix gives back b"
        );
        assert_eq!(kept_affixes("a=", "x", "a=x"), (2, 0));
        assert_eq!(
            kept_affixes("f(", "x)", "f(ax)"),
            (2, 2),
            "with room to spare the whole suffix is compared from its end"
        );
    }

    #[test]
    fn an_escaped_quote_after_an_opening_quote_leaves_that_quote_unpaired() {
        assert!(
            unpaired_quote(r#""a\""#, 0, 4),
            "the quote at 0 is unescaped and the one at 3 is escaped: an odd unescaped count"
        );
    }

    #[test]
    fn a_slot_starting_at_an_escaped_quote_does_not_take_the_backslash_before_it() {
        assert_eq!(
            balance_quotes(r#"a\"b"#, r#"a\"xx\"b"#, 2, 0),
            (3, 0),
            "the backslash belongs to the kept prefix, and the quote joins it"
        );
    }

    #[test]
    fn a_slot_whose_only_quote_opens_it_keeps_that_quote_in_the_prefix() {
        assert_eq!(
            balance_quotes(r#"x"ab"#, r#"x"zz"ab"#, 1, 0),
            (2, 0),
            "the quote opens the slot, so it is read from the opening side, not taken as a closer"
        );
    }

    #[test]
    fn closers_after_a_closing_quote_stop_one_byte_short_of_the_template() {
        assert_eq!(
            balance_quotes(r#"k="))""#, r#"k="a)))""#, 3, 0),
            (3, 2),
            "the quote and one ) join the suffix; the other ) stays, as the slot may not be empty"
        );
    }

    #[test]
    fn closers_after_a_closing_quote_stop_one_byte_short_of_the_member() {
        assert_eq!(balance_quotes(r#"k="a)))""#, r#"k="))""#, 3, 0), (3, 2));
    }

    #[test]
    fn an_opening_quote_at_the_slot_end_is_not_kept_beside_it() {
        assert_eq!(
            balance_quotes(r#"k=v"]"#, r#"k=v"zz]"#, 2, 1),
            (2, 1),
            "keeping the quote would empty the slot, so the slot stays as it was"
        );
    }

    #[test]
    fn an_opening_quote_is_kept_only_where_the_member_has_a_byte_after_it() {
        assert_eq!(
            balance_quotes(r#"k="ab]"#, r#"k="]"#, 2, 1),
            (2, 1),
            "k=\" kept with ] would leave the four-byte member nothing for the slot"
        );
        assert_eq!(
            balance_quotes(r#"k="ab]"#, r#"j="xyz]"#, 2, 1),
            (2, 1),
            "a member that does not open the same way keeps nothing more either"
        );
    }

    #[test]
    fn a_whole_quoted_value_is_cut_after_its_field_delimiter() {
        assert_eq!(
            balance_quotes(r#"k="v1")"#, "k=v2)", 4, 1),
            (2, 1),
            "neither quote can stay beside the slot: it covers the whole quoted value and the suffix keeps )"
        );
    }

    #[test]
    fn a_suffix_holding_the_partner_quote_is_given_up_to_the_slot() {
        assert_eq!(
            balance_quotes(r#"a"b""#, "x", 0, 1),
            (0, 0),
            "the quotes pair only once the slot takes the suffix"
        );
    }

    #[test]
    fn units_in_a_gap_pair_in_order_when_both_sides_have_as_many() {
        let tmpl = ["a", "x", "y", "c"];
        let mem = ["a", "p", "q", "c"];
        let aligned = [Some(0), None, None, Some(3)];
        assert_eq!(
            unit_ranges(&tmpl, &mem, &aligned),
            UnitRanges {
                stands_for: vec![Some((0, 1)), Some((1, 2)), Some((2, 3)), Some((3, 4))],
                unshown: vec![]
            }
        );
    }

    #[test]
    fn a_gap_at_the_end_of_the_template_reads_the_rest_of_the_member() {
        let tmpl = ["a", "x"];
        let mem = ["a", "p", "q"];
        assert_eq!(
            unit_ranges(&tmpl, &mem, &[Some(0), None]),
            UnitRanges {
                stands_for: vec![Some((0, 1)), Some((1, 3))],
                unshown: vec![]
            }
        );
    }

    #[test]
    fn either_side_past_the_cap_makes_the_band_decide() {
        for (left_len, right_len, shift) in [
            (MAX_ALIGN_WORDS, MAX_ALIGN_WORDS + 4, 20),
            (MAX_ALIGN_WORDS + 4, MAX_ALIGN_WORDS, -20),
        ] {
            let (left, right) = shifted_lines(left_len, right_len, shift);
            let left: Vec<&str> = left.iter().map(String::as_str).collect();
            let right: Vec<&str> = right.iter().map(String::as_str).collect();
            let banded = align_banded(&left, &right, ALIGN_BAND);
            assert_ne!(
                banded,
                align_exact(&left, &right),
                "the exact path lies outside the band, so the two disagree"
            );
            assert_eq!(align_words(&left, &right), banded, "{left_len} {right_len}");
        }
    }

    #[test]
    fn a_side_exactly_at_the_cap_is_still_aligned_exactly() {
        let (left, right) = shifted_lines(MAX_ALIGN_WORDS - 6, MAX_ALIGN_WORDS, 20);
        let left: Vec<&str> = left.iter().map(String::as_str).collect();
        let right: Vec<&str> = right.iter().map(String::as_str).collect();
        let exact = align_exact(&left, &right);
        assert_eq!(exact[0], Some(20));
        assert_ne!(exact, align_banded(&left, &right, ALIGN_BAND));
        assert_eq!(align_words(&left, &right), exact);
    }

    #[test]
    fn a_path_on_the_edge_of_the_band_is_inside_it() {
        let (left, right) = shifted_lines(30, 30, ALIGN_BAND as isize);
        let left: Vec<&str> = left.iter().map(String::as_str).collect();
        let right: Vec<&str> = right.iter().map(String::as_str).collect();
        let exact = align_exact(&left, &right);
        assert_eq!(exact[0], Some(ALIGN_BAND));
        assert_eq!(align_banded(&left, &right, ALIGN_BAND), exact);
    }

    #[test]
    fn two_long_lines_too_unlike_to_align_call_for_no_edit() {
        let words: Vec<String> = (0..300).map(|i| format!("w{i}")).collect();
        let template = words.join(" ");
        let longer = format!("{template} {}", words[..=ALIGN_BAND].join(" "));
        assert_eq!(template_edits(&template, &longer), None);
    }

    #[test]
    fn a_slot_opens_only_where_the_run_is_set_apart_on_both_lines() {
        let open = |at: usize, text: &str| {
            Some(Edit::Open {
                at,
                unit_with_separator: text.to_string(),
            })
        };
        let member = ("a b c", [(0, 1), (2, 1), (4, 1)]);
        assert_eq!(
            slot_opening("abcdefg", &[(0, 3), (3, 4)], member.0, &member.1, 1, (1, 2)),
            None,
            "template units 0 and 1 touch: nowhere to put a unit between them"
        );
        assert_eq!(
            slot_opening(
                "abc defg",
                &[(0, 3), (4, 4)],
                member.0,
                &member.1,
                1,
                (1, 2)
            ),
            open(3, " <VARIES>")
        );
        let template = ("a c", [(0, 1), (2, 1)]);
        assert_eq!(
            slot_opening(
                template.0,
                &template.1,
                "ab c",
                &[(0, 1), (1, 1), (3, 1)],
                1,
                (1, 2)
            ),
            None,
            "the run touches the member unit before it"
        );
        assert_eq!(
            slot_opening(
                template.0,
                &template.1,
                "a bc",
                &[(0, 1), (2, 1), (3, 1)],
                1,
                (1, 2)
            ),
            None,
            "the run touches the member unit after it"
        );
        assert_eq!(
            slot_opening("a", &[(0, 1)], "x;a", &[(0, 1), (2, 1)], 0, (0, 1)),
            open(0, "<VARIES>;"),
            "in front of the first unit nothing needs a gap"
        );
        assert_eq!(
            slot_opening("a", &[(0, 1)], "a;x", &[(0, 1), (2, 1)], 1, (1, 2)),
            open(1, ";<VARIES>"),
            "past the last unit nothing needs a gap"
        );
        assert_eq!(
            slot_opening("a", &[(0, 1)], "x", &[(0, 1)], 0, (0, 1)),
            open(0, "<VARIES> "),
            "a run that is the whole member has no separator of its own to use"
        );
        assert_eq!(
            slot_opening("a", &[(0, 1)], "x", &[(0, 1)], 1, (0, 1)),
            open(1, " <VARIES>")
        );
        assert_eq!(
            slot_opening("", &[], "x", &[(0, 1)], 0, (0, 1)),
            None,
            "an empty template has no unit to open a slot beside"
        );
    }

    #[test]
    fn an_opened_slot_takes_the_separators_of_its_gap_with_it() {
        assert_eq!(
            slot_opening("a {}", &[(0, 1)], "a {x}", &[(0, 1), (3, 1)], 1, (1, 2)),
            Some(Edit::Respace {
                at: 1,
                len: 3,
                with: format!(" {VARIES_MARK}")
            }),
            "past the last unit the gap's braces go, as they would from the member that has x"
        );
        assert_eq!(
            marked("GRPC response: {}", r#"GRPC response: {"size":7}"#),
            "GRPC response: <VARIES>"
        );
        assert_eq!(
            marked(r#"GRPC response: {"size":7}"#, "GRPC response: {}"),
            "GRPC response: <VARIES>",
            "the same template in the other order"
        );
        assert_eq!(
            marked("{a}", "{x,a}"),
            "<VARIES> a}",
            "in front of the first unit the leading brace goes too"
        );
        assert_eq!(marked("{x,a}", "{a}"), "<VARIES> a}");
        assert_eq!(marked("{a}", "x{a}"), "<VARIES> a}");
    }

    #[test]
    fn a_slot_inside_a_quoted_value_keeps_the_words_every_member_shares() {
        assert_eq!(
            marked(
                r#"reply response="count:0 ok" key=alpha"#,
                r#"reply response="count:12 ok" key=alpha"#
            ),
            r#"reply response="count:<VARIES> ok" key=alpha"#
        );
        assert_eq!(
            marked(
                r#"reply response="0 ok" key=alpha"#,
                r#"reply response="12 ok" key=alpha"#
            ),
            r#"reply response="<VARIES> ok" key=alpha"#,
            "both quotes and the shared word stay on the line"
        );
        assert_eq!(
            marked(
                r#"reply response="count:<VARIES> ok" key=alpha"#,
                r#"reply response="count:7 bad" key=alpha"#
            ),
            r#"reply response="count:<VARIES>" key=alpha"#,
            "a member that ends the value in another word keeps only the closing quote"
        );
        assert_eq!(shared_affixes(r#"r="0 ok""#, r#"r="12 ok""#), (2, 4));
        assert_eq!(
            kept_affixes("r=\"", " ok\"", "r=\"5 ok\""),
            (3, 4),
            "a member that shares the whole kept tail keeps it"
        );
        assert_eq!(
            kept_affixes("r=\"", " a ok\"", "r=\"5 b ok\""),
            (2, 4),
            "a partly shared tail keeps the words the member shares"
        );
        assert_eq!(
            kept_affixes("r=\"", " ok\"", "r=\"5 xok\""),
            (2, 0),
            "a tail shared only part-way into a word is cut back to the start of a word"
        );
        assert_eq!(
            kept_affixes("slot[", "\"]", "slot[2]"),
            (5, 1),
            "a tail with no word in it still keeps its closing brackets"
        );
    }

    #[test]
    fn a_tail_shared_from_inside_a_word_keeps_the_words_after_it_and_its_brackets() {
        assert_eq!(
            kept_affixes("r=\"", " ak ok\"", "r=\"5 bk ok\""),
            (2, 4),
            "the shared tail k ok\" starts inside a word: only ok\" stays"
        );
        assert_eq!(
            kept_affixes("f(", " x)", "f(ab)"),
            (2, 1),
            "a tail with words keeps the closing bracket the member shares"
        );
    }

    #[test]
    fn a_slot_last_on_the_line_holds_only_where_its_separator_does() {
        assert!(separators_beside_slots_hold("a,<VARIES>", "a,x"));
        assert!(
            !separators_beside_slots_hold("a,<VARIES>", "a"),
            "a member that ends at a lacks the comma the slot keeps"
        );
    }

    #[test]
    fn a_unit_lacked_before_a_comma_takes_the_comma_with_it() {
        assert_eq!(
            marked("set a=1 b=2, c=3 done", "set a=1 c=3 done"),
            "set a=1 <VARIES> c=3 done"
        );
    }

    #[test]
    fn a_slot_opens_between_the_spaces_of_a_wide_gap() {
        assert_eq!(
            slot_opening(
                "abc  defg",
                &[(0, 3), (5, 4)],
                "a b c",
                &[(0, 1), (2, 1), (4, 1)],
                1,
                (1, 2)
            ),
            Some(Edit::Open {
                at: 4,
                unit_with_separator: VARIES_MARK.to_string(),
            }),
            "the member's space before and after the run are the template's two spaces"
        );
    }

    #[test]
    fn a_colon_both_words_end_with_stays_beside_the_slot() {
        assert_eq!(shared_affixes("v1.Secret:", "v1.Pod:"), (0, 1));
        assert_eq!(
            marked(
                r#"x err="open alpha denied" y"#,
                r#"x err="open bravo denied" y"#
            ),
            r#"x err="open <VARIES> denied" y"#,
            "the words a quoted run shares stay beside the one word that varies"
        );
        assert_eq!(
            marked(
                r#"x err="open \"alpha\" denied" y"#,
                r#"x err="open \"bravo\" denied" y"#
            ),
            r#"x err="open <VARIES> denied" y"#
        );
        assert_eq!(
            marked(r#"x e="a:{k},n:47,t:on" y"#, r#"x e="a:{k},n:48,t:on" y"#),
            r#"x e="a:{k},n:<VARIES>,t:on" y"#,
            "inside a quoted list the slot ends at the comma"
        );
        assert_eq!(
            marked("list v1.Secret: Get", "list v1.Pod: Get"),
            "list <VARIES>: Get"
        );
    }

    #[test]
    fn a_slot_reading_stops_where_one_value_stops() {
        assert!(
            !sign_flipped("a + b", "a - b"),
            "a lone sign is not a marked word"
        );
        assert!(!slots_read_one_value("k=<VARIES> z", r#"k="abc z"#));
        assert!(slots_read_one_value("k=<VARIES> z", r#"k="a\"b" z"#));
        assert!(!slots_read_one_value("n1<VARIES> z", "n1:5 z"));
        assert!(!slots_read_one_value("k <VARIES> z", "k a:5 z"));
        assert!(!slots_read_one_value("k <VARIES> z", "k 5:a z"));
        assert!(!slots_read_one_value("job <VARIES>30 x", "job 10:30 x"));
        assert!(!slots_read_one_value("fail <VARIES>3] x", "fail U[13] x"));
        assert!(slots_read_one_value("worker <VARIES>", "worker c3"));
        assert!(!slots_read_one_value("a<VARIES> a", "a"));
        assert!(
            slots_read_one_value("a <VARIES> <VARIES>x", "a bx"),
            "an end the next whitespace cannot follow is kept when the empty slot after it may be skipped"
        );
    }

    #[test]
    fn a_sign_flip_is_another_event() {
        assert!(sign_flipped("x # +sdown w", "x # -sdown w"));
        assert!(!sign_flipped("x # +sdown w", "x # +odown w"));
        assert!(!sign_flipped("delta +5 ok", "delta -5 ok"));
        assert!(sign_flipped("+  key: alpha 12", "-  key: alpha 14"));
        assert!(sign_flipped("- key: v", "+ key: v"));
        assert!(!sign_flipped("+  key: alpha 12", "+  key: alpha 14"));
        assert_eq!(
            admitted_edits(
                "x # +sdown watcher a1",
                "x # +sdown watcher a1",
                "x # -sdown watcher b2"
            ),
            None
        );
    }
}
