use crate::briefing::{Clock, Grid, HISTOGRAM_BUCKET_CAP};
use serde::Serialize;

#[derive(Debug, Default)]
pub(super) enum Timeline {
    #[default]
    Empty,
    One(i64, Clock),
    Many(Box<Counts>),
    Mixed,
}

#[derive(Debug, Clone)]
pub(super) struct Counts {
    clock: Clock,
    width: u64,
    sorted_keys: Vec<(i64, u64)>,
    min: i64,
    max: i64,
    total: u64,
}

impl Counts {
    fn new(epoch: i64, clock: Clock) -> Self {
        Self {
            clock,
            width: 1,
            sorted_keys: vec![(epoch, 1)],
            min: epoch,
            max: epoch,
            total: 1,
        }
    }

    fn record(&mut self, epoch: i64) {
        self.min = self.min.min(epoch);
        self.max = self.max.max(epoch);
        self.total += 1;
        let key = epoch.div_euclid(self.width as i64);
        match self.sorted_keys.last_mut() {
            Some((last, count)) if *last == key => *count += 1,
            Some((last, _)) if *last < key => self.sorted_keys.push((key, 1)),
            _ => match self.sorted_keys.binary_search_by_key(&key, |&(k, _)| k) {
                Ok(at) => self.sorted_keys[at].1 += 1,
                Err(at) => self.sorted_keys.insert(at, (key, 1)),
            },
        }
        self.double_width_until_under_cap();
    }

    fn double_width_until_under_cap(&mut self) {
        while self.sorted_keys.len() > HISTOGRAM_BUCKET_CAP {
            self.double_width();
        }
    }

    fn double_width(&mut self) {
        self.width *= 2;
        let mut out: Vec<(i64, u64)> = Vec::with_capacity(self.sorted_keys.len() / 2 + 1);
        for &(key, count) in &self.sorted_keys {
            let key = key.div_euclid(2);
            match out.last_mut() {
                Some((last, c)) if *last == key => *c += count,
                _ => out.push((key, count)),
            }
        }
        self.sorted_keys = out;
    }

    fn merge(&mut self, mut other: Counts) {
        while self.width < other.width {
            self.double_width();
        }
        while other.width < self.width {
            other.double_width();
        }
        let mut out = Vec::with_capacity(self.sorted_keys.len() + other.sorted_keys.len());
        let (mut a, mut b) = (
            self.sorted_keys.iter().peekable(),
            other.sorted_keys.iter().peekable(),
        );
        loop {
            match (a.peek(), b.peek()) {
                (Some(&&(ka, ca)), Some(&&(kb, cb))) => match ka.cmp(&kb) {
                    std::cmp::Ordering::Equal => {
                        out.push((ka, ca + cb));
                        a.next();
                        b.next();
                    }
                    std::cmp::Ordering::Less => {
                        out.push((ka, ca));
                        a.next();
                    }
                    std::cmp::Ordering::Greater => {
                        out.push((kb, cb));
                        b.next();
                    }
                },
                (Some(&&x), None) => {
                    out.push(x);
                    a.next();
                }
                (None, Some(&&x)) => {
                    out.push(x);
                    b.next();
                }
                (None, None) => break,
            }
        }
        self.sorted_keys = out;
        self.min = self.min.min(other.min);
        self.max = self.max.max(other.max);
        self.total += other.total;
        self.double_width_until_under_cap();
    }

    fn place(&self, grid: &Grid, key: i64) -> usize {
        let collected = grid.collected_seconds.max(1);
        debug_assert!(
            self.width.is_power_of_two() && collected.is_power_of_two(),
            "group width {} and builder width {collected} must both be powers of two, \
             so coarsening a group key to the builder's width is exact",
            self.width
        );
        debug_assert!(
            self.width <= collected,
            "a group's keys are a subset of the log-wide builder's at the same width, so its \
             width {} can never pass the builder's {collected}",
            self.width
        );
        if self.width <= collected {
            let ratio = (collected / self.width) as i64;
            grid.index(key.div_euclid(ratio))
        } else {
            grid.index_at(key * self.width as i64)
        }
    }

    fn on_grid(&self, grid: &Grid) -> Vec<u64> {
        let mut buckets = vec![0u64; grid.len];
        for &(key, count) in &self.sorted_keys {
            buckets[self.place(grid, key)] += count;
        }
        buckets
    }

    fn run_seconds(&self, grid: &Grid, first: usize, last: usize) -> (i64, i64) {
        let width = self.width as i64;
        let mut lo = i64::MAX;
        let mut hi = i64::MIN;
        for &(key, _) in &self.sorted_keys {
            if (first..=last).contains(&self.place(grid, key)) {
                lo = lo.min(key * width);
                hi = hi.max(key * width + width - 1);
            }
        }
        let from = lo.max(self.min);
        (from, hi.min(self.max).max(from))
    }
}

impl Timeline {
    pub(super) fn record(&mut self, epoch: i64, clock: Clock) {
        match self {
            Timeline::Empty => *self = Timeline::One(epoch, clock),
            Timeline::One(first, on) if *on == clock => {
                let mut counts = Counts::new(*first, clock);
                counts.record(epoch);
                *self = Timeline::Many(Box::new(counts));
            }
            Timeline::Many(counts) if counts.clock == clock => counts.record(epoch),
            Timeline::One(..) | Timeline::Many(_) | Timeline::Mixed => *self = Timeline::Mixed,
        }
    }

    pub(super) fn absorb(&mut self, other: Timeline) {
        match other {
            Timeline::Empty => {}
            Timeline::One(epoch, clock) => self.record(epoch, clock),
            Timeline::Mixed => *self = Timeline::Mixed,
            Timeline::Many(mut counts) => match std::mem::take(self) {
                Timeline::Empty => *self = Timeline::Many(counts),
                Timeline::One(epoch, clock) if clock == counts.clock => {
                    counts.record(epoch);
                    *self = Timeline::Many(counts);
                }
                Timeline::Many(mut mine) if mine.clock == counts.clock => {
                    mine.merge(*counts);
                    *self = Timeline::Many(mine);
                }
                Timeline::One(..) | Timeline::Many(_) | Timeline::Mixed => *self = Timeline::Mixed,
            },
        }
    }

    /// Whether the members' stamps read on more than one clock.
    pub(super) fn is_mixed(&self) -> bool {
        matches!(self, Timeline::Mixed)
    }

    pub(super) fn range(&self) -> Option<(i64, i64, Clock)> {
        match self {
            Timeline::One(epoch, clock) => Some((*epoch, *epoch, *clock)),
            Timeline::Many(counts) => Some((counts.min, counts.max, counts.clock)),
            Timeline::Empty | Timeline::Mixed => None,
        }
    }

    pub(super) fn view(&self, grid: &Grid, grid_clock: Clock) -> Option<TimelineView> {
        let Timeline::Many(counts) = self else {
            return None;
        };
        if counts.clock != grid_clock || counts.total < MIN_VIEW_MEMBERS {
            return None;
        }
        let buckets = counts.on_grid(grid);
        if buckets.iter().filter(|&&c| c > 0).count() < MIN_VIEW_BUCKETS {
            return None;
        }
        let bunched = bunched_run(&buckets).and_then(|(first, last, members)| {
            let (lo, hi) = counts.run_seconds(grid, first, last);
            if !within_a_quarter(hi - lo, counts.max - counts.min) {
                return None;
            }
            let (from, to) = run_times(lo, hi, counts.min, counts.max, grid_clock.year);
            Some(Bunched {
                first_bucket_inclusive: first,
                last_bucket_inclusive: last,
                members,
                pct: whole_percent_rounded_down(members, counts.total),
                from,
                to,
            })
        });
        Some(TimelineView {
            bucket_seconds: grid.bucket_seconds as u64,
            buckets,
            bunched,
        })
    }
}

/// The kubectl source prefix a line opens with, `[pod/<name>/<container>]`
/// (the shape `KUBECTL_PREFIX` anchors on): one stream of a concatenated log.
pub(super) fn source_prefix(line: &str) -> Option<&str> {
    let inner = line.strip_prefix("[pod/")?;
    let close = inner.find(']')?;
    let (name, container) = inner[..close].split_once('/')?;
    (!name.is_empty() && !container.is_empty()).then(|| &line[..close + 6])
}

/// An event with lines from more sources than this is judged on the log's span.
const SOURCES_TRACKED: usize = 64;

/// The sources an event's lines come from.
#[derive(Debug, Clone, Default)]
pub(super) enum Sources {
    /// Ids into `SourceSpans`, sorted.
    #[default]
    None,
    Of(Vec<u32>),
    /// A line without a source prefix, or more sources than are tracked:
    /// the event is judged on the log's span.
    Whole,
}

impl Sources {
    pub(super) fn add(&mut self, source: Option<u32>) {
        let Some(id) = source else {
            *self = Sources::Whole;
            return;
        };
        match self {
            Sources::None => *self = Sources::Of(vec![id]),
            Sources::Of(ids) => {
                if let Err(at) = ids.binary_search(&id) {
                    if ids.len() >= SOURCES_TRACKED {
                        *self = Sources::Whole;
                    } else {
                        ids.insert(at, id);
                    }
                }
            }
            Sources::Whole => {}
        }
    }

    pub(super) fn absorb(&mut self, other: Sources) {
        match other {
            Sources::None => {}
            Sources::Whole => *self = Sources::Whole,
            Sources::Of(ids) => {
                for id in ids {
                    self.add(Some(id));
                }
            }
        }
    }
}

/// Each source stream's earliest and latest stamp, per clock: a
/// stream kubectl cut late starts late, which is not a change of its events.
#[derive(Debug, Default)]
pub(crate) struct SourceSpans {
    ids: ahash::AHashMap<String, u32>,
    spans: Vec<[Option<(i64, i64)>; Clock::COUNT]>,
}

impl SourceSpans {
    pub(super) fn record(
        &mut self,
        prefix: &str,
        reading: Option<crate::briefing::Reading>,
    ) -> u32 {
        let id = if let Some(&id) = self.ids.get(prefix) {
            id
        } else {
            let id = u32::try_from(self.spans.len()).unwrap_or(u32::MAX);
            self.ids.insert(prefix.to_string(), id);
            self.spans.push([None; Clock::COUNT]);
            id
        };
        if let Some(reading) = reading
            && let Some(spans) = self.spans.get_mut(id as usize)
        {
            let seconds = reading.seconds;
            let slot = &mut spans[reading.clock.index()];
            *slot = Some(match *slot {
                Some((earliest, latest)) => (earliest.min(seconds), latest.max(seconds)),
                None => (seconds, seconds),
            });
        }
        id
    }

    /// The union of the spans of `sources` on `clock`; None when
    /// the event is judged on the log's span.
    pub(super) fn span_of(&self, sources: &Sources, clock: Clock) -> Option<(i64, i64)> {
        let Sources::Of(ids) = sources else {
            return None;
        };
        ids.iter()
            .filter_map(|&id| self.spans.get(id as usize)?[clock.index()])
            .reduce(|(e, l), (e2, l2)| (e.min(e2), l.max(l2)))
    }
}

/// Cells in the text map's timeline of an event.
pub(super) const TIMELINE_CELLS: usize = 12;
const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
/// A change starts or stops this far (percent of the log's span) from its ends.
const CHANGE_EDGE_PCT: i64 = 25;
/// A burst: at least this percent of an event's lines ...
const BURST_MEMBERS_PCT: u64 = 80;
/// ... inside a window of this many 24ths of the log's span.
const BURST_WINDOW_24THS: i64 = 2;
/// The log's span is cut into this many slices; a change happens in one.
pub(crate) const SLICES: i64 = 24;
/// An event of fewer lines shows no change over time.
pub(crate) const CHANGE_MIN_LINES: usize = 5;

type Points = (Vec<(i64, i64, u64)>, i64, i64, u64);

/// How an event's activity changes over the log's span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Change {
    pub kind: &'static str,
    pub at: String,
    pub until: Option<String>,
    /// A burst: how many of the event's lines fall inside its window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<u64>,
    /// Which 24th of the log's span the change happened in (0..=23).
    pub slice: u8,
    /// When that slice starts and ends: a window, never a point no line has.
    pub moment: String,
    pub moment_end: String,
}

impl Change {
    fn at_epoch(
        kind: &'static str,
        epoch: i64,
        at: String,
        until: Option<String>,
        origin: i64,
        end: i64,
        year: bool,
    ) -> Change {
        let span = end - origin;
        let slice = (i128::from((epoch - origin).clamp(0, span)) * i128::from(SLICES)
            / (i128::from(span) + 1))
            .clamp(0, i128::from(SLICES - 1)) as i64;
        let (moment, moment_end) = slice_window(slice, origin, end, year);
        Change {
            kind,
            at,
            until,
            members: None,
            slice: slice as u8,
            moment,
            moment_end,
        }
    }
}

impl Timeline {
    /// The stamped members as (first second, last second, count) per key,
    /// with the earliest and latest second and the total.
    fn points(&self, clock: Clock) -> Option<Points> {
        match self {
            Timeline::One(epoch, on) if *on == clock => {
                Some((vec![(*epoch, *epoch, 1)], *epoch, *epoch, 1))
            }
            Timeline::Many(counts) if counts.clock == clock => {
                let width = counts.width as i64;
                let points = counts
                    .sorted_keys
                    .iter()
                    .map(|&(key, count)| {
                        let start = (key * width).max(counts.min);
                        let end = (key * width + width - 1).min(counts.max).max(start);
                        (start, end, count)
                    })
                    .collect();
                Some((points, counts.min, counts.max, counts.total))
            }
            _ => None,
        }
    }

    /// The event's lines over the log's span `origin..=end`, in
    /// `TIMELINE_CELLS` cells: a space for none, else a bar scaled to the
    /// event's own fullest cell. None when the log has no span or the event
    /// no stamp on the log's clock.
    pub(super) fn cells(&self, origin: i64, end: i64, clock: Clock) -> Option<String> {
        let span = end - origin;
        if span <= 0 {
            return None;
        }
        let (points, ..) = self.points(clock)?;
        Some(draw_cells(&points, origin, span))
    }

    /// Whether the event (three or more stamped lines) is new, stopped or a
    /// burst within `own`, the span of the sources its lines come from (the
    /// log's span `origin..=end` when the log is one stream), with when on
    /// the log's span.
    pub(super) fn change(
        &self,
        origin: i64,
        end: i64,
        own: (i64, i64),
        clock: Clock,
    ) -> Option<Change> {
        let (points, min, max, total) = self.points(clock)?;
        classify_change_within(&points, min, max, total, own, (origin, end), clock.year)
    }
}

pub(super) fn draw_cells(points: &[(i64, i64, u64)], origin: i64, span: i64) -> String {
    let mut cells = [0u64; TIMELINE_CELLS];
    for &(start, end, count) in points {
        let mid = start + (end - start) / 2;
        let at = usize::try_from(
            i128::from((mid - origin).clamp(0, span)) * TIMELINE_CELLS as i128
                / (i128::from(span) + 1),
        )
        .unwrap_or(TIMELINE_CELLS - 1);
        cells[at.min(TIMELINE_CELLS - 1)] += count;
    }
    let most = cells.iter().copied().max().unwrap_or(0).max(1);
    cells
        .iter()
        .map(|&c| {
            if c == 0 {
                ' '
            } else {
                BARS[((c * BARS.len() as u64).div_ceil(most) as usize).clamp(1, BARS.len()) - 1]
            }
        })
        .collect()
}

/// A line's own stamp, to the second, dated as the log's span needs.
fn line_time(epoch: i64, origin: i64, end: i64, year: bool) -> String {
    show_time(epoch, true, date_format_for(origin, end, year))
}

/// The first and the last second of slice `slice` of the log's span
/// `origin..=end`, as times: minutes, dated as the span needs, the date named
/// once when both fall on one day.
fn slice_window(slice: i64, origin: i64, end: i64, year: bool) -> (String, String) {
    let seconds = u128::from(end.abs_diff(origin)) + 1;
    let start_offset = |i: i64| (seconds * i as u128).div_ceil(SLICES as u128) as i64;
    let from = origin + start_offset(slice);
    let to = origin + (start_offset(slice + 1) - 1);
    let date = date_format_for(origin, end, year);
    let date_named_once = if day(from) == day(to) { "" } else { date };
    let secs = end - origin < 3600;
    (
        show_time(from, secs, date),
        show_time(to, secs, date_named_once),
    )
}

/// New (first line after the first 25% of the log's span), stopped (last line
/// before 75% of it) or a burst (80% of its lines inside 2/24 of the span), for
/// an event of `CHANGE_MIN_LINES` or more;
/// a burst is named before new and stopped, and an event both new and
/// stopped is new, until its last line.
#[cfg(test)]
pub(super) fn classify_change(
    points: &[(i64, i64, u64)],
    min: i64,
    max: i64,
    total: u64,
    origin: i64,
    end: i64,
    year: bool,
) -> Option<Change> {
    classify_change_within(points, min, max, total, (origin, end), (origin, end), year)
}

/// `classify_change` judged on the span `own` (the event's own sources),
/// with its times and its slice stated on the log's span `log`.
pub(super) fn classify_change_within(
    points: &[(i64, i64, u64)],
    min: i64,
    max: i64,
    total: u64,
    own: (i64, i64),
    log: (i64, i64),
    year: bool,
) -> Option<Change> {
    let (own_origin, own_end) = own;
    let (origin, end) = log;
    let span = own_end - own_origin;
    if total < CHANGE_MIN_LINES as u64 || span <= 0 || end - origin <= 0 {
        return None;
    }
    let window = span * BURST_WINDOW_24THS / 24;
    let mut best: Option<(u64, i64, i64)> = None;
    let mut sum = 0u64;
    let mut right = 0usize;
    for left in 0..points.len() {
        while right < points.len() && (right <= left || points[right].1 <= points[left].0 + window)
        {
            sum += points[right].2;
            right += 1;
        }
        if best.is_none_or(|(b, ..)| sum > b) {
            best = Some((sum, points[left].0, points[right - 1].1));
        }
        sum -= points[left].2;
    }
    if let Some((members, from, to)) = best
        && members * 100 >= total * BURST_MEMBERS_PCT
    {
        let (at, until) = run_times(from, to, origin, end, year);
        let mut change = Change::at_epoch("burst", from, at, Some(until), origin, end, year);
        change.members = Some(members);
        return Some(change);
    }
    let edge = span * CHANGE_EDGE_PCT / 100;
    let new = min > own_origin + edge;
    let stopped = max < own_end - edge;
    if new {
        let until = stopped.then(|| line_time(max, origin, end, year));
        return Some(Change::at_epoch(
            "new",
            min,
            line_time(min, origin, end, year),
            until,
            origin,
            end,
            year,
        ));
    }
    stopped.then(|| {
        Change::at_epoch(
            "stopped",
            max,
            line_time(max, origin, end, year),
            None,
            origin,
            end,
            year,
        )
    })
}

#[derive(Debug, Clone)]
pub(super) struct TimelineView {
    pub bucket_seconds: u64,
    pub buckets: Vec<u64>,
    pub bunched: Option<Bunched>,
}

const MIN_VIEW_MEMBERS: u64 = 3;
const MIN_VIEW_BUCKETS: usize = 2;

fn within_a_quarter(part: i64, whole: i64) -> bool {
    part.saturating_mul(4) <= whole
}

fn reaches_ninety_percent(sum: u64, total: u64) -> bool {
    sum * 10 >= total * 9
}

fn whole_percent_rounded_down(part: u64, whole: u64) -> u64 {
    part * 100 / whole
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct Bunched {
    #[serde(rename = "first_bucket")]
    pub first_bucket_inclusive: usize,
    #[serde(rename = "last_bucket")]
    pub last_bucket_inclusive: usize,
    pub members: u64,
    pub pct: u64,
    pub from: String,
    pub to: String,
}

pub(super) fn bunched_run(buckets: &[u64]) -> Option<(usize, usize, u64)> {
    const MIN_MEMBERS: u64 = 10;
    const MIN_SPAN: usize = 4;
    let total: u64 = buckets.iter().sum();
    if total < MIN_MEMBERS {
        return None;
    }
    let first = buckets.iter().position(|&c| c > 0)?;
    let last = buckets.iter().rposition(|&c| c > 0)?;
    let span = last - first + 1;
    if span < MIN_SPAN {
        return None;
    }
    let mut best: Option<(usize, usize, u64)> = None;
    for start in first..=last {
        let mut sum = 0u64;
        for (end, &count) in buckets.iter().enumerate().take(last + 1).skip(start) {
            sum += count;
            if reaches_ninety_percent(sum, total) {
                let len = end - start + 1;
                let better = match best {
                    None => true,
                    Some((s, e, m)) => {
                        let best_len = e - s + 1;
                        len < best_len || (len == best_len && sum > m)
                    }
                };
                if better {
                    best = Some((start, end, sum));
                }
                break;
            }
        }
    }
    let (start, end, members) = best?;
    within_a_quarter((end - start + 1) as i64, span as i64).then_some((start, end, members))
}

fn day(epoch: i64) -> i64 {
    epoch.div_euclid(86_400)
}

fn date_format_for(min: i64, max: i64, stamps_carry_year: bool) -> &'static str {
    if day(min) == day(max) {
        ""
    } else if stamps_carry_year {
        "%Y-%m-%d "
    } else {
        "%m-%d "
    }
}

fn show_time(epoch: i64, with_seconds: bool, date: &str) -> String {
    let fmt = format!("{date}{}", if with_seconds { "%H:%M:%S" } else { "%H:%M" });
    jiff::Timestamp::from_second(epoch)
        .map_or_else(|_| epoch.to_string(), |ts| ts.strftime(&fmt).to_string())
}

fn needs_seconds(from: i64, to: i64, date: &str) -> bool {
    show_time(from, false, date) == show_time(to, false, date)
}

fn run_times(from: i64, to: i64, min: i64, max: i64, stamps_carry_year: bool) -> (String, String) {
    let date = date_format_for(min, max, stamps_carry_year);
    let secs = needs_seconds(from, to, date);
    let date_named_once = if day(from) == day(to) { "" } else { date };
    (
        show_time(from, secs, date),
        show_time(to, secs, date_named_once),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: Clock = Clock {
        year: true,
        zone: true,
    };

    #[test]
    fn show_time_out_of_range_epoch_shows_the_raw_number() {
        assert_eq!(
            show_time(i64::MAX, true, "%Y-%m-%d "),
            "9223372036854775807"
        );
    }

    #[test]
    fn show_time_in_range_epoch_shows_utc_date_and_clock() {
        assert_eq!(
            show_time(1_709_164_800, true, "%Y-%m-%d "),
            "2024-02-29 00:00:00"
        );
    }

    fn grid(origin: i64, bucket_seconds: i64, len: usize) -> Grid {
        Grid {
            origin,
            bucket_seconds,
            len,
            collected_seconds: 1,
        }
    }

    #[test]
    fn exactly_ninety_percent_in_one_bucket_of_four_is_bunched() {
        assert_eq!(bunched_run(&[9, 0, 0, 1]), Some((0, 0, 9)));
    }

    #[test]
    fn just_under_ninety_percent_is_not_bunched_in_one_bucket() {
        assert_eq!(
            bunched_run(&[89, 0, 0, 11]),
            None,
            "89 of 100 in one bucket: the 90% run needs two buckets, and two of a \
             four-bucket span is more than a quarter"
        );
        assert_eq!(
            bunched_run(&[89, 1, 0, 10]),
            None,
            "89 + 1 reaches 90% only over two buckets of a four-bucket span"
        );
    }

    #[test]
    fn a_run_of_exactly_a_quarter_of_the_span_is_bunched() {
        assert_eq!(
            bunched_run(&[1, 0, 0, 0, 0, 0, 5, 5]),
            Some((6, 7, 10)),
            "span 8, run 2: exactly a quarter is bunched"
        );
        assert_eq!(
            bunched_run(&[1, 0, 0, 0, 0, 5, 5]),
            None,
            "span 7, run 2: over a quarter"
        );
    }

    #[test]
    fn three_buckets_are_too_short_a_span_and_four_are_enough() {
        assert_eq!(bunched_run(&[19, 0, 1]), None, "a span of three buckets");
        assert_eq!(
            bunched_run(&[19, 0, 0, 1]),
            Some((0, 0, 19)),
            "a span of four buckets"
        );
        assert_eq!(
            bunched_run(&[0, 0, 19, 0, 1, 0, 0]),
            None,
            "the span is the group's own (three buckets), not the grid's seven"
        );
    }

    #[test]
    fn nine_members_are_too_few_and_ten_are_enough() {
        assert_eq!(bunched_run(&[8, 0, 0, 1]), None);
        assert_eq!(bunched_run(&[9, 0, 0, 1]), Some((0, 0, 9)));
    }

    #[test]
    fn the_bunched_share_is_rounded_down_so_it_never_claims_more_than_the_run_holds() {
        assert_eq!(
            whole_percent_rounded_down(2, 3),
            66,
            "2 of 3 is 66%, not 67%"
        );
        assert_eq!(whole_percent_rounded_down(98, 100), 98);
        assert_eq!(whole_percent_rounded_down(99, 100), 99);
    }

    #[test]
    fn a_steady_group_is_not_bunched() {
        assert_eq!(bunched_run(&[5; 24]), None);
    }

    #[test]
    fn ties_go_to_the_fuller_run_then_the_earliest() {
        assert_eq!(
            bunched_run(&[45, 0, 0, 0, 0, 0, 0, 55]),
            None,
            "neither single bucket holds 90%"
        );
        assert_eq!(
            bunched_run(&[
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 30, 0, 0, 0
            ]),
            Some((20, 20, 30))
        );
        assert_eq!(
            bunched_run(&[95, 0, 0, 5]),
            Some((0, 0, 95)),
            "with 95/5 the 95 bucket wins where it stands first"
        );
        assert_eq!(
            bunched_run(&[5, 0, 0, 95]),
            Some((3, 3, 95)),
            "with 5/95 the 95 bucket wins where it stands last"
        );
    }

    #[test]
    fn of_two_shortest_runs_holding_the_same_the_earlier_wins() {
        let buckets = [1, 5, 90, 5, 0, 0, 0, 0, 0, 0, 0, 3];
        assert_eq!(
            bunched_run(&buckets),
            Some((1, 2, 95)),
            "104 members, 90% is 93.6: buckets 1-2 and 2-3 both hold 95, the earlier wins"
        );
    }

    #[test]
    fn of_two_shortest_runs_the_fuller_wins() {
        let buckets = [1, 4, 90, 6, 0, 0, 0, 0, 0, 0, 0, 3];
        assert_eq!(
            bunched_run(&buckets),
            Some((2, 3, 96)),
            "buckets 1-2 hold 94, buckets 2-3 hold 96: the fuller wins"
        );
    }

    fn counts(epochs: &[i64]) -> Counts {
        let mut c = Counts::new(epochs[0], C);
        for &e in &epochs[1..] {
            c.record(e);
        }
        c
    }

    #[test]
    fn keys_stay_sorted_and_counted_when_lines_arrive_out_of_order() {
        let c = counts(&[200, 100, 200]);
        assert_eq!(c.sorted_keys, vec![(100, 1), (200, 2)]);
        assert_eq!((c.min, c.max, c.total), (100, 200, 3));
    }

    #[test]
    fn the_width_doubles_only_past_the_cap() {
        let cap = HISTOGRAM_BUCKET_CAP as i64;
        let mut c = counts(&(0..cap).collect::<Vec<_>>());
        assert_eq!((c.width, c.sorted_keys.len()), (1, HISTOGRAM_BUCKET_CAP));
        c.record(cap);
        assert_eq!(
            (c.width, c.sorted_keys.len()),
            (2, HISTOGRAM_BUCKET_CAP / 2 + 1)
        );
    }

    #[test]
    fn merging_adds_counts_on_a_shared_key_and_keeps_the_width() {
        let mut a = counts(&[10, 10, 20]);
        a.merge(counts(&[10, 10, 10, 30]));
        assert_eq!(a.width, 1);
        assert_eq!(a.sorted_keys, vec![(10, 5), (20, 1), (30, 1)]);
        assert_eq!((a.min, a.max, a.total), (10, 30, 7));
    }

    #[test]
    fn a_finer_group_is_placed_where_the_log_wide_builder_placed_the_line() {
        let c = counts(&[127, 127, 130]);
        let g = Grid {
            origin: 0,
            bucket_seconds: 100,
            len: 24,
            collected_seconds: 64,
        };
        assert_eq!(
            c.on_grid(&g)[0],
            2,
            "the builder holds second 127 under key 1 at width 64, which starts at second 64: \
             display bucket 0, not the bucket 127 is in"
        );
        assert_eq!(c.on_grid(&g)[1], 1);
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        should_panic(expected = "can never pass the builder's")
    )]
    fn a_group_coarser_than_the_grid_breaks_the_subset_invariant_and_is_placed_by_its_keys_start_in_release()
     {
        let mut c = counts(&[200, 201]);
        c.double_width();
        c.double_width();
        assert_eq!((c.width, c.sorted_keys.clone()), (4, vec![(50, 2)]));
        assert_eq!(c.on_grid(&grid(0, 100, 24))[2], 2);
    }

    #[test]
    fn run_seconds_are_the_seconds_the_runs_keys_cover() {
        let mut c = counts(&[100, 205, 207, 1000]);
        c.double_width();
        c.double_width();
        assert_eq!(c.sorted_keys, vec![(25, 1), (51, 2), (250, 1)]);
        let g = Grid {
            origin: 0,
            bucket_seconds: 100,
            len: 24,
            collected_seconds: 4,
        };
        assert_eq!(
            c.run_seconds(&g, 2, 2),
            (204, 207),
            "key 51 at width 4 covers seconds 204..=207"
        );
        assert_eq!(
            c.run_seconds(&g, 0, 23),
            (100, 1000),
            "the full range is tightened to the group's earliest and latest member"
        );
    }

    #[test]
    fn three_members_in_two_buckets_have_a_view() {
        let mut t = Timeline::default();
        t.record(10, C);
        t.record(20, C);
        t.record(130, C);
        let v = t.view(&grid(0, 60, 24), C).unwrap();
        assert_eq!((v.buckets[0], v.buckets[2]), (2, 1));
    }

    #[test]
    fn a_run_spanning_exactly_a_quarter_of_the_groups_seconds_is_bunched() {
        let mut t = Timeline::default();
        for _ in 0..5 {
            t.record(0, C);
        }
        for _ in 0..4 {
            t.record(25, C);
        }
        t.record(100, C);
        let b = t
            .view(&grid(0, 30, 24), C)
            .unwrap()
            .bunched
            .expect("nine members over seconds 0..=25, one at 100: 25 x 4 = 100 is a quarter");
        assert_eq!(
            (b.first_bucket_inclusive, b.last_bucket_inclusive, b.members),
            (0, 0, 9)
        );
        let mut t = Timeline::default();
        for _ in 0..5 {
            t.record(0, C);
        }
        for _ in 0..4 {
            t.record(26, C);
        }
        t.record(100, C);
        assert!(
            t.view(&grid(0, 30, 24), C).unwrap().bunched.is_none(),
            "one second more and the run is over a quarter"
        );
    }

    #[test]
    fn counters_are_allocated_at_the_second_member() {
        let mut t = Timeline::default();
        assert!(matches!(t, Timeline::Empty));
        t.record(100, C);
        assert!(matches!(t, Timeline::One(100, _)));
        t.record(101, C);
        assert!(matches!(t, Timeline::Many(_)));
    }

    #[test]
    fn a_group_never_holds_more_keys_than_the_cap() {
        let mut t = Timeline::default();
        for e in 0..(HISTOGRAM_BUCKET_CAP as i64 * 3) {
            t.record(e, C);
        }
        let Timeline::Many(c) = &t else { panic!() };
        assert!(c.sorted_keys.len() <= HISTOGRAM_BUCKET_CAP);
        assert_eq!(c.total, HISTOGRAM_BUCKET_CAP as u64 * 3);
        assert_eq!(c.sorted_keys.iter().map(|&(_, n)| n).sum::<u64>(), c.total);
    }

    #[test]
    fn merge_order_does_not_change_the_counts() {
        let epochs_a: Vec<i64> = (0..5000).map(|i| i * 3).collect();
        let epochs_b: Vec<i64> = (0..3000).map(|i| i * 7 + 1).collect();
        let build = |es: &[i64]| {
            let mut t = Timeline::default();
            for &e in es {
                t.record(e, C);
            }
            t
        };
        let mut ab = build(&epochs_a);
        ab.absorb(build(&epochs_b));
        let mut ba = build(&epochs_b);
        ba.absorb(build(&epochs_a));
        let g = Grid {
            origin: 0,
            bucket_seconds: 1000,
            len: 24,
            collected_seconds: 8,
        };
        let (Timeline::Many(x), Timeline::Many(y)) = (&ab, &ba) else {
            panic!()
        };
        assert_eq!(x.on_grid(&g), y.on_grid(&g));
        assert_eq!(x.total, 8000);
    }

    #[test]
    fn rebinned_counts_equal_direct_placement() {
        let epochs: Vec<i64> = (0..20_000).map(|i| (i * 37) % 86_400).collect();
        let mut t = Timeline::default();
        for &e in &epochs {
            t.record(e, C);
        }
        let Timeline::Many(c) = &t else { panic!() };
        let g = Grid {
            origin: 0,
            bucket_seconds: 3601,
            len: 24,
            collected_seconds: c.width.max(32),
        };
        let mut direct = vec![0u64; 24];
        for &e in &epochs {
            let key = e.div_euclid(g.collected_seconds as i64);
            direct[g.index(key)] += 1;
        }
        assert_eq!(
            c.on_grid(&g),
            direct,
            "direct placement by each epoch's own second must equal the re-binned counts \
             whenever the builder's width is at least the group's"
        );
    }

    #[test]
    fn the_view_needs_three_members_in_two_buckets() {
        let g = grid(0, 60, 24);
        let mut t = Timeline::default();
        t.record(0, C);
        t.record(120, C);
        assert!(t.view(&g, C).is_none(), "two members");
        let mut t = Timeline::default();
        for _ in 0..5 {
            t.record(10, C);
        }
        assert!(t.view(&g, C).is_none(), "one bucket");
        t.record(130, C);
        let v = t.view(&g, C).unwrap();
        assert_eq!(v.buckets.iter().sum::<u64>(), 6);
        assert_eq!(v.buckets[0], 5);
        assert_eq!(v.buckets[2], 1);
        assert_eq!(v.bucket_seconds, 60);
    }

    const SEP_9_2026_0900_UTC: i64 = 1_788_944_400;

    #[test]
    fn run_times_are_clock_times_on_one_date() {
        let (from, to) = run_times(
            SEP_9_2026_0900_UTC + 7 * 3600,
            SEP_9_2026_0900_UTC + 7 * 3600 + 300,
            SEP_9_2026_0900_UTC,
            SEP_9_2026_0900_UTC + 8 * 3600,
            true,
        );
        assert_eq!((from.as_str(), to.as_str()), ("16:00", "16:05"));
        let (from, to) = run_times(
            SEP_9_2026_0900_UTC + 3,
            SEP_9_2026_0900_UTC + 40,
            SEP_9_2026_0900_UTC,
            SEP_9_2026_0900_UTC + 3600,
            true,
        );
        assert_eq!(
            (from.as_str(), to.as_str()),
            ("09:00:03", "09:00:40"),
            "within one minute the seconds are written"
        );
    }

    #[test]
    fn run_times_write_the_date_across_midnight_with_the_year_only_when_carried() {
        let (from, to) = run_times(
            SEP_9_2026_0900_UTC + 7 * 3600,
            SEP_9_2026_0900_UTC + 86_400,
            SEP_9_2026_0900_UTC,
            SEP_9_2026_0900_UTC + 86_400,
            true,
        );
        assert_eq!(
            (from.as_str(), to.as_str()),
            ("2026-09-09 16:00", "2026-09-10 09:00")
        );
        let (from, _) = run_times(
            SEP_9_2026_0900_UTC + 7 * 3600,
            SEP_9_2026_0900_UTC + 86_400,
            SEP_9_2026_0900_UTC,
            SEP_9_2026_0900_UTC + 86_400,
            false,
        );
        assert_eq!(from, "09-09 16:00");
    }

    #[test]
    fn a_run_inside_one_day_of_a_longer_group_names_the_day_once() {
        let (from, to) = run_times(
            SEP_9_2026_0900_UTC + 7 * 3600,
            SEP_9_2026_0900_UTC + 7 * 3600 + 300,
            SEP_9_2026_0900_UTC,
            SEP_9_2026_0900_UTC + 3 * 86_400,
            true,
        );
        assert_eq!((from.as_str(), to.as_str()), ("2026-09-09 16:00", "16:05"));
    }

    #[test]
    fn a_run_whose_members_span_most_of_the_group_is_not_bunched() {
        let mut t = Timeline::default();
        for i in 0..9 {
            t.record(SEP_9_2026_0900_UTC - 2 * 86_400 + i * 20_000, C);
        }
        t.record(SEP_9_2026_0900_UTC + 20 * 3600, C);
        let g = Grid {
            origin: SEP_9_2026_0900_UTC,
            bucket_seconds: 3600,
            len: 24,
            collected_seconds: 1,
        };
        let v = t.view(&g, C).unwrap();
        assert_eq!(bunched_run(&v.buckets), Some((0, 0, 9)));
        assert!(
            v.bunched.is_none(),
            "out-of-order input: the grid starts at the log's first line, so members from \
             before it are clamped into bucket 0; the nine there span two days"
        );
    }

    #[test]
    fn the_run_is_bounded_by_its_own_members_not_by_bucket_edges() {
        let mut t = Timeline::default();
        t.record(SEP_9_2026_0900_UTC, C);
        t.record(SEP_9_2026_0900_UTC + 3 * 3600, C);
        for i in 0..98 {
            t.record(SEP_9_2026_0900_UTC + 7 * 3600 + 55 * 60 + i * 2, C);
        }
        let g = Grid {
            origin: SEP_9_2026_0900_UTC,
            bucket_seconds: 1200,
            len: 24,
            collected_seconds: 1,
        };
        let v = t.view(&g, C).unwrap();
        let b = v.bunched.unwrap();
        assert_eq!(
            (
                b.first_bucket_inclusive,
                b.last_bucket_inclusive,
                b.members,
                b.pct
            ),
            (23, 23, 98, 98),
            "a steady trickle from 09:00, then a burst 16:55-16:58 at 1 s width"
        );
        assert_eq!((b.from.as_str(), b.to.as_str()), ("16:55", "16:58"));
    }

    const NO_YEAR: Clock = Clock {
        year: false,
        zone: false,
    };

    #[test]
    fn a_member_on_another_clock_leaves_the_group_without_a_timeline() {
        let mut t = Timeline::default();
        t.record(10, C);
        t.record(20, NO_YEAR);
        assert!(matches!(t, Timeline::Mixed));
        let mut t = Timeline::default();
        for e in [10, 20, 130] {
            t.record(e, C);
        }
        assert!(t.view(&grid(0, 60, 24), C).is_some());
        t.record(140, NO_YEAR);
        assert!(matches!(t, Timeline::Mixed));
        t.record(150, C);
        assert!(matches!(t, Timeline::Mixed), "mixed stays mixed");
        assert!(t.view(&grid(0, 60, 24), C).is_none());
    }

    #[test]
    fn a_timeline_on_another_clock_than_the_grid_has_no_view() {
        let mut t = Timeline::default();
        for e in [10, 20, 130] {
            t.record(e, NO_YEAR);
        }
        assert!(t.view(&grid(0, 60, 24), C).is_none());
        let v = t.view(&grid(0, 60, 24), NO_YEAR).expect("same clock");
        assert_eq!(v.buckets.iter().sum::<u64>(), 3);
    }

    #[test]
    fn absorbing_a_timeline_on_another_clock_mixes_it() {
        let build = |epochs: &[i64], clock: Clock| {
            let mut t = Timeline::default();
            for &e in epochs {
                t.record(e, clock);
            }
            t
        };
        let mut same = build(&[1, 2], C);
        same.absorb(build(&[3, 4], C));
        assert!(matches!(&same, Timeline::Many(c) if c.total == 4));
        let mut one = build(&[1], C);
        one.absorb(build(&[3, 4], C));
        assert!(matches!(&one, Timeline::Many(c) if c.total == 3));
        for (mine, theirs) in [
            (build(&[1], C), build(&[3, 4], NO_YEAR)),
            (build(&[1, 2], C), build(&[3, 4], NO_YEAR)),
            (build(&[1, 2], C), build(&[3], NO_YEAR)),
            (build(&[1, 2], C), Timeline::Mixed),
            (Timeline::Mixed, build(&[3, 4], C)),
        ] {
            let mut mine = mine;
            mine.absorb(theirs);
            assert!(matches!(mine, Timeline::Mixed), "{mine:?}");
        }
        let mut empty = Timeline::default();
        empty.absorb(build(&[3, 4], NO_YEAR));
        assert!(matches!(&empty, Timeline::Many(c) if c.clock == NO_YEAR));
    }

    #[test]
    fn a_run_across_dates_names_the_year_only_on_a_clock_that_states_one() {
        let from_on = |clock: Clock| {
            let mut t = Timeline::default();
            t.record(SEP_9_2026_0900_UTC, clock);
            t.record(SEP_9_2026_0900_UTC + 86_400, clock);
            for i in 0..98 {
                t.record(
                    SEP_9_2026_0900_UTC + 2 * 86_400 + 7 * 3600 + 55 * 60 + i * 2,
                    clock,
                );
            }
            let b = t
                .view(&grid(SEP_9_2026_0900_UTC, 3 * 3600, 24), clock)
                .and_then(|v| v.bunched)
                .expect("98 of 100 in one bucket of nineteen");
            (b.from, b.to)
        };
        assert_eq!(
            from_on(C),
            ("2026-09-11 16:55".to_string(), "16:58".to_string())
        );
        assert_eq!(
            from_on(NO_YEAR),
            ("09-11 16:55".to_string(), "16:58".to_string())
        );
    }

    fn change_of(points: &[(i64, i64, u64)]) -> Option<Change> {
        let total = points.iter().map(|p| p.2).sum();
        let min = points.first().unwrap().0;
        let max = points.last().unwrap().1;
        classify_change(points, min, max, total, 0, 86_399, true)
    }

    fn every(from: i64, to: i64, step: i64) -> Vec<(i64, i64, u64)> {
        (from..=to)
            .step_by(step as usize)
            .map(|t| (t, t, 1))
            .collect()
    }

    #[test]
    fn a_steady_event_has_no_change() {
        assert_eq!(change_of(&every(0, 82_800, 3600)), None);
    }

    #[test]
    fn an_event_first_seen_after_the_first_quarter_is_new() {
        let change = change_of(&every(50_000, 86_399, 1800)).unwrap();
        assert_eq!(change.kind, "new");
        assert_eq!(change.at, "13:53:20", "the earliest line's own stamp");
        assert_eq!(change.until, None);
        assert_eq!(
            (
                change.slice,
                change.moment.as_str(),
                change.moment_end.as_str()
            ),
            (13, "13:00", "13:59"),
            "the slice is stated as its window, never a point no line has"
        );
        assert_eq!(
            change_of(&every(20_000, 86_399, 1800)),
            None,
            "first seen inside the first quarter"
        );
    }

    #[test]
    fn an_event_last_seen_before_three_quarters_of_the_span_stopped() {
        let change = change_of(&every(0, 30_000, 1800)).unwrap();
        assert_eq!(change.kind, "stopped");
        assert_eq!(change.at, "08:00:00", "the latest line's own stamp");
        assert_eq!(change.slice, 8);
        assert_eq!(
            change_of(&every(0, 70_000, 1800)),
            None,
            "last seen inside the last quarter"
        );
    }

    #[test]
    fn eighty_percent_inside_two_24ths_of_the_span_is_a_burst() {
        let mut points = every(0, 86_399, 7200);
        let at = points.iter().position(|p| p.0 == 43_200).unwrap();
        points[at].2 = 50;
        let change = change_of(&points).unwrap();
        assert_eq!(change.kind, "burst");
        assert_eq!(
            (change.at.as_str(), change.until.as_deref()),
            ("12:00:00", Some("12:00:00"))
        );
        assert_eq!(change.members, Some(50), "the lines inside the burst");
        assert_eq!(change.slice, 12);
        points[at].2 = 40;
        assert_eq!(change_of(&points), None, "40 of 51 lines is under 80%");
    }

    #[test]
    fn an_event_both_new_and_stopped_is_new_until_its_last_line() {
        let change = change_of(&every(30_000, 60_000, 1000)).unwrap();
        assert_eq!(change.kind, "new");
        assert_eq!(change.at, "08:20:00");
        assert_eq!(change.until.as_deref(), Some("16:40:00"));
    }

    #[test]
    fn fewer_than_five_lines_or_no_span_make_no_change() {
        assert_eq!(
            classify_change(&[(50_000, 50_000, 4)], 50_000, 50_000, 4, 0, 86_400, true),
            None
        );
        assert!(
            classify_change(&[(50_000, 50_000, 5)], 50_000, 50_000, 5, 0, 86_400, true).is_some()
        );
        assert_eq!(
            classify_change(&every(0, 10, 1), 0, 10, 11, 5, 5, true),
            None
        );
    }

    #[test]
    fn the_timeline_draws_twelve_cells_on_the_logs_span_scaled_to_the_events_fullest() {
        let points = [(0, 0, 8), (43_200, 43_200, 1), (86_400, 86_400, 4)];
        let drawn = draw_cells(&points, 0, 86_400);
        assert_eq!(drawn, format!("█{}▁{}▄", " ".repeat(4), " ".repeat(5)));
        assert_eq!(drawn.chars().count(), TIMELINE_CELLS);
        assert_eq!(
            draw_cells(&[(3600, 3600, 1)], 0, 86_400),
            format!("█{}", " ".repeat(11))
        );
    }

    #[test]
    fn a_source_prefix_is_the_kubectl_pod_and_container_bracket() {
        assert_eq!(
            source_prefix("[pod/rook-ceph-osd-1-6bb486f64d-njdks/osd] debug x"),
            Some("[pod/rook-ceph-osd-1-6bb486f64d-njdks/osd]")
        );
        assert_eq!(source_prefix("[pod/etcd/etcd] up"), Some("[pod/etcd/etcd]"));
        assert_eq!(source_prefix("[pod/only-a-name] up"), None);
        assert_eq!(source_prefix("[pod//c] up"), None);
        assert_eq!(source_prefix("saw [pod/a/b] later"), None);
        assert_eq!(source_prefix("[pod/a/b up"), None);
    }

    #[test]
    fn an_event_of_a_stream_that_starts_late_is_judged_on_that_streams_span() {
        let (log_span, late_stream_span) = ((0, 86_400), (64_800, 86_400));
        let points = every(late_stream_span.0, late_stream_span.1, 600);
        let total = points.len() as u64;
        let on_the_log =
            classify_change(&points, 64_800, 86_400, total, log_span.0, log_span.1, true);
        assert_eq!(on_the_log.map(|c| c.kind), Some("new"));
        assert_eq!(
            classify_change_within(
                &points,
                64_800,
                86_400,
                total,
                late_stream_span,
                log_span,
                true
            ),
            None,
            "steady from its stream's first line to its last: no change"
        );
    }

    #[test]
    fn a_change_inside_its_own_stream_is_stated_on_the_logs_span() {
        let (stream_span, event_start) = ((43_200, 86_400), 79_200);
        assert!(event_start > stream_span.0 + (stream_span.1 - stream_span.0) / 4);
        let points = every(event_start, 86_400, 300);
        let total = points.len() as u64;
        let change = classify_change_within(
            &points,
            79_200,
            86_400,
            total,
            stream_span,
            (0, 86_400),
            true,
        )
        .unwrap();
        assert_eq!(change.kind, "new");
        assert_eq!(
            change.slice,
            (79_200 * 24 / 86_401) as u8,
            "the slice is a 24th of the log's span, the grid every event shares"
        );
    }

    #[test]
    fn an_events_span_is_the_union_of_its_sources_spans_on_the_grids_clock() {
        let at = |seconds| crate::briefing::Reading { seconds, clock: C };
        let mut spans = SourceSpans::default();
        let a = spans.record("[pod/a/x]", Some(at(100)));
        spans.record("[pod/a/x]", Some(at(400)));
        let b = spans.record("[pod/b/x]", Some(at(300)));
        spans.record("[pod/b/x]", Some(at(900)));
        spans.record("[pod/b/x]", None);
        assert_ne!(a, b);
        let mut sources = Sources::default();
        sources.add(Some(a));
        assert_eq!(spans.span_of(&sources, C), Some((100, 400)));
        let mut other = Sources::default();
        other.add(Some(b));
        sources.absorb(other);
        assert_eq!(spans.span_of(&sources, C), Some((100, 900)));
        sources.add(None);
        assert_eq!(
            spans.span_of(&sources, C),
            None,
            "a line without a source puts the event on the log's span"
        );
        assert_eq!(spans.span_of(&Sources::default(), C), None);
    }

    #[test]
    fn a_coarse_key_is_drawn_at_its_middle() {
        assert_eq!(
            draw_cells(&[(0, 28_799, 5)], 0, 86_400),
            format!(" █{}", " ".repeat(10))
        );
    }

    const B: i64 = SEP_9_2026_0900_UTC;

    #[test]
    fn a_moment_covers_exactly_the_seconds_assigned_to_its_slice() {
        for span in [1, 22, 23, 24, 100, 119] {
            let mut slices = std::collections::BTreeMap::new();
            for epoch in B..=B + span {
                let change =
                    Change::at_epoch("burst", epoch, String::new(), None, B, B + span, true);
                slices
                    .entry(change.slice)
                    .or_insert_with(Vec::new)
                    .push(epoch);
            }
            for (slice, epochs) in slices {
                let (from, to) = slice_window(i64::from(slice), B, B + span, true);
                assert_eq!(
                    from,
                    line_time(epochs[0], B, B + span, true),
                    "span {span}, slice {slice}"
                );
                assert_eq!(
                    to,
                    line_time(*epochs.last().unwrap(), B, B + span, true),
                    "span {span}, slice {slice}"
                );
            }
        }
    }

    #[test]
    fn a_slice_window_is_its_first_and_last_second_on_the_logs_span() {
        assert_eq!(
            slice_window(12, B, B + 86_399, true),
            ("2026-09-09 21:00".to_string(), "21:59".to_string()),
            "a day cut in 24: slice 12 runs from second 43200 to 46799; one date, named once"
        );
    }

    #[test]
    fn a_slice_window_shows_seconds_only_on_a_span_under_an_hour() {
        assert_eq!(
            slice_window(0, B, B + 3600, true),
            ("09:00".to_string(), "09:02".to_string()),
            "a span of exactly 3600 s: slice 0 is seconds 0..=150, in minutes"
        );
        assert_eq!(
            slice_window(0, B, B + 3599, true),
            ("09:00:00".to_string(), "09:02:29".to_string()),
            "a span of 3599 s: slice 0 is seconds 0..=149, to the second"
        );
    }

    #[test]
    fn a_change_is_placed_in_the_24th_of_the_logs_span_its_moment_falls_in() {
        let change = Change::at_epoch("new", B + 43_200, "x".into(), None, B, B + 86_399, true);
        assert_eq!(change.slice, 12, "43200 x 24 / 86400");
        assert_eq!(
            (change.moment.as_str(), change.moment_end.as_str()),
            ("2026-09-09 21:00", "21:59")
        );
    }

    #[test]
    fn points_are_each_keys_seconds_tightened_to_the_members() {
        let mut t = Timeline::default();
        t.record(B, C);
        assert_eq!(t.points(C), Some((vec![(B, B, 1)], B, B, 1)));
        assert_eq!(t.points(NO_YEAR), None, "one member on another clock");
        let mut c = counts(&[101, 102, 109]);
        c.double_width();
        c.double_width();
        assert_eq!(
            (c.width, c.sorted_keys.clone()),
            (4, vec![(25, 2), (27, 1)])
        );
        let t = Timeline::Many(Box::new(c));
        assert_eq!(
            t.points(C),
            Some((vec![(101, 103, 2), (108, 109, 1)], 101, 109, 3)),
            "key 25 covers 100..=103 from the first member at 101; key 27 covers \
             108..=111 up to the last member at 109"
        );
        assert_eq!(t.points(NO_YEAR), None, "many members on another clock");
        assert_eq!(Timeline::Mixed.points(C), None);
        assert_eq!(Timeline::Empty.points(C), None);
    }

    #[test]
    fn cells_need_a_span_and_a_stamp_on_the_logs_clock() {
        let mut t = Timeline::default();
        t.record(B, C);
        t.record(B + 86_400, C);
        assert_eq!(
            t.cells(B, B + 86_400, C).as_deref(),
            Some(format!("█{}█", " ".repeat(10)).as_str()),
            "the first second in cell 0, the last in cell 11"
        );
        assert_eq!(t.cells(B, B, C), None, "a log of one second has no span");
        assert_eq!(
            t.cells(B, B + 1, C).as_deref(),
            Some(format!("█{0}█{0}", " ".repeat(5)).as_str()),
            "a span of one second: second 0 in cell 0, the later line clamped to second 1, \
             1 x 12 / 2 = cell 6"
        );
        assert_eq!(t.cells(B, B + 86_400, NO_YEAR), None);
    }

    #[test]
    fn a_timelines_change_needs_a_span_and_a_stamp_on_the_logs_clock() {
        let mut t = Timeline::default();
        for i in 0..5 {
            t.record(B + 1000 + i, C);
        }
        let change = t.change(B, B + 24_000, (B, B + 24_000), C).unwrap();
        assert_eq!(change.kind, "burst");
        assert_eq!(change.members, Some(5));
        assert_eq!(
            (change.at.as_str(), change.until.as_deref()),
            ("09:16:40", Some("09:16:44")),
            "inside one minute, to the second"
        );
        assert_eq!(change.slice, 0, "1000 x 24 / 24001");
        assert_eq!(
            (change.moment.as_str(), change.moment_end.as_str()),
            ("09:00", "09:16"),
            "slice 0 of 24001 s is seconds 0..=999"
        );
        assert_eq!(
            t.change(B, B, (B, B + 24_000), C),
            None,
            "the log has no span"
        );
        assert_eq!(t.change(B, B + 24_000, (B, B + 24_000), NO_YEAR), None);
    }

    /// One line at each of `offsets` seconds after B.
    fn at_b(offsets: impl IntoIterator<Item = i64>) -> Vec<(i64, i64, u64)> {
        offsets.into_iter().map(|s| (B + s, B + s, 1)).collect()
    }

    /// `classify_change_within` on one stream whose span is the log's,
    /// B..=B+24000: a burst window of 2000 s, an edge of 6000 s.
    fn change_in_24000(points: &[(i64, i64, u64)]) -> Option<Change> {
        let total = points.iter().map(|p| p.2).sum();
        let min = points.iter().map(|p| p.0).min().unwrap();
        let max = points.iter().map(|p| p.1).max().unwrap();
        let span = (B, B + 24_000);
        classify_change_within(points, min, max, total, span, span, true)
    }

    #[test]
    fn eighty_percent_inside_exactly_two_24ths_is_a_burst_and_one_second_more_is_not() {
        let points = [
            (B, B, 1),
            (B + 5000, B + 5000, 4),
            (B + 7000, B + 7000, 4),
            (B + 24_000, B + 24_000, 1),
        ];
        let change = change_in_24000(&points).unwrap();
        assert_eq!(change.kind, "burst");
        assert_eq!(change.members, Some(8), "8 of 10 is exactly 80%");
        assert_eq!(
            (change.at.as_str(), change.until.as_deref()),
            ("10:23", Some("10:56"))
        );
        assert_eq!(change.slice, 4, "5000 x 24 / 24001");
        let mut wider = points;
        wider[2] = (B + 7001, B + 7001, 4);
        assert_eq!(
            change_in_24000(&wider),
            None,
            "5000..=7001 is one second wider than 2000"
        );
    }

    #[test]
    fn of_two_bursts_holding_as_many_lines_the_earlier_is_named() {
        let points = [
            (B + 1000, B + 1000, 1),
            (B + 2000, B + 2000, 8),
            (B + 4000, B + 4000, 1),
        ];
        let change = change_in_24000(&points).unwrap();
        assert_eq!(change.members, Some(9));
        assert_eq!(
            (change.at.as_str(), change.until.as_deref()),
            ("09:16", Some("09:33")),
            "1000..=2000 and 2000..=4000 both hold 9 lines: the first wins"
        );
    }

    #[test]
    fn new_starts_one_second_past_a_quarter_of_the_span() {
        assert_eq!(
            change_in_24000(&at_b((6000..=24_000).step_by(1000))),
            None,
            "first seen at exactly 25%"
        );
        let change = change_in_24000(&at_b((6001..=23_001).step_by(1000))).unwrap();
        assert_eq!(change.kind, "new");
        assert_eq!(change.at, "10:40:01");
        assert_eq!(change.until, None);
        assert_eq!(change.slice, 6, "6001 x 24 / 24001");
    }

    #[test]
    fn stopped_ends_one_second_before_three_quarters_of_the_span() {
        assert_eq!(
            change_in_24000(&at_b((0..=18_000).step_by(1000))),
            None,
            "last seen at exactly 75%"
        );
        let change = change_in_24000(&at_b((999..=17_999).step_by(1000))).unwrap();
        assert_eq!(change.kind, "stopped");
        assert_eq!(change.at, "13:59:59");
        assert_eq!(change.slice, 17, "17999 x 24 / 24001");
    }

    #[test]
    fn five_lines_on_an_own_span_or_a_log_span_of_one_second_make_no_change() {
        assert_eq!(
            classify_change_within(
                &[(B + 100, B + 100, 5)],
                B + 100,
                B + 100,
                5,
                (B + 100, B + 100),
                (B, B + 24_000),
                true
            ),
            None,
            "the event's own stream has no span"
        );
        let late = at_b((12_000..=24_000).step_by(1000));
        let total = late.len() as u64;
        assert!(
            classify_change_within(
                &late,
                B + 12_000,
                B + 24_000,
                total,
                (B, B + 24_000),
                (B, B + 24_000),
                true
            )
            .is_some(),
            "new on a log with a span"
        );
        assert_eq!(
            classify_change_within(
                &late,
                B + 12_000,
                B + 24_000,
                total,
                (B, B + 24_000),
                (B + 500, B + 500),
                true
            ),
            None,
            "the log has no span to state the change on"
        );
    }
}
