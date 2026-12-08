//! A group record's ranked-map facts: its section, its change over the
//! log's span, its timeline cells and whether its stamps share one clock.

use super::*;

const SEP_9_2026_0900_UTC: i64 = 1_788_944_400;

/// The ISO stamp `seconds` after 2026-09-09 09:00:00 UTC.
fn at(seconds: i64) -> String {
    jiff::Timestamp::from_second(SEP_9_2026_0900_UTC + seconds)
        .unwrap()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// A heartbeat every hour from 09:00 to 21:00: the log's span is 12 hours.
fn hourly_heartbeat() -> Vec<String> {
    (0..=12)
        .map(|h| format!("{} INFO heartbeat ok", at(h * 3600)))
        .collect()
}

fn group_with<'a>(records: &'a [serde_json::Value], word: &str) -> &'a serde_json::Value {
    records
        .iter()
        .find(|r| r["normalized"].as_str().is_some_and(|n| n.contains(word)))
        .unwrap_or_else(|| panic!("no group says {word}: {records:?}"))
}

#[test]
fn timeline_cells_start_at_three_lines_and_are_drawn_on_the_logs_span() {
    let mut lines = hourly_heartbeat();
    for i in 0..2 {
        lines.push(format!("{} INFO pair seen", at(i * 7200)));
    }
    for i in 0..3 {
        lines.push(format!("{} INFO triple seen", at(i * 7200)));
    }
    let records = render_json(&lines);
    assert!(
        group_with(&records, "pair")["time_range"]
            .get("timeline")
            .is_none(),
        "two lines draw no timeline"
    );
    assert_eq!(
        group_with(&records, "triple")["time_range"]["timeline"],
        "██ █        ",
        "seconds 0, 7200 and 14400 of a 43200-second span: cells 0, 1 and 3 of 12"
    );
    assert_eq!(
        group_with(&records, "heartbeat")["time_range"]["timeline"],
        "█▄▄▄▄▄▄▄▄▄▄▄",
        "hours 0 and 1 share cell 0 (two lines, the fullest), every later hour has a cell of its own"
    );
}

#[test]
fn a_change_is_stated_from_five_lines_up() {
    let mut lines = hourly_heartbeat();
    for i in 0..5 {
        lines.push(format!("{} INFO cache warmed", at(10 * 3600 + i * 60)));
    }
    for i in 0..6 {
        lines.push(format!("{} INFO queue drained", at(10 * 3600 + i * 60)));
    }
    let records = render_json(&lines);
    for (word, members) in [("cache", 5), ("queue", 6)] {
        let g = group_with(&records, word);
        assert_eq!(g["section"], "changes", "{g}");
        let change = &g["change"];
        assert_eq!(change["kind"], "burst", "{g}");
        assert_eq!(change["members"], members);
        assert_eq!(
            (change["at"].as_str(), change["until"].as_str()),
            (Some("19:00"), Some(&*format!("19:0{}", members - 1)))
        );
        assert_eq!(
            change["slice"], 19,
            "36000 s into a 43200 s span: 36000 x 24 / 43201 is slice 19"
        );
        assert_eq!(
            (change["moment"].as_str(), change["moment_end"].as_str()),
            (Some("18:30"), Some("18:59")),
            "slice 19 runs from second 43201 x 19 / 24 = 34200 to 43201 x 20 / 24 - 1 = 35999"
        );
    }
    assert!(
        group_with(&records, "heartbeat").get("change").is_none(),
        "a steady heartbeat has no change"
    );
}

#[test]
fn a_group_whose_stamps_read_on_two_clocks_says_so() {
    let mut lines = hourly_heartbeat();
    lines.push(format!("{} INFO mixed thing", at(100)));
    lines.push("Sep 09 09:10:00 INFO mixed thing".to_string());
    let records = render_json(&lines);
    let mixed = group_with(&records, "mixed");
    assert_eq!(mixed["count"], 2, "{mixed}");
    assert_eq!(mixed["time_range"]["mixed_clocks"], true, "{mixed}");
    assert!(
        group_with(&records, "heartbeat")["time_range"]
            .get("mixed_clocks")
            .is_none(),
        "one clock: the key is left out"
    );
}

#[test]
fn four_singletons_in_a_row_are_one_offs_and_three_are_rare() {
    let four = [
        "alpha booted kernel",
        "zebra mounted volumes",
        "ninety nine bottles",
        "Moonlight sonata plays",
    ];
    let sections = |lines: &[&str]| -> Vec<String> {
        render_json(lines)
            .iter()
            .map(|r| r["section"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(sections(&four), ["one-off"; 4]);
    assert_eq!(
        sections(&four[..3]),
        ["rare"; 3],
        "a run of three is under the run of four"
    );
    assert_eq!(
        sections(&[
            "alpha booted kernel",
            "zebra mounted volumes",
            "error: quartz failed hard",
            "ninety nine bottles",
        ]),
        ["rare", "rare", "errors", "rare"],
        "an error singleton is no one-off and does not make up a run of four"
    );
}

#[test]
fn a_level_stays_stated_while_one_member_states_it() {
    use crate::briefing::Level;
    let mut g = make_group("x", vec![vec![]]);
    g.level = Some(Level::Error);
    g.level_inferred = false;
    g.merge_level(Some(Level::Error), true);
    assert_eq!((g.level, g.level_inferred), (Some(Level::Error), false));
    g.level_inferred = true;
    g.merge_level(Some(Level::Error), false);
    assert_eq!(
        (g.level, g.level_inferred),
        (Some(Level::Error), false),
        "a stated member makes the level stated"
    );
    g.level_inferred = true;
    g.merge_level(Some(Level::Error), true);
    assert_eq!((g.level, g.level_inferred), (Some(Level::Error), true));
    g.merge_level(Some(Level::Warn), false);
    assert_eq!(
        (g.level, g.level_inferred),
        (Some(Level::Error), true),
        "a less severe member leaves the level alone"
    );
}
