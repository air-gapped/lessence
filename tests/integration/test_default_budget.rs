//! The default output: errors, warnings and rare events first with their raw
//! lines, then the rest of the map, within 28,000 UTF-8 bytes.

use std::io::Write;
use std::process::Stdio;

fn run(args: &[&str], input: &str) -> String {
    let mut child = crate::common::lessence()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// A log of many distinct error events, each its own shape, so the full
/// map is far longer than the default may print.
fn large_log() -> String {
    const WORDS: [&str; 16] = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliet", "kilo", "lima", "mike", "november", "oscar", "papa",
    ];
    let mut log = String::new();
    for i in 0..4000 {
        let (a, b, c) = (WORDS[i % 16], WORDS[(i / 16) % 16], WORDS[(i / 256) % 16]);
        log.push_str(&format!(
            "2024-01-01T00:00:00Z ERROR {a} {b} {c} {a}{b} broke in {c}{a} while {b}{c} ran\n"
        ));
        log.push_str("2024-01-01T00:00:01Z INFO heartbeat ok\n");
    }
    log
}

const BUDGET_BYTES: usize = 28_000;

fn assert_within_budget_and_says_what_it_left_out(out: &str) {
    assert!(out.len() <= BUDGET_BYTES, "{} bytes", out.len());
    let last = out.lines().last().unwrap();
    assert!(
        last.starts_with("not shown: ") && last.ends_with("; --overview all prints the full map"),
        "{last}"
    );
}

#[test]
fn the_default_output_stays_within_28000_bytes_and_says_what_it_left_out() {
    let log = large_log();
    let full = run(&["--overview", "all"], &log);
    assert!(
        full.len() > BUDGET_BYTES,
        "the full map must overrun the budget for this test to mean anything"
    );
    assert_within_budget_and_says_what_it_left_out(&run(&[], &log));
}

/// Box-drawing characters are three bytes each in UTF-8: a budget counted
/// in characters would print far more bytes than the agent's tool keeps.
#[test]
fn a_log_of_multi_byte_characters_stays_within_28000_bytes_not_characters() {
    const MARKS: [&str; 8] = ["│", "┃", "═", "║", "╔", "╗", "╚", "╝"];
    let mut log = String::new();
    for i in 0..4000 {
        let (a, b, c) = (MARKS[i % 8], MARKS[(i / 8) % 8], MARKS[(i / 64) % 8]);
        let frame = format!("{a}{b}{c}").repeat(6);
        log.push_str(&format!(
            "2024-01-01T00:00:00Z ERROR {frame} panel {a}{b} broke {c}{a}{b}{c} {frame}\n"
        ));
        log.push_str("2024-01-01T00:00:01Z INFO heartbeat ok\n");
    }
    let full = run(&["--overview", "all"], &log);
    assert!(
        full.chars().count() > BUDGET_BYTES,
        "a budget counted in characters must overrun for this test to mean anything"
    );
    let out = run(&[], &log);
    assert!(
        out.len() > out.chars().count() + 10_000,
        "the output must be mostly multi-byte for this test to mean anything"
    );
    assert_within_budget_and_says_what_it_left_out(&out);
}

#[test]
fn an_event_is_followed_by_its_first_raw_line_and_three_after_it_verbatim() {
    let log = "INFO service starting up now\n\
               ERROR disk full on /dev/sda1 code=28\n  \
               at frame one\n  \
               at frame two\n  \
               at frame three\n\
               INFO service stopped\n";
    let out = run(&[], log);
    assert!(
        out.contains(
            "ERROR disk full on <PATH> code=28\n    L2| ERROR disk full on /dev/sda1 code=28\n    L3|   at frame one\n    L4|   at frame two\n    L5|   at frame three\n"
        ),
        "{out}"
    );
    assert!(
        !out.lines().any(|l| l.starts_with("not shown:")),
        "nothing is left out of a small log: {out}"
    );
}

#[test]
fn errors_and_warnings_come_first_then_rare_events_then_the_rest() {
    let mut log = String::new();
    for i in 1..=12 {
        log.push_str(&format!("INFO tick {i} processed\n"));
        if i == 3 || i == 9 {
            log.push_str("INFO user logged out\n");
        }
        if i == 6 {
            log.push_str("WARN cache nearly full\n");
        }
        if i == 11 {
            log.push_str("ERROR upstream refused\n");
        }
    }
    let out = run(&[], &log);
    let at = |needle: &str| {
        out.find(needle)
            .unwrap_or_else(|| panic!("{needle}: {out}"))
    };
    assert!(at("## errors") < at("## warnings"), "{out}");
    assert!(at("## warnings") < at("## rare"), "{out}");
    assert!(at("## rare") < at("## frequent"), "{out}");
    assert!(
        at("| ERROR upstream refused") < at("| WARN cache nearly full"),
        "{out}"
    );
    assert!(
        at("| WARN cache nearly full") < at("| INFO user logged out"),
        "{out}"
    );
    let frequent = &out[at("## frequent")..];
    assert!(
        !frequent.contains("    L"),
        "the rest has no raw lines: {out}"
    );
}

#[test]
fn a_raw_line_longer_than_300_characters_is_cut_with_the_cut_marked() {
    let long = format!("ERROR payload rejected {}", "z".repeat(400));
    let out = run(&[], &format!("{long}\nINFO fine\n"));
    let kept: String = long.chars().take(300).collect();
    assert!(
        out.contains(&format!(
            "    L1| {kept}[… cut at 300 of {} characters]\n",
            long.len()
        )),
        "{out}"
    );
}

#[test]
fn overview_all_prints_the_full_map_without_raw_lines() {
    let log = "ERROR disk full on /dev/sda1 code=28\nINFO fine\n";
    let out = run(&["--overview", "all"], log);
    assert!(!out.contains("    L1| "), "{out}");
    assert!(out.contains("all 2 events follow"), "{out}");
}

#[test]
fn a_masked_value_stays_masked_in_the_raw_lines() {
    let out = run(
        &["--sanitize", "email"],
        "ERROR mail to someone@example.org bounced\nINFO fine\n",
    );
    assert!(out.contains("    L1| ERROR mail to "), "{out}");
    assert!(!out.contains("someone@example.org"), "{out}");
}
