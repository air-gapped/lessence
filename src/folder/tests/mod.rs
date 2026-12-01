use super::test_view::{fold, fold_to_the_end, fold_with, groups};

use super::*;

use crate::config::GroupSink;

use crate::patterns::HashType;

fn make_line(normalized: &str, tokens: Vec<Token>) -> LogLine {
    LogLine::new(normalized.to_string(), normalized.to_string(), tokens, 0)
}

fn make_group(normalized: &str, lines: Vec<Vec<Token>>) -> PatternGroup {
    assert!(!lines.is_empty(), "group must have at least one line");
    let mut group = PatternGroup::new(make_line(normalized, lines[0].clone()), 1);
    for (i, tokens) in lines.into_iter().enumerate().skip(1) {
        group.add_line(make_line(normalized, tokens), i + 2);
    }
    for line in &group.lines {
        if let Some(r) =
            own_timestamp_in(&line.tokens, &line.original).and_then(crate::briefing::read_stamp)
        {
            group.timeline.record(r.seconds, r.clock);
        }
    }
    group
}

fn distinct_word(i: usize) -> String {
    let mut s = String::new();
    let mut x = i;
    for _ in 0..6 {
        s.push(char::from(b'a' + (x % 26) as u8));
        x /= 26;
    }
    s
}

fn stamps(of: &[&str]) -> Vec<Token> {
    of.iter()
        .map(|s| Token::Timestamp((*s).to_string()))
        .collect()
}

fn stamped_group(stamps_in_line_order: &[&str]) -> PatternGroup {
    make_group(
        "event <TIMESTAMP>",
        stamps_in_line_order
            .iter()
            .map(|s| vec![Token::Timestamp((*s).to_string())])
            .collect(),
    )
}

fn make_folder() -> PatternFolder {
    PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        ..Config::default()
    })
}

/// The join's word count (`line_word_diffs`) for two lines with no tokens.
fn plain_word_diffs(a: &str, b: &str) -> Option<usize> {
    line_word_diffs(&make_line(a, vec![]), &make_line(b, vec![]))
}

fn rollup_of(lines: &[&str]) -> GroupRollup {
    let mut groups = fold(lines);
    assert_eq!(groups.len(), 1, "these lines must fold into one group");
    groups.remove(0).rollup
}

fn login_lines(names: &[&str]) -> Vec<String> {
    names
        .iter()
        .map(|name| format!("login refused for user {name} on console tty"))
        .collect()
}

const SEVEN_NAMES: [&str; 7] = [
    "marlo", "tessa", "quillon", "brannoc", "ysolde", "perrin", "wendell",
];

fn finished_records(lines: &[String]) -> Vec<serde_json::Value> {
    let mut f = make_folder_json();
    for l in lines {
        f.process_line(l).unwrap();
    }
    f.finish()
        .unwrap()
        .iter()
        .map(|r| serde_json::from_str(r).unwrap())
        .collect()
}

fn explain_config() -> Config {
    Config {
        explain: true,
        ..test_view::test_config()
    }
}

fn explaining_folder() -> PatternFolder {
    PatternFolder::new(explain_config())
}

fn make_folder_json() -> PatternFolder {
    PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        output_format: OutputFormat::Json,
        ..Config::default()
    })
}

fn one_ingested_group(config: Config, lines: &[&str]) -> (PatternFolder, PatternGroup) {
    let mut f = PatternFolder::new(config);
    for l in lines {
        f.process_line(l).unwrap();
    }
    assert_eq!(f.buffer.len(), 1, "these lines fold into one group");
    let group = f.buffer.remove(0);
    (f, group)
}

fn sanitized(spec: &str) -> Option<crate::sanitize::Sanitizer> {
    crate::sanitize::Sanitizer::parse(&[spec.to_string()], false)
        .unwrap()
        .map(|z| z.with_test_key(7))
}

fn marked(template: &str, member: &str) -> String {
    let mut t = template.to_string();
    apply_edits(&mut t, &template_edits(template, member).unwrap());
    t
}

/// One founder's lines whose two word slots each hold more than
/// MAX_EVENT_WORDS words: the founder, each other name with the first state,
/// the first name with each other state. At the finish the group reads
/// `{CONVERGING_STEM} <VARIES> state <VARIES>`, so two such families,
/// two words apart, converge on one template.
fn word_family(names: [&str; 7], states: [&str; 7]) -> Vec<String> {
    let mut lines = vec![format!(
        "{CONVERGING_STEM} {} state {}",
        names[0], states[0]
    )];
    lines.extend(
        names[1..]
            .iter()
            .map(|n| format!("{CONVERGING_STEM} {n} state {}", states[0])),
    );
    lines.extend(
        states[1..]
            .iter()
            .map(|s| format!("{CONVERGING_STEM} {} state {s}", names[0])),
    );
    lines
}

const CONVERGING_STEM: &str = "svc node ready check pass level info region east";

const GREEK: [&str; 7] = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta"];

const ORDINALS: [&str; 7] = ["one", "two", "three", "four", "five", "six", "seven"];

const RADIO: [&str; 7] = [
    "kilo", "lima", "mike", "november", "oscar", "papa", "quebec",
];

const COLOURS: [&str; 7] = [
    "red", "orange", "yellow", "green", "blue", "indigo", "violet",
];

const TREES: [&str; 7] = ["ash", "birch", "cedar", "elm", "fir", "oak", "pine"];

const PLANETS: [&str; 7] = [
    "mercury", "venus", "terra", "mars", "jupiter", "saturn", "neptune",
];

fn summary_json(f: &PatternFolder) -> serde_json::Value {
    let mut buf = Vec::new();
    f.print_summary_json(&mut buf, std::time::Duration::ZERO)
        .unwrap();
    serde_json::from_slice(&buf).unwrap()
}

fn shifted_lines(left_len: usize, right_len: usize, shift: isize) -> (Vec<String>, Vec<String>) {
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

fn plain_line(s: &str) -> LogLine {
    LogLine::new(s.into(), s.into(), Vec::new(), seed_for_group(s))
}

fn spans_of(template: &str, member: &str) -> Vec<(usize, usize)> {
    template_edits(template, member)
        .expect("the member can be shown")
        .into_iter()
        .map(|edit| match edit {
            Edit::Vary { at, len } => (at, len),
            Edit::Open { at, .. } => (at, 0),
            Edit::Respace { at, len, .. } => (at, len),
        })
        .collect()
}

const GLUED: [&str; 3] = [
    "pci slot 0000:21:00.0 link is up and ready for traffic now",
    "pci slot 0000:21:00.0 link is up and ready for traffic now",
    "pci slot x-0000:21:00.0 link is up and ready for traffic now",
];

fn folder_fed_three_groups() -> PatternFolder {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        ..Config::default()
    });
    let groups = [
        ("disk full on volume data", 6),
        ("connection reset by remote peer", 5),
        ("scheduler queue drained completely", 4),
    ];
    for (line, times) in groups {
        for _ in 0..times {
            f.process_line(line).unwrap();
        }
    }
    f
}

const START_ON_NODE: [&str; 4] = [
    r#"failed to start "db" on node "n1""#,
    r#"failed to start "cache" on node "n2""#,
    r#"failed to start "db" on node "n2""#,
    r#"failed to start "cache" on node "n1""#,
];

fn every_order(lines: &[&'static str]) -> Vec<Vec<&'static str>> {
    if lines.len() <= 1 {
        return vec![lines.to_vec()];
    }
    let mut orders = Vec::new();
    for (i, &head) in lines.iter().enumerate() {
        let mut rest = lines.to_vec();
        rest.remove(i);
        for mut tail in every_order(&rest) {
            tail.insert(0, head);
            orders.push(tail);
        }
    }
    orders
}

fn assert_one_group_per_service_in_every_order(lines: &[&'static str], orders_expected: usize) {
    let orders = every_order(lines);
    assert_eq!(orders.len(), orders_expected);
    let service = |line: &str| line.split_whitespace().nth(3).unwrap().to_string();
    for order in orders {
        let groups = fold(&order);
        assert_eq!(
            groups.len(),
            2,
            "db and cache are two events, the node varies within each, whatever the order: {order:?}"
        );
        for group in &groups {
            let name = service(&group.founder);
            assert!(
                group
                    .line_nos
                    .iter()
                    .all(|&n| service(order[n - 1]) == name),
                "a group holds one service: {order:?}"
            );
            assert_eq!(
                group.count,
                lines.iter().filter(|l| service(l) == name).count(),
                "every line of the service is in its group: {order:?}"
            );
        }
    }
}

fn reads_unclean(s: &str) -> bool {
    object_members(s).get("").is_some_and(|m| m.unreadable)
}

const ORDER_PRE: &str = r#"{"kind":"Order","api":"shop/v2","stage":"Done","uri":"/shop/v2/orders/status","verb":"patch","agent":"cashier/v3.1 (linux/amd64)","ref":{"resource":"orders","part":"status"},"reply":{"code":200},"body":{"meta":{"owner":"till"},"status":{"order":[{"type":"Packed"},{"type":"Paid"},{"type":"Sent"}],"steps":[{"status":"False","type":"Packed"}],"#;

fn audit_record(syscall: u32, pid: u32) -> String {
    format!(
        "type=SYSCALL msg=audit(1797522867.{pid}:{pid}): arch=c000003e syscall={syscall} success=yes exit=0 pid={pid} comm=\"bash\""
    )
}

struct ReaderGoneAway;

impl std::io::Write for ReaderGoneAway {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

mod claims;
mod explain;
mod grouping;
mod masking;
mod objects;
mod report;
mod rollup;
mod slots;
mod time;
mod words;
