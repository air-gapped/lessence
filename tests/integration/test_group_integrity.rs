use std::io::Write;
use std::process::Stdio;

fn run_lessence(args: &[&str], input: &str) -> std::process::Output {
    let mut child = crate::common::lessence()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lessence");
    let mut stdin = child.stdin.take().unwrap();
    let data = input.to_string();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(data.as_bytes());
    });
    let out = child.wait_with_output().expect("wait");
    writer.join().unwrap();
    out
}

fn stdout(args: &[&str], input: &str) -> String {
    let out = run_lessence(args, input);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

const LONG: &str = "thessalonianbartholomewfitzwilliamson";
const SHORT: [&str; 8] = [
    "marlo", "tessa", "quillon", "brannoc", "ysolde", "perrin", "wendell", "oriane",
];

fn check_login_order(names: &[&str]) {
    let lines: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            format!("2026-02-01T10:{i:02}:00Z login refused for user {name} on console tty")
        })
        .collect();
    let input = lines.join("\n");
    let n = names.len();
    let text = stdout(&["-q"], &input);
    let plain = stdout(&["--no-report", "-q"], &input);
    let json = stdout(&["--format", "json", "-q"], &input);
    let mut groups = json
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|r| r["type"] == "group");
    let group = groups.next().unwrap();
    assert!(groups.next().is_none(), "{text}");
    assert!(
        text.contains(&format!("[{n}x]")) && text.contains(&format!(" L1..L{n} ")),
        "{text}\n{plain}"
    );
    assert_eq!(plain.lines().next(), Some(lines[0].as_str()));
    assert_eq!(plain.lines().last(), Some(lines[n - 1].as_str()));
    assert!(
        plain.contains(&format!(
            "2026-02-01T10:00:00Z → 2026-02-01T10:{:02}:00Z",
            n - 1
        )),
        "{plain}"
    );
    assert_eq!(group["count"], n);
    assert_eq!(group["variation"]["VARIES"]["distinct_count"], n);
    if n > 6 {
        let samples = group["variation"]["VARIES"]["samples"].as_array().unwrap();
        let first = samples[..3]
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect::<Vec<_>>()
            .join("|");
        let expected = format!("  VARIES={first} and {} more", n - 3);
        assert!(text.contains(&expected), "{text}");
        assert!(stdout(&["-q", "--threads", "1"], &input).contains(&expected));
    }
    assert_eq!(group["first"]["line_no"], 1);
    assert_eq!(group["first"]["line"], lines[0]);
    assert_eq!(group["last"]["line_no"], n);
    assert_eq!(group["last"]["line"], lines[n - 1]);
}

#[test]
fn last_founder_hosts_in_log_order() {
    check_login_order(&[
        "marlo",
        "tessa",
        "ivano",
        "alexandriabartholomewfitzroyne",
        "theodosianbartholomewfitzroyne",
        "valentiniabartholomewfitzroyne",
        "maximilianbartholome",
    ]);
}

#[test]
fn second_founder_hosts_in_log_order() {
    let mut names = vec![LONG, "alexanderwilliam"];
    names.extend(SHORT);
    check_login_order(&names);
}

#[test]
fn first_founder_hosts_in_log_order() {
    check_login_order(&SHORT);
}

#[test]
fn distill_keeps_enough_names_to_fold_after_an_outlier() {
    use std::fmt::Write as _;
    let mut input = String::new();
    for name in std::iter::once(LONG).chain(SHORT) {
        writeln!(input, "login refused for user {name} on console tty").unwrap();
    }
    let kept = stdout(&["--distill"], &input);
    let text = stdout(&["-q"], &kept);
    assert!(
        text.contains("[7x]") && text.contains("user <VARIES>"),
        "{text}"
    );
}

fn check_distilled_words(input: &str) {
    let kept = stdout(&["--distill"], input);
    let text = stdout(&["-q"], &kept);
    assert!(
        text.contains("login refused for user <VARIES> on console tty"),
        "{text}"
    );
}

#[test]
fn distill_counts_words_past_a_numeric_login() {
    let input = [
        LONG, "marlo", "4711", "quillon", "tessa", "brannoc", "ysolde", "perrin", "wendell",
        "oriane",
    ]
    .map(|name| format!("login refused for user {name} on console tty"))
    .join("\n");
    check_distilled_words(&input);
}

#[test]
fn distill_counts_each_login_once_across_attempts() {
    use std::fmt::Write as _;
    let mut input = String::new();
    for name in std::iter::once(LONG).chain(SHORT) {
        for attempt in [7, 14, 21, 28] {
            writeln!(
                input,
                "login refused for user {name} on console tty attempt {attempt}"
            )
            .unwrap();
        }
    }
    check_distilled_words(&input);
}

fn untokenised_syllable_word(i: usize) -> String {
    const SYL: [&str; 12] = [
        "ba", "ko", "ri", "mu", "te", "so", "la", "vi", "ne", "pu", "da", "fe",
    ];
    format!(
        "{}{}{}",
        SYL[i % 12],
        SYL[(i / 12) % 12],
        SYL[(i / 144) % 12]
    )
}

#[test]
fn a_group_below_min_collapse_keeps_every_line_past_a_thousand_others() {
    let mut input = String::new();
    for _ in 0..5 {
        input.push_str("heartbeat missed from upstream\n");
    }
    for i in 0..1200 {
        input.push_str(&format!(
            "{} {} {} done\n",
            untokenised_syllable_word(i),
            untokenised_syllable_word(i * 7 + 3),
            untokenised_syllable_word(i * 13 + 5)
        ));
    }
    for threads in ["1", "4"] {
        let text = stdout(
            &[
                "--no-report",
                "-q",
                "--threads",
                threads,
                "--min-collapse",
                "10",
            ],
            &input,
        );
        assert_eq!(
            text.matches("heartbeat missed from upstream").count(),
            5,
            "a group below --min-collapse renders line by line, so --threads {threads} must print all five lines"
        );
    }
}

#[test]
fn shown_last_line_does_not_depend_on_thread_count() {
    let input = "\
[pod/probe-6c9d-abcde/probe] {\"cluster-name\":\"alder/alder-db\",\"level\":\"debug\",\"msg\":\"+    imageName registry.example.test/vessel-9\",\"pkg\":\"cluster\",\"time\":\"2026-02-01T05:07:25Z\"}
[pod/probe-6c9d-abcde/probe] {\"cluster-name\":\"alder/alder-db\",\"level\":\"debug\",\"msg\":\"+    imageName registry.example.test/skiff-4\",\"pkg\":\"cluster\",\"time\":\"2026-02-01T05:07:26Z\"}
[pod/probe-6c9d-abcde/probe] {\"cluster-name\":\"alder/alder-db\",\"level\":\"debug\",\"msg\":\"+    imageName registry.example.test/cutter-2\",\"pkg\":\"cluster\",\"time\":\"2026-02-01T05:43:30Z\"}
[pod/probe-6c9d-abcde/probe] {\"cluster-name\":\"alder/alder-db\",\"level\":\"debug\",\"msg\":\"+    imageName registry.example.test/barge-7\",\"pkg\":\"cluster\",\"time\":\"2026-02-01T05:43:31Z\"}
";
    let one = stdout(&["--no-report", "-q", "--threads", "1"], input);
    let four = stdout(&["--no-report", "-q", "--threads", "4"], input);
    assert_eq!(
        one, four,
        "the member that ends a merged group comes from true line order, so text output must not depend on --threads"
    );
    assert!(
        one.contains("→ 2026-02-01T05:43:31Z"),
        "the marker's range ends at the true last line: {one}"
    );
}

#[test]
fn repeating_a_known_value_at_the_cap_is_not_capped() {
    let mut input = String::new();
    for i in 0..64 {
        input.push_str(&format!("connect to 10.0.0.{} failed\n", i + 1));
    }
    input.push_str("connect to 10.0.0.1 failed\n");
    for threads in ["1", "4"] {
        let text = stdout(&["--format", "json", "--threads", threads], &input);
        let group: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        let ip = &group["variation"]["IPV4"];
        assert_eq!(ip["distinct_count"], 64, "--threads {threads}");
        assert_eq!(
            ip["capped"], false,
            "a repeat of a known value at the 64-value cap loses nothing, so it is not capped: --threads {threads}"
        );
    }
}

#[test]
fn essence_lines_saved_agrees_between_text_and_json() {
    let mut input = String::new();
    for i in 0..9 {
        input.push_str(&format!("probe alpha finished step {}\n", i % 3));
    }
    for _ in 0..4 {
        input.push_str("probe beta restarted unit\n");
    }
    let stats = run_lessence(
        &["--essence", "--no-report", "--stats-json", "--threads", "1"],
        &input,
    );
    let from_text: serde_json::Value =
        serde_json::from_slice(stats.stderr.split(|b| *b == b'\n').next().unwrap()).unwrap();
    let json = stdout(&["--essence", "--format", "json", "--threads", "1"], &input);
    let summary: serde_json::Value = serde_json::from_str(json.lines().last().unwrap()).unwrap();
    assert!(from_text["lines_saved"].as_u64().unwrap() > 0);
    assert_eq!(from_text["lines_saved"], summary["lines_saved"]);
}

fn members_by_group(args: &[&str], input: &str) -> Vec<Vec<usize>> {
    let mut child = crate::common::lessence()
        .args(args)
        .env("LESSENCE_TEST_MEMBERS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lessence");
    let mut stdin = child.stdin.take().unwrap();
    let data = input.to_string();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(data.as_bytes());
    });
    let out = child.wait_with_output().expect("wait");
    writer.join().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["type"] == "group")
        .map(|v| {
            let members: Vec<usize> = v["members"]
                .as_array()
                .expect("a group record lists its members")
                .iter()
                .map(|n| n.as_u64().unwrap() as usize)
                .collect();
            assert_eq!(members.len() as u64, v["count"].as_u64().unwrap(), "{v}");
            assert!(members.is_sorted(), "members ascend: {v}");
            members
        })
        .collect()
}

/// More than one 10,000-line batch, with groups that widen a slot and take
/// in groups founded earlier, word families past the word cutoff, and lines
/// that stand alone.
fn members_input() -> String {
    (0..23_000)
        .map(|i| match i % 7 {
            0 => format!("worker {} finished job {i} in {}ms", i % 13, i % 97),
            1 => format!("connection from 10.0.{}.{} accepted", i % 250, i % 199),
            2 if i % 2 == 1 => format!(
                "invalid user {} from 10.1.{}.{} port {}",
                untokenised_syllable_word(i % 40),
                i % 200,
                i % 91,
                1024 + i
            ),
            2 => format!("configuring {}", untokenised_syllable_word(i % 20)),
            3 => format!("cache {} miss", untokenised_syllable_word(i % 5)),
            4 if i % 1000 == 4 => format!("disk {} failed at sector {i}", i % 3),
            4 => "heartbeat ok".to_string(),
            5 => format!("{{\"level\":\"info\",\"msg\":\"tick\",\"n\":{i}}}"),
            _ => format!(
                "request id={i} path=/api/v{}/items status={}",
                i % 3,
                200 + i % 5
            ),
        })
        .map(|l| l + "\n")
        .collect()
}

#[test]
fn members_cover_every_input_line_exactly_once_at_1_and_8_threads() {
    let input = members_input();
    let lines = input.lines().count();
    let mut by_threads = Vec::new();
    for threads in ["1", "8"] {
        let groups = members_by_group(&["--threads", threads, "-q", "--format", "json"], &input);
        let mut every: Vec<usize> = groups.iter().flatten().copied().collect();
        every.sort_unstable();
        assert_eq!(
            every,
            (1..=lines).collect::<Vec<_>>(),
            "at {threads} threads the groups' members are not every input line once"
        );
        assert!(
            groups.len() > 7,
            "the input folds into several groups: {}",
            groups.len()
        );
        by_threads.push(groups);
    }
    assert_eq!(
        by_threads[0], by_threads[1],
        "the same members at 1 and 8 threads"
    );
}

#[test]
fn members_of_framed_records_are_the_lines_the_records_start_at() {
    let input =
        "job started\nerror: boom\n  at alpha\n  at beta\njob started\nerror: boom\n  at gamma\n";
    let groups = members_by_group(&["--frame-continuations", "-q", "--format", "json"], input);
    let mut every: Vec<usize> = groups.iter().flatten().copied().collect();
    every.sort_unstable();
    assert_eq!(every, vec![1, 2, 5, 6]);
}

#[test]
fn members_are_listed_only_when_asked_for() {
    let input = members_input();
    let out = stdout(&["--threads", "1", "-q", "--format", "json"], &input);
    assert!(
        !out.contains("\"members\""),
        "no members without LESSENCE_TEST_MEMBERS=1"
    );
}
