use serde_json::Value;
use std::io::Write;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_lessence");

fn run(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(BIN)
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
    child.wait_with_output().unwrap()
}

fn stdout(out: Output) -> String {
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn json(line: &str) -> Value {
    serde_json::from_str(line).unwrap()
}

#[test]
fn json_burst() {
    let input = format!(
        "{{\"t\":\"20250301120000\"}}\n{}",
        "{\"t\":\"20250301120010\"}\n".repeat(4)
    );
    let out = stdout(run(&[], &input));
    assert!(
        out.contains("1 event burst")
            && out
                .lines()
                .any(|l| l.starts_with("[5x]") && l.contains("[burst")),
        "{out}"
    );
    let steady = stdout(run(&[], "{\"a\":1}\n"));
    assert!(!steady.contains("event burst") && !steady.contains("[burst"));
}

#[test]
fn a_burst_of_one_message_is_not_a_burst_of_its_whole_json_kind() {
    let steady = |hour: usize| {
        (10..40)
            .map(|m| format!("{{\"t\":\"20250301{hour}{m}00\",\"msg\":\"steady work done\"}}\n"))
            .collect::<Vec<_>>()
            .concat()
    };
    let input = format!(
        "{}{}{}",
        steady(10),
        "{\"t\":\"20250301120000\",\"msg\":\"cache rebuilt\"}\n".repeat(12),
        steady(23)
    );
    let out = stdout(run(&[], &input));
    let kind = out.lines().find(|l| l.starts_with("[72x]")).unwrap();
    assert!(!kind.contains("[burst"), "{kind}");
    assert!(
        out.contains("1 event burst") && out.contains("cache rebuilt"),
        "{out}"
    );
}

#[test]
fn a_repeated_value_counts_once_on_a_line_of_any_width() {
    for paths in [2, 40] {
        let line = |n: usize| {
            let row: Vec<_> = (0..paths)
                .map(|i| format!("/srv/{}", (i + n) % 2))
                .collect();
            format!("copied {}\n", row.join(" "))
        };
        let mut folder = folder(OutputFormat::Json, &(line(0) + &line(1) + &line(0)));
        let group = folder
            .finish_top_n(1, None, false)
            .unwrap()
            .shown
            .remove(0)
            .1;
        let counts = &json(&group)["variation"]["PATH"];
        assert_eq!(
            counts["sample_counts"],
            serde_json::json!([3, 3]),
            "{paths}"
        );
        assert_eq!(json(&group)["count"], 3);
    }
}

#[test]
fn multiple_sources() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("empty.log");
    let b = dir.path().join("err.log");
    std::fs::write(&a, "").unwrap();
    std::fs::write(&b, "ERR\n").unwrap();
    let args = [a.to_str().unwrap(), b.to_str().unwrap()];
    let out = stdout(run(&args, ""));
    assert!(
        out.contains("2 files, first empty.log") && out.contains("err.log:L1"),
        "{out}"
    );
    let out = stdout(run(&[args[1]], ""));
    assert!(
        out.contains("err.log 1 lines") && !out.contains("err.log:L1"),
        "{out}"
    );
    let sub = dir.path().join("other");
    std::fs::create_dir(&sub).unwrap();
    let c = sub.join("err.log");
    std::fs::write(&c, "ERR\n").unwrap();
    let out = stdout(run(&[args[1], c.to_str().unwrap()], ""));
    assert!(out.contains("other/err.log:L1"), "{out}");
}

#[test]
fn sample_lines() {
    let out = stdout(run(&["--json"], "/a/b /a/b\n/a/b /a/b\n"));
    let group = json(out.lines().next().unwrap());
    assert_eq!(group["variation"]["PATH"]["sample_counts"][0], 2);
    let wide = format!("{} /c/d\n", "/a/b ".repeat(40));
    let out = stdout(run(&["--json"], &wide.repeat(2)));
    let group = json(out.lines().next().unwrap());
    assert_eq!(
        group["variation"]["PATH"]["sample_counts"],
        serde_json::json!([2, 2])
    );
}

#[test]
fn map_rows() {
    let out = run(&["--stats-json"], "{\"a\":\"x\"}\n{\"a\":\"y\"}\n");
    let stats = json(std::str::from_utf8(&out.stderr).unwrap());
    assert_eq!(
        stdout(out).lines().filter(|l| l.starts_with('[')).count(),
        1
    );
    assert_eq!(stats["output_lines"], 1);
}

use lessence::config::{Config, OutputFormat};
use lessence::folder::PatternFolder;

fn folder(format: OutputFormat, input: &str) -> PatternFolder {
    let mut folder = PatternFolder::new(Config {
        output_format: format,
        thread_count: Some(1),
        ..Default::default()
    });
    for line in input.lines() {
        folder.process_line(line).unwrap();
    }
    folder
}

#[test]
fn fitted_json() {
    let mut f = folder(OutputFormat::Json, "a\nb\nc\nd\n");
    let top = f.finish_top_n(0, Some(3), false).unwrap();
    assert_eq!(top.shown.len(), 2);
    assert_eq!(f.get_stats().output_lines, 2);
}

#[test]
fn overlapping_json_kinds_keep_ambiguous_bursts_in_the_headline_only() {
    let input = format!(
        "{{\"t\":\"start\"}}\n{{\"other\":1}}\n{{\"t\":\"20250301120000\"}}\n{}{{\"other\":2}}\n{{\"t\":\"end\"}}\n",
        "{\"t\":\"20250301120010\"}\n".repeat(4)
    );
    let out = stdout(run(&[], &input));
    assert!(
        out.contains("1 event burst") && out.contains("2 kinds of JSON record"),
        "{out}"
    );
    assert!(!out.contains("[burst"), "{out}");
}

#[test]
fn first_event_survives_a_smaller_row_budget() {
    let input = "alpha\nalpha\nalpha\nalpha\nbravo\nbravo\n";
    let mut full = folder(OutputFormat::Text, input);
    let all = full.finish_top_n(2, None, false).unwrap();
    assert!(all.shown[0].1.lines().count() > 2);
    let mut fitted = folder(OutputFormat::Text, input);
    let top = fitted.finish_top_n(2, Some(2), false).unwrap();
    assert_eq!(top.shown, all.shown[..1]);
    assert_eq!(top.fit_truncated, 1);
    assert_eq!(
        fitted.get_stats().output_lines,
        all.shown[0].1.lines().count()
    );
}

#[test]
fn fitted_text() {
    let input = "a\na\na\nb\nb\nb\nc\nc\n";
    let mut f = folder(OutputFormat::Text, input);
    let top = f.finish_top_n(3, Some(3), false).unwrap();
    let rows = top
        .shown
        .iter()
        .map(|(_, text)| text.lines().count())
        .sum::<usize>();
    assert_eq!(rows, 3);
    assert_eq!(top.fit_truncated, 2);
    let mut f = folder(OutputFormat::Text, input);
    let top = f.finish_top_n(3, Some(7), false).unwrap();
    assert_eq!(top.shown.len(), 2);
    assert_eq!(top.fit_truncated, 1);
    let out = stdout(run(&["--fit", "--top", "3"], input));
    assert_eq!(out.lines().count(), 8);
}

#[test]
fn frame_share() {
    let args = ["--frame-continuations", "--preflight"];
    let result = json(&stdout(run(&args, "a\n b\n")));
    assert_eq!(result["lines"], 2);
    assert_eq!(result["templates"]["shown"][0]["pct"], 100.0);
    assert_eq!(result["templates"]["shown_share_pct"], 100.0);
    assert_eq!(json(&stdout(run(&args, "")))["lines"], 0);
}

#[test]
fn skipped_coverage() {
    for mode in [vec!["--summary"], vec!["--top", "0"]] {
        let args = [mode, vec!["--max-line-length", "1"]].concat();
        for (input, pct) in [("a\nERR\n", "50%"), ("ERR\n", "0%")] {
            let out = run(&args, input);
            let err = String::from_utf8(out.stderr).unwrap();
            let coverage = err.lines().find(|line| line.starts_with('(')).unwrap();
            assert!(
                err.contains("skipped") && coverage.contains(pct) && !coverage.contains("100%"),
                "{err}"
            );
        }
    }
}

#[test]
fn blank_output() {
    let out = run(&["--no-report", "--stats-json"], "\n");
    let stats = json(std::str::from_utf8(&out.stderr).unwrap());
    assert_eq!(stdout(out), "\n");
    assert_eq!(stats["output_lines"], 1);
    let md = stdout(run(&["--format", "markdown"], "\n"));
    assert!(md.contains("**Compressed lines**: 1"), "{md}");
}

#[test]
fn diff_output_flags() {
    let empty = tempfile::NamedTempFile::new().unwrap();
    for flag in [
        "--preflight",
        "--sanitize=email",
        "--sanitize-pii",
        "--no-report",
        "--skill=flags",
        "--help-human",
        "--completions=bash",
        "--distill",
        "--json",
        "--format=json",
        "--summary",
        "--fit",
        "--top=1",
        "--explain",
        "--stats-json",
    ] {
        let out = run(&["--diff", BIN, flag, empty.path().to_str().unwrap()], "");
        assert_eq!(out.status.code(), Some(2), "{flag} {out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains(flag.split('=').next().unwrap()));
    }
}

#[test]
fn distill_closed_pipe() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.log");
    std::fs::write(&path, "bad\n").unwrap();
    for (pattern, code) in [("bad", 1), ("good", 0)] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let status = Command::new(BIN)
            .args(["--distill", "--fail-on-pattern", pattern])
            .arg(&path)
            .stdout(writer)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(code));
    }
}

#[test]
fn multi_file_key_map_stays_compact() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.log");
    let second = dir.path().join("second.log");
    use std::fmt::Write as _;
    let mut records = String::new();
    for i in 0..3000 {
        writeln!(records, "{{\"id\":{i},\"event\":\"row{i}\"}}").unwrap();
    }
    std::fs::write(&first, &records).unwrap();
    std::fs::write(&second, &records).unwrap();
    let a = first.to_str().unwrap();
    let b = second.to_str().unwrap();
    for args in [vec![a, b], vec!["--overview", "10", a, b]] {
        let out = stdout(run(&args, ""));
        assert!(
            out.contains("[6000x] first.log:L1..second.log:L3000"),
            "{out}"
        );
        eprintln!("two files {args:?} {} bytes", out.len());
        if args.len() == 2 {
            assert!(out.len() <= 1268, "{} bytes: {out}", out.len());
        }
    }
    std::fs::write(&second, "").unwrap();
    let out = stdout(run(&[a, b], ""));
    eprintln!("empty second file {} bytes", out.len());
    assert!(
        out.contains("[3000x] first.log:L1..first.log:L3000") && out.len() <= 1268,
        "{} bytes: {out}",
        out.len()
    );
    let out = stdout(run(&[a, a], ""));
    assert!(
        out.contains("[6000x] first.log#1:L1..first.log#2:L3000"),
        "{out}"
    );
}

#[test]
fn stdin_is_a_named_input() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    std::fs::write(&path, "hello\n").unwrap();
    let file = path.to_str().unwrap();
    for (args, header) in [
        (vec![file, "-", file], "3 inputs, first app.log#1"),
        (vec!["-", file], "2 inputs, first -"),
    ] {
        let out = stdout(run(&args, "a\nb\nc\nWARN\n"));
        assert!(out.contains(header) && out.contains("-:L4 WARN"), "{out}");
        let out = stdout(run(&[vec!["--json"], args].concat(), "a\nb\nc\nWARN\n"));
        let warning = out
            .lines()
            .map(json)
            .find(|r| r["first"]["line"] == "WARN")
            .unwrap();
        assert!(warning["first"]["source"].is_null());
        assert_eq!(warning["first"]["source_label"], "-");
    }
}

/// The kinds a short view names as left out or cut, and the kinds it prints.
fn short_view(input: &str, args: &[&str]) -> (String, usize) {
    let out = stdout(run(args, input));
    assert!(out.len() <= 16_384, "{} bytes: {out:.3000}", out.len());
    let kinds = out
        .lines()
        .filter(|l| l.starts_with('[') && l.contains('{'))
        .count();
    (out, kinds)
}

#[test]
fn the_short_view_keeps_its_budget_when_json_records_are_very_long() {
    let wide = |name: &str, i: usize| {
        let keys: Vec<String> = (0..900)
            .map(|k| format!("\"{name}_field_{k:04}\":\"å{k}-{}\"", i * k % 5))
            .collect();
        format!("{{{}}}\n", keys.join(","))
    };
    let long: String = (0..12)
        .flat_map(|i| [wide("first", i), wide("second", i)])
        .collect();
    let plain = (0..30)
        .map(|i| {
            let words = "oak ash elm fir yew".replace(' ', &format!("{i}x "));
            format!("{words} finished step\n")
        })
        .collect::<Vec<_>>()
        .concat();
    for input in [
        long.clone(),
        format!("{long}{plain}ERROR disk oak is full\n"),
    ] {
        for args in [&["--overview", "40"][..], &["--overview", "0"]] {
            let (out, kinds) = short_view(&input, args);
            assert_eq!(kinds, 2, "{out}");
            assert_eq!(out.matches(" more characters]\n").count(), 2, "{out}");
            assert!(!out.contains("budget exceeded"), "{out}");
            assert!(out.contains("map: 2 kinds of JSON record and "), "{out}");
            assert!(
                out.contains(
                    "\nkinds: 2 of 2 below, 2 of them cut; --overview all shows every kind whole\n"
                ),
                "{out}"
            );
            for line in out.lines().filter(|l| l.ends_with(" more characters]")) {
                let (shown, rest) = line.rsplit_once(" …[").unwrap();
                let more: usize = rest.split(' ').next().unwrap().parse().unwrap();
                let whole = stdout(run(&[], &input));
                let whole = whole.lines().find(|l| l.starts_with(shown)).unwrap();
                assert_eq!(shown.chars().count() + more, whole.chars().count());
            }
        }
        assert!(
            !input.contains("ERROR")
                || short_view(&input, &["--overview", "40"])
                    .0
                    .contains("ERROR disk oak is full")
        );
    }
}

#[test]
fn the_short_view_counts_the_json_kinds_it_leaves_out_and_keeps_the_errors() {
    let kinds: String = (0..400)
        .map(|k| format!("{{\"key_{k}\":\"{}\",\"info\":1}}\n", "oak ".repeat(60)).repeat(3))
        .collect();
    let input = format!("{kinds}{{\"level\":\"error\",\"msg\":\"disk oak is full\"}}\n");
    let (out, kinds) = short_view(&input, &["--overview", "40"]);
    assert!(out.contains("disk oak is full"), "{out}");
    assert!((20..401).contains(&kinds), "{kinds}: {out}");
    assert!(
        out.contains(&format!(
            "map: {kinds} of 401 kinds of JSON record and 0 events"
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!("\nkinds: {kinds} of 401 below, ")),
        "{out}"
    );
}

#[test]
fn a_short_view_with_room_for_every_json_kind_says_nothing_of_cuts() {
    let (out, kinds) = short_view("{\"a\":1}\n{\"b\":2}\nplain\n", &["--overview", "40"]);
    assert_eq!(kinds, 2, "{out}");
    assert!(
        !out.contains("\nkinds: ") && !out.contains(" more characters]"),
        "{out}"
    );
}

#[test]
fn the_short_view_with_json_kinds_keeps_every_budget_or_says_how_far_it_is_over() {
    let kinds: String = (1..40)
        .flat_map(|k| {
            let keys: Vec<String> = (0..k * k).map(|n| format!("\"é{k}_{n}\":{n}")).collect();
            [
                format!("{{{}}}\n", keys.join(",")),
                format!("plain é{k} line\n"),
            ]
        })
        .collect();
    let input = format!("{kinds}{{\"level\":\"warn\",\"msg\":\"disk oak\"}}\n");
    for budget in (600..24_000).step_by(1_979) {
        let size = budget.to_string();
        for n in ["0", "40"] {
            let out = stdout(run(&["--overview", n, "--overview-bytes", &size], &input));
            let over = out
                .split_once("budget exceeded by mandatory text (")
                .map_or(0, |(_, rest)| {
                    rest.split(' ').next().unwrap().parse().unwrap()
                });
            assert!(
                out.len() <= budget + over,
                "{n} {budget} {over}: {}",
                out.len()
            );
            assert!(
                over == 0 || out.len() == budget + over,
                "{n} {budget} {over}"
            );
            assert!(budget < 3_000 || over == 0, "{n} {budget} {over}: {out}");
        }
    }
}
