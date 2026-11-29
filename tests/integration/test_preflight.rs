use std::io::Write;
use std::process::{Command, Stdio};

fn lessence_bin() -> Command {
    crate::common::lessence()
}

fn run_preflight(input: &str, extra_args: &[&str]) -> serde_json::Value {
    let mut args = vec!["--preflight"];
    args.extend_from_slice(extra_args);
    let mut child = lessence_bin()
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to start");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().expect("Failed to wait");
    assert!(output.status.success(), "preflight run must succeed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).expect("preflight must emit valid JSON")
}

fn timestamps(analysis: &serde_json::Value) -> u64 {
    analysis["tokens"]
        .as_array()
        .expect("tokens must be an array")
        .iter()
        .find(|t| t["class"] == "timestamps")
        .map_or(0, |t| {
            t["occurrences"]
                .as_u64()
                .expect("occurrences must be a number")
        })
}

#[test]
fn preflight_analyzes_colorized_logs_fully() {
    let mut input = String::new();
    for i in 0..100 {
        input.push_str(&format!(
            "\x1b[32m2024-01-01 10:{:02}:{:02}\x1b[0m \x1b[31mERROR\x1b[0m: connection refused\n",
            i / 60,
            i % 60
        ));
    }
    let analysis = run_preflight(&input, &[]);

    assert_eq!(analysis["lines"], 100);
    assert_eq!(
        timestamps(&analysis),
        100,
        "preflight shares the fold run's ingestion, so it must detect every timestamp under ANSI colors, got: {analysis}"
    );
}

#[test]
fn preflight_strips_escape_payloads_like_the_fold_run_would() {
    let input = "\x1b]0;2024-01-01 10:00:00\x07ERROR: connection refused\n".repeat(50);

    let stripped = run_preflight(&input, &[]);
    assert_eq!(stripped["lines"], 50);
    assert_eq!(
        timestamps(&stripped),
        0,
        "an OSC window-title payload is terminal noise the fold run strips, so preflight must not analyze it as log content, got: {stripped}"
    );

    let preserved = run_preflight(&input, &["--preserve-color"]);
    assert_eq!(
        timestamps(&preserved),
        50,
        "--preserve-color must analyze raw bytes, got: {preserved}"
    );
}

#[test]
fn preflight_reports_plain_input_unchanged() {
    let mut input = String::new();
    for i in 0..50 {
        input.push_str(&format!(
            "2024-01-01 10:00:{:02} ERROR: connection refused\n",
            i % 60
        ));
    }
    let analysis = run_preflight(&input, &[]);
    assert_eq!(analysis["lines"], 50);
    assert!(
        timestamps(&analysis) > 0,
        "plain timestamps must still be detected"
    );
}

fn run_json_summary(input: &str) -> serde_json::Value {
    let mut child = lessence_bin()
        .args(["--format", "json", "-q"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to start");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().expect("Failed to wait");
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|v| v["type"] == "summary")
        .expect("summary record")
}

const KLOG_INVENTED: &str = "\
E0412 08:15:01.100001 4242 widget.go:77] frobnicator stalled on shard 17
E0412 08:15:02.100002 4242 widget.go:77] frobnicator stalled on shard 18
E0412 08:15:03.100003 4242 widget.go:77] frobnicator stalled on shard 19
E0412 08:15:04.100004 4242 widget.go:77] frobnicator stalled on shard 20
";

const ISO_INVENTED: &str = "\
2024-04-12T08:15:01Z WARN gizmo queue depth 11 on lane 3
2024-04-12T08:15:02Z WARN gizmo queue depth 12 on lane 3
2024-04-12T08:15:03Z WARN gizmo queue depth 13 on lane 3
2024-04-12T08:15:04Z WARN gizmo queue depth 14 on lane 3
";

#[test]
fn year_unknown_for_klog_in_preflight_and_summary() {
    let pre = run_preflight(KLOG_INVENTED, &[]);
    assert_eq!(pre["span"]["year_known"], serde_json::Value::Bool(false));
    assert_eq!(pre["span"]["zone_known"], serde_json::Value::Bool(false));
    let sum = run_json_summary(KLOG_INVENTED);
    assert_eq!(
        sum["briefing"]["span"]["year_known"],
        serde_json::Value::Bool(false),
        "{sum}"
    );
    let shown = sum["briefing"]["templates"]["shown"][0].clone();
    assert!(
        shown["first_epoch"].is_null(),
        "no epoch is stated for a stamp without a year: {shown}"
    );
    assert_eq!(shown["span_seconds"], 3, "{shown}");
}

#[test]
fn year_and_zone_known_for_iso8601_in_preflight_and_summary() {
    let pre = run_preflight(ISO_INVENTED, &[]);
    assert_eq!(pre["span"]["year_known"], serde_json::Value::Bool(true));
    assert_eq!(pre["span"]["zone_known"], serde_json::Value::Bool(true));
    let sum = run_json_summary(ISO_INVENTED);
    assert_eq!(
        sum["briefing"]["span"]["year_known"],
        serde_json::Value::Bool(true),
        "{sum}"
    );
    assert_eq!(
        sum["briefing"]["templates"]["shown"][0]["first_epoch"], 1_712_909_701,
        "{sum}"
    );
}

#[test]
fn year_known_absent_without_timestamps() {
    let pre = run_preflight("plain line one\nplain line two\nplain line three\n", &[]);
    assert!(pre["span"].get("year_known").is_none(), "{pre}");
    assert!(pre["span"].get("zone_known").is_none(), "{pre}");
}

fn run_raw(args: &[&str], input: &str) -> std::process::Output {
    let mut child = lessence_bin()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to start");
    let _write_may_meet_a_closed_pipe_after_a_usage_error =
        child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().expect("Failed to wait")
}

const PARCELS: &str = "courier 11 picked parcel north\n\
                       courier 12 picked parcel north\n\
                       courier 13 picked parcel north\n";

#[test]
fn preflight_with_a_flag_it_would_ignore_is_a_usage_error_naming_it() {
    for flags in [
        &["--top", "3"][..],
        &["--summary"],
        &["--fit"],
        &["--explain"],
        &["--stats-json"],
    ] {
        let args = [&["--preflight"][..], flags].concat();
        let out = run_raw(&args, PARCELS);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(out.stdout.is_empty(), "{args:?}: nothing is folded");
        assert!(stderr.starts_with("lessence: "), "{args:?}: {stderr}");
        assert!(
            stderr.contains(flags[0]) && stderr.contains("--preflight"),
            "{args:?}: the error names both flags: {stderr}"
        );
    }
}

#[test]
fn preflight_accepts_quiet() {
    let analysis = run_preflight(PARCELS, &["-q"]);
    assert_eq!(analysis["lines"], 3, "{analysis}");
}
