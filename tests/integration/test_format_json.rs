use std::io::Write;
use std::process::Stdio;
use std::str;
use tempfile::NamedTempFile;

fn run_lessence_json(fixture: &str) -> String {
    let output = crate::common::lessence()
        .args(["--format", "json", "--threads", "1", fixture])
        .output()
        .expect("failed to run lessence");
    assert!(
        output.status.success(),
        "lessence exited non-zero: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("lessence stdout was not UTF-8")
}

fn parse_jsonl(raw: &str) -> Vec<serde_json::Value> {
    raw.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l)
                .unwrap_or_else(|e| panic!("invalid JSON line: {l}\nerror: {e}"))
        })
        .collect()
}

fn provenance_fixture(start: usize) -> NamedTempFile {
    let mut file = NamedTempFile::new().expect("failed to create provenance fixture");
    for offset in 0..3 {
        writeln!(
            file,
            "2026-08-08T10:00:0{offset}Z ERROR request failed id={}",
            start + offset
        )
        .expect("failed to write provenance fixture");
    }
    file.flush().expect("failed to flush provenance fixture");
    file
}

fn run_provenance_files(threads: Option<&str>) -> Vec<serde_json::Value> {
    let first = provenance_fixture(100);
    let second = provenance_fixture(200);
    let mut command = crate::common::lessence();
    command.args(["--format", "json"]);
    if let Some(threads) = threads {
        command.args(["--threads", threads]);
    }
    let output = command
        .arg(first.path())
        .arg(second.path())
        .output()
        .expect("failed to run lessence");
    assert!(output.status.success());

    let records = parse_jsonl(&String::from_utf8(output.stdout).unwrap());
    let group = records
        .iter()
        .find(|record| record["type"] == "group" && record["count"] == 6)
        .expect("expected one group spanning both files");
    assert_eq!(
        group["first"]["source"].as_str(),
        Some(first.path().to_string_lossy().as_ref())
    );
    assert_eq!(group["first"]["line_no"], 1);
    assert_eq!(
        group["last"]["source"].as_str(),
        Some(second.path().to_string_lossy().as_ref())
    );
    assert_eq!(group["last"]["line_no"], 3);
    records
}

#[test]
fn json_output_is_valid_jsonl_on_nginx_fixture() {
    let raw = run_lessence_json("tests/fixtures/nginx_sample.log");
    let records = parse_jsonl(&raw);
    assert!(
        records.len() >= 2,
        "expected at least one group record + summary, got {}",
        records.len()
    );

    for (i, rec) in records.iter().enumerate() {
        let ty = rec["type"]
            .as_str()
            .unwrap_or_else(|| panic!("record {i} missing type field: {rec}"));
        assert!(
            ty == "group" || ty == "summary",
            "record {i} has invalid type: {ty}"
        );
    }
}

#[test]
fn json_output_has_exactly_one_summary_record_and_it_is_last() {
    let raw = run_lessence_json("tests/fixtures/nginx_sample.log");
    let records = parse_jsonl(&raw);

    let summary_count = records.iter().filter(|r| r["type"] == "summary").count();
    assert_eq!(summary_count, 1, "expected exactly one summary record");
    assert_eq!(
        records.last().unwrap()["type"],
        "summary",
        "summary record must be last"
    );
}

#[test]
fn json_group_ids_are_monotonic_starting_from_zero() {
    let raw = run_lessence_json("tests/fixtures/nginx_sample.log");
    let records = parse_jsonl(&raw);

    let groups: Vec<&serde_json::Value> = records.iter().filter(|r| r["type"] == "group").collect();

    for (expected, rec) in groups.iter().enumerate() {
        let id = rec["id"]
            .as_u64()
            .unwrap_or_else(|| panic!("group record missing id: {rec}"));
        assert_eq!(
            id as usize, expected,
            "group id sequence broken: expected {expected}, got {id}"
        );
    }
}

#[test]
fn json_group_record_has_required_fields() {
    let raw = run_lessence_json("tests/fixtures/nginx_sample.log");
    let records = parse_jsonl(&raw);

    for rec in records.iter().filter(|r| r["type"] == "group") {
        assert!(rec.get("id").is_some(), "missing id: {rec}");
        assert!(rec.get("count").is_some(), "missing count: {rec}");
        assert!(rec.get("normalized").is_some(), "missing normalized: {rec}");
        assert!(
            rec.get("token_types").is_some(),
            "missing token_types: {rec}"
        );
        assert!(rec.get("first").is_some(), "missing first: {rec}");
        assert!(rec.get("last").is_some(), "missing last: {rec}");
        assert!(rec.get("time_range").is_some(), "missing time_range: {rec}");

        for side in ["first", "last"] {
            let line_ref = &rec[side];
            assert!(
                line_ref.get("source").is_some(),
                "{side}.source must be present: {rec}"
            );
            assert!(
                line_ref["source"].is_string() || line_ref["source"].is_null(),
                "{side}.source must be a string or null: {rec}"
            );
            assert!(
                line_ref["line"].is_string(),
                "{side}.line must be string: {rec}"
            );
            assert!(
                line_ref["line_no"].is_u64(),
                "{side}.line_no must be number: {rec}"
            );
        }

        let types = rec["token_types"]
            .as_array()
            .unwrap_or_else(|| panic!("token_types not array: {rec}"));
        let strs: Vec<&str> = types.iter().map(|v| v.as_str().unwrap()).collect();
        let mut sorted = strs.clone();
        sorted.sort_unstable();
        assert_eq!(strs, sorted, "token_types not sorted: {strs:?}");
    }
}

#[test]
fn json_summary_record_has_required_fields() {
    let raw = run_lessence_json("tests/fixtures/nginx_sample.log");
    let records = parse_jsonl(&raw);

    let summary = records
        .iter()
        .find(|r| r["type"] == "summary")
        .expect("no summary record");

    for field in [
        "input_lines",
        "output_lines",
        "compression_ratio",
        "collapsed_groups",
        "lines_saved",
        "patterns_detected",
        "elapsed_ms",
        "pattern_hits",
    ] {
        assert!(
            summary.get(field).is_some(),
            "summary missing field {field}: {summary}"
        );
    }

    let hits = summary["pattern_hits"]
        .as_object()
        .expect("pattern_hits not object");
    for field in [
        "timestamps",
        "ips",
        "hashes",
        "uuids",
        "pids",
        "durations",
        "http_status",
        "sizes",
        "numbers",
        "paths",
        "kubernetes",
        "emails",
        "macs",
    ] {
        assert!(
            hits.get(field).is_some(),
            "pattern_hits missing field {field}"
        );
    }
}

#[test]
fn json_output_is_deterministic_across_runs() {
    let wall_clock_field = "elapsed_ms";
    let raw1 = run_lessence_json("tests/fixtures/nginx_sample.log");
    let raw2 = run_lessence_json("tests/fixtures/nginx_sample.log");

    let mut recs1 = parse_jsonl(&raw1);
    let mut recs2 = parse_jsonl(&raw2);

    for r in &mut recs1 {
        if r["type"] == "summary" {
            r.as_object_mut().unwrap().remove(wall_clock_field);
        }
    }
    for r in &mut recs2 {
        if r["type"] == "summary" {
            r.as_object_mut().unwrap().remove(wall_clock_field);
        }
    }

    assert_eq!(recs1, recs2, "JSON output not deterministic across runs");
}

#[test]
fn json_output_includes_expected_group_count_for_microservices_fixture() {
    let raw = run_lessence_json("tests/fixtures/microservices.log");
    let records = parse_jsonl(&raw);

    let groups: Vec<&serde_json::Value> = records.iter().filter(|r| r["type"] == "group").collect();
    assert!(!groups.is_empty(), "no group records emitted");

    let sum_counts: u64 = groups
        .iter()
        .map(|g| g["count"].as_u64().unwrap_or(0))
        .sum();
    let summary = records.iter().find(|r| r["type"] == "summary").unwrap();
    let input_lines = summary["input_lines"].as_u64().unwrap();

    assert_eq!(
        sum_counts, input_lines,
        "sum of group counts ({sum_counts}) != input_lines ({input_lines}): \
         every input line must appear in exactly one group"
    );
}

#[test]
fn json_top_n_remains_valid_jsonl_with_terminal_summary() {
    let output = crate::common::lessence()
        .args([
            "--format",
            "json",
            "--top",
            "3",
            "--threads",
            "1",
            "tests/fixtures/microservices.log",
        ])
        .output()
        .expect("failed to run lessence");
    assert!(
        output.status.success(),
        "lessence exited non-zero: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let raw = String::from_utf8(output.stdout).expect("lessence stdout was not UTF-8");
    let records = parse_jsonl(&raw);
    assert_eq!(
        records.iter().filter(|r| r["type"] == "group").count(),
        3,
        "--top 3 should emit exactly three group records"
    );
    assert_eq!(
        records.last().expect("JSONL stream was empty")["type"],
        "summary",
        "top-N JSONL must end with a summary record"
    );
    let completeness = &records.last().unwrap()["completeness"];
    assert!(!completeness["complete"].as_bool().unwrap());
    assert!(!completeness["groups"]["complete"].as_bool().unwrap());
    assert_eq!(completeness["groups"]["emitted"], 3);
    assert_eq!(completeness["groups"]["omitted_by_top"]["kind"], "exact");
    assert!(
        completeness["groups"]["omitted_by_top"]["value"]
            .as_u64()
            .unwrap()
            > 0
    );
}

#[test]
fn json_reports_max_lines_as_an_unknown_unprocessed_remainder() {
    let output = crate::common::lessence()
        .args([
            "--format",
            "json",
            "--max-lines",
            "2",
            "tests/fixtures/microservices.log",
        ])
        .output()
        .unwrap();
    let records = parse_jsonl(&String::from_utf8(output.stdout).unwrap());
    let input = &records.last().unwrap()["completeness"]["input"];
    assert!(!input["complete"].as_bool().unwrap());
    assert_eq!(input["processed_lines"], 2);
    assert!(input["unprocessed_after_max_lines"]["value"].is_null());
    assert_eq!(input["unprocessed_after_max_lines"]["kind"], "unknown");
}

#[test]
fn json_reports_overlong_lines_with_an_exact_count() {
    let output = crate::common::lessence()
        .args([
            "--format",
            "json",
            "--max-line-length",
            "10",
            "tests/fixtures/microservices.log",
        ])
        .output()
        .unwrap();
    let records = parse_jsonl(&String::from_utf8(output.stdout).unwrap());
    let input = &records.last().unwrap()["completeness"]["input"];
    assert!(!input["complete"].as_bool().unwrap());
    assert_eq!(input["skipped_overlong_lines"]["kind"], "exact");
    assert!(input["skipped_overlong_lines"]["value"].as_u64().unwrap() > 0);
}

#[test]
fn json_reports_failed_sources_and_keeps_stdout_valid_jsonl() {
    let output = crate::common::lessence()
        .args([
            "--format",
            "json",
            "tests/fixtures/microservices.log",
            "/definitely/not/a/lessence/input.log",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let records = parse_jsonl(&String::from_utf8(output.stdout).unwrap());
    let input = &records.last().unwrap()["completeness"]["input"];
    assert!(!input["complete"].as_bool().unwrap());
    assert_eq!(input["failed_sources"]["kind"], "exact");
    assert_eq!(input["failed_sources"]["value"], 1);
}

#[test]
fn json_summary_cap_stays_jsonl_and_reports_exact_omissions() {
    let mut file = NamedTempFile::new().unwrap();
    for byte in b'A'..=b'Z' {
        writeln!(
            file,
            "{}",
            String::from_utf8(vec![byte; byte as usize]).unwrap()
        )
        .unwrap();
    }
    for byte in b'a'..=b'z' {
        writeln!(
            file,
            "{}",
            String::from_utf8(vec![byte; byte as usize]).unwrap()
        )
        .unwrap();
    }
    file.flush().unwrap();
    let output = crate::common::lessence()
        .args(["--format", "json", "--summary", "--threshold", "100"])
        .arg(file.path())
        .output()
        .unwrap();
    let records = parse_jsonl(&String::from_utf8(output.stdout).unwrap());
    assert_eq!(records.iter().filter(|r| r["type"] == "group").count(), 30);
    let groups = &records.last().unwrap()["completeness"]["groups"];
    assert_eq!(groups["omitted_by_summary_cap"]["value"], 22);
    assert_eq!(groups["omitted_by_summary_cap"]["kind"], "exact");
}

#[test]
fn json_fit_without_a_tty_stays_valid_jsonl() {
    let output = crate::common::lessence()
        .args([
            "--format",
            "json",
            "--fit",
            "tests/fixtures/microservices.log",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let records = parse_jsonl(&String::from_utf8(output.stdout).unwrap());
    assert_eq!(records.last().unwrap()["type"], "summary");
    assert!(
        records.last().unwrap()["completeness"]["groups"]["omitted_by_fit"]
            .get("kind")
            .is_some()
    );
}

#[test]
fn json_variation_caps_are_explicit_lower_bounds() {
    let mut file = NamedTempFile::new().unwrap();
    for i in 0..70 {
        writeln!(file, "ERROR request took {}ms", 100 + i).unwrap();
    }
    file.flush().unwrap();
    let output = crate::common::lessence()
        .args(["--format", "json", "--threads", "1"])
        .arg(file.path())
        .output()
        .unwrap();
    let records = parse_jsonl(&String::from_utf8(output.stdout).unwrap());
    let uuid =
        records.iter().find(|r| r["type"] == "group").unwrap()["variation"]["DURATION"].clone();
    assert!(uuid["capped"].as_bool().unwrap());
    assert_eq!(uuid["distinct_count_kind"], "lower_bound");
    assert!(!uuid["samples_complete"].as_bool().unwrap());
    assert_eq!(uuid["omitted_sample_values"]["kind"], "lower_bound");
    let variation = &records.last().unwrap()["completeness"]["variation_values"];
    assert!(!variation["complete"].as_bool().unwrap());
    assert!(variation["capped_entries"].as_u64().unwrap() > 0);
}

#[test]
fn json_locations_are_exact_for_multiple_files_in_single_and_parallel_modes() {
    let single = run_provenance_files(Some("1"));
    let parallel = run_provenance_files(None);

    let location_shape = |records: &[serde_json::Value]| {
        let group = records
            .iter()
            .find(|record| record["type"] == "group" && record["count"] == 6)
            .unwrap();
        (
            group["first"]["line_no"].clone(),
            group["last"]["line_no"].clone(),
        )
    };
    assert_eq!(location_shape(&single), location_shape(&parallel));
}

#[test]
fn json_stdin_location_has_no_invented_source() {
    let mut child = crate::common::lessence()
        .args(["--format", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to run lessence");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            b"2026-08-08T10:00:00Z ERROR request failed id=1\n\
              2026-08-08T10:00:01Z ERROR request failed id=2\n\
              2026-08-08T10:00:02Z ERROR request failed id=3\n",
        )
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let records = parse_jsonl(&String::from_utf8(output.stdout).unwrap());
    let group = records
        .iter()
        .find(|record| record["type"] == "group")
        .unwrap();

    assert!(group["first"]["source"].is_null());
    assert_eq!(group["first"]["line_no"], 1);
    assert!(group["last"]["source"].is_null());
    assert_eq!(group["last"]["line_no"], 3);
}

#[test]
fn json_mixed_file_and_stdin_preserves_each_source() {
    let file = provenance_fixture(100);
    let mut child = crate::common::lessence()
        .args(["--format", "json"])
        .arg(file.path())
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to run lessence");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            b"2026-08-08T11:00:00Z ERROR request failed id=200\n\
              2026-08-08T11:00:01Z ERROR request failed id=201\n",
        )
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let records = parse_jsonl(&String::from_utf8(output.stdout).unwrap());
    let group = records
        .iter()
        .find(|record| record["type"] == "group" && record["count"] == 5)
        .expect("expected one group spanning file and stdin");

    assert_eq!(
        group["first"]["source"].as_str(),
        Some(file.path().to_string_lossy().as_ref())
    );
    assert_eq!(group["first"]["line_no"], 1);
    assert!(group["last"]["source"].is_null());
    assert_eq!(group["last"]["line_no"], 2);
}

fn event_groups(input: &str) -> Vec<serde_json::Value> {
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "{input}").unwrap();
    parse_jsonl(&run_lessence_json(file.path().to_str().unwrap()))
        .into_iter()
        .filter(|row| row["type"] == "group")
        .collect()
}

#[test]
fn identity_host() {
    for host in ["relay", "[relay]"] {
        let line = format!("12:00:20 {host} a:");
        assert!(
            event_groups(&line)[0]["normalized"]
                .as_str()
                .unwrap()
                .contains("<HOST>")
        );
    }
    assert_eq!(
        event_groups("12:00:20 [info] a:\n12:00:20 [error] a:").len(),
        2
    );
    assert_eq!(event_groups("12:00:20 info a:\n12:00:20 error a:").len(), 2);
}

#[test]
fn identity_object() {
    assert_eq!(
        event_groups("x={\"level\":\"info\"}\nx={\"level\":\"error\"}").len(),
        2
    );
}

#[test]
fn identity_syscall() {
    assert_eq!(event_groups("a syscall=257 b\na syscall=257 b").len(), 1);
    assert_eq!(event_groups("a syscall=257 b\na syscall=263 b").len(), 2);
    for order in [[257, 59, 42], [59, 42, 257]] {
        let lines = order.map(|n| format!("a b c d syscall={n} e"));
        assert_eq!(event_groups(&lines.join("\n")).len(), 3);
    }
}

#[test]
fn identity_status() {
    for key in ["http.status", "http-status"] {
        let lines =
            [200, 204, 500].map(|n| format!(r#"{{"method":"GET","{key}":{{"code":{n}}}}}"#));
        let groups = event_groups(&lines.join("\n"));
        assert_eq!(groups.len(), 2);
        assert!(
            groups
                .iter()
                .any(|g| g["count"] == 2
                    && g["normalized"].as_str().unwrap().contains("<STATUS_2XX>"))
        );
    }
}

#[test]
fn identity_script() {
    let lines = ["成功", "失败", "等待", "暂停", "开始", "完成", "结束"]
        .map(|v| format!("a b c d e result={v}"));
    assert_eq!(event_groups(&lines.join("\n")).len(), 1);
    assert_eq!(event_groups(&lines[..2].join("\n")).len(), 2);
}

#[test]
fn identity_verbs() {
    assert_eq!(event_groups("op=12ms\nop=15ms").len(), 1);
    assert_eq!(event_groups("op=arms\nop=disarms").len(), 2);
}

#[test]
fn identity_boundary() {
    assert!(event_groups("Audit of all available queues and related jobs showed zero ERRORS")[0]["level"].is_null());
    assert!(event_groups(&format!("msg={} level=errors", "x".repeat(240)))[0]["level"].is_null());
}

#[test]
fn identity_whole_level_at_cut() {
    let caps = format!("{} ERROR, retry", "x".repeat(58));
    assert!(event_groups(&caps)[0]["level"].is_null());
    let json = format!(r#"{}{{"level":"error","code":"x"}} tail"#, "x".repeat(241));
    assert_eq!(event_groups(&json)[0]["level"], "error");
    for suffix in ['"', ')', ',', ' ', ':', 's', '2', 'é', '字'] {
        let short = format!("(level=error{suffix} tail");
        let expected = if suffix.is_alphanumeric() {
            serde_json::Value::Null
        } else {
            event_groups(&short)[0]["level"].clone()
        };
        for end in 250..=262 {
            let line = format!("{}{short}", "x".repeat(end - "(level=error".len()));
            let want = if end > 256 {
                &serde_json::Value::Null
            } else {
                &expected
            };
            assert_eq!(&event_groups(&line)[0]["level"], want, "{end} {suffix:?}");
        }
    }
}

#[test]
fn identity_combining_marks() {
    for pair in [
        ["สำเร็จ", "ล้มเหลว"],
        ["सफलता", "विफलता"],
        ["cafe\u{301}", "cafe\u{300}"],
    ] {
        let lines = pair.map(|v| format!("a b c d e result={v}"));
        assert_eq!(event_groups(&lines.join("\n")).len(), 2, "{pair:?}");
    }
    let users = [
        "आशा",
        "रीना",
        "सुनीता",
        "दीपक",
        "सुमित",
        "राहुल",
        "मीरा",
        "नीलम",
        "गीता",
    ];
    let lines = users.map(|v| format!("a b c d e user={v}"));
    assert_eq!(event_groups(&lines.join("\n")).len(), 1);
}
