//! What a run prints: group records, summaries, top-n, briefing and stats.

use super::*;

#[test]
fn summary_ranks_every_group_of_a_wide_log() {
    let mut folder = PatternFolder::new(Config {
        thread_count: Some(1),
        summary: true,
        ..Config::default()
    });
    for i in 0..1_100 {
        folder.process_line(&distinct_word(i)).unwrap();
    }
    let SummaryRows {
        display,
        total_patterns,
        ..
    } = folder.prepare_summary(Some(0), None).unwrap();
    assert_eq!(total_patterns, 1_100, "every group must survive to ranking");
    assert_eq!(display.len(), 1_100);
}

#[test]
fn top_n_counts_every_group_of_a_wide_log() {
    let mut folder = PatternFolder::new(Config {
        thread_count: Some(1),
        top_n: Some(5),
        ..Config::default()
    });
    for i in 0..1_100 {
        folder.process_line(&distinct_word(i)).unwrap();
    }
    let TopGroups {
        shown: output,
        total_groups,
        ..
    } = folder.finish_top_n(5, None, false).unwrap();
    assert_eq!(total_groups, 1_100, "denominator must count every group");
    assert_eq!(output.len(), 5);
}

#[test]
fn a_wide_log_conserves_total_count_and_never_duplicates_a_template() {
    let mut lines = Vec::new();
    for round in 0..3 {
        lines.push("gateway heartbeat ok node=edge-01".to_string());
        for i in 0..800 {
            lines.push(format!("filler event {}", distinct_word(round * 800 + i)));
        }
    }
    let total_lines = lines.len();
    let output = render_json_with(
        Config {
            thread_count: Some(1),
            min_collapse: 3,
            ..Config::default()
        },
        &lines,
    );

    let mut seen_templates = std::collections::HashSet::new();
    let mut counted_total = 0usize;
    for v in &output {
        assert_eq!(v["type"], "group");
        let template = v["normalized"].as_str().unwrap().to_string();
        assert!(
            seen_templates.insert(template.clone()),
            "template appeared in two group records: {template}"
        );
        counted_total += v["count"].as_u64().unwrap() as usize;
    }
    assert_eq!(total_lines, 2_403);
    assert_eq!(
        counted_total, total_lines,
        "sum of group counts must equal total input lines"
    );
    let signal_count = output
        .iter()
        .find(|v| v["normalized"] == "gateway heartbeat ok node=edge-01")
        .map(|v| v["count"].as_u64().unwrap());
    assert_eq!(
        signal_count,
        Some(3),
        "the recurring signal must fold to one record"
    );
}

#[test]
fn a_recurring_line_folds_to_one_record_past_a_thousand_groups() {
    let mut lines = vec!["recurringkey".to_string()];
    lines.extend((0..1_100).map(distinct_word));
    lines.push("recurringkey".to_string());
    let output = records_with(
        Config {
            thread_count: Some(1),
            explain: true,
            ..Config::default()
        },
        &lines,
    );
    let matches = output.iter().filter(|s| s.contains("recurringkey")).count();
    assert_eq!(
        matches, 1,
        "one recurring key must fold to one group record under --explain, got: {output:?}"
    );

    let output2 = records_with(
        Config {
            thread_count: Some(1),
            ..Config::default()
        },
        &lines,
    );
    let matches2 = output2
        .iter()
        .filter(|s| s.contains("recurringkey"))
        .count();
    assert_eq!(
        matches2, 1,
        "without --explain the recurring key must also fold to one group record, got: {output2:?}"
    );
}

#[test]
fn the_thread_count_does_not_change_the_records_of_a_wide_log() {
    let mut lines = Vec::new();
    for round in 0..3 {
        lines.extend(std::iter::repeat_n(
            "gateway heartbeat ok node=edge-01".to_string(),
            400,
        ));
        lines.extend((0..800).map(|i| distinct_word(round * 800 + i)));
    }
    let run = |thread_count| {
        records_with(
            Config {
                thread_count,
                output_format: OutputFormat::Json,
                min_collapse: 3,
                ..Config::default()
            },
            &lines,
        )
    };
    let inline = run(Some(1));
    assert!(
        inline.len() > 2_400,
        "2,401 distinct events, more than 1,000 of them live at once"
    );
    assert!(
        inline[0].contains("\"count\":1200"),
        "the repeated group is one record of every member: {}",
        inline[0]
    );
    assert_eq!(
        run(None),
        inline,
        "one thread and the pool fold the same records"
    );
}

#[test]
fn a_wide_log_preserves_founder_order_and_nontransitive_membership() {
    let a = "worker process 7 started successfully at 10.0.0.1";
    let b = "worker process 9 started successfully at 10.0.0.2";
    let c = "worker process 9 stopped successfully at 10.0.0.3";
    let mut lines = vec![a.to_string(); 3];
    lines.extend((0..1_005).map(|i| format!("filler event {}", distinct_word(i))));
    lines.extend([c, c, c, b, b, b].map(String::from));
    let run = |explain| {
        render_json_with(
            Config {
                explain,
                thread_count: Some(1),
                ..Config::default()
            },
            &lines,
        )
        .into_iter()
        .filter(|v| v["normalized"].as_str().unwrap().starts_with("worker"))
        .map(|v| {
            (
                v["normalized"].clone(),
                v["count"].clone(),
                v["variation"].clone(),
            )
        })
        .collect::<Vec<_>>()
    };
    let expected = run(true);
    assert_eq!(expected.len(), 2);
    assert_eq!(
        expected[0].1, 6,
        "beta started joins the earlier alpha group across 1,005 other groups"
    );
    assert_eq!(
        expected[1].1, 3,
        "beta started never joins beta stopped, two words from alpha"
    );
    assert_eq!(run(false), expected);
}

#[test]
fn test_folding_with_finish() {
    let config = Config {
        min_collapse: 2,
        ..Config::default()
    };

    let line1 = "2025-01-20 10:15:01 [pid=12345] Connection failed to 192.168.1.100:8080";
    let line2 = "2025-01-20 10:15:02 [pid=12346] Connection failed to 192.168.1.101:8081";
    let line3 = "2025-01-20 10:15:03 [pid=12347] Connection failed to 192.168.1.102:8082";

    let results = records_with(config, &[line1, line2, line3]);
    assert!(!results.is_empty());

    let output = results.join("\n");
    assert!(
        output.contains("similar"),
        "Expected 'similar' in compact output, got: {output}"
    );
}

#[test]
fn test_no_folding_for_different_lines() {
    let line1 = "2025-01-20 10:15:01 Starting application";
    let line2 = "2025-01-20 10:15:02 Loading configuration";
    let line3 = "2025-01-20 10:15:03 Database connected";

    let output = render_with(Config::default(), &[line1, line2, line3]);

    assert!(!output.contains("collapsed"));
    assert!(output.contains("Starting application"));
    assert!(output.contains("Loading configuration"));
    assert!(output.contains("Database connected"));
}

#[test]
fn process_line_increments_total_lines() {
    let mut f = make_folder();
    f.process_line("2024-01-01 10:00:00 INFO hello 192.168.1.1")
        .unwrap();
    assert_eq!(f.stats.total_lines, 1);
}

#[test]
fn process_line_with_tokens_increments_patterns_detected() {
    let mut f = make_folder();
    f.process_line("2024-01-01 10:00:00 INFO hello 192.168.1.1")
        .unwrap();
    assert!(
        f.stats.patterns_detected >= 1,
        "patterns_detected should be >= 1, got {}",
        f.stats.patterns_detected
    );
}

#[test]
fn process_line_without_tokens_does_not_increment_patterns() {
    let mut f = make_folder();
    f.process_line("hello world").unwrap();
    assert_eq!(f.stats.patterns_detected, 0);
}

#[test]
fn process_line_counts_patterns_for_each_line() {
    let mut f = make_folder();
    f.process_line("request from 10.0.0.1").unwrap();
    f.process_line("request from 10.0.0.2").unwrap();
    assert_eq!(f.stats.total_lines, 2);
    assert!(
        f.stats.patterns_detected >= 2,
        "expected >= 2 patterns_detected, got {}",
        f.stats.patterns_detected
    );
}

#[test]
fn process_line_identical_lines_cluster_into_one_group() {
    let groups = fold(&["2024-01-01 ERROR connection refused from 10.0.0.1"; 5]);
    assert_eq!(
        groups.len(),
        1,
        "identical lines should cluster into one group"
    );
    assert_eq!(groups[0].count, 5);
}

#[test]
fn process_line_dissimilar_lines_create_separate_groups() {
    let groups = fold(&[
        "2024-01-01 ERROR disk full on /dev/sda1",
        "GET /api/health HTTP/1.1 200 OK",
    ]);
    assert!(
        groups.len() >= 2,
        "dissimilar lines should create separate groups, got {}",
        groups.len()
    );
}

#[test]
fn process_line_batches_in_parallel_mode() {
    let mut f = PatternFolder::new(Config {
        thread_count: None,
        min_collapse: 3,
        ..Config::default()
    });
    f.process_line("2024-01-01 INFO hello 10.0.0.1").unwrap();
    assert_eq!(f.batch_buffer.len(), 1, "line should be in batch_buffer");
    assert_eq!(
        f.buffer.len(),
        0,
        "buffer should be empty until batch processes"
    );
}

#[test]
fn process_line_finish_outputs_collapsed_groups() {
    let lines: Vec<String> = (0..5)
        .map(|i| format!("2024-01-01 ERROR timeout connecting to 10.0.0.{i}"))
        .collect();
    let joined = render(&lines);
    assert!(
        joined.contains("similar"),
        "5 lines exceed min_collapse 3 and collapse, got: {joined}"
    );
}

#[test]
fn process_line_advances_position_counter() {
    let mut f = make_folder();
    assert_eq!(f.position_counter, 0);
    f.process_line("hello 10.0.0.1").unwrap();
    assert_eq!(f.position_counter, 1);
    f.process_line("world 10.0.0.2").unwrap();
    assert_eq!(f.position_counter, 2);
}

#[test]
fn finish_accumulates_output_lines() {
    let mut f = make_folder();
    f.buffer
        .push(PatternGroup::new(make_line("output line", vec![]), 1));
    assert_eq!(f.stats.output_lines, 0);
    f.finish().unwrap();
    assert!(
        f.stats.output_lines > 0,
        "output_lines should be incremented once the group is emitted, got 0"
    );
}

#[test]
fn format_group_json_below_min_collapse_no_stats_change() {
    let mut f = make_folder_json();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
        ],
    );
    assert_eq!(group.count(), 2);
    let json = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    assert_eq!(
        f.stats.collapsed_groups, 0,
        "count 2 is below min_collapse 3"
    );
    assert_eq!(f.stats.lines_saved, 0);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["count"], 2);
}

#[test]
fn format_group_json_at_min_collapse_updates_stats() {
    let mut f = make_folder_json();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
        ],
    );
    assert_eq!(group.count(), 3);
    let _ = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    assert_eq!(f.stats.collapsed_groups, 1);
    assert_eq!(
        f.stats.lines_saved, 0,
        "a collapsed group shows 3 lines (first, marker, last), so 3 members save 0"
    );

    let bigger = make_group(
        "warn <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
            vec![Token::IPv4("10.0.0.4".into())],
            vec![Token::IPv4("10.0.0.5".into())],
        ],
    );
    let _ = f
        .format_group_json(&bigger, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    assert_eq!(f.stats.collapsed_groups, 2);
    assert_eq!(f.stats.lines_saved, 2, "5 - 3, as text mode counts");
}

fn key_map_folder(key_map: bool) -> PatternFolder {
    let mut f = PatternFolder::new(Config {
        key_map,
        ..json_config()
    });
    for line in [
        r#"{"level":"info","msg":"cache up","n":1}"#,
        "worker 7 started on queue alpha",
        r#"{"level":"error","msg":"cache down","n":2}"#,
    ] {
        f.process_line(line).unwrap();
    }
    f
}

fn key_map_run(key_map: bool) -> (Vec<String>, crate::keymap::KeyMapSection) {
    let mut f = key_map_folder(key_map);
    let records = f.finish().unwrap();
    (records, f.key_map_section())
}

#[test]
fn writing_records_one_at_a_time_keeps_the_json_and_counts_even_on_a_quota_error() {
    fn summary(folder: &PatternFolder) -> Vec<u8> {
        let mut bytes = Vec::new();
        folder
            .print_summary_json(&mut bytes, std::time::Duration::ZERO)
            .unwrap();
        bytes
    }

    let mut buffered = key_map_folder(true);
    let records = buffered.finish().unwrap();
    let expected = buffered.key_map_section();
    let mut direct = key_map_folder(true);
    let mut lines = Vec::new();
    direct
        .finish_json(|record| {
            lines.push(record.to_owned());
            Ok(())
        })
        .unwrap();
    assert_eq!(lines, records);
    assert_eq!(direct.stats.output_lines, records.len());
    assert_eq!(summary(&direct), summary(&buffered));

    let dir = tempfile::tempdir().unwrap();
    let mut spool = crate::report::Spool::create(dir.path(), u64::MAX).unwrap();
    spool.index_for_overview(3);
    let mut streamed = key_map_folder(true);
    let section = streamed.finish_report(&mut spool).unwrap();
    let data = std::fs::read_to_string(spool.flushed_partial().unwrap()).unwrap();
    assert_eq!(data, records.join("\n") + "\n");
    assert_eq!(section.hidden_groups, expected.hidden_groups);
    assert_eq!(section.text, expected.text);
    assert_eq!(summary(&streamed), summary(&buffered));

    let mut limited = crate::report::Spool::create(dir.path(), 1).unwrap();
    let mut failed = key_map_folder(true);
    let error = failed.finish_report(&mut limited).unwrap_err();
    assert!(error.to_string().contains("record 1 needs"), "{error}");
    assert_eq!(limited.bytes_written(), 0);
    assert_eq!(failed.stats.template_counts.total_members(), 3);
    assert_eq!(summary(&failed), summary(&buffered));
}

#[test]
fn the_key_map_section_holds_the_fed_json_records_and_hides_only_their_groups() {
    let (records, section) = key_map_run(true);
    assert_eq!(section.kinds, 1);
    assert_eq!(
        section.text,
        "2 of 3 lines are JSON records, of 1 kind:\n\
         [2x] L1..L3 {\"level\":\"error×1|info×1\",\"msg\":\"cache down×1|cache up×1\",\"n\":\"1×1|2×1\"}\n"
    );
    let ids_where = |json: bool| -> ahash::AHashSet<usize> {
        records
            .iter()
            .map(|r| serde_json::from_str::<serde_json::Value>(r).unwrap())
            .filter(|r| r["normalized"].as_str().unwrap().starts_with('{') == json)
            .map(|r| r["id"].as_u64().unwrap() as usize)
            .collect()
    };
    assert!(!ids_where(true).is_empty() && !ids_where(false).is_empty());
    assert_eq!(
        section.hidden_groups,
        ids_where(true),
        "every group of JSON records is held by the key map, and no group of a plain line"
    );
}

#[test]
fn without_the_key_map_no_section_and_no_group_is_hidden() {
    let (records, section) = key_map_run(false);
    assert_eq!(records.len(), 3);
    assert!(section.text.is_empty() && section.kinds == 0 && section.hidden_groups.is_empty());
}

#[test]
fn format_group_json_essence_mode_saves_like_text_mode() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        output_format: OutputFormat::Json,
        essence_mode: true,
        ..Config::default()
    });
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
        ],
    );
    let _ = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    assert_eq!(
        f.stats.collapsed_groups, 0,
        "essence_mode should skip collapsed_groups"
    );
    assert_eq!(
        f.stats.lines_saved, 2,
        "essence shows a group once: 3 members save count - 1, as text mode does"
    );
}

#[test]
fn format_group_json_id_increments() {
    let mut f = make_folder_json();
    let group = make_group("line", vec![vec![]]);
    let json0 = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    let json1 = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    let v0: serde_json::Value = serde_json::from_str(&json0).unwrap();
    let v1: serde_json::Value = serde_json::from_str(&json1).unwrap();
    assert_eq!(v0["id"], 0);
    assert_eq!(v1["id"], 1);
}

#[test]
fn format_group_json_token_types_sorted() {
    let mut f = make_folder_json();
    let group = make_group(
        "error <IP> <UUID>",
        vec![vec![
            Token::Uuid("aaa".into()),
            Token::IPv4("10.0.0.1".into()),
        ]],
    );
    let json = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let types: Vec<&str> = v["token_types"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let mut sorted = types.clone();
    sorted.sort_unstable();
    assert_eq!(types, sorted, "token_types should be alphabetically sorted");
}

#[test]
fn format_group_json_record_type_is_group() {
    let mut f = make_folder_json();
    let group = make_group("line", vec![vec![]]);
    let json = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["type"], "group");
}

#[test]
fn a_group_record_opens_with_the_head_the_report_index_reads() {
    let mut f = make_folder_json();
    let group = make_group("line", vec![vec![], vec![]]);
    f.format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    let json = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    assert_eq!(
        crate::overview::writer_group_head(&json),
        Some((1, 2)),
        "the report index fast path reads id and count from the record's first bytes"
    );
}

#[test]
fn print_summary_json_zero_lines() {
    let f = make_folder_json();
    let mut buf = Vec::new();
    f.print_summary_json(&mut buf, std::time::Duration::from_millis(100))
        .unwrap();
    let output = String::from_utf8(buf).unwrap();
    let v: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
    assert_eq!(v["type"], "summary");
    assert_eq!(v["compression_ratio"], 0.0);
    assert_eq!(v["input_lines"], 0);
}

#[test]
fn print_summary_json_ratio_is_saved_over_input_percent() {
    let mut f = make_folder_json();
    f.stats.total_lines = 100;
    f.stats.lines_saved = 80;
    f.stats.output_lines = 20;
    f.stats.collapsed_groups = 5;
    f.stats.patterns_detected = 50;
    f.stats.timestamps = 10;
    f.stats.ips = 5;
    f.stats.template_counts.record("synthetic", 100, None);
    let mut buf = Vec::new();
    f.print_summary_json(&mut buf, std::time::Duration::from_millis(42))
        .unwrap();
    let output = String::from_utf8(buf).unwrap();
    let v: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
    assert_eq!(v["input_lines"], 100);
    assert_eq!(v["output_lines"], 20);
    assert_eq!(v["collapsed_groups"], 5);
    assert_eq!(v["lines_saved"], 80);
    assert_eq!(v["patterns_detected"], 50);
    assert_eq!(v["elapsed_ms"], 42);
    assert!(
        (v["compression_ratio"].as_f64().unwrap() - 80.0).abs() < 0.01,
        "ratio = 80 saved / 100 input * 100"
    );
    assert_eq!(v["pattern_hits"]["timestamps"], 10);
    assert_eq!(v["pattern_hits"]["ips"], 5);
}

#[test]
fn print_summary_json_ends_with_newline() {
    let f = make_folder_json();
    let mut buf = Vec::new();
    f.print_summary_json(&mut buf, std::time::Duration::from_millis(0))
        .unwrap();
    let output = String::from_utf8(buf).unwrap();
    assert!(
        output.ends_with('\n'),
        "summary JSON should end with newline"
    );
}

#[test]
fn print_summary_json_reports_fit_omissions_exactly() {
    let mut f = make_folder();
    f.json_groups_emitted = 2;
    f.json_groups_total = Some(5);
    f.json_omitted_by_fit = 3;
    let mut buf = Vec::new();
    f.print_summary_json(&mut buf, std::time::Duration::ZERO)
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&buf).unwrap();
    let groups = &value["completeness"]["groups"];
    assert!(!groups["complete"].as_bool().unwrap());
    assert_eq!(groups["omitted_by_fit"]["value"], 3);
    assert_eq!(groups["omitted_by_fit"]["kind"], "exact");
}

#[test]
fn finish_top_n_derives_json_group_completeness() {
    let mut f = make_folder_json();
    for i in 0..4 {
        for _ in 0..(4 - i) {
            f.process_line(&format!(
                "{} event",
                ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"][i]
            ))
            .unwrap();
        }
    }
    let TopGroups {
        shown,
        total_groups: total,
        fit_truncated,
        ..
    } = f.finish_top_n(3, Some(2), false).unwrap();
    assert_eq!(total, 4);
    assert_eq!(shown.len(), 1, "a fit budget of 2 keeps budget - 1 groups");
    assert_eq!(fit_truncated, 2, "the other 2 of the top 3 are cut by fit");

    let mut buf = Vec::new();
    f.print_summary_json(&mut buf, std::time::Duration::ZERO)
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&buf).unwrap();
    let groups = &value["completeness"]["groups"];
    assert_eq!(groups["emitted"], 1);
    assert_eq!(groups["total"]["value"], 4);
    assert_eq!(
        groups["omitted_by_top"]["value"], 1,
        "the fourth group is omitted by --top 3"
    );
    assert_eq!(groups["omitted_by_summary_cap"]["value"], 0);
    assert_eq!(groups["omitted_by_fit"]["value"], 2);
    assert!(!groups["complete"].as_bool().unwrap());
}

#[test]
fn summary_keeps_groups_that_share_a_template_but_not_an_anchor() {
    let mut f = make_folder();
    for (anchor, pos) in [(11_u64, 0), (22, 1)] {
        let mut line = make_line("svc <PATH> failed", vec![]);
        line.anchor = anchor;
        f.buffer.push(PatternGroup::new(line, pos));
    }
    let SummaryRows {
        display: shown,
        total_patterns: total,
        ..
    } = f.prepare_summary(None, None).unwrap();
    assert_eq!(
        total, 2,
        "the summary merge keys on template and anchor, as merge_converged does"
    );
    assert_eq!(shown.len(), 2);
}

#[test]
fn finish_top_n_coverage_counts_only_the_groups_shown_after_fit() {
    let mut f = make_folder();
    for i in 0..4 {
        for _ in 0..(4 - i) {
            f.process_line(&format!(
                "{} event",
                ["alpha", "bravo", "charlie", "delta"][i]
            ))
            .unwrap();
        }
    }
    let TopGroups {
        shown,
        coverage_pct: coverage,
        fit_truncated,
        ..
    } = f.finish_top_n(3, Some(2), false).unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(fit_truncated, 2);
    assert_eq!(
        coverage, 40,
        "only the 4-line group is shown: 4 of 10 lines, not the 9 the top 3 hold"
    );
}

#[test]
fn framed_top_coverage_after_fit_excludes_continuations_from_the_denominator() {
    let mut f = make_folder();
    f.config.frame_continuations = true;
    for line in ["alpha", "alpha", "bravo", "charlie"] {
        f.process_line(line).unwrap();
    }
    f.absorb_ingest_report(
        &IngestReport {
            continuation_lines_to_add_back: 6,
            ..IngestReport::default()
        },
        0,
    );
    let top = f.finish_top_n(3, Some(2), false).unwrap();
    assert_eq!(top.fit_truncated, 2);
    assert_eq!(top.coverage_pct, 50, "two of four records fit");
    assert_eq!(f.coverage_unit(), "records");
    assert_eq!(f.stats.total_lines, 10);
}

#[test]
fn finish_top_n_summary_cap_classifies_omissions() {
    let mut f = make_folder_json();
    for i in 0..3 {
        for _ in 0..(3 - i) {
            f.process_line(&format!(
                "{} event",
                ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"][i]
            ))
            .unwrap();
        }
    }
    let TopGroups {
        shown,
        total_groups: total,
        fit_truncated,
        ..
    } = f.finish_top_n(1, None, true).unwrap();
    assert_eq!((shown.len(), total, fit_truncated), (1, 3, 0));

    let mut buf = Vec::new();
    f.print_summary_json(&mut buf, std::time::Duration::ZERO)
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&buf).unwrap();
    let groups = &value["completeness"]["groups"];
    assert_eq!(
        groups["omitted_by_summary_cap"]["value"], 2,
        "a cap from summary mode's default is not an explicit --top"
    );
    assert_eq!(groups["omitted_by_top"]["value"], 0);
}

#[test]
fn absorb_ingest_report_sets_input_completeness() {
    let mut f = make_folder_json();
    let report = crate::ingest::IngestReport {
        fail_pattern_matched: false,
        overlong_lines_skipped: 2,
        continuation_lines_to_add_back: 0,
        max_lines_reached: true,
        complete_input_hash: None,
    };
    f.absorb_ingest_report(&report, 1);

    let mut buf = Vec::new();
    f.print_summary_json(&mut buf, std::time::Duration::ZERO)
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&buf).unwrap();
    let input = &value["completeness"]["input"];
    assert!(!input["complete"].as_bool().unwrap());
    assert_eq!(input["skipped_overlong_lines"]["value"], 2);
    assert_eq!(input["unprocessed_after_max_lines"]["kind"], "unknown");
    assert_eq!(input["failed_sources"]["kind"], "exact");
    assert_eq!(input["failed_sources"]["value"], 1);
}

#[test]
fn format_group_dispatch_text_mode_emits_no_json() {
    let mut f = make_folder();
    let group = make_group("hello", vec![vec![]]);
    let output = f.format_group_dispatch(&group).unwrap().expect_shown().text;
    assert!(
        serde_json::from_str::<serde_json::Value>(&output).is_err(),
        "text mode output should not be JSON"
    );
}

#[test]
fn format_group_dispatch_json_mode_emits_valid_json() {
    let mut f = make_folder_json();
    let group = make_group("hello", vec![vec![]]);
    let output = f.format_group_dispatch(&group).unwrap().expect_shown().text;
    let v: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(v["type"], "group");
}

#[test]
fn count_pattern_types_ip_variants() {
    let mut f = make_folder();
    f.count_pattern_types(&[
        Token::IPv4("10.0.0.1".into()),
        Token::IPv6("::1".into()),
        Token::Port(8080),
    ]);
    assert_eq!(f.stats.ips, 2, "IPv4 and IPv6 both count as ips");
    assert_eq!(f.stats.ports, 1, "ports have a counter of their own");
}

#[test]
fn count_pattern_types_email() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::Email("a@b.com".into())]);
    assert_eq!(f.stats.emails, 1);
}

#[test]
fn count_pattern_types_kubernetes_variants() {
    let mut f = make_folder();
    f.count_pattern_types(&[
        Token::KubernetesNamespace("kube-system".into()),
        Token::VolumeName("pvc-123".into()),
        Token::PluginType("csi".into()),
        Token::PodName("nginx-abc".into()),
    ]);
    assert_eq!(f.stats.kubernetes, 4);
}

#[test]
fn count_pattern_types_gives_every_token_type_its_own_counter() {
    let mut f = make_folder();
    f.count_pattern_types(&[
        Token::Number("42".into()),
        Token::QuotedString("hello".into()),
        Token::Name("foo-bar".into()),
        Token::BracketContext(vec!["ERROR".into()]),
        Token::KeyValuePair {
            key: "k".into(),
            value: "v".into(),
            value_type: crate::patterns::ValueType::Text,
        },
        Token::LogWithModule {
            level: "INFO".into(),
            module: "main".into(),
        },
        Token::StructuredMessage {
            component: "api".into(),
            level: "info".into(),
        },
    ]);
    assert_eq!(f.stats.numbers, 1, "only Number counts as numbers");
    assert_eq!(f.stats.quoted_strings, 1);
    assert_eq!(f.stats.names, 1);
    assert_eq!(f.stats.brackets, 1);
    assert_eq!(f.stats.key_values, 1);
    assert_eq!(f.stats.log_modules, 1);
    assert_eq!(f.stats.structured, 1);
}

#[test]
fn count_pattern_types_leaves_every_counter_zero_without_tokens() {
    let mut f = make_folder();
    f.count_pattern_types(&[]);
    let s = &f.stats;
    assert_eq!(
        [
            s.timestamps,
            s.ips,
            s.ports,
            s.emails,
            s.kubernetes,
            s.hashes,
            s.fqdns,
            s.numbers,
            s.quoted_strings,
            s.names,
            s.brackets,
            s.key_values,
            s.log_modules,
            s.structured,
            s.uuids,
            s.pids,
            s.durations,
            s.cpu_quantities,
            s.http_status,
            s.sizes,
            s.paths,
            s.json,
            s.macs,
        ],
        [0; 23]
    );
}

#[test]
fn format_group_below_min_collapse_outputs_all_lines() {
    let mut f = make_folder();
    let group = make_group("error connecting", vec![vec![], vec![]]);
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "2 lines are below min_collapse 3 and print one by one"
    );
}

#[test]
fn format_group_at_min_collapse_collapses() {
    let mut f = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
        ],
    );
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert!(
        output.contains("similar"),
        "collapsed output should contain 'similar', got: {output}"
    );
    assert_eq!(f.stats.collapsed_groups, 1);
}

#[test]
fn format_group_single_line_no_collapse() {
    let mut f = make_folder();
    let group = make_group("hello", vec![vec![]]);
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert!(!output.contains("similar"));
    assert_eq!(output, "hello");
}

#[test]
fn format_group_essence_mode_uses_normalized() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        essence_mode: true,
        ..Config::default()
    });
    let group = make_group(
        "normalized <IP>",
        vec![vec![Token::IPv4("10.0.0.1".into())]],
    );
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert_eq!(output, "normalized <IP>");
}

#[test]
fn preflight_report_is_the_briefing_schema() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        ..Config::default()
    });
    f.process_line("2024-01-01 10:00:00 error").unwrap();
    f.process_line("2024-01-01 10:00:01 error").unwrap();
    let _ = f.finish().unwrap();

    let mut buf = Vec::new();
    f.print_preflight_json(&mut buf).unwrap();
    let report: serde_json::Value = serde_json::from_str(&String::from_utf8(buf).unwrap()).unwrap();
    assert_eq!(report["lines"], 2);
    assert_eq!(report["source"], serde_json::Value::Null);
    assert!(report["span"].is_object());
    assert!(report["format"].is_object());
    assert!(report["levels"].is_object());
    assert!(report["templates"]["shown"].is_array());
    assert!(report["tokens"].is_array());
}

#[test]
fn build_briefing_source_is_bare_filename() {
    let mut f = make_folder();
    f.register_source("examples/distilled/kubelet.log".to_string());
    let briefing = f.build_briefing();
    assert_eq!(briefing.source.as_deref(), Some("kubelet.log"));
}

#[test]
fn build_briefing_source_none_for_stdin() {
    let f = make_folder();
    let briefing = f.build_briefing();
    assert_eq!(briefing.source, None);
}

#[test]
fn build_briefing_tokens_only_nonzero_classes() {
    let mut f = make_folder();
    f.stats.timestamps = 10;
    f.stats.ips = 5;
    let briefing = f.build_briefing();
    let classes: Vec<&str> = briefing.tokens.iter().map(|t| t.class).collect();
    assert!(classes.contains(&"timestamps"));
    assert!(classes.contains(&"ips"));
    assert!(!classes.contains(&"emails"), "emails is 0, must be absent");
}

#[test]
fn build_briefing_tokens_sorted_by_occurrences_descending() {
    let mut f = make_folder();
    f.stats.ips = 5;
    f.stats.timestamps = 10;
    let briefing = f.build_briefing();
    assert_eq!(briefing.tokens[0].class, "timestamps");
    assert_eq!(briefing.tokens[1].class, "ips");
}

#[test]
fn build_briefing_levels_aggregate_from_process_line() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        ..Config::default()
    });
    f.process_line("E0909 13:07:09.181236 pod_workers.go] err")
        .unwrap();
    f.process_line("W0909 13:07:10.000000 transport.go] warn")
        .unwrap();
    f.process_line("plain line with no level shape").unwrap();
    let _ = f.finish().unwrap();
    let briefing = f.build_briefing();
    assert_eq!(briefing.levels.error, 1);
    assert_eq!(briefing.levels.warn, 1);
    assert_eq!(briefing.levels.lines_with_level, 2);
}

#[test]
fn build_briefing_sniffs_a_top_level_json_record_as_json() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        ..Config::default()
    });
    f.process_line(r#"{"a":1}"#).unwrap();
    f.process_line("plain text line").unwrap();
    f.process_line("more plain text").unwrap();
    let _ = f.finish().unwrap();
    let briefing = f.build_briefing();
    assert_eq!(
        briefing.format.json, 1,
        "a top-level record has no Json token; the matched-delimiter test on the raw line finds it"
    );
    assert_eq!(briefing.format.plain, 2);
    assert_eq!(briefing.format.dominant, "plain");
    assert!(
        briefing.format.mixed,
        "1 of 3 json is not a clean single format"
    );
}

#[test]
fn build_briefing_template_counts_complete_after_finish() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        ..Config::default()
    });
    for _ in 0..5 {
        f.process_line("repeated error <VARIES>").unwrap();
    }
    let _ = f.finish().unwrap();
    let briefing = f.build_briefing();
    let total: usize = briefing
        .templates
        .shown
        .iter()
        .map(|e| e.count)
        .collect::<Vec<_>>()
        .iter()
        .sum();
    assert!(total > 0);
    assert_eq!(f.stats.template_counts.total_members(), f.stats.total_lines);
}

#[test]
fn finish_top_n_records_omitted_templates_too() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        top_n: Some(1),
        ..Config::default()
    });
    for i in 0..3 {
        f.process_line(&format!("distinct template number {i}"))
            .unwrap();
    }
    let _ = f.finish_top_n(1, None, false).unwrap();
    assert_eq!(
        f.stats.template_counts.total_members(),
        f.stats.total_lines,
        "groups past --top are recorded too, so the template map stays complete"
    );
}

#[test]
fn print_stats_contains_briefing_header() {
    let f = make_folder();
    let mut buf = Vec::new();
    f.print_stats(&mut buf).unwrap();
    let output = String::from_utf8(buf).unwrap();
    assert!(output.contains("--- lessence briefing:"));
}

#[test]
fn print_stats_stdin_source_in_header() {
    let f = make_folder();
    let mut buf = Vec::new();
    f.print_stats(&mut buf).unwrap();
    let output = String::from_utf8(buf).unwrap();
    assert!(output.contains("--- lessence briefing: stdin ("));
}

#[test]
fn format_group_collapsed_lines_saved_count() {
    let mut f = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
            vec![Token::IPv4("10.0.0.4".into())],
            vec![Token::IPv4("10.0.0.5".into())],
        ],
    );
    let rollup = BTreeMap::new();
    let _ = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert_eq!(f.stats.lines_saved, 2, "5 lines collapsed: saved = 5-3 = 2");
}

#[test]
fn format_group_collapsed_at_min_saves_zero() {
    let mut f = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
        ],
    );
    let rollup = BTreeMap::new();
    let _ = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert_eq!(
        f.stats.lines_saved, 0,
        "3 lines at min_collapse: saved = 3-3 = 0"
    );
}

#[test]
fn format_group_essence_mode_lines_saved() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        essence_mode: true,
        ..Config::default()
    });
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
        ],
    );
    let rollup = BTreeMap::new();
    let _ = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert_eq!(
        f.stats.lines_saved, 1,
        "essence mode: 2 lines → saved = 2-1 = 1"
    );
}

#[test]
fn format_group_no_collapse_no_lines_saved() {
    let mut f = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
        ],
    );
    let rollup = BTreeMap::new();
    let _ = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert_eq!(f.stats.lines_saved, 0, "below min_collapse: no lines saved");
}

#[test]
fn format_group_collapsed_output_has_three_sections() {
    let mut f = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
            vec![Token::IPv4("10.0.0.4".into())],
        ],
    );
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "collapsed output should have 3 lines (first + marker + last)"
    );
}

#[test]
fn finish_top_n_returns_sorted_by_count() {
    let mut f = make_folder();
    for _ in 0..5 {
        f.process_line("2024-01-01 ERROR timeout from 10.0.0.1")
            .unwrap();
    }
    for _ in 0..2 {
        f.process_line("GET /api/health HTTP/1.1 200 OK").unwrap();
    }
    f.process_line("unique log entry with no pattern match")
        .unwrap();

    let TopGroups {
        shown: top,
        total_groups,
        ..
    } = f.finish_top_n(2, None, false).unwrap();
    assert_eq!(top.len(), 2, "should return top 2");
    assert!(
        top[0].0 >= top[1].0,
        "should be sorted descending: {} >= {}",
        top[0].0,
        top[1].0
    );
    assert!(total_groups >= 2, "total_groups should count all groups");
}

#[test]
fn finish_top_n_returns_correct_total_groups() {
    let mut f = make_folder();
    f.process_line("line A with 10.0.0.1").unwrap();
    f.process_line("line B with 10.0.0.2").unwrap();
    f.process_line("line C with something else entirely different")
        .unwrap();
    let TopGroups { total_groups, .. } = f.finish_top_n(10, None, false).unwrap();
    assert!(total_groups >= 1, "should have at least 1 group");
}

#[test]
fn finish_top_n_returns_every_group_when_n_exceeds_them() {
    let mut f = make_folder();
    f.process_line("only one line 10.0.0.1").unwrap();
    let TopGroups { shown: top, .. } = f.finish_top_n(100, None, false).unwrap();
    assert_eq!(top.len(), 1, "n = 100 over one group returns that group");
}

#[test]
fn finish_top_n_one_group_of_identical_lines_covers_100_percent() {
    let mut f = make_folder();
    for _ in 0..10 {
        f.process_line("2024-01-01 ERROR same 10.0.0.1").unwrap();
    }
    let TopGroups {
        coverage_pct: coverage,
        ..
    } = f.finish_top_n(10, None, false).unwrap();
    assert_eq!(coverage, 100, "single group covering all lines = 100%");
}

#[test]
fn finish_drains_buffer_chronologically() {
    let output = records_with(
        test_view::test_config(),
        &[
            "2024-01-01 ERROR first unique line with 10.0.0.1",
            "GET /api/v2/status HTTP/1.1 200 OK",
        ],
    );
    assert!(output.len() >= 2, "should output at least 2 groups");
    assert!(
        output[0].contains("first unique"),
        "first output should be the earliest group"
    );
}

#[test]
fn finish_updates_output_lines() {
    let mut f = make_folder();
    f.process_line("a line 10.0.0.1").unwrap();
    f.process_line("another line 10.0.0.2").unwrap();
    let _output = f.finish().unwrap();
    assert!(
        f.stats.output_lines > 0,
        "finish should update output_lines stat"
    );
}

#[test]
fn prepare_summary_keeps_a_refugee_apart_as_the_text_output_does() {
    let mut f = make_folder();
    f.buffer.push(PatternGroup::new(
        make_line("error <IP>", vec![Token::IPv4("10.0.0.1".into())]),
        1,
    ));
    let mut refugee = PatternGroup::new(
        make_line("error <IP>", vec![Token::IPv4("10.0.0.2".into())]),
        2,
    );
    refugee.refugee = true;
    f.buffer.push(refugee);
    let SummaryRows { total_patterns, .. } = f.prepare_summary(None, None).unwrap();
    assert_eq!(total_patterns, 2);
}

#[test]
fn prepare_summary_merges_identical_groups() {
    let mut f = make_folder();
    f.buffer.push(PatternGroup::new(
        make_line("error <IP>", vec![Token::IPv4("10.0.0.1".into())]),
        1,
    ));
    f.buffer.push(PatternGroup::new(
        make_line("error <IP>", vec![Token::IPv4("10.0.0.2".into())]),
        2,
    ));
    let SummaryRows {
        display,
        total_patterns,
        ..
    } = f.prepare_summary(None, None).unwrap();
    assert_eq!(total_patterns, 1, "identical normalized text should merge");
    assert_eq!(display[0].0, 2, "merged count should be 1+1=2");
}

#[test]
fn prepare_summary_accumulates_counts() {
    let mut f = make_folder();
    let mut g1 = PatternGroup::new(make_line("err <IP>", vec![]), 1);
    g1.add_line(make_line("err <IP>", vec![]), 2);
    g1.add_line(make_line("err <IP>", vec![]), 3);
    let mut g2 = PatternGroup::new(make_line("err <IP>", vec![]), 10);
    g2.add_line(make_line("err <IP>", vec![]), 11);
    f.buffer.push(g1);
    f.buffer.push(g2);
    let SummaryRows { display, .. } = f.prepare_summary(None, None).unwrap();
    assert_eq!(display[0].0, 5, "merged count should be 3+2=5");
}

#[test]
fn account_summary_counts_printed_lines_and_shared_savings() {
    let display: Vec<(usize, String)> = [5, 3, 2, 1]
        .into_iter()
        .map(|c| (c, format!("entry {c}")))
        .collect();
    let mut f = make_folder();
    f.account_summary(&display);
    assert_eq!(f.stats.output_lines, 4, "one printed line per entry");
    assert_eq!(f.stats.collapsed_groups, 2, "5 and 3 reach min_collapse 3");
    assert_eq!(f.stats.lines_saved, 2, "(5-3) + (3-3)");

    let mut essence = PatternFolder::new(Config {
        thread_count: Some(1),
        essence_mode: true,
        ..Config::default()
    });
    essence.account_summary(&display);
    assert_eq!(essence.stats.collapsed_groups, 0);
    assert_eq!(essence.stats.lines_saved, 4 + 2 + 1, "every further member");
}

#[test]
fn prepare_summary_sorts_descending() {
    let mut f = make_folder();
    f.buffer
        .push(PatternGroup::new(make_line("small", vec![]), 1));
    let mut big = PatternGroup::new(make_line("big", vec![]), 10);
    for i in 0..4 {
        big.add_line(make_line("big", vec![]), 11 + i);
    }
    f.buffer.push(big);
    let SummaryRows { display, .. } = f.prepare_summary(None, None).unwrap();
    assert!(display[0].0 >= display[1].0, "should sort descending");
}

#[test]
fn prepare_summary_top_n_limits() {
    let mut f = make_folder();
    for i in 0..10 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("pattern{i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows {
        display,
        total_patterns: total,
        ..
    } = f.prepare_summary(Some(3), None).unwrap();
    assert_eq!(display.len(), 3, "top_n=3 should return 3");
    assert_eq!(total, 10, "total_patterns should be 10");
}

#[test]
fn prepare_summary_top_zero_shows_all() {
    let mut f = make_folder();
    for i in 0..5 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("p{i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows { display, .. } = f.prepare_summary(Some(0), None).unwrap();
    assert_eq!(display.len(), 5, "top_n=0 should show all");
}

#[test]
fn prepare_summary_default_cap_at_30() {
    let mut f = make_folder();
    for i in 0..50 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("unique{i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows {
        display,
        was_capped,
        ..
    } = f.prepare_summary(None, None).unwrap();
    assert_eq!(display.len(), 30, "default cap should be 30");
    assert!(was_capped, "should indicate capping");
}

#[test]
fn prepare_summary_fit_budget_limits() {
    let mut f = make_folder();
    for i in 0..20 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("line{i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows {
        display,
        fit_truncated,
        ..
    } = f.prepare_summary(None, Some(5)).unwrap();
    assert_eq!(display.len(), 4, "fit_budget=5 → show 4 (budget-1)");
    assert_eq!(fit_truncated, 16, "should report 16 remaining");
}

#[test]
fn prepare_summary_flushes_batch_buffer() {
    let mut f = PatternFolder::new(Config {
        thread_count: None,
        min_collapse: 3,
        ..Config::default()
    });
    f.process_line("2024-01-01 ERROR test 10.0.0.1").unwrap();
    assert!(!f.batch_buffer.is_empty(), "should have buffered line");
    let SummaryRows { display, .. } = f.prepare_summary(None, None).unwrap();
    assert!(!display.is_empty(), "should have processed batch");
}

#[test]
fn summary_line_no_width() {
    let line = PatternFolder::format_summary_line(5, "error occurred", None);
    assert_eq!(line, "[5x] error occurred");
}

#[test]
fn summary_line_fits_in_width() {
    let line = PatternFolder::format_summary_line(5, "error", Some(100));
    assert_eq!(line, "[5x] error");
}

#[test]
fn summary_line_truncated() {
    let long_rep = "a".repeat(100);
    let line = PatternFolder::format_summary_line(5, &long_rep, Some(50));
    assert!(line.ends_with("..."), "should truncate with ...: {line}");
    assert!(line.len() <= 50);
}

#[test]
fn summary_line_avail_under_20_no_truncate() {
    let line = PatternFolder::format_summary_line(5, "abcdefghij", Some(10));
    assert_eq!(
        line, "[5x] abcdefghij",
        "avail of 20 or less keeps the full text"
    );
}

#[test]
fn summary_line_truncates_on_multibyte_char_boundary() {
    let rep = "\u{2122}".repeat(30);
    let line = PatternFolder::format_summary_line(5, &rep, Some(30));
    assert!(
        line.ends_with("..."),
        "avail 30 - 5 - 3 = 22 bytes lands inside a 3-byte char and snaps down: {line}"
    );
    assert!(line.len() <= 30, "should fit in width: len={}", line.len());
}

#[test]
fn coverage_msg_zero_lines() {
    let msg = make_folder().format_coverage_message(0, 0, 0, 0, false);
    assert!(msg.contains("0% coverage"));
}

#[test]
fn build_stats_json_zero_lines() {
    let f = make_folder();
    let json = f.build_stats_json(Duration::from_millis(100));
    assert!(json.compression_ratio.abs() < f64::EPSILON);
    assert_eq!(json.input_lines, 0);
    assert_eq!(json.elapsed_ms, 100);
}

#[test]
fn build_stats_json_with_data() {
    let mut f = make_folder();
    f.stats.total_lines = 100;
    f.stats.lines_saved = 50;
    f.stats.output_lines = 50;
    f.stats.timestamps = 10;
    f.stats.ips = 5;
    let json = f.build_stats_json(Duration::from_secs(1));
    assert!((json.compression_ratio - 50.0).abs() < f64::EPSILON);
    assert_eq!(json.input_lines, 100);
    assert_eq!(json.output_lines, 50);
    assert_eq!(json.elapsed_ms, 1000);
    assert_eq!(json.pattern_hits.timestamps, 10);
    assert_eq!(json.pattern_hits.ips, 5);
}

#[test]
fn build_briefing_format_exactly_90_pct_dominant_not_mixed() {
    let mut f = make_folder();
    f.stats.format_plain = 90;
    f.stats.format_json = 10;
    let briefing = f.build_briefing();
    assert!(!briefing.format.mixed, "exactly 90% dominant is not mixed");
}

#[test]
fn build_briefing_format_below_90_pct_dominant_is_mixed() {
    let mut f = make_folder();
    f.stats.format_plain = 89;
    f.stats.format_json = 11;
    let briefing = f.build_briefing();
    assert!(briefing.format.mixed, "89% dominant should be mixed");
}

#[test]
fn build_briefing_format_all_one_class_not_mixed() {
    let mut f = make_folder();
    f.stats.format_plain = 100;
    let briefing = f.build_briefing();
    assert!(!briefing.format.mixed);
    assert_eq!(briefing.format.dominant, "plain");
}

#[test]
fn count_pattern_types_hash() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::Hash(crate::patterns::HashType::MD5, "abc".into())]);
    assert_eq!(f.stats.hashes, 1);
}

#[test]
fn count_pattern_types_uuid() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::Uuid("550e-8400".into())]);
    assert_eq!(f.stats.uuids, 1);
}

#[test]
fn count_pattern_types_pid() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::Pid(1234)]);
    assert_eq!(f.stats.pids, 1);
}

#[test]
fn count_pattern_types_thread_id() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::ThreadID("5678".into())]);
    assert_eq!(f.stats.pids, 1);
}

#[test]
fn count_pattern_types_duration() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::Duration("5s".into())]);
    assert_eq!(f.stats.durations, 1);
}

#[test]
fn count_pattern_types_size() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::Size("1MB".into())]);
    assert_eq!(f.stats.sizes, 1);
}

#[test]
fn count_pattern_types_http_status() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::HttpStatus(200)]);
    assert_eq!(f.stats.http_status, 1);
}

#[test]
fn count_pattern_types_http_status_class() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::HttpStatusClass("2xx".into())]);
    assert_eq!(f.stats.http_status, 1);
}

#[test]
fn count_pattern_types_path() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::Path("/var/log".into())]);
    assert_eq!(f.stats.paths, 1);
}

#[test]
fn count_pattern_types_json() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::EmbeddedJson("{}".into())]);
    assert_eq!(f.stats.json, 1);
    assert_eq!(f.stats.paths, 0);
}

#[test]
fn count_pattern_types_number() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::Number("42".into())]);
    assert_eq!(f.stats.numbers, 1);
}

#[test]
fn count_pattern_types_quoted_string() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::QuotedString("hello".into())]);
    assert_eq!(f.stats.quoted_strings, 1);
    assert_eq!(f.stats.numbers, 0);
}

#[test]
fn count_pattern_types_fqdn() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::Fqdn("example.com".into())]);
    assert_eq!(f.stats.fqdns, 1);
    assert_eq!(f.stats.ips, 0, "FQDNs must not count as IPs");
    f.count_pattern_types(&[Token::Fqdn("example.org".into())]);
    assert_eq!(f.stats.fqdns, 2, "a second hit accumulates");
}

#[test]
fn count_pattern_types_name() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::Name("app".into())]);
    assert_eq!(f.stats.names, 1);
    assert_eq!(f.stats.numbers, 0);
    f.count_pattern_types(&[Token::Name("app".into())]);
    assert_eq!(f.stats.names, 2, "a second hit accumulates");
}

#[test]
fn count_pattern_types_bracket_context() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::BracketContext(vec!["error".into()])]);
    assert_eq!(f.stats.brackets, 1);
    assert_eq!(f.stats.numbers, 0);
}

#[test]
fn count_pattern_types_kv_pair() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::KeyValuePair {
        key: "k".into(),
        value: "v".into(),
        value_type: crate::patterns::ValueType::Text,
    }]);
    assert_eq!(f.stats.key_values, 1);
    assert_eq!(f.stats.numbers, 0);
}

#[test]
fn count_pattern_types_log_module() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::LogWithModule {
        module: "mod".into(),
        level: "error".into(),
    }]);
    assert_eq!(f.stats.log_modules, 1);
    assert_eq!(f.stats.numbers, 0);
}

#[test]
fn count_pattern_types_structured_message() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::StructuredMessage {
        component: "api".into(),
        level: "info".into(),
    }]);
    assert_eq!(f.stats.structured, 1);
    assert_eq!(f.stats.numbers, 0);
}

#[test]
fn sequential_clustering_empty_tokens_no_pattern() {
    let mut f = make_folder();
    let line = make_line("no patterns here", vec![]);
    f.sequential_clustering(line).unwrap();
    assert_eq!(f.stats.patterns_detected, 0);
}

#[test]
fn sequential_clustering_with_tokens_increments() {
    let mut f = make_folder();
    let line = make_line("error <IP>", vec![Token::IPv4("10.0.0.1".into())]);
    f.sequential_clustering(line).unwrap();
    assert_eq!(f.stats.patterns_detected, 1);
    assert_eq!(f.stats.ips, 1);
}

#[test]
fn prepare_summary_top_zero_no_cap_50() {
    let mut f = make_folder();
    for i in 0..50 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("pattern {i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows {
        display,
        was_capped,
        ..
    } = f.prepare_summary(Some(0), None).unwrap();
    assert!(!was_capped);
    assert_eq!(display.len(), 50);
}

#[test]
fn prepare_summary_fit_budget_10_of_50() {
    let mut f = make_folder();
    for i in 0..50 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("pattern {i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows {
        display,
        fit_truncated,
        ..
    } = f.prepare_summary(None, Some(10)).unwrap();
    assert!(display.len() <= 10);
    assert!(fit_truncated > 0);
}

#[test]
fn finish_top_n_zero_input_lines() {
    let mut f = make_folder();
    f.stats.total_lines = 0;
    let TopGroups {
        coverage_pct: coverage,
        ..
    } = f.finish_top_n(10, None, false).unwrap();
    assert_eq!(coverage, 0);
}

#[test]
fn prepare_summary_returns_nonempty_for_nonempty_buffer() {
    let mut f = make_folder();
    f.buffer
        .push(PatternGroup::new(make_line("error", vec![]), 1));
    let SummaryRows {
        display,
        total_patterns: total,
        was_capped,
        fit_truncated,
    } = f.prepare_summary(None, None).unwrap();
    assert!(
        !display.is_empty(),
        "should return entries for non-empty buffer"
    );
    assert_eq!(total, 1);
    assert!(!was_capped);
    assert_eq!(fit_truncated, 0);
}

#[test]
fn prepare_summary_budget_equal_to_group_count_truncates_nothing() {
    let mut f = make_folder();
    for i in 0..5 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("p{i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows {
        display,
        fit_truncated,
        ..
    } = f.prepare_summary(Some(0), Some(5)).unwrap();
    assert_eq!(display.len(), 5);
    assert_eq!(
        fit_truncated, 0,
        "5 groups equal the budget of 5, not more: nothing truncated"
    );
}

#[test]
fn prepare_summary_budget_below_group_count_keeps_budget_minus_one() {
    let mut f = make_folder();
    for i in 0..5 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("p{i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows {
        display,
        fit_truncated,
        ..
    } = f.prepare_summary(Some(0), Some(3)).unwrap();
    assert_eq!(display.len(), 2, "budget 3 shows budget - 1 = 2");
    assert_eq!(fit_truncated, 3, "5 - 2 = 3 remaining");
}

#[test]
fn prepare_summary_top_zero_fit_budget_one() {
    let mut f = make_folder();
    for i in 0..5 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("p{i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows {
        display,
        fit_truncated,
        ..
    } = f.prepare_summary(Some(0), Some(1)).unwrap();
    assert_eq!(display.len(), 0, "budget 1 shows budget - 1 = 0");
    assert_eq!(fit_truncated, 5, "all 5 remain");
}

#[test]
fn prepare_summary_fit_budget_exact() {
    let mut f = make_folder();
    for i in 0..5 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("p{i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows {
        display,
        fit_truncated,
        ..
    } = f.prepare_summary(None, Some(5)).unwrap();
    assert_eq!(display.len(), 5);
    assert_eq!(
        fit_truncated, 0,
        "5 groups equal the budget of 5, not more: nothing truncated"
    );
}

#[test]
fn summary_line_truncates_with_ellipsis_when_avail_exceeds_20() {
    let line = PatternFolder::format_summary_line(5, &"x".repeat(30), Some(30));
    assert!(
        line.ends_with("..."),
        "5 + 30 exceeds width 30 and avail 30 - 5 - 3 = 22 is over 20: {line}"
    );
    assert!(line.len() <= 30, "should fit in width: len={}", line.len());
}

#[test]
fn summary_line_prefix_plus_rep_exactly_at_width() {
    let line = PatternFolder::format_summary_line(5, &"x".repeat(25), Some(30));
    assert!(
        !line.ends_with("..."),
        "prefix 5 + text 25 equals width 30: no truncation: {line}"
    );
}

#[test]
fn summary_line_avail_of_exactly_20_does_not_truncate() {
    let long = "x".repeat(30);
    let line = PatternFolder::format_summary_line(5, &long, Some(28));
    assert!(
        !line.ends_with("..."),
        "avail 28 - 5 - 3 = 20 is not over 20: {line}"
    );
}

#[test]
fn summary_line_avail_21_does_truncate() {
    let long = "x".repeat(30);
    let line = PatternFolder::format_summary_line(5, &long, Some(29));
    assert!(
        line.ends_with("..."),
        "avail 29 - 5 - 3 = 21 is over 20: {line}"
    );
}

#[test]
fn finish_summary_accounts_only_the_rows_a_fit_budget_shows() {
    let mut f = make_folder();
    f.stats.total_lines = 100;
    for i in 0..10 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("pattern {i}"), vec![]),
            i + 1,
        ));
    }
    assert_eq!(
        f.finish_summary(
            &SummaryRequest {
                top_n: None,
                fit_budget: Some(3),
                max_width: None,
            },
            &IngestReport::default(),
            0,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap(),
        crate::output::Reader::Open
    );
    assert_eq!(
        f.stats.output_lines, 2,
        "a fit budget of 3 over 10 patterns prints budget - 1 rows"
    );
}

#[test]
fn finish_summary_declares_the_patterns_a_fit_budget_leaves_out() {
    let mut f = make_folder();
    f.stats.total_lines = 100;
    for i in 0..10 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("pattern {i}"), vec![]),
            i + 1,
        ));
    }
    let mut out = Vec::new();
    assert_eq!(
        f.finish_summary(
            &SummaryRequest {
                top_n: None,
                fit_budget: Some(3),
                max_width: None,
            },
            &IngestReport::default(),
            0,
            &mut out,
            &mut Vec::new(),
        )
        .unwrap(),
        crate::output::Reader::Open
    );
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.contains("more patterns (remove --fit for full output)"),
        "{out}"
    );
}

#[test]
fn finish_top_n_flushes_batch_buffer() {
    let mut f = make_folder();
    f.stats.total_lines = 5;
    f.batch_buffer.push(("error one".to_string(), None));
    f.batch_buffer.push(("error two".to_string(), None));
    let TopGroups {
        shown: output,
        total_groups: total,
        ..
    } = f.finish_top_n(10, None, false).unwrap();
    assert!(f.batch_buffer.is_empty(), "batch should be flushed");
    assert_eq!(
        (total, output.len()),
        (2, 2),
        "both buffered lines were processed into groups"
    );
}

#[test]
fn finish_top_n_updates_output_lines() {
    let mut f = make_folder();
    f.stats.total_lines = 10;
    for i in 0..3 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("error {i}"), vec![]),
            i + 1,
        ));
    }
    let before = f.stats.output_lines;
    let _ = f.finish_top_n(10, None, false).unwrap();
    assert!(
        f.stats.output_lines > before,
        "should increment output_lines"
    );
}

#[test]
fn finish_top_n_coverage_50_percent() {
    let mut f = make_folder();
    f.stats.total_lines = 100;
    let mut group = PatternGroup::new(make_line("error", vec![]), 1);
    for i in 1..50 {
        group.add_line(make_line("error", vec![]), i + 1);
    }
    f.buffer.push(group);
    let TopGroups {
        coverage_pct: coverage,
        ..
    } = f.finish_top_n(10, None, false).unwrap();
    assert_eq!(
        coverage, 50,
        "one 50-line group of 100 input lines = 50% coverage"
    );
}

#[test]
fn format_group_lines_saved_arithmetic() {
    let mut f = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
            vec![Token::IPv4("10.0.0.4".into())],
            vec![Token::IPv4("10.0.0.5".into())],
        ],
    );
    let rollup = BTreeMap::new();
    f.format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap();
    assert_eq!(f.stats.lines_saved, 2, "5 lines collapsed saves 5 - 3 = 2");
}

#[test]
fn format_group_single_line_no_last() {
    let mut f = make_folder();
    let group = make_group("single line", vec![vec![]]);
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert_eq!(
        output.lines().count(),
        1,
        "single line should have 1 line: {output}"
    );
}

#[test]
fn format_group_two_lines_has_last() {
    let mut f = make_folder();
    let group = make_group("error msg", vec![vec![], vec![]]);
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert!(
        output.lines().count() >= 2,
        "two lines should show both: {output}"
    );
}

#[test]
fn format_group_essence_identical_suppresses_last() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        essence_mode: true,
        ..Config::default()
    });
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
            vec![Token::IPv4("10.0.0.4".into())],
        ],
    );
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    let line_count = output.lines().count();
    assert!(
        line_count <= 2,
        "essence mode with identical first and last template suppresses the last line: {output}"
    );
}

#[test]
fn build_briefing_tokens_count_of_one_is_shown() {
    let mut f = make_folder();
    f.stats.hashes = 1;
    let briefing = f.build_briefing();
    assert!(briefing.tokens.iter().any(|t| t.class == "hashes"));
}

#[test]
fn build_briefing_tokens_count_of_zero_is_absent() {
    let f = make_folder();
    let briefing = f.build_briefing();
    assert!(briefing.tokens.is_empty());
}

#[test]
fn format_group_collapsed_marker_exact_count_legacy() {
    let mut f = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
            vec![Token::IPv4("10.0.0.4".into())],
            vec![Token::IPv4("10.0.0.5".into())],
        ],
    );
    let empty_rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(empty_rollup.clone()))
        .unwrap()
        .text;
    assert!(
        output.contains("+3 similar"),
        "5 lines with empty rollup: marker should say +3 similar (5-2=3), got: {output}"
    );
}

#[test]
fn format_group_single_line_group_has_no_last_line() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 2,
        ..Config::default()
    });
    let group = make_group("single", vec![vec![]]);
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert_eq!(
        output.lines().count(),
        1,
        "a one-line group has no last line to show, even at min_collapse 2: {output}"
    );
}

#[test]
fn format_group_count_4_collapsed_has_last_line() {
    let mut f = make_folder();
    let mut line1 = make_line("error connecting to server", vec![]);
    line1.original = "error connecting to server A".to_string();
    let mut line2 = make_line("error connecting to server", vec![]);
    line2.original = "error connecting to server B".to_string();
    let mut line3 = make_line("error connecting to server", vec![]);
    line3.original = "error connecting to server C".to_string();
    let mut line4 = make_line("error connecting to server", vec![]);
    line4.original = "error connecting to server D".to_string();
    let mut group = PatternGroup::new(line1, 1);
    group.add_line(line2, 2);
    group.add_line(line3, 3);
    group.add_line(line4, 4);
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    let line_count = output.lines().count();
    assert!(
        line_count >= 3,
        "count=4 collapsed should have first+marker+last ({line_count} lines): {output}"
    );
    assert!(
        output.contains("server D"),
        "last line should appear in collapsed output: {output}"
    );
}

#[test]
fn format_group_non_essence_different_first_last_shows_both() {
    let mut f = make_folder();
    let mut line1 = make_line("error connecting to server", vec![]);
    line1.original = "error connecting to A".to_string();
    let mut line2 = make_line("error connecting to server", vec![]);
    line2.original = "error connecting to B".to_string();
    let mut line3 = make_line("error connecting to server", vec![]);
    line3.original = "error connecting to C".to_string();
    let mut group = PatternGroup::new(line1, 1);
    group.add_line(line2, 2);
    group.add_line(line3, 3);
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert!(
        output.contains("error connecting to C"),
        "non-essence collapsed with different first/last should show last: {output}"
    );
}

#[test]
fn format_group_non_essence_same_first_last_still_shows_last() {
    let mut f = make_folder();
    let line1 = make_line("identical text", vec![]);
    let line2 = make_line("identical text", vec![]);
    let line3 = make_line("identical text", vec![]);
    let mut group = PatternGroup::new(line1, 1);
    group.add_line(line2, 2);
    group.add_line(line3, 3);
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    let line_count = output.lines().count();
    assert_eq!(
        line_count, 3,
        "non-essence collapsed with same first/last should still show 3 lines: {output}"
    );
}

#[test]
fn format_group_essence_non_collapsed_count_1_no_lines_saved() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        essence_mode: true,
        ..Config::default()
    });
    let group = make_group("single pattern", vec![vec![]]);
    let rollup = BTreeMap::new();
    let _ = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert_eq!(
        f.stats.lines_saved, 0,
        "essence mode count=1 should not save lines"
    );
}

#[test]
fn format_group_essence_non_collapsed_count_2_saves_lines() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        essence_mode: true,
        ..Config::default()
    });
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
        ],
    );
    let rollup = BTreeMap::new();
    let _ = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert_eq!(
        f.stats.lines_saved, 1,
        "essence mode count=2 should save 1 line"
    );
}

#[test]
fn finish_summary_flushes_batch_buffer() {
    let mut f = make_folder();
    f.stats.total_lines = 5;
    f.batch_buffer
        .push(("2024-01-01 ERROR one 10.0.0.1".to_string(), None));
    f.batch_buffer
        .push(("2024-01-01 ERROR two 10.0.0.2".to_string(), None));
    assert!(!f.batch_buffer.is_empty());
    let result = f.finish_summary(
        &SummaryRequest {
            top_n: None,
            fit_budget: None,
            max_width: None,
        },
        &IngestReport::default(),
        0,
        &mut Vec::new(),
        &mut Vec::new(),
    );
    assert!(result.is_ok());
    assert!(
        f.batch_buffer.is_empty(),
        "finish_summary should flush batch_buffer via prepare_summary"
    );
}

#[test]
fn prepare_summary_fit_truncated_zero_when_under_budget() {
    let mut f = make_folder();
    for i in 0..3 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("p{i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows { fit_truncated, .. } = f.prepare_summary(None, Some(10)).unwrap();
    assert_eq!(
        fit_truncated, 0,
        "3 patterns within budget=10 should have fit_truncated=0"
    );
}

#[test]
fn prepare_summary_fit_truncated_nonzero_when_over_budget() {
    let mut f = make_folder();
    for i in 0..10 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("p{i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows { fit_truncated, .. } = f.prepare_summary(None, Some(5)).unwrap();
    assert_eq!(
        fit_truncated, 6,
        "budget 5 shows budget - 1 = 4 of 10 patterns"
    );
}

#[test]
fn finish_top_n_zero_total_lines_zero_coverage() {
    let mut f = make_folder();
    f.stats.total_lines = 0;
    f.buffer
        .push(PatternGroup::new(make_line("error", vec![]), 1));
    let TopGroups {
        coverage_pct: coverage,
        ..
    } = f.finish_top_n(10, None, false).unwrap();
    assert_eq!(
        coverage, 0,
        "zero total_input_lines should produce 0% coverage"
    );
}

#[test]
fn finish_top_n_nonzero_total_lines_nonzero_coverage() {
    let mut f = make_folder();
    f.stats.total_lines = 10;
    let mut group = PatternGroup::new(make_line("error", vec![]), 1);
    for i in 1..10 {
        group.add_line(make_line("error", vec![]), i + 1);
    }
    f.buffer.push(group);
    let TopGroups {
        coverage_pct: coverage,
        ..
    } = f.finish_top_n(10, None, false).unwrap();
    assert_eq!(coverage, 100, "10/10 lines should be 100% coverage");
}

#[test]
fn build_stats_json_serializes_to_writer() {
    let mut f = make_folder();
    f.stats.total_lines = 50;
    f.stats.lines_saved = 25;
    f.stats.output_lines = 25;
    f.stats.timestamps = 5;
    let stats = f.build_stats_json(Duration::from_millis(42));
    let mut buf = Vec::new();
    serde_json::to_writer(&mut buf, &stats).unwrap();
    let output = String::from_utf8(buf).unwrap();
    assert!(!output.is_empty(), "stats JSON should not be empty");
    let v: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(v["input_lines"], 50);
    assert_eq!(v["output_lines"], 25);
    assert_eq!(v["elapsed_ms"], 42);
    assert_eq!(v["pattern_hits"]["timestamps"], 5);
}

#[test]
fn get_stats_returns_current_stats() {
    let mut f = make_folder();
    f.stats.total_lines = 42;
    f.stats.ips = 7;
    f.stats.timestamps = 3;
    let stats = f.get_stats();
    assert_eq!(
        stats.total_lines, 42,
        "get_stats should return current total_lines"
    );
    assert_eq!(stats.ips, 7, "get_stats should return current ips");
    assert_eq!(
        stats.timestamps, 3,
        "get_stats should return current timestamps"
    );
}

#[test]
fn get_stats_reflects_processing() {
    let mut f = make_folder();
    f.process_line("2024-01-01 10:00:00 INFO hello 192.168.1.1")
        .unwrap();
    f.process_line("2024-01-01 10:00:01 INFO world 192.168.1.2")
        .unwrap();
    let stats = f.get_stats();
    assert_eq!(stats.total_lines, 2, "should have processed 2 lines");
    assert!(
        stats.patterns_detected > 0,
        "should detect patterns after processing"
    );
}

#[test]
fn fold_metrics_agree_between_text_and_json_modes() {
    let run = |format: OutputFormat| {
        let mut f = PatternFolder::new(Config {
            thread_count: Some(1),
            output_format: format,
            ..Config::default()
        });
        for i in 0..20 {
            f.process_line(&format!("error connecting to 10.0.0.{i} timeout"))
                .unwrap();
        }
        let _ = f.finish().unwrap();
        let s = f.build_stats_json(Duration::from_millis(1));
        (
            s.lines_saved,
            s.collapsed_groups,
            s.compression_ratio.to_bits(),
        )
    };
    assert_eq!(
        run(OutputFormat::Text),
        run(OutputFormat::Json),
        "bit-exact ratio: both modes run one computation"
    );
}

#[test]
fn summary_record_and_stats_json_report_identical_metrics() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        output_format: OutputFormat::Json,
        ..Config::default()
    });
    for i in 0..20 {
        f.process_line(&format!("error connecting to 10.0.0.{i} timeout"))
            .unwrap();
    }
    let _ = f.finish().unwrap();
    let mut buf = Vec::new();
    f.print_summary_json(&mut buf, Duration::from_millis(5))
        .unwrap();
    let record: serde_json::Value = serde_json::from_slice(&buf).unwrap();
    let stats = f.build_stats_json(Duration::from_millis(5));
    assert_eq!(
        record["lines_saved"].as_u64().unwrap() as usize,
        stats.lines_saved
    );
    assert_eq!(
        record["collapsed_groups"].as_u64().unwrap() as usize,
        stats.collapsed_groups
    );
    assert_eq!(
        record["compression_ratio"].as_f64().unwrap().to_bits(),
        stats.compression_ratio.to_bits()
    );
}

#[test]
fn new_sizes_thread_pool_from_explicit_thread_count() {
    let f = PatternFolder::new(Config {
        thread_count: Some(3),
        ..Config::default()
    });
    let LineDetection::SizedPool(pool) = &f.detection else {
        panic!("thread_count=Some(3) must build a dedicated pool");
    };
    let cores = std::thread::available_parallelism().map_or(8, usize::from);
    assert_eq!(
        pool.current_num_threads(),
        3.min(cores),
        "--threads 3 must size the pool to exactly 3 threads (capped at available parallelism)"
    );
}

/// Reading what the markers stand for scans the whole line, so a line with
/// many marked values is scanned once by each count, not once a value.
#[test]
fn a_line_is_scanned_once_for_all_its_marked_values() {
    let reads = || crate::normalize::ANCHOR_READS.get();
    let original = "run --mode fast --color never";
    let marked = ["\0O0\0", "\0O1\0", "\0O0\0 \0O1\0", "\0O1\0 \0O0\0"];
    let mut line = make_line(
        original,
        marked.map(|text| Token::QuotedString(text.into())).to_vec(),
    );
    line.original = original.into();
    let mut folder = PatternFolder::new(Config {
        thread_count: Some(1),
        ..Config::default()
    });

    let before = reads();
    let marked = marked_value_hashes(&line.tokens, original);
    assert_eq!(reads() - before, 1, "reading the line");
    folder.count_line_pattern_types(&line.tokens, &marked);
    assert_eq!(reads() - before, 1, "counting the line's values");

    let before = reads();
    let mut per_type = PerType::new();
    folder
        .rollup_computer
        .accumulate_weighted(std::slice::from_ref(&line), &mut per_type, 1);
    assert_eq!(reads() - before, 1, "collecting the group's values");

    let before = reads();
    folder.summarize_variation_types((original, &line.tokens), (original, &line.tokens));
    assert!(reads() - before <= 2, "comparing two lines' values");
}

#[test]
fn new_caps_thread_pool_at_available_parallelism() {
    let f = PatternFolder::new(Config {
        thread_count: Some(999_999),
        ..Config::default()
    });
    let LineDetection::SizedPool(pool) = &f.detection else {
        panic!("huge thread_count must still build a (capped) pool");
    };
    let cores = std::thread::available_parallelism().map_or(8, usize::from);
    assert_eq!(
        pool.current_num_threads(),
        cores,
        "--threads 999999 must clamp to available parallelism"
    );
}

#[test]
fn new_builds_no_pool_for_single_threaded_mode() {
    let f = PatternFolder::new(Config {
        thread_count: Some(1),
        ..Config::default()
    });
    assert!(
        matches!(f.detection, LineDetection::Inline),
        "Some(1) is the sequential path and must not build a pool"
    );
}

#[test]
fn new_builds_no_pool_for_auto_detect_mode() {
    let f = PatternFolder::new(Config {
        thread_count: None,
        ..Config::default()
    });
    assert!(
        matches!(f.detection, LineDetection::GlobalPool),
        "None means rayon's global default pool, not a dedicated one"
    );
}

#[test]
fn sized_pool_produces_same_output_as_default_pool() {
    let lines = [
        "2024-01-01 10:00:00 ERROR connection refused from 10.0.0.1",
        "2024-01-01 10:00:01 ERROR connection refused from 10.0.0.2",
        "2024-01-01 10:00:02 ERROR connection refused from 10.0.0.3",
        "2024-01-01 10:00:03 ERROR connection refused from 10.0.0.4",
        "2024-01-01 10:00:04 INFO server started on port 8080",
    ];
    let run = |thread_count: Option<usize>| -> Vec<String> {
        records_with(
            Config {
                thread_count,
                min_collapse: 3,
                ..Config::default()
            },
            &lines,
        )
    };
    assert_eq!(
        run(Some(2)),
        run(None),
        "a sized pool must fold identically to the default pool"
    );
}

#[test]
fn a_clean_json_run_reports_complete_everywhere() {
    let mut f = make_folder_json();
    for _ in 0..3 {
        f.process_line("worker heartbeat ok").unwrap();
    }
    f.finish().unwrap();
    let v = summary_json(&f);
    let c = &v["completeness"];
    assert_eq!(c["complete"], true, "{c}");
    assert_eq!(c["input"]["complete"], true, "{c}");
    assert_eq!(c["groups"]["complete"], true, "{c}");
    assert_eq!(c["variation_values"]["complete"], true, "{c}");
    assert_eq!(c["variation_values"]["capped_entries"], 0, "{c}");
    assert_eq!(c["variation_values"]["sampled_entries"], 0, "{c}");
    assert_eq!(c["variation_values"]["uncomputed_groups"], 0, "{c}");
    assert_eq!(
        c["variation_values"]["omitted_values"]["kind"], "exact",
        "{c}"
    );
    assert_eq!(c["variation_values"]["omitted_values"]["value"], 0, "{c}");
}

#[test]
fn a_top_omission_alone_makes_groups_and_the_run_incomplete() {
    let mut f = make_folder_json();
    for _ in 0..3 {
        f.process_line("alpha event").unwrap();
    }
    for _ in 0..3 {
        f.process_line("bravo event").unwrap();
    }
    let TopGroups {
        total_groups: total,
        ..
    } = f.finish_top_n(1, None, false).unwrap();
    assert_eq!(total, 2);
    let v = summary_json(&f);
    let c = &v["completeness"];
    assert_eq!(c["groups"]["omitted_by_top"]["value"], 1, "{c}");
    assert_eq!(c["groups"]["complete"], false, "{c}");
    assert_eq!(c["input"]["complete"], true, "{c}");
    assert_eq!(c["variation_values"]["complete"], true, "{c}");
    assert_eq!(c["complete"], false, "{c}");
}

#[test]
fn an_overlong_skip_alone_makes_input_and_the_run_incomplete() {
    let mut f = make_folder_json();
    for _ in 0..3 {
        f.process_line("alpha event").unwrap();
    }
    f.finish().unwrap();
    let report = crate::ingest::IngestReport {
        fail_pattern_matched: false,
        overlong_lines_skipped: 1,
        continuation_lines_to_add_back: 0,
        max_lines_reached: false,
        complete_input_hash: None,
    };
    f.absorb_ingest_report(&report, 0);
    let v = summary_json(&f);
    let c = &v["completeness"];
    assert_eq!(c["input"]["complete"], false, "{c}");
    assert_eq!(c["input"]["skipped_overlong_lines"]["value"], 1, "{c}");
    assert_eq!(
        c["input"]["unprocessed_after_max_lines"]["kind"], "exact",
        "{c}"
    );
    assert_eq!(c["input"]["failed_sources"]["kind"], "exact", "{c}");
    assert_eq!(c["groups"]["complete"], true, "{c}");
    assert_eq!(c["variation_values"]["complete"], true, "{c}");
    assert_eq!(c["complete"], false, "{c}");
}

#[test]
fn a_json_and_a_plain_line_make_the_format_mix_mixed() {
    let mut f = make_folder_json();
    f.process_line(r#"{"level":"info","msg":"started","port":8080}"#)
        .unwrap();
    f.process_line("plain text line without structure").unwrap();
    f.process_line("Alloc=25451 TotalAlloc=99852 Sys=81560")
        .unwrap();
    f.finish().unwrap();
    let b = f.build_briefing();
    assert_eq!(
        (b.format.json, b.format.logfmt, b.format.plain),
        (1, 1, 1),
        "{:?}",
        b.format
    );
    assert!(b.format.mixed, "{:?}", b.format);
}

#[test]
fn an_unfolded_markdown_entry_with_a_plus_is_not_marked_folded() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        output_format: OutputFormat::Markdown,
        ..Config::default()
    });
    f.process_line("sum a+b done").unwrap();
    let entries = f.finish_markdown().unwrap();
    let mut buf = Vec::new();
    assert_eq!(
        f.emit_markdown(&entries, &mut buf).unwrap(),
        crate::output::Reader::Open
    );
    let doc = String::from_utf8(buf).unwrap();
    assert!(doc.contains("```\nsum a+b done\n```"), "{doc}");
    assert!(!doc.contains("(Folded)"), "{doc}");
}

#[test]
fn a_registered_source_has_its_name_and_stdin_has_none() {
    let mut f = make_folder();
    let id = f.register_source("app.log".to_string());
    assert_eq!(f.source_name(id), Some("app.log"));
    assert_eq!(f.source_name(SourceId::STDIN), None);
}

#[test]
fn briefing_counts_each_severity_and_logfmt_line() {
    let mut stats = FoldingStats::default();
    for level in ["fatal", "info", "debug", "trace"] {
        let tokens = vec![
            Token::LogWithModule {
                level: level.into(),
                module: "worker".into(),
            },
            Token::KeyValuePair {
                key: "job".into(),
                value: "v".into(),
                value_type: crate::patterns::ValueType::Number,
            },
            Token::KeyValuePair {
                key: "attempt".into(),
                value: "v".into(),
                value_type: crate::patterns::ValueType::Number,
            },
        ];
        stats.record_briefing_line(&tokens, "job=12 attempt=3");
        stats.record_briefing_line(&tokens, "job=13 attempt=4");
    }
    assert_eq!(stats.format_logfmt, 8);
    assert_eq!(stats.level_lines_with_level, 8);
    assert_eq!(stats.level_fatal, 2);
    assert_eq!(stats.level_info, 2);
    assert_eq!(stats.level_debug, 2);
    assert_eq!(stats.level_trace, 2);
}

#[test]
fn framed_continuations_add_to_input_and_saved_line_totals() {
    let mut f = make_folder_json();
    f.stats.total_lines = 7;
    f.stats.lines_saved = 2;
    let report = crate::ingest::IngestReport {
        fail_pattern_matched: false,
        overlong_lines_skipped: 0,
        continuation_lines_to_add_back: 3,
        max_lines_reached: false,
        complete_input_hash: None,
    };
    f.absorb_ingest_report(&report, 0);
    assert_eq!(f.stats.total_lines, 10);
    assert_eq!(f.stats.lines_saved, 5);
    f.absorb_ingest_report(&report, 0);
    assert_eq!(f.stats.total_lines, 13);
    assert_eq!(f.stats.lines_saved, 8);
}

#[test]
fn absorbed_continuation_lines_accumulate_apart_from_the_total() {
    let mut f = make_folder_json();
    let report = |n: usize| crate::ingest::IngestReport {
        fail_pattern_matched: false,
        overlong_lines_skipped: 0,
        continuation_lines_to_add_back: n,
        max_lines_reached: false,
        complete_input_hash: None,
    };
    assert_eq!(f.stats.continuation_lines_absorbed, 0);
    f.absorb_ingest_report(&report(3), 0);
    assert_eq!(f.stats.continuation_lines_absorbed, 3);
    f.absorb_ingest_report(&report(2), 0);
    assert_eq!(f.stats.continuation_lines_absorbed, 5);
    f.absorb_ingest_report(&report(0), 0);
    assert_eq!(f.stats.continuation_lines_absorbed, 5);
}

#[test]
fn input_degraded_codes_name_exactly_what_the_ingest_proved() {
    let mut f = make_folder_json();
    assert!(f.input_degraded_codes().is_empty());
    f.absorb_ingest_report(
        &crate::ingest::IngestReport {
            fail_pattern_matched: false,
            overlong_lines_skipped: 2,
            continuation_lines_to_add_back: 0,
            max_lines_reached: true,
            complete_input_hash: None,
        },
        1,
    );
    assert_eq!(
        f.input_degraded_codes(),
        vec![
            "input.overlong_lines_skipped",
            "input.max_lines_reached",
            "input.failed_sources"
        ]
    );
}

#[test]
fn fit_budget_equal_to_group_count_keeps_every_entry() {
    let mut f = make_folder_json();
    f.process_line("alpha").unwrap();
    f.process_line("bravo charlie delta").unwrap();
    let TopGroups {
        shown: out,
        total_groups: total,
        fit_truncated: truncated,
        ..
    } = f.finish_top_n(2, Some(2), false).unwrap();
    assert_eq!(total, 2);
    assert_eq!(out.len(), 2);
    assert_eq!(truncated, 0);
}

#[test]
fn finishing_json_groups_counts_every_emitted_record() {
    let mut f = make_folder_json();
    f.process_line("alpha").unwrap();
    f.process_line("bravo charlie delta").unwrap();
    let out = f.finish().unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(f.json_groups_emitted, out.len());
}

#[test]
fn a_collapsed_group_of_tokenless_lines_writes_the_bare_similar_marker() {
    assert_eq!(
        records_with(test_view::test_config(), &["hello world"; 3]),
        vec!["hello world\n[+1 similar]\nhello world".to_string()],
        "a group whose rollup is empty has no tokens to name, so its marker is bare"
    );
}

#[test]
fn a_summary_run_saves_what_top_n_and_the_default_run_save() {
    let lines: Vec<String> = (0..20)
        .map(|i| format!("error connecting to 10.0.0.{i} timeout"))
        .chain(["a line of its own".to_string()])
        .collect();
    let fed = || {
        let mut f = make_folder();
        for line in &lines {
            f.process_line(line).unwrap();
        }
        f
    };
    let saved = |f: &PatternFolder| {
        let s = f.build_stats_json(Duration::ZERO);
        (s.lines_saved, s.collapsed_groups)
    };
    let mut default_run = fed();
    default_run.finish().unwrap();
    let mut top = fed();
    top.finish_top_n(TOP_SHOWS_EVERY_GROUP, None, false)
        .unwrap();
    let mut summary = fed();
    assert_eq!(
        summary
            .finish_summary(
                &SummaryRequest {
                    top_n: None,
                    fit_budget: None,
                    max_width: None,
                },
                &IngestReport::default(),
                0,
                &mut Vec::new(),
                &mut Vec::new(),
            )
            .unwrap(),
        crate::output::Reader::Open
    );
    assert_eq!(
        saved(&summary),
        saved(&default_run),
        "--summary --stats-json must agree with the default run"
    );
    assert_eq!(
        saved(&summary),
        saved(&top),
        "--summary --stats-json must agree with --top N"
    );
}

#[test]
fn the_summary_coverage_counts_records_read_before_the_ingest_report_adds_continuations() {
    let mut f = make_folder();
    for word in ["alpha", "beta", "gamma", "delta"] {
        f.process_line(&format!("{word} finished")).unwrap();
    }
    let report = IngestReport {
        continuation_lines_to_add_back: 6,
        ..IngestReport::default()
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        f.finish_summary(
            &SummaryRequest {
                top_n: Some(TOP_SHOWS_EVERY_GROUP),
                fit_budget: None,
                max_width: None,
            },
            &report,
            0,
            &mut out,
            &mut err,
        )
        .unwrap(),
        crate::output::Reader::Open
    );
    let err = String::from_utf8(err).unwrap();
    assert!(
        err.contains("4 of 4 lines"),
        "the coverage line counts the 4 records read, not the 10 input lines: {err}"
    );
    assert_eq!(
        f.stats.total_lines, 10,
        "the statistics count the continuation lines, absorbed after the summary"
    );
    assert_eq!(String::from_utf8(out).unwrap().lines().count(), 4);
}

#[test]
fn stats_json_is_one_line_holding_the_built_stats() {
    let f = make_folder();
    let mut buf = Vec::new();
    f.print_stats_json(Duration::from_millis(7), &mut buf)
        .unwrap();
    let text = String::from_utf8(buf).unwrap();
    assert!(text.ends_with('\n'), "one JSON line: {text}");
    assert_eq!(text.lines().count(), 1, "one JSON line: {text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["elapsed_ms"], 7, "{v}");
}

#[test]
fn a_markdown_entry_is_marked_folded_exactly_when_its_group_collapsed() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        output_format: OutputFormat::Markdown,
        ..Config::default()
    });
    for _ in 0..3 {
        f.process_line("hello world").unwrap();
    }
    f.process_line("a+b is similar to c").unwrap();
    let entries = f.finish_markdown().unwrap();
    let mut buf = Vec::new();
    assert_eq!(
        f.emit_markdown(&entries, &mut buf).unwrap(),
        crate::output::Reader::Open
    );
    let doc = String::from_utf8(buf).unwrap();
    assert!(doc.contains("### Entry 1 (Folded)"), "{doc}");
    assert!(
        !doc.contains("### Entry 2 (Folded)"),
        "a line that only says + and similar did not collapse: {doc}"
    );
}

#[test]
fn a_top_limit_does_not_change_lines_saved_or_compression_ratio() {
    let mut every_group = folder_fed_three_groups();
    let _ = every_group.finish().unwrap();
    let mut top_one = folder_fed_three_groups();
    let TopGroups { shown, .. } = top_one.finish_top_n(1, None, false).unwrap();
    assert_eq!(shown.len(), 1, "the limit leaves groups unshown");

    let full = every_group.build_stats_json(Duration::ZERO);
    let limited = top_one.build_stats_json(Duration::ZERO);
    assert_eq!(full.lines_saved, (6 - 3) + (5 - 3) + (4 - 3));
    assert_eq!(
        limited.lines_saved, full.lines_saved,
        "every group of the fold counts toward lines_saved, shown or not"
    );
    assert!(
        (limited.compression_ratio - full.compression_ratio).abs() < f64::EPSILON,
        "compression_ratio is the same with and without --top"
    );
}

#[test]
fn a_summary_top_limit_does_not_change_lines_saved() {
    let mut every_row = folder_fed_three_groups();
    let SummaryRows { display, .. } = every_row.prepare_summary(Some(0), None).unwrap();
    every_row.account_summary(&display);
    let mut top_one = folder_fed_three_groups();
    let SummaryRows { display, .. } = top_one.prepare_summary(Some(1), None).unwrap();
    assert_eq!(display.len(), 1, "the limit leaves rows unshown");
    top_one.account_summary(&display);

    assert_eq!(every_row.stats.lines_saved, (6 - 3) + (5 - 3) + (4 - 3));
    assert_eq!(
        top_one.stats.lines_saved, every_row.stats.lines_saved,
        "every summary row counts toward lines_saved, shown or not"
    );
}

#[test]
fn a_closed_reader_is_returned_to_the_library_caller_not_turned_into_an_exit() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        ..Config::default()
    });
    f.process_line("hello world").unwrap();
    let request = SummaryRequest {
        top_n: None,
        fit_budget: None,
        max_width: None,
    };
    assert_eq!(
        f.finish_summary(
            &request,
            &IngestReport::default(),
            0,
            &mut ReaderGoneAway,
            &mut Vec::new(),
        )
        .unwrap(),
        crate::output::Reader::Closed
    );

    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        output_format: OutputFormat::Markdown,
        ..Config::default()
    });
    f.process_line("hello world").unwrap();
    let entries = f.finish_markdown().unwrap();
    assert_eq!(
        f.emit_markdown(&entries, &mut ReaderGoneAway).unwrap(),
        crate::output::Reader::Closed
    );
}

#[test]
fn omitted_error_warn_counts_the_error_and_warn_groups_top_and_fit_leave_out() {
    let mut f = make_folder_json();
    for (line, n) in [
        ("INFO alpha cache warmed", 5),
        ("ERROR bravo disk failed", 4),
        ("INFO charlie queue drained", 3),
        ("WARN delta link slow", 2),
        ("INFO echo index rebuilt", 1),
    ] {
        for _ in 0..n {
            f.process_line(line).unwrap();
        }
    }
    f.finish_top_n(3, Some(2), false).unwrap();
    let v = summary_json(&f);
    let groups = &v["completeness"]["groups"];
    assert_eq!(groups["omitted_by_top"]["value"], 2, "{groups}");
    assert_eq!(groups["emitted"], 1, "{groups}");
    assert_eq!(groups["omitted_by_fit"]["value"], 2, "{groups}");
    assert_eq!(
        groups["omitted_error_warn"],
        serde_json::json!({"value": 2, "kind": "exact"}),
        "bravo is cut by fit, delta by top: {groups}"
    );
}

#[test]
fn a_group_record_states_its_level_right_after_the_count() {
    let mut f = make_folder_json();
    let mut line = make_line("job done", vec![]);
    line.level = Some(crate::briefing::Level::Fatal);
    let group = PatternGroup::new(line, 0);
    let json = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    assert_eq!(
        crate::overview::writer_group_level(&json),
        Some("fatal"),
        "{json}"
    );
    let unleveled = PatternGroup::new(make_line("job done", vec![]), 1);
    let json = f
        .format_group_json(&unleveled, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    assert!(!json.contains("\"level\""), "{json}");
}

#[test]
fn the_overview_count_set_before_the_summary_is_the_one_the_summary_states() {
    let mut f = make_folder_json();
    f.process_line("ERROR bravo disk failed").unwrap();
    f.finish_top_n(10, None, false).unwrap();
    f.set_overview_omitted_error_warn(7);
    let v = summary_json(&f);
    assert_eq!(
        v["completeness"]["groups"]["omitted_error_warn"],
        serde_json::json!({"value": 7, "kind": "exact"}),
        "{v}"
    );
}
