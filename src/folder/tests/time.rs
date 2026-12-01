//! Reading a line's own timestamp and a group's time range.

use super::*;

#[test]
fn first_timestamp_no_tokens() {
    assert_eq!(own_timestamp_in(&[], "a line"), None);
}

#[test]
fn first_timestamp_no_timestamps() {
    let tokens = vec![Token::IPv4("1.2.3.4".into()), Token::Pid(42)];
    assert_eq!(own_timestamp_in(&tokens, "1.2.3.4 pid 42"), None);
}

#[test]
fn first_timestamp_single() {
    let tokens = vec![Token::Timestamp("10:00:00".into())];
    assert_eq!(own_timestamp_in(&tokens, "x"), Some("10:00:00"));
}

#[test]
fn first_timestamp_multiple_returns_first() {
    let tokens = vec![
        Token::IPv4("1.2.3.4".into()),
        Token::Timestamp("10:00:00".into()),
        Token::Timestamp("11:00:00".into()),
    ];
    assert_eq!(
        own_timestamp_in(&tokens, "10:00:00 from 1.2.3.4 retry at 11:00:00"),
        Some("10:00:00")
    );
}

#[test]
fn a_line_with_two_clocks_takes_the_one_its_time_field_holds() {
    let line = r#"{"msg":"done","rpc.deadline":"2026-03-04T07:01:05.009","rpc.start_time":"2026-03-04T07:00:55.649","time":"2026-03-04T07:00:55.650Z"}"#;
    let tokens = stamps(&[
        "2026-03-04T07:01:05.009",
        "2026-03-04T07:00:55.649",
        "2026-03-04T07:00:55.650Z",
    ]);
    assert_eq!(
        own_timestamp_in(&tokens, line),
        Some("2026-03-04T07:00:55.650Z")
    );
}

#[test]
fn every_time_field_form_is_read() {
    for (line, own) in [
        (
            "deadline=2026-03-04T07:01:05Z ts=2026-03-04T07:00:55Z msg=done",
            "2026-03-04T07:00:55Z",
        ),
        (
            r#"until="2026-03-04T07:01:05Z" time="2026-03-04T07:00:55Z""#,
            "2026-03-04T07:00:55Z",
        ),
        (
            r#"{"expires": "2026-03-04T07:01:05Z", "@timestamp": "2026-03-04T07:00:55Z"}"#,
            "2026-03-04T07:00:55Z",
        ),
        (
            r#"{"expires":"2026-03-04T07:01:05Z","Timestamp":"2026-03-04T07:00:55Z"}"#,
            "2026-03-04T07:00:55Z",
        ),
        (
            "expires=2026-03-04T07:01:05Z @t=2026-03-04T07:00:55Z",
            "2026-03-04T07:00:55Z",
        ),
        (
            "expires=2026-03-04T07:01:05Z datetime=2026-03-04T07:00:55Z",
            "2026-03-04T07:00:55Z",
        ),
        (
            "expires=2026-03-04T07:01:05Z asctime=2026-03-04T07:00:55Z",
            "2026-03-04T07:00:55Z",
        ),
        (
            "expires=2026-03-04T07:01:05Z timestamp=2026-03-04T07:00:55Z",
            "2026-03-04T07:00:55Z",
        ),
    ] {
        let tokens = stamps(&["2026-03-04T07:01:05Z", "2026-03-04T07:00:55Z"]);
        assert_eq!(own_timestamp_in(&tokens, line), Some(own), "{line}");
    }
}

#[test]
fn a_line_with_two_clocks_and_no_time_field_takes_the_first() {
    let tokens = stamps(&["2026-03-04T07:00:55Z", "2026-03-04T07:01:05Z"]);
    for line in [
        "2026-03-04T07:00:55Z lease held until 2026-03-04T07:01:05Z",
        "2026-03-04T07:00:55Z start_time=2026-03-04T07:01:05Z",
        "2026-03-04T07:00:55Z xtime=2026-03-04T07:01:05Z",
        "2026-03-04T07:00:55Z event-time=2026-03-04T07:01:05Z",
        "2026-03-04T07:00:55Z time 2026-03-04T07:01:05Z",
    ] {
        assert_eq!(
            own_timestamp_in(&tokens, line),
            Some("2026-03-04T07:00:55Z"),
            "{line}"
        );
    }
}

#[test]
fn the_key_before_a_value_is_read_through_quotes_and_spaces() {
    assert_eq!(key_before_value(r#"{"a":1,"time":""#), Some("time"));
    assert_eq!(key_before_value(r#"{"time" : ""#), Some("time"));
    assert_eq!(key_before_value("level=info ts="), Some("ts"));
    assert_eq!(
        key_before_value("level=info grpc.start_time="),
        Some("grpc.start_time")
    );
    assert_eq!(key_before_value("prefix é@t="), Some("@t"));
    assert_eq!(key_before_value("plain text "), None);
    assert_eq!(key_before_value("="), None);
    assert_eq!(key_before_value(""), None);
}

#[test]
fn a_group_range_is_its_earliest_and_latest_member_not_its_first_and_last_line() {
    let group = stamped_group(&[
        "2024-01-01T00:00:05Z",
        "2024-01-01T00:00:00Z",
        "2024-01-01T00:00:09Z",
        "2024-01-01T00:00:07Z",
    ]);
    let r = group_stamp_range(&group).unwrap();
    assert_eq!(
        (r.earliest, r.latest),
        ("2024-01-01T00:00:00Z", "2024-01-01T00:00:09Z")
    );
    assert_eq!(
        group_range(&group).map(|(e, l, _)| (e, l)),
        Some((1_704_067_200, 1_704_067_209))
    );
    assert_eq!(
        line_stamp(group.first()).as_deref(),
        Some("2024-01-01T00:00:05Z")
    );
    assert_eq!(
        line_stamp(group.last()).as_deref(),
        Some("2024-01-01T00:00:07Z")
    );
}

#[test]
fn within_one_second_the_earliest_is_the_first_seen_and_the_latest_the_last_seen() {
    let group = stamped_group(&[
        "2024-01-01T00:00:00.100Z",
        "2024-01-01T00:00:00.500Z",
        "2024-01-01T00:00:00.900Z",
    ]);
    let r = group_stamp_range(&group).unwrap();
    assert_eq!(
        (r.earliest, r.latest),
        ("2024-01-01T00:00:00.100Z", "2024-01-01T00:00:00.900Z")
    );
}

#[test]
fn a_group_whose_members_read_on_two_clocks_has_no_range() {
    let group = stamped_group(&["2024-01-01T00:00:05Z", "2024-01-01 00:00:06"]);
    assert!(group_stamp_range(&group).is_none());
}

#[test]
fn a_yearless_group_over_half_a_year_has_no_range() {
    assert!(group_stamp_range(&stamped_group(&["Jan  1 01:00:00", "Aug 29 05:00:00"])).is_none());
    let out_of_order = stamped_group(&["Aug 29 05:00:00", "Aug 28 05:00:00"]);
    let r = group_stamp_range(&out_of_order).unwrap();
    assert_eq!(
        (r.earliest, r.latest),
        ("Aug 28 05:00:00", "Aug 29 05:00:00")
    );
    assert_eq!(
        group_range(&out_of_order).map(|(e, l, _)| l - e),
        Some(86_400)
    );
}

#[test]
fn an_unread_stamp_leaves_the_range_to_the_read_ones() {
    let one_unread = stamped_group(&["01:11:19.28", "2024-01-01T00:00:05Z"]);
    let r = group_stamp_range(&one_unread).unwrap();
    assert_eq!(
        (r.earliest, r.latest),
        ("2024-01-01T00:00:05Z", "2024-01-01T00:00:05Z")
    );
    assert!(group_stamp_range(&stamped_group(&["01:11:19.28"])).is_none());
}

#[test]
fn the_json_time_range_states_the_earliest_latest_and_the_first_and_last_line() {
    let mut f = make_folder_json();
    let group = stamped_group(&[
        "2024-01-01T00:00:05Z",
        "2024-01-01T00:00:00Z",
        "2024-01-01T00:00:03Z",
    ]);
    let json = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let tr = &v["time_range"];
    assert_eq!(tr["first_seen"], "2024-01-01T00:00:00Z", "{tr}");
    assert_eq!(tr["last_seen"], "2024-01-01T00:00:05Z", "{tr}");
    assert_eq!(tr["first_line"], "2024-01-01T00:00:05Z", "{tr}");
    assert_eq!(tr["last_line"], "2024-01-01T00:00:03Z", "{tr}");
}

#[test]
fn a_folded_log_spans_the_earliest_to_the_latest_stamp() {
    let mut f = make_folder_json();
    for line in [
        "2025-01-01 10:00:05 worker tick",
        "2025-01-01 10:00:01 worker tick",
        "2025-01-01 10:00:09 cache flushed to disk",
        "2025-01-01 10:00:07 cache flushed to disk",
    ] {
        f.process_line(line).unwrap();
    }
    f.finish().unwrap();
    let b = f.build_briefing();
    assert_eq!(
        b.span.first.as_deref(),
        Some("2025-01-01 10:00:01"),
        "{:?}",
        b.span
    );
    assert_eq!(
        b.span.last.as_deref(),
        Some("2025-01-01 10:00:09"),
        "{:?}",
        b.span
    );
    assert_eq!(b.span.first_line.as_deref(), Some("2025-01-01 10:00:05"));
    assert_eq!(b.span.last_line.as_deref(), Some("2025-01-01 10:00:07"));
    assert_eq!(b.span.in_time_order, Some(false));
    let top = &b.templates.shown;
    let span_of = |word: &str| {
        top.iter()
            .find(|t| t.template.contains(word))
            .and_then(|t| t.span_seconds)
    };
    assert_eq!(span_of("tick"), Some(4), "{top:?}");
    assert_eq!(span_of("flushed"), Some(2), "{top:?}");
    assert!(
        top.iter().all(|t| t.first_epoch.is_none()),
        "no zone, no instant: {top:?}"
    );
}

#[test]
fn marker_time_range_present() {
    let result = render_compact_marker(5, &BTreeMap::new(), Some("10:00:00"), Some("10:05:00"), 3);
    assert_eq!(result, "[+5 similar | 10:00:00 → 10:05:00]");
}

#[test]
fn format_group_json_time_range_from_timestamps() {
    let mut f = make_folder_json();
    let group = make_group(
        "error <TIMESTAMP>",
        vec![
            vec![Token::Timestamp("2024-01-01T00:00:00Z".into())],
            vec![Token::Timestamp("2024-01-01T01:00:00Z".into())],
        ],
    );
    let json = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        v["time_range"]["first_seen"].as_str().unwrap(),
        "2024-01-01T00:00:00Z"
    );
    assert_eq!(
        v["time_range"]["last_seen"].as_str().unwrap(),
        "2024-01-01T01:00:00Z"
    );
}

#[test]
fn count_pattern_types_timestamp() {
    let mut f = make_folder();
    f.count_pattern_types(&[Token::Timestamp("2024-01-01".into())]);
    assert_eq!(f.stats.timestamps, 1);
}

#[test]
fn build_briefing_span_from_timestamp_tokens() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 3,
        ..Config::default()
    });
    f.process_line("2024-01-01 10:00:00 first").unwrap();
    f.process_line("no timestamp here").unwrap();
    f.process_line("2024-01-01 10:00:05 last").unwrap();
    let _ = f.finish().unwrap();
    let briefing = f.build_briefing();
    assert!(briefing.span.first.is_some());
    assert!(briefing.span.last.is_some());
    assert_ne!(briefing.span.first, briefing.span.last);
}

#[test]
fn variation_types_non_essence_includes_timestamps() {
    let f = make_folder();
    let first = vec![Token::Timestamp("2025-01-01T00:00:00Z".to_string())];
    let last = vec![Token::Timestamp("2025-01-02T00:00:00Z".to_string())];
    assert_eq!(
        f.summarize_variation_types(&first, &last),
        vec!["timestamp"]
    );
}

#[test]
fn the_briefing_rate_is_lines_over_the_span_in_seconds() {
    let mut f = make_folder_json();
    for s in [0, 1, 1, 2, 2, 3, 3, 4, 4, 5] {
        f.process_line(&format!("2025-01-01 10:00:0{s} worker tick"))
            .unwrap();
    }
    f.finish().unwrap();
    let b = f.build_briefing();
    assert_eq!(b.lines, 10);
    assert_eq!(b.span.duration_seconds, Some(5), "{:?}", b.span);
    assert_eq!(b.span.lines_per_second, Some(2.0), "{:?}", b.span);
    assert!(b.histogram.is_some());
}

#[test]
fn a_zero_second_span_has_no_rate() {
    let mut f = make_folder_json();
    f.process_line("2025-01-01 10:00:00 worker tick").unwrap();
    f.process_line("2025-01-01 10:00:00 worker tock").unwrap();
    f.finish().unwrap();
    let b = f.build_briefing();
    assert_eq!(b.span.duration_seconds, Some(0), "{:?}", b.span);
    assert_eq!(b.span.lines_per_second, None, "{:?}", b.span);
}

#[test]
fn a_histogram_needs_a_clock_so_a_log_without_timestamps_has_neither() {
    let mut f = make_folder_json();
    for word in ["alpha", "beta", "gamma", "delta"] {
        f.process_line(&format!("worker {word} finished")).unwrap();
    }
    f.finish().unwrap();
    let b = f.build_briefing();
    assert_eq!(b.span.duration_seconds, None, "{:?}", b.span);
    assert!(
        b.histogram.is_none(),
        "no timestamps means no buckets to place: {:?}",
        b.histogram
    );
}

#[test]
fn unit_spans_are_non_empty_ordered_and_reach_every_request_and_option() {
    let pinned = [
        (
            r#"a "GET /x HTTP/1.1" b "POST /y HTTP/2" c"#,
            vec![
                (0, 1),
                (2, 1),
                (3, 3),
                (7, 2),
                (10, 5),
                (15, 3),
                (18, 1),
                (20, 1),
                (22, 1),
                (23, 4),
                (28, 2),
                (31, 5),
                (36, 1),
                (37, 1),
                (39, 1),
            ],
        ),
        (
            r#"a="--x=1 --y=2" b"#,
            vec![
                (0, 2),
                (2, 1),
                (3, 3),
                (6, 2),
                (9, 3),
                (12, 2),
                (14, 1),
                (16, 1),
            ],
        ),
        (
            r#"a="q \" --z=3" b"#,
            vec![
                (0, 2),
                (2, 1),
                (3, 1),
                (5, 2),
                (8, 3),
                (11, 2),
                (13, 1),
                (15, 1),
            ],
        ),
        ("dev 0000:21:00.0 up", vec![(0, 3), (4, 12), (17, 2)]),
        ("0000:21:00.0", vec![(0, 12)]),
        (
            "path /sys/0000:21:00.0/0000:21:00.1/x",
            vec![(0, 4), (5, 5), (10, 12), (22, 1), (23, 12), (35, 2)],
        ),
        (
            r#"req "GET /api/v1/items HTTP/1.1" 200"#,
            vec![
                (0, 3),
                (4, 1),
                (5, 3),
                (9, 13),
                (23, 5),
                (28, 3),
                (31, 1),
                (33, 3),
            ],
        ),
        (
            r#"msg="  --bpf-lb-mode=snat" subsys=daemon"#,
            vec![(0, 4), (4, 1), (7, 13), (20, 5), (25, 1), (27, 13)],
        ),
    ];
    for (s, expected) in pinned {
        let spans = unit_spans(s);
        let mut last_end = 0;
        for &(at, len) in &spans {
            assert!(len > 0, "empty span at {at} in {s:?}: {spans:?}");
            assert!(at >= last_end, "out of order in {s:?}: {spans:?}");
            last_end = at + len;
        }
        assert_eq!(spans, expected, "{s:?}");
    }
    fn texts(s: &str) -> Vec<&str> {
        unit_spans(s)
            .into_iter()
            .map(|(at, len)| &s[at..at + len])
            .collect()
    }
    assert!(texts(r#"a "GET /x HTTP/1.1" b "POST /y HTTP/2" c"#).contains(&"/y"));
    assert!(texts(r#"a="q \" --z=3" b"#).contains(&"--z"));
    let last_word = texts(r#"a="--x b c y""#);
    assert!(
        last_word.contains(&"y") && last_word.contains(&"\""),
        "a long quoted value's final word stays apart from the closing quote: {last_word:?}"
    );
    assert!(!last_word.contains(&"y\""));
    let after_quote = texts(r#"a="--x b c d "tail"#);
    assert!(after_quote.contains(&"\"") && after_quote.contains(&"tail"));
    assert!(!after_quote.contains(&"\"tail"));
}

#[test]
fn group_epoch_range_uses_both_member_timestamps() {
    let group = make_group(
        "event <TIMESTAMP>",
        vec![
            vec![Token::Timestamp("2024-01-01T00:00:00Z".into())],
            vec![Token::Timestamp("2024-01-01T00:00:07Z".into())],
        ],
    );
    let (earliest, latest, clock) = group_range(&group).unwrap();
    assert_eq!((earliest, latest), (1_704_067_200, 1_704_067_207));
    assert!(clock.states_an_instant());
}

#[test]
fn a_json_group_carries_its_timeline_on_the_log_wide_grid() {
    let mut f = make_folder_json();
    for minute in 0..40 {
        f.process_line(&format!(
            "2026-03-04T10:{minute:02}:00Z INFO poller heartbeat ok from node-3"
        ))
        .unwrap();
    }
    let out = f.finish().unwrap();
    let record: serde_json::Value = serde_json::from_str(&out[0]).unwrap();
    let range = &record["time_range"];
    assert!(
        range["bucket_seconds"].as_i64().is_some_and(|s| s > 0),
        "{range}"
    );
    let buckets = range["buckets"].as_array().expect("buckets");
    assert_eq!(
        buckets.iter().map(|b| b.as_u64().unwrap()).sum::<u64>(),
        40,
        "{range}"
    );
}
