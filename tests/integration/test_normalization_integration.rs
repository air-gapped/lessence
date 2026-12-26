use lessence::patterns::timestamp::UnifiedTimestampDetector;

fn events(input: &str, expected: &[&str]) -> Vec<serde_json::Value> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events.log");
    std::fs::write(&path, input).unwrap();
    let run = |args: &[&str]| {
        let out = crate::common::lessence()
            .args(args)
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let map = run(&["--overview", "all"]);
    assert_eq!(map.matches(" id=").count(), expected.len(), "{map}");
    for template in expected {
        assert!(map.contains(template), "{map}");
    }
    let mut groups = Vec::new();
    for args in [
        &["--explain"][..],
        &["--format", "json", "--threads", "1"],
        &["--format", "json"],
    ] {
        groups = run(args)
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|row| row["type"] == "group")
            .collect();
        assert_eq!(
            groups
                .iter()
                .map(|g| g["normalized"].as_str().unwrap())
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            groups
                .iter()
                .map(|g| g["count"].as_u64().unwrap())
                .sum::<u64>(),
            input.lines().count() as u64
        );
    }
    groups
}

#[test]
fn dotted_metrics_are_distinct_events() {
    let templates = [
        "metric jobs.failed:<PORT>",
        "metric jobs.passed:<PORT>",
        "[jobs.failed]:<PORT>",
        "[jobs.passed]:<PORT>",
        "count 'jobs.failed':<PORT>",
        "count 'jobs.passed':<PORT>",
        "build.ok:3",
        "build.bad:3",
    ];
    events(&templates.join("\n").replace("<PORT>", "12"), &templates);
}

#[test]
fn dotted_names_with_independent_evidence_keep_their_shapes() {
    events(
        "GET cache.internal:6379\nhttp://a1.shop:8080/x\nhost=web1.lan:443\nDec 26 10:11:12 oak.prod daemon: up\nmain.go:123",
        &[
            "GET <FQDN>:<PORT>",
            "<PATH>",
            "host=<KEY_VALUE>",
            "<TIMESTAMP> <FQDN> daemon: up",
            "main.go:<NUMBER>",
        ],
    );
}

#[test]
fn dotted_retries_follow_the_word_cutoff() {
    for n in [6, 7, 10, 200] {
        let names: Vec<_> = (0..n)
            .map(|i| format!("retry node{i}.prod:<PORT>"))
            .collect();
        let input = names.join("\n").replace("<PORT>", "5432");
        if n == 6 {
            events(
                &input,
                &names.iter().map(String::as_str).collect::<Vec<_>>(),
            );
        } else {
            let groups = events(&input, &["retry <VARIES>:<PORT>"]);
            let values = &groups[0]["variation"]["VARIES"];
            assert_eq!(values["distinct_count"], n);
            assert!(
                values["samples"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == "node0.prod")
            );
        }
    }
    let wrapped = (0..10)
        .map(|i| format!("retry [node{i}.prod]:5432 refused"))
        .collect::<Vec<_>>()
        .join("\n");
    events(&wrapped, &["retry [<VARIES>]:<PORT> refused"]);
    events(
        &wrapped.replace(['[', ']'], "\""),
        &["retry <VARIES>:<PORT> refused"],
    );
    events(
        &wrapped.replace(['[', ']'], "").replace("5432", "3"),
        &["retry <VARIES>:3 refused"],
    );
}

#[test]
fn test_detect_and_replace_api_compatibility() {
    let input = "2025-09-29T10:15:30Z Processing request";
    let (result, tokens) = UnifiedTimestampDetector::detect_and_replace(input);

    assert_eq!(result, "<TIMESTAMP> Processing request");
    assert_eq!(tokens.len(), 1);

    match &tokens[0] {
        lessence::patterns::Token::Timestamp(ts) => {
            assert_eq!(ts, "2025-09-29T10:15:30Z");
        }
        _ => panic!("Expected Timestamp token"),
    }
}

#[test]
fn test_multiple_timestamp_handling() {
    let input = "Start: 2025-09-29T10:15:30Z End: 2025-09-29T10:16:45Z";
    let (result, tokens) = UnifiedTimestampDetector::detect_and_replace(input);

    assert_eq!(result, "Start: <TIMESTAMP> End: <TIMESTAMP>");
    assert_eq!(tokens.len(), 2);

    if let lessence::patterns::Token::Timestamp(ts1) = &tokens[0] {
        assert_eq!(ts1, "2025-09-29T10:15:30Z");
    } else {
        panic!("Expected first Timestamp token");
    }

    if let lessence::patterns::Token::Timestamp(ts2) = &tokens[1] {
        assert_eq!(ts2, "2025-09-29T10:16:45Z");
    } else {
        panic!("Expected second Timestamp token");
    }
}

#[test]
fn test_no_timestamp_handling() {
    let input = "Processing request without timestamp";
    let (result, tokens) = UnifiedTimestampDetector::detect_and_replace(input);

    assert_eq!(result, input);
    assert_eq!(tokens.len(), 0);
}

#[test]
fn test_pattern_accuracy_preservation() {
    let test_cases = vec![
        ("2025-09-29T10:15:30.123Z", "<TIMESTAMP>"),
        ("E0929 13:07:09.181236 3116 error", "<TIMESTAMP> 3116 error"),
        ("Jan 29 10:15:30 kernel", "<TIMESTAMP> kernel"),
        ("[29/Sep/2025:10:15:30 +0000]", "<TIMESTAMP>"),
        ("2025-09-29 10:15:30,123", "<TIMESTAMP>"),
    ];

    for (input, expected) in test_cases {
        let (result, tokens) = UnifiedTimestampDetector::detect_and_replace(input);
        assert_eq!(result, expected, "Failed for input: {input}");
        assert!(!tokens.is_empty(), "No tokens found for input: {input}");
    }
}

#[test]
fn test_token_format_consistency() {
    let input = "Multiple formats: 2025-09-29T10:15:30Z and Jan 29 10:15:30";
    let (result, tokens) = UnifiedTimestampDetector::detect_and_replace(input);

    assert_eq!(result, "Multiple formats: <TIMESTAMP> and <TIMESTAMP>");
    assert_eq!(tokens.len(), 2);

    for token in tokens {
        assert!(matches!(token, lessence::patterns::Token::Timestamp(_)));
    }
}

#[test]
fn test_performance_scales_linearly() {
    let base = "2025-09-29T10:15:30Z error occurred on host at Jan 29 10:15:30";
    let small = base.to_string();
    let large = format!("{base} {base} {base} {base}");

    crate::common::assert_linear_scaling("normalization_timestamps", &small, &large, |input| {
        let _ = UnifiedTimestampDetector::detect_and_replace(input);
    });
}

#[test]
fn test_edge_case_handling() {
    let edge_cases = vec![
        "",
        "No timestamps here at all",
        "2025-13-45T25:99:99Z",
        "Almost 2025-09-29T10:15 timestamp",
        "Nested [2025-09-29T10:15:30Z] timestamps",
    ];

    for input in edge_cases {
        drop(UnifiedTimestampDetector::detect_and_replace(input));
    }
}
