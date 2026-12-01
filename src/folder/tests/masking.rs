//! Masking credentials and personal data before a line is folded or shown.

use super::*;

#[test]
fn pii_masking_no_emails() {
    let result = apply_pii_masking("no emails here", &[]);
    assert_eq!(result, "no emails here");
}

#[test]
fn pii_masking_single_email() {
    let tokens = vec![Token::Email("alice@co.com".into())];
    let result = apply_pii_masking("User alice@co.com logged in", &tokens);
    assert_eq!(result, "User <EMAIL> logged in");
}

#[test]
fn pii_masking_masks_the_second_occurrence_of_a_repeated_email() {
    let tokens = vec![Token::Email("bob@x.com".into())];
    let result = apply_pii_masking("from bob@x.com to bob@x.com", &tokens);
    assert_eq!(result, "from <EMAIL> to <EMAIL>");
}

#[test]
fn pii_masking_multiple_different_emails() {
    let tokens = vec![
        Token::Email("a@b.com".into()),
        Token::Email("c@d.com".into()),
    ];
    let result = apply_pii_masking("a@b.com and c@d.com", &tokens);
    assert_eq!(result, "<EMAIL> and <EMAIL>");
}

#[test]
fn pii_masking_non_email_tokens_ignored() {
    let tokens = vec![
        Token::IPv4("10.0.0.1".into()),
        Token::Email("x@y.com".into()),
    ];
    let result = apply_pii_masking("10.0.0.1 x@y.com", &tokens);
    assert_eq!(result, "10.0.0.1 <EMAIL>");
}

#[test]
fn credentials_password_equals() {
    assert_eq!(
        mask_credentials("login password=hunter2 ok"),
        "login password=<SECRET> ok"
    );
}

#[test]
fn credentials_token_colon_space() {
    assert_eq!(mask_credentials("token: abc123"), "token: <SECRET>");
}

#[test]
fn credentials_mask_keys_that_end_in_a_credential_word() {
    assert_eq!(
        mask_credentials("oauth client_secret=s3cr3t, retrying"),
        "oauth client_secret=<SECRET>, retrying"
    );
}

#[test]
fn credentials_quoted_value_masked_whole() {
    assert_eq!(
        mask_credentials(r#"password = "two words""#),
        "password = <SECRET>"
    );
}

#[test]
fn credential_spans_leave_prose_after_a_credential_word_alone() {
    let line = concat!(
        "failed to fetch token: Post \"https://10.0.0.7:6443/api/v1/",
        "serviceaccounts/blorb/token\": read tcp 10.0.0.7:51706: reset"
    );
    assert!(
        credential_spans(line).is_empty(),
        "the value after token: is too short for a secret and the second key is a URL segment: {:?}",
        credential_spans(line)
            .into_iter()
            .map(|r| &line[r])
            .collect::<Vec<_>>()
    );
}

#[test]
fn credential_spans_still_find_a_real_assignment() {
    let line = "login password=frobnicated ok";
    let spans = credential_spans(line);
    assert_eq!(
        spans.iter().map(|r| &line[r.clone()]).collect::<Vec<_>>(),
        vec!["frobnicated"]
    );
}

#[test]
fn credentials_json_style_key() {
    assert_eq!(
        mask_credentials(r#"{"api_key": "abc123"}"#),
        r#"{"api_key": <SECRET>}"#
    );
}

#[test]
fn credentials_case_insensitive() {
    assert_eq!(mask_credentials("DB_PASSWORD=x1"), "DB_PASSWORD=<SECRET>");
}

#[test]
fn credentials_value_stops_at_query_separator() {
    assert_eq!(
        mask_credentials("GET /cb?access_token=abc123&user=bob"),
        "GET /cb?access_token=<SECRET>&user=bob"
    );
}

#[test]
fn credentials_plain_prose_untouched() {
    let line = "the operation completed successfully";
    assert_eq!(mask_credentials(line), line);
}

#[test]
fn credentials_keyword_without_separator_untouched() {
    let line = "token bucket refilled";
    assert_eq!(mask_credentials(line), line);
}

#[test]
fn credentials_bearer_jwt_masked() {
    assert_eq!(
        mask_credentials("auth Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.dozjgNryP4J3jVmN"),
        "auth Bearer <JWT>"
    );
}

#[test]
fn credentials_two_segment_jwt_untouched() {
    let line = "config eyJhbGciOiJIUzI1NiJ9.partial loaded";
    assert_eq!(
        mask_credentials(line),
        line,
        "a real JWT has three segments"
    );
}

#[test]
fn credentials_provider_key_sk() {
    assert_eq!(
        mask_credentials("using sk-abc123def456ghi789 today"),
        "using <KEY> today"
    );
}

#[test]
fn credentials_provider_key_ghp() {
    assert_eq!(
        mask_credentials("push with ghp_AbCd1234EfGh5678"),
        "push with <KEY>"
    );
}

#[test]
fn credentials_provider_key_xoxb() {
    assert_eq!(
        mask_credentials("slack xoxb-1234567890-abcdef"),
        "slack <KEY>"
    );
}

#[test]
fn credentials_short_sk_prefix_untouched() {
    let line = "sk-learn pipeline step";
    assert_eq!(
        mask_credentials(line),
        line,
        "the length floor keeps hyphenated prose like sk-learn"
    );
}

#[test]
fn credentials_assignment_wins_over_jwt() {
    let jwt = concat!(
        "eyJhbGciOiJIUzI1NiJ9",
        ".",
        "eyJzdWIiOiIxIn0",
        ".",
        "sig12345"
    );
    assert_eq!(
        mask_credentials(&format!("token: {jwt}")),
        "token: <SECRET>",
        "the assignment rule runs before the JWT rule and claims the whole value"
    );
}

#[test]
fn pii_masking_applies_credential_rules() {
    let tokens = vec![Token::Email("a@b.com".into())];
    let result = apply_pii_masking("a@b.com password=hunter2", &tokens);
    assert_eq!(result, "<EMAIL> password=<SECRET>");
}

#[test]
fn pii_masking_empty_email_does_not_loop() {
    let tokens = vec![Token::Email(String::new())];
    let result = apply_pii_masking("no emails here", &tokens);
    assert_eq!(result, "no emails here");
}

#[test]
fn a_credential_is_masked_exactly_once() {
    let raw = "Authorization: Bearer Lq7vRe2pXn";
    for spec in ["credential", "credential:pseudonym"] {
        let (mut f, group) = one_ingested_group(
            Config {
                thread_count: Some(1),
                min_collapse: 3,
                sanitize: sanitized(spec),
                ..Config::default()
            },
            &[raw],
        );
        let output = f
            .format_group(&group, &f.masked_rollup(BTreeMap::new()))
            .unwrap()
            .text;
        if spec == "credential" {
            assert_eq!(output, "Authorization: <SECRET>", "{spec}");
        } else {
            assert!(
                output.starts_with("Authorization: <SECRET:") && output.ends_with('>'),
                "{spec}: {output}"
            );
        }
        assert_eq!(output.matches("<SECRET").count(), 1, "{spec}: {output}");
        assert!(
            group.template().matches("<SECRET").count() <= 1
                && !group.template().contains("Lq7vRe2pXn"),
            "{spec}: {}",
            group.template()
        );
    }
}

#[test]
fn a_masked_line_is_normalized_after_masking() {
    let secrets = ["Kestrel42ab", "Plover17cd"];
    let first = format!(r#""[\" token="{}" "#, secrets[0]);
    let second = format!(r#""[\" token="{}" closed"#, secrets[1]);
    for spec in ["credential", "credential:pseudonym"] {
        let mut f = PatternFolder::new(Config {
            thread_count: Some(1),
            sanitize: sanitized(spec),
            ..Config::default()
        });
        f.process_line(&first).unwrap();
        let line = f.ingest(second.clone()).unwrap();
        let nearest = f
            .nearest_group(&line, None)
            .expect("a group to compare with");
        assert!(nearest.first_diff.is_some(), "{spec}: {nearest:?}");
        let seen = format!(
            "{} | {} | {} | {nearest:?}",
            f.buffer[0].template(),
            line.normalized(),
            line.original
        );
        f.process_line(&second).unwrap();
        let out = f.finish().unwrap().join("\n");
        let briefing: Vec<String> = f
            .build_briefing()
            .templates
            .shown
            .iter()
            .map(|e| e.template.clone())
            .collect();
        assert!(!briefing.is_empty(), "{spec}");
        for secret in secrets {
            assert!(!seen.contains(secret), "{spec}: {secret} in {seen}");
            assert!(!out.contains(secret), "{spec}: {secret} in {out}");
            assert!(
                briefing.iter().all(|t| !t.contains(secret)),
                "{spec}: {secret} in {briefing:?}"
            );
        }
    }
}

#[test]
fn format_group_pii_masking_masks_emails() {
    let (mut f, group) = one_ingested_group(
        Config {
            thread_count: Some(1),
            min_collapse: 3,
            sanitize: Some(crate::sanitize::Sanitizer::pii_alias()),
            ..Config::default()
        },
        &["user alice@test.com logged in"],
    );
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert!(
        output.contains("<EMAIL>"),
        "PII masking should replace email with <EMAIL>, got: {output}"
    );
    assert!(
        !output.contains("alice@test.com"),
        "email should be masked, got: {output}"
    );
}

#[test]
fn format_group_pii_masking_only_in_non_essence() {
    let (mut f, group) = one_ingested_group(
        Config {
            thread_count: Some(1),
            min_collapse: 3,
            sanitize: Some(crate::sanitize::Sanitizer::pii_alias()),
            essence_mode: false,
            ..Config::default()
        },
        &["user test@example.com logged in"; 3],
    );
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert!(
        output.contains("user <EMAIL> logged in") && !output.contains("test@example.com"),
        "PII should be masked in non-essence mode: {output}"
    );
}

#[test]
fn format_group_pii_plus_essence_masks_the_template() {
    let (mut f, group) = one_ingested_group(
        Config {
            thread_count: Some(1),
            min_collapse: 3,
            sanitize: Some(crate::sanitize::Sanitizer::pii_alias()),
            essence_mode: true,
            ..Config::default()
        },
        &["user alice@test.com logged in"],
    );
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert_eq!(output, "user <EMAIL> logged in");
}

#[test]
fn format_group_pii_masks_last_line_in_non_essence() {
    let (mut f, group) = one_ingested_group(
        Config {
            thread_count: Some(1),
            min_collapse: 3,
            sanitize: Some(crate::sanitize::Sanitizer::pii_alias()),
            essence_mode: false,
            ..Config::default()
        },
        &[
            "user first@test.com logged in",
            "user second@test.com logged in",
            "user last@test.com logged in",
        ],
    );
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert!(
        !output.contains("test.com") && output.ends_with("user <EMAIL> logged in"),
        "last line email should be masked with PII in non-essence mode: {output}"
    );
}

#[test]
fn format_group_pii_masks_the_essence_line() {
    let (mut f, group) = one_ingested_group(
        Config {
            thread_count: Some(1),
            min_collapse: 2,
            sanitize: Some(crate::sanitize::Sanitizer::pii_alias()),
            essence_mode: true,
            ..Config::default()
        },
        &[
            "user alice@test.com logged in",
            "user bob@test.com logged in",
        ],
    );
    let rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert_eq!(
        output, "user <EMAIL> logged in",
        "essence shows the group once, as its shared template, masked"
    );
}

#[test]
fn json_records_mask_pii_when_enabled() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        sanitize: Some(crate::sanitize::Sanitizer::pii_alias()),
        output_format: OutputFormat::Json,
        ..Config::default()
    });
    for who in ["alice", "bob", "carol", "dave"] {
        f.process_line(&format!("user {who}@example.com login failed"))
            .unwrap();
    }
    let out = f.finish().unwrap().join("\n");
    assert!(
        !out.contains("example.com"),
        "raw email leaked into JSON output: {out}"
    );
    assert!(out.contains("<EMAIL>"));
}

#[test]
fn text_marker_masks_email_samples_when_enabled() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        sanitize: Some(crate::sanitize::Sanitizer::pii_alias()),
        ..Config::default()
    });
    for who in ["alice", "bob", "eve", "alice", "bob", "eve"] {
        f.process_line(&format!("user {who}@example.com login failed"))
            .unwrap();
    }
    let out = f.finish().unwrap().join("\n");
    assert!(
        !out.contains("example.com"),
        "3 distinct emails are within the inline sample threshold, so the marker shows samples, masked: {out}"
    );
}

#[test]
fn summary_masks_pii_when_enabled() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        sanitize: Some(crate::sanitize::Sanitizer::pii_alias()),
        ..Config::default()
    });
    for who in ["alice", "bob", "carol"] {
        f.process_line(&format!("user {who}@example.com login failed"))
            .unwrap();
    }
    let SummaryRows { display, .. } = f.prepare_summary(None, None).unwrap();
    assert!(!display.is_empty());
    for (_, representative) in &display {
        assert!(
            !representative.contains("example.com"),
            "raw email in summary line: {representative}"
        );
    }
}

#[test]
fn markdown_document_masks_pii_and_shares_fold_metrics() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        sanitize: Some(crate::sanitize::Sanitizer::pii_alias()),
        output_format: OutputFormat::Markdown,
        ..Config::default()
    });
    for who in ["alice", "bob", "eve", "mallory"] {
        f.process_line(&format!("user {who}@example.com login failed"))
            .unwrap();
    }
    let entries = f.finish_markdown().unwrap();
    assert_eq!(
        entries.len(),
        1,
        "markdown mode returns the entries the document is built from"
    );
    let mut buf = Vec::new();
    assert_eq!(
        f.emit_markdown(&entries, &mut buf).unwrap(),
        crate::output::Reader::Open
    );
    let doc = String::from_utf8(buf).unwrap();
    assert!(!doc.contains("example.com"), "raw email in markdown: {doc}");
    let stats = f.get_stats();
    let expected = (stats.lines_saved as f64 / stats.total_lines as f64) * 100.0;
    assert!(
        doc.contains(&format!("Compression ratio**: {expected:.1}%")),
        "markdown ratio must use the shared fold metric: {doc}"
    );
}

#[test]
fn slot_values_are_read_from_the_masked_line() {
    let groups = fold_with(
        Config {
            thread_count: Some(1),
            min_collapse: 3,
            sanitize: crate::sanitize::Sanitizer::parse(&["credential,ip".to_string()], false)
                .unwrap(),
            ..Config::default()
        },
        &[
            r#"login user=bob api_key: "Heron5 Stoat8" from 198.51.100.21"#,
            r#"login user=bob api_key: "Heron6 Stoat8" from 198.51.100.22"#,
            r#"login user=bob api_key: "Heron7 Stoat8" from 198.51.100.23"#,
        ],
    );
    assert_eq!(groups.len(), 1, "these lines must fold into one group");
    let mut samples: Vec<&String> = Vec::new();
    for entry in groups[0].rollup.values() {
        samples.extend(&entry.samples);
        for slot in entry.slots.iter().flatten() {
            samples.extend(&slot.samples);
        }
    }
    for s in samples {
        assert!(
            !s.contains("Stoat8") && !s.contains("Heron"),
            "every rollup sample is read from the masked line, got {s:?}"
        );
    }
}

#[test]
fn a_varies_slot_counts_masked_values_under_sanitize_pii() {
    let groups = fold_with(
        Config {
            thread_count: Some(1),
            min_collapse: 3,
            sanitize: Some(crate::sanitize::Sanitizer::pii_alias()),
            ..Config::default()
        },
        &[
            "auth user a@x.io password=FIXVALUEA1 req 1",
            "auth user a@x.io password=FIXVALUEA2 req 2",
            "auth user a@x.io password=FIXVALUEA3 req 3",
        ],
    );
    assert_eq!(groups.len(), 1);
    let r = &groups[0].rollup;
    let joined = format!("{:?}", r[VARIES].samples);
    assert!(
        !joined.contains("FIXVALUE"),
        "slot values are read from the masked line: {joined}"
    );
    assert_eq!(
        r[VARIES].samples,
        ["1", "2", "3"],
        "the masked template shows password=<SECRET>, so the request number is its only slot"
    );
}
