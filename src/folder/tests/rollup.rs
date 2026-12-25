//! The variation rollup of a group and the compact marker that shows it.

use super::*;

#[test]
fn a_capped_varies_set_holds_the_same_values_in_any_order() {
    let values: Vec<String> = (0..40).map(|i| format!("v{i}")).collect();
    let fill = |order: &[usize]| {
        let mut varies = VariesCounts::default();
        for &i in order {
            for _ in 0..=(i % 3) {
                varies.add(&values[i], 1, 8);
            }
        }
        varies
    };
    let forward: Vec<usize> = (0..40).collect();
    let backward: Vec<usize> = (0..40).rev().collect();
    let interleaved: Vec<usize> = (0..40).map(|i| (i * 17) % 40).collect();
    let a = fill(&forward);
    assert!(a.capped);
    assert_eq!(a.counts.len(), 8);
    for order in [&backward, &interleaved] {
        let b = fill(order);
        assert_eq!(b.counts, a.counts);
        assert!(b.capped);
    }
    for (value, &n) in &a.counts {
        let i: usize = value[1..].parse().unwrap();
        assert_eq!(
            n,
            i % 3 + 1,
            "every held value carries its full count: {value}"
        );
    }
    let mut ranked: Vec<&String> = values.iter().collect();
    ranked.sort_by_key(|v| (VariesCounts::rank(v), v.as_str()));
    let mut held: Vec<&String> = a.counts.keys().collect();
    held.sort_by_key(|v| (VariesCounts::rank(v), v.as_str()));
    assert_eq!(held, ranked[..8], "the values held are the lowest-ranked");
}

#[test]
fn fnv1a_pinned_values() {
    assert_eq!(
        fnv1a("hello".as_bytes()),
        0xa430_d846_80aa_bd0b,
        "pinned FNV-1a output"
    );
    assert_eq!(
        fnv1a("world".as_bytes()),
        0x4f59_ff5e_730c_8af3,
        "pinned FNV-1a output"
    );
}

#[test]
fn fnv1a_empty_string_is_offset_basis() {
    assert_eq!(
        fnv1a("".as_bytes()),
        0xcbf2_9ce4_8422_2325,
        "no bytes leave the FNV-1a offset basis unchanged"
    );
}

#[test]
fn fnv1a_different_inputs_different_seeds() {
    let a = fnv1a("template A: <UUID> failed".as_bytes());
    let b = fnv1a("template B: <IP> connected".as_bytes());
    assert_ne!(a, b);
}

#[test]
fn hash_token_value_matches_fnv1a_of_the_same_string() {
    let token = Token::Name("hello".to_string());
    assert_eq!(
        hash_token_value(&token),
        fnv1a("hello".as_bytes()),
        "both run FNV-1a over the same bytes"
    );
}

#[test]
fn hash_token_value_different_tokens_different_hashes() {
    let a = hash_token_value(&Token::Pid(1234));
    let b = hash_token_value(&Token::Pid(5678));
    assert_ne!(a, b);
}

#[test]
fn streamed_token_hash_equals_hashing_the_value_string_for_every_variant() {
    fn hash_str(s: &str) -> u64 {
        const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const FNV_PRIME: u64 = 0x0100_0000_01b3;
        let mut h: u64 = FNV_OFFSET;
        for b in s.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(FNV_PRIME);
        }
        h
    }

    let tokens: Vec<Token> = vec![
        Token::Timestamp("2025-01-01".into()),
        Token::IPv4("10.0.0.1".into()),
        Token::IPv6("::1".into()),
        Token::Port(443),
        Token::Hash(HashType::SHA1, "abc123".into()),
        Token::Uuid("550e8400-e29b-41d4-a716-446655440000".into()),
        Token::Pid(9999),
        Token::ThreadID("worker-3".into()),
        Token::Path("/var/log/app.log".into()),
        Token::EmbeddedJson(r#"{"key":"val"}"#.into()),
        Token::Duration("3.5s".into()),
        Token::CpuQuantity("750m".into()),
        Token::Size("2MB".into()),
        Token::Number("42".into()),
        Token::HttpStatus(404),
        Token::QuotedString("hello world".into()),
        Token::Name("myapp".into()),
        Token::KubernetesNamespace("kube-system".into()),
        Token::VolumeName("pvc-data".into()),
        Token::PluginType("csi-driver".into()),
        Token::PodName("api-server-xyz".into()),
        Token::HttpStatusClass("5xx".into()),
        Token::BracketContext(vec!["error".into(), "handler".into()]),
        Token::KeyValuePair {
            key: "user".into(),
            value: "v".into(),
            value_type: crate::patterns::ValueType::Text,
        },
        Token::LogWithModule {
            level: "WARN".into(),
            module: "net".into(),
        },
        Token::StructuredMessage {
            component: "api".into(),
            level: "error".into(),
        },
        Token::Email("user@example.com".into()),
    ];

    for token in &tokens {
        let expected = hash_str(&token_value_string(token));
        assert_eq!(
            hash_token_value(token),
            expected,
            "hash_token_value diverged from value_string hashing for {:?}",
            token_type_name(token)
        );
    }
}

#[test]
fn is_sample_worthy_covers_all_token_variants() {
    let all_tokens: Vec<(Token, bool)> = vec![
        (Token::Uuid("u".into()), true),
        (Token::IPv4("1.2.3.4".into()), true),
        (Token::IPv6("::1".into()), true),
        (Token::Path("/a".into()), true),
        (Token::Email("a@b".into()), true),
        (Token::Hash(HashType::MD5, "abc".into()), true),
        (Token::KubernetesNamespace("ns".into()), true),
        (Token::KubernetesName("web".into()), true),
        (Token::VolumeName("vol".into()), true),
        (Token::PluginType("csi".into()), true),
        (Token::PodName("pod".into()), true),
        (Token::QuotedString("q".into()), true),
        (Token::Name("n".into()), true),
        (Token::HttpStatus(200), true),
        (Token::HttpStatusClass("2xx".into()), true),
        (Token::BracketContext(vec!["err".into()]), true),
        (Token::EmbeddedJson("{}".into()), true),
        (Token::CpuQuantity("750m".into()), true),
        (Token::Timestamp("ts".into()), false),
        (Token::Port(80), false),
        (Token::Pid(1), false),
        (Token::ThreadID("t1".into()), false),
        (Token::Duration("1s".into()), false),
        (Token::Size("1KB".into()), false),
        (Token::Number("42".into()), false),
        (
            Token::KeyValuePair {
                key: "k".into(),
                value: "v".into(),
                value_type: crate::patterns::ValueType::Text,
            },
            false,
        ),
        (
            Token::LogWithModule {
                level: "INFO".into(),
                module: "m".into(),
            },
            false,
        ),
        (
            Token::StructuredMessage {
                component: "c".into(),
                level: "l".into(),
            },
            false,
        ),
    ];

    for (token, expected) in &all_tokens {
        assert_eq!(
            is_sample_worthy(token),
            *expected,
            "is_sample_worthy({:?}) should be {expected}",
            token_type_name(token)
        );
    }

    assert_eq!(
        all_tokens.len(),
        28,
        "Token enum may have new variants — update this test"
    );
}

#[test]
fn token_type_name_covers_all_variants() {
    let tokens: Vec<Token> = vec![
        Token::Timestamp("ts".into()),
        Token::IPv4("1.2.3.4".into()),
        Token::IPv6("::1".into()),
        Token::Port(80),
        Token::Hash(HashType::SHA256, "h".into()),
        Token::Uuid("u".into()),
        Token::Pid(1),
        Token::ThreadID("t".into()),
        Token::Path("/p".into()),
        Token::EmbeddedJson("{}".into()),
        Token::Duration("1s".into()),
        Token::CpuQuantity("750m".into()),
        Token::Size("1K".into()),
        Token::Number("1".into()),
        Token::HttpStatus(200),
        Token::QuotedString("q".into()),
        Token::Name("n".into()),
        Token::KubernetesNamespace("ns".into()),
        Token::VolumeName("v".into()),
        Token::PluginType("p".into()),
        Token::PodName("pod".into()),
        Token::HttpStatusClass("2xx".into()),
        Token::BracketContext(vec![]),
        Token::KeyValuePair {
            key: "k".into(),
            value: "v".into(),
            value_type: crate::patterns::ValueType::Text,
        },
        Token::LogWithModule {
            level: "INFO".into(),
            module: "m".into(),
        },
        Token::StructuredMessage {
            component: "c".into(),
            level: "l".into(),
        },
        Token::Email("e@e".into()),
    ];

    for token in &tokens {
        let name = token_type_name(token);
        assert!(
            !name.is_empty(),
            "token_type_name returned empty for {token:?}",
        );
        assert_eq!(
            name,
            name.to_uppercase(),
            "token_type_name should return UPPERCASE: got {name}"
        );
    }
}

#[test]
fn token_value_string_handles_all_variants() {
    let tokens: Vec<Token> = vec![
        Token::Timestamp("2025-01-01".into()),
        Token::IPv4("10.0.0.1".into()),
        Token::IPv6("::1".into()),
        Token::Port(443),
        Token::Hash(HashType::SHA1, "abc123".into()),
        Token::Uuid("550e8400-e29b-41d4-a716-446655440000".into()),
        Token::Pid(9999),
        Token::ThreadID("worker-3".into()),
        Token::Path("/var/log/app.log".into()),
        Token::EmbeddedJson(r#"{"key":"val"}"#.into()),
        Token::Duration("3.5s".into()),
        Token::Size("2MB".into()),
        Token::Number("42".into()),
        Token::HttpStatus(404),
        Token::QuotedString("hello world".into()),
        Token::Name("myapp".into()),
        Token::KubernetesNamespace("kube-system".into()),
        Token::VolumeName("pvc-data".into()),
        Token::PluginType("csi-driver".into()),
        Token::PodName("api-server-xyz".into()),
        Token::HttpStatusClass("5xx".into()),
        Token::BracketContext(vec!["error".into(), "handler".into()]),
        Token::KeyValuePair {
            key: "user".into(),
            value: "v".into(),
            value_type: crate::patterns::ValueType::Text,
        },
        Token::LogWithModule {
            level: "WARN".into(),
            module: "net".into(),
        },
        Token::StructuredMessage {
            component: "api".into(),
            level: "error".into(),
        },
        Token::Email("user@example.com".into()),
    ];

    for token in &tokens {
        let val = token_value_string(token);
        assert!(
            !val.is_empty(),
            "token_value_string returned empty for {:?}",
            token_type_name(token)
        );
    }

    assert_eq!(
        token_value_string(&Token::BracketContext(vec![
            "error".into(),
            "handler".into()
        ])),
        "error,handler"
    );
    assert_eq!(token_value_string(&Token::Port(443)), "443");
    assert_eq!(token_value_string(&Token::HttpStatus(404)), "404");
    assert_eq!(token_value_string(&Token::Pid(9999)), "9999");
    assert_eq!(
        token_value_string(&Token::KeyValuePair {
            key: "k".into(),
            value: "v".into(),
            value_type: crate::patterns::ValueType::Text
        }),
        "k=v"
    );
}

#[test]
fn rollup_empty_group_no_tokens() {
    let rc = RollupComputer::with_defaults();
    let group = make_group("no tokens here", vec![vec![]]);
    let rollup = rc.compute(&group);
    assert!(
        rollup.is_empty(),
        "empty-token group should produce empty rollup"
    );
}

#[test]
fn rollup_single_sample_worthy_token() {
    let rc = RollupComputer::with_defaults();
    let group = make_group(
        "request <UUID> failed",
        vec![vec![Token::Uuid("aaa-bbb".into())]],
    );
    let rollup = rc.compute(&group);
    let entry = rollup.get("UUID").expect("UUID should be in rollup");
    assert_eq!(entry.distinct_count, 1);
    assert_eq!(entry.samples, vec!["aaa-bbb"]);
    assert!(!entry.capped);
}

#[test]
fn rollup_single_count_only_token() {
    let rc = RollupComputer::with_defaults();
    let group = make_group(
        "<TIMESTAMP> started",
        vec![vec![Token::Timestamp("2025-01-01 10:00:00".into())]],
    );
    let rollup = rc.compute(&group);
    let entry = rollup
        .get("TIMESTAMP")
        .expect("TIMESTAMP should be in rollup");
    assert_eq!(entry.distinct_count, 1);
    assert!(
        entry.samples.is_empty(),
        "count-only type must have empty samples"
    );
    assert!(!entry.capped);
}

#[test]
fn rollup_mixed_tokens_across_lines() {
    let rc = RollupComputer::with_defaults();
    let lines: Vec<Vec<Token>> = (0..5)
        .map(|i| {
            vec![
                Token::Uuid(format!("uuid-{}", i % 3)),
                Token::Timestamp(format!("ts-{i}")),
            ]
        })
        .collect();
    let group = make_group("request <UUID> at <TIMESTAMP>", lines);
    let rollup = rc.compute(&group);

    let uuid_entry = rollup.get("UUID").unwrap();
    assert_eq!(uuid_entry.distinct_count, 3);
    assert_eq!(
        uuid_entry.samples.len(),
        3,
        "3 distinct values fit within ROLLUP_K, so all are shown"
    );
    assert!(!uuid_entry.capped);

    let ts_entry = rollup.get("TIMESTAMP").unwrap();
    assert_eq!(ts_entry.distinct_count, 5);
    assert!(ts_entry.samples.is_empty(), "TIMESTAMP is count-only");
    assert!(!ts_entry.capped);
}

#[test]
fn rollup_exactly_at_cap_is_not_capped() {
    let rc = RollupComputer::with_defaults();
    let lines: Vec<Vec<Token>> = (0..ROLLUP_DISTINCT_CAP)
        .map(|i| vec![Token::Uuid(format!("uuid-{i:04}"))])
        .collect();
    let group = make_group("request <UUID>", lines);
    let rollup = rc.compute(&group);

    let entry = rollup.get("UUID").unwrap();
    assert_eq!(entry.distinct_count, ROLLUP_DISTINCT_CAP);
    assert!(!entry.capped, "exactly at cap should NOT be capped");
}

#[test]
fn rollup_past_the_distinct_cap_counts_every_value() {
    let rc = RollupComputer::with_defaults();
    let lines: Vec<Vec<Token>> = (0..=ROLLUP_DISTINCT_CAP)
        .map(|i| vec![Token::Uuid(format!("uuid-{i:04}"))])
        .collect();
    let group = make_group("request <UUID>", lines);
    let rollup = rc.compute(&group);

    let entry = rollup.get("UUID").unwrap();
    assert_eq!(
        entry.distinct_count,
        ROLLUP_DISTINCT_CAP + 1,
        "an exact count"
    );
    assert!(!entry.capped, "every value was counted");
    assert_eq!(entry.samples.len(), ROLLUP_K);
    assert_eq!(entry.counts.as_deref(), Some(&[1; ROLLUP_K][..]));
}

#[test]
fn a_capped_count_only_type_stays_capped_when_a_held_value_recurs() {
    let rc = RollupComputer::with_defaults();
    let mut lines: Vec<Vec<Token>> = (0..=ROLLUP_DISTINCT_CAP as u32)
        .map(|i| vec![Token::Pid(1000 + i)])
        .collect();
    lines.push(vec![Token::Pid(1000)]);
    let rollup = rc.compute(&make_group("worker <PID> ready", lines));
    let entry = rollup.get("PID").unwrap();
    assert!(entry.capped, "a value seen before the cap does not undo it");
    assert_eq!(entry.distinct_count, ROLLUP_DISTINCT_CAP);
}

#[test]
fn exactly_k_values_are_all_kept_most_frequent_first() {
    let rc = RollupComputer::with_defaults();
    let mut ids: Vec<usize> = (0..ROLLUP_K).collect();
    ids.extend([6, 6, 2]);
    let tokens: Vec<Vec<Token>> = ids
        .iter()
        .map(|i| vec![Token::Uuid(format!("uuid-{i:04}"))])
        .collect();
    let rollup = rc.compute(&make_group("request <UUID>", tokens));
    let entry = rollup.get("UUID").unwrap();
    assert_eq!(
        entry.samples,
        [
            "uuid-0006",
            "uuid-0002",
            "uuid-0000",
            "uuid-0001",
            "uuid-0003",
            "uuid-0004",
            "uuid-0005"
        ]
    );
    assert_eq!(entry.counts.as_deref(), Some(&[3, 2, 1, 1, 1, 1, 1][..]));
}

#[test]
fn a_count_past_the_count_cap_is_a_lower_bound() {
    let rc = RollupComputer::with_count_cap(8);
    let lines: Vec<Vec<Token>> = (0..9)
        .map(|i| vec![Token::Uuid(format!("uuid-{i:04}"))])
        .collect();
    let rollup = rc.compute(&make_group("request <UUID>", lines));
    let entry = rollup.get("UUID").unwrap();
    assert_eq!(entry.distinct_count, 8);
    assert!(entry.capped, "the ninth value was not counted");
}

#[test]
fn rollup_samples_capped_at_k() {
    let rc = RollupComputer::with_defaults();
    let lines: Vec<Vec<Token>> = (0..=ROLLUP_K)
        .map(|i| vec![Token::Uuid(format!("uuid-{i:04}"))])
        .collect();
    let group = make_group("request <UUID>", lines);
    let rollup = rc.compute(&group);

    let entry = rollup.get("UUID").unwrap();
    assert_eq!(entry.distinct_count, ROLLUP_K + 1);
    assert_eq!(
        entry.samples.len(),
        ROLLUP_K,
        "samples should be capped at K={ROLLUP_K}"
    );
}

#[test]
fn rollup_deterministic_across_calls() {
    let rc = RollupComputer::with_defaults();
    let lines: Vec<Vec<Token>> = (0..20)
        .map(|i| vec![Token::Uuid(format!("uuid-{i:04}"))])
        .collect();
    let group = make_group("request <UUID>", lines);

    let rollup1 = rc.compute(&group);
    let rollup2 = rc.compute(&group);
    assert_eq!(rollup1, rollup2, "same group must produce identical rollup");
}

#[test]
fn rollup_keeps_the_most_frequent_values_and_the_rarest() {
    let rc = RollupComputer::with_defaults();
    let mut ids: Vec<usize> = (0..20).collect();
    ids.extend([19, 19, 19, 19, 7, 7]);
    let tokens: Vec<Vec<Token>> = ids
        .iter()
        .map(|i| vec![Token::Uuid(format!("uuid-{i:04}"))])
        .collect();
    let rollup = rc.compute(&make_group("request <UUID>", tokens));
    let entry = rollup.get("UUID").unwrap();
    assert_eq!(
        entry.samples,
        [
            "uuid-0019",
            "uuid-0007",
            "uuid-0000",
            "uuid-0001",
            "uuid-0002",
            "uuid-0003",
            "uuid-0018"
        ],
        "most frequent first, ties in byte order, the rarest last"
    );
    assert_eq!(entry.counts.as_deref(), Some(&[5, 3, 1, 1, 1, 1, 1][..]));
    assert_eq!(entry.distinct_count, 20);
}

#[test]
fn rollup_samples_are_sorted() {
    let rc = RollupComputer::with_defaults();
    let lines: Vec<Vec<Token>> = (0..15)
        .map(|i| vec![Token::Uuid(format!("uuid-{i:04}"))])
        .collect();
    let group = make_group("request <UUID>", lines);
    let rollup = rc.compute(&group);

    let entry = rollup.get("UUID").unwrap();
    let mut sorted = entry.samples.clone();
    sorted.sort();
    assert_eq!(
        entry.samples, sorted,
        "samples must be lexicographically sorted"
    );
}

#[test]
fn rollup_variation_keys_are_sorted() {
    let rc = RollupComputer::with_defaults();
    let group = make_group(
        "mixed",
        vec![vec![
            Token::Uuid("u".into()),
            Token::IPv4("1.2.3.4".into()),
            Token::Path("/a".into()),
        ]],
    );
    let rollup = rc.compute(&group);
    let keys: Vec<&&str> = rollup.keys().collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(
        keys, sorted,
        "variation keys must be alphabetically sorted (BTreeMap)"
    );
}

#[test]
fn marker_empty_rollup() {
    let result = render_compact_marker(42, &BTreeMap::new(), None, None, 3);
    assert_eq!(result, "[+42 similar]");
}

#[test]
fn marker_inline_samples_below_threshold() {
    let mut rollup: GroupRollup = BTreeMap::new();
    rollup.insert(
        "PATH",
        VariationEntry {
            distinct_count: 2,
            samples: vec!["/var/a".into(), "/var/b".into()],
            capped: false,
            counts: None,
            slots: None,
        },
    );
    let result = render_compact_marker(10, &rollup, None, None, 3);
    assert_eq!(result, "[+10 similar | path×2 {/var/a, /var/b}]");
}

#[test]
fn marker_count_only_above_threshold() {
    let mut rollup: GroupRollup = BTreeMap::new();
    rollup.insert(
        "PATH",
        VariationEntry {
            distinct_count: 5,
            samples: vec![
                "/a".into(),
                "/b".into(),
                "/c".into(),
                "/d".into(),
                "/e".into(),
            ],
            capped: false,
            counts: None,
            slots: None,
        },
    );
    let result = render_compact_marker(10, &rollup, None, None, 3);
    assert_eq!(
        result, "[+10 similar | path×5]",
        "5 distinct values exceed the inline threshold of 3: count only, no samples"
    );
}

#[test]
fn marker_capped_entry_has_plus_suffix() {
    let mut rollup: GroupRollup = BTreeMap::new();
    rollup.insert(
        "HASH",
        VariationEntry {
            distinct_count: 64,
            samples: vec!["abc".into(), "def".into()],
            capped: true,
            counts: None,
            slots: None,
        },
    );
    let result = render_compact_marker(100, &rollup, None, None, 3);
    assert!(
        result.contains("hash×64+"),
        "capped entry needs '+': {result}"
    );
    assert!(
        !result.contains('{'),
        "capped entry should not inline samples: {result}"
    );
}

#[test]
fn marker_sample_truncation_at_50_chars() {
    let mut rollup: GroupRollup = BTreeMap::new();
    let long_value = "a".repeat(51);
    let exact_value = "b".repeat(50);
    rollup.insert(
        "PATH",
        VariationEntry {
            distinct_count: 2,
            samples: vec![exact_value.clone(), long_value],
            capped: false,
            counts: None,
            slots: None,
        },
    );
    let result = render_compact_marker(10, &rollup, None, None, 3);
    assert!(
        result.contains(&exact_value),
        "50-char value should not be truncated"
    );
    let truncated = format!("{}…", "a".repeat(49));
    assert!(
        result.contains(&truncated),
        "51-char value should be truncated to 49+…: {result}"
    );
}

#[test]
fn marker_multiple_entries_comma_separated() {
    let mut rollup: GroupRollup = BTreeMap::new();
    rollup.insert(
        "IPV4",
        VariationEntry {
            distinct_count: 4,
            samples: vec!["10.0.0.1".into(), "10.0.0.2".into()],
            capped: false,
            counts: None,
            slots: None,
        },
    );
    rollup.insert(
        "UUID",
        VariationEntry {
            distinct_count: 7,
            samples: vec!["aaa".into(), "bbb".into()],
            capped: false,
            counts: None,
            slots: None,
        },
    );
    let result = render_compact_marker(10, &rollup, None, None, 3);
    assert!(
        result.contains("ipv4×4, uuid×7"),
        "entries are comma-separated, lowercase, in BTreeMap order (IPV4 before UUID): {result}"
    );
}

#[test]
fn marker_count_only_types_filtered_out() {
    let mut rollup: GroupRollup = BTreeMap::new();
    rollup.insert(
        "TIMESTAMP",
        VariationEntry {
            distinct_count: 500,
            samples: vec![],
            capped: false,
            counts: None,
            slots: None,
        },
    );
    rollup.insert(
        "UUID",
        VariationEntry {
            distinct_count: 3,
            samples: vec!["a".into(), "b".into(), "c".into()],
            capped: false,
            counts: None,
            slots: None,
        },
    );
    let result = render_compact_marker(10, &rollup, None, None, 3);
    assert!(
        !result.contains("timestamp"),
        "count-only type with high cardinality should be filtered: {result}"
    );
    assert!(
        result.contains("uuid×3"),
        "sample-worthy type should appear: {result}"
    );
}

#[test]
fn marker_zero_distinct_count_filtered_out() {
    let mut rollup: GroupRollup = BTreeMap::new();
    rollup.insert(
        "UUID",
        VariationEntry {
            distinct_count: 0,
            samples: vec![],
            capped: false,
            counts: None,
            slots: None,
        },
    );
    let result = render_compact_marker(10, &rollup, None, None, 3);
    assert_eq!(
        result, "[+10 similar]",
        "zero-distinct entry must be filtered out"
    );
}

#[test]
fn marker_truncation_exact_length() {
    let mut rollup: GroupRollup = BTreeMap::new();
    let long_value = "x".repeat(100);
    rollup.insert(
        "PATH",
        VariationEntry {
            distinct_count: 1,
            samples: vec![long_value],
            capped: false,
            counts: None,
            slots: None,
        },
    );
    let result = render_compact_marker(5, &rollup, None, None, 3);
    let start = result.find('{').expect("should have inline samples") + 1;
    let end = result.find('}').expect("should have closing brace");
    let rendered_sample = &result[start..end];
    assert_eq!(
        rendered_sample.chars().count(),
        50,
        "49 content chars plus the ellipsis fill the 50-char sample limit: got '{rendered_sample}'"
    );
    assert!(
        rendered_sample.ends_with('…'),
        "truncated sample should end with '…': got '{rendered_sample}'"
    );
    assert_eq!(
        rendered_sample.chars().filter(|&c| c == 'x').count(),
        49,
        "should have 49 content chars before '…'"
    );
}

mod rollup_properties {
    use super::*;
    use proptest::collection::vec as pvec;
    use proptest::prelude::*;

    fn arb_sample_worthy_token() -> impl Strategy<Value = Token> {
        ("[a-z0-9]{1,20}", 0..6u8).prop_map(|(val, variant)| match variant {
            0 => Token::Uuid(val),
            1 => Token::IPv4(val),
            2 => Token::Path(val),
            3 => Token::Name(val),
            4 => Token::Email(val),
            _ => Token::QuotedString(val),
        })
    }

    fn arb_count_only_token() -> impl Strategy<Value = Token> {
        ("[a-z0-9]{1,20}", 0..4u8).prop_map(|(val, variant)| match variant {
            0 => Token::Timestamp(val),
            1 => Token::Duration(val),
            2 => Token::Number(val),
            _ => Token::Size(val),
        })
    }

    fn arb_token() -> impl Strategy<Value = Token> {
        prop_oneof![arb_sample_worthy_token(), arb_count_only_token(),]
    }

    fn arb_group() -> impl Strategy<Value = PatternGroup> {
        ("[a-z ]{5,30}", pvec(pvec(arb_token(), 0..8), 1..50))
            .prop_map(|(normalized, token_lines)| make_group(&normalized, token_lines))
    }

    proptest! {
        #[test]
        fn samples_never_exceed_k(group in arb_group()) {
            let rc = RollupComputer::with_defaults();
            let rollup = rc.compute(&group);
            for (name, entry) in &rollup {
                prop_assert!(
                    entry.samples.len() <= ROLLUP_K,
                    "{name}: samples.len()={} > K={ROLLUP_K}",
                    entry.samples.len()
                );
            }
        }

        #[test]
        fn capped_implies_distinct_at_cap(group in arb_group()) {
            let rc = RollupComputer::with_defaults();
            let rollup = rc.compute(&group);
            for (name, entry) in &rollup {
                if entry.capped {
                    prop_assert!(
                        entry.distinct_count >= ROLLUP_DISTINCT_CAP,
                        "{name}: capped=true but distinct_count={} < cap={ROLLUP_DISTINCT_CAP}",
                        entry.distinct_count
                    );
                }
            }
        }

        #[test]
        fn not_capped_implies_distinct_under_cap(group in arb_group()) {
            let rc = RollupComputer::with_defaults();
            let rollup = rc.compute(&group);
            for (name, entry) in &rollup {
                if !entry.capped {
                    prop_assert!(
                        entry.distinct_count <= ROLLUP_DISTINCT_CAP,
                        "{name}: capped=false but distinct_count={} > cap={ROLLUP_DISTINCT_CAP}",
                        entry.distinct_count
                    );
                }
            }
        }

        #[test]
        fn count_only_types_always_empty_samples(group in arb_group()) {
            let rc = RollupComputer::with_defaults();
            let rollup = rc.compute(&group);
            const COUNT_ONLY: &[&str] = &[
                "TIMESTAMP", "DURATION", "SIZE", "NUMBER",
                "PORT", "PID", "THREAD_ID", "KEY_VALUE",
                "LOG_WITH_MODULE", "STRUCTURED_MESSAGE",
            ];
            for name in COUNT_ONLY {
                if let Some(entry) = rollup.get(name) {
                    prop_assert!(
                        entry.samples.is_empty(),
                        "{name}: count-only type has samples: {:?}",
                        entry.samples
                    );
                }
            }
        }

        #[test]
        fn compute_is_deterministic(group in arb_group()) {
            let rc = RollupComputer::with_defaults();
            let r1 = rc.compute(&group);
            let r2 = rc.compute(&group);
            prop_assert_eq!(r1, r2);
        }

        #[test]
        fn variation_keys_alphabetically_sorted(group in arb_group()) {
            let rc = RollupComputer::with_defaults();
            let rollup = rc.compute(&group);
            let keys: Vec<&&str> = rollup.keys().collect();
            let mut sorted = keys.clone();
            sorted.sort();
            prop_assert_eq!(keys, sorted);
        }

        #[test]
        fn samples_are_most_frequent_first(group in arb_group()) {
            let rc = RollupComputer::with_defaults();
            let rollup = rc.compute(&group);
            for (name, entry) in &rollup {
                let Some(counts) = &entry.counts else {
                    prop_assert!(entry.samples.is_empty(), "{name}: samples without counts");
                    continue;
                };
                prop_assert_eq!(counts.len(), entry.samples.len());
                prop_assert!(
                    counts.windows(2).all(|w| w[0] >= w[1]),
                    "{name}: counts not most frequent first: {counts:?}"
                );
            }
        }

        #[test]
        fn samples_subset_of_distinct_count(group in arb_group()) {
            let rc = RollupComputer::with_defaults();
            let rollup = rc.compute(&group);
            for (name, entry) in &rollup {
                prop_assert!(
                    entry.samples.len() <= entry.distinct_count,
                    "{name}: samples.len()={} > distinct_count={}",
                    entry.samples.len(), entry.distinct_count
                );
            }
        }
    }
}

#[test]
fn varies_reports_values_no_detector_tokenised() {
    let r = rollup_of(&[
        "2025-09-14 09:09:14,580 - bootstrapping - INFO - Configuring slot 3",
        "2025-09-14 09:09:14,609 - bootstrapping - INFO - Configuring slot 7",
        "2025-09-14 09:09:14,609 - bootstrapping - INFO - Configuring slot 9",
    ]);
    let v = &r[VARIES];
    assert_eq!(
        v.distinct_count, 3,
        "untokenised values that differ count like any token type"
    );
    assert_eq!(v.samples, vec!["3", "7", "9"]);
    assert!(!v.capped);
}

#[test]
fn varies_samples_hold_every_word_most_frequent_first() {
    let mut lines: Vec<String> = Vec::new();
    for (word, n) in [
        ("11", 9),
        ("12", 8),
        ("13", 7),
        ("14", 6),
        ("15", 5),
        ("16", 4),
        ("17", 3),
        ("18", 2),
        ("19", 1),
    ] {
        for _ in 0..n {
            lines.push(format!(
                "worker finished the nightly batch job with status {word} ok"
            ));
        }
    }
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let r = rollup_of(&refs);
    let v = &r[VARIES];
    assert_eq!(v.distinct_count, 9);
    assert_eq!(
        v.samples,
        vec!["11", "12", "13", "14", "15", "16", "17", "18", "19"],
        "the JSON keeps every word of the slot, most frequent first"
    );
    assert_eq!(v.counts, Some(vec![9, 8, 7, 6, 5, 4, 3, 2, 1]));
    let marker = render_compact_marker(9, &r, None, None, ROLLUP_TEXT_SAMPLE_THRESHOLD);
    assert!(
        marker.contains("varies×9 {11×9, 12×8, 13×7, 14×6, 15×5, 16×4, 19×1, …}"),
        "the text names the six most frequent, then the rarest: {marker}"
    );
}

#[test]
fn the_text_names_the_most_frequent_and_the_rarest() {
    assert_eq!(most_frequent_and_rarest(0, 7), Vec::<usize>::new());
    assert_eq!(most_frequent_and_rarest(7, 7), (0..7).collect::<Vec<_>>());
    assert_eq!(most_frequent_and_rarest(8, 7), vec![0, 1, 2, 3, 4, 5, 7]);
    assert_eq!(most_frequent_and_rarest(20, 7), vec![0, 1, 2, 3, 4, 5, 19]);
}

#[test]
fn varies_includes_the_representative_value() {
    let r = rollup_of(&[
        "mod_jk child in error state 6",
        "mod_jk child in error state 7",
        "mod_jk child in error state 6",
    ]);
    assert_eq!(
        r[VARIES].samples,
        vec!["6", "7"],
        "the first line's word is part of the variation"
    );
}

#[test]
fn varies_is_absent_when_only_tokens_differ() {
    let r = rollup_of(&["req took 111 ms", "req took 222 ms", "req took 333 ms"]);
    assert!(
        !r.contains_key(VARIES),
        "NUMBER already reports these; VARIES must not repeat them: {r:?}"
    );
    assert!(r.contains_key("NUMBER"));
}

#[test]
fn varies_is_absent_for_identical_lines() {
    let r = rollup_of(&["same words here", "same words here", "same words here"]);
    assert!(!r.contains_key(VARIES), "{r:?}");
}

#[test]
fn varies_counts_every_value_past_the_distinct_cap() {
    let lines: Vec<String> = (0..80).map(|i| format!("unit u{i} started")).collect();
    let groups = fold_with(
        Config {
            thread_count: Some(1),
            min_collapse: 3,
            threshold: 50,
            ..Config::default()
        },
        &lines,
    );
    assert_eq!(groups.len(), 1);
    let v = &groups[0].rollup[VARIES];
    assert!(!v.capped, "80 distinct words are all counted");
    assert_eq!(v.distinct_count, 80);
    assert_eq!(
        v.samples.len(),
        ROLLUP_DISTINCT_CAP,
        "the report keeps the cap's worth"
    );
}

#[test]
fn format_group_dispatch_computes_rollup_for_collapsible() {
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
    assert_eq!(group.count(), 4);
    let output = f.format_group_dispatch(&group).unwrap().expect_shown().text;
    assert!(
        output.contains("ipv4"),
        "a collapsible group gets the rollup marker, which names ipv4; the legacy marker does not, got: {output}"
    );
}

#[test]
fn coverage_msg_capped() {
    let msg = make_folder().format_coverage_message(10, 50, 100, 200, true);
    assert!(msg.contains("10 of 50 patterns"));
    assert!(msg.contains("50% coverage"));
    assert!(msg.contains("--top N"));
}

#[test]
fn coverage_msg_not_capped() {
    let msg = make_folder().format_coverage_message(10, 10, 100, 200, false);
    assert!(msg.contains("10 of 10 patterns"));
    assert!(msg.contains("100 of 200 lines"));
    assert!(msg.contains("50% coverage"));
}

#[test]
fn prepare_summary_exactly_30_not_capped() {
    let mut f = make_folder();
    for i in 0..30 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("pattern {i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows {
        display,
        was_capped,
        ..
    } = f.prepare_summary(None, None).unwrap();
    assert!(!was_capped, "exactly 30 should not be capped");
    assert_eq!(display.len(), 30);
}

#[test]
fn prepare_summary_31_is_capped() {
    let mut f = make_folder();
    for i in 0..31 {
        f.buffer.push(PatternGroup::new(
            make_line(&format!("pattern {i}"), vec![]),
            i + 1,
        ));
    }
    let SummaryRows {
        display,
        was_capped,
        ..
    } = f.prepare_summary(None, None).unwrap();
    assert!(was_capped, "31 should be capped");
    assert_eq!(display.len(), 30);
}

#[test]
fn format_group_dispatch_below_min_collapse_no_rollup() {
    let mut f = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
        ],
    );
    let output = f.format_group_dispatch(&group).unwrap().expect_shown().text;
    assert!(
        !output.contains("similar"),
        "count 2 is below min_collapse 3: the raw lines print: {output}"
    );
}

#[test]
fn format_group_dispatch_at_min_collapse_computes_rollup() {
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
    let output = f.format_group_dispatch(&group).unwrap().expect_shown().text;
    assert!(
        output.contains("ipv4"),
        "count 5 takes the rollup path, whose marker names ipv4; the legacy one does not: {output}"
    );
}

#[test]
fn format_group_with_an_empty_rollup_writes_the_marker_for_a_group_without_rollup_entries() {
    let mut f = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
        ],
    );
    let empty_rollup = BTreeMap::new();
    let output = f
        .format_group(&group, &f.masked_rollup(empty_rollup.clone()))
        .unwrap()
        .text;
    assert!(
        output.contains("similar"),
        "an empty rollup takes format_marker_for_a_group_without_rollup_entries: {output}"
    );
}

#[test]
fn format_group_nonempty_rollup_uses_compact() {
    let mut f = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
        ],
    );
    let rollup = f.rollup_computer.compute(&group);
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert!(
        output.contains("ipv4"),
        "a non-empty rollup takes the compact marker path, which names ipv4: {output}"
    );
}

#[test]
fn format_group_rollup_path_vs_legacy_path_output_differs() {
    let mut f1 = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
            vec![Token::IPv4("10.0.0.4".into())],
        ],
    );
    let rollup = f1.rollup_computer.compute(&group);
    assert!(
        !rollup.is_empty(),
        "rollup should be non-empty for varied IPs"
    );
    let output_with_rollup = f1
        .format_group(&group, &f1.masked_rollup(rollup.clone()))
        .unwrap()
        .text;

    let mut f2 = make_folder();
    let empty_rollup = BTreeMap::new();
    let output_legacy = f2
        .format_group(&group, &f2.masked_rollup(empty_rollup.clone()))
        .unwrap()
        .text;

    assert_ne!(
        output_with_rollup, output_legacy,
        "the rollup marker names types; the legacy one says similar and varying"
    );
}

#[test]
fn format_group_collapsed_marker_exact_count_rollup() {
    let mut f = make_folder();
    let group = make_group(
        "error <IP>",
        vec![
            vec![Token::IPv4("10.0.0.1".into())],
            vec![Token::IPv4("10.0.0.2".into())],
            vec![Token::IPv4("10.0.0.3".into())],
            vec![Token::IPv4("10.0.0.4".into())],
            vec![Token::IPv4("10.0.0.5".into())],
            vec![Token::IPv4("10.0.0.6".into())],
        ],
    );
    let rollup = f.rollup_computer.compute(&group);
    let output = f
        .format_group(&group, &f.masked_rollup(rollup.clone()))
        .unwrap()
        .text;
    assert!(
        output.contains("+4 similar"),
        "6 lines with rollup: marker should say +4 similar (6-2=4), got: {output}"
    );
    assert_eq!(f.stats.lines_saved, 3, "6 lines collapsed: saved = 6-3 = 3");
}

#[test]
fn variation_types_different_ips() {
    let f = make_folder();
    let first = vec![Token::IPv4("10.0.0.1".to_string())];
    let last = vec![Token::IPv4("10.0.0.2".to_string())];
    assert_eq!(
        f.summarize_variation_types(("", &first), ("", &last)),
        vec!["IP"]
    );
}

#[test]
fn variation_types_same_tokens_no_variation() {
    let f = make_folder();
    let tokens = vec![Token::IPv4("10.0.0.1".to_string())];
    assert!(
        f.summarize_variation_types(("", &tokens), ("", &tokens))
            .is_empty(),
        "Same tokens should produce no variation"
    );
}

#[test]
fn variation_types_multiple_types_sorted() {
    let f = make_folder();
    let first = vec![
        Token::IPv4("10.0.0.1".to_string()),
        Token::Uuid("aaa".to_string()),
    ];
    let last = vec![
        Token::IPv4("10.0.0.2".to_string()),
        Token::Uuid("bbb".to_string()),
    ];
    assert_eq!(
        f.summarize_variation_types(("", &first), ("", &last)),
        vec!["IP", "UUID"]
    );
}

#[test]
fn variation_types_ignore_payloads_of_presence_only_kinds() {
    let f = make_folder();
    let first = vec![Token::StructuredMessage {
        component: "api".to_string(),
        level: "error".to_string(),
    }];
    let last = vec![Token::StructuredMessage {
        component: "worker".to_string(),
        level: "warn".to_string(),
    }];
    assert!(
        f.summarize_variation_types(("", &first), ("", &last))
            .is_empty(),
        "presence-only kinds must not vary by payload"
    );
}

#[test]
fn varying_request_methods_keep_routes_out_of_the_varies_rollup() {
    let lines: Vec<String> = [
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "GET",
    ]
    .iter()
    .map(|method| format!(
        r#"10.20.30.40 - client [16/Sep/2026:11:20:30 +0000] "{method} /api/items/42 HTTP/1.1" 200 2048 "-" "invented-client/2.0""#
    ))
    .collect();
    assert_eq!(
        fold_with(json_config(), &lines).len(),
        7,
        "each method founds a group as it arrives (lessence-c1p4)"
    );
    let out = render_json(&lines);
    assert_eq!(
        out.len(),
        1,
        "seven methods, past MAX_EVENT_WORDS, fold: {out:?}"
    );
    let record = &out[0];
    let template = record["normalized"].as_str().unwrap();
    assert!(
        template.contains(r#""<VARIES> /api/items/<N> HTTP/<DECIMAL>""#),
        "{template}"
    );
    let varies = &record["variation"]["VARIES"];
    assert_eq!(varies["distinct_count"], 7, "{varies}");
    let samples: Vec<&str> = varies["samples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    assert_eq!(samples[0], "GET", "{varies}");
    assert_eq!(varies["sample_counts"][0], 2, "{varies}");
    assert!(
        samples.iter().all(|s| !s.contains('/')),
        "the route stays out of the rollup: {varies}"
    );
}

#[test]
fn hid_suffix_variations_keep_the_pci_address_out_of_the_varies_rollup() {
    let lines: Vec<String> = [0, 1, 0]
        .iter()
        .map(|slot| format!(
            "Sep 16 10:20:30 testhost kernel: hid-generic 0003:1001:AA10.0001: input,hidraw{slot}: USB HID v2.10 Keyboard [Invented Hardware Remote Input Controller Device] on usb-0000:2a:00.3-4.2/input{slot}"
        ))
        .collect();
    let groups = fold(&lines);
    assert_eq!(groups.len(), 1);
    let template = &groups[0].template;
    assert!(template.contains("usb-0000:2a:00.3"), "{template}");
    let samples = &groups[0].rollup[VARIES].samples;
    assert!(samples.iter().any(|s| s.contains("input0")), "{samples:?}");
    assert!(samples.iter().any(|s| s.contains("input1")), "{samples:?}");
    assert!(
        samples.iter().all(|s| !s.contains("0000:2a:00.3")),
        "{samples:?}"
    );
}

#[test]
fn cpu_quantity_rollup_keeps_values_separate_from_time() {
    let lines: Vec<String> = ["750m", "1250m", "750m"]
        .iter()
        .map(|cpu| {
            format!(r#"{{"cpu":"{cpu}","timeout":"20m","message":"resource configuration"}}"#)
        })
        .collect();
    let shown = fold(&lines);
    let mut f = make_folder();
    for line in &lines {
        f.process_line(line).unwrap();
    }
    assert_eq!(shown.len(), 1);
    assert!(shown[0].template.contains("<CPU_QUANTITY>"));
    let rollup = &shown[0].rollup;
    assert_eq!(rollup["CPU_QUANTITY"].samples, ["750m", "1250m"]);
    assert_eq!(rollup["CPU_QUANTITY"].counts.as_deref(), Some(&[2, 1][..]));
    assert_eq!(rollup["CPU_QUANTITY"].distinct_count, 2);
    assert_eq!(f.stats.cpu_quantities, 3);
    assert_eq!(f.stats.durations, 3);
    f.finish().unwrap();
    let briefing = f.build_briefing();
    assert!(
        briefing
            .tokens
            .iter()
            .any(|t| t.class == "cpu_quantities" && t.occurrences == 3)
    );
}

#[test]
fn uncomputed_variation_groups_make_omitted_values_unknown() {
    let mut f = make_folder_json();
    f.process_line("alpha event").unwrap();
    f.process_line("bravo event").unwrap();
    f.finish().unwrap();
    let v = summary_json(&f);
    let c = &v["completeness"];
    assert_eq!(c["variation_values"]["uncomputed_groups"], 2, "{c}");
    assert_eq!(
        c["variation_values"]["omitted_values"]["kind"], "unknown",
        "{c}"
    );
    assert_eq!(c["variation_values"]["complete"], false, "{c}");
    assert_eq!(c["groups"]["complete"], true, "{c}");
    assert_eq!(c["input"]["complete"], true, "{c}");
    assert_eq!(c["complete"], false, "{c}");
}

#[test]
fn a_sampled_but_uncapped_entry_is_counted_once_with_its_exact_omission() {
    let mut f = make_folder_json();
    let stem = "svc node ready check pass level info region east state from";
    for i in 1..=8 {
        f.process_line(&format!("{stem} 10.0.0.{i}")).unwrap();
    }
    let other = "job queue drain step retry limit reached worker slot";
    for w in ["a1", "a2", "a1"] {
        f.process_line(&format!("{other} {w}")).unwrap();
    }
    let out = f.finish().unwrap();
    assert_eq!(out.len(), 2, "{out:?}");
    let v = summary_json(&f);
    let c = &v["completeness"]["variation_values"];
    assert_eq!(c["capped_entries"], 0, "{c}");
    assert_eq!(c["sampled_entries"], 1, "{c}");
    assert_eq!(c["omitted_values"]["kind"], "exact", "{c}");
    assert_eq!(c["omitted_values"]["value"], 1, "{c}");
    assert_eq!(c["complete"], false, "{c}");
    assert_eq!(v["completeness"]["groups"]["complete"], true, "{v}");
    assert_eq!(v["completeness"]["complete"], false, "{v}");
}

#[test]
fn a_capped_entry_makes_omitted_values_a_lower_bound() {
    let mut f = make_folder_json();
    for i in 0..=ROLLUP_DISTINCT_CAP {
        f.process_line(&format!("request accepted in {}ms", 100 + i))
            .unwrap();
    }
    let out = f.finish().unwrap();
    assert_eq!(out.len(), 1, "{out:?}");
    let v = summary_json(&f);
    let c = &v["completeness"]["variation_values"];
    assert_eq!(c["capped_entries"], 1, "{c}");
    assert_eq!(c["sampled_entries"], 1, "{c}");
    assert_eq!(c["omitted_values"]["kind"], "lower_bound", "{c}");
    assert_eq!(c["complete"], false, "{c}");
}

#[test]
fn an_unsampled_variation_entry_keeps_the_sampled_count_zero() {
    let mut f = make_folder_json();
    for word in [
        "first", "second", "third", "fourth", "fifth", "sixth", "seventh", "first",
    ] {
        f.process_line(&format!(
            "job queue drain step retry limit reached worker slot {word}"
        ))
        .unwrap();
    }
    assert_eq!(f.finish().unwrap().len(), 1);
    let summary = summary_json(&f);
    let variation = &summary["completeness"]["variation_values"];
    assert_eq!(variation["sampled_entries"], 0, "{summary}");
    assert_eq!(variation["omitted_values"]["value"], 0, "{summary}");
    assert_eq!(variation["complete"], true, "{summary}");
}

#[test]
fn the_compact_marker_ellipsis_means_more_values_than_shown() {
    let entry = |distinct: usize, samples: &[&str]| VariationEntry {
        distinct_count: distinct,
        samples: samples.iter().map(ToString::to_string).collect(),
        capped: false,
        counts: Some(vec![1; samples.len()]),
        slots: None,
    };
    let mut more = BTreeMap::new();
    more.insert(VARIES, entry(3, &["a", "b"]));
    assert!(render_compact_marker(10, &more, None, None, 3).contains('…'));
    let mut all = BTreeMap::new();
    all.insert(VARIES, entry(2, &["a", "b"]));
    assert!(!render_compact_marker(10, &all, None, None, 3).contains('…'));
}

#[test]
fn mac_occurrences_and_distinct_values_are_separate_counts() {
    let mut f = make_folder();
    for value in [
        "aa:bb:cc:dd:ee:01",
        "aa:bb:cc:dd:ee:02",
        "aa:bb:cc:dd:ee:01",
    ] {
        f.count_pattern_types(&[Token::Mac(value.into())]);
    }
    assert_eq!(f.stats.macs, 3);
    assert_eq!(
        f.stats.cardinality_for(StatsBucket::Macs),
        crate::briefing::Distinct::Exact(2)
    );
    assert_eq!(
        f.stats.cardinality_for(StatsBucket::Emails),
        crate::briefing::Distinct::Exact(0)
    );
}

#[test]
fn json_variation_samples_are_complete_only_when_exact_and_all_present() {
    for (distinct_count, capped, complete) in
        [(1, false, true), (2, false, false), (1, true, false)]
    {
        let entry = VariationEntry {
            distinct_count,
            samples: vec!["alpha".into()],
            capped,
            counts: None,
            slots: None,
        };
        assert_eq!(JsonVariationEntry::from(&entry).samples_complete, complete);
    }
}

#[test]
fn zero_numeric_tokens_hash_their_canonical_zero_digit() {
    let mut decimal = FNV_OFFSET;
    fnv1a_fold_decimal(&mut decimal, 0);
    let mut text = FNV_OFFSET;
    fnv1a_fold(&mut text, b"0");
    assert_eq!(decimal, text);
    assert_ne!(decimal, FNV_OFFSET);
}

#[test]
fn each_slot_of_a_multi_slot_marker_is_listed_once_and_comma_separated() {
    let entry = |s: &str| VariationEntry {
        distinct_count: 1,
        samples: vec![s.to_string()],
        capped: false,
        counts: Some(vec![2]),
        slots: None,
    };
    let mut rollup = BTreeMap::new();
    rollup.insert(
        VARIES,
        VariationEntry {
            distinct_count: 2,
            samples: vec!["a".into(), "b".into()],
            capped: false,
            counts: Some(vec![2, 2]),
            slots: Some(vec![entry("a"), entry("b")]),
        },
    );
    assert_eq!(
        render_compact_marker(10, &rollup, None, None, 3),
        "[+10 similar | varies×1 {a×2}, varies×1 {b×2}]"
    );
}

#[test]
fn a_count_only_type_at_its_cap_is_capped_only_by_a_new_value() {
    let rc = RollupComputer::with_defaults();
    let stamps = |n: usize| -> Vec<Vec<Token>> {
        (0..n)
            .map(|i| vec![Token::Timestamp(format!("ts-{i:04}"))])
            .collect()
    };
    let mut lines = stamps(ROLLUP_DISTINCT_CAP);
    lines.push(vec![Token::Timestamp("ts-0000".into())]);
    let entry = rc.compute(&make_group("<TIMESTAMP> beat", lines))["TIMESTAMP"].clone();
    assert_eq!(entry.distinct_count, ROLLUP_DISTINCT_CAP);
    assert!(!entry.capped, "a repeat at the cap needs no room");
    let entry = rc.compute(&make_group(
        "<TIMESTAMP> beat",
        stamps(ROLLUP_DISTINCT_CAP + 1),
    ))["TIMESTAMP"]
        .clone();
    assert_eq!(entry.distinct_count, ROLLUP_DISTINCT_CAP);
    assert!(entry.capped, "a new value past the cap does");
}

#[test]
fn outer_quotes_do_not_create_distinct_port_values() {
    use crate::patterns::key_value::KeyValueDetector;

    let rows = ["port=80", r#"msg="up port=80""#, r#"msg="up port=81""#]
        .map(|line| KeyValueDetector::detect_and_replace(line).1);
    for (row, want) in rows.iter().zip(["port=80", "port=80", "port=81"]) {
        assert_eq!(token_value_string(&row[0]), want);
    }
    let group = make_group("port=<KEY_VALUE>", rows.into());
    let rollup = RollupComputer::with_defaults().compute(&group);
    assert_eq!(rollup["KEY_VALUE"].distinct_count, 2);
}

#[test]
fn key_value_pairs_with_one_key_and_type_but_different_values_count_as_different_values() {
    let pair = |value: &str| Token::KeyValuePair {
        key: "used".into(),
        value: value.into(),
        value_type: crate::patterns::ValueType::Percentage,
    };
    assert_ne!(
        hash_token_value(&pair("12%")),
        hash_token_value(&pair("19%"))
    );
    assert_eq!(
        hash_token_value(&pair("12%")),
        hash_token_value(&pair("12%"))
    );
    assert_eq!(token_value_string(&pair("12%")), "used=12%");
}
