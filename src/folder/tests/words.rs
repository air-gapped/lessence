//! Event words: when two lines say other words they are other events.

use super::*;

#[test]
fn a_slot_of_two_words_splits_into_one_group_per_word() {
    let lines = [
        "2025-06-26T00:45:25+00:00 UXG Max mcad[1886]: ace_reporter.reporter_fail(): Unreachable (http://unifi:8080/inform)",
        "2025-06-26T00:45:26+00:00 UXG Max mcad[1886]: ace_reporter.reporter_fail(): Unreachable (http://unifi:8080/inform)",
        "2025-06-26T00:45:27+00:00 UXG Max mcad[1886]: ace_reporter.reporter_fail(): Timeout (http://unifi:8080/inform)",
        "2025-06-26T00:45:28+00:00 UXG Max mcad[1886]: ace_reporter.reporter_fail(): Unreachable (http://unifi:8080/inform)",
    ];
    let groups = fold(&lines);
    assert_eq!(
        groups.len(),
        2,
        "a line one word from a founder founds its own group"
    );
    assert_eq!(
        groups[0].template,
        "<TIMESTAMP> UXG Max mcad[<PID>]: ace_reporter.reporter_fail(): Unreachable (<PATH>)"
    );
    assert_eq!(groups[0].count, 3);
    assert_eq!(groups[0].line_nos, [1, 2, 4]);
    assert_eq!(
        groups[1].template,
        "<TIMESTAMP> UXG Max mcad[<PID>]: ace_reporter.reporter_fail(): Timeout (<PATH>)"
    );
    assert_eq!(groups[1].count, 1, "the rare word keeps its own line");
    assert_eq!(
        records_with(test_view::test_config(), &lines).len(),
        2,
        "two words in a slot, under MAX_EVENT_WORDS, stay two events at the finish"
    );
}

#[test]
fn a_slot_of_more_words_than_the_cutoff_folds_at_the_finish() {
    assert_eq!(SEVEN_NAMES.len(), MAX_EVENT_WORDS + 1);
    let mut names = SEVEN_NAMES.to_vec();
    names.push("marlo");
    let records = render_json(&login_lines(&names));
    assert_eq!(
        records.len(),
        1,
        "seven different names are values of one event: {records:?}"
    );
    let record = &records[0];
    assert_eq!(record["count"], 8);
    assert_eq!(
        record["normalized"],
        "login refused for user <VARIES> on console tty"
    );
    assert_eq!(
        record["variation"]["VARIES"]["distinct_count"], 7,
        "{record}"
    );
}

#[test]
fn a_slot_of_the_cutoff_words_keeps_one_group_per_word() {
    let mut names = SEVEN_NAMES[..MAX_EVENT_WORDS].to_vec();
    names.push("marlo");
    let records = render_json(&login_lines(&names));
    assert_eq!(records.len(), MAX_EVENT_WORDS, "{records:?}");
    let counts: Vec<u64> = records
        .iter()
        .map(|r| r["count"].as_u64().unwrap())
        .collect();
    assert_eq!(counts.iter().sum::<u64>(), 7);
    assert!(
        counts.contains(&2),
        "marlo's two lines stay together: {counts:?}"
    );
    assert!(
        records
            .iter()
            .all(|r| !r["normalized"].as_str().unwrap().contains(VARIES_MARK)),
        "{records:?}"
    );
}

#[test]
fn a_folded_word_family_does_not_depend_on_the_order_of_its_lines() {
    let mut names = SEVEN_NAMES.to_vec();
    names.push("marlo");
    let forward = render_json(&login_lines(&names));
    names.reverse();
    let backward = render_json(&login_lines(&names));
    assert_eq!(forward.len(), 1);
    assert_eq!(backward.len(), 1);
    assert_eq!(forward[0]["normalized"], backward[0]["normalized"]);
    assert_eq!(forward[0]["count"], backward[0]["count"]);
    assert_eq!(
        forward[0]["variation"]["VARIES"]["distinct_count"],
        backward[0]["variation"]["VARIES"]["distinct_count"]
    );
}

const LONG_NAME: &str = "thessalonianbartholomewfitzwilliamson";

#[test]
fn a_later_host_keeps_the_first_members_place_among_events() {
    let mut names = vec![LONG_NAME, "alexanderwilliam"];
    names.extend(SEVEN_NAMES);
    let mut lines = login_lines(&names);
    lines.insert(1, "disconnected from server".into());
    let groups = test_view::fold_to_the_end(&lines);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].founder, lines[0]);
    assert_eq!(groups[0].line_nos, [1, 3, 4, 5, 6, 7, 8, 9, 10]);
    assert_eq!(groups[1].line_nos, [2]);
}

fn assert_short_names_fold(at: usize, outliers: &[&str]) {
    let mut names = SEVEN_NAMES.to_vec();
    names.push("oriane");
    names.splice(at..at, outliers.iter().copied());
    let records = render_json(&login_lines(&names));
    assert_eq!(records.len(), 1 + outliers.len(), "outliers at {at}");
    for line in login_lines(outliers) {
        assert!(
            records
                .iter()
                .any(|r| r["normalized"] == line && r["count"] == 1)
        );
    }
    assert!(records.iter().any(|r| {
        r["normalized"] == "login refused for user <VARIES> on console tty" && r["count"] == 8
    }));
}

#[test]
fn word_family_with_an_outlier_first_middle_or_last() {
    for at in [8, 4, 0] {
        assert_short_names_fold(at, &[LONG_NAME]);
    }
}

#[test]
fn word_family_with_two_outliers_first() {
    assert_short_names_fold(0, &[LONG_NAME, "constantinopolitanalexandertheophilus"]);
}

#[test]
fn a_word_family_folds_only_founders_one_word_apart_at_the_same_word() {
    let mut lines = login_lines(&SEVEN_NAMES);
    lines.push("login refused for user marlo on serial tty".to_string());
    let records = render_json(&lines);
    assert_eq!(
        records.len(),
        2,
        "the serial line is two words from every other founder but marlo's: {records:?}"
    );
}

#[test]
fn repeated_option_names_survive_arguments_of_different_lengths() {
    let first = r#"{"msg":"depot --mode alpha extra --mode beta","note":"steady"}"#;
    let mut template = first.to_string();
    for member in [
        r#"{"msg":"depot --mode alpha --mode gamma","note":"steady"}"#,
        r#"{"msg":"depot --mode alpha extra --mode delta","note":"steady"}"#,
    ] {
        template = marked(&template, member);
        assert_eq!(template.matches("--mode").count(), 2, "{template}");
        assert!(template.ends_with(r#"","note":"steady"}"#), "{template}");
    }
}

#[test]
fn a_placeholder_against_a_plain_word_is_another_message() {
    let groups = fold(&[
        "[    5.450000] creating proc entry for 10.0.0.1",
        "[    5.450000] creating proc entry for board",
        "[    5.460000] creating proc entry for IsDefault",
    ]);
    assert_eq!(
        groups.len(),
        3,
        "a plain word against the founder's placeholder, or against another word, splits"
    );
    assert_eq!(
        groups[0].template,
        "<TIMESTAMP> creating proc entry for <IP>"
    );
    assert_eq!(
        groups[1].template,
        "<TIMESTAMP> creating proc entry for board"
    );
}

#[test]
fn a_shared_field_name_stays_in_front_of_varies() {
    let lines: Vec<String> = [
        "Connecting",
        "Connected",
        "Connected",
        "Closing",
        "Closed",
        "Opening",
        "Opened",
        "Waiting",
    ]
    .iter()
    .map(|word| format!(
        "time=2026-08-26T12:46:24.203681666Z level=info msg={word} subsys=hubble-relay address=10.59.151.22:4244 tls=true peer=lupah/ik"
    ))
    .collect();
    let groups = fold_to_the_end(&lines);
    assert_eq!(groups.len(), 1, "seven words, past MAX_EVENT_WORDS, fold");
    assert!(
        groups[0].template.contains(" msg=<VARIES> subsys="),
        "the shared key msg= stays in front of the slot: {}",
        groups[0].template
    );
    let r = &groups[0].rollup;
    assert_eq!(r[VARIES].distinct_count, 7);
    assert_eq!(
        r[VARIES].counts.as_ref().map(|c| c[0]),
        Some(2),
        "Connected leads with its count"
    );

    let lines: Vec<String> = ["icip", "gifob", "ugiz", "tavel", "morun", "kesal", "rubin"]
        .iter()
        .map(|host| format!(
            r#"{{"level":"info","ts":1787965945.3273559,"logger":"controllers.ClusterPolicy","msg":"GPU workload configuration","NodeName":"{host}","GpuWorkloadConfig":"container"}}"#
        ))
        .collect();
    let groups = fold_to_the_end(&lines);
    assert_eq!(
        groups.len(),
        1,
        "one differing field in a spaceless record folds: seven names, past MAX_EVENT_WORDS"
    );
    assert!(
        groups[0].template.contains(r#""NodeName":<VARIES>,"#),
        "{}",
        groups[0].template
    );
}

#[test]
fn a_member_with_fewer_words_marks_the_words_it_lacks() {
    assert_eq!(
        spans_of("alpha beta gamma delta", "alpha gamma delta"),
        vec![(6, 4)],
        "the word the member lacks becomes a slot"
    );
    assert_eq!(
        spans_of("alpha beta gamma", "alpha zeta gamma extra"),
        vec![(6, 4), (16, 0)],
        "a word only the member has opens a slot of its own after the last unit"
    );
    let groups = fold(&[
        "2026-08-29T01:12:10Z INF | request served 8 |",
        "2026-08-29T01:12:11Z INF | request served |",
        "2026-08-29T01:12:12Z INF | request served |",
    ]);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].template,
        "<TIMESTAMP> INF | request served <VARIES> |"
    );
    let r = &groups[0].rollup;
    assert_eq!(
        r[VARIES].samples,
        vec!["∅", "8"],
        "the members without the word count as absent"
    );
    assert_eq!(r[VARIES].counts, Some(vec![2, 1]));
}

#[test]
fn a_member_with_two_words_where_the_others_have_one_founds_its_own_group() {
    let groups = fold(&[
        "sync worker finished copying layer img.v1 into the local cache store ok",
        "sync worker finished copying layer img.v2 into the local cache store ok",
        "sync worker finished copying layer img.v3 img.v4 into the local cache store ok",
    ]);
    assert_eq!(groups.len(), 2, "one slot may not hold two words");
    assert_eq!(groups[0].count, 2);
    assert_eq!(groups[1].count, 1);
    assert_eq!(groups[0].rollup[VARIES].samples, vec!["img.v1", "img.v2"]);
}

#[test]
fn two_sentence_words_apart_is_another_event() {
    assert_eq!(
        plain_word_diffs(
            "1:S 28 Aug <NUMBER> <TIMESTAMP> * Synchronization with replica <FQDN>:<PORT> succeeded",
            "1:S 28 Aug <NUMBER> <TIMESTAMP> * Connection with replica <FQDN>:<PORT> lost."
        ),
        Some(2),
        "two differing sentence words make another sentence"
    );
    assert_eq!(
        plain_word_diffs("user alice from <IP>", "user bob from <IP>"),
        Some(1),
        "one differing word, a name included, is one word apart: the count across the log decides"
    );
    assert_eq!(
        plain_word_diffs(
            "Fork CoW for RDB: current <SIZE>",
            "Fork CoW for AOF rewrite: current <SIZE>"
        ),
        Some(3)
    );
    assert_eq!(
        plain_word_diffs(
            r#"Failed to watch *v1.Node: nodes is forbidden: cannot list resource "nodes""#,
            r#"Failed to watch *v1.Pod: pods is forbidden: cannot list resource "pods""#
        ),
        Some(2),
        "a quoted or keyed plain word is a word like any other (lessence-c1p4); typed names, numbers and placeholders are values"
    );
    assert_eq!(
        plain_word_diffs(
            r#"{"controller": "triggerauthentication", "controllerKind": "TriggerAuthentication"}"#,
            r#"{"controller": "scaledjob", "controllerKind": "ScaledJob"}"#
        ),
        Some(2),
        "a JSON value that is a plain word is a word (lessence-c1p4)"
    );
    assert_eq!(
        plain_word_diffs("GPS mode 3 -> 2", "GPS mode 2 -> 3"),
        Some(0)
    );
    assert_eq!(
        plain_word_diffs(
            "<TIMESTAMP> # +wane peer <FQDN>",
            "<TIMESTAMP> * +renew peer <FQDN>"
        ),
        Some(2),
        "two different marks are two words apart, like two different words"
    );
    assert_eq!(
        plain_word_diffs(
            "<TIMESTAMP> # +wane peer <FQDN>",
            "<TIMESTAMP> # +renew peer <FQDN>"
        ),
        Some(1),
        "the same mark on both sides is no difference"
    );
    assert_eq!(
        plain_word_diffs("slot * held by <NUMBER>", "slot <NUMBER> held by <NUMBER>"),
        Some(0),
        "a mark against a value is a value, not a second mark"
    );
    assert_eq!(
        plain_word_diffs("x k8s:app=virt-handler y", "x k8s:app=traefik y"),
        Some(1),
        "a keyed plain word is a word (lessence-c1p4)"
    );
    assert_eq!(
        plain_word_diffs(
            r#"{"msg":"finished scheduled compaction"}"#,
            r#"{"msg":"storing new hash"}"#
        ),
        Some(3),
        "a JSON sentence's words are sentence words: the key goes, the words stay"
    );

    let groups = fold(&[
        "1:S 28 Aug 2026 01:22:07.429 * Synchronization with replica redis-node-1.svc.cluster.local:6379 succeeded",
        "1:S 28 Aug 2026 01:24:07.931 * Connection with replica redis-node-1.svc.cluster.local:6379 lost.",
        "1:S 28 Aug 2026 01:26:07.931 * Connection with replica redis-node-0.svc.cluster.local:6379 lost.",
    ]);
    assert_eq!(groups.len(), 2, "success and loss are two events");
}

#[test]
fn request_route_survives_repeated_method_and_version_variation() {
    let mut template = r#"request="GET /health HTTP/1" done"#.to_string();
    for member in [
        r#"request="POST /health HTTP/2" done"#,
        r#"request="PUT /health HTTP/3" done"#,
        r#"request="GET /health HTTP/1" done"#,
    ] {
        template = marked(&template, member);
        assert_eq!(template, r#"request="<VARIES> /health HTTP/<VARIES>" done"#);
    }
    assert_eq!(unit_spans(r#"controller="crt configmap" done"#).len(), 2);
    for suffix in ["HTTP/1", "HTTP/", "HTTP/\""] {
        let first = format!("\"GET /health {suffix}");
        let next = format!("\"POST /health {suffix}");
        let mut template = first.clone();
        for (at, len) in spans_of(&first, &next).into_iter().rev() {
            template.replace_range(at..at + len, VARIES_MARK);
        }
        assert_eq!(
            template,
            format!("\"<VARIES> /health {suffix}"),
            "a request cut before its closing quote or version still anchors"
        );
        assert!(unit_spans(&template).iter().all(|&(_, len)| len > 0));
    }
}

#[test]
fn request_atoms_preserve_nested_pci_addresses_and_status_markers() {
    let first = r#""GET /devices/<N> 0000:2a:00.3 <STATUS_2XX> HTTP/1""#;
    let next = r#""POST /devices/<N> 0000:2a:00.3 <STATUS_2XX> HTTP/2""#;
    let mut template = first.to_string();
    for (at, len) in spans_of(first, next).into_iter().rev() {
        template.replace_range(at..at + len, VARIES_MARK);
    }
    assert_eq!(
        template,
        r#""<VARIES> /devices/<N> 0000:2a:00.3 <STATUS_2XX> HTTP/<VARIES>""#
    );
}

#[test]
fn pci_template_atoms_do_not_treat_different_address_lists_as_equal() {
    let (first, next) = ("usb-0000:2a:00.3/input0", "usb-0000:2a:00.4/input0");
    let mut template = first.to_string();
    for (at, len) in spans_of(first, next).into_iter().rev() {
        template.replace_range(at..at + len, VARIES_MARK);
    }
    assert_eq!(template.matches("0000:2a:00.3").count(), 0, "{template}");
    let (longer, shorter) = ("left-0000:2a:00.3/right-0000:2a:00.3", "left-0000:2a:00.3");
    assert_eq!(template_edits(longer, shorter), None);
    assert_eq!(template_edits(shorter, longer), None);
}

#[test]
fn founders_that_differ_in_words_never_converge_on_one_template() {
    let stem = "svc node ready check pass level info region east";
    let lines: Vec<String> = [
        "alpha state one",
        "beta state two",
        "gamma state one",
        "delta state two",
        "alpha state three",
        "beta state four",
    ]
    .iter()
    .map(|tail| format!("{stem} {tail}"))
    .collect();
    assert_eq!(
        fold_with(json_config(), &lines).len(),
        6,
        "every line says other words, so each is its own message"
    );
    let out = render_json(&lines);
    assert_eq!(out.len(), 6, "{out:?}");
    for record in &out {
        assert_eq!(record["count"], 1);
        assert!(!record["normalized"].as_str().unwrap().contains(VARIES_MARK));
    }
}

#[test]
fn prose_requests_keep_methods_routes_and_full_url_facts() {
    let mut lines = Vec::new();
    for host in ["10.4.5.6:8008", "10.4.5.7:8008", "worker.example:8080"] {
        for (method, route) in [
            ("GET", "settings"),
            ("POST", "settings"),
            ("GET", "promote"),
            ("POST", "promote"),
        ] {
            lines.push(format!(r#"{{"level":"debug","msg":"making {method} http request: http://{host}/{route}","component":"controller","time":"2026-09-16T06:01:00Z"}}"#));
        }
    }
    let groups = fold(&lines);
    assert_eq!(groups.len(), 4);
    for group in &groups {
        assert_eq!(group.count, 3);
        assert!(!group.template.contains("<VARIES>"), "{}", group.template);
        assert!(group.template.contains("http://<HOST>/"));
        assert_eq!(group.rollup["PATH"].samples.len(), 3);
    }
}

#[test]
fn a_literal_marker_singleton_is_not_duplicated_when_another_source_converges() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(1),
        min_collapse: 5,
        ..Config::default()
    });
    let stem = "svc node ready check pass level info region east";
    let literal = format!("{stem} <VARIES> state <VARIES>");
    f.process_line_at(&literal, Some(SourceId(1)), 5).unwrap();
    f.process_line_at(&format!("{stem} alpha state one"), Some(SourceId(2)), 1)
        .unwrap();
    f.process_line_at(&format!("{stem} gamma state one"), Some(SourceId(2)), 2)
        .unwrap();
    f.process_line_at(&format!("{stem} alpha state three"), Some(SourceId(2)), 3)
        .unwrap();
    let out = f.finish().unwrap();
    assert_eq!(
        out.iter()
            .flat_map(|s| s.lines())
            .filter(|line| *line == literal)
            .count(),
        1
    );
}

#[test]
fn an_option_shaped_suffix_after_pci_still_marks_its_changed_value() {
    let template = "dev 0000:21:00.0--x=1 up";
    let mut rendered = template.to_string();
    let edits = spans_of(template, "dev 0000:21:00.0--x=2 up");
    assert!(!edits.is_empty());
    for (at, len) in edits.into_iter().rev() {
        rendered.replace_range(at..at + len, VARIES_MARK);
    }
    assert_eq!(rendered, "dev 0000:21:00.0--x=<VARIES> up");
}

#[test]
fn first_difference_may_vary_reads_the_first_differing_word() {
    assert!(first_difference_may_vary(
        r#"T    P attach <VARIES> pod \"a\" ok"#,
        r#"T P attach \"x\" pod \"b\" ok"#
    ));
    assert!(first_difference_may_vary(
        r#"T attach "a b" ok"#,
        r#"T attach "a c" ok"#
    ));
    assert!(first_difference_may_vary(
        r#"msg "x y z" ok"#,
        r#"msg "x q z" ok"#
    ));
    assert!(!first_difference_may_vary(
        "T attach <VARIES> ok",
        "T detach <VARIES> ok"
    ));
    assert!(!first_difference_may_vary(r#"a "b" c"#, r#"a "b" d"#));
    assert!(first_difference_may_vary("a b", "a b c"));
}

#[test]
fn a_varying_value_keeps_the_comma_and_the_next_key_after_an_escaped_url() {
    let groups = fold_to_the_end(&[
        r#"{"error":"Get \"https://h.example/a\": dial","level":"error","logger":"Unhandled","msg":"Failed to watch","reflector":"cache/reflector.go:290","stage":"list","kind":"Secret","shard":"east","team":"core","zone":"b","pass":"first","mode":"watch"}"#,
        r#"{"error":"Get \"https://h.example/a\": dial","level":"error","logger":"kq.Unhandled","msg":"Failed to watch","reflector":"cache/reflector.go:290","stage":"list","kind":"Secret","shard":"east","team":"core","zone":"b","pass":"first","mode":"watch"}"#,
        r#"{"error":"Get \"https://h.example/a\": dial","level":"error","logger":"kq.Watcher","msg":"Failed to watch","reflector":"cache/reflector.go:290","stage":"list","kind":"Secret","shard":"east","team":"core","zone":"b","pass":"first","mode":"watch"}"#,
        r#"{"error":"Get \"https://h.example/a\": dial","level":"error","logger":"kq.Informer","msg":"Failed to watch","reflector":"cache/reflector.go:290","stage":"list","kind":"Secret","shard":"east","team":"core","zone":"b","pass":"first","mode":"watch"}"#,
        r#"{"error":"Get \"https://h.example/a\": dial","level":"error","logger":"kq.Lister","msg":"Failed to watch","reflector":"cache/reflector.go:290","stage":"list","kind":"Secret","shard":"east","team":"core","zone":"b","pass":"first","mode":"watch"}"#,
        r#"{"error":"Get \"https://h.example/a\": dial","level":"error","logger":"kq.Cache","msg":"Failed to watch","reflector":"cache/reflector.go:290","stage":"list","kind":"Secret","shard":"east","team":"core","zone":"b","pass":"first","mode":"watch"}"#,
        r#"{"error":"Get \"https://h.example/a\": dial","level":"error","logger":"kq.Syncer","msg":"Failed to watch","reflector":"cache/reflector.go:290","stage":"list","kind":"Secret","shard":"east","team":"core","zone":"b","pass":"first","mode":"watch"}"#,
    ]);
    assert_eq!(groups.len(), 1, "seven loggers, past MAX_EVENT_WORDS, fold");
    assert!(
        groups[0]
            .template
            .contains(r#""logger":<VARIES>,"msg":"Failed to watch""#),
        "{}",
        groups[0].template
    );
}

#[test]
fn a_few_numbers_under_one_key_split_and_many_fold() {
    let few: Vec<String> = [59, 54, 42, 59, 54, 42]
        .iter()
        .zip(3000..)
        .map(|(n, pid)| audit_record(*n, pid))
        .collect();
    let templates: Vec<String> = fold_to_the_end(&few)
        .into_iter()
        .map(|g| g.template)
        .collect();
    assert_eq!(
        templates.len(),
        3,
        "three system calls, three events: {templates:?}"
    );
    for n in [59, 54, 42] {
        assert!(
            templates
                .iter()
                .any(|t| t.contains(&format!(" syscall={n} "))),
            "syscall={n} keeps its own line: {templates:?}"
        );
    }
    let many: Vec<String> = (40..47)
        .zip(4000..)
        .map(|(n, pid)| audit_record(n, pid))
        .collect();
    let templates: Vec<String> = fold_to_the_end(&many)
        .into_iter()
        .map(|g| g.template)
        .collect();
    assert_eq!(
        templates.len(),
        1,
        "seven numbers, past MAX_EVENT_WORDS, fold: {templates:?}"
    );
    assert!(templates[0].contains(" syscall=<VARIES> "), "{templates:?}");
}

#[test]
fn a_guest_that_reads_through_the_slots_but_differs_from_the_host_founder_in_two_words_is_not_covered()
 {
    let group = |founder: &str, template: &str| {
        let mut g = PatternGroup::new(make_line(founder, vec![]), 0);
        g.template = Template::widened(template.to_string());
        g
    };
    let mut f = make_folder();
    f.buffer.push(group(
        r#"job "alpha" ended now 5"#,
        "job <VARIES> done in 5",
    ));
    f.buffer
        .push(group(r#"job "beta" done in 5"#, r#"job "beta" done in 5"#));
    let guest = f.buffer[1].first();
    assert!(f.buffer[0].joins_through_slots(
        guest,
        &mut ArrivingUnits::default(),
        f.config.threshold
    ));
    assert!(!within_plain_word_allowance(guest, f.buffer[0].first()));
    assert_eq!(f.template_covering(0, 1), None);
}
