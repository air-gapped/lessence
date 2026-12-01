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
    let mut f = make_folder();
    for l in lines {
        f.process_line(l).unwrap();
    }
    assert_eq!(
        f.finish().unwrap().len(),
        2,
        "two words in a slot, under MAX_EVENT_WORDS, stay two events at the finish"
    );
}

#[test]
fn a_slot_of_more_words_than_the_cutoff_folds_at_the_finish() {
    assert_eq!(SEVEN_NAMES.len(), MAX_EVENT_WORDS + 1);
    let mut names = SEVEN_NAMES.to_vec();
    names.push("marlo");
    let records = finished_records(&login_lines(&names));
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
    let records = finished_records(&login_lines(&names));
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
    let forward = finished_records(&login_lines(&names));
    names.reverse();
    let backward = finished_records(&login_lines(&names));
    assert_eq!(forward.len(), 1);
    assert_eq!(backward.len(), 1);
    assert_eq!(forward[0]["normalized"], backward[0]["normalized"]);
    assert_eq!(forward[0]["count"], backward[0]["count"]);
    assert_eq!(
        forward[0]["variation"]["VARIES"]["distinct_count"],
        backward[0]["variation"]["VARIES"]["distinct_count"]
    );
}

#[test]
fn a_word_family_folds_only_founders_one_word_apart_at_the_same_word() {
    let mut lines = login_lines(&SEVEN_NAMES);
    lines.push("login refused for user marlo on serial tty".to_string());
    let records = finished_records(&lines);
    assert_eq!(
        records.len(),
        2,
        "the serial line is two words from every other founder but marlo's: {records:?}"
    );
}

#[test]
fn a_word_is_what_an_atom_holds_after_its_punctuation_and_key() {
    assert_eq!(atom_word(r#""cache""#), Some("cache"));
    assert_eq!(
        atom_word(r#"name="cache""#),
        Some("cache"),
        "a keyed word is a word"
    );
    assert_eq!(atom_word(r#"\"alpha\""#), Some("alpha"));
    assert_eq!(atom_word("mpm_prefork:notice"), Some("notice"));
    assert_eq!(atom_word(r#""kind":"Event""#), Some("Event"));
    assert_eq!(atom_word("msg='op=login"), Some("login"));
    assert_eq!(atom_word("**VERDICT:"), Some("VERDICT"));
    assert_eq!(atom_word("there..."), Some("there"));
    assert_eq!(atom_word("cart-sidecar"), Some("cart-sidecar"));
    assert_eq!(
        atom_word(r#""arguments":"5""#),
        None,
        "a quoted number is a value"
    );
    assert_eq!(
        atom_word("syscall=59"),
        None,
        "a number is a word of its line, not of its atom"
    );
    assert_eq!(atom_word("n1"), None, "a digit makes a value");
    assert_eq!(atom_word("ea879e28fb07e6b"), None);
    assert_eq!(atom_word(r#""/var/lib/x""#), None);
    assert_eq!(
        atom_word("<FQDN>"),
        None,
        "a host the detectors recognised is a placeholder"
    );
    assert_eq!(atom_word("/a"), None, "a path segment is a value");
    assert_eq!(atom_word("http://h:8080/x"), None);
    assert_eq!(atom_word("<PATH>"), None, "a placeholder is a value");
    assert_eq!(atom_word("-"), None);
    assert_eq!(atom_word(""), None);
    assert_eq!(atoms("[mpm_prefork:notice]"), ["mpm_prefork:notice"]);
    assert_eq!(
        atoms("<msg>"),
        ["msg"],
        "an angle-bracketed word is no placeholder"
    );
    assert_eq!(atoms("x<IP>:<PORT>,y"), ["x<IP>:<PORT>", "y"]);
    assert_eq!(
        atoms("pod=nginx-<SUFFIX>"),
        ["pod=nginx-<SUFFIX>"],
        "text glued to a placeholder is one value"
    );
    assert_eq!(atom_word("pod=nginx-<SUFFIX>"), None);
    assert_eq!(
        atoms(r#"{"kind":"Event","verb":"get"}"#),
        [r#""kind":"Event""#, r#""verb":"get""#]
    );
}

#[test]
fn lines_that_differ_in_a_word_at_one_atom_say_other_words() {
    let same = |a: &str, b: &str| same_event_words(&make_line(a, vec![]), &make_line(b, vec![]));
    let differ =
        |a: &str, b: &str| event_words_differ(&make_line(a, vec![]), &make_line(b, vec![]));
    assert!(!same(
        r#"failed to start "db" on node "n1""#,
        r#"failed to start "cache" on node "n1""#
    ));
    assert!(
        same(
            r#"failed to start "db" on node "n1""#,
            r#"failed to start "db" on node "n2""#
        ),
        "n1 and n2 are values: they hold a digit"
    );
    assert!(differ("[core:notice] up", "[core:error] up"));
    assert!(differ(
        r#"{"kind":"Event","n":1}"#,
        r#"{"kind":"Audit","n":1}"#
    ));
    assert!(differ("audit op=login ok", "audit op=logout ok"));
    assert!(
        !differ(r#"start "db" now"#, r#"start soon "cache" now"#),
        "lines of other lengths are left to plain_word_diffs, which aligns them"
    );
    assert!(
        !differ("served 8 | done", "served | done"),
        "an inserted value does not set later words against their neighbours"
    );
    assert!(!differ(r#"start "db" now"#, r#"start "db" now"#));
    assert!(!differ(r#"start "db" now"#, "start db now"));
    assert!(!differ(
        r#"{"kind":"Event","n":1}"#,
        r#"{"kind":"Event","n":2}"#
    ));
}

#[test]
fn the_join_and_the_word_families_read_one_word_test() {
    assert_eq!(
        plain_word_diffs(
            "Invalid user caja01 from <IP>",
            "Invalid user db2 from <IP>"
        ),
        Some(0),
        "a token with a digit is a value: it joins as it did before lessence-c1p4"
    );
    assert_eq!(
        plain_word_diffs("Adding group apps v1 now", "Adding group apps v1beta1 now"),
        Some(0)
    );
    assert_eq!(
        plain_word_diffs("Invalid user admin from <IP>", "Invalid user db2 from <IP>"),
        Some(1),
        "a word against a value is a difference"
    );
    let no_values = |_: &str| false;
    assert!(!token_words_differ("lxc0a1b2c:", "bond0:", &no_values));
    assert!(token_words_differ(
        "[core:notice]",
        "[core:error]",
        &no_values
    ));
    assert!(token_words_differ("Unknown[13]", "Unreachable", &no_values));
    assert!(
        !token_words_differ("ns=orchard", "ns=tundra", &|w| w == "orchard"
            || w == "tundra"),
        "a word the line names a value is a value"
    );
    assert_eq!(
        atom_word("org.infinispan.cluster"),
        Some("org.infinispan.cluster")
    );
    assert_eq!(
        atom_word("ace_reporter.reporter_fail():"),
        Some("ace_reporter.reporter_fail"),
        "a qualified name of letter parts is a word"
    );
    assert_eq!(
        atom_word("v1.Node"),
        None,
        "a part with a digit makes a value"
    );
    assert_eq!(atom_word("a..b"), None);
    assert!(
        component_names_differ("nginx-<SUFFIX>", "redis-<SUFFIX>"),
        "component names still split whatever the word test says"
    );
}

#[test]
fn a_word_the_line_shows_as_a_recognised_value_is_a_value() {
    let line = |text: &str, ns: &str| {
        make_line(text, vec![Token::Name(format!("/namespaces/{ns}/limits"))])
    };
    let orchard = line(
        r#"{"uri":"/namespaces/<NAME>/limits","namespace":"orchard"}"#,
        "orchard",
    );
    let tundra = line(
        r#"{"uri":"/namespaces/<NAME>/limits","namespace":"tundra"}"#,
        "tundra",
    );
    assert!(shown_as_a_value(&orchard, "orchard"));
    assert!(!shown_as_a_value(&orchard, "tundra"));
    assert!(!shown_as_a_value(&orchard, "limits/x"));
    let mount = make_line(
        r#"Mount done for volume "cfg-dir" (Source: "host/opt/cfg-dir")"#,
        vec![Token::Path("host/opt/cfg-dir".into())],
    );
    assert!(
        !shown_as_a_value(&mount, "cfg-dir"),
        "a path that ends in the word says nothing about it: the volume stays a word"
    );
    assert!(
        !event_words_differ(&orchard, &tundra),
        "the namespace field holds what the route holds: a value"
    );
    assert!(event_words_differ(
        &make_line(r#"{"namespace":"orchard"}"#, vec![]),
        &make_line(r#"{"namespace":"tundra"}"#, vec![])
    ));
}

#[test]
fn repeated_option_names_survive_arguments_of_different_lengths() {
    let first = r#"{"msg":"depot --mode alpha extra --mode beta","note":"steady"}"#;
    let mut template = first.to_string();
    for member in [
        r#"{"msg":"depot --mode alpha --mode gamma","note":"steady"}"#,
        r#"{"msg":"depot --mode alpha extra --mode delta","note":"steady"}"#,
    ] {
        let edits = template_edits(&template, member).unwrap();
        apply_edits(&mut template, &edits);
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
        let edits = template_edits(&template, member).unwrap();
        apply_edits(&mut template, &edits);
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
    let mut f = make_folder_json();
    let stem = "svc node ready check pass level info region east";
    for tail in [
        "alpha state one",
        "beta state two",
        "gamma state one",
        "delta state two",
        "alpha state three",
        "beta state four",
    ] {
        f.process_line(&format!("{stem} {tail}")).unwrap();
    }
    assert_eq!(
        groups(&f).len(),
        6,
        "every line says other words, so each is its own message"
    );
    let out = f.finish().unwrap();
    assert_eq!(out.len(), 6, "{out:?}");
    for line in &out {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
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
fn long_lines_count_plain_word_diffs_through_the_band() {
    let words: Vec<String> = (0..300).map(|i| format!("w{i}")).collect();
    let line = words.join(" ");
    let with = |extra: &[&str]| {
        let mut w: Vec<&str> = words.iter().map(String::as_str).collect();
        for (n, e) in extra.iter().enumerate() {
            w.insert(150 + n, e);
        }
        w.join(" ")
    };
    assert_eq!(plain_word_diffs(&line, &with(&["zone=k2/west"])), Some(0));
    assert_eq!(plain_word_diffs(&with(&["zone=k2/west"]), &line), Some(0));
    assert_eq!(plain_word_diffs(&line, &with(&["stalled"])), Some(1));
    let values: Vec<String> = (0..=ALIGN_BAND).map(|i| format!("t{i}=v/{i}")).collect();
    let values: Vec<&str> = values.iter().map(String::as_str).collect();
    assert_eq!(
        plain_word_diffs(&line, &with(&values[..ALIGN_BAND])),
        Some(0)
    );
    assert_eq!(plain_word_diffs(&line, &with(&values)), None);
    assert_eq!(plain_word_diffs(&with(&values), &line), None);
}

#[test]
fn a_placeholder_is_an_upper_case_name_in_angle_brackets() {
    assert_eq!(placeholder_len(b"<IP>"), Some(4));
    assert_eq!(
        placeholder_len(b"<K8S_NAME>-x"),
        Some(10),
        "digits and _ inside"
    );
    assert_eq!(
        placeholder_len(b"<>"),
        None,
        "an empty name is no placeholder"
    );
    assert_eq!(
        placeholder_len(b"<msg>"),
        None,
        "lower case is a bracketed word"
    );
    assert_eq!(placeholder_len(b"<IP"), None);
    assert_eq!(
        atoms("a<IP>:<PORT>,b"),
        ["a<IP>:<PORT>", "b"],
        "a placeholder's closing bracket splits nothing"
    );
    assert_eq!(atoms("a<msg>b"), ["a", "msg", "b"]);
}

#[test]
fn keys_and_values_are_read_left_to_right_and_a_double_colon_is_no_key() {
    assert_eq!(key_and_value("a::b::c"), ("", "a::b::c"));
    assert_eq!(key_and_value("msg='op=login"), ("msg='op", "login"));
    assert_eq!(key_and_value("k=v"), ("k", "v"));
    assert_eq!(
        key_and_value("9k=v"),
        ("", "9k=v"),
        "a key opens with a letter"
    );
    assert!(key_like("_k"));
    assert!(key_like("x.io/decision"));
    assert!(!key_like("9k"));
    assert!(!key_like(""));
    assert!(!key_like("a b"));
    assert_eq!(
        atom_word("x=y/z:allow"),
        Some("allow"),
        "a slash in the keys is no path in the value"
    );
    assert_eq!(atom_key("count=1"), Some("count"));
    assert_eq!(atom_key(r#""count"=1"#), Some("count"));
    assert_eq!(atom_key("k1=v"), None, "a key with a digit is no word");
    assert_eq!(
        atom_key("x.io/decision:allow"),
        None,
        "a key with a slash is no word"
    );
    assert_eq!(atom_key("plain"), None, "no key at all");
    assert!(keys_differ("count=1", "topaz=1"));
    assert!(!keys_differ("count=1", "count=2"));
    assert!(
        token_words_differ("count=1", "topaz=1", &|_| false),
        "one value under two keys says other words"
    );
    assert!(
        token_words_differ("[count=1]", "[topaz=1]", &|_| false),
        "the same inside brackets"
    );
    assert!(
        !token_words_differ("ready", "ready,1", &|_| false),
        "a word beside a value is the same word: atoms are read apart"
    );
    assert!(
        token_words_differ("a,b", "a,c", &|_| false),
        "two atoms each: the second atom holds another word"
    );
}

#[test]
fn a_word_either_line_shows_as_a_value_is_a_value_for_both() {
    let orchard = make_line("ns=orchard ok", vec![Token::Name("orchard".into())]);
    let tundra = make_line("ns=tundra ok", vec![Token::Name("tundra".into())]);
    assert_eq!(line_word_diffs(&orchard, &tundra), Some(0));
}

#[test]
fn a_value_of_only_sign_marks_is_a_word() {
    assert_eq!(atom_word(r#""msg":"-"#), Some("-"));
    assert_eq!(atom_word(r#""msg":"+"#), Some("+"));
    assert_eq!(sign_mark("msg:-"), Some("-"));
    assert_eq!(sign_mark("k=+"), Some("+"));
    assert_eq!(sign_mark("k=-2"), None, "a sign before a digit is a number");
    assert_eq!(sign_mark("-"), None, "a bare mark has no key");
    assert_eq!(sign_mark("9=-"), None, "a key opens with a letter");
    assert!(event_words_differ(
        &make_line(r#"{"msg":"-      f:quota: {}"}"#, vec![]),
        &make_line(r#"{"msg":"+      f:quota: {}"}"#, vec![])
    ));
}

#[test]
fn a_line_with_one_more_trailing_mark_is_another_message() {
    assert!(ends_in_another_mark("a b", "a b ---"));
    assert!(ends_in_another_mark("a b ---", "a b"), "either order");
    assert!(!ends_in_another_mark("a b", "a b c"), "a word is no mark");
    assert!(
        !ends_in_another_mark("a b", "a b -- --"),
        "one more token only"
    );
    assert!(
        !ends_in_another_mark("a x", "a y ---"),
        "the rest must match"
    );
    assert!(!ends_in_another_mark("a b", "a b"));
}

#[test]
fn a_name_against_a_placeholder_is_two_names() {
    assert!(name_against_placeholder("serial8250:", "<FQDN>:"));
    assert!(name_against_placeholder("<FQDN>:", "serial8250:"));
    assert!(
        !name_against_placeholder("caja01", "cf1c22"),
        "two literal names"
    );
    assert!(
        !name_against_placeholder("9f0600", "<HASH>"),
        "a number against a placeholder"
    );
    assert!(
        !name_against_placeholder("serial-8250", "<FQDN>"),
        "punctuation: no plain name"
    );
    assert!(!name_against_placeholder("<IP>", "<FQDN>"));
}

#[test]
fn a_qualified_name_may_hold_digits_inside_its_parts() {
    assert!(plain_letter_word("io.k8s.pod.namespace"));
    assert!(plain_letter_word("k8s.app"));
    assert!(plain_letter_word("Gitlab::Mem2ory::Watchdog"));
    assert!(
        !plain_letter_word("img.v2"),
        "a part closing with a digit is a version"
    );
    assert!(!plain_letter_word("br0.IPv6"));
    assert!(!plain_letter_word("v1.2.3"), "a part opening with a digit");
    assert!(!plain_letter_word("10.0.0.1"));
    assert!(!plain_letter_word("x.y"), "one-character parts");
    assert!(!plain_letter_word("io.k8s!.pod"));
    assert!(!plain_letter_word("k8s"), "a plain word holds no digit");
    assert!(slashed_letter_word("k8s/app"));
    assert!(
        !slashed_letter_word("app/9k"),
        "a part opening with a digit"
    );
    assert!(
        !slashed_letter_word("app/serving-cert"),
        "a part with a dash"
    );
    assert!(
        !slashed_letter_word("app/v2"),
        "a part closing with a digit"
    );
    assert!(slashed_letter_word("kubernetes.io/secret"), "a plugin path");
    assert!(
        slashed_letter_word("apps.kubernetes.io/pod-index"),
        "a label key"
    );
    assert!(
        !slashed_letter_word("apps.kubernetes.io/pod9"),
        "a label key closing with a digit"
    );
    assert!(
        !slashed_letter_word("io/pod-index"),
        "dashes need a dotted part"
    );
    assert!(!slashed_letter_word("text"), "no slash");
}

#[test]
fn slashed_and_escaped_names_are_words() {
    assert_eq!(atom_word("text/rodata"), Some("text/rodata"));
    assert_eq!(atom_word("(rodata/data"), Some("rodata/data"));
    assert_eq!(atom_word("/var/run"), None, "a path is a value");
    assert_eq!(atom_word("a/1b"), None, "a part with a digit");
    assert_eq!(
        atom_word("system/serving-cert"),
        None,
        "a resource name is a value"
    );
    assert!(slashed_letter_word("text/rodata"));
    assert!(!slashed_letter_word("text"), "no slash");
    assert!(!slashed_letter_word("text/"));
    assert_eq!(
        atom_word(r":io\\.kubernetes\\.pod"),
        Some(r"io\\.kubernetes\\.pod"),
        "escaped dots read as dots"
    );
    assert_eq!(
        atom_word(r"io\\.k8s"),
        Some(r"io\\.k8s"),
        "a digit inside a part"
    );
    assert_eq!(atom_word(r"io\\.v2"), None, "a part closing with a digit");
}

#[test]
fn a_keyed_value_is_read_after_its_key() {
    assert_eq!(atom_word("k=ready"), Some("ready"));
    assert_eq!(atom_word("k:ready"), Some("ready"));
    assert_eq!(atom_word("_k=ready"), Some("ready"));
    assert_eq!(atom_word(r#""k":ready"#), Some("ready"));
    assert_eq!(atom_word("ready"), Some("ready"));
    assert_eq!(atom_word("k=v1"), None, "a digit makes a value");
    assert_eq!(atom_word("k=/var/run"), None, "a path is a value");
    assert_eq!(
        atom_word("p.q"),
        None,
        "one-letter parts make no qualified name"
    );
}

#[test]
fn a_word_that_opens_with_a_digit_or_has_no_letter_is_a_value() {
    assert_eq!(plain_word_diffs("took 4min now", "took 3s now"), Some(0));
    assert_eq!(
        plain_word_diffs("rate 96 now", "rate <NUMBER> now"),
        Some(0)
    );
    assert_eq!(
        plain_word_diffs("load % now", "load <NUMBER> now"),
        Some(0),
        "a mark against a value is a value"
    );
    assert_eq!(
        plain_word_diffs("Server Busy now", "Server Reject now"),
        Some(1)
    );
}

#[test]
fn the_method_of_a_quoted_request_is_a_word() {
    assert_eq!(
        plain_word_diffs(r#"x "GET /a HTTP/1.1" 200"#, r#"x "POST /a HTTP/1.1" 200"#),
        Some(1),
        "GET and POST are two requests: the count across the log decides (lessence-c1p4)"
    );
    assert_eq!(
        plain_word_diffs(r#"x "GET /a HTTP/1.1" 200"#, r#"x "GET /b HTTP/1.1" 200"#),
        Some(0),
        "the target is a value"
    );
}

#[test]
fn plain_word_diffs_count_sentence_words_not_values() {
    assert_eq!(plain_word_diffs("user alice", "user bob"), Some(1));
    assert_eq!(plain_word_diffs("user alice", "user 10.0.0.1"), Some(1));
    assert_eq!(plain_word_diffs("peer 10.0.0.1", "peer 10.0.0.2"), Some(0));
    assert_eq!(plain_word_diffs("p q", "p q x.y"), Some(0));
    assert_eq!(plain_word_diffs("p q", "p q q"), Some(0));
    assert_eq!(plain_word_diffs("p q", "p q r"), Some(1));
    assert_eq!(plain_word_diffs(r#"m="a b""#, r#"m="a b c""#), Some(1));
    assert_eq!(plain_word_diffs(r#"m="a b""#, r#"m="a c""#), Some(1));
    assert_eq!(
        plain_word_diffs("Fork CoW for RDB", "Fork CoW for AOF rewrite"),
        Some(3)
    );
}

#[test]
fn a_repeated_left_unit_is_not_a_plain_word_diff() {
    assert_eq!(plain_word_diffs("p q q", "p q"), Some(0));
    assert_eq!(plain_word_diffs("p q x.y", "p q"), Some(0));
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
fn a_sign_flip_is_another_event() {
    assert!(sign_flipped("x # +sdown w", "x # -sdown w"));
    assert!(!sign_flipped("x # +sdown w", "x # +odown w"));
    assert!(!sign_flipped("delta +5 ok", "delta -5 ok"));
    assert!(sign_flipped("+  key: alpha 12", "-  key: alpha 14"));
    assert!(sign_flipped("- key: v", "+ key: v"));
    assert!(!sign_flipped("+  key: alpha 12", "+  key: alpha 14"));
    assert_eq!(
        admitted_edits(
            "x # +sdown watcher a1",
            "x # +sdown watcher a1",
            "x # -sdown watcher b2"
        ),
        None
    );
}

#[test]
fn a_guest_that_reads_through_the_slots_but_differs_from_the_host_founder_in_two_words_is_not_covered()
 {
    let group = |founder: &str, template: &str| {
        let mut g = PatternGroup::new(make_line(founder, vec![]), 0);
        g.template = template.to_string();
        g.slot_units = Some(unit_spans(template));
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
    assert!(f.buffer[0].joins_through_slots(guest, &mut None, f.config.threshold));
    assert!(!within_plain_word_allowance(guest, f.buffer[0].first()));
    assert_eq!(f.template_covering(0, 1), None);
}

#[test]
fn quoted_words_are_compared_only_between_lines_with_as_many_placeholders() {
    let founder = |text: &str| make_folder().ingest(text.to_string()).unwrap();
    let one = founder(r#"mount done plugin "kubernetes.io/host-path" ok"#);
    let two =
        founder(r#"mount done plugin "kubernetes.io/host-path" ok "kubernetes.io/host-path""#);
    let other = founder(r#"mount done plugin "kubernetes.io/empty-dir" ok"#);
    assert_eq!(placeholder_words(&one).map(|w| w.len()), Some(1));
    assert_eq!(placeholder_words(&two).map(|w| w.len()), Some(2));
    assert!(!quoted_words_differ(&one, &two));
    let shifted =
        founder(r#"mount done plugin "kubernetes.io/empty-dir" ok "kubernetes.io/host-path""#);
    assert!(
        !quoted_words_differ(&one, &shifted),
        "placeholders that do not pair one to one are not compared"
    );
    assert!(quoted_words_differ(&one, &other));
}

#[test]
fn placeholder_words_pair_each_placeholder_with_its_own_quoted_text() {
    let founder = |text: &str| make_folder().ingest(text.to_string()).unwrap();
    let host = Some(r#""kubernetes.io/host-path""#);
    let kept_before = founder(
        r#"mount "1b2c3d4e-0000-4a5b-8c9d-111111111111" by "kubernetes.io/host-path" size "9f3a77c1x" from "2c3d4e5f-0000-4a5b-8c9d-222222222222""#,
    );
    assert_eq!(placeholder_words(&kept_before), Some(vec![host]));
    let kept_after =
        founder(r#"by "kubernetes.io/host-path" from "2c3d4e5f-0000-4a5b-8c9d-222222222222""#);
    assert_eq!(placeholder_words(&kept_after), Some(vec![host]));
    let shown_elsewhere = founder(
        r#"teardown (OuterVolumeSpecName: "scratch-vol") InnerVolumeSpecName "scratch-vol". PluginName "kubernetes.io/host-path""#,
    );
    assert_eq!(placeholder_words(&shown_elsewhere), Some(vec![None, host]));
}

#[test]
fn two_quoted_plugin_names_are_two_event_words() {
    let founder = |text: &str| make_folder().ingest(text.to_string()).unwrap();
    let host = founder(r#"teardown done PluginName "kubernetes.io/host-path", gid """#);
    let empty = founder(r#"teardown done PluginName "kubernetes.io/empty-dir", gid """#);
    assert_eq!(
        quoted_words_shown(&host),
        r#"teardown done PluginName "kubernetes.io/host-path", gid """#
    );
    assert!(!same_event_words(&host, &empty));
}

#[test]
fn a_key_in_front_of_a_placeholder_is_a_word() {
    assert_eq!(key_before_a_placeholder("\"JTI=<UUID>\""), Some("JTI"));
    assert_eq!(key_before_a_placeholder("\"unix:<PATH>\""), Some("unix"));
    assert_eq!(
        key_before_a_placeholder("\"url\":\"grpc:<IP>//x"),
        Some("grpc")
    );
    assert_eq!(
        key_before_a_placeholder("time=\"<TIMESTAMP>\""),
        Some("time")
    );
    assert_eq!(
        key_before_a_placeholder("embed-<HASH>"),
        None,
        "glued, no key"
    );
    assert_eq!(key_before_a_placeholder("<IP>:<PORT>"), None);
    assert_eq!(
        key_before_a_placeholder("v1:<NUMBER>"),
        None,
        "a key with a digit is no word"
    );
    assert_eq!(key_before_a_placeholder("plain"), None);
    assert!(keys_differ("\"JTI=<UUID>\"", "\"SIMAP=<UUID>\""));
    assert_eq!(
        key_before_a_placeholder("a3=\"TERM=xterm-<SUFFIX>\""),
        Some("TERM"),
        "the key of a value that only holds a placeholder further on"
    );
    assert!(keys_differ(
        "a3=\"TERM=xterm-<SUFFIX>\"",
        "a3=\"MUTOK=xterm-<SUFFIX>\""
    ));
    assert!(!keys_differ("\"JTI=<UUID>\"", "\"JTI=<UUID>\""));
    assert!(
        !keys_differ(
            "\"name\":<QUOTED_STRING>",
            "\"name\":\"system:aggregate-to-orbit\""
        ),
        "a placeholder against a literal value is left to the word test"
    );
    assert!(keys_differ("\"worker\"=1", "\"topaz\"=1"));
}

#[test]
fn a_word_glued_to_a_value_is_its_own_event() {
    let founder = |text: &str| make_folder().ingest(text.to_string()).unwrap();
    for glue in [':', '/', '*', '~', '%', '`'] {
        let renew = founder(&format!("lease 10.1.2.3{glue}renew granted"));
        let taluse = founder(&format!("lease 10.4.5.6{glue}taluse granted"));
        let again = founder(&format!("lease 10.7.8.9{glue}renew granted"));
        assert!(
            !same_event_words(&renew, &taluse),
            "renew against taluse after {glue}"
        );
        assert!(
            same_event_words(&renew, &again),
            "the same word after {glue} is one event"
        );
    }
    let port = founder("lease 10.1.2.3:8080 granted");
    let other = founder("lease 10.4.5.6:9090 granted");
    assert!(same_event_words(&port, &other), "ports are values");
    let one = founder("mount /var/lib/7f3c2a10-1111-4222-8333-944455556666/volumes ok");
    let two = founder("mount /var/lib/9a8b7c6d-1111-4222-8333-944455556666/plugins ok");
    assert!(same_event_words(&one, &two), "paths are values");
}
