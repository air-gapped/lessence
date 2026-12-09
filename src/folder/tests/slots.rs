//! Aligning a member with a template and the slots the join opens.

use super::*;

#[test]
fn quoted_logfmt_lines_differing_in_one_field_value_fold_into_one_group() {
    let lines = [
        "redis-sentinel",
        "redis-sentinel-wiki",
        "redis-sentinel-wiki-prod",
        "redis-sentinel-wiki-prod-eu",
        "redis-sentinel-wiki-prod-eu-west",
        "redis-sentinel-wiki-prod-eu-west-a",
        "redis-sentinel-wiki-prod-eu-west-b",
    ]
    .map(|app| format!(r#"level=info app="{app}" msg="sync""#));
    assert_eq!(
        render_json(&lines).len(),
        1,
        "same for the quoted logfmt shape: seven words, past MAX_EVENT_WORDS"
    );
}

#[test]
fn quoted_command_arguments_vary_without_erasing_option_names() {
    let mut lines = Vec::new();
    for option in ["--mode", "--scope"] {
        for value in ["7", "9", "7"] {
            lines.push(format!(
                r#"{{"args":"[depot {option} {value}]","context":"stable","level":"info","msg":"Trace","operation_name":"exec depot"}}"#
            ));
        }
    }
    let groups = fold(&lines);
    assert_eq!(groups.len(), 2);
    for (group, option) in groups.iter().zip(["--mode", "--scope"]) {
        assert_eq!(
            group.template,
            format!(
                r#"{{"args":"[depot {option} <VARIES>]","context":"stable","level":"info","msg":"Trace","operation_name":"exec depot"}}"#
            )
        );
        assert_eq!(group.rollup[VARIES].samples, ["7", "9"]);
        assert_eq!(group.rollup[VARIES].counts, Some(vec![2, 1]));
    }
    assert_eq!(unit_spans(r#"controller="crt configmap" done"#).len(), 2);
}

#[test]
fn a_kept_prefix_widens_for_a_member_that_lacks_it() {
    let groups = fold(&[
        "job 10:30:01 cleaning registries for queue high",
        "job 10:31:02 cleaning registries for queue high",
        "job 11:08:43 cleaning registries for queue high",
    ]);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].template, "job <VARIES> cleaning registries for queue high",
        "the kept prefix 10: widens for the member that lacks it"
    );
    assert_eq!(
        groups[0].rollup[VARIES].samples,
        vec!["10:30:01", "10:31:02", "11:08:43"]
    );
}

#[test]
fn a_slot_against_a_member_of_another_length_is_rechecked_in_its_gap() {
    assert_eq!(
        spans_of("a msg=<VARIES> c", "a msg=z c d"),
        vec![(16, 0)],
        "a word past the template's last opens a slot there"
    );
    assert!(spans_of("a msg=<VARIES> c", "a msg=y z c").is_empty());
    assert_eq!(
        spans_of("a msg=<VARIES> c", "a other=y c d"),
        vec![(2, 12), (16, 0)]
    );
    assert_eq!(
        spans_of("a msg=<VARIES> c d", "a c d"),
        vec![(2, 12)],
        "with nothing in the gap the slot keeps nothing"
    );
    assert_eq!(
        spans_of("a k=<VARIES> j=<VARIES> c", "a k=1 c"),
        vec![(13, 10)],
        "a slot whose affix a member unit carries anchors there"
    );
    assert!(
        spans_of("a x <VARIES> k=<VARIES> c", "a x y z k=1 c").is_empty(),
        "the rest of the gap is read on either side of the anchored slot"
    );
    assert_eq!(
        spans_of("a k=<VARIES> j=<VARIES> c", "a x=1 y=2 z=3 c"),
        vec![(2, 10), (13, 10)],
        "with no anchor, which units pair is unknown"
    );
    assert!(
        spans_of("a <VARIES> c", "a b b c").is_empty(),
        "a slot with nothing kept has nothing to recheck"
    );
}

#[test]
fn a_slot_in_a_gap_is_read_the_way_the_join_reads_it() {
    let rc = RollupComputer::with_defaults();
    let counted = |template: &str, lines: &[&str]| {
        let lines: Vec<LogLine> = lines.iter().map(|l| make_line(l, vec![])).collect();
        let mut varies = SlotCounts::new();
        rc.accumulate_varies(&lines, template, &mut varies);
        let out: Vec<Vec<(String, usize)>> = varies
            .into_iter()
            .map(|slot| {
                let mut slot: Vec<(String, usize)> = slot.counts.into_iter().collect();
                slot.sort();
                slot
            })
            .collect();
        out
    };
    let v = |pairs: &[(&str, usize)]| -> Vec<Vec<(String, usize)>> {
        pairs
            .iter()
            .map(|&(s, n)| vec![(s.to_string(), n)])
            .collect()
    };
    assert_eq!(
        counted("a <VARIES> <VARIES> c", &["a x y z c"]),
        v(&[("x", 1), ("y z", 1)]),
        "a run of bare slots reads the member in order, the last taking the rest"
    );
    assert_eq!(
        counted("a <VARIES> <VARIES> c", &["a x c"]),
        v(&[("x", 1), ("∅", 1)])
    );
    assert_eq!(
        counted("a <VARIES> <VARIES> c", &["a c"]),
        v(&[("∅", 1), ("∅", 1)]),
        "only a true absence is counted as absent"
    );
    assert_eq!(
        counted("a k=<VARIES> j=<VARIES> c", &["a k=1 c"]),
        v(&[("1", 1), ("∅", 1)]),
        "a slot whose kept affix a member unit carries is anchored on it"
    );
    assert_eq!(
        counted("a msg=<VARIES> c", &["a msg=y z c"]),
        v(&[("y z", 1)]),
        "the affix is stripped from a value spanning several units"
    );
}

#[test]
fn separate_quoted_requests_keep_their_own_targets() {
    let first = r#"request="GET /health HTTP/1" prior="POST /metrics HTTP/1""#;
    let next = r#"request="POST /health HTTP/2" prior="PUT /metrics HTTP/2""#;
    let mut template = first.to_string();
    for (at, len) in spans_of(first, next).into_iter().rev() {
        template.replace_range(at..at + len, VARIES_MARK);
    }
    assert_eq!(
        template,
        r#"request="<VARIES> /health HTTP/<VARIES>" prior="<VARIES> /metrics HTTP/<VARIES>""#
    );
}

#[test]
fn a_quoted_sentence_keeps_its_words_and_a_quoted_name_is_one_slot() {
    assert_eq!(
        unit_spans(r#"a "b c" d"#).len(),
        3,
        "a two-word quoted value is one unit"
    );
    assert_eq!(
        unit_spans(r#"a "b c d e f" g"#).len(),
        7,
        "a five-word quoted string is a sentence"
    );
    let lines: Vec<String> = [
        "xtables-lock",
        "host-sys",
        "run-nvidia",
        "dev-shm",
        "proc-mounts",
        "cfg-maps",
        "boot-env",
    ]
    .iter()
    .map(|vol| format!(
        r#"I0914 09:34:56.988344  752362 reconciler_common.go:245] "operationExecutor.VerifyControllerAttachedVolume started for volume \"{vol}\" (UniqueName: \"kubernetes.io/host-path/fe082e26-f4ea-4de8-a42e-4c3b91c60916-{vol}\") pod \"gpu-feature-discovery-mrgp8\" (UID: \"fe082e26-f4ea-4de8-a42e-4c3b91c60916\") " pod="gpu-operator/gpu-feature-discovery-mrgp8""#
    ))
    .collect();
    assert_eq!(
        fold_with(json_config(), &lines).len(),
        7,
        "each quoted name founds a group as it arrives"
    );
    let records = render_json(&lines);
    assert_eq!(
        records.len(),
        1,
        "seven names, past MAX_EVENT_WORDS, fold: {records:?}"
    );
    let record = &records[0];
    let t = record["normalized"].as_str().unwrap().to_string();
    assert!(
        t.contains("started for volume <VARIES> (UniqueName:"),
        "a differing quoted value inside the sentence varies on its own: {t}"
    );
    assert!(
        t.contains("VerifyControllerAttachedVolume"),
        "the sentence stays: {t}"
    );
}

#[test]
fn a_long_template_marks_the_unit_a_shorter_member_lacks() {
    let words: Vec<String> = (0..300).map(|i| format!("w{i}")).collect();
    let mut founder: Vec<&str> = words.iter().map(String::as_str).collect();
    founder.insert(150, "shard=k7/east");
    let founder = founder.join(" ");
    let member = words.join(" ");
    let edits = spans_of(&founder, &member);
    let at = founder.find("shard=").unwrap();
    assert_eq!(edits, vec![(at, "shard=k7/east".len())]);
    let after = member.find(" w150").unwrap();
    assert_eq!(
        spans_of(&member, &founder),
        vec![(after, 0)],
        "a member unit the template lacks opens a slot there"
    );
}

#[test]
fn a_number_slot_leaves_the_text_glued_after_it_in_the_template() {
    let lines: Vec<String> = [112, 112, 47, 47, 58]
        .iter()
        .map(|n| format!(
            r#"PHP Fatal error: Class "Orbit_Lamp" not found in /srv/quill/lamp.php:{n}\nStack trace follows"#
        ))
        .collect();
    let groups = fold(&lines);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].template,
        r#"PHP Fatal error: Class "Orbit_Lamp" not found in <PATH>:<VARIES>\nStack trace follows"#
    );
    assert_eq!(
        groups[0].rollup[VARIES].samples,
        vec!["47", "<NUMBER>", "58"]
    );
}

#[test]
fn units_cut_requests_options_and_pci_addresses_out_whole() {
    let texts = |s: &str| -> Vec<String> {
        unit_spans(s)
            .into_iter()
            .map(|(at, len)| s[at..at + len].to_string())
            .collect()
    };
    let covers = |s: &str| {
        let spans = unit_spans(s);
        for w in spans.windows(2) {
            assert!(w[0].0 + w[0].1 <= w[1].0, "overlap in {s:?}: {spans:?}");
        }
        let total: usize = spans.iter().map(|(_, l)| l).sum();
        assert!(total <= s.len(), "{s:?}: {spans:?}");
    };
    for s in [
        r#"req "GET /api/v1/items HTTP/1.1" 200"#,
        r#"a "GET /x HTTP/1.1" b "POST /y HTTP/2" c"#,
        "dev 0000:21:00.0 up",
        "path /sys/0000:21:00.0/0000:21:00.1/x",
        r#"msg="  --bpf-lb-mode=snat" subsys=daemon"#,
        r#"a="--x=1 --y=2" b"#,
        r#"a="q \" --z=3" b"#,
    ] {
        covers(s);
    }
    assert!(texts("dev 0000:21:00.0 up").contains(&"0000:21:00.0".to_string()));
    let two = texts("path /sys/0000:21:00.0/0000:21:00.1/x");
    assert!(
        two.contains(&"0000:21:00.0".to_string()) && two.contains(&"0000:21:00.1".to_string()),
        "{two:?}"
    );
    let req = texts(r#"req "GET /api/v1/items HTTP/1.1" 200"#);
    assert!(req.iter().any(|u| u == "/api/v1/items"), "{req:?}");
    let opt = texts(r#"msg="  --bpf-lb-mode=snat" subsys=daemon"#);
    assert!(opt.iter().any(|u| u == "--bpf-lb-mode"), "{opt:?}");
    let opts = texts(r#"a="--x=1 --y=2" b"#);
    assert!(
        opts.iter().any(|u| u == "--x") && opts.iter().any(|u| u == "--y"),
        "{opts:?}"
    );
    let esc = texts(r#"a="q \" --z=3" b"#);
    assert!(esc.iter().any(|u| u == "--z"), "{esc:?}");
}

#[test]
fn unit_boundaries_hold_for_glued_stale_and_doubled_quotes() {
    fn texts(s: &str) -> Vec<&str> {
        let spans = unit_spans(s);
        let mut last_end = 0;
        for &(at, len) in &spans {
            assert!(len > 0, "empty span at {at} in {s:?}: {spans:?}");
            assert!(at >= last_end, "out of order in {s:?}: {spans:?}");
            last_end = at + len;
        }
        spans
            .into_iter()
            .map(|(at, len)| &s[at..at + len])
            .collect()
    }
    let glued = texts(r#"a="--x"tail"#);
    assert!(
        glued.contains(&"tail") && !glued.contains(&"\"tail"),
        "the closing quote is cut from the word glued behind it: {glued:?}"
    );
    let after_option = texts(r#"a="--x" m="p q""#);
    assert!(
        after_option.contains(&"m=\"p q\""),
        "the range cursor moves past the option string: {after_option:?}"
    );
    let after_request = texts(r#""GET /x HTTP/1.1" m="p q""#);
    assert!(
        after_request.contains(&"m=\"p q\""),
        "the request cursor moves past the request: {after_request:?}"
    );
    let stale = texts(r#"x "GET /a HTTP/1.1 "POST /b HTTP/1.1" y"#);
    assert!(
        stale.contains(&"/a") && stale.contains(&"/b"),
        "an unterminated request's stale boundary is cleared before the next request: {stale:?}"
    );
    let doubled = texts(r#"""GET /x HTTP/1.1" z""#);
    assert!(
        doubled.contains(&"/x"),
        "a doubled opening quote leaves every boundary consumed: {doubled:?}"
    );
}

#[test]
fn an_option_identity_survives_a_positional_alignment_shift() {
    let edits = spans_of("a --x v", "--x v a");
    assert!(!edits.is_empty());
    assert!(
        edits.iter().all(|&(at, len)| at + len <= 2 || at >= 5),
        "{edits:?}"
    );
}

#[test]
fn a_line_joins_through_slots_only_in_quoted_values() {
    let joins = |template: &str, line: &str, threshold: u8| {
        joins_through_slots(
            template,
            &unit_spans(template),
            line,
            &unit_spans(line),
            threshold,
        )
    };
    let template =
        r#"attach volume <VARIES> src <VARIES> pod \"relay-<SUFFIX>\" uid (\"0f3c\") node n1"#;
    assert!(
        joins(
            template,
            r#"attach volume \"a\" src \"b\" pod \"relay-<SUFFIX>\" uid (\"0f3c\") node n1"#,
            83
        ),
        "the line differs from the template only under slots"
    );
    assert!(
        joins(
            template,
            r#"attach volume \"a\" src \"b\" pod \"cilium-<SUFFIX>\" uid (\"0f3c\") node n1"#,
            83
        ),
        "one quoted value more: 10 of 11 units agree"
    );
    assert!(
        joins(
            template,
            r#"attach volume \"a\" src \"b\" pod \"relay-<SUFFIX>\" uid (\"7a21\") node n1"#,
            83
        ),
        "a quoted value inside the same brackets still counts as a value"
    );
    let two = r#"attach volume \"a\" src \"b\" pod \"cilium-<SUFFIX>\" uid (\"7a21\") node n1"#;
    assert!(
        !joins(template, two, 84),
        "two quoted values more: 9 of 11 is under 84%"
    );
    assert!(
        joins(template, two, 80),
        "two quoted values more: 9 of 11 is over 80%"
    );
    assert!(
        !joins(
            template,
            r#"attach volume \"a\" src \"b\" pod \"relay-<SUFFIX>\" uid (\"0f3c\") node n2"#,
            50
        ),
        "a bare word is the sentence, never a value"
    );
    assert!(
        !joins(
            template,
            r#"attach volume \"a\" src \"b\" pod \"relay-<SUFFIX>\" uid \"0f3c\" node n1"#,
            50
        ),
        "the brackets around a quoted value are part of the shape"
    );
    assert!(
        joins("uid <VARIES>) ok", r#"uid \"x\") ok"#, 83),
        "under a slot a quoted value agrees, with what the slot keeps around it"
    );
    assert!(
        !joins("uid <VARIES>) ok", r#"uid \"x\" ok"#, 10),
        "the slot's kept ) is missing"
    );
    assert!(
        !joins("uid <VARIES> ok", "uid late ok", 10),
        "under a slot only a quoted value agrees"
    );
    assert!(
        !joins("msg=<VARIES> ok", "msg=late ok", 10),
        "under a slot only a quoted value agrees"
    );
    assert!(
        !joins(
            r#"{"file":<VARIES>,"reason":"bad_ext"} x y z"#,
            r#"{"file":"a.jpg","reason":"bad_body"} x y z"#,
            10
        ),
        "a JSON field is not a quoted value: its key is the sentence"
    );
    assert!(
        !joins(template, r#"attach volume \"a\" pod"#, 10),
        "a different unit count is never joined this way"
    );
}

#[test]
fn quoted_value_sets_aside_brackets_and_separators() {
    assert_eq!(quoted_value(r#""web-0""#), Some(("", "")));
    assert_eq!(quoted_value(r#"\"0f3c\")"#), Some(("", ")")));
    assert_eq!(quoted_value(r#"("web-0"),"#), Some(("(", "),")));
    assert_eq!(quoted_value(r#""""#), Some(("", "")));
    assert_eq!(quoted_value("\""), None);
    assert_eq!(quoted_value(r#"\""#), None);
    assert_eq!(quoted_value("web-0"), None);
    assert_eq!(quoted_value(r#""open"#), None);
    assert_eq!(quoted_value(r#""reason":"denied","#), None);
    assert_eq!(quoted_value(r#"\"a\"b\""#), None);
}

#[test]
fn a_slot_that_loses_only_its_suffix_still_widens() {
    assert_eq!(
        marked("a slot[<VARIES>] c", "a slot[2 c"),
        "a slot[<VARIES> c"
    );
}

#[test]
fn a_line_joins_a_group_through_its_slots_only_under_the_same_anchor() {
    let mut group = PatternGroup::new(make_line("mount <VARIES> done", vec![]), 0);
    group.template = Template::widened(group.template().to_string());
    let line = make_line(r#"mount "vol-a" done"#, vec![]);
    assert!(group.joins_through_slots(&line, &mut ArrivingUnits::default(), 83));
    let mut elsewhere = line.clone();
    elsewhere.anchor = 7;
    assert!(!group.joins_through_slots(&elsewhere, &mut ArrivingUnits::default(), 83));
}

#[test]
fn a_line_with_more_units_than_the_template_never_joins_through_slots() {
    assert!(!joins_through_slots(
        "a b",
        &unit_spans("a b"),
        "a b c",
        &unit_spans("a b c"),
        0
    ));
}

#[test]
fn a_word_only_a_later_member_has_opens_a_slot_where_it_sits() {
    let groups = fold(&[
        "+ [ -f /etc/a.conf ]",
        "+ [ -f /etc/b.conf ]",
        "+ [ ! -f /etc/c.conf ]",
    ]);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].template, "+ [ <VARIES> -f <PATH> ]");
    assert_eq!(groups[0].rollup[VARIES].samples, vec![ABSENT, "!"]);
    assert_eq!(groups[0].rollup[VARIES].counts, Some(vec![2, 1]));
}

#[test]
fn a_run_of_extra_words_is_one_slot() {
    assert_eq!(marked("a b c", "a x y b c"), "a <VARIES> b c");
    assert_eq!(spans_of("a b c", "a x y b c"), vec![(1, 0)]);
}

#[test]
fn extra_words_before_the_first_unit_open_a_slot_in_front() {
    assert_eq!(marked("a b", "x a b"), "<VARIES> a b");
    assert_eq!(
        marked("a b", "x,a b"),
        "<VARIES> a b",
        "written with a space: the members without the words have no comma there"
    );
}

#[test]
fn extra_words_past_the_last_unit_open_a_slot_at_the_end() {
    assert_eq!(marked("a b", "a b c d"), "a b <VARIES>");
}

#[test]
fn an_opened_slot_leaves_the_template_one_separator_where_its_members_have_one() {
    assert_eq!(
        marked(r#"{"a":1,"c":3}"#, r#"{"a":1,"b":2,"c":3}"#),
        r#"{"a":1 <VARIES> "c":3}"#,
        "neither gap beside the slot keeps a comma, whichever member came first"
    );
}

#[test]
fn a_slot_anchored_in_a_gap_leaves_the_words_after_it_to_a_slot_of_their_own() {
    assert_eq!(
        marked("a <VARIES> k=<VARIES> c", "a y k=1 z c"),
        "a <VARIES> k=<VARIES> <VARIES> c",
        "k= anchors on k=1, and nothing else shows the z after it"
    );
}

#[test]
fn a_lone_unit_in_a_gap_keeps_the_affixes_it_shares_with_its_counterpart() {
    assert_eq!(
        marked("a [x:error] b c", "a [y:error] b c d"),
        "a [<VARIES>] b c <VARIES>",
        "the unit counts differ, but one unit on each side of the gap pairs as an aligned pair would"
    );
}

#[test]
fn a_full_scan_counts_an_opened_slot_as_absent_for_the_members_without_it() {
    for texts in [
        [
            "worker alpha ready on n1",
            "worker alpha ready on n2",
            "worker alpha ready now on n1",
            "worker alpha ready on n1",
        ],
        [
            "worker alpha ready on n1",
            "worker alpha ready on n1",
            "worker alpha ready on n2",
            "worker alpha ready now on n1",
        ],
    ] {
        let computer = RollupComputer::with_defaults();
        let mut full = PatternGroup::new(plain_line(texts[0]), 0);
        for (i, text) in texts.iter().enumerate().skip(1) {
            full.add_line(plain_line(text), i);
        }
        assert_eq!(full.template(), "worker alpha ready <VARIES> on <VARIES>");
        let rollup = computer.compute(&full);
        assert_eq!(
            rollup[VARIES].slots.as_ref().unwrap()[0].samples,
            vec![ABSENT, "now"],
            "{texts:?}"
        );
    }
}

#[test]
fn a_line_whose_extra_word_cannot_open_a_slot_founds_its_own_group() {
    let groups = fold(&GLUED);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].count, 2);
    assert_eq!(groups[0].template, groups[0].founder);
}

#[test]
fn a_line_equal_to_the_founder_calls_for_no_edit() {
    let mut group = PatternGroup::new(plain_line("a <VARIES> c"), 0);
    group.template = Template::new("a <VARIES>");
    assert_eq!(
        group
            .edits_for(&plain_line("a <VARIES> c"), &mut None, &mut None)
            .ok(),
        Some(Vec::new())
    );
}

#[test]
fn three_lines_two_quoted_slots_split_by_service_in_every_order() {
    assert_one_group_per_service_in_every_order(&START_ON_NODE[..3], 6);
}

#[test]
fn four_lines_two_quoted_slots_split_by_service_in_every_order() {
    assert_one_group_per_service_in_every_order(&START_ON_NODE, 24);
}

const START_ON_NODE_VALUES: [&str; 3] = [
    r#"failed to start "a1 b1" on node "n1 m1""#,
    r#"failed to start "a2 b2" on node "n2 m2""#,
    r#"failed to start "a1 b1" on node "n2 m2""#,
];

#[test]
fn a_group_both_slots_cover_joins_them_in_every_order() {
    for order in every_order(&START_ON_NODE_VALUES) {
        let groups = fold(&order);
        assert_eq!(groups.len(), 1, "{order:?}");
        assert_eq!(groups[0].line_nos, [1, 2, 3], "{order:?}");
    }
}

#[test]
fn distillation_keeps_a_group_the_slots_cover_apart() {
    let config = Config {
        group_sink: GroupSink::RecordDistillMembers {
            members_per_group: 1,
        },
        ..super::super::test_view::test_config()
    };
    let line_nos: Vec<Vec<usize>> = fold_with(config, &START_ON_NODE_VALUES)
        .into_iter()
        .map(|g| g.line_nos)
        .collect();
    assert_eq!(
        line_nos,
        [vec![1, 3], vec![2]],
        "the second line differs in both values and the third widens only the first group"
    );
}

#[test]
fn single_word_units_and_unquoted_words_fold_as_before() {
    assert_eq!(
        marked("reply count:0 key=alpha", "reply count:12 key=alpha"),
        "reply count:<VARIES> key=alpha"
    );
    assert_eq!(
        marked(
            "reply (count:0 size:5 ok) key=alpha",
            "reply (count:12 size:5 ok) key=alpha"
        ),
        "reply (count:<VARIES> size:5 ok) key=alpha",
        "unquoted words are units of their own"
    );
}

#[test]
fn a_unit_a_member_lacks_takes_the_separator_the_member_lacks_with_it() {
    assert_eq!(
        marked("sync done x a=1, b=2 took 5", "sync done x a=1 took 5"),
        "sync done x a=1 <VARIES> took 5"
    );
    assert_eq!(
        marked(
            "got peers=node-1,node-2,node-3 ok",
            "got peers=node-1,node-2 ok"
        ),
        "got peers=node-1,node-2 <VARIES> ok"
    );
    assert_eq!(
        marked("set a=1, b=2, c=3 done", "set a=1, c=3 done"),
        "set a=1 <VARIES> c=3 done",
        "neither gap beside the slot keeps its comma"
    );
    assert_eq!(
        marked(r#"{"a":1,"b":2,"c":3}"#, r#"{"a":1,"c":3}"#),
        r#"{"a":1 <VARIES> "c":3}"#
    );
    assert_eq!(
        marked("set a=1, b=2, c=3, d=4 done", "set a=1 d=4 done"),
        "set a=1 <VARIES> <VARIES> d=4 done",
        "no comma is left beside the slots of a run of lacking units"
    );
    assert_eq!(
        marked("set a=1, <VARIES> took 5", "set a=1 took 5"),
        "set a=1 <VARIES> took 5",
        "a slot a member lacks loses the comma the member lacks"
    );
}

#[test]
fn an_opened_slot_has_no_separator_the_members_without_it_lack() {
    assert_eq!(
        marked("set a=1, c=3 done", "set a=1, b=2, c=3 done"),
        "set a=1 <VARIES> c=3 done"
    );
    assert_eq!(
        marked(
            "got peers=node-1,node-2 ok",
            "got peers=node-1,node-2,node-3 ok"
        ),
        "got peers=node-1,node-2 <VARIES> ok"
    );
    assert_eq!(marked("a,b", "a,b,c"), "a,b <VARIES>");
}

#[test]
fn a_word_glued_to_a_unit_is_refused_whichever_line_founded_the_group() {
    let plain = "pci slot 0000:41:00.0 link up";
    let glued_before = "pci slot x-0000:41:00.0 link up";
    let glued_after = "pci slot 0000:41:00.0-x link up";
    assert_eq!(template_edits(plain, glued_before), None);
    assert_eq!(template_edits(glued_before, plain), None);
    assert_eq!(template_edits(plain, glued_after), None);
    assert_eq!(template_edits(glued_after, plain), None);
}

#[test]
fn a_glued_word_absent_with_the_unit_it_is_glued_to_still_varies() {
    assert!(template_edits("a x-0000:41:00.0 b", "a b").is_some());
    assert!(template_edits("a 0000:41:00.0-x b", "a b").is_some());
}

#[test]
fn a_slot_reads_one_value_and_never_a_key_a_separator_or_a_second_word() {
    assert!(slots_read_one_value(
        "worker <VARIES> ready",
        "worker c3 ready"
    ));
    assert!(slots_read_one_value(
        "worker <VARIES> ready",
        "worker ready"
    ));
    assert!(slots_read_one_value("<VARIES> worker", "worker"));
    assert!(slots_read_one_value("worker <VARIES>", "worker"));
    assert!(!slots_read_one_value(
        "worker <VARIES> ready",
        "worker is now ready"
    ));
    assert!(!slots_read_one_value("a <VARIES> b", "ab"));
    assert!(slots_read_one_value(
        r#""k":<VARIES>,"m":1"#,
        r#""k":"a b","m":1"#
    ));
    assert!(slots_read_one_value(r#""k":<VARIES>}"#, r#""k":\"a b\"}"#));
    assert!(
        !slots_read_one_value(r#""k":<VARIES>"m":1"#, r#""k":"a","m":1"#),
        "the comma and the next key are not part of the value"
    );
    assert!(!slots_read_one_value(
        "set a=1 <VARIES>, c=3",
        "set a=1, b=2, c=3"
    ));
    assert!(!slots_read_one_value("[0,<VARIES>]", "[0,1,2]"));
    assert!(!slots_read_one_value("[0,<VARIES> <VARIES>", "[0,1]"));
    assert!(slots_read_one_value(
        "job <VARIES> done",
        "job 10:30:01 done"
    ));
    assert!(!slots_read_one_value(
        "list <VARIES> Get",
        "list v1.Pod: Get"
    ));
    assert!(slots_read_one_value(
        "list <VARIES>: Get",
        "list v1.Pod: Get"
    ));
    assert!(
        slots_read_one_value("fail(): <VARIES> (x)", "fail(): Unknown[13] (x)"),
        "an index glued to a word is part of the word"
    );
    assert!(!slots_read_one_value(
        "inputs: <VARIES> <VARIES>",
        "inputs: [5(3KB)]"
    ));
    assert!(!slots_read_one_value(
        "inputs: <VARIES>",
        "inputs: 6(64MB)]"
    ));
    assert!(!slots_read_one_value(
        "{range_end:<VARIES> }",
        "{range_end:; }"
    ));
    assert_eq!(
        marked("{range_end:a; }", "{range_end:b; }"),
        "{range_end:<VARIES>; }",
        "a semicolon both values end with stays beside the slot"
    );
}

#[test]
fn unit_texts_key_reads_unit_texts_not_separators() {
    let key = |s: &str| unit_texts_key(s, &unit_spans(s));
    assert_eq!(key("mount <VARIES> done"), key("mount  <VARIES>   done"));
    assert_ne!(key("mount <VARIES> done"), key("mount <VARIES> failed"));
    let template = Template::widened("mount <VARIES> done".to_string());
    assert_eq!(template.units_key(), key("mount <VARIES> done"));
    assert_ne!(
        template.units_key(),
        Template::widened("umount <VARIES> done".to_string()).units_key()
    );
}

#[test]
fn an_arriving_line_without_quotes_reads_other_units_than_a_template_it_differs_from() {
    let template = Template::widened("mount <VARIES> done".to_string());
    let plain = make_line("mount vol-a done", vec![]);
    let mut arriving = ArrivingUnits::default();
    assert!(!arriving.read_other_units_than(&plain, &template));
    assert_eq!(
        arriving.units_key_without_quotes(&plain),
        Some(unit_texts_key(
            plain.normalized(),
            &unit_spans(plain.normalized())
        ))
    );
    assert!(arriving.read_other_units_than(&plain, &template));

    let same = make_line("mount <VARIES> done", vec![]);
    let mut arriving = ArrivingUnits::read(&same);
    assert!(!arriving.read_other_units_than(&same, &template));

    let quoted = make_line(r#"mount "vol-a" done"#, vec![]);
    let mut arriving = ArrivingUnits::read(&quoted);
    assert_eq!(arriving.units_key_without_quotes(&quoted), None);
    assert!(!arriving.read_other_units_than(&quoted, &template));
}

#[test]
fn a_quoted_line_with_another_plain_word_does_not_join_through_slots() {
    let mut group = PatternGroup::new(make_line("mount <VARIES> done", vec![]), 0);
    group.template = Template::widened(group.template().to_string());
    let line = make_line(r#"mount "vol-a" failed"#, vec![]);
    assert!(!group.joins_through_slots(&line, &mut ArrivingUnits::default(), 83));
    let mut read = ArrivingUnits::read(&line);
    assert!(!group.joins_through_slots(&line, &mut read, 83));
}

#[test]
fn a_host_takes_a_founder_through_its_slots_only_under_the_same_anchor() {
    let mut host = PatternGroup::new(make_line("mount <VARIES> done", vec![]), 0);
    host.template = Template::widened(host.template().to_string());
    let guest = PatternGroup::new(make_line(r#"mount "vol-a" done"#, vec![]), 1);
    assert!(host.takes_founder_of(&guest, 83));
    let mut elsewhere = make_line(r#"mount "vol-a" done"#, vec![]);
    elsewhere.anchor = 7;
    assert!(!host.takes_founder_of(&PatternGroup::new(elsewhere, 1), 83));
}

#[test]
fn the_candidate_index_engages_once_the_groups_pass_its_size() {
    let mut f = make_folder();
    let line = |i: usize| {
        format!(
            "{} {} {}",
            distinct_word(3 * i),
            distinct_word(3 * i + 1),
            distinct_word(3 * i + 2)
        )
    };
    for i in 0..candidates::GROUPS_BEFORE_INDEXING {
        f.process_line(&line(i)).unwrap();
    }
    assert_eq!(f.buffer.len(), candidates::GROUPS_BEFORE_INDEXING);
    assert!(!f.candidates.engaged());
    f.process_line(&line(candidates::GROUPS_BEFORE_INDEXING))
        .unwrap();
    assert!(f.candidates.engaged());
}
