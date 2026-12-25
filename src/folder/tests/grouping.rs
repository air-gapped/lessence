//! Which lines arrive in one group, and how groups absorb one another.

use super::*;

#[test]
fn ids_in_paths_leave_one_path_slot() {
    let groups = fold_to_the_end(&[
        "read /srv/fern-20261201T000000Z/db ok",
        "read /srv/moss/db ok",
    ]);
    assert_eq!(groups.len(), 1);
}

#[test]
fn an_inserted_value_varies_against_the_members_that_lack_it() {
    let r = rollup_of(&[
        "worker started handling batch alpha beta gamma delta",
        "worker started 7 handling batch alpha beta gamma delta",
        "worker started handling batch alpha beta gamma delta",
    ]);
    assert_eq!(
        r[VARIES].samples,
        vec![ABSENT, "7"],
        "the inserted value is a slot of its own, absent from the members without it: {r:?}"
    );
    assert_eq!(r[VARIES].counts, Some(vec![2, 1]));
}

#[test]
fn compact_json_lines_differing_in_one_field_value_fold_into_one_group() {
    let lines: Vec<String> = [
        "redis-sentinel",
        "redis-sentinel-wiki",
        "redis-sentinel-wiki-prod",
        "redis-sentinel-wiki-prod-eu",
        "redis-sentinel-wiki-prod-eu-west",
        "redis-sentinel-wiki-prod-eu-west-a",
        "redis-sentinel-wiki-prod-eu-west-b",
    ]
    .iter()
    .map(|app| format!(r#"{{"application":"{app}","level":"info","msg":"Update successful"}}"#))
    .collect();
    let out = render_json(&lines);
    assert_eq!(
        out.len(),
        1,
        "seven records differing only in `application` fold into one group, \
         whatever the length of the value: {out:?}"
    );
}

#[test]
fn compact_json_lines_differing_in_one_numeric_field_fold_into_one_group() {
    let lines: Vec<String> = ["4", "82", "123", "4567"]
        .iter()
        .map(|ms| format!(r#"{{"msg":"Reconciliation completed","diff_ms":{ms}}}"#))
        .collect();
    assert_eq!(
        fold(&lines).len(),
        1,
        "a latency crossing 100 ms must not change how the line folds"
    );
}

#[test]
fn command_options_keep_operations_apart_and_trace_variation_truthful() {
    let mut lines = Vec::new();
    for worker in [
        "cedar", "birch", "cedar", "alder", "maple", "rowan", "aspen", "larch",
    ] {
        for (operation, option, argument) in [
            ("inspect", "-t", "aabbccddeeff00112233445566778899aabbccdd"),
            (
                "restore",
                "--force",
                "11223344556677889900aabbccddeeff11223344",
            ),
            (
                "compare",
                "--names",
                "aabbccddeeff00112233445566778899aabbccdd..11223344556677889900aabbccddeeff11223344",
            ),
        ] {
            lines.push(format!(
                r#"[pod/repo-worker-6789bcdf7-x2z4w/worker] {{"args":"[depot {operation} {option} {argument}]","dir":"/tmp/repo/74ac195d-3097-4be6-b28c-c95067e201ab","level":"info","msg":"Trace","operation_name":"exec depot","time":"2026-09-16T06:01:00Z","time_ms":4.5,"worker":"{worker}"}}"#
            ));
        }
    }
    let groups = fold_to_the_end(&lines);
    assert_eq!(groups.len(), 3);
    for group in &groups {
        assert_eq!(group.count, 8);
        let template = &group.template;
        assert!(
            template.contains(r#""operation_name":"exec depot""#),
            "{template}"
        );
        assert!(template.contains(r#""worker":<VARIES>"#), "{template}");
        let rollup = &group.rollup;
        assert_eq!(
            rollup[VARIES].samples,
            [
                r#""cedar""#,
                r#""alder""#,
                r#""aspen""#,
                r#""birch""#,
                r#""larch""#,
                r#""maple""#,
                r#""rowan""#
            ]
        );
        assert_eq!(rollup[VARIES].counts, Some(vec![2, 1, 1, 1, 1, 1, 1]));
        assert!(
            rollup["PATH"]
                .samples
                .iter()
                .all(|value| !value.starts_with('-'))
        );
    }
}

#[test]
fn two_small_integers_are_one_shape_and_stay_on_the_line() {
    let groups = fold(&[
        "Aug 26 09:24:57 gasida chrony-gps-toff[5097]: INFO GPS mode 3 -> 2",
        "Aug 26 09:24:59 gasida chrony-gps-toff[5097]: INFO GPS mode 2 -> 3",
        "Aug 26 11:39:28 gasida chrony-gps-toff[5097]: INFO GPS mode 3 -> 1",
    ]);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].template,
        "<TIMESTAMP> <HOST> chrony-gps-toff[<PID>]: INFO GPS mode <VARIES> -> <VARIES>",
        "small integers stay literal, but no longer keep a short line from folding"
    );
    assert_eq!(groups[0].rollup[VARIES].counts, Some(vec![3, 2, 1]));
}

#[test]
fn pci_identity_survives_variation_on_either_side_without_added_spaces() {
    let address = "0000:2a:00.3";
    for (first, next) in [
        ("usb-0000:2a:00.3/input0", "usb-0000:2a:00.3/input1"),
        ("left-0000:2a:00.3/path", "right-0000:2a:00.3/path"),
        ("left-0000:2a:00.3/input0", "right-0000:2a:00.3/input1"),
        (
            r#"path="left-0000:2a:00.3/input0""#,
            r#"path="right-0000:2a:00.3/input1""#,
        ),
        (
            "usb-0000:2a:00.3/input0 ready",
            "ready usb-0000:2a:00.3/input1",
        ),
    ] {
        let mut template = first.to_string();
        for (at, len) in spans_of(first, next).into_iter().rev() {
            template.replace_range(at..at + len, VARIES_MARK);
        }
        assert!(template.contains(address), "{first} vs {next}: {template}");
        assert!(template.contains(VARIES_MARK), "{template}");
        if !first.contains(' ') {
            assert!(!template.contains(' '), "{template}");
        }
    }
}

#[test]
fn a_token_ending_in_a_small_integer_folds_with_its_siblings() {
    let lines: Vec<String> = [1, 2, 1]
        .iter()
        .map(|slot| format!(
            "Aug 25 02:29:46 USW16PoE user.info : cfgmtd[939]: cfgmtd.cfgmtd_do_write(): Phase2: Verify OK on slot[{slot}]"
        ))
        .collect();
    let groups = fold(&lines);
    assert_eq!(groups.len(), 1);
    assert!(
        groups[0].template.ends_with("Verify OK on slot[<VARIES>]"),
        "{}",
        groups[0].template
    );
    let r = &groups[0].rollup;
    assert_eq!(
        r[VARIES].samples,
        vec!["1", "2"],
        "slot[1] and slot[2] fold into one group"
    );
    assert_eq!(r[VARIES].counts, Some(vec![2, 1]));
}

#[test]
fn short_prose_request_keeps_identity_when_neighboring_fields_vary() {
    let lines: Vec<String> = [
        "cedar", "birch", "cedar", "alder", "maple", "rowan", "aspen", "larch",
    ]
    .iter()
    .map(|worker| format!(r#"{{"request":"GET http://worker.example/items/42","worker":"{worker}","level":"info","message":"request finished"}}"#))
    .collect();
    let groups = fold_to_the_end(&lines);
    assert_eq!(groups.len(), 1);
    let group = &groups[0];
    assert!(
        group
            .template
            .contains(r#""request":"GET http://<HOST>/items/<N>""#),
        "{}",
        group.template
    );
    let rollup = &group.rollup;
    assert_eq!(
        rollup[VARIES].samples,
        [
            r#""cedar""#,
            r#""alder""#,
            r#""aspen""#,
            r#""birch""#,
            r#""larch""#,
            r#""maple""#,
            r#""rowan""#
        ]
    );
    assert_eq!(rollup[VARIES].counts, Some(vec![2, 1, 1, 1, 1, 1, 1]));
}

#[test]
fn a_merged_group_shows_the_later_last_line() {
    let a = word_family(GREEK, ORDINALS);
    let b = word_family(RADIO, COLOURS);
    let last_line_no = |lines: &[String]| {
        let out = render_json(lines);
        assert_eq!(out.len(), 1, "{out:?}");
        out[0]["last"]["line_no"].as_u64().unwrap()
    };
    let mut a_last = [a.clone(), b.clone()].concat();
    a_last.push(a[1].clone());
    assert_eq!(
        last_line_no(&a_last),
        27,
        "alpha founded first and its last member is the later one"
    );
    assert_eq!(
        last_line_no(&[a, b].concat()),
        26,
        "alpha founded first but kilo's last member is the later one"
    );
}

#[test]
fn three_converging_groups_merge_into_one() {
    let lines = [
        word_family(GREEK, ORDINALS),
        word_family(RADIO, COLOURS),
        word_family(TREES, PLANETS),
    ]
    .concat();
    assert_eq!(
        fold_with(json_config(), &lines).len(),
        39,
        "every line says other words as it arrives"
    );
    let out = render_json(&lines);
    assert_eq!(
        out.len(),
        1,
        "three families converge on one template: {out:?}"
    );
    assert_eq!(out[0]["count"], 39);
}

#[test]
fn absorb_uses_position_to_break_equal_source_line_numbers() {
    let make = |text: &str, source: u32, position: usize| {
        PatternGroup::new_at(
            make_line(text, vec![]),
            position,
            LineLocation::new(SourceId(source), 4),
            Recording::Counting,
        )
    };
    let mut first = make("svc alpha", 1, 0);
    let second = make("svc beta", 2, 1);
    first.template = Template::new("svc <VARIES>");
    let mut second = second;
    second.template = first.template.clone();
    first.absorb(second);
    assert_eq!(first.last().normalized(), "svc beta");
}

#[test]
fn absorb_keeps_the_founder_when_a_guest_has_lower_line_numbers_from_another_source() {
    let mut host = PatternGroup::new_at(
        make_line("svc alpha", vec![]),
        0,
        LineLocation::new(SourceId(1), 50),
        Recording::Counting,
    );
    let mut guest = PatternGroup::new_at(
        make_line("svc beta", vec![]),
        1,
        LineLocation::new(SourceId(2), 1),
        Recording::Counting,
    );
    guest.template = Template::new("svc <VARIES>");
    guest.add_line_at(
        make_line("svc gamma", vec![]),
        LineLocation::new(SourceId(2), 2),
        2,
        &[],
    );
    host.template = guest.template.clone();
    host.absorb(guest);
    assert_eq!(host.first().normalized(), "svc alpha");
    assert_eq!(host.last().normalized(), "svc gamma");
    assert_eq!((host.last_source_id, host.last_line_no), (SourceId(2), 2));
}

#[test]
fn parallel_detection_moves_buffered_strings_in_input_order() {
    for thread_count in [None, Some(2)] {
        let mut f = PatternFolder::new(Config {
            thread_count,
            ..Config::default()
        });
        f.process_line("worker heartbeat").unwrap();
        f.process_line("worker heartbeat").unwrap();
        let first = f.batch_buffer[0].0.as_ptr();
        let last = f.batch_buffer[1].0.as_ptr();

        f.process_batch().unwrap();

        assert_eq!(f.buffer[0].first().original.as_ptr(), first);
        assert_eq!(f.buffer[0].last().original.as_ptr(), last);
    }
}

#[test]
fn a_located_line_after_an_unlocated_one_keeps_its_own_location() {
    let mut f = PatternFolder::new(Config {
        thread_count: Some(2),
        ..Config::default()
    });
    f.process_line("alpha unlocated event").unwrap();
    f.process_line_at("zeta located record here", Some(SourceId(1)), 7)
        .unwrap();
    f.process_batch().unwrap();
    let located = f
        .buffer
        .iter()
        .find(|g| g.first().normalized().starts_with("zeta"))
        .expect("the located line founds its own group");
    assert_eq!(
        (located.first_source_id, located.first_line_no),
        (SourceId(1), 7)
    );
    let unlocated = f
        .buffer
        .iter()
        .find(|g| g.first().normalized().starts_with("alpha"))
        .expect("the unlocated line founds its own group");
    assert_eq!(unlocated.first_source_id, SourceId::STDIN);
}

#[test]
fn an_earlier_founder_keeps_its_later_last_member() {
    let a = word_family(GREEK, ORDINALS);
    let mut lines = [a.clone(), word_family(RADIO, COLOURS)].concat();
    lines.push(a[12].clone());
    assert_eq!(
        fold_with(json_config(), &lines).len(),
        26,
        "the last line is a copy of an earlier one"
    );
    let out = render_json(&lines);
    assert_eq!(out.len(), 1, "{out:?}");
    let record = &out[0];
    assert_eq!(record["count"], 27);
    assert_eq!(record["first"]["line_no"], 1);
    assert_eq!(record["last"]["line_no"], 27);
    assert_eq!(record["last"]["line"], a[12]);
}

#[test]
fn converging_groups_from_one_batch_end_on_the_true_last_member() {
    let mut f = PatternFolder::new(Config {
        thread_count: None,
        output_format: OutputFormat::Json,
        ..Config::default()
    });
    let lines = [word_family(GREEK, ORDINALS), word_family(RADIO, COLOURS)].concat();
    for line in &lines {
        f.process_line(line).unwrap();
    }
    f.process_batch().unwrap();
    assert_eq!(f.buffer.len(), 26);
    assert!(
        f.buffer[0].position < f.buffer[1].position,
        "every batch line takes its own position, as it would one at a time"
    );
    assert_ne!(
        f.buffer[0].last_line_no, f.buffer[1].last_line_no,
        "every batch line carries its own line number"
    );
    let out = f.finish().unwrap();
    assert_eq!(out.len(), 1);
    let record: serde_json::Value = serde_json::from_str(&out[0]).unwrap();
    assert_eq!(record["count"], 26);
    assert_eq!(record["last"]["line"], lines[25]);
    assert_eq!(record["last"]["line_no"], 26);
}

#[test]
fn distillation_keeps_converging_groups_separate_until_selection() {
    let config = Config {
        thread_count: Some(1),
        group_sink: GroupSink::RecordDistillMembers {
            members_per_group: 1,
        },
        ..Config::default()
    };
    let lines = [word_family(GREEK, ORDINALS), word_family(RADIO, COLOURS)].concat();
    assert_eq!(fold_with(config.clone(), &lines).len(), 26);
    let mut f = PatternFolder::new(config);
    for line in &lines {
        f.process_line(line).unwrap();
    }
    f.finish().unwrap();
    assert_eq!(
        f.distill_groups.len(),
        2,
        "each word family folds as the default run folds it, and the two converged families stay apart"
    );
    assert_eq!(f.distill_groups[0].template, f.distill_groups[1].template);
}

#[test]
fn a_group_holds_every_member_below_and_past_min_collapse() {
    let text = "cache warm pass done";
    let mut group = PatternGroup::new(plain_line(text), 0);
    for line_no in 1..6 {
        group.add_line(plain_line(text), line_no);
        assert_eq!(group.lines.len(), group.count());
    }
    assert_eq!(group.count(), 6);
}

#[test]
fn absorbing_two_full_groups_past_min_collapse_keeps_every_member() {
    let text = "cache warm pass done";
    let mut group = PatternGroup::new(plain_line(text), 0);
    group.add_line(plain_line(text), 1);
    let mut other = PatternGroup::new_at(
        plain_line(text),
        1,
        LineLocation::new(SourceId::STDIN, 5),
        Recording::Counting,
    );
    other.add_line(plain_line(text), 6);
    group.absorb(other);
    assert_eq!(group.count(), 4);
    assert_eq!(group.lines.len(), 4);
}

#[test]
fn a_glued_founder_keeps_the_plain_lines_apart_in_reversed_order() {
    let groups = fold(&[
        "pci slot x-0000:41:00.0 link is up and ready for traffic now",
        "pci slot 0000:41:00.0 link is up and ready for traffic now",
        "pci slot 0000:41:00.0 link is up and ready for traffic now",
    ]);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].count, 1);
    assert_eq!(groups[1].count, 2);
}

#[test]
fn a_member_line_is_judged_against_the_founder_not_the_template() {
    let widened = r#"{"s":{"seenRevision":<VARIES>}}"#;
    let member = r#"{"s":{"seenRevision":2}}"#;
    assert!(
        Template::new(widened)
            .admit(r#"{"s":{"phase":"Returned"}}"#, member)
            .is_err()
    );
    assert_eq!(
        Template::new(widened)
            .edits_for(r#"{"s":{"seenRevision":1}}"#, member, &mut None, &mut None)
            .ok(),
        template_edits(widened, member)
    );
}

#[test]
fn numbered_copies_of_one_program_still_fold() {
    let groups = fold_to_the_end(&[
        "ceph-mon: osd.1 reported failed by osd.9",
        "ceph-mon: osd.4 reported failed by osd.9",
        "ceph-mon: osd.1 reported failed by osd.9",
    ]);
    assert_eq!(
        groups.len(),
        1,
        "{:?}",
        groups.iter().map(|g| &g.template).collect::<Vec<_>>()
    );
}

#[test]
fn a_line_whose_separators_differ_founds_its_own_group() {
    let groups = fold(&["[cfg] {", "[cfg]     },", "[cfg] }"]);
    assert_eq!(groups.len(), 3);
    for group in &groups {
        assert_eq!(group.template, group.founder);
    }
}

#[test]
fn a_group_founded_by_a_refused_line_takes_only_copies_of_its_founder() {
    let mut f = make_folder();
    for l in [
        "job alpha finished in zone east",
        "job alpha finished in zone east, w.7",
    ] {
        f.process_line(l).unwrap();
    }
    assert_eq!(f.buffer.len(), 2);
    assert!(!f.buffer[0].refugee);
    assert!(
        f.buffer[1].refugee,
        "the first group fits the line but cannot show it truly"
    );
    f.process_line("job gamma finished in zone east, w.7")
        .unwrap();
    f.process_line("job alpha finished in zone east, w.7")
        .unwrap();
    assert_eq!(
        f.buffer[1].count(),
        2,
        "an exact copy joins the refused line"
    );
    assert_eq!(
        f.buffer.len(),
        3,
        "any other line founds a group of its own"
    );
}

#[test]
fn a_group_founded_by_a_refused_line_is_never_absorbed_or_absorbing() {
    let group = |founder: &str, template: &str, refugee: bool| {
        let mut g = PatternGroup::new(make_line(founder, vec![]), 0);
        g.template = Template::widened(template.to_string());
        g.refugee = refugee;
        g
    };
    let covering = |host_refugee: bool, guest_refugee: bool| {
        let mut f = make_folder();
        f.buffer.push(group(
            r#"job "a.1" done in 5"#,
            "job <VARIES> done in 5",
            host_refugee,
        ));
        f.buffer.push(group(
            r#"job "b.2" done in 5"#,
            r#"job "b.2" done in 5"#,
            guest_refugee,
        ));
        f.template_covering(0, 1)
    };
    assert_eq!(
        covering(false, false).as_deref(),
        Some("job <VARIES> done in 5")
    );
    assert_eq!(covering(false, true), None);
    assert_eq!(covering(true, false), None);
}

#[test]
fn a_group_keeps_the_most_severe_level_of_its_members_through_joins_and_absorbs() {
    use crate::briefing::Level;
    let leveled = |level| {
        let mut line = make_line("job done", vec![]);
        line.level = level;
        line
    };
    let mut group = PatternGroup::new(leveled(Some(Level::Info)), 0);
    group.add_line(leveled(Some(Level::Warn)), 1);
    assert_eq!(group.level, Some(Level::Warn));
    group.absorb(PatternGroup::new(leveled(Some(Level::Error)), 2));
    assert_eq!(group.level, Some(Level::Error));
    group.add_line(leveled(None), 3);
    group.add_line(leveled(Some(Level::Debug)), 4);
    assert_eq!(
        group.level,
        Some(Level::Error),
        "a milder member changes nothing"
    );
}

#[test]
fn differs_only_in_numbers_reads_bare_numbers_and_nothing_else() {
    use super::differs_only_in_numbers as d;
    assert!(d(r#"{"size":89,"n":0}"#, r#"{"size":95,"n":0}"#));
    assert!(d(r#"{"size":<NUMBER>,"n":0}"#, r#"{"size":41,"n":7}"#));
    assert!(d("took 5 ms", "took 12 ms"));
    assert!(!d("took 5 ms", "took 5 sec"), "a word differs");
    assert!(!d("worker onStartup 1", "worker onShutdown 1"));
    assert!(
        !d("disk sda1 full", "disk sda2 full"),
        "a digit glued to a letter is a word"
    );
    assert!(
        !d("version 1.2 up", "version 1.3 up"),
        "a dotted run is not a bare number"
    );
    assert!(!d("id x_1 up", "id x_2 up"));
    assert!(
        !d("id 1-a up", "id 2-a up"),
        "a dash glued after is not bare"
    );
    assert!(!d("size -1 n", "size 41 n"), "a sign is a word difference");
    assert!(
        !d("took 5 ms", "took 5 ms extra"),
        "both lines must end together"
    );
    assert!(!d("took 5 ms extra", "took 5 ms"));
    assert!(!d("<NUMBER>x", "5x"), "a glued placeholder is not a number");
    assert!(d("5", "<NUMBER>"), "a number at either end of the line");
    assert!(!d("x < y", "x 5 y"), "a lone < is text, not a number");
}

#[test]
fn a_refused_line_joins_a_refugee_that_differs_from_it_only_in_a_number() {
    let mut f = make_folder();
    for l in [
        "job alpha finished in zone east size 41",
        "job alpha finished in zone east, size 89",
        "job alpha finished in zone east, size 95",
    ] {
        f.process_line(l).unwrap();
    }
    assert_eq!(f.buffer.len(), 2, "the second refused line joins the first");
    assert!(f.buffer[1].refugee, "the twin group stays a refugee");
    assert_eq!(f.buffer[1].count(), 2);
    assert!(
        f.buffer[1].template().contains(VARIES_MARK),
        "{}",
        f.buffer[1].template()
    );
    f.process_line("job alpha finished in zone east, south size 95")
        .unwrap();
    assert_eq!(f.buffer.len(), 3, "a word difference never joins a refugee");
    f.process_line("job alpha finished in zone east, size 7")
        .unwrap();
    assert_eq!(f.buffer[1].count(), 3);
}

#[test]
fn a_line_no_group_refused_never_joins_a_numeric_twin_refugee() {
    let mut f = make_folder();
    f.process_line("zebra herd 41 crossed the quokka ford")
        .unwrap();
    f.buffer[0].refugee = true;
    let founder = f.buffer[0].first();
    let (skeleton, hash) = (number_skeleton(founder.normalized()), founder.hash);
    f.refugee_twins.entry(skeleton).or_default().push(hash);
    f.process_line("zebra herd 95 crossed the quokka ford")
        .unwrap();
    assert_eq!(
        f.buffer.len(),
        2,
        "only a line a group refused as a false claim looks for a twin refugee"
    );
}

#[test]
fn number_skeleton_is_shared_by_lines_that_differ_only_in_numbers() {
    assert_eq!(number_skeleton("size 89 ok"), number_skeleton("size 5 ok"));
    assert_eq!(
        number_skeleton("size 89 ok"),
        number_skeleton("size <NUMBER> ok")
    );
    assert_ne!(number_skeleton("size 89 ok"), number_skeleton("size 89 no"));
    assert_ne!(number_skeleton("disk sda1"), number_skeleton("disk sda2"));
    assert_eq!(number_skeleton("a <b> 5 c"), number_skeleton("a <b> 61 c"));
    assert_ne!(
        number_skeleton("x < y"),
        number_skeleton("x 5 y"),
        "a lone < is text, not a number"
    );
    assert_eq!(
        number_skeleton("t 12,34 u"),
        number_skeleton("t 7,8 u"),
        "two numbers in a row"
    );
    assert_ne!(number_skeleton("t 12,34 u"), number_skeleton("t 7,8x u"));
    assert_ne!(
        number_skeleton("t 5x u"),
        number_skeleton("t 6x u"),
        "a glued number is a word"
    );
    assert_ne!(number_skeleton("a <b> 5 c"), number_skeleton("a <d> 5 c"));
    assert_eq!(
        number_skeleton("size 89 ok"),
        number_skeleton("size \u{0} ok"),
        "a number reads as one mark, the same byte whatever its digits"
    );
}

#[test]
fn a_twin_edit_covers_the_number_and_nothing_glued_after_it() {
    let template = r"in <PATH>:36\nStack trace";
    let at = template.find("36").unwrap();
    let number = [Edit::Vary { at, len: 2 }];
    assert!(edits_vary_only_numbers(template, &number));
    let word = [Edit::Vary {
        at,
        len: r"36\nStack".len(),
    }];
    assert!(
        !edits_vary_only_numbers(template, &word),
        "a slot over the number and the word after it is refused"
    );
    let short = [Edit::Vary { at: at + 1, len: 1 }];
    assert!(
        !edits_vary_only_numbers(template, &short),
        "half a number is not a number"
    );
    let marked = "size <VARIES> ok";
    let slot = [Edit::Vary {
        at: 5,
        len: VARIES_MARK.len(),
    }];
    assert!(
        edits_vary_only_numbers(marked, &slot),
        "a slot already there stays"
    );
    let open = [Edit::Open {
        at: 0,
        unit_with_separator: "x ".into(),
    }];
    assert!(!edits_vary_only_numbers(marked, &open));
}
