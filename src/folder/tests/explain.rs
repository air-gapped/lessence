//! What `--explain` records about the group a founder came closest to.

use super::*;

#[test]
fn explain_records_the_nearest_group_and_the_first_differing_token() {
    let groups = fold_with(
        explain_config(),
        &["req took 111 ms", "req took 222 ms", "req took 333 sec"],
    );
    let founded = groups.last().unwrap();
    let nearest = founded
        .nearest
        .as_ref()
        .expect("a miss records its nearest group");
    assert_eq!(nearest.group_line_no, 1);
    assert!(
        nearest.score > 50.0 && nearest.score < 100.0,
        "score={}",
        nearest.score
    );
    let diff = nearest.first_diff.as_ref().expect("the lines differ");
    assert_eq!(
        diff.ours, "sec",
        "the same shape up to the unit: the lines differ first at the unit"
    );
    assert_eq!(diff.theirs, "ms");
    assert_eq!(&founded.founder[diff.at..diff.at + 3], "sec");
}

#[test]
fn explain_marks_a_line_the_word_rule_keeps_apart() {
    let groups = fold_with(
        explain_config(),
        &[
            "ace_reporter.reporter_fail(): Server Busy (http://h:8080/inform)",
            "ace_reporter.reporter_fail(): Server Reject (http://h:8080/inform)",
        ],
    );
    assert_eq!(groups.len(), 2, "two words in a slot are two events");
    let nearest = groups[1]
        .nearest
        .as_ref()
        .expect("a split records its nearest");
    assert!(
        nearest.word_split,
        "the word rule's split says so: {nearest:?}"
    );
    assert!(!nearest.slot_refused && !nearest.anchor_mismatch);

    let groups = fold_with(
        explain_config(),
        &[
            "task beta closed in region north",
            "task beta closed in region north, s.9",
        ],
    );
    let nearest = groups[1].nearest.as_ref().unwrap();
    assert!(!nearest.word_split, "a slot-check split is no word split");
    let json = serde_json::to_string(nearest).unwrap();
    assert!(!json.contains("word_split"), "{json}");
}

#[test]
fn explain_names_the_group_that_refused_not_the_closest_one() {
    let groups = fold_with(
        explain_config(),
        &[
            "task beta closed in region north",
            "task beta closed in region north, w.7",
            "task beta closed in region north, s.9",
        ],
    );
    assert_eq!(groups.len(), 3);
    let nearest = groups[2].nearest.as_ref().unwrap();
    assert!(nearest.slot_refused);
    assert_eq!(
        nearest.group_line_no, 1,
        "slot_refused points at the group whose slot check refused"
    );
}

#[test]
fn explain_marks_a_split_the_slot_check_refused_and_no_other() {
    let mut f = explaining_folder();
    f.process_line("task beta closed in region north").unwrap();
    f.process_line("task beta closed in region north, s.9")
        .unwrap();
    assert_eq!(f.buffer.len(), 2, "the slot check keeps the lines apart");
    assert!(f.buffer[1].refugee);
    assert!(
        f.buffer[1].nearest.as_ref().unwrap().slot_refused,
        "a line the slot check refused says so"
    );

    let mut f = explaining_folder();
    f.process_line("req took 111 ms").unwrap();
    f.process_line("req took 333 sec").unwrap();
    let founded = f.buffer.last().unwrap();
    assert!(!founded.refugee);
    let nearest = founded
        .nearest
        .as_ref()
        .expect("a miss records its nearest");
    assert!(!nearest.slot_refused, "an ordinary split is not marked");
    let json = serde_json::to_string(nearest).unwrap();
    assert!(!json.contains("slot_refused"), "{json}");
}

#[test]
fn explain_leaves_the_first_group_and_hash_hits_unexplained() {
    let groups = fold_with(explain_config(), &["alpha one"]);
    assert!(
        groups[0].nearest.is_none(),
        "nothing to compare the first line against"
    );
    let groups = fold_with(explain_config(), &["alpha one", "alpha one"]);
    assert_eq!(groups.len(), 1, "identical line joins by hash");
    assert!(
        groups[0].nearest.is_none(),
        "a group that was joined, not founded, has no nearest"
    );
}

#[test]
fn explain_score_is_the_highest_across_the_whole_buffer() {
    let groups = fold_with(
        explain_config(),
        &[
            "zzz zzz zzz zzz",
            "req took 111 ms",
            "yyy yyy yyy yyy",
            "req took 333 sec",
        ],
    );
    let nearest = groups.last().unwrap().nearest.as_ref().unwrap();
    assert_eq!(
        nearest.group_line_no, 2,
        "the scan goes past the first candidate to the closest group"
    );
}

#[test]
fn explain_first_diff_reports_a_surplus_token_when_one_line_is_a_prefix() {
    let groups = fold_with(
        explain_config(),
        &["req took 111 ms", "req took 222 ms retrying"],
    );
    let founded = groups.last().unwrap();
    let diff = founded
        .nearest
        .as_ref()
        .unwrap()
        .first_diff
        .as_ref()
        .unwrap();
    assert_eq!(diff.ours, "retrying");
    assert_eq!(diff.theirs, "");
    assert_eq!(&founded.founder[diff.at..], "retrying");
}

#[test]
fn explain_off_emits_no_nearest_field() {
    let mut f = make_folder();
    f.process_line("req took 111 ms").unwrap();
    f.process_line("totally unrelated").unwrap();
    assert!(f.buffer[1].nearest.is_none());
    let group = f.buffer.pop().unwrap();
    let json = f
        .format_group_json(&group, f.masked_rollup(BTreeMap::new()))
        .unwrap();
    assert!(!json.contains("nearest"), "{json}");
}

#[test]
fn anchor_mismatch_is_set_only_when_the_anchors_differ() {
    let groups = fold_with(
        explain_config(),
        &[
            r#"[2026-08-16 14:08:34 +0200] ::ffff - "GET /login/ HTTP/1.1" 200 17450.949"#,
            r#"[2026-08-16 14:08:31 +0200] ::ffff - "GET /admin/ HTTP/1.1" 200 14502.251"#,
        ],
    );
    assert_eq!(groups.len(), 2, "different endpoints found separate groups");
    assert!(groups[1].nearest.as_ref().unwrap().anchor_mismatch);

    let groups = fold_with(explain_config(), &["req took 111 ms", "req took 333 sec"]);
    assert_eq!(groups.len(), 2);
    assert!(!groups[1].nearest.as_ref().unwrap().anchor_mismatch);
}

#[test]
fn explain_annotates_records_and_changes_no_group() {
    let lines = [
        "worker 1 started job alpha",
        "worker 2 started job beta",
        "worker 3 started job gamma",
        "cache miss for key users",
        "cache miss for key orders",
        "disk full on volume data",
    ];
    let run = |explain: bool| {
        let mut f = PatternFolder::new(Config {
            thread_count: Some(1),
            output_format: OutputFormat::Json,
            explain,
            ..Config::default()
        });
        for line in lines {
            f.process_line(line).unwrap();
        }
        f.finish()
            .unwrap()
            .iter()
            .map(|record| {
                let mut v: serde_json::Value = serde_json::from_str(record).unwrap();
                v.as_object_mut().unwrap().remove("nearest");
                v
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        run(true),
        run(false),
        "--explain is read-only diagnostics: folding is unchanged"
    );
}
