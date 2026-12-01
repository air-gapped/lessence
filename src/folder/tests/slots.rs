//! Aligning a member with a template and the slots the join opens.

use super::*;

#[test]
fn quoted_logfmt_lines_differing_in_one_field_value_fold_into_one_group() {
    let mut f = make_folder_json();
    for app in [
        "redis-sentinel",
        "redis-sentinel-wiki",
        "redis-sentinel-wiki-prod",
        "redis-sentinel-wiki-prod-eu",
        "redis-sentinel-wiki-prod-eu-west",
        "redis-sentinel-wiki-prod-eu-west-a",
        "redis-sentinel-wiki-prod-eu-west-b",
    ] {
        f.process_line(&format!(r#"level=info app="{app}" msg="sync""#))
            .unwrap();
    }
    assert_eq!(
        f.finish().unwrap().len(),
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
fn kept_suffix_ends_on_a_char_boundary() {
    assert_eq!(
        kept_affixes("v=\"", ",é\"", "v=\"blue,©\""),
        (3, 1),
        "`é` and `©` share their last byte; the kept suffix must not split them"
    );
}

#[test]
fn kept_affixes_keep_only_what_the_member_shares() {
    assert_eq!(kept_affixes("msg=", "", "msg=Connected"), (4, 0));
    assert_eq!(kept_affixes("10:", "", "11:08:43"), (0, 0));
    assert_eq!(
        kept_affixes("k8s:app.kubernetes.io/component=", "", "k8s:app=rook"),
        (4, 0),
        "cut back to the last delimiter the two share"
    );
    assert_eq!(kept_affixes("a=b:", ")", "a=c)"), (2, 1));
    assert_eq!(kept_affixes("slot[", "]", "slot[2]"), (5, 1));
    assert_eq!(kept_affixes("slot[", "]", "slot[2"), (5, 0));
    assert_eq!(
        kept_affixes("key=", "", "key="),
        (0, 0),
        "a member that is the prefix alone leaves no byte for the slot"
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
fn a_slot_keeps_both_quotes_of_a_pair_or_neither() {
    assert_eq!(
        marked(
            r#"pull image="cache:8.2.1" node=n1"#,
            r#"pull image="cache:8.2.7" node=n1"#
        ),
        r#"pull image="cache:<VARIES>" node=n1"#,
        "the closing quote stays out of the slot, paired with the opening one"
    );
    assert_eq!(
        marked(
            r#"x msg="Failed to sync the pod now" y"#,
            r#"x msg="Passed to sync the pod now" y"#
        ),
        r#"x msg="<VARIES> to sync the pod now" y"#,
        "a quoted sentence's opening quote stays beside the slot"
    );
    assert_eq!(
        marked(
            r#"x msg="sync failed for [alpha]" y"#,
            r#"x msg="sync failed for [beta]" y"#
        ),
        r#"x msg="sync failed for [<VARIES>]" y"#,
        "and its closing quote, with the closers before it"
    );
    assert_eq!(
        marked(
            r#"x err="failed for pod=a1(u)\"" pod="n/p""#,
            r#"x err="failed for pod=b2(u)\"" pod="n/p""#
        ),
        r#"x err="failed for pod=<VARIES>)\"" pod="n/p""#,
        "a backslash travels with the quote it escapes"
    );
    assert_eq!(
        marked(r#"x key="v1" y"#, r#"x key="v2" y"#),
        "x key=<VARIES> y",
        "a whole quoted value is covered whole"
    );
    assert_eq!(
        marked(r#"x image="cache:<VARIES>" y"#, r#"x image="other" y"#),
        r#"x image="<VARIES>" y"#,
        "a slot that widens keeps its quotes paired too"
    );
    assert_eq!(
        balance_quotes("[a]\"", "[b]", 1, 0),
        (1, 0),
        "a unit whose own quote has no partner, against a member without it, is left as it was"
    );
    assert!(!unpaired_quote(r#"a\"b\""#, 0, 6));
    assert!(unpaired_quote(r#"a\"b""#, 0, 5));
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
    let mut f = make_folder_json();
    for vol in [
        "xtables-lock",
        "host-sys",
        "run-nvidia",
        "dev-shm",
        "proc-mounts",
        "cfg-maps",
        "boot-env",
    ] {
        f.process_line(&format!(
            r#"I0914 09:34:56.988344  752362 reconciler_common.go:245] "operationExecutor.VerifyControllerAttachedVolume started for volume \"{vol}\" (UniqueName: \"kubernetes.io/host-path/fe082e26-f4ea-4de8-a42e-4c3b91c60916-{vol}\") pod \"gpu-feature-discovery-mrgp8\" (UID: \"fe082e26-f4ea-4de8-a42e-4c3b91c60916\") " pod="gpu-operator/gpu-feature-discovery-mrgp8""#
        ))
        .unwrap();
    }
    assert_eq!(
        groups(&f).len(),
        7,
        "each quoted name founds a group as it arrives"
    );
    let records = f.finish().unwrap();
    assert_eq!(
        records.len(),
        1,
        "seven names, past MAX_EVENT_WORDS, fold: {records:?}"
    );
    let record: serde_json::Value = serde_json::from_str(&records[0]).unwrap();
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
fn word_alignment_is_an_lcs_with_its_documented_tie_break() {
    let same = align_words(&["a", "b"], &["a", "b"]);
    assert_eq!(same, vec![Some(0), Some(1)]);
    let skip = align_words(&["a", "b", "c", "d"], &["a", "c", "d"]);
    assert_eq!(skip, vec![Some(0), None, Some(1), Some(2)]);
    let insert = align_words(&["x", "b", "y"], &["b"]);
    assert_eq!(insert, vec![None, Some(0), None]);
    let tie = align_words(&["a", "b"], &["b", "a", "c"]);
    assert_eq!(
        tie,
        vec![None, Some(0)],
        "a tie drops the left word first, the documented choice"
    );
    let rep = align_words(&["k", "v", "k", "w"], &["k", "w"]);
    assert_eq!(
        rep,
        vec![Some(0), None, None, Some(1)],
        "repeated words align in order, never crossing"
    );
    assert!(
        alignable(MAX_ALIGN_WORDS, MAX_ALIGN_WORDS - 1),
        "the cap is inclusive on both sides"
    );
    assert!(alignable(MAX_ALIGN_WORDS, 1));
    assert!(alignable(1, MAX_ALIGN_WORDS));
    assert!(!alignable(MAX_ALIGN_WORDS + 1, 1));
    assert!(!alignable(1, MAX_ALIGN_WORDS + 1));
    let bigger: Vec<&str> = std::iter::repeat_n("w", MAX_ALIGN_WORDS + 1).collect();
    let mut by_position = vec![None; MAX_ALIGN_WORDS + 1];
    by_position[0] = Some(0);
    assert_eq!(
        align_words(&bigger, &["v"]),
        by_position,
        "past the cap and outside the band, units pair by position"
    );
    assert_eq!(align_words(&["v"], &bigger), vec![Some(0)]);
}

#[test]
fn long_lines_align_within_the_band_and_no_further() {
    let over = MAX_ALIGN_WORDS + 1;
    assert!(alignable(over, over));
    assert!(alignable(over + 40, over + 40));
    assert!(alignable(over, over + ALIGN_BAND));
    assert!(alignable(over + ALIGN_BAND, over));
    assert!(!alignable(over, over + ALIGN_BAND + 1));
    assert!(!alignable(over + ALIGN_BAND + 1, over));
    assert!(
        alignable(MAX_ALIGN_WORDS, MAX_ALIGN_WORDS + ALIGN_BAND),
        "one side at the cap, the other past it: the band decides"
    );
    assert!(!alignable(
        MAX_ALIGN_WORDS,
        MAX_ALIGN_WORDS + ALIGN_BAND + 1
    ));
    assert!(
        alignable(MAX_ALIGN_WORDS, MAX_ALIGN_WORDS - ALIGN_BAND - 1),
        "both inside the cap: exact, whatever the difference"
    );
    let words: Vec<String> = (0..MAX_ALIGN_WORDS).map(|i| format!("w{i}")).collect();
    let full: Vec<&str> = words.iter().map(String::as_str).collect();
    let short: Vec<&str> = full[ALIGN_BAND + 1..].to_vec();
    let aligned = align_words(&full, &short);
    assert_eq!(
        aligned[..=ALIGN_BAND],
        vec![None; ALIGN_BAND + 1],
        "inside the cap the exact table runs, not the band"
    );
    for (i, slot) in aligned.iter().enumerate().skip(ALIGN_BAND + 1) {
        assert_eq!(*slot, Some(i - ALIGN_BAND - 1));
    }
}

#[test]
fn a_long_line_with_inserted_units_pairs_every_other_unit() {
    let words: Vec<String> = (0..400).map(|i| format!("u{i}")).collect();
    let line: Vec<&str> = words.iter().map(String::as_str).collect();
    for at in [0, 1, 199, 398, 399] {
        let mut shorter = line.clone();
        shorter.remove(at);
        let expect: Vec<Option<usize>> = (0..400)
            .map(|i| match i.cmp(&at) {
                std::cmp::Ordering::Less => Some(i),
                std::cmp::Ordering::Equal => None,
                std::cmp::Ordering::Greater => Some(i - 1),
            })
            .collect();
        assert_eq!(align_words(&line, &shorter), expect, "dropped at {at}");
        let back: Vec<Option<usize>> = (0..399).map(|i| Some(i + usize::from(i >= at))).collect();
        assert_eq!(align_words(&shorter, &line), back, "inserted at {at}");
    }
    let mut gap = line.clone();
    gap.drain(100..100 + ALIGN_BAND);
    let aligned = align_words(&line, &gap);
    assert_eq!(
        aligned.iter().filter(|a| a.is_none()).count(),
        ALIGN_BAND,
        "the band's whole width gone from one place leaves exactly those units unpaired"
    );
    assert!(aligned[100..100 + ALIGN_BAND].iter().all(Option::is_none));
    assert_eq!(aligned[100 + ALIGN_BAND], Some(100));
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
fn shared_affixes_keep_the_field_name_and_the_closing_brackets_only() {
    assert_eq!(shared_affixes("msg=Connecting", "msg=Connected"), (4, 0));
    assert_eq!(shared_affixes("slot[1]", "slot[2]"), (5, 1));
    assert_eq!(shared_affixes("on(1)", "on(22)"), (3, 1));
    assert_eq!(
        shared_affixes(r#""NodeName":"a""#, r#""NodeName":"b""#),
        (11, 0)
    );
    assert_eq!(shared_affixes("alpha", "beta"), (0, 0));
    assert_eq!(
        shared_affixes("k=", "k="),
        (0, 0),
        "the prefix stops one short of the whole word, so a value is never empty"
    );
    assert_eq!(shared_affixes("a=x", "a=x"), (2, 0));
    assert_eq!(
        shared_affixes("]]]", "]]]"),
        (0, 2),
        "the suffix stops one short too, even when every byte is a bracket"
    );
    assert_eq!(shared_affixes("x]]", "y]]"), (0, 2));
}

#[test]
fn shared_affixes_keep_the_text_glued_after_a_number() {
    assert_eq!(
        shared_affixes(r"a.php:36\nStack", r"a.php:112\nStack"),
        (6, 7),
        "the escaped newline and the word after it stay beside the number"
    );
    assert_eq!(
        shared_affixes(r"a.php:112\nStack", r"a.php:42\nStack"),
        (6, 7),
        "a last digit both numbers share stays in the slot"
    );
    assert_eq!(
        shared_affixes(r"a.php:<NUMBER>\nStack", r"a.php:36\nStack"),
        (6, 7)
    );
    assert_eq!(
        shared_affixes("at:36Stack", "at:112Stack"),
        (3, 0),
        "a letter glued to the digits makes a word, not a number"
    );
    assert_eq!(
        shared_affixes(r"at:36\nStack", r"at:x6\nStack"),
        (3, 0),
        "both values must be numbers"
    );
    assert_eq!(
        shared_affixes("ra0", "rai0"),
        (0, 0),
        "an interface name ending in a shared digit is a word: no tail is kept"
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
fn a_number_glued_to_a_bracket_is_a_unit_of_its_own() {
    let s = "port 1(enp3s0f1) up";
    assert_eq!(
        number_before_bracket_units(s, vec![(0, 4), (5, 11), (17, 2)]),
        vec![(0, 4), (5, 1), (6, 10), (17, 2)]
    );
    let s = "x (eth0) 12 y";
    assert_eq!(
        number_before_bracket_units(s, vec![(0, 1), (2, 6), (9, 2), (12, 1)]),
        vec![(0, 1), (2, 6), (9, 2), (12, 1)],
        "a bracket without a number, and a number without a bracket, stay whole"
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
fn shared_affix_bounds_bind_on_the_shorter_side() {
    assert!(alignable(MAX_ALIGN_WORDS - 1, MAX_ALIGN_WORDS));
    assert_eq!(
        shared_affixes("k=", "k=x"),
        (0, 0),
        "the whole shorter word is never a prefix"
    );
    assert_eq!(shared_affixes("k=x", "k="), (0, 0));
    assert_eq!(
        shared_affixes("]]", "]]]"),
        (0, 1),
        "brackets stop one short of the shorter word"
    );
    assert_eq!(shared_affixes("]]]", "]]"), (0, 1));
    assert_eq!(
        shared_affixes("f(())", "f((x))"),
        (3, 1),
        "prefix and suffix are kept together"
    );
    assert_eq!(shared_affixes("f((x))", "f(())"), (3, 1));
}

#[test]
fn word_alignment_drops_a_left_word_to_reach_a_later_match() {
    assert_eq!(
        align_words(&["a", "a"], &["b", "a", "a"]),
        vec![Some(1), Some(2)]
    );
    assert_eq!(
        align_words(&["a", "a"], &["b", "a", "b"]),
        vec![None, Some(1)]
    );
    assert_eq!(align_words(&["a"], &["b", "b", "a"]), vec![Some(2)]);
    assert_eq!(
        align_words(&["a", "z", "b"], &["b", "a"]),
        vec![None, None, Some(0)]
    );
    assert_eq!(
        align_words(&["a", "b"], &["x", "a", "b", "a", "b"]),
        vec![Some(1), Some(2)]
    );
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

mod alignment_properties {
    use super::*;
    use proptest::collection::vec as pvec;
    use proptest::prelude::*;

    fn exact_with_path(left: &[&str], right: &[&str]) -> (Vec<Option<usize>>, Vec<isize>) {
        let (rows, cols) = (left.len(), right.len());
        let mut lcs = vec![vec![0usize; cols + 1]; rows + 1];
        for i in (0..rows).rev() {
            for j in (0..cols).rev() {
                lcs[i][j] = if left[i] == right[j] {
                    lcs[i + 1][j + 1] + 1
                } else {
                    lcs[i + 1][j].max(lcs[i][j + 1])
                };
            }
        }
        let mut out = vec![None; rows];
        let mut path = vec![0isize];
        let (mut i, mut j) = (0, 0);
        while i < rows && j < cols {
            if left[i] == right[j] {
                out[i] = Some(j);
                i += 1;
                j += 1;
            } else if lcs[i + 1][j] >= lcs[i][j + 1] {
                i += 1;
            } else {
                j += 1;
            }
            path.push(j as isize - i as isize);
        }
        (out, path)
    }

    fn arb_pair() -> impl Strategy<Value = (Vec<&'static str>, Vec<&'static str>)> {
        const WORDS: [&str; 3] = ["a", "b", "c"];
        (
            pvec(0..3usize, 0..24),
            pvec((0..3u8, any::<prop::sample::Index>(), 0..3usize), 0..5),
        )
            .prop_map(|(base, edits)| {
                let left: Vec<&str> = base.iter().map(|&w| WORDS[w]).collect();
                let mut right = left.clone();
                for (op, at, w) in edits {
                    let n = right.len();
                    match op {
                        0 => right.insert(at.index(n + 1), WORDS[w]),
                        1 if n > 0 => {
                            right.remove(at.index(n));
                        }
                        _ if n > 0 => right[at.index(n)] = WORDS[w],
                        _ => {}
                    }
                }
                (left, right)
            })
    }

    proptest! {
        #[test]
        fn banded_alignment_is_the_exact_one_whenever_its_path_fits(
            (left, right) in arb_pair(),
            band in 1..4usize,
        ) {
            prop_assume!(left.len().abs_diff(right.len()) <= band);
            let (exact, path) = exact_with_path(&left, &right);
            prop_assert_eq!(&align_exact(&left, &right), &exact);
            let d = right.len() as isize - left.len() as isize;
            let (lo, hi) = (d.min(0) - band as isize, d.max(0) + band as isize);
            let banded = align_banded(&left, &right, band);
            if path.iter().all(|k| (lo..=hi).contains(k)) {
                prop_assert_eq!(&banded, &exact);
            }
            let mut last = None;
            for (i, slot) in banded.iter().enumerate() {
                if let Some(j) = *slot {
                    prop_assert_eq!(left[i], right[j], "any band pairs only equal words");
                    prop_assert!(last.is_none_or(|l| j > l), "any band pairs words in order");
                    last = Some(j);
                }
            }
        }

        #[test]
        fn a_band_as_wide_as_the_table_is_the_exact_alignment((left, right) in arb_pair()) {
            let band = left.len().max(right.len()).max(1);
            prop_assert_eq!(align_banded(&left, &right, band), align_exact(&left, &right));
        }
    }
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
fn a_kept_prefix_the_member_carries_whole_stays_whole_without_a_delimiter() {
    assert_eq!(
        kept_affixes("ab", "", "abc"),
        (2, 0),
        "the member has the whole prefix and a byte more, so the prefix stays whole with no delimiter to cut back to"
    );
}

#[test]
fn a_kept_suffix_leaves_the_slot_at_least_one_byte_of_the_member() {
    assert_eq!(
        kept_affixes("a=", "bc", "a=bc"),
        (2, 1),
        "a= and bc would cover all of a=bc: the suffix gives back b"
    );
    assert_eq!(kept_affixes("a=", "x", "a=x"), (2, 0));
    assert_eq!(
        kept_affixes("f(", "x)", "f(ax)"),
        (2, 2),
        "with room to spare the whole suffix is compared from its end"
    );
}

#[test]
fn an_escaped_quote_after_an_opening_quote_leaves_that_quote_unpaired() {
    assert!(
        unpaired_quote(r#""a\""#, 0, 4),
        "the quote at 0 is unescaped and the one at 3 is escaped: an odd unescaped count"
    );
}

#[test]
fn a_slot_starting_at_an_escaped_quote_does_not_take_the_backslash_before_it() {
    assert_eq!(
        balance_quotes(r#"a\"b"#, r#"a\"xx\"b"#, 2, 0),
        (3, 0),
        "the backslash belongs to the kept prefix, and the quote joins it"
    );
}

#[test]
fn a_slot_whose_only_quote_opens_it_keeps_that_quote_in_the_prefix() {
    assert_eq!(
        balance_quotes(r#"x"ab"#, r#"x"zz"ab"#, 1, 0),
        (2, 0),
        "the quote opens the slot, so it is read from the opening side, not taken as a closer"
    );
}

#[test]
fn closers_after_a_closing_quote_stop_one_byte_short_of_the_template() {
    assert_eq!(
        balance_quotes(r#"k="))""#, r#"k="a)))""#, 3, 0),
        (3, 2),
        "the quote and one ) join the suffix; the other ) stays, as the slot may not be empty"
    );
}

#[test]
fn closers_after_a_closing_quote_stop_one_byte_short_of_the_member() {
    assert_eq!(balance_quotes(r#"k="a)))""#, r#"k="))""#, 3, 0), (3, 2));
}

#[test]
fn an_opening_quote_at_the_slot_end_is_not_kept_beside_it() {
    assert_eq!(
        balance_quotes(r#"k=v"]"#, r#"k=v"zz]"#, 2, 1),
        (2, 1),
        "keeping the quote would empty the slot, so the slot stays as it was"
    );
}

#[test]
fn an_opening_quote_is_kept_only_where_the_member_has_a_byte_after_it() {
    assert_eq!(
        balance_quotes(r#"k="ab]"#, r#"k="]"#, 2, 1),
        (2, 1),
        "k=\" kept with ] would leave the four-byte member nothing for the slot"
    );
    assert_eq!(
        balance_quotes(r#"k="ab]"#, r#"j="xyz]"#, 2, 1),
        (2, 1),
        "a member that does not open the same way keeps nothing more either"
    );
}

#[test]
fn a_whole_quoted_value_is_cut_after_its_field_delimiter() {
    assert_eq!(
        balance_quotes(r#"k="v1")"#, "k=v2)", 4, 1),
        (2, 1),
        "neither quote can stay beside the slot: it covers the whole quoted value and the suffix keeps )"
    );
}

#[test]
fn a_suffix_holding_the_partner_quote_is_given_up_to_the_slot() {
    assert_eq!(
        balance_quotes(r#"a"b""#, "x", 0, 1),
        (0, 0),
        "the quotes pair only once the slot takes the suffix"
    );
}

#[test]
fn units_in_a_gap_pair_in_order_when_both_sides_have_as_many() {
    let tmpl = ["a", "x", "y", "c"];
    let mem = ["a", "p", "q", "c"];
    let aligned = [Some(0), None, None, Some(3)];
    assert_eq!(
        unit_ranges(&tmpl, &mem, &aligned),
        UnitRanges {
            stands_for: vec![Some((0, 1)), Some((1, 2)), Some((2, 3)), Some((3, 4))],
            unshown: vec![]
        }
    );
}

#[test]
fn a_gap_at_the_end_of_the_template_reads_the_rest_of_the_member() {
    let tmpl = ["a", "x"];
    let mem = ["a", "p", "q"];
    assert_eq!(
        unit_ranges(&tmpl, &mem, &[Some(0), None]),
        UnitRanges {
            stands_for: vec![Some((0, 1)), Some((1, 3))],
            unshown: vec![]
        }
    );
}

#[test]
fn a_slot_that_loses_only_its_suffix_still_widens() {
    assert_eq!(
        marked("a slot[<VARIES>] c", "a slot[2 c"),
        "a slot[<VARIES> c"
    );
}

#[test]
fn either_side_past_the_cap_makes_the_band_decide() {
    for (left_len, right_len, shift) in [
        (MAX_ALIGN_WORDS, MAX_ALIGN_WORDS + 4, 20),
        (MAX_ALIGN_WORDS + 4, MAX_ALIGN_WORDS, -20),
    ] {
        let (left, right) = shifted_lines(left_len, right_len, shift);
        let left: Vec<&str> = left.iter().map(String::as_str).collect();
        let right: Vec<&str> = right.iter().map(String::as_str).collect();
        let banded = align_banded(&left, &right, ALIGN_BAND);
        assert_ne!(
            banded,
            align_exact(&left, &right),
            "the exact path lies outside the band, so the two disagree"
        );
        assert_eq!(align_words(&left, &right), banded, "{left_len} {right_len}");
    }
}

#[test]
fn a_side_exactly_at_the_cap_is_still_aligned_exactly() {
    let (left, right) = shifted_lines(MAX_ALIGN_WORDS - 6, MAX_ALIGN_WORDS, 20);
    let left: Vec<&str> = left.iter().map(String::as_str).collect();
    let right: Vec<&str> = right.iter().map(String::as_str).collect();
    let exact = align_exact(&left, &right);
    assert_eq!(exact[0], Some(20));
    assert_ne!(exact, align_banded(&left, &right, ALIGN_BAND));
    assert_eq!(align_words(&left, &right), exact);
}

#[test]
fn a_path_on_the_edge_of_the_band_is_inside_it() {
    let (left, right) = shifted_lines(30, 30, ALIGN_BAND as isize);
    let left: Vec<&str> = left.iter().map(String::as_str).collect();
    let right: Vec<&str> = right.iter().map(String::as_str).collect();
    let exact = align_exact(&left, &right);
    assert_eq!(exact[0], Some(ALIGN_BAND));
    assert_eq!(align_banded(&left, &right, ALIGN_BAND), exact);
}

#[test]
fn a_line_joins_a_group_through_its_slots_only_under_the_same_anchor() {
    let mut group = PatternGroup::new(make_line("mount <VARIES> done", vec![]), 0);
    group.slot_units = Some(unit_spans(&group.template));
    let line = make_line(r#"mount "vol-a" done"#, vec![]);
    assert!(group.joins_through_slots(&line, &mut None, 83));
    let mut elsewhere = line.clone();
    elsewhere.anchor = 7;
    assert!(!group.joins_through_slots(&elsewhere, &mut None, 83));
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
fn two_long_lines_too_unlike_to_align_call_for_no_edit() {
    let words: Vec<String> = (0..300).map(|i| format!("w{i}")).collect();
    let template = words.join(" ");
    let longer = format!("{template} {}", words[..=ALIGN_BAND].join(" "));
    assert_eq!(template_edits(&template, &longer), None);
}

#[test]
fn a_slot_opens_only_where_the_run_is_set_apart_on_both_lines() {
    let open = |at: usize, text: &str| {
        Some(Edit::Open {
            at,
            unit_with_separator: text.to_string(),
        })
    };
    let member = ("a b c", [(0, 1), (2, 1), (4, 1)]);
    assert_eq!(
        slot_opening("abcdefg", &[(0, 3), (3, 4)], member.0, &member.1, 1, (1, 2)),
        None,
        "template units 0 and 1 touch: nowhere to put a unit between them"
    );
    assert_eq!(
        slot_opening(
            "abc defg",
            &[(0, 3), (4, 4)],
            member.0,
            &member.1,
            1,
            (1, 2)
        ),
        open(3, " <VARIES>")
    );
    let template = ("a c", [(0, 1), (2, 1)]);
    assert_eq!(
        slot_opening(
            template.0,
            &template.1,
            "ab c",
            &[(0, 1), (1, 1), (3, 1)],
            1,
            (1, 2)
        ),
        None,
        "the run touches the member unit before it"
    );
    assert_eq!(
        slot_opening(
            template.0,
            &template.1,
            "a bc",
            &[(0, 1), (2, 1), (3, 1)],
            1,
            (1, 2)
        ),
        None,
        "the run touches the member unit after it"
    );
    assert_eq!(
        slot_opening("a", &[(0, 1)], "x;a", &[(0, 1), (2, 1)], 0, (0, 1)),
        open(0, "<VARIES>;"),
        "in front of the first unit nothing needs a gap"
    );
    assert_eq!(
        slot_opening("a", &[(0, 1)], "a;x", &[(0, 1), (2, 1)], 1, (1, 2)),
        open(1, ";<VARIES>"),
        "past the last unit nothing needs a gap"
    );
    assert_eq!(
        slot_opening("a", &[(0, 1)], "x", &[(0, 1)], 0, (0, 1)),
        open(0, "<VARIES> "),
        "a run that is the whole member has no separator of its own to use"
    );
    assert_eq!(
        slot_opening("a", &[(0, 1)], "x", &[(0, 1)], 1, (0, 1)),
        open(1, " <VARIES>")
    );
    assert_eq!(
        slot_opening("", &[], "x", &[(0, 1)], 0, (0, 1)),
        None,
        "an empty template has no unit to open a slot beside"
    );
}

#[test]
fn an_opened_slot_takes_the_separators_of_its_gap_with_it() {
    assert_eq!(
        slot_opening("a {}", &[(0, 1)], "a {x}", &[(0, 1), (3, 1)], 1, (1, 2)),
        Some(Edit::Respace {
            at: 1,
            len: 3,
            with: format!(" {VARIES_MARK}")
        }),
        "past the last unit the gap's braces go, as they would from the member that has x"
    );
    assert_eq!(
        marked("GRPC response: {}", r#"GRPC response: {"size":7}"#),
        "GRPC response: <VARIES>"
    );
    assert_eq!(
        marked(r#"GRPC response: {"size":7}"#, "GRPC response: {}"),
        "GRPC response: <VARIES>",
        "the same template in the other order"
    );
    assert_eq!(
        marked("{a}", "{x,a}"),
        "<VARIES> a}",
        "in front of the first unit the leading brace goes too"
    );
    assert_eq!(marked("{x,a}", "{a}"), "<VARIES> a}");
    assert_eq!(marked("{a}", "x{a}"), "<VARIES> a}");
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
        assert_eq!(full.template, "worker alpha ready <VARIES> on <VARIES>");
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
    group.template = "a <VARIES>".into();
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

#[test]
fn a_slot_inside_a_quoted_value_keeps_the_words_every_member_shares() {
    assert_eq!(
        marked(
            r#"reply response="count:0 ok" key=alpha"#,
            r#"reply response="count:12 ok" key=alpha"#
        ),
        r#"reply response="count:<VARIES> ok" key=alpha"#
    );
    assert_eq!(
        marked(
            r#"reply response="0 ok" key=alpha"#,
            r#"reply response="12 ok" key=alpha"#
        ),
        r#"reply response="<VARIES> ok" key=alpha"#,
        "both quotes and the shared word stay on the line"
    );
    assert_eq!(
        marked(
            r#"reply response="count:<VARIES> ok" key=alpha"#,
            r#"reply response="count:7 bad" key=alpha"#
        ),
        r#"reply response="count:<VARIES>" key=alpha"#,
        "a member that ends the value in another word keeps only the closing quote"
    );
    assert_eq!(shared_affixes(r#"r="0 ok""#, r#"r="12 ok""#), (2, 4));
    assert_eq!(
        kept_affixes("r=\"", " ok\"", "r=\"5 ok\""),
        (3, 4),
        "a member that shares the whole kept tail keeps it"
    );
    assert_eq!(
        kept_affixes("r=\"", " a ok\"", "r=\"5 b ok\""),
        (2, 4),
        "a partly shared tail keeps the words the member shares"
    );
    assert_eq!(
        kept_affixes("r=\"", " ok\"", "r=\"5 xok\""),
        (2, 0),
        "a tail shared only part-way into a word is cut back to the start of a word"
    );
    assert_eq!(
        kept_affixes("slot[", "\"]", "slot[2]"),
        (5, 1),
        "a tail with no word in it still keeps its closing brackets"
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
fn a_colon_both_words_end_with_stays_beside_the_slot() {
    assert_eq!(shared_affixes("v1.Secret:", "v1.Pod:"), (0, 1));
    assert_eq!(
        marked(
            r#"x err="open alpha denied" y"#,
            r#"x err="open bravo denied" y"#
        ),
        r#"x err="open <VARIES> denied" y"#,
        "the words a quoted run shares stay beside the one word that varies"
    );
    assert_eq!(
        marked(
            r#"x err="open \"alpha\" denied" y"#,
            r#"x err="open \"bravo\" denied" y"#
        ),
        r#"x err="open <VARIES> denied" y"#
    );
    assert_eq!(
        marked(r#"x e="a:{k},n:47,t:on" y"#, r#"x e="a:{k},n:48,t:on" y"#),
        r#"x e="a:{k},n:<VARIES>,t:on" y"#,
        "inside a quoted list the slot ends at the comma"
    );
    assert_eq!(
        marked("list v1.Secret: Get", "list v1.Pod: Get"),
        "list <VARIES>: Get"
    );
}

#[test]
fn a_slot_reading_stops_where_one_value_stops() {
    assert!(
        !sign_flipped("a + b", "a - b"),
        "a lone sign is not a marked word"
    );
    assert!(!slots_read_one_value("k=<VARIES> z", r#"k="abc z"#));
    assert!(slots_read_one_value("k=<VARIES> z", r#"k="a\"b" z"#));
    assert!(!slots_read_one_value("n1<VARIES> z", "n1:5 z"));
    assert!(!slots_read_one_value("k <VARIES> z", "k a:5 z"));
    assert!(!slots_read_one_value("k <VARIES> z", "k 5:a z"));
    assert!(!slots_read_one_value("job <VARIES>30 x", "job 10:30 x"));
    assert!(!slots_read_one_value("fail <VARIES>3] x", "fail U[13] x"));
    assert!(slots_read_one_value("worker <VARIES>", "worker c3"));
    assert!(!slots_read_one_value("a<VARIES> a", "a"));
    assert!(
        slots_read_one_value("a <VARIES> <VARIES>x", "a bx"),
        "an end the next whitespace cannot follow is kept when the empty slot after it may be skipped"
    );
}
