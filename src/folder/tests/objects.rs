//! JSON object members: a line whose members differ from the founder's does not join.

use super::*;

#[test]
fn an_object_valued_member_absent_on_one_side_refuses_the_join_either_way() {
    let with = r#"{"verb":"list","user":{"username":"robot-a","groups":["staff"],"extra":{"credential-id":["CERT=1f2e"]}},"code":403}"#;
    let without = r#"{"verb":"list","user":{"username":"guest","groups":["visitors"]},"code":403}"#;
    assert!(Template::new(with).admit(with, without).is_err());
    assert!(Template::new(without).admit(without, with).is_err());
}

#[test]
fn an_object_valued_member_absent_two_levels_down_refuses_the_join() {
    let with = r#"{"verb":"list","user":{"name":"a","auth":{"kind":"cert","extra":{"id":"c-1"}}},"code":403}"#;
    let without = r#"{"verb":"list","user":{"name":"a","auth":{"kind":"anonymous"}},"code":403}"#;
    assert!(Template::new(with).admit(with, without).is_err());
    assert!(Template::new(without).admit(without, with).is_err());
}

#[test]
fn a_scalar_member_absent_on_one_side_refuses_the_join_either_way() {
    let with = r#"{"process":{"pid":4101,"pod":{"container":{"name":"main","start_time":"<TIMESTAMP>"}}}}"#;
    let without = r#"{"process":{"pid":4103,"pod":{"container":{"name":"main"}}}}"#;
    assert!(Template::new(with).admit(with, without).is_err());
    assert!(Template::new(without).admit(without, with).is_err());
}

#[test]
fn an_empty_object_against_a_filled_one_refuses_the_join_either_way() {
    let empty = r#"GRPC response: {"body":{}}"#;
    let filled = r#"GRPC response: {"body":{"size":7}}"#;
    assert!(Template::new(empty).admit(empty, filled).is_err());
    assert!(Template::new(filled).admit(filled, empty).is_err());
    assert!(object_members_differ("{}", r#"{"a":1}"#));
    assert!(object_members_differ(r#"{"a":1}"#, "{}"));
    assert!(!object_members_differ("{}", "{ }"));
}

#[test]
fn an_extra_scalar_key_nested_or_in_an_array_element_refuses_the_join() {
    for (with, without) in [
        (r#"{"a":{"b":{"c":1,"d":2}}}"#, r#"{"a":{"b":{"c":3}}}"#),
        (
            r#"{"items":[{"name":"a","note":"x"}]}"#,
            r#"{"items":[{"name":"b"}]}"#,
        ),
    ] {
        assert!(object_members_differ(with, without), "{with}");
        assert!(object_members_differ(without, with), "{with}");
    }
}

#[test]
fn embedded_json_after_plain_text_compares_its_keys() {
    let both = r#"level=info payload {"a":1,"b":2} sent"#;
    assert!(object_members_differ(
        both,
        r#"level=info payload {"a":3} sent"#
    ));
    assert!(object_members_differ(
        r#"level=info payload {"a":3} sent"#,
        both
    ));
    assert!(!object_members_differ(
        both,
        r#"level=info payload {"a":3,"b":4} sent"#
    ));
    assert!(!object_members_differ(both, "level=info payload none sent"));
}

#[test]
fn the_same_members_with_other_values_still_fold() {
    let a = r#"{"verb":"get","user":{"username":"robot-a","extra":{"id":"c-1"}},"code":200}"#;
    let b = r#"{"verb":"get","user":{"username":"robot-b","extra":{"id":"c-2"}},"code":200}"#;
    assert_eq!(Template::new(a).admit(a, b), Ok(true));
}

#[test]
fn object_members_are_read_by_path() {
    let found = object_members(
        r#"{"user":{"extra":{"t":"1"},"empty":{},"roles":[{"n":"a"}],"none":[]},"x":"{\"q\":{\"r\":1}}"}"#,
    );
    assert_eq!(
        found.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "",
            "/user",
            "/user/empty",
            "/user/extra",
            "/user/none",
            "/user/roles",
            "/user/roles/[0]"
        ]
    );
    let names = |path: &str| found[path].keys.iter().copied().collect::<Vec<_>>();
    assert_eq!(names(""), vec!["user", "x"]);
    assert_eq!(names("/user"), vec!["empty", "extra", "none", "roles"]);
    assert!(names("/user/empty").is_empty());
    assert_eq!(names("/user/roles/[0]"), vec!["n"]);
    assert_eq!(found["/user/roles"].elements, 1);
    assert_eq!(found["/user/none"].elements, 0);
    assert!(found.values().all(|m| !m.unreadable));
}

#[test]
fn a_key_with_space_before_its_colon_is_still_a_key() {
    let found = object_members(r#"{"user" : {"extra" : {"t" : 1}}}"#);
    assert_eq!(
        found["/user"].keys.iter().copied().collect::<Vec<_>>(),
        vec!["extra"]
    );
    assert!(found["/user/extra"].keys.contains("t"));
}

#[test]
fn an_object_written_inside_a_quoted_string_is_not_read() {
    let more = r#"{"user":{"spec":"{\"extra\":{\"k\":1}}","n":1}}"#;
    let fewer = r#"{"user":{"spec":"{}","n":2}}"#;
    assert!(!object_members_differ(more, fewer));
    assert!(!object_members_differ(fewer, more));
}

#[test]
fn arrays_of_objects_compare_their_elements_by_position() {
    let two = r#"{"items":[{"name":"a"},{"name":"b"}]}"#;
    let one = r#"{"items":[{"name":"a"}]}"#;
    assert!(object_members_differ(two, one));
    assert!(object_members_differ(one, two));
    let extra = r#"{"items":[{"name":"a"},{"name":"b","note":"x"}]}"#;
    assert!(object_members_differ(two, extra));
    assert!(object_members_differ(extra, two));
    assert!(!object_members_differ(
        two,
        r#"{"items":[{"name":"c"},{"name":"d"}]}"#
    ));
    assert!(object_members_differ(
        r#"{"items":[{"name":"a"},{"tag":"b"}]}"#,
        r#"{"items":[{"tag":"b"},{"name":"a"}]}"#
    ));
}

#[test]
fn an_array_without_objects_may_change_its_length() {
    assert!(object_members_differ(r#"{"a":[]}"#, r#"{"a":[{"a":1}]}"#));
    assert!(object_members_differ(r#"{"a":[{"a":1}]}"#, r#"{"a":[]}"#));
    assert!(!object_members_differ(r#"{"a":[1,2]}"#, r#"{"a":[1,2,3]}"#));
    assert!(!object_members_differ(r#"{"a":["x"]}"#, r#"{"a":[]}"#));
    assert!(!object_members_differ(
        r#"{"a":[[1],[2]]}"#,
        r#"{"a":[[1]]}"#
    ));
}

#[test]
fn a_closed_object_hands_its_later_members_back_to_its_parent() {
    let moved = r#"{"a":{"x":{"k":1}},"y":{"k":1}}"#;
    let nested = r#"{"a":{"x":{"k":1},"y":{"k":1}}}"#;
    assert!(object_members_differ(moved, nested));
    assert!(object_members_differ(nested, moved));
}

#[test]
fn a_closer_that_does_not_match_makes_only_the_open_objects_unreadable() {
    let found = object_members(r#"{"x":{"k":{"z":1}},"d":[1},2],"e":{"m":{"z":1}}}"#);
    assert!(found[""].unreadable);
    assert!(!found["/x"].unreadable);
    assert!(found["/x"].keys.contains("k"));
    assert!(!found["/e"].unreadable);
    assert!(found["/e"].keys.contains("m"));
    let found = object_members(r#"{"a":{"b":1],"c":1},"y":2}"#);
    assert!(found[""].unreadable);
    assert!(found["/a"].unreadable);
}

#[test]
fn a_member_replaced_by_another_key_refuses_the_join_either_way() {
    let phase = r#"{"status":{"steps":[{"type":"Packed"}],"phase":"Returned"}}"#;
    let revision = r#"{"status":{"steps":[{"type":"Packed"}],"seenRevision":2}}"#;
    assert!(Template::new(phase).admit(phase, revision).is_err());
    assert!(Template::new(revision).admit(revision, phase).is_err());
}

#[test]
fn a_member_replaced_inside_an_array_element_refuses_the_join_either_way() {
    let status = r#"{"steps":[{"status":"False","type":"Packed"}],"phase":"Returned"}"#;
    let revision = r#"{"steps":[{"seenRevision":2,"type":"Packed"}],"phase":"Returned"}"#;
    assert!(Template::new(status).admit(status, revision).is_err());
    assert!(Template::new(revision).admit(revision, status).is_err());
}

#[test]
fn a_member_added_on_one_side_only_refuses_the_join_either_way() {
    let bare = r#"{"status":{"steps":[{"type":"Packed"}],"phase":"Returned"}}"#;
    let noted = r#"{"status":{"steps":[{"type":"Packed"}],"phase":"Returned","note":"late"}}"#;
    assert!(Template::new(bare).admit(bare, noted).is_err());
    assert!(Template::new(noted).admit(noted, bare).is_err());
}

#[test]
fn the_same_key_with_another_value_still_folds() {
    let returned = r#"{"status":{"phase":"Returned"}}"#;
    let kept = r#"{"status":{"phase":"Kept"}}"#;
    assert_eq!(Template::new(returned).admit(returned, kept), Ok(true));
    assert!(!object_members_differ(returned, kept));
}

#[test]
fn a_key_missing_in_any_one_object_refuses_the_join() {
    let a = r#"{"a":{"x":1,"p":1},"b":{"y":1}}"#;
    let b = r#"{"a":{"x":1},"b":{"y":1,"q":1}}"#;
    assert!(object_members_differ(a, b));
    assert!(object_members_differ(b, a));
    assert!(object_members_differ(
        r#"{"a":{"x":1,"p":1},"b":{"y":1}}"#,
        r#"{"a":{"x":1,"q":1},"b":{"y":1}}"#
    ));
}

#[test]
fn lines_that_are_not_json_objects_never_differ_in_members() {
    let a = "disk sda1 is full at 90% on host alpha";
    let b = "disk sdb2 is full at 75% on host bravo";
    assert!(!object_members_differ(a, b));
    assert_eq!(Template::new(a).admit(a, b), Ok(true));
    assert!(!object_members_differ(r#"{"a":1}"#, b));
}

#[test]
fn a_string_a_detector_cut_short_makes_its_open_objects_unreadable() {
    let cut = r#"{"error":"failed to list <NUMBER> Get \"<PATH>": dial tcp timeout","level":"error","logger":"Unhandled","msg":"Failed to watch","type":<QUOTED_STRING>}"#;
    let logger = r#"{"error":"failed to list <NUMBER> Get \"<PATH>": dial tcp timeout","level":"error","logger":"Watcher","msg":"Failed to watch","type":<QUOTED_STRING>}"#;
    let kind = r#"{"error":"failed to list <NUMBER> Get \"<PATH>": dial tcp timeout","level":"error","logger":"Unhandled","msg":"Failed to watch","type":"Pod"}"#;
    assert!(reads_unclean(cut));
    for other in [logger, kind] {
        assert!(!object_members_differ(cut, other));
        assert!(!object_members_differ(other, cut));
    }
    let clean = r#"{"error":"dial","logger":"Unhandled"}"#;
    assert!(object_members_differ(
        clean,
        r#"{"error":"dial","name":"x"}"#
    ));
    assert!(!object_members_differ(
        clean,
        r#"{"error":"dial" "name":"x"}"#
    ));
    let broken = r#"{"error":"failed to list X: Get \"<PATH>": dial tcp timeout","level":"error","logger":"A","msg":"m"}"#;
    let relisted = broken.replace("list X:", "list Y:");
    assert_eq!(Template::new(broken).admit(broken, &relisted), Ok(true));
    let relogged = broken.replace(r#""A""#, r#""B""#);
    let mut widened = Template::new(broken);
    widened.admit(broken, &relogged).expect("one value varies");
    let widened = widened.text();
    assert!(
        widened.ends_with(r#""logger":<VARIES>,"msg":"m"}"#),
        "past the cut the slot still ends at the comma, so the next key stays on the line: {widened}"
    );
    let renamed = r#"{"error":"x","name":"y"}"#;
    assert!(!object_members_differ(broken, renamed));
    assert!(!object_members_differ(renamed, broken));
    let closed_before =
        r#"{"meta":{"extra":{"k":1},"n":1},"error":"Get \"<PATH>": dial","logger":"Unhandled"}"#;
    let without = r#"{"meta":{"n":1},"error":"Get \"<PATH>": dial","logger":"Unhandled"}"#;
    assert!(object_members_differ(closed_before, without));
    assert!(object_members_differ(without, closed_before));
}

#[test]
fn text_that_breaks_the_shape_of_an_object_makes_it_unreadable() {
    for bad in [
        r#"{"a":"open"#,
        r#"{"a":"esc\"#,
        r#"{"a":1"#,
        r#"{"a":[1 2"#,
        r#"{"a":[1,2}"#,
        r#"{"a":{"b":1]}"#,
        r#"{"a"}"#,
        r#"{"a" 1}"#,
        r#"{"a":}"#,
        r#"{"a":,"b":1}"#,
        r#"{"a"::1}"#,
        r#"{"a":1:2}"#,
        r#"{"a":<NUMBER>:2}"#,
        r#"{"a":"x" "b":1}"#,
        r#"{"a":1,,"b":2}"#,
        r#"{"a":1,:"b"}"#,
        r#"{"a":1{}}"#,
        r#"{"a":[1][2]}"#,
        r"{{}}",
        r"{a:1}",
        r"{a>:1}",
    ] {
        assert!(reads_unclean(bad), "{bad}");
    }
    for good in [
        r#"{"a":{}}"#,
        r#"{"a":{ }}"#,
        r#"{"a":[]}"#,
        r#"{"a":[1,]}"#,
        r#"{"a":1,}"#,
        r#"{"a":"x" , "b" : [ 1 , "y" ] }  "#,
        r#"GRPC response: {"body":{}}"#,
        r#"{"a":"\"q\""}"#,
        r#"{"a":1} tail"#,
        r#"{"a":1}}"#,
        r#"{"a":1}:"#,
        r#"{<ESCAPED_JSON>:{},"b":<QUOTED_STRING>}"#,
        "no object here",
    ] {
        assert!(!reads_unclean(good), "{good}");
    }
}

#[test]
fn a_normalizer_token_stands_as_a_key() {
    let found = object_members(r#"{"f:a":{"k":1},<ESCAPED_JSON>:{"k":1}}"#);
    assert_eq!(
        found[""].keys.iter().copied().collect::<Vec<_>>(),
        vec!["<ESCAPED_JSON>", "f:a"]
    );
    assert!(found.contains_key("/<ESCAPED_JSON>"));
}

#[test]
fn an_object_dump_around_embedded_json_still_refuses_a_missing_member() {
    let with = r#"I0102 output.go:170] Widget object updated: &{{ } {widget-for-alpha  ops  <UUID> <NUMBER> 4 <TIMESTAMP> UTC <nil> <nil> map[node:alpha] map[] [{<GROUP> Update v1 <TIMESTAMP> FieldsV1 {"f:metadata":{"f:labels":{".":{},"f:node":{}},"f:name":{}},<ESCAPED_JSON>:{}}}] }} done"#;
    let without = r#"I0102 output.go:170] Widget object updated: &{{ } {widget-for-bravo  ops  <UUID> <NUMBER> 7 <TIMESTAMP> UTC <nil> <nil> map[node:bravo] map[] [{<GROUP> Update v1 <TIMESTAMP> FieldsV1 {"f:metadata":{"f:name":{}},<ESCAPED_JSON>:{}}}] }} done"#;
    assert!(reads_unclean(with));
    assert!(object_members_differ(with, without));
    assert!(object_members_differ(without, with));
    assert!(!object_members_differ(
        with,
        &with.replace("alpha", "bravo")
    ));
}

#[test]
fn an_array_valued_member_absent_on_one_side_refuses_the_join_either_way() {
    let with = r#"{"status":{"steps":[{"type":"Packed"}],"phase":"Returned"}}"#;
    let without = r#"{"status":{"phase":"Returned"}}"#;
    assert!(Template::new(with).admit(with, without).is_err());
    assert!(Template::new(without).admit(without, with).is_err());
    assert!(object_members_differ(
        r#"{"s":{"tags":[1],"p":1}}"#,
        r#"{"s":{"p":1}}"#
    ));
    assert!(object_members_differ(
        r#"{"s":{"p":1}}"#,
        r#"{"s":{"tags":[1],"p":1}}"#
    ));
}

#[test]
fn a_word_where_a_key_belongs_stops_the_object_from_taking_later_keys() {
    for broken in [r#"{"k" "a":{"k":1}}"#, r#"{x "a":{"k":1}}"#] {
        let found = object_members(broken);
        assert!(found[""].unreadable, "{broken}");
        assert!(!found[""].keys.contains("a"), "{broken}");
    }
}

#[test]
fn an_empty_array_against_an_absent_member_refuses_the_join() {
    let without = r#"{"s":{"p":1}}"#;
    let empty = r#"{"s":{"tags":[],"p":1}}"#;
    assert!(object_members_differ(empty, without));
    assert!(object_members_differ(without, empty));
    assert!(!object_members_differ(
        empty,
        r#"{"s":{"tags":[1,2],"p":2}}"#
    ));
}

#[test]
fn spaced_json_still_refuses_a_missing_object_member() {
    let member = r#"[pod/agent-<SUFFIX>/export-stdout] {"exec":{"parent":{"pid":<NUMBER>}, "process":{"pid":<NUMBER>, "pod":{"name":<QUOTED_STRING>, "labels":{"app":"a", "tier":"b"}}}}, "node":"n1"}"#;
    let founder = r#"[pod/agent-<SUFFIX>/export-stdout] {"exec":{"parent":{"pid":<NUMBER>, "extra":{"k":"v"}}, "process":{"pid":<NUMBER>, "pod":{"name":<QUOTED_STRING>, "labels":{"app":"a", "tier":"b"}}}}, "node":"n1"}"#;
    assert!(object_members_differ(founder, member));
    assert!(object_members_differ(member, founder));
    assert!(!object_members_differ(
        founder,
        &founder.replace("n1", "n2")
    ));
}

#[test]
fn a_line_that_replaces_a_founder_key_is_refused_after_the_template_widened() {
    let mut lines: Vec<String> = [
        "Returned", "Kept", "Lost", "Opened", "Stored", "Voided", "Closed",
    ]
    .iter()
    .map(|phase| format!(r#"{ORDER_PRE}"phase":"{phase}"}}}}}}"#))
    .collect();
    lines.push(format!(r#"{ORDER_PRE}"seenRevision":2}}}}}}"#));
    let groups = fold_to_the_end(&lines);
    assert_eq!(
        groups.len(),
        2,
        "seven phases fold; the seen revision stays apart"
    );
    assert_eq!(groups[0].count, 7);
    assert!(groups[0].template.contains(VARIES_MARK));
}

#[test]
fn groups_with_one_template_merge_only_when_their_founders_agree_on_members() {
    let mut f = make_folder();
    let template = r#"{"s":{<VARIES>}}"#;
    let group = |founder: &str, pos: usize| {
        let mut g = PatternGroup::new(make_line(founder, vec![]), pos);
        g.template = Template::new(template);
        g
    };
    let replaced = vec![
        group(r#"{"s":{"phase":"Returned"}}"#, 0),
        group(r#"{"s":{"seenRevision":2}}"#, 1),
    ];
    assert_eq!(f.merge_converged(replaced).len(), 2);
    let optional = vec![
        group(r#"{"s":{"phase":"Returned"}}"#, 0),
        group(r#"{"s":{"phase":"Kept","note":"late"}}"#, 1),
    ];
    assert_eq!(f.merge_converged(optional).len(), 2);
    let revalued = vec![
        group(r#"{"s":{"phase":"Returned"}}"#, 0),
        group(r#"{"s":{"phase":"Kept"}}"#, 1),
    ];
    assert_eq!(f.merge_converged(revalued).len(), 1);
}

#[test]
fn number_arrays_of_other_lengths_do_not_share_a_line() {
    let groups = fold(&[
        r#"{"kind":"Pod","user":{"gid":7,"groups":[0,1,2,4]},"phase":"Running","node":"east","ready":true,"zone":"a","tier":"web"}"#,
        r#"{"kind":"Pod","user":{"gid":7,"groups":[0,1]},"phase":"Running","node":"east","ready":true,"zone":"a","tier":"web"}"#,
    ]);
    assert_eq!(
        groups.len(),
        2,
        "{:?}",
        groups.iter().map(|g| &g.template).collect::<Vec<_>>()
    );
    let groups = fold(&[
        r#"{"kind":"Pod","user":{"gid":7,"groups":[0,1,2]},"phase":"Running","node":"east","ready":true,"zone":"a","tier":"web"}"#,
        r#"{"kind":"Pod","user":{"gid":7,"groups":[0,1,9]},"phase":"Running","node":"east","ready":true,"zone":"a","tier":"web"}"#,
    ]);
    assert_eq!(groups.len(), 1);
    assert!(
        groups[0].template.contains(r#""groups":[0,1,<VARIES>]}"#),
        "{}",
        groups[0].template
    );
}
