//! Templates are claims: every word of a template holds for every member.

use super::*;

#[test]
fn a_template_without_a_slot_holds_only_for_its_own_words() {
    assert!(template_holds("worker ready now", "worker ready now"));
    assert!(!template_holds("worker ready now", "worker ready later"));
    assert!(!template_holds("worker ready now", "worker ready"));
}

#[test]
fn a_bare_slot_stands_for_any_word_or_none() {
    assert!(template_holds("worker <VARIES> ready", "worker c3 ready"));
    assert!(template_holds("worker <VARIES> ready", "worker ready"));
    assert!(!template_holds("worker <VARIES> ready", "worker c3 done"));
}

#[test]
fn a_member_word_the_template_does_not_show_breaks_the_claim() {
    assert!(
        !template_holds("worker <VARIES> ready", "worker c3 ready now"),
        "a template that hides a member word is as false as one that names a word the member lacks"
    );
    assert!(!template_holds("worker ready", "worker is ready"));
    assert!(!template_holds("[ -f <PATH> ]", "[ ! -f <PATH> ]"));
}

#[test]
fn a_bare_slot_shows_a_run_of_words_or_none() {
    assert!(template_holds(
        "worker <VARIES> ready",
        "worker is now ready"
    ));
    assert!(template_holds("worker ready <VARIES>", "worker ready"));
    assert!(template_holds(
        "worker ready <VARIES>",
        "worker ready at 10:00"
    ));
    assert!(template_holds("<VARIES> worker ready", "now worker ready"));
}

#[test]
fn a_slot_with_kept_text_shows_no_word_outside_its_run() {
    assert!(!template_holds("x q=[<VARIES>] done", "x q=[a b] c done"));
    assert!(!template_holds("x q=[<VARIES>] done", "x w q=[a b] done"));
    assert!(
        template_holds("x q=[<VARIES>] done", "x q=[a] done"),
        "a run that starts and ends in one word"
    );
}

#[test]
fn the_templates_words_are_on_the_member_in_the_templates_order() {
    assert!(!template_holds("alpha beta", "beta alpha"));
    assert!(!template_holds("alpha <VARIES> beta", "beta c3 alpha"));
}

#[test]
fn text_kept_beside_a_slot_is_part_of_the_claim() {
    assert!(template_holds("x msg=<VARIES> y", "x msg=hello y"));
    assert!(template_holds("x msg=<VARIES> y", "x msg= y"));
    assert!(!template_holds("x msg=<VARIES> y", "x text=hello y"));
    assert!(template_holds("x [<VARIES>] y", "x [a1] y"));
    assert!(!template_holds("x [<VARIES>] y", "x [a1 y"));
    assert!(
        !template_holds("x ab<VARIES>bc y", "x abc y"),
        "the member is shorter than the kept text on both sides together"
    );
}

#[test]
fn a_slot_with_kept_text_may_stand_for_several_words() {
    assert!(template_holds("x q=[<VARIES>] done", "x q=[a b c] done"));
    assert!(!template_holds("x q=[<VARIES>] done", "x q=[a b c done"));
    assert!(
        !template_holds("x q=[<VARIES>] done", "x done q=[a b c]"),
        "the words after the slot's last one are still checked, in order"
    );
}

#[test]
fn a_template_holds_when_it_reads_true_character_by_character() {
    let template = r#"{"req":"put >> <VARIES>,"size":"22"}"#;
    let member = r#"{"req":"put >> range > >>","size":"22"}"#;
    assert!(
        template_holds(template, member),
        "the slot swallowed a quote, so the units differ, but read as text the template is true"
    );
    assert!(!template_holds(
        template,
        r#"{"req":"put >> range > >>","size":"23"}"#
    ));
    assert!(reads_as("a <VARIES> c <VARIES> e", "a b c d e"));
    assert!(!reads_as("a <VARIES> c <VARIES> e", "a b d c"));
    assert!(!reads_as("a <VARIES> c", "b a c"));
    assert!(reads_as("abc", "abc"));
    assert!(!reads_as("abc", "abcd"));
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "the template does not hold for the line that joined")]
fn a_line_its_groups_template_is_false_of_stops_a_test_build() {
    let mut group = PatternGroup::new(make_line("user alice@test.com logged in", vec![]), 1);
    group.add_line(make_line("user bob@test.com logged in", vec![]), 2);
}

#[test]
fn every_member_unit_is_shown_read_unit_by_unit() {
    assert!(
        shows_every_unit("x msg=<VARIES> y", "x msg=hello y"),
        "the unit reading alone, without the character reading beside it"
    );
    assert!(!shows_every_unit("x msg=<VARIES> y", "x text=hello y"));
    assert!(
        !shows_every_unit("x ab<VARIES>b y", "x ab y"),
        "the kept text on both sides needs room in one word, overlapping none"
    );
    assert!(
        shows_every_unit("x q=[<VARIES>] done", "x q=[a] done"),
        "a run of one unit"
    );
    assert!(
        shows_every_unit("x q=[<VARIES>] done", "x q=[a b c] done"),
        "a run of several units"
    );
    assert!(shows_every_unit("q=[<VARIES>] done", "q=[a b] done"));
    assert!(!shows_every_unit("x q=[<VARIES>] done", "x q=[a b] c done"));
    assert!(!shows_every_unit("x q=[<VARIES>]", "x q=[a b] c"));
    assert!(
        shows_every_unit("a <VARIES> b", "a b"),
        "a bare slot shows any run or none"
    );
    assert!(shows_every_unit("a <VARIES> b", "a x y b"));
    assert!(shows_every_unit("a <VARIES>", "a x y"));
    assert!(
        !shows_every_unit("a b", "a b c"),
        "nothing past the template's end is shown"
    );
    assert!(!shows_every_unit("a b", "a"));
}

#[test]
fn a_separator_beside_a_slot_a_member_lacks_is_a_false_claim() {
    assert!(!template_holds(
        "sync done x a=1, <VARIES> took 5",
        "sync done x a=1 took 5"
    ));
    assert!(template_holds(
        "sync done x a=1, <VARIES> took 5",
        "sync done x a=1, b=2 took 5"
    ));
    assert!(template_holds(
        "sync done x a=1 <VARIES> took 5",
        "sync done x a=1 took 5"
    ));
    assert!(!template_holds(
        "set a=1, <VARIES>, c=3 done",
        "set a=1, c=3 done"
    ));
    assert!(template_holds(
        "set a=1 <VARIES>, c=3 done",
        "set a=1, c=3 done"
    ));
    assert!(template_holds(
        "set a=1 <VARIES>, c=3 done",
        "set a=1, b=2, c=3 done"
    ));
    assert!(!template_holds(
        "got peers=node-1,node-2,<VARIES> ok",
        "got peers=node-1,node-2 ok"
    ));
    assert!(!template_holds("<VARIES>,a b", "a b"));
}

#[test]
fn a_bare_slot_glued_to_a_unit_may_stand_for_nothing() {
    assert_eq!(
        template_edits("a <VARIES>0000:41:00.0 b", "a 0000:41:00.0 b"),
        Some(Vec::new())
    );
}

#[test]
fn every_literal_of_the_template_is_on_the_member() {
    assert!(slots_read_one_value("a  b", "a b"));
    assert!(!slots_read_one_value("[pod] {", "[pod]     },"));
    assert!(!slots_read_one_value("[pod] <VARIES>,", "[pod] x"));
    assert!(!slots_read_one_value(r#"{"s":{}}"#, r#"{"s":{"a":1}}"#));
}

#[test]
fn a_template_without_a_slot_reads_every_byte_of_the_member() {
    assert!(!slots_read_one_value("worker ready", "worker ready now"));
    assert!(!slots_read_one_value("worker ready now", "worker ready"));
    assert!(slots_read_one_value("worker  ready", "worker\tready"));
}
