use std::io::Write;
use std::process::Stdio;

fn run(args: &[&str], input: &str) -> String {
    let mut child = crate::common::lessence()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lessence");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "lessence {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn groups(args: &[&str], input: &str) -> Vec<serde_json::Value> {
    run(args, input)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|r| r["type"] == "group")
        .collect()
}

fn marker(text: &str) -> &str {
    text.lines()
        .find(|l| l.starts_with("[+"))
        .unwrap_or_else(|| panic!("no marker in:\n{text}"))
}

/// Seven services, more than MAX_EVENT_WORDS, so the service slot is one
/// `<VARIES>` slot (lessence-c1p4); the nodes n1..n4 are one word by their
/// letters and vary within it.
const TWO_SLOTS: &str = "\
failed to start \"db\" on node \"n1\"
failed to start \"db\" on node \"n2\"
failed to start \"cache\" on node \"n3\"
failed to start \"db\" on node \"n4\"
failed to start \"queue\" on node \"n1\"
failed to start \"proxy\" on node \"n2\"
failed to start \"auth\" on node \"n3\"
failed to start \"mail\" on node \"n4\"
failed to start \"search\" on node \"n1\"
";

const RARE_SERVICES: [&str; 6] = ["cache", "queue", "proxy", "auth", "mail", "search"];

fn untokenised_node_name(i: usize) -> String {
    let a = (b'a' + (i / 26) as u8) as char;
    let b = (b'a' + (i % 26) as u8) as char;
    format!("wk{a}{b}")
}

/// 295 db lines over a hundred node names, and six rare services once each
/// on the first node, one word from the db line there, so the service slot
/// holds seven words and folds (lessence-c1p4).
fn rare_cache_beside_a_hundred_node_names() -> String {
    let mut out = String::new();
    for i in 0..301 {
        let rare = (150..210).step_by(10).position(|at| at == i);
        let (service, node) = match rare {
            Some(k) => (RARE_SERVICES[k], untokenised_node_name(0)),
            None => ("db", untokenised_node_name(i % 100)),
        };
        out.push_str(&format!(
            "failed to start \"{service}\" on node \"{node}\"\n"
        ));
    }
    out
}

fn sample_counts(entry: &serde_json::Value) -> Vec<(String, u64)> {
    let samples = entry["samples"].as_array().expect("samples");
    let counts = entry["sample_counts"].as_array().expect("sample_counts");
    samples
        .iter()
        .zip(counts)
        .map(|(s, n)| (s.as_str().unwrap().to_string(), n.as_u64().unwrap()))
        .collect()
}

#[test]
fn two_slots_are_listed_apart_in_template_order_in_text() {
    let out = run(&["--no-report", "-q", "--threads", "1"], TWO_SLOTS);
    assert_eq!(
        marker(&out),
        "[+7 similar | varies×7 {\"db\"×3, \"auth\"×1, \"cache\"×1, \"mail\"×1, \
         \"proxy\"×1, \"queue\"×1, \"search\"×1}, \
         varies×4 {\"n1\"×3, \"n2\"×2, \"n3\"×2, \"n4\"×2}]",
        "{out}"
    );
}

#[test]
fn two_slots_are_listed_apart_in_template_order_in_json() {
    for flag in ["--explain", "--format=json"] {
        let gs = groups(&["--no-report", "--threads", "1", flag], TWO_SLOTS);
        assert_eq!(gs.len(), 1, "{gs:?}");
        let g = &gs[0];
        assert_eq!(
            g["normalized"]
                .as_str()
                .unwrap()
                .matches("<VARIES>")
                .count(),
            2,
            "{g}"
        );
        let varies = &g["variation"]["VARIES"];
        let slots = varies["slots"]
            .as_array()
            .expect("slots on a two-slot group");
        assert_eq!(
            slots.len(),
            2,
            "lessence-a9l: each <VARIES> slot reports its values apart, in template order: {varies}"
        );
        assert_eq!(
            sample_counts(&slots[0]),
            [
                ("db", 3),
                ("auth", 1),
                ("cache", 1),
                ("mail", 1),
                ("proxy", 1),
                ("queue", 1),
                ("search", 1)
            ]
            .iter()
            .map(|(s, n)| (format!("\"{s}\""), *n))
            .collect::<Vec<_>>(),
            "{flag}: {varies}"
        );
        assert_eq!(slots[0]["distinct_count"], 7);
        assert_eq!(slots[0]["distinct_count_kind"], "exact");
        assert_eq!(slots[0]["samples_complete"], true);
        assert_eq!(slots[1]["distinct_count"], 4);
        assert_eq!(
            sample_counts(&slots[1]),
            [("\"n1\"", 3), ("\"n2\"", 2), ("\"n3\"", 2), ("\"n4\"", 2)]
                .iter()
                .map(|(s, n)| (s.to_string(), *n))
                .collect::<Vec<_>>(),
            "{flag}: {varies}"
        );
        assert_eq!(
            varies["distinct_count"], 11,
            "the pooled entry still counts every slot's values together: {varies}"
        );
        assert!(slots.iter().all(|s| s.get("slots").is_none()), "{varies}");
    }
}

#[test]
fn a_one_slot_group_is_unchanged() {
    let input = "\
failed to start \"db\" on node \"n1\"
failed to start \"web\" on node \"n1\"
failed to start \"cache\" on node \"n1\"
failed to start \"db\" on node \"n1\"
failed to start \"queue\" on node \"n1\"
failed to start \"proxy\" on node \"n1\"
failed to start \"auth\" on node \"n1\"
failed to start \"mail\" on node \"n1\"
failed to start \"db\" on node \"n1\"
";
    let out = run(&["--no-report", "-q", "--threads", "1"], input);
    assert_eq!(
        marker(&out),
        "[+7 similar | varies×7 {\"db\"×3, \"auth\"×1, \"cache\"×1, \"mail\"×1, \
         \"proxy\"×1, \"queue\"×1, \"web\"×1}]",
        "{out}"
    );
    let gs = groups(&["--no-report", "--threads", "1", "--format=json"], input);
    let varies = &gs[0]["variation"]["VARIES"];
    assert!(varies.get("slots").is_none(), "{varies}");
    assert_eq!(
        sample_counts(varies),
        [
            ("db", 3),
            ("auth", 1),
            ("cache", 1),
            ("mail", 1),
            ("proxy", 1),
            ("queue", 1),
            ("web", 1)
        ]
        .iter()
        .map(|(s, n)| (format!("\"{s}\""), *n))
        .collect::<Vec<_>>()
    );
}

#[test]
fn a_rare_value_stays_listed_beside_a_crowded_slot() {
    let input = rare_cache_beside_a_hundred_node_names();
    let out = run(&["--no-report", "-q", "--threads", "1"], &input);
    let m = marker(&out);
    assert!(
        m.contains(
            "varies×7 {\"db\"×295, \"auth\"×1, \"cache\"×1, \"mail\"×1, \"proxy\"×1, \"queue\"×1, \"search\"×1}, varies×100 {"
        ),
        "a slot with many values must not crowd a rare value of another slot out: {m}"
    );
    for flag in ["--explain", "--format=json"] {
        let gs = groups(&["--no-report", "--threads", "1", flag], &input);
        assert_eq!(gs.len(), 1, "{flag}: {gs:?}");
        let varies = &gs[0]["variation"]["VARIES"];
        let slots = varies["slots"].as_array().expect("slots");
        assert_eq!(
            sample_counts(&slots[0]),
            [
                ("db", 295),
                ("auth", 1),
                ("cache", 1),
                ("mail", 1),
                ("proxy", 1),
                ("queue", 1),
                ("search", 1)
            ]
            .iter()
            .map(|(s, n)| (format!("\"{s}\""), *n))
            .collect::<Vec<_>>(),
            "{flag}: {varies}"
        );
        assert_eq!(slots[0]["samples_complete"], true);
        assert_eq!(
            slots[1]["capped"], false,
            "the crowded slot counts every value: {varies}"
        );
        assert_eq!(slots[1]["distinct_count"], 100);
        assert_eq!(slots[1]["distinct_count_kind"], "exact");
        assert_eq!(
            slots[1]["samples_complete"], false,
            "it declares what it left out"
        );
        assert_eq!(slots[1]["omitted_sample_values"]["value"], 36);
        assert_eq!(slots[1]["omitted_sample_values"]["kind"], "exact");
        assert_eq!(varies["capped"], false, "{varies}");
    }
}

#[test]
fn pooled_counts_are_the_sum_over_slots() {
    for input in [
        TWO_SLOTS.to_string(),
        rare_cache_beside_a_hundred_node_names(),
    ] {
        let gs = groups(&["--no-report", "--threads", "1", "--format=json"], &input);
        let varies = &gs[0]["variation"]["VARIES"];
        let slots = varies["slots"].as_array().expect("slots");
        for (value, n) in sample_counts(varies) {
            let in_slots: u64 = slots
                .iter()
                .flat_map(sample_counts)
                .filter(|(v, _)| *v == value)
                .map(|(_, n)| n)
                .sum();
            let complete = slots.iter().all(|s| s["samples_complete"] == true);
            if complete {
                assert_eq!(
                    n, in_slots,
                    "a pooled value counts what the slots count for it together: {value}: {varies}"
                );
            } else {
                assert!(
                    n >= in_slots,
                    "a pooled value counts at least what the slots count for it: {value}: {varies}"
                );
            }
        }
        let members = gs[0]["count"].as_u64().unwrap();
        for slot in slots {
            if slot["samples_complete"] == true {
                let total: u64 = sample_counts(slot).iter().map(|(_, n)| n).sum();
                assert_eq!(total, members, "{slot}");
            }
        }
        let sum: u64 = slots
            .iter()
            .map(|s| s["distinct_count"].as_u64().unwrap())
            .sum();
        assert!(
            varies["distinct_count"].as_u64().unwrap() <= sum,
            "the pooled distinct count is the union, never more than the slots hold together: {varies}"
        );
    }
    let gs = groups(
        &["--no-report", "--threads", "1", "--format=json"],
        TWO_SLOTS,
    );
    let varies = &gs[0]["variation"]["VARIES"];
    let listed = sample_counts(varies);
    let in_slots: Vec<(String, u64)> = varies["slots"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(sample_counts)
        .collect();
    let pooled: u64 = listed.iter().map(|(_, n)| n).sum();
    let slots_for_listed: u64 = listed
        .iter()
        .map(|(v, _)| {
            in_slots
                .iter()
                .filter(|(s, _)| s == v)
                .map(|(_, n)| n)
                .sum::<u64>()
        })
        .sum();
    assert_eq!(
        pooled, slots_for_listed,
        "every listed pooled value counts what the slots count for it: {varies}"
    );
    assert_eq!(
        in_slots.iter().map(|(_, n)| n).sum::<u64>(),
        18,
        "two complete slots over nine members"
    );
    assert_eq!(
        listed.len(),
        11,
        "eleven pooled values, every one listed: {varies}"
    );
}

#[test]
fn slots_are_the_same_at_every_thread_count() {
    let input = rare_cache_beside_a_hundred_node_names();
    let json = |t: &str| {
        groups(&["--no-report", "--threads", t, "--format=json"], &input)
            .into_iter()
            .map(|g| g["variation"].clone())
            .collect::<Vec<_>>()
    };
    let text = |t: &str| run(&["--no-report", "-q", "--threads", t], &input);
    let (j1, t1) = (json("1"), text("1"));
    assert!(j1[0]["VARIES"].get("slots").is_some(), "{j1:?}");
    for t in ["2", "4", "8"] {
        assert_eq!(json(t), j1, "--threads {t}");
        assert_eq!(text(t), t1, "--threads {t}");
    }
}

fn short_family(shape: &str, n: usize, extra: &[&str]) -> String {
    let mut input = String::new();
    for i in 0..n {
        if !shape.starts_with([' ', '[']) || shape.starts_with("[INFO]") {
            input.push_str("2031-04-17 08:00:00 ");
        }
        let name = untokenised_node_name(i);
        input.push_str(
            &shape
                .replace('@', &name)
                .replace("INDEX", &(i + 8).to_string())
                .replace("SECTOR", &(i + 3000).to_string())
                .replace("MINUTE", &(i + 10).to_string())
                .replace(
                    '%',
                    if i % 2 == 0 {
                        "tile.service"
                    } else {
                        "reed.service"
                    },
                )
                .replace(
                    '#',
                    if i % 2 == 0 {
                        "0000:01:00.0"
                    } else {
                        "0000:02:00.0"
                    },
                ),
        );
        input.push('\n');
    }
    let mut args = vec!["-q", "--threads", "1"];
    args.extend(extra);
    run(&args, &input)
}

#[test]
fn short_family_guards() {
    let mut failures = Vec::new();
    for shape in [
        r#"{"level":"info","logger":"relay.Upgrade","msg":"@"}"#,
        "level=info msg=@",
        r#"level=info msg="@""#,
        "fir sweep[12]: @:",
        "fir relay[12]:   @: 3",
        "fir relay[12]:   @=3",
        "Latest checkpoint's @: 0",
        "+ @ /srv/tile",
        "+ @",
        "systemd[1]: loaded unit % @",
        "kernel: # loaded unit @",
        "systemd[1]: @ relay.",
        "[INFO] Started @",
        "fir sweep[12]: Started @",
        "fir sweep: Started @",
        "Started . @",
        "loaded unit msg=@",
        "loaded unit \"@\"",
        "level=info msg=\"@\" other=ok",
        "Latest checkpoint's @=3",
        "+ @ relay now",
        "loaded unit @ beside @",
        "[   35.514144] @: assigned ifindex: INDEX",
        "mapped disk @ SECTOR",
        "certificate @ expires 2027-03-04 10:MINUTE:00",
        "stopped worker @ process[SECTOR]",
        "INFO Started @",
        "ERROR relay @",
    ] {
        let out = short_family(shape, 9, &["--no-report"]);
        if out.lines().count() != 9 {
            failures.push(out);
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
    let shape = "[INFO] Applying CRD @.io";
    assert_eq!(short_family(shape, 6, &["--no-report"]).lines().count(), 6);
    assert_eq!(
        short_family(shape, 9, &["--no-report", "--threshold", "84"])
            .lines()
            .count(),
        9
    );
}

#[test]
fn short_family_over_cutoff() {
    let mut failures = Vec::new();
    for shape in [
        "[INFO] Applying CRD @.io",
        "[INFO] update relaydriver @",
        "systemd[1]: Starting @'s slice.",
        "[   35.514144] @4: assigned ifindex: 8",
        "   Module libtile-@.so.0 from rpm tile-1.17.0-6.fc43.x86_64",
        "loaded unit @ now",
    ] {
        for n in [7, 9, 20, 80] {
            let out = short_family(shape, n, &[]);
            if !out.contains(&format!("[{n}x]")) || !out.contains("VARIES=") {
                failures.push((shape, n, out));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
