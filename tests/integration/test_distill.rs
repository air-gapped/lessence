use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Output, Stdio};

const KUBELET: &str = "tests/fixtures/kubelet_2k.log";
const MICRO: &str = "tests/fixtures/microservices.log";

const DEFAULT_MEMBERS_AS_SRC_CLI_DECLARES: usize = 3;
const MIN_FOLDED_GROUP_COUNT: usize = 3;
const ANONYMIZE_INVENTED_CLASSES: [&str; 8] = [
    "IPV4", "IPV6", "UUID", "HASH", "FQDN", "HOST", "MAC", "EMAIL",
];

fn lessence_bin() -> Command {
    crate::common::lessence()
}

fn run(args: &[&str]) -> Output {
    lessence_bin().args(args).output().expect("failed to run")
}

fn run_stdin(args: &[&str], input: &[u8]) -> Output {
    let mut child = lessence_bin()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(input)
        .expect("write stdin");
    child.wait_with_output().expect("wait")
}

fn templates(jsonl: &[u8]) -> BTreeSet<String> {
    String::from_utf8_lossy(jsonl)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["type"] == "group")
        .filter_map(|v| v["normalized"].as_str().map(str::to_string))
        .collect()
}

fn group_count_and_unfolded_lines(jsonl: &[u8]) -> (usize, usize) {
    let mut groups = 0;
    let mut unfolded = 0;
    for value in String::from_utf8_lossy(jsonl)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["type"] == "group")
    {
        groups += 1;
        let count = value["count"].as_u64().unwrap_or(0) as usize;
        if count < MIN_FOLDED_GROUP_COUNT {
            unfolded += count;
        }
    }
    (groups, unfolded)
}

fn invented_class_samples(jsonl: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for value in String::from_utf8_lossy(jsonl)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["type"] == "group")
    {
        let Some(variation) = value["variation"].as_object() else {
            continue;
        };
        for kind in ANONYMIZE_INVENTED_CLASSES {
            let Some(samples) = variation.get(kind).and_then(|v| v["samples"].as_array()) else {
                continue;
            };
            out.extend(
                samples
                    .iter()
                    .filter_map(|s| s.as_str())
                    .map(str::to_string),
            );
        }
    }
    out.sort();
    out.dedup();
    out
}

fn uuids(text: &str) -> BTreeSet<String> {
    let re = regex::Regex::new(r"\b[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b")
        .expect("static regex");
    re.find_iter(text).map(|m| m.as_str().to_string()).collect()
}

fn structures(jsonl: &[u8]) -> BTreeSet<Vec<String>> {
    explain_groups(jsonl)
        .iter()
        .map(|g| {
            g["token_types"]
                .as_array()
                .expect("token_types")
                .iter()
                .map(|t| t.as_str().expect("token type").to_string())
                .collect()
        })
        .collect()
}

fn token_types(jsonl: &[u8]) -> BTreeSet<String> {
    structures(jsonl).into_iter().flatten().collect()
}

fn explain_groups(jsonl: &[u8]) -> Vec<serde_json::Value> {
    str::from_utf8(jsonl)
        .expect("utf8")
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["type"] == "group")
        .collect()
}

#[test]
fn a_distillation_still_proves_every_structure_and_token_type() {
    for fixture in [KUBELET, MICRO] {
        let original = run(&["--explain", "-q", fixture]);
        assert!(original.status.success(), "{fixture}: --explain failed");
        let want_structures = structures(&original.stdout);
        let want_types = token_types(&original.stdout);
        assert!(!want_structures.is_empty(), "{fixture}: nothing to compare");

        let distilled = run(&["--distill", fixture]);
        assert_eq!(
            distilled.status.code(),
            Some(0),
            "{fixture}: --distill reported a broken contract:\n{}",
            String::from_utf8_lossy(&distilled.stderr)
        );

        let refolded = run_stdin(&["--explain", "-q"], &distilled.stdout);
        let have_structures = structures(&refolded.stdout);
        let have_types = token_types(&refolded.stdout);
        assert!(
            want_structures.is_subset(&have_structures),
            "{fixture}: structures lost: {:?}",
            want_structures
                .difference(&have_structures)
                .collect::<Vec<_>>()
        );
        assert!(
            want_types.is_subset(&have_types),
            "{fixture}: token types lost: {:?}",
            want_types.difference(&have_types).collect::<Vec<_>>()
        );
        let varies = |out: &[u8]| {
            explain_groups(out)
                .iter()
                .any(|g| g["normalized"].as_str().unwrap_or("").contains("<VARIES>"))
        };
        assert_eq!(
            varies(&original.stdout),
            varies(&refolded.stdout),
            "{fixture}: a <VARIES> slot must survive wherever the input had one"
        );

        let varies_max = explain_groups(&original.stdout)
            .iter()
            .map(|g| {
                g["normalized"]
                    .as_str()
                    .unwrap_or("")
                    .matches("<VARIES>")
                    .count()
            })
            .max()
            .unwrap_or(0);
        let founding_member = 1;
        let one_per_varies_slot = varies_max;
        let one_per_distinct_form = lessence::folder::DISTILL_FORMS;
        let one_per_token_type = want_types.len();
        let per_group = founding_member
            + one_per_varies_slot
            + one_per_distinct_form
            + one_per_token_type
            + DEFAULT_MEMBERS_AS_SRC_CLI_DECLARES;
        let cover_groups_per_structure = 3;
        let varies_and_folded_top_up_groups = 2;
        let capping_set = lessence::folder::ROLLUP_DISTINCT_CAP + 1;
        let (_, unfolded) = group_count_and_unfolded_lines(&original.stdout);
        let derived_bound = (cover_groups_per_structure * want_structures.len()
            + varies_and_folded_top_up_groups)
            * per_group
            + capping_set
            + unfolded;
        let emitted = String::from_utf8_lossy(&distilled.stdout).lines().count();
        assert!(
            emitted <= derived_bound,
            "{fixture}: {emitted} lines exceeds the derived bound {derived_bound} \
             ({} structures, per_group {per_group}, {unfolded} unfolded)",
            want_structures.len()
        );
    }
}

#[test]
fn members_one_still_proves_every_structure() {
    let original = run(&["--explain", "-q", KUBELET]);
    let want = structures(&original.stdout);

    let distilled = run(&["--distill", "--members", "1", KUBELET]);
    assert_eq!(
        distilled.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&distilled.stderr)
    );
    let refolded = run_stdin(&["--explain", "-q"], &distilled.stdout);
    assert!(
        want.is_subset(&structures(&refolded.stdout)),
        "structures lost at --members 1: the members that built a group's template are kept regardless"
    );

    let full = run(&["--distill", KUBELET]);
    assert!(
        distilled.stdout.len() <= full.stdout.len(),
        "--members 1 must never be larger than the default"
    );
}

#[test]
fn anonymize_leaves_no_original_value_of_an_invented_class() {
    let original = run(&["--explain", "-q", KUBELET]);
    let samples = invented_class_samples(&original.stdout);
    assert!(
        samples.len() > 10,
        "the fixture must carry values worth inventing, got {}",
        samples.len()
    );

    let distilled = run(&["--distill", "--anonymize", "--seed", "1", KUBELET]);
    assert_eq!(
        distilled.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&distilled.stderr)
    );
    let text = String::from_utf8_lossy(&distilled.stdout).to_string();
    for sample in &samples {
        assert!(
            !text.contains(sample.as_str()),
            "the original {sample} survived anonymisation"
        );
    }
}

#[test]
fn one_original_maps_to_one_invention_everywhere() {
    let source = std::fs::read_to_string(KUBELET).expect("fixture");
    let anonymized = run(&["--anonymize", "--seed", "1", KUBELET]);
    assert_eq!(anonymized.status.code(), Some(0));
    let out = String::from_utf8_lossy(&anonymized.stdout).to_string();

    assert_eq!(
        uuids(&source).len(),
        uuids(&out).len(),
        "the number of distinct UUIDs must survive the mapping: one invention per original, \
         no two originals sharing one"
    );
    assert!(uuids(&source).is_disjoint(&uuids(&out)), "no UUID survived");

    let src_lines: Vec<&str> = source.lines().collect();
    let out_lines: Vec<&str> = out.lines().collect();
    assert_eq!(src_lines.len(), out_lines.len());
    let mut checked = 0;
    for i in 0..src_lines.len() {
        for j in (i + 1)..src_lines.len().min(i + 40) {
            let shared = &uuids(src_lines[i]) & &uuids(src_lines[j]);
            if shared.is_empty() {
                continue;
            }
            let shared_out = &uuids(out_lines[i]) & &uuids(out_lines[j]);
            assert_eq!(
                shared.len(),
                shared_out.len(),
                "lines {i} and {j} shared {} UUIDs before and {} after",
                shared.len(),
                shared_out.len()
            );
            checked += 1;
            if checked > 20 {
                return;
            }
        }
    }
    assert!(checked > 0, "the fixture must share a UUID between lines");
}

#[test]
fn the_same_seed_invents_the_same_log_and_a_different_seed_does_not() {
    let one = run(&["--distill", "--anonymize", "--seed", "1", KUBELET]);
    let again = run(&["--distill", "--anonymize", "--seed", "1", KUBELET]);
    let other = run(&["--distill", "--anonymize", "--seed", "2", KUBELET]);
    assert_eq!(one.stdout, again.stdout, "--seed 1 must be reproducible");
    assert_ne!(one.stdout, other.stdout, "--seed 2 must invent differently");
    assert_eq!(other.status.code(), Some(0));
}

#[test]
fn anonymize_words_removes_a_word_the_detectors_never_class() {
    let source = std::fs::read_to_string(KUBELET).expect("fixture");
    let host_word_read_from_fixture = source
        .lines()
        .find_map(|l| l.split("Host:").nth(1))
        .map(|rest| {
            rest.chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect::<String>()
                .to_lowercase()
        })
        .expect("the fixture must carry a Host: field for this test to mean anything");
    let word = host_word_read_from_fixture;
    assert!(word.len() >= 3, "host word too short to test: {word:?}");

    let dir = tempfile::tempdir().expect("tempdir");
    let vocab = dir.path().join("vocab.txt");
    std::fs::write(&vocab, format!("{word}\n")).expect("write vocab");

    let distilled = run(&[
        "--distill",
        "--anonymize",
        "--anonymize-words",
        vocab.to_str().expect("path"),
        "--seed",
        "1",
        KUBELET,
    ]);
    assert_eq!(
        distilled.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&distilled.stderr)
    );
    let text = String::from_utf8_lossy(&distilled.stdout).to_lowercase();
    assert!(!text.contains(&word), "the vocabulary word survived");

    let refolded = run_stdin(&["--explain", "-q"], &distilled.stdout);
    assert!(
        !templates(&refolded.stdout).is_empty(),
        "the distilled log must still fold into templates"
    );
}

#[test]
fn distill_with_an_output_mode_flag_is_a_usage_error_naming_both() {
    let out = run(&["--distill", "--format", "markdown", MICRO]);
    assert_eq!(out.status.code(), Some(2), "must be a usage error");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--distill"), "{err}");
    assert!(err.contains("--format"), "{err}");
}

#[test]
fn distill_with_stats_json_is_a_usage_error_naming_both() {
    for mode in ["--distill", "--anonymize"] {
        let out = run(&[mode, "--stats-json", MICRO]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{mode} writes no statistics, so --stats-json must be refused, not ignored: {err}"
        );
        assert!(out.stdout.is_empty(), "{mode}: no log is written");
        assert!(
            err.contains(mode) && err.contains("--stats-json"),
            "{mode}: {err}"
        );
    }
}

#[test]
fn anonymize_without_distill_emits_every_line() {
    let source = std::fs::read_to_string(MICRO).expect("fixture");
    let out = run(&["--anonymize", "--seed", "1", MICRO]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).lines().count(),
        source.lines().count(),
        "--anonymize alone keeps every line"
    );
}

#[test]
fn a_fold_across_a_literal_word_keeps_both_words() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log = dir.path().join("over.log");
    let mut text = String::new();
    for i in 0..9 {
        text.push_str(&format!(
            "2025-01-20T10:20:0{i}.000Z worker {i} finished cleanly\n"
        ));
    }
    let rare_word_last_where_first_members_would_lose_it =
        "2025-01-20T10:20:09.000Z worker 9 finished dirty\n";
    text.push_str(rare_word_last_where_first_members_would_lose_it);
    std::fs::write(&log, &text).expect("write log");

    let out = run(&[
        "--distill",
        "--threshold",
        "60",
        log.to_str().expect("path"),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let distilled = String::from_utf8_lossy(&out.stdout);
    assert!(
        distilled.contains("finished dirty"),
        "the rare word must survive distillation:\n{distilled}"
    );
    assert!(
        distilled.contains("finished cleanly"),
        "the common word must survive too:\n{distilled}"
    );
}

#[test]
fn the_distilled_log_is_a_subset_of_its_input_and_says_nothing_on_stdout() {
    let mut input = String::new();
    for second in 0..100 {
        input.push_str(&format!(
            "2025-01-20T10:{:02}:{:02}Z housekeeping heartbeat\n",
            second / 60,
            second % 60
        ));
        if [0, 2, 4].contains(&second) {
            input.push_str(&format!(
                "2025-01-20T10:00:{second:02}Z database connection failed\n"
            ));
        }
    }
    let out = run_stdin(&["--distill", "--threads", "1"], input.as_bytes());
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = String::from_utf8_lossy(&out.stdout);
    assert!(
        log.lines().count() < input.lines().count(),
        "a distillation is smaller than its input"
    );
    assert!(
        log.lines()
            .all(|line| input.lines().any(|original| original == line)),
        "every line is a line of the input, unchanged"
    );
    assert!(
        !log.contains("lessence:"),
        "diagnostics must stay on stderr"
    );

    assert!(
        log.contains("housekeeping heartbeat"),
        "the common event survives"
    );
    assert!(
        log.contains("database connection failed"),
        "the rare event survives: it is the reason to distil"
    );
}

#[test]
fn every_set_of_literal_words_keeps_a_representative() {
    let mut text = String::new();
    for i in 0..40 {
        text.push_str(&format!(
            "2025-02-11T08:15:{:02}.000Z INFO 02-11 08:15:{:02} [ledger.py:{}] Routes: Methods: GET, POST\n",
            i % 60,
            i % 60,
            100 + i
        ));
    }
    let rare_lines = [
        "2025-02-11T08:16:01.000Z INFO 02-11 08:16:01 [ledger.py:212] Routes: Methods: GET\n",
        "2025-02-11T08:16:02.000Z INFO 02-11 08:16:02 [ledger.py:213] Pantry: Shelves: GET, POST\n",
        "2025-02-11T08:16:03.000Z INFO 02-11 08:16:03 [ledger.py:214] Orchard: Methods: GET, POST\n",
    ];
    for line in rare_lines {
        text.push_str(line);
    }
    let out = run_stdin(&["--distill", "--threads", "1"], text.as_bytes());
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let distilled = String::from_utf8_lossy(&out.stdout);
    for words in [
        "Routes: Methods: GET, POST",
        "Routes: Methods: GET\n",
        "Pantry: Shelves: GET, POST",
        "Orchard: Methods: GET, POST",
    ] {
        assert!(
            distilled.contains(words),
            "lines with their own literal words keep a representative ({words:?}):\n{distilled}"
        );
    }
}

fn scrub_domain(input: &str, domain: &str) -> String {
    let output = run_stdin(
        &["--distill", "--anonymize", "--seed", "1"],
        input.as_bytes(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains(domain), "self-check passed with {text}");
    assert_eq!(text.lines().count(), input.lines().count());
    text
}

#[test]
fn domain_only_in_php_path() {
    scrub_domain(
        "PHP Warning: require failed in /var/www/shop.example.org/wp-includes/load.php on line 42\n",
        "shop.example.org",
    );
}

#[test]
fn domain_only_in_request_url() {
    scrub_domain(
        "\"GET https://shop.example.net:8443/index.php HTTP/1.1\" 200 512\n",
        "shop.example.net",
    );
}

#[test]
fn domain_mapping_is_shared_in_every_order() {
    let domain = "shop.example.org";
    let mut lines = [
        "PHP Warning: failed in /var/www/shop.example.org/index.php on line 12",
        "\"GET https://shop.example.org:443/index.php HTTP/1.1\" 404 128",
        "peer shop.example.org disconnected",
    ];
    for _ in 0..lines.len() {
        let input = lines.join("\n") + "\n";
        let text = scrub_domain(&input, domain);
        let host = text
            .split("https://")
            .nth(1)
            .unwrap()
            .split(':')
            .next()
            .unwrap();
        assert_eq!(text, input.replace(domain, host));
        let fold = |log: &str| {
            let out = run_stdin(&["--explain", "-q"], log.as_bytes());
            assert!(out.status.success());
            let shapes = structures(&out.stdout);
            assert!(!shapes.is_empty());
            shapes
        };
        assert_eq!(fold(&input), fold(&text));
        lines.rotate_left(1);
    }
}

#[test]
fn dotted_literals_survive_anonymization() {
    let input = concat!(
        "load /tmp/index.php /lib/libfoo.so.1 app.log v1.2.3 at 12:34:56.789\n",
        "import \"example.org/tools/parser\"\n",
        "example.net/tools/parser.Parse(0x1)\n",
        "apiVersion: networking.k8s.io/v1\n",
        "GET /apis/apps.example.org/v1/widgets\n",
        "starting worker.service in /system.slice/worker.batch.service\n",
    );
    for line in input.lines() {
        assert!(
            lessence::patterns::network::NetworkDetector::dns_shaped_spans(line).is_empty(),
            "{line}"
        );
    }
    let out = run_stdin(&["--anonymize", "--seed", "1"], input.as_bytes());
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), input);
}

#[test]
fn dns_go_type_in_hook_is_publishable() {
    let line = concat!(
        "time=2026-08-29T01:12:18.768114650Z level=info msg=\"Start hook executed\" ",
        "module=operator function=*resource.resource[*example.com/shopco/shop/pkg/k8s/apis/",
        "shop.example/v2.ShopNodeConfig].Start duration=190.38µs\n",
    );
    let out = scrub_domain(line, "example.com");
    assert!(out.contains("/v2.ShopNodeConfig]"), "{out}");
}

#[test]
fn dns_free_text_and_underscore_labels_are_scrubbed_whole() {
    let input = concat!(
        "connect to db.example-somalia.so port 5432\n",
        "resolver db01.corp.example-hidden.service timeout\n",
        "connect to www.example-serbia.rs failed\n",
        "path /srv/www.example-under_score.org/index.php\n",
    );
    let out = run_stdin(
        &["--distill", "--anonymize", "--seed", "1"],
        input.as_bytes(),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.lines().count(), 4);
    assert!(!out.contains("example") && !out.contains("score"), "{out}");
}

#[test]
fn dns_syslog_priority_is_literal() {
    let input = "<30>daemon.info started\n";
    let out = run_stdin(
        &["--distill", "--anonymize", "--seed", "1"],
        input.as_bytes(),
    );
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), input);
}

fn anonymized_text(input: &str) -> String {
    let output = run_stdin(&["--anonymize", "--seed", "1"], input.as_bytes());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn dns_underscore_only_label_is_literal() {
    let input = "GET https://_.example/path\nGET https://___.example/path\n";
    assert_eq!(anonymized_text(input), input);
}

#[test]
fn dns_double_file_endings_in_paths_are_literal() {
    let input = "load /tmp/example-site.tar.gz /tmp/example-site.tar.xz /tmp/example-site.tar.zst /tmp/example-site.log.gz /tmp/example-site.log.1\n";
    assert_eq!(anonymized_text(input), input);
}

#[test]
fn dns_api_groups_list_keeps_only_additional_matches() {
    let input = "{\"apiGroups\":[\"example-team.example\", \"example-other.example\", \"api.example.org\"]}\n";
    let out = anonymized_text(input);
    assert!(
        out.contains("example-team.example") && out.contains("example-other.example"),
        "{out}"
    );
    assert!(!out.contains("api.example.org"), "{out}");
}

#[test]
fn dns_json_escaped_url_host_is_replaced() {
    let out = anonymized_text("{\"url\":\"https:\\/\\/example-svc.rs\\/path\"}\n");
    assert!(!out.contains("example-svc.rs"), "{out}");
    assert!(
        out.contains("https:\\/\\/") && out.contains(".rs\\/path"),
        "{out}"
    );
}

#[test]
fn dns_port_before_path_is_not_a_source_location() {
    let out = anonymized_text("connect example-host.rs:8443/path main.rs:42 main.rs:42:7\n");
    assert!(!out.contains("example-host.rs"), "{out}");
    assert!(
        out.ends_with(".rs:8443/path main.rs:42 main.rs:42:7\n"),
        "{out}"
    );
}

#[test]
fn dns_escaped_alias_never_leaves_a_replaced_host_visible() {
    for dot in ["\\u002e", "\\u002E", "%2e", "%2E"] {
        let line = format!(
            "{{\"name\":\"example-peer.example\",\"alias\":\"example-peer{dot}example\"}}\n"
        );
        let out = run_stdin(
            &["--distill", "--anonymize", "--seed", "1"],
            line.as_bytes(),
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "{dot}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("example-peer"));
    }
}

fn json_templates(input: &[u8]) -> BTreeSet<String> {
    let output = run_stdin(&["--format", "json"], input);
    assert!(output.status.success());
    let set = templates(&output.stdout);
    assert!(!set.is_empty());
    set
}

#[test]
fn distilled_logs_reproduce_json_templates() {
    let patterns = [
        (
            "journal",
            "Dec 15 11:02:12 pine worker[$]: started task @ on console",
        ),
        ("kernel", "[  143.523] link @ carrier lost port $"),
        (
            "klog",
            "I0321 12:23:34.123456  354 worker.go:23] \"Sync complete\" node=\"@\" retries=$",
        ),
        (
            "access",
            "10.1.2.$ - - [12/Dec/2025:11:23:45 +0000] \"GET /@ HTTP/1.1\" % 124",
        ),
        (
            "operator",
            r#"{"level":"info","msg":"sync","worker":"@","attempt":$}"#,
        ),
        ("database", "LOG: checkpoint complete wrote $ buffers for @"),
        ("ci", "test @ finished"),
        (
            "audit",
            "type=SYSCALL msg=audit(1520000000.123:$): arch=c000003e syscall=$ success=yes exit=0 pid=1453",
        ),
        ("twins", "job alpha finished in zone east~ size $"),
        ("levels", "! worker finished batch @ on node pine"),
        ("status", "response status=% for request @ on pine"),
        ("anchor", "operation @ success=? account=oak"),
        (
            "continuation",
            "task @ failed\n    at oak.Worker.run(Worker.java:$)",
        ),
        ("clock", "2025-11-02T10:12:34Z job @ done in $ ms"),
        ("cap", "login refused for user word$ on console tty"),
        ("rare", "worker completed task @ at site ^ after retry"),
        ("cutoff", "login refused for user & on console tty"),
        ("family", "login refused for user @ on console tty"),
        ("slots", "worker @ queued item & for processing on pine"),
        ("numeric", "job @ finished in zone east size $"),
        ("positions", "received |"),
        ("addresses", "peer | closed @"),
        ("fields", r#"{"msg":"|"}"#),
        ("routes", "path | unavailable %"),
    ];
    let names = [
        "marlo", "tessa", "quillon", "brannoc", "ysolde", "perrin", "wendell", "corvin", "liane",
    ];
    let mut failures = Vec::new();
    let mut bytes = 0;
    for (kind, pattern) in patterns {
        for seed in [1, 5, 7] {
            let mut input = String::new();
            for i in 0..90 {
                let j = i * seed + seed;
                let mut fields = [
                    "10.0.0.1",
                    "pine.example.org",
                    "10.0.0.2",
                    "10.0.0.4",
                    "10.0.0.3",
                ];
                fields.rotate_left((i + seed) % 5);
                let line = pattern
                    .replace('@', names[j % 9])
                    .replace('&', names[(j / 3) % 6])
                    .replace('$', &(10 + j % 200).to_string())
                    .replace('%', ["200", "302", "404", "503"][j % 4])
                    .replace('!', ["INFO", "WARN", "ERROR"][j % 3])
                    .replace('?', if j % 2 == 0 { "yes" } else { "no" })
                    .replace('~', if i == 0 { "" } else { "," })
                    .replace('^', if i == 45 { "birch" } else { "pine" })
                    .replace('|', &fields.join(" "));
                input.push_str(&line);
                input.push('\n');
            }
            let copy = run_stdin(&["--distill"], input.as_bytes());
            let want = json_templates(input.as_bytes());
            let have = json_templates(&copy.stdout);
            bytes += copy.stdout.len();
            eprintln!(
                "{kind}/{seed} {} -> {} bytes",
                input.len(),
                copy.stdout.len()
            );
            if !copy.status.success() || want != have {
                failures.push(format!(
                    "{kind}/{seed} missing {:?} extra {:?} {}",
                    want.difference(&have).collect::<Vec<_>>(),
                    have.difference(&want).collect::<Vec<_>>(),
                    String::from_utf8_lossy(&copy.stderr)
                ));
            }
        }
    }
    eprintln!("total {bytes} failures {}", failures.len());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn version_change_keeps_the_earlier_name_after_the_word_cutoff() {
    let mut log = String::new();
    for (name, version) in [
        ("plum", "v1alpha1"),
        ("granite", "v1alpha1"),
        ("robin", "v1alpha1"),
        ("rose", "v1alpha1"),
        ("lilac", "v1alpha1"),
        ("badger", "v1alpha1"),
        ("poplar", "v1alpha1"),
        ("willow", "v1alpha1"),
        ("willow", "v1"),
        ("oak", "v1"),
        ("elm", "v1"),
        ("birch", "v1"),
        ("hazel", "v1"),
        ("ash", "v1"),
        ("palm", "v1"),
    ] {
        log.push_str(&format!("I0417 08:00:00.000001       7 handler.go:286] Adding GroupVersion {name}.example {version} to ResourceManager\n"));
    }
    let copy = run_stdin(&["--distill"], log.as_bytes());
    assert!(
        copy.status.success(),
        "{}",
        String::from_utf8_lossy(&copy.stderr)
    );
    assert_eq!(json_templates(log.as_bytes()), json_templates(&copy.stdout));
}

#[test]
fn long_json_records_keep_rare_kinds_and_report_omitted_templates() {
    let mut log = String::new();
    let payload = "x".repeat(19000);
    for i in 0..90u8 {
        let name = format!(
            "tree{}{}",
            char::from(b'a' + i / 26),
            char::from(b'a' + i % 26)
        );
        let fields = if i == 88 {
            r#""rare":true"#
        } else {
            r#""ok":true"#
        };
        log.push_str(&format!(
            r#"[pod/pine] {{"name":"{name}","owner":"{name}","data":"{payload}",{fields}}}"#
        ));
        log.push('\n');
    }
    let copy = run_stdin(&["--distill"], log.as_bytes());
    let err = String::from_utf8_lossy(&copy.stderr);
    assert!(copy.status.success(), "{err:.300}");
    let out = String::from_utf8(copy.stdout).unwrap();
    assert!(out.contains("\"rare\":true"));
    assert!(out.contains("\"ok\":true"));
    assert!(out.len() < log.len());
    let original = json_templates(log.as_bytes());
    let actual = json_templates(out.as_bytes());
    assert!(actual.is_subset(&original));
    assert!(
        err.contains(&format!(
            "{} JSON-only templates omitted",
            original.len() - actual.len()
        )),
        "{err:.300}"
    );
}
