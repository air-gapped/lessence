use regex::Regex;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

fn bin() -> Command {
    crate::common::lessence()
}

#[test]
fn dotted_names_with_numbers_stay_hidden() {
    let forms = [
        ("dial db1.prod:5432 refused", "db1.prod"),
        ("retry oak.prod:5432 after oak.prod failed", "oak.prod"),
        ("to relay.example.org:443", "relay.example.org"),
        ("metric jobs.failed:12", "jobs.failed"),
        ("build.ok:3", "build.ok"),
        ("count 'edge.prod':12", "edge.prod"),
        ("retry [node.prod]:12", "node.prod"),
        ("send (queue.prod):80", "queue.prod"),
        (r#"dial "box.prod":42"#, "box.prod"),
    ];
    let dir = scratch_outside_tmpfs();
    let input = write_input(dir.path(), &forms.map(|(line, _)| line.to_owned()));
    for args in [
        &["--sanitize", "host"][..],
        &["--sanitize", "host:redact"],
        &["--sanitize", "host:pseudonym"],
        &["--distill", "--anonymize", "--seed", "1"],
    ] {
        let out = bin().args(args).arg(&input).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && !stdout.is_empty(),
            "{args:?}: {stderr}"
        );
        for (_, name) in forms {
            assert!(
                !stdout.contains(name) && !stderr.contains(name),
                "{args:?}: {name} survived in {stdout} {stderr}"
            );
        }
    }
}

fn scratch_outside_tmpfs() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/test-reports");
    std::fs::create_dir_all(&base).expect("scratch dir");
    tempfile::TempDir::new_in(&base).expect("scratch dir")
}

const MODES: &[&[&str]] = &[
    &["--overview", "all"],
    &["--no-report"],
    &["--essence"],
    &["--format", "json"],
    &["--format", "markdown"],
    &["--top", "1"],
    &["--summary"],
    &["--preflight"],
];

fn saves_report(mode: &[&str]) -> bool {
    !mode.iter().any(|a| {
        matches!(
            *a,
            "--no-report" | "--format" | "--top" | "--summary" | "--preflight" | "--explain"
        )
    })
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else {
            out.push(path);
        }
    }
    out
}

static GLUED_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<(?:IP|HOST|EMAIL|SECRET|JWT|KEY)(?::[0-9a-f]{16})?>[0-9A-Za-z]").unwrap()
});

fn write_input(dir: &Path, lines: &[String]) -> PathBuf {
    let path = dir.join("input.log");
    std::fs::write(&path, lines.join("\n") + "\n").expect("write input");
    path
}

fn all_output_of_run(input: &Path, args: &[&str], mode: &[&str]) -> String {
    let dir = scratch_outside_tmpfs();
    let mut cmd = bin();
    cmd.args(args).args(mode);
    if saves_report(mode) {
        cmd.args(["--report-dir", dir.path().to_str().unwrap()]);
    }
    let out = cmd.arg(input).output().expect("run lessence");
    if mode.contains(&"--stats-json") {
        let stats: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
        assert!(stats["input_lines"].is_number());
    }
    assert!(
        out.status.success(),
        "{args:?} {mode:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut all = String::from_utf8_lossy(&out.stdout).into_owned();
    all.push_str(&String::from_utf8_lossy(&out.stderr));
    if saves_report(mode) {
        let files = files_under(dir.path());
        assert!(!files.is_empty(), "{args:?} {mode:?}: no report saved");
        for file in files {
            all.push_str(&std::fs::read_to_string(file).expect("read report"));
        }
    }
    all
}

fn assert_absent_everywhere(input: &Path, variants: &[(&[&str], &[&str])]) {
    for (args, values) in variants {
        for mode in MODES {
            let out = all_output_of_run(input, args, mode);
            for value in *values {
                assert!(
                    !out.contains(value),
                    "{args:?} {mode:?}: {value:?} is in the output:\n{out}"
                );
            }
            assert!(
                !GLUED_TAG.is_match(&out),
                "{args:?} {mode:?}: a tag is followed by an alphanumeric:\n{out}"
            );
        }
    }
}

#[test]
fn masking_replaces_whole_addresses() {
    let dir = scratch_outside_tmpfs();
    let lines: Vec<String> = (1..=4)
        .map(|i| {
            format!(
                "route {i} from 192.0.2.1 to 192.0.2.15 via gw.example.com and gw.example.com.au \
                 notify ann@example.com and joann@example.com"
            )
        })
        .collect();
    let input = write_input(dir.path(), &lines);
    let ips: &[&str] = &["192.0.2.1"];
    let hosts: &[&str] = &["gw.example.com"];
    let emails: &[&str] = &["ann@example.com"];
    assert_absent_everywhere(
        &input,
        &[
            (&["--sanitize", "ip"], ips),
            (&["--sanitize", "ip:pseudonym"], ips),
            (&["--sanitize", "host"], hosts),
            (&["--sanitize", "host:pseudonym"], hosts),
            (&["--sanitize", "email"], emails),
            (&["--sanitize", "email:pseudonym"], emails),
            (&["--sanitize-pii"], emails),
        ],
    );

    let out = all_output_of_run(&input, &["--sanitize", "ip:pseudonym"], &["--no-report"]);
    let line = out
        .lines()
        .find(|l| l.starts_with("route 1 "))
        .expect("{out}");
    let tags: std::collections::HashSet<&str> = Regex::new(r"<IP:[0-9a-f]{16}>")
        .unwrap()
        .find_iter(line)
        .map(|m| m.as_str())
        .collect();
    assert_eq!(
        tags.len(),
        2,
        "two addresses are two pseudonyms, not one: {line}"
    );
}

#[test]
fn masking_is_independent_of_disabled_detectors() {
    let dir = scratch_outside_tmpfs();
    let mut lines = Vec::new();
    for i in 1..=4 {
        lines.push(format!(
            "Nov 10 10:00:0{i} gwlab sshd[12{i}]: session for alice@example.com from 2001:db8::7 id{i}"
        ));
        lines.push(format!(
            "\"GET /reset?user=bob@example.com HTTP/1.1\" 200 {i}"
        ));
        lines.push(format!("fetch http://[2001:db8::9]:8080/health try {i}"));
    }
    let input = write_input(dir.path(), &lines);
    let emails: &[&str] = &["alice@example.com", "bob@example.com"];
    let ips: &[&str] = &["2001:db8::7", "2001:db8::9"];
    let hosts: &[&str] = &["gwlab"];
    assert_absent_everywhere(
        &input,
        &[
            (&["--sanitize-pii"], emails),
            (&["--sanitize-pii", "--disable-patterns", "email"], emails),
            (
                &["--sanitize", "email", "--disable-patterns", "email"],
                emails,
            ),
            (
                &[
                    "--sanitize",
                    "email:pseudonym",
                    "--disable-patterns",
                    "email",
                ],
                emails,
            ),
            (&["--sanitize", "ip"], ips),
            (&["--sanitize", "ip", "--disable-patterns", "network"], ips),
            (
                &[
                    "--sanitize",
                    "ip:pseudonym",
                    "--disable-patterns",
                    "network",
                ],
                ips,
            ),
            (
                &["--sanitize", "host", "--disable-patterns", "network"],
                hosts,
            ),
            (
                &[
                    "--sanitize",
                    "host:pseudonym",
                    "--disable-patterns",
                    "network",
                ],
                hosts,
            ),
        ],
    );
}

#[test]
fn credential_forms_mask_the_secret_part() {
    let dir = scratch_outside_tmpfs();
    let mut lines = Vec::new();
    lines.push("dial postgres://app:Hunter2Secret@db.example.com:5432/x".to_string());
    lines.push("cache redis://:Hunter2Secret@cache.example.net:6379 connected".to_string());
    lines.push("broker for queue amqp://svc:Hunter2Secret@mq.example.org/vhost is up".to_string());
    for i in 1..=4 {
        lines.push(format!(
            "GET /api {i} Authorization: Bearer Zm9vYmFyYmF6cXV4MTIz"
        ));
        lines.push(format!(
            "check {i} Proxy-Authorization: Basic YWxpY2U6czNjcjN0UGFzcw=="
        ));
    }
    let input = write_input(dir.path(), &lines);
    let secrets: &[&str] = &[
        "Zm9vYmFyYmF6cXV4MTIz",
        "Hunter2Secret",
        "YWxpY2U6czNjcjN0UGFzcw",
    ];
    assert_absent_everywhere(
        &input,
        &[
            (&["--sanitize", "credential"], secrets),
            (&["--sanitize", "credential:pseudonym"], secrets),
            (&["--sanitize-pii"], secrets),
        ],
    );

    let out = all_output_of_run(&input, &["--sanitize", "credential"], &["--no-report"]);
    for kept in [
        "Authorization: <SECRET>",
        "postgres://app:<SECRET>@db.example.com:5432/x",
        "Proxy-Authorization: <SECRET>",
    ] {
        assert!(
            out.contains(kept),
            "{kept:?} missing; the rest of each line stays:\n{out}"
        );
    }
}

#[test]
fn ranked_output_masks_every_template() {
    let dir = scratch_outside_tmpfs();
    let mut lines: Vec<String> = (1..=6)
        .map(|i| format!("job {i} finished cleanly in worker pool"))
        .collect();
    lines.extend((1..=3).map(|i| format!("login user=bob password=Wren{i}Fable9")));
    let input = write_input(dir.path(), &lines);
    let secrets: &[&str] = &["Fable9"];
    assert_absent_everywhere(
        &input,
        &[
            (&["--sanitize", "credential"], secrets),
            (&["--sanitize", "credential:pseudonym"], secrets),
            (&["--sanitize-pii"], secrets),
        ],
    );
    for top in ["0", "1", "2"] {
        for format in ["text", "json"] {
            let out = all_output_of_run(
                &input,
                &["--sanitize-pii", "--format", format],
                &["--top", top],
            );
            assert!(!out.contains("Fable9"), "--top {top} {format}:\n{out}");
        }
    }
}

#[test]
fn explain_shows_the_first_difference_masked() {
    let dir = scratch_outside_tmpfs();
    let mut lines: Vec<String> = (1..=3)
        .map(|i| format!("login user=bob password=Wren{i}Fable9 ok"))
        .collect();
    lines.push("login user=bob token=Quill7Marsh ok then stop".to_string());
    lines.push("login user=bob api_key: \"Heron5 Stoat8\" from 198.51.100.21".to_string());
    lines.push("login user=bob api_key: \"Heron6 Stoat8\" from 198.51.100.22".to_string());
    let input = write_input(dir.path(), &lines);
    let secrets: &[&str] = &["Fable9", "Quill7Marsh", "Stoat8", "Heron", "198.51.100"];
    for args in [
        &["--sanitize", "credential,ip"][..],
        &["--sanitize", "credential:pseudonym,ip:pseudonym"],
        &["--sanitize-pii", "--sanitize", "ip"],
        &[
            "--sanitize",
            "credential,ip",
            "--disable-patterns",
            "quoted-string",
        ],
    ] {
        let run = bin()
            .args(args)
            .arg("--explain")
            .arg(&input)
            .output()
            .expect("run lessence");
        assert!(run.status.success(), "{args:?}");
        let out = String::from_utf8_lossy(&run.stdout);
        let err = String::from_utf8_lossy(&run.stderr);
        for value in secrets {
            assert!(
                !out.contains(value) && !err.contains(value),
                "{args:?}: {value:?} is in:\n{out}{err}"
            );
        }
        let mut diffs = 0;
        for record in out.lines() {
            let record: serde_json::Value = serde_json::from_str(record).expect("JSONL");
            let Some(diff) = record["nearest"]["first_diff"].as_object() else {
                continue;
            };
            diffs += 1;
            if record["count"] != 1 {
                continue;
            }
            let normalized = record["normalized"].as_str().expect("normalized");
            let at = diff["at"].as_u64().expect("at") as usize;
            let ours = diff["ours"].as_str().expect("ours");
            assert!(
                normalized
                    .get(at..)
                    .is_some_and(|rest| rest.starts_with(ours)),
                "{args:?}: first_diff shows the word as the masked line shows it, at an offset \
                 into the masked normalized text; {ours:?} is not at {at} of {normalized:?}"
            );
        }
        assert!(diffs >= 1, "{args:?}: no first_diff records:\n{out}");
    }
}

#[test]
fn a_rollup_sample_masks_each_value_whole() {
    let dir = scratch_outside_tmpfs();
    let lines: Vec<String> = (1..=4)
        .map(|i| format!("copy {i} from 192.0.2.1 to /data/192.0.2.123/out"))
        .collect();
    let input = write_input(dir.path(), &lines);
    let values: &[&str] = &["192.0.2.1", "23/out"];
    assert_absent_everywhere(
        &input,
        &[
            (&["--sanitize", "ip"], values),
            (&["--sanitize", "ip:pseudonym"], values),
        ],
    );
    let out = all_output_of_run(&input, &["--sanitize", "ip"], &["--no-report"]);
    assert!(
        out.contains("/data/<IP>/out"),
        "an address inside a path is masked whole: {out}"
    );
}

#[test]
fn a_folded_credential_is_masked_in_every_sample() {
    let dir = scratch_outside_tmpfs();
    let mut lines = Vec::new();
    for (i, pw) in ["Gale4Hollow", "Brook9Cinder", "Fern6Thistle", "Moss2Quarry"]
        .iter()
        .enumerate()
    {
        lines.push(format!(
            "dial postgres://app:{pw}@db.example.com:5432/x ok {i}"
        ));
        lines.push(format!(
            "GET /api {i} Authorization: Basic WnBx/{pw}/cjN0UGFz"
        ));
    }
    let input = write_input(dir.path(), &lines);
    let secrets: &[&str] = &["Gale4", "Brook9", "Fern6", "Moss2", "cjN0UGFz"];
    assert_absent_everywhere(
        &input,
        &[
            (&["--sanitize", "credential"], secrets),
            (&["--sanitize", "credential:pseudonym"], secrets),
            (&["--sanitize", "credential,host"], secrets),
            (&["--sanitize-pii"], secrets),
        ],
    );
    let out = all_output_of_run(&input, &["--sanitize", "credential"], &["--no-report"]);
    assert!(
        out.contains("app:<SECRET>@db.example.com"),
        "a folded credential is masked where it stands: {out}"
    );
}

#[test]
fn a_named_entity_is_found_with_its_detector_disabled() {
    let dir = scratch_outside_tmpfs();
    let lines: Vec<String> = (1..=4)
        .map(|i| {
            let host = if i % 2 == 0 { "gwlab-b" } else { "gwlab" };
            format!(
                "Nov 10 10:00:0{i} {host} sshd[12{i}]: accepted carol{i}@example.com \
                 from 192.0.2.7{i} port 22 id{i}"
            )
        })
        .collect();
    let input = write_input(dir.path(), &lines);
    let ips: &[&str] = &["0.2.7"];
    let hosts: &[&str] = &["gwlab"];
    let emails: &[&str] = &["carol"];
    assert_absent_everywhere(
        &input,
        &[
            (&["--sanitize", "ip", "--disable-patterns", "network"], ips),
            (
                &[
                    "--sanitize",
                    "ip:pseudonym",
                    "--disable-patterns",
                    "network",
                ],
                ips,
            ),
            (
                &["--sanitize", "host", "--disable-patterns", "timestamp"],
                hosts,
            ),
            (
                &[
                    "--sanitize",
                    "host:pseudonym",
                    "--disable-patterns",
                    "timestamp,network",
                ],
                hosts,
            ),
            (
                &["--sanitize", "email", "--disable-patterns", "email,network"],
                emails,
            ),
        ],
    );
}

#[test]
fn an_address_with_any_port_is_replaced() {
    let dir = scratch_outside_tmpfs();
    let mut lines = Vec::new();
    for i in 1..=4 {
        lines.push(format!("peer 198.51.100.3:99999 dropped {i}"));
        lines.push(format!("peer [2001:db8::5]:70000 dropped {i}"));
    }
    let input = write_input(dir.path(), &lines);
    let ips: &[&str] = &["198.51.100.3", "2001:db8::5"];
    assert_absent_everywhere(
        &input,
        &[
            (&["--sanitize", "ip"], ips),
            (&["--sanitize", "ip:pseudonym"], ips),
        ],
    );

    let out = bin()
        .args(["--anonymize", "--seed", "1"])
        .arg(&input)
        .output()
        .expect("run lessence");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut all = String::from_utf8_lossy(&out.stdout).into_owned();
    all.push_str(&String::from_utf8_lossy(&out.stderr));
    for ip in ips {
        assert!(!all.contains(ip), "{ip:?} survived --anonymize:\n{all}");
    }
    assert_eq!(all.matches(":99999 dropped").count(), 4, "{all}");
}

const MASK_OUTPUTS: &[&[&str]] = &[
    &[],
    &["--overview", "all"],
    &["--no-report"],
    &["--format", "json"],
    &["--format", "markdown"],
    &["--explain"],
    &["--summary"],
    &["--preflight"],
    &["--stats-json", "--no-report"],
];

#[test]
fn masking_across_delimiters_and_outputs() {
    let dir = scratch_outside_tmpfs();
    let cases = [
        ("host", "peer hazel.example.org", "hazel.example.org"),
        ("host", r#""pine.example.org""#, "pine.example.org"),
        ("host", r"https:\/\/spruce.dc1/a", "spruce.dc1"),
        ("host", "amqp://u:p@fir@cedar.dc3:82/x", "cedar.dc3"),
        ("host", "https://oak.zone.co:8443/path", "oak.zone.co"),
        ("host", "ws://u:p@ash.dc1/x", "ash.dc1"),
        ("host", "postgres://elm.dc2/db", "elm.dc2"),
        ("host", "https://grafana:3000/x", "grafana"),
        ("host", "redis://cache/0", "cache"),
        ("host", "url=db1.shop.example/path/x", "db1.shop.example"),
        ("host", "//db2.shop.example/x", "db2.shop.example"),
        (
            "host",
            "registry.shop.example/team/app:1.2",
            "registry.shop.example",
        ),
        ("host", "k8s.io/client-go", "k8s.io"),
        ("host", "amqp://u:p@brook:42/x", "brook"),
        ("host", "//cedarbox.example/x", "cedarbox.example"),
        ("ip", "\x1b[31m192.0.2.17\x1b[0m", "192.0.2.17"),
        ("ip", "192.0.\x1b[32m2.18\x1b[0m", "192.0.2.18"),
        ("ip", "https://192.0.2.19:443/a", "192.0.2.19"),
        ("ip", "'192.0.2.20'", "192.0.2.20"),
        ("ip", "2001:db8::17", "2001:db8::17"),
        ("ip", "192.0.2.21", "192.0.2.21"),
        ("email", "ivy@ash.co", "ivy@ash.co"),
        ("email", "mailto:_ivy@elm.co", "_ivy@elm.co"),
        ("email", "'_ivy@oak.co'", "_ivy@oak.co"),
        ("email", "i\x1b[31mvy@bay.co\x1b[0m", "ivy@bay.co"),
        ("email", "_ivy@leaf.co", "_ivy@leaf.co"),
        ("email", "!ivy@fern.co", "!ivy@fern.co"),
        ("credential", "{'token':'Pine9'}", "Pine9"),
        ("credential", "token=Ash719", "Ash719"),
        ("credential", "b password=ab}Drift78 end", "Drift78"),
        ("credential", "c {password=ab]Glade79}", "Glade79"),
        ("credential", "token='Two Oak7'", "Oak7"),
        ("credential", r#"{"token":"Fern7"}"#, "Fern7"),
        ("credential", r#""password" = Elm711"#, "Elm711"),
        ("credential", r#"{"token":"abc\" Pear8"}"#, "Pear8"),
        ("credential", "token=Jun\x1b[32miper7\x1b[0m", "Juniper7"),
        ("credential", r#"{"m":"{\"token\":\"Maple7\"}"}"#, "Maple7"),
        (
            "credential",
            r#"\\\"token\\\" = \\\"Two Birch8\\\""#,
            "Birch8",
        ),
        ("credential", "\x1b[31mtoken\x1b[0m=Cedar6", "Cedar6"),
        ("credential", "amqp://u:rose'jay@mq", "rose'jay"),
        ("credential", "http://u:fog@fir'bay@x", "fir'bay"),
    ];
    let sgr = Regex::new(r"(?:\x1b|\\u001b)\[[0-9;]*m").unwrap();
    let mut leaks = Vec::new();
    for class in ["host", "ip", "email", "credential"] {
        let rows: Vec<_> = cases.iter().filter(|row| row.0 == class).collect();
        let input = write_input(
            dir.path(),
            &rows.iter().map(|row| row.1.to_string()).collect::<Vec<_>>(),
        );
        for mode in MASK_OUTPUTS {
            let out = all_output_of_run(&input, &["--sanitize", class, "--preserve-color"], mode);
            let visible = sgr.replace_all(&out, "");
            for row in &rows {
                if visible.contains(row.2) {
                    leaks.push((mode, row.2));
                }
            }
        }
    }
    assert!(leaks.is_empty(), "{leaks:?}");
}

#[test]
fn masking_keeps_json_strings() {
    let dir = scratch_outside_tmpfs();
    let input = write_input(dir.path(), &[r#"{"token":"Pine9"}"#.into()]);
    let out = bin()
        .args(["--preflight", "--sanitize-pii"])
        .arg(input)
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["format"]["json"], 1);
    assert_eq!(
        report["templates"]["shown"][0]["template"],
        r#"{"token":"<SECRET>"}"#
    );
}

#[test]
fn distill_refuses_masking() {
    let dir = scratch_outside_tmpfs();
    let input = write_input(dir.path(), &["token=Elm9".into()]);
    for args in [&["--sanitize-pii"][..], &["--sanitize", "host:pseudonym"]] {
        let out = bin()
            .arg("--distill")
            .args(args)
            .arg(&input)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--anonymize"));
    }
}

#[test]
fn anonymize_keeps_address_separators() {
    let dir = scratch_outside_tmpfs();
    for (value, shape) in [
        ("00-00-5e-00-53-01", r"([0-9a-f]{2}-){5}[0-9a-f]{2}"),
        ("0000.5e00.5301", r"([0-9a-f]{4}\.){2}[0-9a-f]{4}"),
        ("https://a_b.dc1/", r"https://[^/]+/"),
    ] {
        let input = write_input(dir.path(), &[value.into()]);
        for args in [&[][..], &["--distill"]] {
            let out = bin()
                .args(args)
                .args(["--anonymize", "--seed", "1"])
                .arg(&input)
                .output()
                .unwrap();
            let shown = String::from_utf8(out.stdout).unwrap();
            assert!(
                out.status.success()
                    && !shown.contains(value)
                    && Regex::new(shape).unwrap().is_match(&shown),
                "{shown}"
            );
        }
    }
}

#[test]
fn masked_counts_follow_the_displayed_samples() {
    let dir = scratch_outside_tmpfs();
    for (class, kind, a, b) in [
        ("ip", "IPV4", "192.0.2.1", "192.0.2.2"),
        ("host", "FQDN", "oak.example.org", "elm.example.org"),
        ("email", "EMAIL", "oak@leaf.co", "elm@leaf.co"),
    ] {
        let input = write_input(dir.path(), &[a.into(), b.into(), b.into()]);
        let out = bin()
            .args(["--json", "--sanitize", class])
            .arg(input)
            .output()
            .unwrap();
        let group: serde_json::Value =
            serde_json::from_slice(out.stdout.split(|b| *b == b'\n').next().unwrap()).unwrap();
        let variation = &group["variation"][kind];
        assert_eq!(variation["distinct_count"], 2);
        assert_eq!(variation["samples_complete"], false);
        assert_eq!(variation["samples"].as_array().unwrap().len(), 1);
        assert_eq!(variation["sample_counts"], serde_json::json!([3]));
    }
}

#[test]
fn pii_lookalikes_stay_readable() {
    let dir = scratch_outside_tmpfs();
    let controls = [
        "token bucket is empty",
        r#""tokens":12"#,
        "max_tokens=4096",
        r#"{"token_type":"bearer"}"#,
        "main.go:12",
        "1.2.3",
        "user@",
        "@mention",
        "acdaacda-0000-4000-8000-abcdefabcdef",
        "12-31-2030",
        "https://oak.example.org/x",
    ];
    let input = write_input(dir.path(), &controls.map(String::from));
    let out = bin()
        .args(["--sanitize-pii", "--no-report", "-q"])
        .arg(input)
        .output()
        .unwrap();
    let shown = String::from_utf8(out.stdout).unwrap();
    for line in controls {
        assert!(shown.contains(line), "{shown}");
    }
    let prose = write_input(dir.path(), &["password: must not be empty".into()]);
    let out = bin()
        .args(["--sanitize-pii", "--no-report", "-q"])
        .arg(prose)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        "password: <SECRET> not be empty"
    );
}

#[test]
fn different_pseudonyms_fold_together() {
    let dir = scratch_outside_tmpfs();
    for (class, a, b) in [
        ("host", "ws://oak.example.org/x", "ws://elm.example.org/x"),
        ("credential", "token='Pine9'", "token='Birch8'"),
        ("ip", "192.0.2.1", "192.0.2.2"),
        ("email", "_ivy@leaf.co", "_elm@leaf.co"),
    ] {
        let input = write_input(dir.path(), &[a.into(), b.into()]);
        let out = bin()
            .args(["--json", "--sanitize", &format!("{class}:pseudonym")])
            .arg(input)
            .output()
            .unwrap();
        let group: serde_json::Value =
            serde_json::from_slice(out.stdout.split(|b| *b == b'\n').next().unwrap()).unwrap();
        assert_eq!(group["count"], 2, "{group}");
        assert_ne!(group["first"]["line"], group["last"]["line"]);
    }
}

#[test]
fn masking_keeps_the_authority_and_field_boundaries() {
    let both = lessence::sanitize::Sanitizer::parse(&["host,credential,ip".into()], false)
        .unwrap()
        .unwrap();
    let host = lessence::sanitize::Sanitizer::parse(&["host".into()], false)
        .unwrap()
        .unwrap();
    for (line, expected) in [
        ("b password=ab}cd end", "b password=<SECRET> end"),
        ("c {password=ab]cd}", "c {password=<SECRET>}"),
        (
            "password=ab]cd;token=ab}cd&k=1",
            "password=<SECRET>;token=<SECRET>&k=1",
        ),
        (
            "token=abc] password=abc}",
            "token=<SECRET> password=<SECRET>",
        ),
        ("[token=ab]cd],next", "[token=<SECRET>],next"),
        ("https://grafana:3000/x", "https://<HOST>:3000/x"),
        ("redis://cache/0", "redis://<HOST>/0"),
        ("amqp://u:p@ss@brook:42/x", "amqp://u:<SECRET>@<HOST>:42/x"),
        ("url=db1.shop.example/path/x", "url=<HOST>/path/x"),
        ("/db1.shop.example/path/x", "/<HOST>/path/x"),
        ("url=registry.shop.example:5000/app", "url=<HOST>:5000/app"),
        ("//db1.shop.example/x", "//<HOST>/x"),
        ("//cedarbox/x", "//cedarbox/x"),
        ("registry.shop.example/team/app:1.2", "<HOST>/team/app:1.2"),
        ("k8s.io/client-go", "<HOST>/client-go"),
        ("https://192.0.2.1:42/x", "https://<IP>:42/x"),
        ("http://0.1.2.3/x", "http://<IP>/x"),
        ("https://192.000.002.003/x", "https://<IP>/x"),
        ("https://[2001:db8::1]/x", "https://[<IP>]/x"),
    ] {
        assert_eq!(both.mask_text(line), expected, "{line}");
    }
    for line in [
        "main.go",
        "app.log",
        "/var/log/app.log",
        "main.go:12",
        "/var/log/app.log/old",
        "main.go/symbol",
        "https://localhost:3000/x",
        "redis://u:p@localhost/0",
        "https://192.0.2.1:42/x",
        "https://192.000.002.003/x",
        "http://0.1.2.3/x",
        "https://[2001:db8::1]/x",
    ] {
        assert_eq!(host.mask_text(line), line);
    }
}

/// Every four-character slice includes a Han character that cannot come from report syntax.
fn marked_value(rng: &mut rand_chacha::ChaCha8Rng, alphabet: &str) -> String {
    use rand::Rng;
    let choices: Vec<_> = alphabet.chars().collect();
    let mut value = String::new();
    for _ in 0..rng.random_range(3..10) {
        value.push(rng.random_range('\u{4e00}'..='\u{9fff}'));
        value.push(choices[rng.random_range(0..choices.len())]);
    }
    value.push(rng.random_range('\u{4e00}'..='\u{9fff}'));
    value
}

#[test]
fn masking_random_values_across_all_outputs() {
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(727);
    let mut lines = Vec::new();
    let classes = "host,credential,ip";
    let masker = lessence::sanitize::Sanitizer::parse(&[classes.into()], false)
        .unwrap()
        .unwrap();
    for _ in 0..2_000 {
        let bare = marked_value(&mut rng, r#"}])'"\@:/?#%=abcЖλش"#);
        let secret = marked_value(&mut rng, r#"}])'"\@:/?#%&=abcЖλش ,;"#);
        let quoted = serde_json::to_string(&secret).unwrap();
        let single = secret.replace('\\', r"\\").replace('\'', r"\'");
        let nested = serde_json::to_string(&format!(r#"{{"token":{quoted}}}"#)).unwrap();
        let password = marked_value(&mut rng, r#"}])'"\@:%&=abcЖλش"#)
            .replace('"', "%22")
            .replace('\'', "%27");
        let host = marked_value(&mut rng, "abc123Жλش");
        let domain = format!("{host}.{}", marked_value(&mut rng, "abcЖλش"));
        let reg_name = marked_value(&mut rng, "abc123Жλش_-~!'()&=+%")
            .replace('%', "%25")
            .replace('\'', "%27")
            .replace('(', "%28")
            .replace(')', "%29");
        for (line, expected) in [
            (format!("password={bare} end"), "password=<SECRET> end"),
            (format!("{{password={bare}}}"), "{password=<SECRET>}"),
            (format!("[token={bare}]"), "[token=<SECRET>]"),
            (format!("'token':'{single}'"), "'token':'<SECRET>'"),
            (
                format!(r#"{{"token":{quoted}}}"#),
                r#"{"token":"<SECRET>"}"#,
            ),
            (nested, r#""{\"token\":\"<SECRET>\"}""#),
            (
                format!("https://{reg_name}:3000/x"),
                "https://<HOST>:3000/x",
            ),
            (format!("redis://{host}/0"), "redis://<HOST>/0"),
            (
                format!("amqp://u:{password}@{host}:42/x"),
                "amqp://u:<SECRET>@<HOST>:42/x",
            ),
            (format!("url={domain}/path/x"), "url=<HOST>/path/x"),
            (format!("//{domain}/x"), "//<HOST>/x"),
            (format!("{domain}/team/app:1.2"), "<HOST>/team/app:1.2"),
        ] {
            assert_eq!(masker.mask_text(&line), expected, "{line}");
            lines.push(line);
        }
    }
    let dir = scratch_outside_tmpfs();
    let input = write_input(dir.path(), &lines);
    for mode in MASK_OUTPUTS {
        let out = all_output_of_run(&input, &["--sanitize", classes], mode);
        assert!(
            !out.contains(|c: char| ('\u{4e00}'..='\u{9fff}').contains(&c)),
            "{mode:?}"
        );
    }
}

fn wrapped_json(line: &str) -> String {
    serde_json::json!({"message":line}).to_string()
}

#[test]
fn masking_keeps_surrounding_text_at_each_json_depth() {
    let mut failures = Vec::new();
    for (spec, input, expected) in [
        (
            "host,credential",
            "http://u:rose'jay@mq",
            "http://u:<SECRET>@<HOST>",
        ),
        (
            "host,credential",
            "http://svc:8080'abc@foo.example",
            "http://<HOST>:8080'abc@foo.example",
        ),
        (
            "email,credential",
            r#"{"msg":"failed password=abcd","status":"failed"}"#,
            r#"{"msg":"failed password=<SECRET>","status":"failed"}"#,
        ),
        (
            "email,credential",
            "http://u:pass@box.example/login",
            "http://u:<SECRET>@box.example/login",
        ),
        (
            "host,credential,email",
            "http://u:pass@box.example/login",
            "http://u:<SECRET>@<HOST>/login",
        ),
        (
            "host",
            "http://box,error=broken",
            "http://<HOST>,error=broken",
        ),
        ("host", "//foo.example", "//<HOST>"),
        (
            "email,credential",
            "url='http://svc:8080',user='bob@corp.example'",
            "url='http://svc:8080',user='<EMAIL>'",
        ),
        (
            "email,credential",
            r#"{"upstream":"http://svc:8080","level":"error","msg":"refused","user":"bob@corp.example"}"#,
            r#"{"upstream":"http://svc:8080","level":"error","msg":"refused","user":"<EMAIL>"}"#,
        ),
        (
            "email,credential",
            "GET /q?id=4711&act=delete&user=zeb@corp.example 200",
            "GET /q?id=4711&act=delete&user=<EMAIL> 200",
        ),
        (
            "email,credential",
            "/srv/alpha/deleted/zeb@corp.example, https://zeb@corp.example/x",
            "/srv/alpha/deleted/<EMAIL>, https://<EMAIL>/x",
        ),
        (
            "credential",
            r#"password=\"Quokka1\"tail1"#,
            "password=<SECRET>",
        ),
        ("credential", r#"token:\"\"Quokka5"#, "token:<SECRET>"),
        (
            "host",
            "http://box,http://bay end",
            "http://<HOST>,http://<HOST> end",
        ),
        (
            "host",
            "(http://box) x and url='http://box'",
            "(http://<HOST>) x and url='http://<HOST>'",
        ),
        (
            "host",
            "http://box;http://bay",
            "http://<HOST>;http://<HOST>",
        ),
        (
            "host",
            "//TODO fix, GET //x HTTP/1.1, /var//log/app.log",
            "//TODO fix, GET //x HTTP/1.1, /var//log/app.log",
        ),
        (
            "host",
            "path=/opt/app-1.2.3/lib/x.so, v1.2.3/bin, /etc/x.service.d/a",
            "path=/opt/app-1.2.3/lib/x.so, v1.2.3/bin, /etc/x.service.d/a",
        ),
        (
            "host",
            r#"{"url":"http://zebj.corp.example:8080","user":"bob@corp.example"}"#,
            r#"{"url":"http://<HOST>:8080","user":"bob@corp.example"}"#,
        ),
        (
            "host",
            "kafka://zebk3:9092,zebk4:9092/x",
            "kafka://<HOST>:9092,<HOST>:9092/x",
        ),
        (
            "email,credential",
            r#"-H "Authorization: Basic YWxpY2U6cGFzczEyMzQ=""#,
            r#"-H "Authorization: <SECRET>""#,
        ),
        (
            "email,credential",
            r#"-H "Authorization: Basic YWxpY2U6cGFzczEyMzQ="; echo "next""#,
            r#"-H "Authorization: <SECRET>"; echo "next""#,
        ),
        (
            "email,credential",
            r#"{"name":"DB_PASSWORD","value":"two words"}"#,
            r#"{"name":"DB_PASSWORD","value":"<SECRET>"}"#,
        ),
        (
            "email,credential",
            r#""DB_PASSWORD=two words""#,
            r#""DB_PASSWORD=<SECRET> words""#,
        ),
        (
            "email,credential",
            "redis://u:Ab,Cd9@cache/0",
            "redis://u:<SECRET>@cache/0",
        ),
        (
            "credential",
            r#"password="abc Quokka1"tail7 end"#,
            "password=<SECRET> end",
        ),
        (
            "host",
            "ssh root@db1.corp.example up, jdbc:oracle:thin:@db1.corp.example:1521",
            "ssh root@<HOST> up, jdbc:oracle:thin:@<HOST>:1521",
        ),
        (
            "email,credential",
            "{'url':'http://u:Quokka7@db','user':'bob@corp.example'}",
            "{'url':'http://u:<SECRET>@db','user':'<EMAIL>'}",
        ),
        (
            "email,credential",
            "see http://u:Quok'ka7@db and 'http://svc:8080','user':'bob@corp.example'",
            "see http://u:<SECRET>@db and 'http://svc:8080','user':'<EMAIL>'",
        ),
        (
            "credential",
            "{'Authorization': 'Bearer Quokka7=Wombat8', 'n': 1}",
            "{'Authorization': '<SECRET>', 'n': 1}",
        ),
        (
            "credential",
            r#"password=\"abc\"$Quokka7 x"#,
            "password=<SECRET> x",
        ),
        (
            "host",
            "nginx.service/start failed, crond.timer/start failed",
            "nginx.service/start failed, crond.timer/start failed",
        ),
        (
            "credential",
            r#"<login token="Quokka7"/><result>denied</result>"#,
            r#"<login token="<SECRET>"/><result>denied</result>"#,
        ),
        (
            "credential",
            r#"password="Quokka7"-error and password="Quokka7"=>denied"#,
            r#"password="<SECRET>"-error and password="<SECRET>"=>denied"#,
        ),
        (
            "credential",
            r#"\"token\": null\npassword: Quokka7 end"#,
            r#"\"token\": <SECRET>password: <SECRET> end"#,
        ),
        ("email", "deleted|bob@corp.example", "deleted|<EMAIL>"),
        (
            "credential",
            r#"{"msg":"token=abc failed: connection refused"}"#,
            r#"{"msg":"token=<SECRET> failed: connection refused"}"#,
        ),
        (
            "email,credential",
            r#"{"name":"DB_PORT","value":"two words"}"#,
            r#"{"name":"DB_PORT","value":"two words"}"#,
        ),
    ] {
        let masker = lessence::sanitize::Sanitizer::parse(&[spec.into()], false)
            .unwrap()
            .unwrap();
        let mut line = input.to_owned();
        let mut want = expected.to_owned();
        for depth in 0..=2 {
            let shown = masker.mask_text(&line);
            if shown != want {
                failures.push(format!("{depth}: {line} -> {shown}, expected {want}"));
            }
            line = wrapped_json(&line);
            want = wrapped_json(&want);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn masking_keeps_distinct_events_and_error_levels() {
    let dir = scratch_outside_tmpfs();
    let input = write_input(dir.path(),&[
        r#"{"upstream":"http://svc:8080","level":"error","msg":"refused","user":"bob@corp.example"}"#.into(),
        r#"{"upstream":"http://svc:8080","level":"info","msg":"connected","user":"bob@corp.example"}"#.into(),
    ]);
    let out = bin()
        .args(["--preflight", "--sanitize-pii"])
        .arg(input)
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["levels"]["error"], 1);
    assert_eq!(report["levels"]["info"], 1);
    assert_eq!(report["templates"]["total_groups"], 2);
}

#[test]
fn masking_random_fields_preserves_every_other_byte_and_event() {
    use rand::{Rng, SeedableRng, seq::SliceRandom};
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(883);
    let masker = lessence::sanitize::Sanitizer::pii_alias();
    for _ in 0..256 {
        let n = rng.random_range(3..=6);
        let mut fields = vec![
            r#""level":"error""#.to_string(),
            format!(
                r#""upstream":"http://svc:{}""#,
                rng.random_range(1000..9000)
            ),
        ];
        for i in 3..n {
            fields.push(format!(
                r#""f{i}":"{}""#,
                marked_value(&mut rng, "ab=?/;()")
            ));
        }
        let (value, tag, field) = match rng.random_range(0..3) {
            0 => (
                marked_value(&mut rng, "abc") + "@leaf.co",
                "<EMAIL>",
                "user",
            ),
            1 => (marked_value(&mut rng, "ab :;?=&}"), "<SECRET>", "token"),
            _ => (
                marked_value(&mut rng, "abc") + "@leaf.co",
                "<EMAIL>",
                "query",
            ),
        };
        let prefix = if field == "query" {
            "/q?id=4711&act=delete&user="
        } else {
            ""
        };
        fields.push(format!(r#""{field}":"{prefix}{value}""#));
        fields.shuffle(&mut rng);
        let line = format!("{{{}}}", fields.join(","));
        let mut folder = lessence::PatternFolder::new(lessence::Config {
            sanitize: Some(masker.clone()),
            thread_count: Some(1),
            ..Default::default()
        });
        for event in [line.clone(), line.replace("error", "info")] {
            assert_eq!(masker.mask_text(&event), event.replace(&value, tag));
            folder.process_line(&event).unwrap();
        }
        assert_eq!(
            folder.finish_top_n(2, None, false).unwrap().total_groups,
            2,
            "{line}"
        );
    }
}
