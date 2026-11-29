fn run(args: &[&str], input: &str) -> std::process::Output {
    crate::common::lessence()
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(input.as_bytes())?;
            child.wait_with_output()
        })
        .expect("Failed to execute lessence")
}

fn token_occurrences(extra: &[&str], input: &str) -> std::collections::BTreeMap<String, u64> {
    let mut args = vec!["--format", "json", "-q"];
    args.extend_from_slice(extra);
    let output = run(&args, input);
    assert!(output.status.success(), "lessence execution failed");
    let stdout = String::from_utf8(output.stdout).expect("Invalid UTF-8 output");
    let summary: serde_json::Value = stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|v| v["type"] == "summary")
        .expect("a summary record");
    summary["briefing"]["tokens"]
        .as_array()
        .expect("the briefing lists token classes")
        .iter()
        .map(|t| {
            (
                t["class"].as_str().unwrap().to_string(),
                t["occurrences"].as_u64().unwrap(),
            )
        })
        .collect()
}

#[test]
fn test_email_statistics_shown_in_report() {
    let test_input = "2025-09-26T10:15:00Z User john@company.com logged in from 192.168.1.100\n\
                      2025-09-26T10:15:01Z User admin@company.com logged in from 192.168.1.101\n\
                      2025-09-26T10:15:02Z User sarah@company.com logged in from 192.168.1.102\n";
    let tokens = token_occurrences(&[], test_input);
    assert_eq!(
        tokens.get("emails"),
        Some(&3),
        "the briefing's token classes (lessence-xxz) count each email: {tokens:?}"
    );
}

#[test]
fn test_email_statistics_hidden_when_zero() {
    let test_input = "2025-09-26T10:15:00Z Server started on port 8080\n\
                      2025-09-26T10:15:01Z Listening on 192.168.1.100:8080\n";
    let tokens = token_occurrences(&[], test_input);
    assert!(
        !tokens.contains_key("emails"),
        "a class with no occurrence is not listed: {tokens:?}"
    );
}

#[test]
fn test_email_statistics_in_essence_mode() {
    let test_input = "2025-09-26T10:15:00Z User john@company.com logged in\n\
                      2025-09-26T10:15:01Z User admin@company.com logged in\n\
                      2025-09-26T10:15:02Z User sarah@company.com logged in\n\
                      2025-09-26T10:15:03Z User mike@company.com logged in\n";

    let output = run(&["--essence", "--no-report"], test_input);
    assert!(output.status.success(), "lessence execution failed");
    let output_str = String::from_utf8(output.stdout).expect("Invalid UTF-8 output");
    assert!(
        output_str.contains("<EMAIL>"),
        "Essence mode output should contain <EMAIL> tokens"
    );

    let tokens = token_occurrences(&["--essence"], test_input);
    assert_eq!(tokens.get("emails"), Some(&4), "{tokens:?}");
}

#[test]
fn test_email_not_grouped_with_numbers() {
    let test_input = "2025-09-26T10:15:00Z CPU usage: 85% for user@domain.com\n\
                      2025-09-26T10:15:01Z CPU usage: 92% for admin@domain.com\n";
    let tokens = token_occurrences(&[], test_input);
    assert_eq!(tokens.get("emails"), Some(&2), "{tokens:?}");
    assert_eq!(
        tokens.get("numbers"),
        Some(&2),
        "numbers are a separate class: {tokens:?}"
    );
}

#[test]
fn test_email_in_pattern_order_documentation() {
    use std::fs;

    let readme = fs::read_to_string("README.md").expect("Failed to read README.md");

    assert!(
        readme.contains("email"),
        "README.md should mention email in detected patterns"
    );

    let pattern_line = readme
        .lines()
        .find(|l| l.contains("timestamp") && l.contains("email") && l.contains("path"))
        .expect("README.md should have a line listing pattern order");

    let ts_pos = pattern_line.find("timestamp").unwrap();
    let em_pos = pattern_line.find("email").unwrap();
    let pa_pos = pattern_line.find("path").unwrap();
    assert!(
        ts_pos < em_pos && em_pos < pa_pos,
        "Pattern order should be: timestamp, email, path"
    );
}
