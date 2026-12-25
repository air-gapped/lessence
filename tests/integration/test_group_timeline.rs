use std::io::Write;
use std::process::Stdio;

#[test]
fn a_leading_id_leaves_the_poll_timeline_on_the_log_clock() {
    use std::fmt::Write as _;
    let mut input = String::new();
    for m in 0..24 {
        writeln!(
            input,
            "fern-20240101T000000Z 2026-12-20T10:{m:02}:00Z poll ok"
        )
        .unwrap();
    }
    let recs = records(&["--format", "json"], &input);
    let poll = group_matching(&recs, "poll");
    assert_eq!(poll["time_range"]["first_seen"], "2026-12-20T10:00:00Z");
    assert_eq!(poll["time_range"]["last_seen"], "2026-12-20T10:23:00Z");
    assert_eq!(buckets(poll).iter().sum::<u64>(), 24);
}

#[test]
fn an_id_alone_supplies_no_line_time() {
    let recs = records(
        &["--format", "json"],
        "backup fern-20240101T000000Z removed\n",
    );
    let g = group_matching(&recs, "backup");
    assert!(g["time_range"]["first_line"].is_null());
    assert!(g["time_range"]["last_line"].is_null());
    assert_eq!(recs.last().unwrap()["briefing"]["span"]["stamped_lines"], 0);
}

#[test]
fn a_group_range_includes_an_unpadded_utc_clock() {
    let recs = records(
        &["--format", "json"],
        "2026-07-09T10:00:00Z poll ok\n2026-7-9 10:59:9 UTC poll ok\n",
    );
    let range = &group_matching(&recs, "poll")["time_range"];
    assert_eq!(range["first_seen"], "2026-07-09T10:00:00Z");
    assert_eq!(range["last_seen"], "2026-7-9 10:59:9 UTC");
}

fn stamp(seconds_after_nine: u64) -> String {
    let s = 9 * 3600 + seconds_after_nine;
    format!(
        "2026-09-09T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

fn steady_heartbeat_and_bunched_refusal_log() -> String {
    let mut lines: Vec<(u64, String)> = Vec::new();
    for i in 0..480u64 {
        let t = 60 * i + 2;
        lines.push((
            t,
            format!("{} INFO poller heartbeat ok from node-7", stamp(t)),
        ));
    }
    for (n, t) in [0u64, 3 * 3600]
        .into_iter()
        .chain((0..98).map(|i| 7 * 3600 + 55 * 60 + i * 2))
        .enumerate()
    {
        lines.push((
            t,
            format!(
                "{} ERROR upstream refused connection from 10.1.2.{}",
                stamp(t),
                n % 4 + 1
            ),
        ));
    }
    lines.sort();
    let mut out = String::new();
    for (_, l) in lines {
        out.push_str(&l);
        out.push('\n');
    }
    out
}

fn run(args: &[&str], input: &str) -> String {
    let mut child: std::process::Child = crate::common::lessence()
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

fn records(args: &[&str], input: &str) -> Vec<serde_json::Value> {
    run(args, input)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn groups(recs: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    recs.iter().filter(|r| r["type"] == "group").collect()
}

fn group_matching<'a>(recs: &'a [serde_json::Value], word: &str) -> &'a serde_json::Value {
    let found: Vec<_> = groups(recs)
        .into_iter()
        .filter(|g| g["normalized"].as_str().unwrap().contains(word))
        .collect();
    assert_eq!(found.len(), 1, "one group with {word:?}: {found:?}");
    found[0]
}

fn buckets(g: &serde_json::Value) -> Vec<u64> {
    g["time_range"]["buckets"]
        .as_array()
        .unwrap_or_else(|| panic!("no buckets: {g}"))
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect()
}

fn marker_with<'a>(text: &'a str, word: &str) -> &'a str {
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.contains(word))
        .unwrap_or_else(|| panic!("no line with {word:?}:\n{text}"));
    lines[at + 1]
}

#[test]
fn a_bursty_group_gets_its_buckets_in_json_and_only_its_written_stamps_in_text() {
    let log = steady_heartbeat_and_bunched_refusal_log();
    let recs = records(&["--format", "json", "--threads", "1"], &log);
    let refused = group_matching(&recs, "refused");
    assert_eq!(refused["count"], 100);
    let tr = &refused["time_range"];
    assert_eq!(
        tr["bucket_seconds"], 1198,
        "lessence-sfu: a group's buckets sit on the briefing histogram's grid, eight hours on 24 buckets (span / 24 + 1)"
    );
    let b = buckets(refused);
    assert_eq!(b.len(), 24);
    assert_eq!(b[0], 1, "09:00:00");
    assert_eq!(b[9], 1, "12:00:00");
    assert_eq!(b[23], 98, "16:55:00-16:58:14");
    assert_eq!(b.iter().sum::<u64>(), 100);
    let bunched = &tr["bunched"];
    assert_eq!(bunched["pct"], 98);
    assert_eq!(bunched["members"], 98);
    assert_eq!(bunched["first_bucket"], 23);
    assert_eq!(bunched["last_bucket"], 23);
    assert_eq!(bunched["from"], "16:55");
    assert_eq!(bunched["to"], "16:58");

    let text = run(&["--no-report", "-q", "--threads", "1"], &log);
    let marker = marker_with(&text, "refused");
    assert!(
        marker.starts_with("[+98 similar | 2026-09-09T09:00:00Z → 2026-09-09T16:58:14Z | "),
        "{marker}"
    );
    assert!(!marker.contains("% in "), "{marker}");

    assert_eq!(refused["section"], "errors");
    assert_eq!(refused["change"]["kind"], "burst", "{refused}");
    assert_eq!(refused["change"]["at"], "16:55");
    assert_eq!(refused["change"]["until"], "16:58");
    assert_eq!(refused["change"]["members"], 98, "{refused}");
    assert_eq!(tr["timeline"], "▁   ▁      █");

    let overview = run(&["-q", "--threads", "1"], &log);
    assert!(
        overview
            .lines()
            .any(|l| l.starts_with("[100x] id=") && l.contains(" error L1..L")),
        "the default overview names the error group's level: {overview}"
    );
    assert!(
        overview.contains(
            " 2026-09-09T09:00:00Z → 2026-09-09T16:58:14Z |▁   ▁      █| [burst 98 of 100 lines in 16:55–16:58] "
        ),
        "the default overview prints the first and last line's stamps as written, the timeline and the burst: {overview}"
    );
    assert!(!overview.contains("% in "), "{overview}");
}

#[test]
fn a_steady_groups_marker_is_unchanged() {
    let log = steady_heartbeat_and_bunched_refusal_log();
    let recs = records(&["--format", "json", "--threads", "1"], &log);
    let beat = group_matching(&recs, "heartbeat");
    assert_eq!(buckets(beat), vec![20; 24]);
    assert!(beat["time_range"].get("bunched").is_none(), "{beat}");

    let text = run(&["--no-report", "-q", "--threads", "1"], &log);
    let marker = marker_with(&text, "heartbeat");
    assert_eq!(
        marker,
        "[+478 similar | 2026-09-09T09:00:02Z → 2026-09-09T16:59:02Z]"
    );
    assert_eq!(beat["section"], "frequent");
    assert!(
        beat.get("change").is_none(),
        "a steady group has no change: {beat}"
    );
    let overview = run(&["-q", "--threads", "1"], &log);
    assert!(
        overview.contains(" 2026-09-09T09:00:02Z → 2026-09-09T16:59:02Z |████████████| "),
        "{overview}"
    );
    assert!(
        overview
            .split_once("## frequent (1 events)\n")
            .is_some_and(|(_, rest)| rest.starts_with("[480x] id=")
                && rest.lines().next().unwrap().contains(" info L2..L")),
        "{overview}"
    );
}

#[test]
fn a_group_under_the_thresholds_has_no_buckets() {
    let mut log = String::new();
    log.push_str(&format!("{} WARN disk nearly full on vol-1\n", stamp(0)));
    log.push_str(&format!("{} WARN disk nearly full on vol-2\n", stamp(7200)));
    log.push_str(&format!("{} INFO cache flush done\n", stamp(1)));
    log.push_str(&format!("{} INFO cache flush done\n", stamp(2)));
    log.push_str(&format!("{} INFO cache flush done\n", stamp(3)));
    log.push_str(&format!("{} DEBUG tick\n", stamp(4)));
    log.push_str(&format!("{} DEBUG tick\n", stamp(3600)));
    log.push_str(&format!("{} DEBUG tick\n", stamp(14_400)));
    let recs = records(&["--format", "json", "--threads", "1"], &log);
    for word in ["disk", "cache"] {
        let g = group_matching(&recs, word);
        let tr = g["time_range"].as_object().unwrap();
        assert!(
            !tr.contains_key("buckets") && !tr.contains_key("bucket_seconds"),
            "two members, or three in one bucket, are under the thresholds: {word}: {g}"
        );
    }
    let tick = group_matching(&recs, "tick");
    assert_eq!(
        buckets(tick).iter().sum::<u64>(),
        3,
        "three members across more than one bucket is the smallest group with a timeline"
    );
}

#[test]
fn a_group_without_timestamps_has_no_timeline() {
    let mut log = String::new();
    for i in 0..30 {
        log.push_str(&format!("{} INFO request served\n", stamp(i * 600)));
        log.push_str("worker pool resized\n");
    }
    let recs = records(&["--format", "json", "--threads", "1"], &log);
    let g = group_matching(&recs, "resized");
    assert_eq!(g["count"], 30);
    let tr = g["time_range"].as_object().unwrap();
    assert!(!tr.contains_key("buckets"), "{g}");
    assert!(!tr.contains_key("bunched"), "{g}");
    assert!(group_matching(&recs, "served")["time_range"]["buckets"].is_array());
}

#[test]
fn group_buckets_sum_to_their_members_and_never_exceed_the_log() {
    let log = steady_heartbeat_and_bunched_refusal_log();
    let recs = records(&["--format", "json", "--threads", "1"], &log);
    let summary = recs.iter().find(|r| r["type"] == "summary").unwrap();
    let hist = &summary["briefing"]["histogram"];
    let log_wide: Vec<u64> = hist["buckets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    let mut summed = vec![0u64; log_wide.len()];
    let gs = groups(&recs);
    assert!(gs.len() >= 2);
    for g in gs {
        assert_eq!(g["time_range"]["bucket_seconds"], hist["bucket_seconds"]);
        let b = buckets(g);
        assert_eq!(b.len(), log_wide.len(), "same grid, index by index");
        assert_eq!(
            b.iter().sum::<u64>(),
            g["count"].as_u64().unwrap(),
            "every member of these groups carries a timestamp"
        );
        for (i, (&mine, &all)) in b.iter().zip(&log_wide).enumerate() {
            assert!(mine <= all, "bucket {i}: group {mine} > log {all}");
            summed[i] += mine;
        }
    }
    assert_eq!(
        summed, log_wide,
        "every line is in exactly one group, so the groups add up to the log"
    );
}

#[test]
fn the_timeline_is_the_same_at_every_thread_count_and_mode() {
    let lines_past_the_10_000_line_parallel_batch = 30_000u64;
    let mut log = String::new();
    for i in 0..lines_past_the_10_000_line_parallel_batch {
        let t = i;
        if i % 3 == 0 {
            log.push_str(&format!(
                "{} INFO poller heartbeat ok from node-7\n",
                stamp(t)
            ));
        } else if i > 27_000 {
            log.push_str(&format!(
                "{} ERROR upstream refused connection from 10.1.2.{}\n",
                stamp(t),
                i % 4 + 1
            ));
        } else {
            log.push_str(&format!(
                "{} DEBUG queue depth {} on shard-{}\n",
                stamp(t),
                i % 97,
                i % 5
            ));
        }
        if i % 1000 == 7 {
            log.push_str(&format!(
                "{} ERROR upstream refused connection from 10.1.2.9\n",
                stamp(t)
            ));
        }
    }
    let timelines = |args: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = groups(&records(args, &log))
            .iter()
            .map(|g| format!("{} {} {}", g["normalized"], g["count"], g["time_range"]))
            .collect();
        v.sort();
        v
    };
    let one = timelines(&["--format", "json", "--threads", "1"]);
    assert!(
        one.iter().any(|l| l.contains("\"bunched\"")),
        "the refusal bunches: {one:?}"
    );
    for args in [
        &["--format", "json", "--threads", "2"][..],
        &["--format", "json", "--threads", "4"][..],
        &["--format", "json"][..],
        &["--explain", "--threads", "1"][..],
        &["--explain", "--threads", "3"][..],
    ] {
        assert_eq!(timelines(args), one, "{args:?}");
    }
    let text = |threads: &str| run(&["--no-report", "-q", "--threads", threads], &log);
    let t1 = text("1");
    assert!(!t1.contains("% in "), "{t1}");
    assert_eq!(text("4"), t1);
}

/// Two kubectl streams: `web` all day, `db` only from 18:00, when
/// kubectl's cut of it begins; and once an error in the `db` stream.
fn two_stream_log(prefixed: bool) -> String {
    let day = |s: u64| {
        format!(
            "2026-09-09T{:02}:{:02}:{:02}Z",
            s / 3600,
            s / 60 % 60,
            s % 60
        )
    };
    let (web, db) = if prefixed {
        ("[pod/web-6c9f7d8b5-k2x4p/web] ", "[pod/db-0/db] ")
    } else {
        ("", "")
    };
    let mut lines: Vec<(u64, String)> = Vec::new();
    for i in 0..144u64 {
        let t = 600 * i;
        lines.push((t, format!("{web}{} INFO served health probe", day(t))));
    }
    for i in 0..72u64 {
        let t = 18 * 3600 + 300 * i;
        lines.push((t, format!("{db}{} INFO checkpoint complete", day(t))));
    }
    lines.push((
        20 * 3600,
        format!("{db}{} log [ERR] : replica lagging", day(20 * 3600)),
    ));
    lines.sort();
    lines.into_iter().map(|(_, l)| l + "\n").collect()
}

#[test]
fn an_event_of_a_stream_kubectl_cut_late_is_not_new() {
    let prefixed = records(
        &["--format", "json", "--threads", "1"],
        &two_stream_log(true),
    );
    let checkpoint = group_matching(&prefixed, "checkpoint");
    assert!(
        checkpoint.get("change").is_none() || checkpoint["change"].is_null(),
        "steady over its own stream's span: {checkpoint}"
    );
    let plain = records(
        &["--format", "json", "--threads", "1"],
        &two_stream_log(false),
    );
    let checkpoint = group_matching(&plain, "checkpoint");
    assert_eq!(
        checkpoint["change"]["kind"], "new",
        "one stream: it starts in the last quarter of the log: {checkpoint}"
    );
}

#[test]
fn the_headline_counts_agree_with_the_sections_and_the_map() {
    let out = run(&["--threads", "1"], &two_stream_log(true));
    let first = out.lines().next().unwrap();
    assert!(
        first.contains("2026-09-09T00:00:00Z → 2026-09-09T23:55:00Z"),
        "{first}"
    );
    let (events, errors, warnings) = {
        let (head, rest) = first.split_once(" events (").unwrap();
        let n = head.rsplit_once(' ').unwrap().1;
        let (e, rest) = rest.split_once(" error, ").unwrap();
        let w = rest.split_once(" warning").unwrap().0;
        (
            n.parse::<usize>().unwrap(),
            e.parse::<usize>().unwrap(),
            w.parse::<usize>().unwrap(),
        )
    };
    assert_eq!(
        (errors, warnings),
        (1, 0),
        "the [ERR] line is an error: {out}"
    );
    let sections = out.lines().find(|l| l.starts_with("sections: ")).unwrap();
    let summed: usize = sections
        .trim_start_matches("sections: ")
        .split(" — ")
        .next()
        .unwrap()
        .split(", ")
        .map(|part| part.rsplit_once(' ').unwrap().1.parse::<usize>().unwrap())
        .sum();
    assert_eq!(summed, events, "{sections}");
    assert!(
        sections.starts_with("sections: errors 1, warnings 0,"),
        "{sections}"
    );
    let map_lines = out.lines().filter(|l| l.contains("x] id=")).count();
    assert_eq!(map_lines, events, "{out}");
}

fn distilled_corpora() -> Option<Vec<std::path::PathBuf>> {
    let dir = crate::common::require_example("examples/distilled")?;
    drop(dir);
    let mut corpora: Vec<std::path::PathBuf> = std::fs::read_dir("examples/distilled")
        .expect("examples/distilled must be readable")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "log"))
        .collect();
    corpora.sort();
    assert!(!corpora.is_empty(), "examples/distilled holds no corpora");
    Some(corpora)
}

/// A ranked-map line's group id, the first line number it names, and the text
/// after its `L<first>[..L<last>] `.
fn map_line_parts(line: &str) -> Option<(u64, usize, &str)> {
    let rest = line.split_once("x] id=")?.1;
    let mut fields = rest.splitn(3, ' ');
    let id = fields.next()?.parse().ok()?;
    let _level = fields.next()?;
    let rest = fields.next()?;
    let (lines, rest) = rest.strip_prefix('L')?.split_once(' ')?;
    let first = lines.split_once("..").map_or(lines, |(first, _)| first);
    Some((id, first.parse().ok()?, rest))
}

fn marker_stamps(marker: &str) -> Option<(&str, &str)> {
    let rest = marker.strip_prefix("[+")?.split_once(" similar | ")?.1;
    let (first, rest) = rest.split_once(" → ")?;
    let last = match rest.split_once(" | ") {
        Some((last, _)) => last,
        None => rest.strip_suffix(']')?,
    };
    Some((first, last))
}

#[test]
fn every_stamp_the_text_prints_is_written_on_the_line_it_names_in_every_distilled_corpus() {
    let Some(corpora) = distilled_corpora() else {
        return;
    };
    let misplaced = std::sync::Mutex::new(Vec::new());
    let checked = std::sync::atomic::AtomicUsize::new(0);
    crate::common::sweep_corpora(&corpora, |corpus| {
        let name = corpus.file_name().unwrap().to_string_lossy().into_owned();
        let raw = std::fs::read_to_string(corpus).expect("read corpus");
        let raw_lines: Vec<&str> = raw.lines().collect();
        let mut wrong = Vec::new();
        let mut count = 0usize;

        let json = crate::common::lessence()
            .args(["--format", "json", "-q", "--threads", "1"])
            .arg(corpus)
            .output()
            .expect("run the json");
        let printed_stamps: std::collections::HashMap<u64, (String, String)> =
            String::from_utf8_lossy(&json.stdout)
                .lines()
                .filter_map(|r| serde_json::from_str::<serde_json::Value>(r).ok())
                .filter(|v| v["type"] == "group")
                .filter_map(|v| {
                    let tr = &v["time_range"];
                    let first_line = tr["first_line"].as_str()?.to_string();
                    let earliest_if_comparable_else_first_line =
                        match (tr["first_seen"].as_str(), tr["last_seen"].as_str()) {
                            (Some(seen), Some(_)) => seen.to_string(),
                            _ => first_line.clone(),
                        };
                    Some((
                        v["id"].as_u64()?,
                        (earliest_if_comparable_else_first_line, first_line),
                    ))
                })
                .collect();
        let output = crate::common::lessence()
            .args(["-q", "--threads", "1"])
            .arg(corpus)
            .output()
            .expect("run the default overview");
        assert!(output.status.success(), "{name}: the default run failed");
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let Some((id, line_no, rest)) = map_line_parts(line) else {
                continue;
            };
            let Some((first, first_line)) = printed_stamps.get(&id) else {
                continue;
            };
            count += 1;
            if !rest.starts_with(first.as_str()) {
                wrong.push(format!(
                    "{name}: map line of group {id} does not print its earliest stamp {first:?} after its line numbers: {line:.160}"
                ));
            }
            if !raw.contains(first.as_str()) {
                wrong.push(format!(
                    "{name}: map line of group {id} prints {first:?}, which no line writes: {line:.160}"
                ));
            }
            if first == first_line
                && !raw_lines
                    .get(line_no.wrapping_sub(1))
                    .is_some_and(|l| l.contains(first.as_str()))
            {
                wrong.push(format!(
                    "{name}: map line names L{line_no} with {first:?}: {line:.160}"
                ));
            }
        }

        let output = crate::common::lessence()
            .args(["--no-report", "-q", "--threads", "1"])
            .arg(corpus)
            .output()
            .expect("run the folded text");
        assert!(
            output.status.success(),
            "{name}: the folded text run failed"
        );
        let text = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = text.lines().collect();
        for (at, marker) in lines.iter().enumerate() {
            let Some((first, last)) = marker_stamps(marker) else {
                continue;
            };
            count += 1;
            let above = at.checked_sub(1).and_then(|i| lines.get(i));
            let below = lines.get(at + 1);
            if !above.is_some_and(|l| l.contains(first)) || !below.is_some_and(|l| l.contains(last))
            {
                wrong.push(format!(
                    "{name}: marker {marker:.160} names stamps its first and last line do not write"
                ));
            }
        }

        let output = crate::common::lessence()
            .args(["--format", "json", "-q", "--threads", "1"])
            .arg(corpus)
            .output()
            .expect("run the json");
        assert!(output.status.success(), "{name}: the json run failed");
        for record in String::from_utf8_lossy(&output.stdout).lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(record) else {
                continue;
            };
            if v["type"] != "group" {
                continue;
            }
            let tr = &v["time_range"];
            for (stamp, line) in [
                ("first_line", &v["first"]["line"]),
                ("last_line", &v["last"]["line"]),
            ] {
                if let Some(s) = tr[stamp].as_str() {
                    count += 1;
                    if !line.as_str().is_some_and(|l| l.contains(s)) {
                        wrong.push(format!(
                            "{name}: group {} {stamp} {s:?} is not on its line",
                            v["id"]
                        ));
                    }
                }
            }
            for stamp in ["first_seen", "last_seen"] {
                if let Some(s) = tr[stamp].as_str() {
                    count += 1;
                    if !raw.contains(s) {
                        wrong.push(format!(
                            "{name}: group {} {stamp} {s:?} is in no line",
                            v["id"]
                        ));
                    }
                }
            }
        }

        checked.fetch_add(count, std::sync::atomic::Ordering::Relaxed);
        misplaced.lock().unwrap().extend(wrong);
    });
    let mut misplaced = misplaced.into_inner().unwrap();
    misplaced.sort();
    assert!(
        checked.into_inner() > 0,
        "no stamp was printed on any distilled corpus"
    );
    assert!(
        misplaced.is_empty(),
        "lessence-xnt5: every stamp the text prints is written, as printed, on the line it names:\n{}",
        misplaced.join("\n")
    );
}
