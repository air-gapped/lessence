use lessence::{briefing::Level, keymap::KeyMap};

#[test]
fn timestamps_and_pod_labels_stay_on_their_lines() {
    let mut map = KeyMap::default();
    map.observe("2031-02-03T04:05:01Z\tINFO\tStarting workers {}", 1);
    map.observe("ERROR Lost lease {}", 2);
    map.observe(
        "[pod/fir/app] 2031-02-03T04:05:03Z INFO Starting workers {}",
        3,
    );
    let out = map.render(3);
    assert!(
        out.contains("[1x] L1 <TIMESTAMP>\tINFO\tStarting workers {}"),
        "{out}"
    );
    assert!(out.contains("[1x] L3 [pod/fir/app] <TIMESTAMP> INFO Starting workers {}"));
    assert!(out.contains("[1x] L2 ERROR Lost lease {}"));
}

#[test]
fn distinct_messages_each_keep_their_own_row() {
    let mut map = KeyMap::default();
    for (i, text) in [
        "oak", "elm", "ash", "fir", "pine", "birch", "beech", "lime", "lime",
    ]
    .iter()
    .enumerate()
    {
        map.observe(&format!(r#"{text} {{"n":{i}}}"#), i + 1);
    }
    map.observe_leveled(r#"WARN slow {"n":9}"#, 10, Some(Level::Warn));
    map.observe_leveled(r#"ERROR lost {"n":10}"#, 11, Some(Level::Error));
    let out = map.render(11);
    assert_eq!(map.entries().len(), 10, "{out}");
    assert!(out.contains(
        r#"[1x] L6 birch {"n":5}
[1x] L7 beech {"n":6}"#
    ));
    assert!(out.contains("[2x] L8..L9 lime"));
    assert!(out.contains("WARN slow"));
    assert!(out.contains("ERROR lost"));
}

#[test]
fn status_values_follow_the_object_in_frequency_then_byte_order() {
    let mut map = KeyMap::default();
    for (i, code) in [503, 404, 200, 200].iter().enumerate() {
        map.observe(&format!(r#"INFO status {code} {{"route":"/pay"}}"#), i + 1);
    }
    assert_eq!(
        map.entries()[0].text,
        r#"INFO status <HTTP_STATUS> {"route":"/pay"}  HTTP_STATUS=200×2|404×1|503×1"#
    );
}

#[test]
fn number_counts_cover_all_positions() {
    let mut map = KeyMap::default();
    for i in 1..=7 {
        map.observe(&format!("INFO work 1900 batch 100{i} {{}}"), i);
        if i == 6 {
            assert!(map.entries()[0].text.ends_with("NUMBER=7 values"));
        }
    }
    assert_eq!(
        map.entries()[0].text,
        "INFO work <NUMBER> batch <NUMBER> {}  NUMBER=8 values"
    );
}

#[test]
fn every_distinct_message_keeps_its_status() {
    let mut map = KeyMap::default();
    for (i, word) in ["oak", "elm", "ash", "fir", "pine", "birch", "beech", "lime"]
        .iter()
        .enumerate()
    {
        map.observe(&format!("{word} status 200 {{}}"), i + 1);
    }
    let out = map.render(8);
    assert_eq!(map.kinds(), 8);
    assert_eq!(out.matches("HTTP_STATUS=200").count(), 8, "{out}");
}

#[test]
fn klog_shows_its_header_path_and_pid_count() {
    let mut map = KeyMap::default();
    let path = format!("/fir/{}", "a".repeat(50));
    map.observe(
        &format!(
            r#"I0417 08:00:00.000123    52 grpc.go:72] GRPC call: {path} requests {{"id":1234}}"#
        ),
        1,
    );
    assert_eq!(
        map.entries()[0].text,
        format!(
            r#"<TIMESTAMP>    <PID> grpc.go:72] GRPC call: <PATH> requests {{"id":1234}}  PATH={path}  PID=1 value"#
        )
    );
}

#[test]
fn values_inside_the_record_are_not_prefix_values() {
    let mut map = KeyMap::default();
    map.observe(r#"INFO addr 192.0.2.1:8080 {"ip":"192.0.2.2"}"#, 1);
    assert_eq!(
        map.entries()[0].text,
        r#"INFO addr <IP>:<PORT> {"ip":"192.0.2.2"}  IPV4=192.0.2.1  PORT=1 value"#
    );
}

#[test]
fn bracket_context_and_status_are_named_after_the_record() {
    let mut map = KeyMap::default();
    map.observe("[proxy] [server] INFO a < b status 200 {}", 1);
    assert_eq!(
        map.entries()[0].text,
        "<BRACKET_CONTEXT> INFO a < b status <HTTP_STATUS> {}  BRACKET_CONTEXT=proxy,server  HTTP_STATUS=200"
    );
}

#[test]
fn hosts_and_process_ids_use_ordinary_rollups() {
    let mut map = KeyMap::default();
    map.observe("2031-02-03T04:05:01Z fir daemon[52]: status 200 {}", 1);
    map.observe("INFO peer fir.example.org:8080 {}", 2);
    let entries = map.entries();
    assert_eq!(
        entries[0].text,
        "<TIMESTAMP> <HOST> daemon[<PID>]: status <HTTP_STATUS> {}  HOST=fir  HTTP_STATUS=200  PID=1 value"
    );
    assert_eq!(
        entries[1].text,
        "INFO peer <FQDN>:<PORT> {}  FQDN=fir.example.org  PORT=1 value"
    );
}

#[test]
fn same_events_as_an_ordinary_final_word() {
    use lessence::{Config, PatternFolder, config::OutputFormat};
    let names = [
        "oak", "elm", "ash", "fir", "pine", "birch", "beech", "lime", "cedar",
    ];
    let mut cases = vec![
        vec!["INFO Started x", "ERROR Stopped x"],
        vec!["INFO Started x", "INFO Stopped x"],
        vec!["status 200", "status 503"],
        vec!["2031-04-17T08:00:00Z INFO", "2031-04-17T08:01:00Z INFO"],
        vec![
            "[pod/relay-6d4f9c7b5-x2x9k/relay]",
            "[pod/relay-6d4f9c7b5-x2x8k/relay]",
            "[pod/brook-6d4f9c7b5-x2x8k/brook]",
        ],
    ]
    .into_iter()
    .map(|v| v.into_iter().map(String::from).collect::<Vec<_>>())
    .collect::<Vec<_>>();
    cases.push((1..=9).map(|i| format!("retry {i}")).collect());
    for stem in [
        "retry",
        "INFO Started",
        "INFO worker started for",
        "INFO worker started for task",
        "INFO worker started for task named",
    ] {
        for n in [2, 6, 7, 9] {
            cases.push(names[..n].iter().map(|s| format!("{stem} {s}")).collect());
        }
    }
    for texts in cases {
        let mut folder = PatternFolder::new(Config {
            output_format: OutputFormat::Json,
            ..Config::default()
        });
        let mut map = KeyMap::default();
        for (i, t) in texts.iter().enumerate() {
            folder.process_line(&format!("{t} done")).unwrap();
            assert!(map.observe(&format!("{t} {{}}"), i + 1));
        }
        let expected = folder
            .finish()
            .unwrap()
            .into_iter()
            .map(|s| {
                let v: serde_json::Value = serde_json::from_str(&s).unwrap();
                (
                    v["count"].as_u64().unwrap() as usize,
                    v["normalized"]
                        .as_str()
                        .unwrap()
                        .strip_suffix("done")
                        .unwrap()
                        .to_string(),
                )
            })
            .collect::<Vec<_>>();
        let actual = map
            .entries()
            .into_iter()
            .map(|e| (e.count, e.text.split_once("{}").unwrap().0.to_string()))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected, "{texts:?}");
    }
}

#[test]
fn keep_first_spacing_and_count_each_retry() {
    let mut map = KeyMap::default();
    for i in 1..=9 {
        map.observe(&format!("retry  {i}\t{{\"a\": 1,  \"b\": {i}}}"), i);
    }
    assert_eq!(
        map.entries()[0].text,
        "retry  <VARIES>\t{\"a\": 1,  \"b\": \"9 values\"}  VARIES=1|2|3 and 6 more"
    );
}

#[test]
fn report_groups_are_independent_of_the_key_map() {
    use lessence::{Config, PatternFolder, config::OutputFormat};
    let run = |key_map, explain| {
        let mut folder = PatternFolder::new(Config {
            key_map,
            explain,
            output_format: OutputFormat::Json,
            ..Config::default()
        });
        for line in [
            "retry 1 {}",
            "retry 2 {}",
            "ERROR stopped {}",
            "nodeConfig={}",
            "message {} after",
            "\"message\" {}",
            "{\"x\":1}",
        ] {
            folder.process_line(line).unwrap();
        }
        let groups = folder.finish().unwrap();
        if key_map {
            assert_eq!(folder.key_map_section().records, 4);
        }
        groups
    };
    for explain in [false, true] {
        assert_eq!(run(true, explain), run(false, explain));
    }
}

#[test]
fn joined_rows_keep_counts_values_and_line_ranges() {
    let mut map = KeyMap::default();
    for (i, text) in [
        "retry 1 status 503",
        "retry 2 status 200",
        "retry 2 status 200",
        "ERROR done",
        "retry 2 status 503",
        "retry 1 status 200",
    ]
    .iter()
    .enumerate()
    {
        map.observe(&format!("{text} {{}}"), i + 1);
    }
    let rows = map.entries();
    assert_eq!(rows.iter().map(|row| row.count).sum::<usize>(), 6);
    assert_eq!(
        (rows[0].first_line, rows[0].last_line, rows[0].count),
        (1, 6, 5)
    );
    assert_eq!(
        rows[0].text,
        "retry <VARIES> status <HTTP_STATUS> {}  HTTP_STATUS=200×3|503×2  VARIES=2×3|1×2"
    );
    assert_eq!(rows[1].text, "ERROR done {}");
}

#[test]
fn only_the_added_final_word_is_removed() {
    for text in [
        "done",
        "done again",
        "already done",
        "undone",
        "färdig 東京 done",
        &"w".repeat(10_000),
    ] {
        let mut map = KeyMap::default();
        let line = format!("{text} {{}}");
        assert!(map.observe(&line, 1));
        assert_eq!(map.entries()[0].text, line);
    }
}
