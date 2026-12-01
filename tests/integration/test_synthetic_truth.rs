//! Synthetic truth: logs built with their correct fold known before lessence
//! runs. Every line carries the event it was made for; lessence's groups are
//! compared with those events, per event, never with lessence's own output.

mod generator;

use generator::{
    DETECTOR_GENERATORS, Kind, MissAt, Rng, Roughness, Shape, in_order, interleave, invented_word,
    kind_name, near_miss, parse_shapes, parse_template, roughen, shape_from_golden,
};
use lessence::Config;
use lessence::normalize::Normalizer;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::process::Stdio;

const SHAPES: &str = include_str!("../fixtures/synthetic_shapes.txt");
const KNOWN: &str = include_str!("../fixtures/synthetic_known.txt");
const FIXED_D: &str = include_str!("../fixtures/synthetic_fixed_d.txt");
const FIXED_CASE_SEED: u64 = 0;
const NORMALIZE_RS: &str = include_str!("../../src/normalize.rs");
const FOLD_REGRESSIONS: &str = include_str!("../fixtures/fold_regressions.log");
const OWNER_DECISIONS: &str = include_str!("../../docs/decisions/lessence-c1p4.md");

const DEFAULT_SEEDS: &[(u64, Roughness)] = &[
    (
        0x5EED_0001,
        Roughness {
            glue: false,
            odd_separators: false,
        },
    ),
    (
        0x5EED_0002,
        Roughness {
            glue: true,
            odd_separators: true,
        },
    ),
];
const EXTRA_SEEDS_ENV: &str = "SYNTH_SEEDS";
const EXTRA_SEED_BASE_ENV: &str = "SYNTH_SEED_BASE";
const SHRINK_EVERY_FAILURE_ENV: &str = "SYNTH_SHRINK";
const NO_GOLDENS_ENV: &str = "SYNTH_NO_GOLDENS";
const GOLDEN_SHAPES_PER_SEED: usize = 40;
const MIN_LINES_PER_SHAPE_EVENT: usize = 7;
const MIN_LINES_PER_OWNER_EVENT: usize = 3;
const OWNER_CUTOFF_WORDS: usize = 6;
const SHRINK_PROBES: usize = 400;
const SHOWN_TEMPLATES: usize = 3;
const CLIP_CHARS: usize = 160;
const ODD_LINE: &str = "zorvex lamplighter quenched the harbor beacon twice";

#[derive(Clone)]
struct Plan {
    seed: u64,
    rough: Roughness,
    enabled: BTreeSet<Kind>,
    swarm: bool,
}

fn all_kinds() -> BTreeSet<Kind> {
    generator::KINDS.iter().map(|(_, k)| *k).collect()
}

fn plans() -> Vec<Plan> {
    let mut out: Vec<Plan> = DEFAULT_SEEDS
        .iter()
        .map(|&(seed, rough)| Plan {
            seed,
            rough,
            enabled: all_kinds(),
            swarm: false,
        })
        .collect();
    let extra: u64 = std::env::var(EXTRA_SEEDS_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if extra > 0 {
        let base = std::env::var(EXTRA_SEED_BASE_ENV)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(7, |d| d.as_nanos() as u64)
            });
        eprintln!("synthetic: {extra} extra seed(s) from {EXTRA_SEED_BASE_ENV}={base}");
        let mut rng = Rng::new(base);
        for _ in 0..extra {
            let seed = rng.next_u64();
            let mut swarm = Rng::new(seed);
            out.push(Plan {
                seed,
                rough: Roughness {
                    glue: swarm.chance(1, 2),
                    odd_separators: swarm.chance(1, 3),
                },
                enabled: all_kinds()
                    .into_iter()
                    .filter(|_| swarm.chance(3, 4))
                    .collect(),
                swarm: true,
            });
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CaseKind {
    A,
    B,
    C,
    D,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Fixture,
    Golden,
    Owner,
}

#[derive(Clone, Copy, Debug)]
enum Meta {
    Shuffle(u64),
    OddLine(u64),
    Duplicate(u64),
    Reverse,
}

#[derive(Clone, Copy, Debug)]
enum Truth {
    Events {
        min_lines: usize,
    },
    WordSlotCutoff {
        min_lines: usize,
        other: Option<usize>,
    },
    Metamorphic(Meta),
}

#[derive(Clone)]
struct Case {
    kind: CaseKind,
    origin: Origin,
    shape: String,
    seed: u64,
    why: String,
    decision: Option<u8>,
    lines: Vec<String>,
    tags: Vec<usize>,
    truth: Truth,
}

/// One random stream per kind of case, from the seed and the kind's name, so
/// that what one kind draws (or whether golden shapes exist at all) never
/// changes the logs of another.
fn stream(seed: u64, kind: &str) -> Rng {
    let name = kind.bytes().fold(0xCBF2_9CE4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3)
    });
    let mut mixer = Rng::new(seed ^ name);
    Rng::new(mixer.next_u64())
}

fn build_cases(plan: &Plan, fixture: &[Shape], golden: &[Shape]) -> Vec<Case> {
    let usable = |s: &Shape| s.kinds().is_subset(&plan.enabled);
    let mut a_rng = stream(plan.seed, "A");
    let mut b_rng = stream(plan.seed, "B");
    let mut golden_rng = stream(plan.seed, "golden");
    let mut cases = Vec::new();
    let mut golden_picked: Vec<&Shape> = golden.iter().filter(|s| usable(s)).collect();
    golden_rng.shuffle(&mut golden_picked);
    golden_picked.truncate(GOLDEN_SHAPES_PER_SEED);
    let fixture_picked: Vec<&Shape> = fixture.iter().filter(|s| usable(s)).collect();
    for (origin, picked) in [
        (Origin::Fixture, fixture_picked),
        (Origin::Golden, golden_picked),
    ] {
        let rng = if origin == Origin::Golden {
            &mut golden_rng
        } else {
            &mut a_rng
        };
        for shape in picked {
            let shape = roughen(shape, plan.rough, rng);
            let n = rng.zipf_count(MIN_LINES_PER_SHAPE_EVENT as u64, 200);
            let (lines, tags) = interleave(&[(shape.clone(), n)], rng);
            cases.push(Case {
                kind: CaseKind::A,
                origin,
                shape: shape.id.clone(),
                seed: plan.seed,
                why: "one shape with fresh values is one event".into(),
                decision: None,
                lines,
                tags,
                truth: Truth::Events {
                    min_lines: MIN_LINES_PER_SHAPE_EVENT,
                },
            });
            if origin == Origin::Golden {
                continue;
            }
            for (at, suffix) in [(MissAt::PlainWord, ""), (MissAt::GluedWord, "+glued")] {
                let Some((miss, old, new)) = near_miss(&shape, at, &mut b_rng) else {
                    continue;
                };
                let n1 = b_rng.zipf_count(MIN_LINES_PER_SHAPE_EVENT as u64, 120);
                let n2 = b_rng.zipf_count(MIN_LINES_PER_SHAPE_EVENT as u64, 120);
                let (lines, tags) = interleave(&[(shape.clone(), n1), (miss, n2)], &mut b_rng);
                cases.push(Case {
                    kind: CaseKind::B,
                    origin,
                    shape: format!("{}{suffix}", shape.id),
                    seed: plan.seed,
                    why: format!("a near-miss is its own event: {old:?} against {new:?}"),
                    decision: None,
                    lines,
                    tags,
                    truth: Truth::Events {
                        min_lines: MIN_LINES_PER_SHAPE_EVENT,
                    },
                });
            }
        }
    }
    cases.extend(owner_cases(plan, &mut stream(plan.seed, "C")));
    cases.extend(metamorphic_cases(
        plan,
        fixture,
        &mut stream(plan.seed, "D"),
    ));
    cases
}

struct OwnerCase<'a> {
    shape: &'a str,
    decision: u8,
    why: &'a str,
    events: Vec<(String, usize)>,
    truth: Truth,
    one_event: bool,
}

fn owner_case(plan: &Plan, rng: &mut Rng, spec: OwnerCase) -> Case {
    let shapes: Vec<(Shape, usize)> = spec
        .events
        .into_iter()
        .map(|(t, n)| {
            let pieces = parse_template(&t).unwrap_or_else(|e| panic!("{e}"));
            (
                Shape {
                    id: spec.shape.into(),
                    pieces,
                },
                n,
            )
        })
        .collect();
    let (lines, mut tags) = interleave(&shapes, rng);
    if spec.one_event {
        tags.fill(0);
    }
    Case {
        kind: CaseKind::C,
        origin: Origin::Owner,
        shape: spec.shape.into(),
        seed: plan.seed,
        why: spec.why.into(),
        decision: Some(spec.decision),
        lines,
        tags,
        truth: spec.truth,
    }
}

fn distinct_words(rng: &mut Rng, n: usize) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    while words.len() < n {
        let w = invented_word(rng);
        if !words.contains(&w) {
            words.push(w);
        }
    }
    words
}

/// The owner's decisions in docs/decisions/lessence-c1p4.md, at both edges.
fn owner_cases(plan: &Plan, rng: &mut Rng) -> Vec<Case> {
    let per = |rng: &mut Rng| rng.range(MIN_LINES_PER_OWNER_EVENT as u64, 14) as usize;
    let events_of = |min_lines| Truth::Events { min_lines };
    let mut out = Vec::new();
    let busy = vec![
        ("${ts:iso} Server Busy for client ${ipport}".to_string(), 60),
        (
            "${ts:iso} Server Reject for client ${ipport}".to_string(),
            3,
        ),
    ];
    out.push(owner_case(
        plan,
        rng,
        OwnerCase {
            shape: "c1-busy-reject",
            decision: 1,
            why: "decision 1: Server Busy and Server Reject are two events",
            events: busy,
            truth: events_of(MIN_LINES_PER_OWNER_EVENT),
            one_event: false,
        },
    ));
    let quoted: Vec<(String, usize)> = distinct_words(rng, 2)
        .into_iter()
        .map(|w| {
            (
                format!("${{ts:iso}} failed to start \"{w}\" after ${{dur}}"),
                per(rng),
            )
        })
        .collect();
    out.push(owner_case(
        plan,
        rng,
        OwnerCase {
            shape: "c3-quoted-two",
            decision: 3,
            why: "decision 3: a quoted value with two words is a slot that splits",
            events: quoted,
            truth: Truth::WordSlotCutoff {
                min_lines: MIN_LINES_PER_OWNER_EVENT,
                other: None,
            },
            one_event: false,
        },
    ));
    for (words, id, why) in [
        (
            OWNER_CUTOFF_WORDS,
            "c4-cutoff-6",
            "decision 4: a plain-word slot with 6 words splits into 6 events",
        ),
        (
            OWNER_CUTOFF_WORDS + 1,
            "c4-cutoff-7",
            "decision 4: a plain-word slot with 7 words folds into one",
        ),
    ] {
        let events: Vec<(String, usize)> = distinct_words(rng, words)
            .into_iter()
            .map(|w| {
                (
                    format!("${{ts:iso}} relay {w} handed off parcel ${{uuid}}"),
                    per(rng),
                )
            })
            .collect();
        out.push(owner_case(
            plan,
            rng,
            OwnerCase {
                shape: id,
                decision: 4,
                why,
                events,
                truth: Truth::WordSlotCutoff {
                    min_lines: MIN_LINES_PER_OWNER_EVENT,
                    other: None,
                },
                one_event: false,
            },
        ));
    }
    let osd: Vec<(String, usize)> = [1, 4, 9]
        .iter()
        .map(|n| {
            (
                format!(
                    "${{ts:syslog}} ${{host}} ceph-osd[${{pid}}]: osd.{n} heartbeat_check: no reply from ${{ipport}}"
                ),
                per(rng),
            )
        })
        .collect();
    out.push(owner_case(
        plan,
        rng,
        OwnerCase {
            shape: "c5-osd",
            decision: 5,
            why: "decision 5: osd.1, osd.4 and osd.9 are copies of one program, one event",
            events: osd,
            truth: events_of(MIN_LINES_PER_OWNER_EVENT),
            one_event: true,
        },
    ));
    let worker: Vec<(String, usize)> = [3, 7]
        .iter()
        .map(|n| {
            (
                format!("${{ts:iso}} pool worker-{n} picked job ${{uuid}} from queue"),
                per(rng),
            )
        })
        .collect();
    out.push(owner_case(
        plan,
        rng,
        OwnerCase {
            shape: "c5-worker",
            decision: 5,
            why: "decision 5: worker-3 and worker-7 are copies of one program, one event",
            events: worker,
            truth: events_of(MIN_LINES_PER_OWNER_EVENT),
            one_event: true,
        },
    ));
    let syscall: Vec<(String, usize)> = [59, 54, 42]
        .iter()
        .map(|n| {
            (
                format!(
                    "type=SYSCALL msg=audit(${{ts:epoch}}.${{num}}:${{num}}): arch=c000003e syscall={n} success=yes exit=0 pid=${{pid}} comm=\"bash\""
                ),
                per(rng),
            )
        })
        .collect();
    let mut spread_rng = Rng::new(plan.seed ^ SPREAD_SEED_SALT);
    for (words, id, why) in [
        (
            OWNER_CUTOFF_WORDS + 1,
            "c2-spread-7",
            "decision 2: 7 words counted across the whole log fold into one, though no 50-line window holds more than 3",
        ),
        (
            OWNER_CUTOFF_WORDS,
            "c2-spread-6",
            "decision 2: 6 words counted across the whole log split into 6, spread so no 50-line window holds more than 3",
        ),
    ] {
        out.push(spread_case(plan, &mut spread_rng, words, id, why));
    }
    out.push(owner_case(
        plan,
        rng,
        OwnerCase {
            shape: "c6-syscall",
            decision: 6,
            why: "decision 6: syscall=59, 54 and 42 name different actions, three events",
            events: syscall,
            truth: events_of(MIN_LINES_PER_OWNER_EVENT),
            one_event: false,
        },
    ));
    out
}

const SPREAD_SEED_SALT: u64 = 0xD2;
const SPREAD_BLOCK_LINES: usize = 3;
const SPREAD_PADDING_LINES: usize = 30;
const SPREAD_WINDOW: usize = 50;
const SPREAD_MAX_WORDS_PER_WINDOW: usize = 3;

/// One word slot whose words are spread far apart, an unrelated event
/// between them, so that only a count over the whole log sees them all.
fn spread_case(plan: &Plan, rng: &mut Rng, words: usize, id: &str, why: &str) -> Case {
    let shape = |text: String| Shape {
        id: id.into(),
        pieces: parse_template(&text).unwrap_or_else(|e| panic!("{e}")),
    };
    let mut events: Vec<(Shape, usize)> = distinct_words(rng, words)
        .into_iter()
        .map(|w| {
            (
                shape(format!("${{ts:iso}} courier {w} sealed crate ${{uuid}}")),
                SPREAD_BLOCK_LINES,
            )
        })
        .collect();
    let padding = events.len();
    events.push((
        shape("${ts:iso} beacon sweep closed lane ${uuid} after ${dur}".into()),
        words * SPREAD_PADDING_LINES,
    ));
    let order: Vec<usize> = (0..words)
        .flat_map(|w| {
            std::iter::repeat_n(w, SPREAD_BLOCK_LINES)
                .chain(std::iter::repeat_n(padding, SPREAD_PADDING_LINES))
        })
        .collect();
    let (lines, tags) = in_order(&events, order, rng);
    let busiest_window = tags
        .windows(SPREAD_WINDOW)
        .map(|w| {
            w.iter()
                .filter(|t| **t != padding)
                .collect::<BTreeSet<_>>()
                .len()
        })
        .max()
        .unwrap_or(0);
    assert!(
        busiest_window <= SPREAD_MAX_WORDS_PER_WINDOW,
        "{id}: a {SPREAD_WINDOW}-line window holds {busiest_window} words"
    );
    Case {
        kind: CaseKind::C,
        origin: Origin::Owner,
        shape: id.into(),
        seed: plan.seed,
        why: why.into(),
        decision: Some(2),
        lines,
        tags,
        truth: Truth::WordSlotCutoff {
            min_lines: SPREAD_BLOCK_LINES,
            other: Some(padding),
        },
    }
}

/// Metamorphic cases held as literal lines: a log that once showed a
/// failure, kept so it runs every time whatever the generator does. Each
/// block in synthetic_fixed_d.txt is `## <shape id>` and its lines; the
/// lines and their reverse must fold into the same groups.
fn fixed_cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for raw in FIXED_D.lines() {
        if let Some(id) = raw.strip_prefix("## ") {
            out.push(Case {
                kind: CaseKind::D,
                origin: Origin::Fixture,
                shape: id.trim().to_string(),
                seed: FIXED_CASE_SEED,
                why: "the same lines in reverse order fold into the same groups".into(),
                decision: None,
                lines: Vec::new(),
                tags: Vec::new(),
                truth: Truth::Metamorphic(Meta::Reverse),
            });
        } else if !raw.starts_with('#') && !raw.trim().is_empty() {
            let case = out
                .last_mut()
                .expect("synthetic_fixed_d.txt: a line before the first ## header");
            case.lines.push(raw.to_string());
            case.tags.push(0);
        }
    }
    out
}

fn metamorphic_cases(plan: &Plan, fixture: &[Shape], rng: &mut Rng) -> Vec<Case> {
    let mut usable: Vec<&Shape> = fixture
        .iter()
        .filter(|s| s.kinds().is_subset(&plan.enabled))
        .collect();
    rng.shuffle(&mut usable);
    usable.truncate(4);
    let events: Vec<(Shape, usize)> = usable
        .iter()
        .map(|s| {
            (
                roughen(s, plan.rough, rng),
                rng.zipf_count(MIN_LINES_PER_SHAPE_EVENT as u64, 80),
            )
        })
        .collect();
    let (lines, tags) = interleave(&events, rng);
    let mixed = usable
        .iter()
        .map(|s| s.id.as_str())
        .collect::<Vec<_>>()
        .join(",");
    [
        (
            "shuffle",
            Meta::Shuffle(rng.next_u64()),
            "shuffled line order",
        ),
        (
            "odd-line",
            Meta::OddLine(rng.next_u64()),
            "one unrelated line added",
        ),
        (
            "duplicate",
            Meta::Duplicate(rng.next_u64()),
            "one line duplicated",
        ),
    ]
    .into_iter()
    .map(|(id, meta, what)| Case {
        kind: CaseKind::D,
        origin: Origin::Fixture,
        shape: id.into(),
        seed: plan.seed,
        why: format!("{what} leaves the other groups as they were ({mixed})"),
        decision: None,
        lines: lines.clone(),
        tags: tags.clone(),
        truth: Truth::Metamorphic(meta),
    })
    .collect()
}

#[derive(Clone, Debug)]
struct Group {
    template: String,
    count: usize,
    first: usize,
    last: usize,
}

struct Fold {
    groups: Vec<Group>,
    hits: BTreeMap<String, u64>,
    stderr: String,
}

fn fold(lines: &[&str]) -> Fold {
    let mut child = crate::common::lessence()
        .args(["--threads", "1", "-q", "--format", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lessence");
    let mut stdin = child.stdin.take().expect("stdin");
    let input: String = lines.iter().flat_map(|l| [*l, "\n"]).collect();
    stdin.write_all(input.as_bytes()).expect("write input");
    drop(stdin);
    let done = child.wait_with_output().expect("wait for lessence");
    let mut groups = Vec::new();
    let mut hits = BTreeMap::new();
    for line in String::from_utf8_lossy(&done.stdout).lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let at = |k: &str| {
            v.get(k)
                .and_then(|r| r.get("line_no"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as usize
        };
        match v.get("type").and_then(|t| t.as_str()) {
            Some("group") => groups.push(Group {
                template: v["normalized"].as_str().unwrap_or_default().to_string(),
                count: v["count"].as_u64().unwrap_or(0) as usize,
                first: at("first"),
                last: at("last"),
            }),
            Some("summary") => {
                if let Some(map) = v.get("pattern_hits").and_then(|h| h.as_object()) {
                    for (k, n) in map {
                        hits.insert(k.clone(), n.as_u64().unwrap_or(0));
                    }
                }
            }
            _ => {}
        }
    }
    Fold {
        groups,
        hits,
        stderr: String::from_utf8_lossy(&done.stderr).into_owned(),
    }
}

enum Elem {
    Lit(Vec<u8>),
    Any { at_least: usize, name: String },
}

fn glob(template: &str) -> Vec<Elem> {
    let bytes = template.as_bytes();
    let mut out = Vec::new();
    let mut lit = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' && bytes.get(i + 1).is_some_and(u8::is_ascii_uppercase) {
            let mut j = i + 1;
            while bytes
                .get(j)
                .is_some_and(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
            {
                j += 1;
            }
            if bytes.get(j) == Some(&b'>') {
                if !lit.is_empty() {
                    out.push(Elem::Lit(std::mem::take(&mut lit)));
                }
                let name = template[i + 1..j].to_string();
                out.push(Elem::Any {
                    at_least: usize::from(name != "VARIES"),
                    name,
                });
                i = j + 1;
                continue;
            }
        }
        lit.push(bytes[i]);
        i += 1;
    }
    if !lit.is_empty() {
        out.push(Elem::Lit(lit));
    }
    out
}

fn glob_matches(elems: &[Elem], text: &str) -> bool {
    glob_matches_where(elems, text, &|_, _| true)
}

/// Placeholders whose text is checked: each stands for a value of one
/// sort, and the text it covers on a member line must hold such a value.
const CHECKED_PLACEHOLDERS: &[(&str, fn(&str) -> bool)] =
    &[("IP", holds_an_address), ("IP_ADDR", holds_an_address)];
const LONGEST_CHECKED_SPAN: usize = 64;

/// An IPv4 or IPv6 address somewhere in the text, with or without a port
/// or brackets. A run of colons alone is no address: `::` parses as the
/// unspecified IPv6 address, but in a log line it is a separator.
fn holds_an_address(span: &str) -> bool {
    use std::net::{IpAddr, SocketAddr};
    span.split(|c: char| !(c.is_ascii_hexdigit() || matches!(c, ':' | '.' | '[' | ']')))
        .map(|t| t.trim_matches(|c| c == '.'))
        .filter(|t| t.chars().any(|c| c.is_ascii_hexdigit()))
        .any(|t| {
            let bare = t.trim_matches(|c| c == '[' || c == ']');
            bare.parse::<IpAddr>().is_ok()
                || t.parse::<SocketAddr>().is_ok()
                || t.rsplit_once(':').is_some_and(|(ip, port)| {
                    port.parse::<u16>().is_ok() && ip.parse::<IpAddr>().is_ok()
                })
        })
}

/// The first placeholder of the template that holds false text on the line:
/// the line fits the template, but in no way where every checked
/// placeholder covers text of its sort. None when the line does not fit
/// the template as written (a declared rewrite) or every placeholder holds.
fn false_placeholder(elems: &[Elem], line: &str) -> Option<String> {
    let checked = |name: &str| CHECKED_PLACEHOLDERS.iter().find(|(n, _)| *n == name);
    if !elems
        .iter()
        .any(|e| matches!(e, Elem::Any { name, .. } if checked(name).is_some()))
        || !glob_matches(elems, line)
        || glob_matches_where(elems, line, &|name, span| {
            checked(name).is_none_or(|(_, holds)| holds(span))
        })
    {
        return None;
    }
    elems.iter().find_map(|e| match e {
        Elem::Any { name, .. } if checked(name).is_some() => Some(format!("<{name}>")),
        _ => None,
    })
}

fn glob_matches_where(elems: &[Elem], text: &str, holds: &dyn Fn(&str, &str) -> bool) -> bool {
    let t = text.as_bytes();
    let n = t.len();
    let mut next = vec![false; n + 1];
    next[n] = true;
    for e in elems.iter().rev() {
        let mut cur = vec![false; n + 1];
        match e {
            Elem::Lit(l) => {
                for (j, slot) in cur.iter_mut().enumerate() {
                    *slot = t[j..].starts_with(l) && next[j + l.len()];
                }
            }
            Elem::Any { at_least, name } if CHECKED_PLACEHOLDERS.iter().any(|(n, _)| n == name) => {
                for (j, slot) in cur.iter_mut().enumerate() {
                    let last = (j + LONGEST_CHECKED_SPAN).min(n);
                    *slot = (j + at_least..=last)
                        .any(|k| next[k] && text.get(j..k).is_some_and(|span| holds(name, span)));
                }
            }
            Elem::Any { at_least, .. } => {
                let mut any_after = false;
                for j in (0..=n).rev() {
                    if j + at_least <= n && next[j + at_least] {
                        any_after = true;
                    }
                    cur[j] = any_after;
                }
            }
        }
        next = cur;
    }
    next[0]
}

thread_local! {
    static NORMALIZER: Normalizer = Normalizer::new(Config::default());
}

struct Membership {
    group_of: Vec<usize>,
    ambiguous: usize,
}

/// Which group holds each line. lessence prints no member list, so each
/// line is matched against the group templates (as lessence normalizes it,
/// and as written), pinned by each group's first and last line number, and
/// the counts must come out exact. A line that fits several templates goes
/// where room is left, preferring a group that already holds its event, and
/// is counted as ambiguous.
fn membership(lines: &[&str], tags: &[usize], groups: &[Group]) -> Result<Membership, String> {
    let n = lines.len();
    let mut owner: Vec<Option<usize>> = vec![None; n];
    for (g, grp) in groups.iter().enumerate() {
        for at in [grp.first, grp.last] {
            if at == 0 || at > n {
                return Err(format!("group {g} names line {at} of {n}"));
            }
            match owner[at - 1] {
                Some(o) if o != g => {
                    return Err(format!("line {at} is the first or last of two groups"));
                }
                _ => owner[at - 1] = Some(g),
            }
        }
    }
    let globs: Vec<Vec<Elem>> = groups.iter().map(|g| glob(&g.template)).collect();
    let mut candidates: Vec<Vec<usize>> = vec![Vec::new(); n];
    for i in 0..n {
        if owner[i].is_some() {
            continue;
        }
        let normalized = NORMALIZER.with(|norm| {
            norm.normalize_line(lines[i].to_string())
                .map(|l| l.normalized().to_string())
                .unwrap_or_default()
        });
        candidates[i] = (0..groups.len())
            .filter(|&g| glob_matches(&globs[g], &normalized) || glob_matches(&globs[g], lines[i]))
            .collect();
        if candidates[i].len() == 1 {
            owner[i] = Some(candidates[i][0]);
        }
    }
    let mut left: Vec<isize> = groups.iter().map(|g| g.count as isize).collect();
    for o in owner.iter().flatten() {
        left[*o] -= 1;
    }
    let mut ambiguous = 0;
    for i in 0..n {
        if owner[i].is_some() {
            continue;
        }
        ambiguous += 1;
        let holds_event = |g: usize| (0..n).any(|j| owner[j] == Some(g) && tags[j] == tags[i]);
        let pool: Vec<usize> = if candidates[i].is_empty() {
            (0..groups.len()).collect()
        } else {
            candidates[i].clone()
        };
        let choice = pool
            .iter()
            .copied()
            .filter(|&g| left[g] > 0)
            .max_by_key(|&g| (holds_event(g), left[g]));
        let Some(g) = choice else {
            return Err(format!("line {} fits no group with room left", i + 1));
        };
        owner[i] = Some(g);
        left[g] -= 1;
    }
    if let Some(g) = left.iter().position(|&l| l != 0) {
        return Err(format!(
            "group {g} ({:?}) counts {} lines, {} matched it",
            groups[g].template,
            groups[g].count,
            groups[g].count as isize - left[g]
        ));
    }
    Ok(Membership {
        group_of: owner.into_iter().map(|o| o.expect("assigned")).collect(),
        ambiguous,
    })
}

#[derive(Clone, Debug, Default)]
struct Verdict {
    pass: bool,
    class: &'static str,
    groups: usize,
    expected: usize,
    over_fold_hidden: usize,
    over_split: usize,
    false_text: usize,
    ambiguous: usize,
    detail: String,
    hits: BTreeMap<String, u64>,
}

fn true_events(case: &Case, keep: &[usize]) -> Option<Vec<usize>> {
    let tags: Vec<usize> = keep.iter().map(|&i| case.tags[i]).collect();
    let mut per: BTreeMap<usize, usize> = BTreeMap::new();
    for t in &tags {
        *per.entry(*t).or_default() += 1;
    }
    let too_few = |min: usize| per.values().any(|&c| c < min);
    match case.truth {
        Truth::Events { min_lines } => (!too_few(min_lines)).then_some(tags),
        Truth::WordSlotCutoff { min_lines, other } => {
            if too_few(min_lines) {
                return None;
            }
            let words = per.keys().filter(|t| Some(**t) != other).count();
            if words > OWNER_CUTOFF_WORDS {
                Some(
                    tags.iter()
                        .map(|t| usize::from(Some(*t) == other))
                        .collect(),
                )
            } else {
                Some(tags)
            }
        }
        Truth::Metamorphic(_) => Some(tags),
    }
}

fn evaluate(case: &Case, keep: &[usize]) -> Option<Verdict> {
    if keep.is_empty() {
        return None;
    }
    if let Truth::Metamorphic(meta) = case.truth {
        return Some(evaluate_metamorphic(case, keep, meta));
    }
    let events = true_events(case, keep)?;
    let lines: Vec<&str> = keep.iter().map(|&i| case.lines[i].as_str()).collect();
    let out = fold(&lines);
    let expected = events.iter().collect::<BTreeSet<_>>().len();
    let mut v = Verdict {
        groups: out.groups.len(),
        expected,
        hits: out.hits,
        ..Verdict::default()
    };
    if out.stderr.contains("panicked at") {
        v.class = "crash";
        v.detail = out.stderr.trim_end().to_string();
        return Some(v);
    }
    match membership(&lines, &events, &out.groups) {
        Err(why) => {
            v.class = "membership";
            v.detail = format!("membership unresolved: {why}");
        }
        Ok(m) => {
            v.ambiguous = m.ambiguous;
            let mut by_group: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
            let mut by_event: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
            for (i, &g) in m.group_of.iter().enumerate() {
                by_group.entry(g).or_default().insert(events[i]);
                by_event.entry(events[i]).or_default().insert(g);
            }
            v.over_fold_hidden = by_group.values().map(|e| e.len() - 1).sum();
            v.over_split = by_event.values().filter(|g| g.len() > 1).count();
            let mut notes = Vec::new();
            let globs: Vec<Vec<Elem>> = out.groups.iter().map(|g| glob(&g.template)).collect();
            let mut false_in: BTreeMap<usize, String> = BTreeMap::new();
            for (i, &g) in m.group_of.iter().enumerate() {
                if false_in.contains_key(&g) {
                    continue;
                }
                if let Some(p) = false_placeholder(&globs[g], lines[i]) {
                    false_in.insert(g, p);
                }
            }
            v.false_text = false_in.len();
            for (g, p) in &false_in {
                notes.push(format!(
                    "false text: {:?} says {p} where a member line holds none",
                    clipped(&out.groups[*g].template)
                ));
            }
            for (g, evs) in &by_group {
                if evs.len() > 1 {
                    notes.push(format!(
                        "over-fold: {:?} holds {} events",
                        clipped(&out.groups[*g].template),
                        evs.len()
                    ));
                }
            }
            for (e, gs) in &by_event {
                if gs.len() > 1 {
                    let shown: Vec<String> = gs
                        .iter()
                        .take(SHOWN_TEMPLATES)
                        .map(|g| clipped(&out.groups[*g].template))
                        .collect();
                    notes.push(format!(
                        "over-split: event {e} spread over {} groups, e.g. {shown:?}",
                        gs.len()
                    ));
                }
            }
            v.class = if v.over_fold_hidden > 0 {
                "over-fold"
            } else if v.false_text > 0 {
                "false-text"
            } else if v.over_split > 0 {
                "over-split"
            } else if v.groups != expected {
                "group-count"
            } else {
                "pass"
            };
            v.pass = v.class == "pass";
            v.detail = if notes.is_empty() {
                format!("{} group(s), want {expected}", v.groups)
            } else {
                notes.join("; ")
            };
        }
    }
    Some(v)
}

fn clipped(s: &str) -> String {
    if s.chars().count() <= CLIP_CHARS {
        return s.to_string();
    }
    s.chars().take(CLIP_CHARS).collect::<String>() + "…"
}

fn transformed(lines: &[&str], meta: Meta) -> Vec<String> {
    let mut out: Vec<String> = lines.iter().map(|l| (*l).to_string()).collect();
    match meta {
        Meta::Shuffle(s) => Rng::new(s).shuffle(&mut out),
        Meta::OddLine(s) => {
            let at = Rng::new(s).below(out.len() as u64 + 1) as usize;
            out.insert(at, ODD_LINE.to_string());
        }
        Meta::Reverse => out.reverse(),
        Meta::Duplicate(s) => {
            let mut rng = Rng::new(s);
            let which = rng.below(out.len() as u64) as usize;
            let at = rng.below(out.len() as u64 + 1) as usize;
            let copy = out[which].clone();
            out.insert(at, copy);
        }
    }
    out
}

fn multiset(f: &Fold) -> Vec<(String, usize)> {
    let mut v: Vec<(String, usize)> = f
        .groups
        .iter()
        .map(|g| (g.template.clone(), g.count))
        .collect();
    v.sort();
    v
}

fn minus(a: &[(String, usize)], b: &[(String, usize)]) -> Vec<(String, usize)> {
    let mut rest: Vec<(String, usize)> = b.to_vec();
    let mut out = Vec::new();
    for x in a {
        if let Some(p) = rest.iter().position(|y| y == x) {
            rest.remove(p);
        } else {
            out.push(x.clone());
        }
    }
    out
}

fn evaluate_metamorphic(case: &Case, keep: &[usize], meta: Meta) -> Verdict {
    let base_lines: Vec<&str> = keep.iter().map(|&i| case.lines[i].as_str()).collect();
    let other = transformed(&base_lines, meta);
    let other_refs: Vec<&str> = other.iter().map(String::as_str).collect();
    let base = fold(&base_lines);
    let changed = fold(&other_refs);
    let (b, c) = (multiset(&base), multiset(&changed));
    let (gone, added) = (minus(&b, &c), minus(&c, &b));
    let holds = match meta {
        Meta::Shuffle(_) | Meta::Reverse => gone.is_empty() && added.is_empty(),
        Meta::OddLine(_) => gone.is_empty() && added.len() == 1 && added[0].1 == 1,
        Meta::Duplicate(_) => {
            gone.len() == 1
                && added.len() == 1
                && gone[0].0 == added[0].0
                && added[0].1 == gone[0].1 + 1
        }
    };
    let expected = b.len() + usize::from(matches!(meta, Meta::OddLine(_)));
    Verdict {
        pass: holds,
        class: if holds { "pass" } else { "metamorphic" },
        groups: c.len(),
        expected,
        detail: if holds {
            String::new()
        } else {
            let show = |v: &[(String, usize)]| -> Vec<(String, usize)> {
                v.iter()
                    .take(SHOWN_TEMPLATES)
                    .map(|(t, n)| (clipped(t), *n))
                    .collect()
            };
            format!(
                "{} group(s) lost, e.g. {:?}; {} gained, e.g. {:?}",
                gone.len(),
                show(&gone),
                added.len(),
                show(&added)
            )
        },
        hits: base.hits,
        ..Verdict::default()
    }
}

fn ddmin(mut keep: Vec<usize>, fails: &dyn Fn(&[usize]) -> bool, budget: &mut usize) -> Vec<usize> {
    let mut parts = 2usize;
    while keep.len() >= 2 && *budget > 0 {
        let chunk = keep.len().div_ceil(parts);
        let mut reduced = false;
        let mut start = 0;
        while start < keep.len() && *budget > 0 {
            let end = (start + chunk).min(keep.len());
            let rest: Vec<usize> = keep[..start].iter().chain(&keep[end..]).copied().collect();
            start = end;
            if rest.is_empty() {
                continue;
            }
            *budget -= 1;
            if fails(&rest) {
                keep = rest;
                parts = (parts - 1).max(2);
                reduced = true;
                break;
            }
        }
        if !reduced {
            if parts >= keep.len() {
                break;
            }
            parts = (parts * 2).min(keep.len());
        }
    }
    keep
}

/// The smallest set of lines found that still fails the same way: whole
/// events go first, then delta debugging on lines. Event tags travel with
/// the lines, so the expected answer stays right for every subset tried.
fn shrink(case: &Case, class: &str) -> Vec<usize> {
    let fails = |keep: &[usize]| evaluate(case, keep).is_some_and(|v| !v.pass && v.class == class);
    let mut keep: Vec<usize> = (0..case.lines.len()).collect();
    let mut budget = SHRINK_PROBES;
    let events: BTreeSet<usize> = case.tags.iter().copied().collect();
    for e in events {
        let rest: Vec<usize> = keep
            .iter()
            .copied()
            .filter(|&i| case.tags[i] != e)
            .collect();
        if budget > 0 && !rest.is_empty() && rest.len() < keep.len() {
            budget -= 1;
            if fails(&rest) {
                keep = rest;
            }
        }
    }
    ddmin(keep, &fails, &mut budget)
}

fn block(case: &Case, keep: &[usize], bead: &str, verdict: &Verdict) -> String {
    let mut s = format!(
        "##TODO {bead} groups={}\n##WHY synthetic {:?} {}: {}\n##WHY {}\n##FROM synthetic {:?} {} seed {:#x}, invented lines from tests/integration/test_synthetic_truth.rs, shrunk from {} to {} lines\n",
        verdict.expected,
        case.kind,
        case.shape,
        case.why,
        verdict.detail,
        case.kind,
        case.shape,
        case.seed,
        case.lines.len(),
        keep.len()
    );
    for &i in keep {
        s.push_str(&case.lines[i]);
        s.push('\n');
    }
    s
}

struct Known {
    kind: String,
    shape: String,
    bead: String,
}

fn known_list() -> Vec<Known> {
    KNOWN
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            assert!(
                f.len() >= 3,
                "synthetic_known.txt: want kind<TAB>shape<TAB>bead[<TAB>note]: {l}"
            );
            Known {
                kind: f[0].to_string(),
                shape: f[1].to_string(),
                bead: f[2].to_string(),
            }
        })
        .collect()
}

fn par_map<C: Sync, T: Send>(items: &[C], f: impl Fn(&C) -> T + Sync) -> Vec<T> {
    let workers = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by_key(|&i| i % workers);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Option<T>>> =
        items.iter().map(|_| std::sync::Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&i) = order.get(k) else { break };
                    let r = f(&items[i]);
                    *results[i].lock().expect("result slot") = Some(r);
                }
            });
        }
    });
    results
        .into_iter()
        .map(|m| {
            m.into_inner()
                .expect("result slot")
                .expect("every item ran")
        })
        .collect()
}

fn golden_shapes() -> Vec<Shape> {
    if std::env::var_os(NO_GOLDENS_ENV).is_some() {
        return Vec::new();
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/distilled");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "golden"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for f in files {
        let name = f
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        for (n, line) in text.lines().enumerate() {
            if let Some(s) = shape_from_golden(format!("golden:{name}:{}", n + 1), line) {
                out.push(s);
            }
        }
    }
    out
}

fn kind_letter(k: CaseKind) -> String {
    format!("{k:?}")
}

#[test]
fn synthetic_truth_holds_or_is_a_listed_failure() {
    let started = std::time::Instant::now();
    let fixture = parse_shapes(SHAPES);
    let golden = golden_shapes();
    let plans = plans();
    let mut cases: Vec<Case> = plans
        .iter()
        .flat_map(|p| build_cases(p, &fixture, &golden))
        .collect();
    cases.extend(fixed_cases());
    let verdicts: Vec<Verdict> = par_map(&cases, |c| {
        evaluate(c, &(0..c.lines.len()).collect::<Vec<_>>()).expect("a whole case is valid")
    });
    let known = known_list();
    let default_seeds: BTreeSet<u64> = DEFAULT_SEEDS
        .iter()
        .map(|(s, _)| *s)
        .chain([FIXED_CASE_SEED])
        .collect();
    let bead_for = |c: &Case| {
        known
            .iter()
            .find(|k| k.kind == kind_letter(c.kind) && k.shape == c.shape)
            .map(|k| k.bead.clone())
    };

    let mut tally: BTreeMap<CaseKind, (usize, usize)> = BTreeMap::new();
    let (mut over_fold, mut over_split, mut false_text, mut ambiguous) =
        (0usize, 0usize, 0usize, 0usize);
    let (mut golden_pass, mut golden_total) = (0usize, 0usize);
    let mut golden_fail: Vec<usize> = Vec::new();
    let mut hits: BTreeMap<String, u64> = BTreeMap::new();
    let mut failing_keys: BTreeSet<(String, String)> = BTreeSet::new();
    let mut new_failures: Vec<usize> = Vec::new();
    let mut known_failures: Vec<usize> = Vec::new();
    for (i, (c, v)) in cases.iter().zip(&verdicts).enumerate() {
        ambiguous += v.ambiguous;
        if c.origin == Origin::Golden {
            golden_total += 1;
            if v.pass {
                golden_pass += 1;
            } else {
                golden_fail.push(i);
            }
            continue;
        }
        let t = tally.entry(c.kind).or_default();
        t.1 += 1;
        if v.pass {
            t.0 += 1;
        }
        over_fold += v.over_fold_hidden;
        over_split += v.over_split;
        false_text += v.false_text;
        if c.kind == CaseKind::A {
            for (k, n) in &v.hits {
                *hits.entry(k.clone()).or_default() += n;
            }
        }
        if !v.pass {
            if default_seeds.contains(&c.seed) {
                failing_keys.insert((kind_letter(c.kind), c.shape.clone()));
            }
            if bead_for(c).is_some() {
                known_failures.push(i);
            } else {
                new_failures.push(i);
            }
        }
    }

    let shrink_all = std::env::var_os(SHRINK_EVERY_FAILURE_ENV).is_some();
    let mut to_shrink = new_failures.clone();
    if shrink_all {
        to_shrink.extend(&known_failures);
        to_shrink.extend(&golden_fail);
    }
    let blocks: Vec<String> = par_map(&to_shrink, |&i| {
        let c = &cases[i];
        let keep = shrink(c, verdicts[i].class);
        let v = evaluate(c, &keep).unwrap_or_else(|| verdicts[i].clone());
        let bead = bead_for(c).unwrap_or_else(|| "<bead>".into());
        block(c, &keep, &bead, &v)
    });

    let uncovered: Vec<String> = hits
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let coverage_known: BTreeSet<String> = known
        .iter()
        .filter(|k| k.kind == "coverage")
        .map(|k| k.shape.clone())
        .collect();
    let new_uncovered: Vec<&String> = uncovered
        .iter()
        .filter(|k| !coverage_known.contains(*k))
        .collect();
    let covered_now: Vec<&String> = coverage_known
        .iter()
        .filter(|k| hits.get(*k).is_some_and(|n| *n > 0))
        .collect();
    let listed_but_passing: Vec<String> = known
        .iter()
        .filter(|k| {
            k.kind != "coverage" && !failing_keys.contains(&(k.kind.clone(), k.shape.clone()))
        })
        .map(|k| format!("{} {} ({})", k.kind, k.shape, k.bead))
        .collect();

    let fraction = |k: CaseKind| {
        let (p, t) = tally.get(&k).copied().unwrap_or_default();
        format!("{p}/{t}")
    };
    eprintln!(
        "synthetic: A {} B {} C {} D {} · over-fold {over_fold} events · over-split {over_split} events · false text {false_text} templates",
        fraction(CaseKind::A),
        fraction(CaseKind::B),
        fraction(CaseKind::C),
        fraction(CaseKind::D),
    );
    eprintln!(
        "synthetic: golden-derived A {golden_pass}/{golden_total} (local only, not a verdict) · ambiguous lines {ambiguous} · {:.1}s",
        started.elapsed().as_secs_f64()
    );

    let case_json = |i: &usize| {
        let (c, v) = (&cases[*i], &verdicts[*i]);
        serde_json::json!({
            "kind": kind_letter(c.kind), "shape": c.shape, "seed": c.seed,
            "class": v.class, "detail": v.detail, "groups": v.groups,
            "expected": v.expected, "over_fold_hidden": v.over_fold_hidden,
            "over_split": v.over_split, "false_text": v.false_text, "bead": bead_for(c),
        })
    };
    let decisions: Vec<serde_json::Value> = cases
        .iter()
        .zip(&verdicts)
        .filter(|(c, _)| c.decision.is_some() && default_seeds.contains(&c.seed))
        .map(|(c, v)| serde_json::json!({"decision": c.decision, "case": c.shape, "seed": c.seed, "pass": v.pass}))
        .collect();
    let seeds: Vec<serde_json::Value> = plans
        .iter()
        .map(|p| {
            let off: Vec<&str> = generator::KINDS
                .iter()
                .filter(|(_, k)| !p.enabled.contains(k))
                .map(|(n, _)| *n)
                .collect();
            serde_json::json!({
                "seed": p.seed, "swarm": p.swarm, "glue": p.rough.glue,
                "odd_separators": p.rough.odd_separators, "kinds_off": off,
            })
        })
        .collect();
    let per_kind: BTreeMap<String, serde_json::Value> = tally
        .iter()
        .map(|(k, (p, t))| (kind_letter(*k), serde_json::json!({"pass": p, "total": t})))
        .collect();
    let report = serde_json::json!({
        "seed": seeds,
        "cases": per_kind,
        "over_fold_events": over_fold,
        "over_split_events": over_split,
        "false_text_templates": false_text,
        "ambiguous_lines": ambiguous,
        "known": known_failures.iter().map(case_json).collect::<Vec<_>>(),
        "new": new_failures.iter().map(case_json).collect::<Vec<_>>(),
        "golden": {
            "pass": golden_pass, "total": golden_total,
            "failing": golden_fail.iter().map(case_json).collect::<Vec<_>>(),
        },
        "owner_decisions": decisions,
        "pattern_hits": hits,
        "uncovered_pattern_hits": uncovered,
        "shrunk_blocks": blocks,
        "seconds": started.elapsed().as_secs_f64(),
    });
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/synthetic-truth.json");
    let written = std::fs::write(
        &out,
        serde_json::to_string_pretty(&report).unwrap_or_default(),
    );
    if let Err(e) = written {
        eprintln!("synthetic: could not write {}: {e}", out.display());
    }
    if !blocks.is_empty() {
        eprintln!("\nshrunk failures, ready for tests/fixtures/fold_regressions.log:\n");
        for b in &blocks {
            eprintln!("{b}");
        }
    }

    let mut problems = Vec::new();
    if !new_failures.is_empty() {
        let listed: Vec<String> = new_failures
            .iter()
            .map(|&i| {
                format!(
                    "  {:?} {} seed {:#x}: {} — {}",
                    cases[i].kind,
                    cases[i].shape,
                    cases[i].seed,
                    verdicts[i].class,
                    verdicts[i].detail
                )
            })
            .collect();
        problems.push(format!(
            "{} new failure(s) not in tests/fixtures/synthetic_known.txt:\n{}\n\nshrunk, ready to paste into tests/fixtures/fold_regressions.log:\n\n{}",
            new_failures.len(),
            listed.join("\n"),
            blocks[..new_failures.len()].join("\n")
        ));
    }
    if !listed_but_passing.is_empty() {
        problems.push(format!(
            "listed in synthetic_known.txt but passing now, remove them: {listed_but_passing:?}"
        ));
    }
    if !new_uncovered.is_empty() {
        problems.push(format!(
            "pattern_hits keys no generated value set off (add a generator): {new_uncovered:?}"
        ));
    }
    if !covered_now.is_empty() {
        problems.push(format!(
            "listed as uncovered in synthetic_known.txt but set off now, remove them: {covered_now:?}"
        ));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n\n"));
}

fn detector_order_names() -> Vec<String> {
    let start = NORMALIZE_RS
        .find("static DETECTOR_ORDER")
        .expect("src/normalize.rs declares DETECTOR_ORDER");
    let body = &NORMALIZE_RS[start..];
    let end = body.find("\n];").expect("DETECTOR_ORDER ends with ];");
    body[..end]
        .lines()
        .filter_map(|l| l.trim().strip_prefix("name: \""))
        .filter_map(|l| l.split('"').next())
        .map(str::to_string)
        .collect()
}

#[test]
fn synthetic_every_detector_has_a_generator() {
    let names = detector_order_names();
    assert!(
        names.len() >= 10,
        "parsed too few detector names: {names:?}"
    );
    let used: BTreeSet<Kind> = parse_shapes(SHAPES).iter().flat_map(Shape::kinds).collect();
    let mut problems = Vec::new();
    for name in &names {
        match DETECTOR_GENERATORS.iter().find(|(n, _)| n == name) {
            None => problems.push(format!(
                "detector {name} has no generator in DETECTOR_GENERATORS"
            )),
            Some((_, kinds)) if kinds.is_empty() => {
                problems.push(format!("detector {name} maps to no kind"));
            }
            Some((_, kinds)) => {
                for k in *kinds {
                    if !used.contains(k) {
                        problems.push(format!(
                            "detector {name}: kind {} is in no shape of synthetic_shapes.txt",
                            kind_name(*k)
                        ));
                    }
                }
            }
        }
    }
    for (n, _) in DETECTOR_GENERATORS {
        if !names.iter().any(|d| d == n) {
            problems.push(format!(
                "DETECTOR_GENERATORS names {n}, which DETECTOR_ORDER no longer has"
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn synthetic_logs_are_the_same_for_the_same_seed_forever() {
    let shapes = parse_shapes(SHAPES);
    let make = || interleave(&[(shapes[0].clone(), 3)], &mut Rng::new(42));
    assert_eq!(make(), make());
    let mut rng = Rng::new(0x5EED);
    let first: Vec<u64> = (0..3).map(|_| rng.next_u64()).collect();
    assert_eq!(
        first,
        [
            0x09F1_FD9D_03F0_A9B4,
            0x5532_7416_1BBF_8475,
            0x5D5B_CA46_96B3_43B3
        ],
        "the PRNG changed: every recorded seed and known failure now means another log"
    );
}

fn owner_decision_numbers() -> Vec<u8> {
    let start = OWNER_DECISIONS
        .find("## Decided by the owner")
        .expect("lessence-c1p4.md has a section \"## Decided by the owner\"");
    let section = &OWNER_DECISIONS[start..];
    let body = section[3..]
        .find("\n## ")
        .map_or(section, |end| &section[..end + 3]);
    body.lines()
        .filter_map(|l| l.split_once(". "))
        .filter_map(|(n, _)| n.parse().ok())
        .collect()
}

#[test]
fn synthetic_every_owner_decision_has_a_case() {
    let decisions = owner_decision_numbers();
    assert!(
        !decisions.is_empty(),
        "parsed no numbered decision from lessence-c1p4.md"
    );
    let (seed, rough) = DEFAULT_SEEDS[0];
    let plan = Plan {
        seed,
        rough,
        enabled: all_kinds(),
        swarm: false,
    };
    let tagged: BTreeSet<u8> = owner_cases(&plan, &mut Rng::new(seed))
        .iter()
        .filter(|c| c.kind == CaseKind::C)
        .filter_map(|c| c.decision)
        .collect();
    let missing: Vec<u8> = decisions
        .iter()
        .copied()
        .filter(|d| !tagged.contains(d))
        .collect();
    assert!(
        missing.is_empty(),
        "decision(s) {missing:?} of docs/decisions/lessence-c1p4.md have no kind-C case in owner_cases"
    );
}

#[test]
fn synthetic_every_known_failure_is_a_todo_block() {
    let mut in_todo = false;
    let mut saved: BTreeSet<(String, String)> = BTreeSet::new();
    for line in FOLD_REGRESSIONS.lines() {
        if line.starts_with("##CASE ") {
            in_todo = false;
        } else if line.starts_with("##TODO ") {
            in_todo = true;
        } else if let Some(from) = line.strip_prefix("##FROM synthetic ")
            && in_todo
        {
            let mut words = from.split_whitespace();
            if let (Some(kind), Some(shape)) = (words.next(), words.next()) {
                saved.insert((kind.to_string(), shape.to_string()));
            }
        }
    }
    let missing: Vec<String> = known_list()
        .into_iter()
        .filter(|k| k.kind != "coverage" && !saved.contains(&(k.kind.clone(), k.shape.clone())))
        .map(|k| format!("{} {} ({})", k.kind, k.shape, k.bead))
        .collect();
    assert!(
        missing.is_empty(),
        "synthetic_known.txt entries with no ##TODO block whose ##FROM reads \"synthetic <kind> <shape id>\" in tests/fixtures/fold_regressions.log (run with SYNTH_SHRINK=1 and paste the printed block): {missing:?}"
    );
}
