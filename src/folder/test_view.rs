//! The folder as a test sees it: lines in, groups out. A test that asks
//! which lines end up together, what a group's template says or how many
//! lines it holds reads a `GroupView` instead of the folder's insides, so a
//! change to how the folder keeps its groups leaves the test alone.

use super::{GroupRollup, Nearest, PatternFolder, PatternGroup, RollupComputer};
use crate::config::{Config, OutputFormat};

#[derive(Debug)]
pub(super) struct GroupView {
    pub template: String,
    pub count: usize,
    /// The 1-based numbers of the input lines the group holds, ascending.
    /// Empty for a folder a test built itself, which only counts.
    pub line_nos: Vec<usize>,
    /// The founder's normalized text.
    pub founder: String,
    /// Under `explain`, the group this group's founder came closest to and
    /// why it did not join it.
    pub nearest: Option<Nearest>,
    pub rollup: GroupRollup,
}

impl GroupView {
    fn of(group: &PatternGroup) -> Self {
        let mut line_nos = group.members.line_nos().to_vec();
        line_nos.sort_unstable();
        Self {
            template: group.template().to_string(),
            count: group.count(),
            line_nos,
            founder: group.first().normalized().to_string(),
            nearest: group.nearest.clone(),
            rollup: RollupComputer::with_defaults().compute(group),
        }
    }
}

/// The one-thread test config every `fold` without a config uses.
pub(super) fn test_config() -> Config {
    Config {
        thread_count: Some(1),
        min_collapse: 3,
        ..Config::default()
    }
}

/// The groups `lines` form as they arrive, before the end of the run.
pub(super) fn fold(lines: &[impl AsRef<str>]) -> Vec<GroupView> {
    fold_with(test_config(), lines)
}

pub(super) fn fold_with(config: Config, lines: &[impl AsRef<str>]) -> Vec<GroupView> {
    views(&folded(config, lines))
}

/// The groups `lines` form once the end of the run has folded the word
/// families, the groups the run would print.
pub(super) fn fold_to_the_end(lines: &[impl AsRef<str>]) -> Vec<GroupView> {
    let mut f = folded(test_config(), lines);
    f.fold_word_families_in_buffer();
    views(&f)
}

/// The records a run of `lines` prints, one per group in the order it
/// prints them: what `PatternFolder::finish` hands the binary, which writes
/// each on its own line.
pub(super) fn records_with(config: Config, lines: &[impl AsRef<str>]) -> Vec<String> {
    let mut f = PatternFolder::new(config);
    for line in lines {
        f.process_line(line.as_ref()).unwrap();
    }
    f.finish().unwrap()
}

/// The text a run of `lines` prints before its trailer.
pub(super) fn render(lines: &[impl AsRef<str>]) -> String {
    render_with(test_config(), lines)
}

pub(super) fn render_with(config: Config, lines: &[impl AsRef<str>]) -> String {
    records_with(config, lines)
        .into_iter()
        .map(|record| record + "\n")
        .collect()
}

/// The group records a `--format json` run of `lines` prints.
pub(super) fn render_json(lines: &[impl AsRef<str>]) -> Vec<serde_json::Value> {
    render_json_with(test_config(), lines)
}

pub(super) fn render_json_with(
    config: Config,
    lines: &[impl AsRef<str>],
) -> Vec<serde_json::Value> {
    let config = Config {
        output_format: OutputFormat::Json,
        ..config
    };
    records_with(config, lines)
        .iter()
        .map(|record| serde_json::from_str(record).unwrap())
        .collect()
}

fn views(f: &PatternFolder) -> Vec<GroupView> {
    f.buffer.iter().map(GroupView::of).collect()
}

fn folded(config: Config, lines: &[impl AsRef<str>]) -> PatternFolder {
    let mut f = PatternFolder::new(config);
    f.reports_members = true;
    for line in lines {
        f.process_line(line.as_ref()).unwrap();
    }
    f.process_batch().unwrap();
    f
}

#[cfg(test)]
mod tests {
    use super::{fold, fold_to_the_end};

    #[test]
    fn each_group_lists_the_lines_it_holds() {
        let groups = fold(&["disk full on sda", "GET /health 200", "disk full on sda"]);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].line_nos, [1, 3]);
        assert_eq!(groups[0].count, 2);
        assert_eq!(groups[0].template, "disk full on sda");
        assert_eq!(groups[1].line_nos, [2]);
    }

    #[test]
    fn the_end_of_the_run_folds_a_slot_of_many_words() {
        let lines: Vec<String> = ["a", "b", "c", "d", "e", "f", "g"]
            .iter()
            .map(|w| format!("task {w}x finished in zone east"))
            .collect();
        assert_eq!(fold(&lines).len(), 7);
        let groups = fold_to_the_end(&lines);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].line_nos, [1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn a_founder_one_family_took_is_no_guest_of_the_next() {
        let trees = ["birch", "cedar", "elm", "fir", "hazel", "larch"];
        let zones = ["west", "north", "south", "upper", "lower", "inner"];
        let line = |tree: &str, zone: &str| format!("task {tree} finished in zone {zone}");
        let lines: Vec<String> = trees
            .iter()
            .map(|t| line(t, "east"))
            .chain([line("alder", "east")])
            .chain(zones.iter().map(|z| line("alder", z)))
            .collect();
        let groups = fold_to_the_end(&lines);
        let line_nos: Vec<Vec<usize>> = groups.into_iter().map(|g| g.line_nos).collect();
        assert_eq!(
            line_nos,
            [
                vec![1, 2, 3, 4, 5, 6, 7],
                vec![8],
                vec![9],
                vec![10],
                vec![11],
                vec![12],
                vec![13]
            ],
            "the seven trees fold; the zones left without alder are six words and split"
        );
    }
}
