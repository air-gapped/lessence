//! The log's lines as the fold saw them, held for one run so the default map
//! can quote an event's first line and the lines after it. They sit in one
//! buffer with the end of each line, so keeping a line is one copy.

use std::borrow::Cow;

pub struct RawLines {
    text: String,
    ends: Vec<usize>,
    mask: Option<crate::sanitize::Sanitizer>,
}

impl RawLines {
    /// An empty store. Lines read back are masked with `mask` when one is
    /// given, as the folded lines are.
    pub fn new(mask: Option<crate::sanitize::Sanitizer>) -> Self {
        Self {
            text: String::new(),
            ends: Vec::new(),
            mask,
        }
    }

    /// Keep the next line; the first line pushed is line 1.
    pub fn push(&mut self, text: &str) {
        self.text.push_str(text);
        self.ends.push(self.text.len());
    }

    /// How many lines the store holds.
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// Lines `first..first + n` (1-based) that exist, with their numbers.
    pub fn read(&self, first: usize, n: usize) -> Vec<(usize, Cow<'_, str>)> {
        if first == 0 || first > self.len() || n == 0 {
            return Vec::new();
        }
        let last = (first + n - 1).min(self.len());
        (first..=last)
            .map(|at| {
                let start = if at == 1 { 0 } else { self.ends[at - 2] };
                let text = &self.text[start..self.ends[at - 1]];
                let text = match &self.mask {
                    Some(mask) => Cow::Owned(mask.mask_text(text)),
                    None => Cow::Borrowed(text),
                };
                (at, text)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(lines: Vec<(usize, Cow<'_, str>)>) -> Vec<(usize, String)> {
        lines
            .into_iter()
            .map(|(n, t)| (n, t.into_owned()))
            .collect()
    }

    #[test]
    fn a_line_reads_back_verbatim_by_its_number() {
        let mut raw = RawLines::new(None);
        assert!(raw.is_empty());
        for i in 1..=3000 {
            raw.push(&format!("line {i} é"));
        }
        raw.push("");
        raw.push("after an empty line");
        assert_eq!(raw.len(), 3002);
        assert_eq!(
            owned(raw.read(1024, 3)),
            vec![
                (1024, "line 1024 é".to_string()),
                (1025, "line 1025 é".to_string()),
                (1026, "line 1026 é".to_string()),
            ]
        );
        assert_eq!(owned(raw.read(1, 1)), vec![(1, "line 1 é".to_string())]);
        assert_eq!(
            owned(raw.read(3000, 4)),
            vec![
                (3000, "line 3000 é".to_string()),
                (3001, String::new()),
                (3002, "after an empty line".to_string()),
            ]
        );
        assert!(raw.read(3003, 1).is_empty());
        assert!(raw.read(0, 1).is_empty());
        assert!(raw.read(5, 0).is_empty());
    }
}
