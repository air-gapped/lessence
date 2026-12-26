---
status: in force
owner_decided: a line lessence shows looks like the original line, except where lessence has put its replacements; the line is not taken apart (2026-12-26)
open: none
evidence: tests/unit/test_keymap_prefix.rs
---

# A shown line looks like the original line

For lessence-go6d.

This is the rule for every line of the text output. Text and JSON that stand
together in the log stand together in the map, in the original order. Only
values are replaced: `<TIMESTAMP>`, `<VARIES>`, a pod's suffix, a JSON value
that differs between the records.

Before, the key map (lessence-qyf5) dropped the text in front of a JSON
object, so an error hid among the ordinary records with the same keys:

```
log     <time> INFO  setup  Starting workers  {"controller":"tile"}
        <time> ERROR setup  Lost the lease    {"controller":"tile"}
before  [2x] {"controller":"tile"}
now     [1x] <TIMESTAMP> ERROR setup  Lost the lease    {"controller":"tile"}
        [1x] <TIMESTAMP> INFO  setup  Starting workers  {"controller":"tile"}
```

## Chosen here, to carry the rule out

- What folds in the text in front of the JSON is what folds in a line without
  JSON, decided by the same code. There is no limit to the number of rows.
- A record with text in front and one without are two kinds.
- The JSON is written with the blanks that follow the first colon and the first
  comma of the row's first record.
- Values named from the text stand after the JSON, as they do after a line.
