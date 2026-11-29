---
status: in force
---

# A slot folds only when it holds many different words

Decided 2026-11-29 by the owner, for lessence-c1p4.

Two lines that differ in one plain word are either two messages ("Server Busy" and "Server Reject", "Starting" and "Stopping") or one message with a varying value ("Invalid user admin" and "Invalid user oracle"). Shape alone cannot tell them apart. lessence decides per slot over the whole log: a slot that holds 6 or fewer different words splits into one line per word, each with its own count; a slot with more folds into one line with its values listed. When in doubt, it splits.

Evidence: the over-fold hunt on the original logs found state words folded in 36 of 82 logs (lessence-un52.3). Log parsers that judge a position by its number of distinct values (IPLoM, Brain, KELP) and PII tools that weigh context over word shape point the same way. Drain, which folds any one-word difference, has an open report of "VM Started" and "VM Paused" folded into one line. The threshold of 6 is checked against the hunt: every state-word case splits, and user names, IPs and pod names still fold.
