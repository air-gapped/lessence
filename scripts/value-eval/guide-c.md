# Reading a large log with shell tools

A log too large to read in full is read as a map first, then searched.

1. Size and span: `wc -l`, the first and last timestamp (`sed -n '1p;$p'`).
2. The map: strip the variable parts of each line and count what is left.
   Replace timestamps, numbers, ids, IPs and hex with a placeholder, then
   `sort | uniq -c | sort -rn`. For example:

       sed -E 's/[0-9a-f]{8,}/<HEX>/g; s/[0-9]+/<N>/g' FILE | sort | uniq -c | sort -rn
   Read the whole list, not only the top: the rare lines at the bottom are
   often the cause. Count errors and warnings by kind the same way, after a
   `grep -E` on the level.
3. Then read the raw lines of each event that matters by line number:
   `grep -n` gives the numbers, `sed -n 'A,Bp' FILE` prints the lines
   around one, so you see what came before and after it.
4. Timelines: cut the hour from the timestamp of the matching lines and
   `uniq -c` them.
5. Before you say something never happens, search for it with more than
   one wording. Before you give a count, count it with `grep -c` on the
   raw log.
