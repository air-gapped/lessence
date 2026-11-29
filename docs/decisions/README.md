# Decisions

One file per decision, `<bead-id>.md`, front matter `status: in force` or `status: superseded`, then the decision and its evidence. A decision in force also carries `owner_decided:` (what the owner decided, with dates, or `none`), `open:` (what is still undecided, or `none`) and `evidence:` (paths in the repo); `scripts/check-decisions.sh` checks them in `make ci`.
