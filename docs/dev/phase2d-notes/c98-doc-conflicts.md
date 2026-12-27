# C98 (#1813): why connector.md and threat-model.md conflicted, and what checks it now

For Petra and Randy, 17 Dec 2026.

## What caused the conflicts (Phase 2D, 12 to 17 Dec)
Every merge commit on the phase branch's history since 12 Dec that touched one of the two docs was re-run with `git merge-tree --write-tree` of its two parents. Its conflict markers were then placed under their nearest heading.

| Doc | Merges that conflicted in it | Where (merges) |
| --- | --- | --- |
| `docs/dev/connector.md` | 21 | Switching skills on (7), Operations the later issues add (6), Commands that need your yes (6), Invite links (4), the OpenClaw bullet under the runtime section (3), A copy per requester (1), Lookups (1) |
| `docs/security/threat-model.md` | 20 | A's desktop app, the AP-5 row (11), AP-5 in detail (5), Part two: cards, friends, files and lookups (4), Connector (1), the Phase 2D draft rows (1) |

Some merges conflicted in more than one place, so the counts per place add up to more than the merges.

There were two mechanisms:
1. **Two pull requests change the same long line.** A bullet, a paragraph or a table cell of over 2,000 characters is one line, or one bullet that pull requests rewrite whole. Git merges line by line, so any two changes to it conflict. The AP-5 row and the OpenClaw, Cards and "Some of B's commands" lines are examples.
2. **Two pull requests append at the same place:** the end of a list (Invite links), or the next row of a table.

## What this pull request adds
- **Guidance at the top of each doc:** each issue's addition is its own `###` section, named by its C-number and placed by topic; a long bullet you change is cut; the scripts that check this. In threat-model.md, also: a new threat row goes in its component's table, in ID order.
- **`scripts/docs/sort_rows.py` keeps more lists sorted.**
  - In connector.md, the Lookups list and the list under What happens to one task, by bold label. Each bullet keeps its own lines, an indented paragraph after a blank line included, and only their order changes. Rust tests read these lines one by one.
  - In threat-model.md, every table under Threats by component, by ID (`RT-2` before `RT-10`).
  - Switching skills on was already sorted.
  - `--check` fails a pull request that leaves any of them out of order.
- **`scripts/docs/long_bullets.py`** counts the bullets and paragraphs of connector.md over 2,000 characters (55 on 17 Dec 2026, outside code blocks and tables) and fails a pull request that changes one without cutting it.
- **Both checks run on every pull request** through `scripts/ci/order-checks.py`, in the `release scripts (channels)` job, as before. No CI path changes and no doc is frozen.

## How the long-bullet check decides "a bullet you change"
CI checks out one commit and has no base to compare with. `scripts/docs/long_bullets.txt` pins each long bullet and paragraph that was in the doc on 17 Dec 2026, by a hash of its words (white space folded, so moving a line break inside it is not a change).
- **Untouched:** a long one whose hash is pinned passes, so a pull request that does not touch it can never fail on it.
- **Changed or new:** a long one whose hash is not pinned fails, with its line and length.
- **Cut:** a bullet cut to 2,000 characters or less needs no pin. Its old pin is then left over; the check only counts it, and `--update` removes left-over pins. Nothing adds pins.

Adding a pin by hand would let a changed long bullet pass. That shows in the pull request's diff of `long_bullets.txt`, which the file's header forbids.
