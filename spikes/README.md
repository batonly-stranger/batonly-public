# Phase 0 spikes

Each spike lives in `spikes/<issue#>-<name>/` with a `run.sh` (or notes) that reproduces it, and a write-up in `docs/spikes/<issue#>-<name>.md`.

## Shared tooling

- `common/fake_llm.py`: a scripted, OpenAI-compatible fake model, so agent runtimes run end to end without spending tokens. It serves Chat Completions and the Responses API (`/v1/responses`, used by Codex). Directives in the user message:
  - `RUN: <cmd>` calls the runtime's shell tool
  - `SLEEP: <s>` simulates a long task
  - `BIG: <kb>` returns a large reply
  - `ARGS: <json>` adds arguments to the `RUN:` tool call
  - `TOOL: <substring>` limits `RUN:` to tools whose name contains it

  Every request is logged as JSONL. `--dump-dir` saves full request bodies, and `--fail-responses <status>` makes `/v1/responses` fail. See the file header.

## Rules

- Install runtimes under the spike's `.tools/` directory, with state under `.state/`. Both are gitignored. Never touch the user's global installs or `~/.openclaw` / `~/.hermes`.
- Bind everything to 127.0.0.1.
- Branch from `feature/phase0-spikes` as `spike/<issue#>-<name>`, and PR back into `feature/phase0-spikes`.

## Known writes outside the spike folder

- Spike 2 (Hermes): the browser tool creates `~/.config/browser-harness/`. Remove it by hand after a run.
