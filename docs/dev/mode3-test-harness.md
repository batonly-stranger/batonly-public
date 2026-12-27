# Mode 3A fake-backed test harness

Test support for A's Mode 3 orchestration (#22). It lives in
`crates/batonly-client/tests/support/` and is used with `mod support;`.
`tests/mode3_harness.rs` holds its self-tests.

## `fake_sandbox.rs`

- `FakeProvider` implements `batonly_sandbox::SandboxProvider` in memory,
  following the real backend: `create` never pulls and needs a pulled image,
  a name is used once, the disk range and whole-GiB cap are enforced (and a
  byte override for "disk full"), pause/resume/exec need the right state,
  `run_state` carries a boot identity that changes on stop and start,
  `list_outputs` applies A's path checks and the 256-entry cap,
  `read_output` reports `complete: false` past the cap or for a file that is gone, copy-out calls (`stop_guest_processes`, `list_outputs`, `read_output`) need a running sandbox, destroying a missing
  sandbox succeeds. Failures are scripted (`fail_pull`, `fail_create`,
  `fail_destroy`, `relaxed`, `not_ready`).
- `FakeHome` is what several A instances share: sandboxes, per-instance
  authorised keys merged into one file (`write_keys`, `forget_keys`), and the
  instance registry (`register_instance`, `other_instances`).
  `FakeProvider::forget_instance` drops the instance's keys first, then returns `Incomplete` for a sandbox that
  cannot be shown to carry the instance label.
- `FakeSsh` is the SSH side (`cat` as the server, checks before serving).
  `FakePower` is a counting keep-awake backend.

## `scripted_b.rs`

`ScriptedB` plays B against A's real `Requester`, in the order of the wire
contract: `tunnel.request {task_id, client_key}` once per attempt, offer
validation (`expires_at` is the sandbox's hard end, checked against the host deadline the test expects; `check_repeat_offer` for a repeated request), stream `conn` then `conn + 1`, the terminal event and then
`tunnel.close`, and close reasons by role (`B_CLOSE_REASONS`,
`A_CLOSE_REASONS`). Steps panic when a script breaks the order; the `*_raw`
and `*_again` variants break it on purpose.

## Seams (replace when the pieces merge)

- `scripted_b::detail`: `tunnel.close` detail codes. Core still takes free
  text; when the closed code type lands, change that module only.
- `FakeSsh` is adapted to the host's `SandboxSsh` trait by a few lines in
  `tests/mode3_orchestration.rs` (`SshAdapter`).
- `tests/mode3_orchestration.rs` runs A's real `Requester` and `Mode3Host`
  against this harness (Mode 3 needs `host_platform()`: on an Intel Mac
  `x86_64` + macOS it is `None` and the sending tests cannot run there).

## Follow-ups

- `forget_instance` lacks the data-dir check and `Busy` details of the real
  call, and `other_instances` returns a `Vec`, not a `Result`.
- `unlabelled` is per provider, not per home.
- `close_tunnel` does not check that `tunnel_id` was offered, nor B's own
  detail-code list.
- The whole test file is `cfg(unix)` because `FakeSsh` spawns `cat`; later,
  gate only that test.
