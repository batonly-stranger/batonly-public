# C101: the dead end's kept database files go when the gateway is next down; the Windows cache is reported

C101, workshop issue 1821. Follows C86 (#1770, PR #1783) and PR #1788. SECURITY-SENSITIVE.

## What was kept

Since PR #1783 a removed friend's copy loses its whole folder at the purge, database included, once OpenClaw's own `agents.delete` has closed it. Two agents stay configured while copies are served, so their folders are emptied but for their database files, which the running gateway holds:

- the dead end `rh-none` (a stray turn of a peer without its binding, so possibly a removed friend's text): Randy's residual on PR #1783;
- the retired shared agent (the first friend's old conversations from before the copies).

## What changed

- **The dead end.** When its folder keeps database files, the connector writes `rh-none` to `openclaw-kept-databases` in its own folder. It deletes the whole folder by itself at the first look that finds no process holding any file in it, then forgets it. It looks at the copies' start, before anything is served, then every 2 seconds while copies are served, and in shared mode (after the way back) at each start, before the gateway is asked anything. In practice that is when the gateway is next down: stopped, restarting, or not yet started when sharing starts. The gateway and the owner's own agents are never stopped, no gateway call is made, and the owner is asked for nothing.
- **"Nothing holds it."** Unix: every SQLite `-shm` sidecar in the folder is locked exclusively without waiting. SQLite keeps a shared lock on it while a WAL connection is open, so a refusal means held. The locks stay taken until the folder is gone. Linux, also: no other process has a file of the folder open (`/proc/<pid>/fd`, by device and inode); a process of the files' owner whose open files can't be read for another reason than denied access counts as holding them, but a process that denies access (not dumpable, like systemd's `(sd-pam)`, which exists on any systemd Linux) is skipped. The skip leans on the `-shm` locks, which see a SQLite WAL connection (the gateway's way of holding the database); it does not see such a process holding a `-wal` or the database without a lock, a lock-free descriptor or a mapping, or a non-database file. Windows: each database file is opened with no sharing; SQLite there opens its files without delete sharing, so a file the gateway takes up in between can't be deleted either.
- **Only `rh-none`** is ever recorded or removed (`kept_files::REMOVABLE`). A hand-edited record naming anything else is ignored; a link is removed, never followed.
- **The retired shared agent's database** stays, a stated residual (Petra, 17 Dec 2026): OpenClaw keeps an agent's sign-in in the same database as its conversations (OpenClaw's design, 2026.11.3), so it cannot simply be deleted. In `docs/dev/skipped-upstream.md` and threat model RT-19. Removing it only when it holds no sign-in is on Petra's later list.
- **Windows archive read cache.** Not cleared (where OpenClaw keeps it on Windows is not verified). The connector now says so in its log each time it would have emptied it (`WINDOWS_CACHE_LEFT`: after each purge, and at a sweep after the dead end had sessions or the gateway did not answer): a removed friend's text can stay in OpenClaw's temp folder until OpenClaw clears it. It is not a residual the sweeps retry. Before, nothing was said.
- **Words.** The erase words the owner and the friend see are unchanged. The only new words are the connector's log lines.

## Residuals

- A gateway that opens the dead end's database between the look and the removal. On Linux that is the instant between the `/proc` read and the delete, after the `-shm` locks are taken. On macOS the gateway goes on with a deleted file and is not stopped (OpenClaw's check of its open databases is Linux-only).
- A restart shorter than the 2-second look, or a gateway that is never down, keeps the files until a look finds them free.
- In shared mode (after the way back) the dead end's folder is looked at only at each start.
- A database with no `-shm` (a clean gateway stop removes it) has no lock to take: on Linux the `/proc` look still sees a holder; on macOS a process holding such a file is not seen.
- The same warning is logged once, not at every look, while it repeats.

## Code

- `crates/batonly-connector/src/runtime/openclaw/instances/kept_files.rs` (new): the record, the holder checks, the removal and the watch.
- `instances.rs`: `clear_agent_dir_keep_databases` records the dead end; `remove_kept_files`, `watch_kept_files`; the way back (`leave_copies`, each start in shared mode) looks first; `ArchiveCache::Skip` logs `WINDOWS_CACHE_LEFT`.
- `copy_router.rs`: one look at the start, the watch started once, aborted at shutdown.

## Tests

`crates/batonly-connector/src/runtime/openclaw/instances/tests/kept_files.rs` (new, Unix: Linux and macOS CI). The "gateway" is a real SQLite connection in WAL mode in another process (the test binary started again, since SQLite's locks are per process):

- `a_kept_database_goes_at_the_next_stop`: held, the dead end's database stays at the sweep and at every look; once the holder is killed, the next look removes the folder and the record, with no gateway call.
- `the_watch_removes_it_once_the_holder_stops`: the watch removes it within a few looks of the stop.
- `the_retired_shared_agents_database_is_not_removed`: never recorded, kept after its holder stops; the owner's own agent is untouched.
- `what_is_removed_is_only_the_dead_ends_folder`: other names are never recorded or used; a link is removed, not followed.
- `the_windows_cache_is_reported_at_each_purge_not_retried`: with the Windows setting, a purge reports once, leaves no residual, and a later sweep reports nothing more.

Not run by CI, named here: the Windows holder check (`take_up` with `share_mode(0)`) and a Windows removal that fails on a held file and is tried again at the next look; both are compiled by the Windows clippy job, and Tess checks them on a real Windows machine. The Windows-cache test runs the `Skip` setting on Unix; the log line itself is not captured (the log sink is process-wide).
