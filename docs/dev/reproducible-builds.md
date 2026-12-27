# Reproducibility check (Windows first)

Issue: workshop issue 264. How release builds are made reproducible, and the release workflow's own check, are in [releases.md § Reproducible builds](releases.md#reproducible-builds). This page covers the check you run by hand, `scripts/release/repro-check.sh`, and what was changed in `build.sh` for Windows.

## Status

| Target | build.sh settings | Proven byte-identical |
| --- | --- | --- |
| macOS (universal and per-arch) | yes | yes, 2026-11-12 (two checkouts by hand) |
| Linux x86_64 | yes | yes, every release run (`repro-check` job) |
| Windows x86_64 (MSVC) | yes, since #264 | **not yet**: needs one run on Windows (below) |
| Linux aarch64 | no build yet | no (#264, a later PR) |

## What the check does

`scripts/release/repro-check.sh <target> <work-dir>` builds the commit you have checked out twice and compares the results:

1. Two checkouts of `HEAD` with `git worktree add --detach`, at two paths of different length inside `<work-dir>`. Only committed code is built; uncommitted changes get a warning.
2. One `SOURCE_DATE_EPOCH` for both builds: `HEAD`'s commit time, or the value you set.
3. One target dir, `<work-dir>/target`, **deleted before each build**, so the second build compiles everything again and reuses nothing.
4. Each build is `scripts/release/build.sh <target> <out>` from its own checkout, so the toolchain (`RUST_TOOLCHAIN` or `rust-toolchain.toml`), `--locked` dependencies, the path remapping and the Windows linker flags are exactly a release's. `BATONLY_UPDATE_CHANNEL` defaults to `stable`.
5. `scripts/release/compare-builds.py <work-dir>/out-first <work-dir>/out-second` compares them. It fails when:
   - the two `BUILDINFO.txt` files differ in any line but `cargo_target_dir` (target, commit, `SOURCE_DATE_EPOCH`, channel, rustc, cargo, Xcode and SDK, or Visual Studio, MSVC tools, linker and Windows SDK): then the builds didn't have the same inputs and the byte comparison would mean nothing;
   - a `BUILDINFO.txt` doesn't list exactly the three binaries (`.exe` on Windows), or a binary's SHA-256 isn't the one listed;
   - any binary differs. It then prints how many bytes differ and the differing ranges, and names a range that falls on a known header field (the PE `TimeDateStamp` or `CheckSum`), plus a hint for Mach-O and ELF files.

Exit status: 0 identical, 1 different, 2 bad input or usage, including both arguments naming the same directory (by path, symlink or inode). The checkouts and the target dir are removed at the end (`--keep` keeps them for inspection); the two outputs stay in `<work-dir>`.

`<work-dir>` must be new or empty and outside the repository. Nothing that was already there is deleted.

## Running it on Windows

The script runs under **Git Bash** (from Git for Windows), the same shell `build.sh` already needs on Windows and the one the release workflow uses there (`shell: bash`). Not PowerShell, not cmd, and not WSL, which builds Linux binaries.

Needs: Git for Windows, rustup with the pinned toolchain and the `x86_64-pc-windows-msvc` target, the Visual Studio Build Tools with the C++ tools and a Windows 10/11 SDK, and Python 3.9 or later on `PATH` as `python3` or `python` (the Microsoft Store stub doesn't count; the script checks). A checkout, `CARGO_HOME` and `RUSTUP_HOME` without spaces in their paths: `build.sh` refuses such a path on every OS, macOS and Linux included (new with #264; before, a path with a space was silently left unremapped, because `RUSTFLAGS` is split on spaces).

```sh
# In Git Bash, at the root of a clean checkout of the commit to check.
RUST_TOOLCHAIN=1.99.1 scripts/release/repro-check.sh x86_64-pc-windows-msvc C:/rc
echo "exit: $?"
```

Keep the work dir short (`C:/rc`): the checkouts plus Cargo's paths can pass Windows' 260-character limit in a deep folder. Two release builds take about twice a `build (windows-x86_64)` job.

**On the Windows CI machine only with the owner's OK, for the exact run and its timing.** Running a script there is a change on another machine under the global rules. A workflow dry run on its runner doesn't need that; that is the CI job below, which pipeline adds.

## What changed in build.sh for Windows

These address what the first Windows run is expected to hit. Until a run passes they are untested on Windows (the logic is tested on macOS and Linux with stand-in tools, `scripts/release/test_release_repro.py`).

| Problem | Fix in `build.sh` (under `MINGW*`/`MSYS*`/`CYGWIN*`) |
| --- | --- |
| Git Bash says `/d/a/batonly`, but rustc and MSVC see `D:\a\batonly`, so the Unix-style remap matched nothing | Each prefix (checkout, `CARGO_HOME`, `RUSTUP_HOME`) is also remapped in its `cygpath -w` (`D:\a\...`) and `cygpath -m` (`D:/a/...`) forms. Without `CARGO_HOME`, cargo's home is `%USERPROFILE%\.cargo` (also for a runner's service account), not Git Bash's `$HOME` |
| `link.exe` writes a link time into the PE header and a random PDB signature | `-C link-arg=/Brepro`: a hash of the output instead |
| The debug directory can hold the PDB's full path | `-C link-arg=/PDBALTPATH:%_PDB%`: the file name only. Today's release profile strips symbols, so rustc asks for no PDB; this guards a later profile change |
| C code (ring, SQLite) built by `cl.exe` gets timestamps in its objects | `/Brepro` first in `CFLAGS_x86_64_pc_windows_msvc` and `CFLAGS_aarch64_pc_windows_msvc`; flags you set are kept after it |
| A verifier needs the same MSVC as the release | `BUILDINFO.txt` gains `msvc_vs:` (vswhere's `installationVersion`), `msvc_tools:` (`VCToolsVersion`, or the install's default), `msvc_link:` (the linker's banner) and `windows_sdk:` (`WindowsSDKVersion`, or the newest installed SDK). Best effort, found the way rustc and the `cc` crate find them; a value that can't be read is `unknown` |

macOS and Linux builds are unchanged apart from the refusal of a path with a space: the same three remap flags as before and no MSVC flags (a test checks that), so their bytes don't move.

### If the first Windows run differs

Budget one investigation round. Run with `--keep`, then on the differing `.exe`:

- the ranges `compare-builds.py` prints, and whether one is named;
- `dumpbin /headers <exe>` on both: `time date stamp`, and the debug directory (`RSDS` entry and path); `dumpbin` is in the Visual Studio developer prompt;
- `strings` (Git Bash has it) on both, diffed, for an embedded path (`D:\a\...`, `C:\Users\...`) that a remap misses. Remaps are matched last-first in rustc, so a more specific prefix must come after a general one if they ever overlap;
- objects from `cc` builds: `lib.exe` archives can carry member timestamps; if those reach the output, `ARFLAGS_x86_64_pc_windows_msvc=/Brepro` is the next thing to try.

Record what you find in #264 and the Limits list in [releases.md](releases.md#reproducible-builds).

## The CI side

The release workflow's `rebuild` and `repro-check` jobs cover Linux x86_64 only. Extending them to Windows (a second Windows build from another checkout path, compared with `compare-builds.py`) is a workflow change, so it went to pipeline as a patch for its review (#264). Until it is applied, the Windows check exists only as the hand run above. When it is: in a dry run both Windows builds queue on the one self-hosted Windows runner, and in release mode the second hosted Windows build doubles that job's minutes (Windows bills twice).

## Tests

`python3 -I scripts/release/test_release_repro.py` (in CI with the other `test_release_*.py`):

- `compare-builds.py` on hand-made outputs: identical builds pass; a PE time stamp, an embedded path, a toolchain or input line that differs, a stale or missing hash, a missing binary, a wrong binary list each fail; CRLF and `*` binary markers are read; `cargo_target_dir` may differ;
- `repro-check.sh` end to end with a stand-in `build.sh` in a throwaway repository: two builds from two paths with one `SOURCE_DATE_EPOCH`, a target dir that is empty before each build (the stand-in refuses one that isn't), a path leak caught, uncommitted changes not built, a non-empty or in-repo work dir refused and left alone, checkouts cleaned up;
- `build.sh`'s Windows branch with stand-in `uname`, `cygpath`, `cargo`, `rustc` and `vswhere`: the Windows-form remaps, `/Brepro`, `/PDBALTPATH`, the CFLAGS, the MSVC lines, `unknown` when nothing is found, and a path with a space refused before anything is built; and the macOS/Linux flags unchanged.

What these can't show: that MSVC really produces identical bytes with these flags. Only a run on Windows shows that.
