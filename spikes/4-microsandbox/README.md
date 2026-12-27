# Spike #4: Microsandbox

Benchmark and behaviour checks for Microsandbox as the laptop `SandboxProvider` backend. The findings are in [docs/spikes/4-microsandbox.md](../../docs/spikes/4-microsandbox.md).

```sh
# needs: msb, curl, perl, python3 (for a test HTTP server)
./spike.sh all          # or: boot | memory | density | mount | egress | secret
N=10 ./spike.sh boot    # iterations (default 20)
K=10 ./spike.sh density # number of parallel sandboxes (default 10)
```

On Windows, run the PowerShell port as Administrator: `powershell -ExecutionPolicy Bypass -File .\spike.ps1 all` (same tests, and `N`, `K`, `IMG` come from environment variables; set `RH_HOST_TAG` to label the results folder).

Results land in `results/<os>-<arch>/`. The script runs a preflight check and stops if a sandbox can't start, so it never records timings from failed runs.

- `results/darwin-arm64`: MacBook Pro M3 Max, macOS 27.0.1.
- `results/linux-aarch64-nested`: Ubuntu 24.04 in a Lima VM on that Mac. `boot` and `density` were re-run with `MSB_HOME` on btrfs (with reflink); the ext4 numbers were the same.
- `results/windows-amd64-server2025-azure`: Windows Server 2025 on an Azure Standard_D4s_v4 VM, with sandboxes running nested. `tls-intercept.txt` holds the upstream #1983 checks, with macOS numbers for comparison.
