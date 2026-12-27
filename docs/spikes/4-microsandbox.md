# Spike #4: Microsandbox as the laptop sandbox backend

Date: 2026-11-12 · Microsandbox v0.7.14 · Issue: #4

## Verdict

| Platform | Verdict | Summary |
| --- | --- | --- |
| **macOS, Apple Silicon** | **Pass. Adopt it as the Mode 3 laptop backend.** | ~280 ms to a ready sandbox, ~115 MiB host memory per idle sandbox, working egress allowlists, and secret injection that keeps A's model key out of the VM |
| **Linux (KVM)** | **Functional pass; performance not measured on real hardware.** | Every feature works. Timings were taken in a nested VM, so they are pessimistic (1.4 s to ready) |
| **macOS, Intel** | **Not supported.** | The installer exits with "requires Apple Silicon (M1+)". Intel Macs fall back to a cloud sandbox (E2B) or to Modes 1 and 2 |
| **Windows x86_64** (tested on Windows Server 2025 in an Azure VM) | **Partial pass. Usable for Mode 3 without TLS interception.** | Sandboxes, mounts, memory limits and relaxed allowlists work. TLS interception fails for every model API tested (upstream #1983), so secret injection and strict allowlists can't be used. Use relaxed allowlists and keep A's key in our own proxy. ~2.4 s to ready (nested VM) |
| **Windows ARM** | **Not tested.** | Open #2023: boots slowly or not at all. Windows 10 is unsupported |

**Decision for the CubeSandbox-in-VM fallback (#7):** not needed on Mac, Linux or Windows x86_64. Microsandbox runs on Windows, and its one Windows gap (TLS interception) is covered by our own key proxy, which Mode 2 plans anyway (#17). #7 is closed as not needed; reopen it if Windows ARM becomes a requirement while upstream #2023 is still open. Re-test Windows interception once upstream #1983 is fixed.

## What was tested

- **Script:** [`spikes/4-microsandbox/spike.sh`](../../spikes/4-microsandbox/spike.sh) (`./spike.sh all`).
- **Raw results:** [`spikes/4-microsandbox/results/`](../../spikes/4-microsandbox/results/).
- **Mac host:** MacBook Pro M3 Max, 128 GB RAM, macOS 27.0.1.
- **Linux host:** Ubuntu 24.04 aarch64 in a Lima VM (Apple Virtualization framework with nested virtualization, 4 vCPU, 8 GB) on the same Mac. KVM was available inside the VM.
- **Windows host:** Windows Server 2025 Datacenter x86_64 on an Azure Standard_D4s_v4 VM (4 vCPU, 16 GB) with Hyper-V and Windows Hypervisor Platform enabled, so sandboxes ran nested. It uses the same hypervisor platform as Windows 11, but it isn't the consumer OS, so a short check on a real Windows 11 PC is still needed before release. The tests were run with [`spike.ps1`](../../spikes/4-microsandbox/spike.ps1), a PowerShell port of `spike.sh`.

## Results

### Boot and exec latency (image already pulled; n = 20 on macOS and Windows, n = 10 on Linux)

| Measure | macOS M3 Max | Linux, nested VM | Windows, nested Azure VM |
| --- | --- | --- | --- |
| `msb run` end to end (create, boot, exec, teardown), alpine | p50 387 ms / p95 398 ms | p50 1,661 ms / p95 1,721 ms | p50 2,677 ms / p95 3,467 ms |
| Create until ready (alpine / python:3.12-slim) | p50 279 / 277 ms | p50 1,444 / 1,404 ms | p50 2,394 / 2,361 ms |
| `exec` in a running sandbox | p50 53 ms / p95 57 ms | p50 50 ms / p95 130 ms | p50 85 ms / p95 111 ms |
| Stop and remove | p50 82 ms | p50 34 ms (alpine) / 75 ms (python) | p50 86 ms |
| 10 sandboxes created in parallel | 780 ms total | ~55 s total | 9.7 s total |

Image size barely matters (alpine ≈ python-slim). Both the Linux and Windows numbers come from nested VMs, so they're pessimistic; real hardware should be faster. The Linux figures come from the committed btrfs re-run (`results/linux-aarch64-nested/boot.txt`). *Manual observation, not in `results/`:* an earlier ext4 run gave the same numbers within ~5%, so the copy-on-write (reflink) store doesn't explain the slowdown; nested virtualization does. Clock adjustments inside the VM produced some negative minimums; use p50 and p95.

### Memory

| Measure | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Idle sandbox, 512 MiB limit: host RSS / working set | 118 MiB | 104 MiB | 116 MiB |
| Idle sandbox, 2 GiB limit: host RSS / working set | 153 MiB | 137 MiB | 150 MiB |
| 10 idle sandboxes (512 MiB each) | 1,151 MiB total, ~115 MiB each | 1,005 MiB total, ~100 MiB each | 1,159 MiB total, ~116 MiB each |
| Guest allocates, then frees, 300 MiB | **Host keeps it** (362 MiB stays at 362) | **Host gets it back** (346 → 110 MiB within 10 s) | **Host gets it back** (359 → 123 MiB) |
| Committed memory (Windows "private bytes") | — | — | **The full limit, from boot** (544 MiB for a 512 MiB sandbox; 5.4 GB for ten) |

On Windows, each sandbox reserves its whole memory limit from Windows' commit budget (RAM plus page file) at boot, even though it uses far less. Ten 512 MiB sandboxes reserve 5.4 GB. A laptop with a small page file can refuse new sandboxes long before RAM is actually used, so memory limits on Windows should stay tight.

On macOS, memory a sandbox touched isn't returned until it restarts. *Manual observation:* `msb modify --memory` takes effect only with `--restart`. **Design consequence:** the SandboxProvider sizes each sandbox per task, kills it at task end, and restarts long tasks that ballooned.

### Mounting A's task folder

| Check | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Read and write through `-v host:/work` | Works; files written by the guest are owned by A's user | Works | Works with a plain `C:\path:/work`; guest files are owned by `Administrators` |
| Rest of the host visible? | No, only the mount point | No | No |
| Host symlink inside the share pointing outside it | Resolves **inside the guest**; no escape | Same | Not followed ("symbolic link loop"); no escape |
| Guest creates a symlink to `/etc/shadow` | **Appears on the host as an absolute symlink** | Not created | Appears as a regular file, not a Windows link |
| 256 MiB write / read through the mount | ~1.9 / 1.8 GB/s | 47 / 585 MiB/s (nested) | 35 / 277 MiB/s (nested) |
| 2,000 small files: mount vs guest disk | 927 ms vs 67 ms (**14× slower**) | 4.2 s vs 0.44 s (10×) | 43.9 s vs 0.57 s (**76× slower**) |
| Host path through a symlink (e.g. macOS `/var` → `/private/var`) | **Refused** unless resolved first (*manual observation*: the first script run failed this way; `spike.sh` now resolves the path) | — | — |

**Design consequences:**

1. Keep the agent's working tree on the guest's own disk. Copy artifacts out at the end through the mount or `msb cp`, rather than working inside a shared folder (small files are 10–14× slower, and 76× slower on Windows).
2. A's app must never follow symlinks when it collects artifacts. Copy with no-follow, or reject links that point outside the folder.
3. Always pass resolved real paths (`realpath`) for mounts.

### Network egress

Four profiles were tested with `spike.sh egress`. Results were identical on macOS and Linux. The default, strict and relaxed results were also identical on Windows, except that there the strict profile works only for hosts that don't trigger the TLS interception bug (see below). The Windows check used Azure's real metadata service and the VM's subnet gateway.

| Target | Default | Strict (deny + `allow@dns` + host rule + `--tls-intercept`) | **Strict, no DNS rule** (deny + host rule + `--tls-intercept`) | Relaxed (deny + `allow@dns` + host rule + `--net-strict=false`) |
| --- | --- | --- | --- | --- |
| Allowed host `api.github.com` | allowed | **allowed** | **allowed** | **allowed** |
| Other site `example.com` | allowed | blocked | blocked | blocked |
| Raw IP `1.1.1.1` | allowed | blocked | blocked | blocked |
| Forged SNI: `example.com` sent to api.github.com's IP | reaches the server (HTTP 400) | blocked (policy) | blocked (policy) | blocked |
| Cloud metadata `169.254.169.254` | **blocked** | blocked | blocked | blocked |
| Home router / LAN | **blocked** | blocked | blocked | blocked |
| Service on the host's LAN IP | blocked | blocked | blocked | blocked |
| `api.github.com` resolves | yes | yes | **yes** | yes |
| `example.com` resolves | yes | yes | **no** | yes |

"Allowed" means the request reached a server and got any HTTP reply (for example 301 from `1.1.1.1`), not that the server accepted it. The forged-SNI probe uses `curl -k`, so a certificate mismatch can't be mistaken for a policy block. On Windows, the no-DNS-rule profile and forged SNI weren't run by the script, because they were added after the Windows VM was deleted. The no-DNS-rule resolution behaviour was checked by hand there and matched (`results/windows-amd64-server2025-azure/tls-intercept.txt`). `spike.ps1` now includes both checks.

Findings and gotchas:

- **Private networks are denied by default.** Blocked requests get an HTTP 403 with `{"code":"network_policy_denied"}`.
- **A hostname allow rule in strict mode (the default) fails at the TLS handshake unless `--tls-intercept` is on.** With interception on, the client must trust the system CA store, where Microsandbox installs its CA. Images that ship their own CA bundle (e.g. `curlimages/curl`) fail until you point them at `/etc/ssl/certs/ca-certificates.crt`.
- **`--net-strict=false` also works.** It matches hosts by DNS-resolved IP, and a forged SNI to the allowed IP was still blocked (scripted: the forged-SNI row).
- **Surprise** (*manual observation, not in `results/`*): `--net-rule allow@host` *without* `--net-default-egress deny` left everything else open, so always set the default explicitly.
- **Closing the DNS-tunnel channel:** dropping `allow@dns` still lets allowed hosts resolve, while other names stop resolving (scripted: the strict, no-DNS-rule column). The recommended profile omits it. Caveat: a made-up name still gets an NXDOMAIN answer from Microsandbox's resolver. The guest can't tell whether that query was forwarded upstream, so confirming that the tunnel is fully closed needs a DNS server we control.

**Recommended profile for Mode 3:** `--net-default-egress deny --net-rule allow@<host>:tcp:443 … --tls-intercept`, with no `allow@dns`, plus the system CA bundle in images. **On Windows**, use `--net-strict=false` in place of `--tls-intercept` until upstream #1983 is fixed. It blocked everything outside the allowlist, and model APIs stayed reachable.

### Secret injection (affects Mode 2)

Command: `--secret RH_FAKE_KEY@httpbin.org --tls-intercept`. With httpbin.org, results were identical on macOS, Linux and Windows.

- Inside the guest, the variable holds only a placeholder (`$MSB_RH_FAKE_KEY`).
- A request to the allowed host carried the **real** key (verified via httpbin's echo).
- The same placeholder sent to another host was **blocked** (403).

#### Windows: TLS interception fails for model APIs (upstream #1983)

The httpbin.org pass turned out to be misleading. With a secret bound, or a strict allow rule plus `--tls-intercept`, HTTPS on Windows failed with `unexpected eof while reading` for example.com, openrouter.ai, api.anthropic.com and api.openai.com. It worked only for httpbin.org and api.github.com. Forcing HTTP/1.1, TLS 1.2 or `Connection: close` didn't help. The issue's own image (`docker/sandbox-templates:opencode-docker`) failed the same way. The same checks on macOS reached every host. Raw output: [`results/windows-amd64-server2025-azure/tls-intercept.txt`](../../spikes/4-microsandbox/results/windows-amd64-server2025-azure/tls-intercept.txt).

So on Windows, Microsandbox's secret injection can't protect A's model key today. Mode 3 on Windows needs our own key proxy, the same one Mode 2 plans (#17).

**Design consequence:** when B's agent's tools run in A's sandbox, A's capped model key never needs to enter the VM or reach B (on macOS and Linux; Windows needs our proxy for now). This is stronger than our planned proxy, because a compromised agent can't read the key, only use it against the allowed model endpoint. It's worth evaluating for Mode 2 (#17) as well.

#### Windows 11 on a real PC (#20, 2026-11-18)

Checked on a Windows PC (Windows 11 Home, AMD Ryzen Z1 Extreme, 16 GB, Windows Hypervisor Platform, not nested) with msb 0.7.15 and the provider's relaxed profile (`--net-default-egress deny --net-rule allow@<host>:tcp:443 --net-strict=false`):

| Measure | Result |
| --- | --- |
| `msb create` alpine, image already pulled (n = 5) | 0.83–0.90 s |
| `msb create` in a fresh home (includes the pull) | 15.6 s |
| `msb exec … true` warm (n = 10) | 60–76 ms |
| Provider `create` (create plus guest user setup) | 0.95 s |
| `batonly-sandbox` live tests (lifecycle, egress, files, pause, stop, copy-out, SSH, timeout) | 4/4 pass, 20–26 s |

Egress with the relaxed profile:
- The allowed hosts (example.com, openrouter.ai) answered on 443.
- Other names (github.com) got NXDOMAIN, also from 1.1.1.1 and 8.8.8.8 named explicitly, so DNS is answered by msb, not passed through.
- Plain HTTP to an allowed host, the cloud-metadata address and the LAN gateway got a 403 from msb's proxy; 1.1.1.1:443 by IP was refused.

Also found:
- `msb create` starts the VM's process outside the caller's Windows job object. Run inside a job that forbids breakaway, it fails with only "Access is denied (os error 5)". `cargo test` runs tests in such a job, so the live tests are run from the built test binary on Windows; A's app must not be launched in such a job.
- `msb copy` accepts absolute Windows host paths (`C:\…`, `C:/…`, `\\?\C:\…`); a relative path with a `:` is refused as ambiguous (checked on macOS), so the provider always passes an absolute one.
- Windows's OpenSSH client (9.5p2) never exits when its stdout is a pipe and the session comes through `ProxyCommand=msb ssh serve …`; with files it works. Only the test's SSH client is affected (B isn't on Windows in Phase 2).
- `%LOCALAPPDATA%` and `%TEMP%` inherit an ACL of SYSTEM, Administrators and the user only, so A's msb home there isn't open to other users.

Not measured yet: the commit-memory limit and the small-file mount speed.

### Installation and operations notes

- macOS: `brew install superradcompany/tap/microsandbox`. `msb doctor` passed on the first try.
- Linux: the official installer verifies SHA-256 checksums. On Ubuntu (umask 002), it leaves `~/.microsandbox` group-writable. msb then refuses every operation with "catalog ancestor … permits path substitution" until you run `chmod 700 ~/.microsandbox`. **Our installer must set that permission.**
- Windows: unzip `microsandbox-windows-x86_64.zip` (SHA-256 matches the release digest), put `msb.exe` and `libkrunfw.dll` on `PATH`, and enable Windows Hypervisor Platform (`Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform`). On a VM, Hyper-V must also be enabled and the VM size must support nested virtualization. `msb doctor` passed after one reboot.
- Release assets exist for darwin-aarch64, linux-{x86_64,aarch64} and windows-{x86_64,aarch64}. There is no darwin-x86_64 build.
- The project is beta: 52 open upstream issues at test time, and frequent Windows fixes over the last 3 months.

## Follow-ups

- [ ] Measure Linux performance on bare-metal x86_64 with KVM (or a cloud VM with nested virtualization), to check the nested-VM numbers.
- [x] Test Windows x86_64: done on Windows Server 2025 in Azure (see above).
- [ ] Before release, check on a real Windows 11 PC (x86_64, not nested): boot time (done, above), the commit-memory limit and the small-file mount speed.
- [ ] Re-test Windows TLS interception and secrets once upstream #1983 is fixed, and Windows ARM once #2023 is fixed. Consider adding our host list to #1983.
- [x] Close #7 as not needed.
- [ ] Decide the Intel Mac story: cloud sandbox (E2B) for Mode 3, or Modes 1 and 2 only.
- [ ] Feed the recommended network profile, secret injection, no-follow artifact copying and per-task sizing into #20 (SandboxProvider) and #17 (Mode 2), including the Windows profile (relaxed allowlist plus our key proxy) and tight memory limits.
