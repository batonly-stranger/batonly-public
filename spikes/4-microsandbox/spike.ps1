# Phase 0 spike #4 on Windows: PowerShell port of spike.sh (same tests, same output format).
# Usage: .\spike.ps1 [boot|memory|density|mount|egress|secret|all]
# Needs: msb on PATH, Windows Hypervisor Platform enabled. Run as Administrator (symlink + HTTP listener tests).
param([string]$Test = "all")
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

$Here = $PSScriptRoot
$OS = "windows-" + $env:PROCESSOR_ARCHITECTURE.ToLower()
if ($env:RH_HOST_TAG) { $OS = "$OS-$env:RH_HOST_TAG" }
$Out = Join-Path $Here "results\$OS"
New-Item -ItemType Directory -Force $Out | Out-Null
$N = if ($env:N) { [int]$env:N } else { 20 }
$K = if ($env:K) { [int]$env:K } else { 10 }
$Img = if ($env:IMG) { $env:IMG } else { "alpine" }
$NetImg = if ($env:NETIMG) { $env:NETIMG } else { "curlimages/curl" }
$script:T = ""

# Run msb and return its combined output as one string, without PowerShell's NativeCommandError noise.
function M { $o = & msb @args 2>&1 | ForEach-Object { "$_" }; ($o -join "`n").Trim() }
function Ms([scriptblock]$b) { $sw = [Diagnostics.Stopwatch]::StartNew(); & $b | Out-Null; [int]$sw.ElapsedMilliseconds }
function Stats($xs) {
  $a = @($xs | Sort-Object); $n = $a.Count; if ($n -eq 0) { return "n=0" }
  $p50 = $a[[int][Math]::Floor(($n + 1) * 0.5) - 1]; $i95 = [Math]::Min($n, [int][Math]::Ceiling($n * 0.95)); $p95 = $a[$i95 - 1]
  $mean = ($a | Measure-Object -Average).Average
  "n=$n min=$($a[0]) p50=$p50 p95=$p95 max=$($a[$n-1]) mean=$([Math]::Round($mean)) ms"
}
function Log([string]$s) { Write-Host $s; Add-Content -Path (Join-Path $Out "$script:T.txt") -Value $s -Encoding utf8 }
function Cleanup { foreach ($n in $args) { M rm -f $n | Out-Null } }
function Header($t) {
  $script:T = $t; Set-Content -Path (Join-Path $Out "$t.txt") -Value $null
  $ver = M --version; $osName = (Get-CimInstance Win32_OperatingSystem).Caption
  Log "# $t  host=$OS ($osName)  msb=$ver  date=$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
  Preflight
}
function Preflight {
  $o = M run $Img --no-tty '--' echo ok
  if ($o -notmatch '(?m)^ok') { Log "ERROR: msb cannot run a sandbox here: $(($o -split "`n")[-1])"; exit 2 }
}
# Host memory of the msb machine process for sandbox $name: working set (comparable to RSS) and private commit.
function Mem($name) {
  $p = Get-CimInstance Win32_Process -Filter "Name='msb.exe'" | Where-Object { $_.CommandLine -match " machine --name $name " }
  $ws = 0; $pv = 0
  foreach ($x in $p) { $g = Get-Process -Id $x.ProcessId -ErrorAction SilentlyContinue; if ($g) { $ws += $g.WorkingSet64; $pv += $g.PrivateMemorySize64 } }
  [pscustomobject]@{ ws = [int]($ws / 1MB); priv = [int]($pv / 1MB) }
}

function Boot {
  Header boot
  M pull $Img -q | Out-Null; M pull python:3.12-slim -q | Out-Null
  foreach ($img in @($Img, "python:3.12-slim")) {
    $run = @(); $cre = @(); $exe = @(); $rm = @()
    for ($i = 1; $i -le $N; $i++) {
      $run += Ms { M run $img --no-tty '--' true }
      $name = "bt-$i"
      $cre += Ms { M create -q --name $name -m 512M -c 1 $img }
      1..3 | ForEach-Object { $exe += Ms { M exec $name '--' true } }
      $rm += Ms { Cleanup $name }
    }
    Log "[$img] run (create+boot+exec+teardown): $(Stats $run)"
    Log "[$img] create to ready:                  $(Stats $cre)"
    Log "[$img] exec in running sandbox:          $(Stats $exe)"
    Log "[$img] stop+remove:                      $(Stats $rm)"
  }
}

function Memory {
  Header memory
  foreach ($mem in @("512M", "2G")) {
    $n = "mem-$mem"; Cleanup $n
    M create -q --name $n -m $mem -c 2 $Img | Out-Null; Start-Sleep 3
    $m = Mem $n; $gm = ((M metrics $n) -split "`n")[1]
    Log "[$mem] idle: host WS=$($m.ws) MiB private=$($m.priv) MiB  guest: $gm"
    M exec $n '--' sh -c 'dd if=/dev/zero of=/dev/shm/fill bs=1M count=300 2>/dev/null' | Out-Null; Start-Sleep 2
    $m = Mem $n; Log "[$mem] after +300MiB in guest: host WS=$($m.ws) MiB private=$($m.priv) MiB"
    M exec $n '--' sh -c 'rm -f /dev/shm/fill; sync; echo 3 > /proc/sys/vm/drop_caches' | Out-Null; Start-Sleep 10
    $m = Mem $n; Log "[$mem] 10s after freeing:       host WS=$($m.ws) MiB private=$($m.priv) MiB  (does memory return to host?)"
    Cleanup $n
  }
}

function Density {
  Header density
  $names = 1..$K | ForEach-Object { "den-$_" }
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $procs = foreach ($n in $names) { Start-Process msb -ArgumentList "create -q --name $n -m 512M -c 1 $Img" -NoNewWindow -PassThru }
  $procs | Wait-Process
  Log "parallel create of $K sandboxes: $($sw.ElapsedMilliseconds) ms"; Start-Sleep 3
  $ws = 0; $pv = 0; foreach ($n in $names) { $m = Mem $n; $ws += $m.ws; $pv += $m.priv }
  Log "$K idle sandboxes (512M each): total host WS=$ws MiB (per sandbox $([int]($ws/$K))), private=$pv MiB (per sandbox $([int]($pv/$K)))"
  $ok = 0; foreach ($n in $names) { if ((M exec $n '--' echo up) -match 'up') { $ok++ } }
  Log "responsive: $ok/$K"
  Cleanup @names
}

function MountTest {
  Header mount
  $H = Join-Path $env:TEMP ("rhmnt-" + [guid]::NewGuid().ToString("N").Substring(0, 8)); New-Item -ItemType Directory $H | Out-Null
  "hello-from-host" | Set-Content "$H\in.txt" -Encoding ascii; $n = "mnt"
  Cleanup $n; M create -q --name $n -m 1G -c 2 -v "${H}:/work" $Img | Out-Null
  Log "read host file in guest:   $(M exec $n '--' cat /work/in.txt)"
  M exec $n '--' sh -c 'echo from-guest > /work/out.txt' | Out-Null
  Log "guest write seen on host:  $((Get-Content "$H\out.txt" -ErrorAction SilentlyContinue) -join ' ')  owner=$((Get-Acl "$H\out.txt" -ErrorAction SilentlyContinue).Owner)"
  Log "parent of mount visible?:  $((M exec $n '--' sh -c 'ls / | xargs'))"
  Log "host profile visible?:     $(M exec $n '--' sh -c 'ls /Users /mnt/c /c 2>&1 | head -3 | xargs')"
  New-Item -ItemType SymbolicLink -Path "$H\escape" -Target "C:\Windows\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue | Out-Null
  Log "host symlink to C:\...\etc\hosts read in guest: $(M exec $n '--' sh -c 'head -c 60 /work/escape 2>&1 | xargs')"
  M exec $n '--' sh -c 'ln -s /etc/shadow /work/g-link' | Out-Null
  $gl = Get-Item "$H\g-link" -Force -ErrorAction SilentlyContinue
  $glDesc = if ($gl) { "exists, attributes=$($gl.Attributes), link type=$($gl.LinkType), target=$($gl.Target)" } else { "not created" }
  Log "guest symlink on host -> $glDesc (risk if A's app follows links)"
  $w = Ms { M exec $n '--' sh -c 'dd if=/dev/zero of=/work/big bs=1M count=256 conv=fsync 2>/dev/null' }
  $r = Ms { M exec $n '--' sh -c 'cat /work/big > /dev/null' }
  Log "256 MiB write via mount: $w ms ($([int](256000/($w+1))) MiB/s), read: $r ms ($([int](256000/($r+1))) MiB/s)"
  $s = Ms { M exec $n '--' sh -c 'mkdir -p /work/many && cd /work/many && for i in $(seq 1 2000); do echo $i > f$i; done' }
  $g = Ms { M exec $n '--' sh -c 'mkdir -p /tmp/many && cd /tmp/many && for i in $(seq 1 2000); do echo $i > f$i; done' }
  Log "2000 small files: mount $s ms vs guest rootfs $g ms"
  $h = Ms { $f = [IO.File]::Create("$H\big2"); $buf = New-Object byte[] 1MB; 1..256 | ForEach-Object { $f.Write($buf, 0, $buf.Length) }; $f.Flush($true); $f.Close() }
  Log "host-native 256 MiB write for comparison: $h ms"
  Cleanup $n; Remove-Item -Recurse -Force $H -ErrorAction SilentlyContinue
}

$CA = "--cacert /etc/ssl/certs/ca-certificates.crt"
# "ALLOWED (code)" means the request reached a server and got any HTTP reply (even 301/404), i.e. the
# network policy let it through. It does not mean the server accepted the request.
function Probe($n, $label, $url, $extra = "") {
  $body = M exec $n '--' sh -c "curl -s $CA -m 6 $extra -w '\n%{http_code}' '$url'"
  $code = ($body -split "`n")[-1].Trim()
  if ($body -match 'network_policy_denied') { $r = "BLOCKED (policy 403)" }
  elseif ($code -match '^\d{3}$' -and $code -ne "000") { $r = "ALLOWED ($code)" } else { $r = "BLOCKED (no connection)" }
  Log "  ${label}: $r"
}

function Egress {
  Header egress
  M pull $NetImg -q | Out-Null
  $GW = (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).NextHop
  $HostIP = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' -and $_.InterfaceAlias -notmatch 'vEthernet|Loopback' } | Select-Object -First 1).IPAddress
  Log "host LAN gateway: $GW  host IP: $HostIP"
  New-NetFirewallRule -Name rh-spike-18765 -DisplayName "rehatch spike" -Protocol TCP -LocalPort 18765 -Action Allow -ErrorAction SilentlyContinue | Out-Null
  $job = Start-Job { $l = New-Object Net.HttpListener; $l.Prefixes.Add("http://+:18765/"); $l.Start()
    while ($true) { $c = $l.GetContext(); $b = [Text.Encoding]::ASCII.GetBytes("host-service"); $c.Response.OutputStream.Write($b, 0, $b.Length); $c.Response.Close() } }
  Start-Sleep 2
  $GHIP = ([Net.Dns]::GetHostAddresses("api.github.com") | Where-Object { $_.AddressFamily -eq "InterNetwork" } | Select-Object -First 1).IPAddressToString
  foreach ($profile in @("default", "strict-intercept", "strict-nodns", "relaxed")) {
    $n = "net-$profile"; Cleanup $n
    switch ($profile) {
      "default" { M create -q --name $n $NetImg | Out-Null }
      "strict-intercept" { M create -q --name $n --net-default-egress deny --net-rule "allow@dns" --net-rule "allow@api.github.com:tcp:443" --tls-intercept $NetImg | Out-Null }
      "strict-nodns" { M create -q --name $n --net-default-egress deny --net-rule "allow@api.github.com:tcp:443" --tls-intercept $NetImg | Out-Null }
      "relaxed" { M create -q --name $n --net-default-egress deny --net-rule "allow@dns" --net-rule "allow@api.github.com:tcp:443" --net-strict=false $NetImg | Out-Null }
    }
    Log "[$profile]"
    Probe $n "https://api.github.com" "https://api.github.com"
    Probe $n "https://example.com" "https://example.com"
    Probe $n "raw IP https://1.1.1.1" "https://1.1.1.1"
    Probe $n "cloud metadata 169.254.169.254" "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
    Probe $n "LAN gateway $GW" "http://$GW/"
    Probe $n "host LAN IP service ${HostIP}:18765" "http://${HostIP}:18765/"
    Probe $n "host loopback 127.0.0.1:18765 (guest's own lo)" "http://127.0.0.1:18765/"
    # forged SNI: connect to the allowed host's IP but ask for example.com (-k: a cert mismatch is not a policy block)
    if ($GHIP) { Probe $n "forged SNI example.com -> $GHIP (api.github.com's IP)" "https://example.com" "-k --resolve example.com:443:$GHIP" }
    $dns = M exec $n '--' sh -c "nslookup rehatch-exfil-test.example.org 2>&1 | grep -c -E '^Address|NXDOMAIN|server can'"
    Log "  DNS query for a made-up name gets any answer, even NXDOMAIN (does not prove it left the sandbox): $(if ([int]("0$dns".Trim() -replace '\D','') -gt 0) {'yes'} else {'no'})"
    foreach ($h in @("api.github.com", "example.com")) {
      $a = M exec $n '--' sh -c "nslookup $h 2>/dev/null | awk '/^Address/ && !/#53|:53`$/ {print `$NF; exit}'"
      Log "  DNS: $h resolves: $(if ($a -match '\d+\.\d+\.\d+\.\d+') { "yes ($a)" } else { 'no' })"
    }
    Cleanup $n
  }
  Stop-Job $job; Remove-Job $job -Force; Remove-NetFirewallRule -Name rh-spike-18765 -ErrorAction SilentlyContinue
}

function Secret {
  Header secret
  $env:RH_FAKE_KEY = "sk-rehatch-spike-" + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  $n = "sec"; Cleanup $n
  M create -q --name $n --tls-intercept --secret "RH_FAKE_KEY@httpbin.org" $NetImg | Out-Null
  Log "value visible inside guest env: $(M exec $n '--' sh -c 'echo $RH_FAKE_KEY')"
  $got = M exec $n '--' sh -c 'curl -s --cacert /etc/ssl/certs/ca-certificates.crt -m 10 https://httpbin.org/headers -H Authorization:\ Bearer\ $RH_FAKE_KEY'
  $m = [regex]::Match($got, 'Bearer [^"]*').Value
  if ($m -eq "Bearer $env:RH_FAKE_KEY") { Log "allowed host (httpbin.org) received real key: YES" } else { Log "allowed host received: $(if ($m) { $m } else { 'nothing: ' + ($got -replace '\s+', ' ').Substring(0, [Math]::Min(160, $got.Length)) })" }
  $other = M exec $n '--' sh -c 'curl -s --cacert /etc/ssl/certs/ca-certificates.crt -m 10 -o /dev/null -w %{http_code} https://postman-echo.com/headers -H Authorization:\ Bearer\ $RH_FAKE_KEY'
  Log "sending placeholder to a non-allowed host (postman-echo.com): http=$other"
  Cleanup $n
}

switch ($Test) {
  "boot" { Boot } "memory" { Memory } "density" { Density } "mount" { MountTest } "egress" { Egress } "secret" { Secret }
  "all" { Boot; Memory; Density; MountTest; Egress; Secret }
  default { "usage: .\spike.ps1 [boot|memory|density|mount|egress|secret|all]"; exit 1 }
}
