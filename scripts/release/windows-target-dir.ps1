# A kept cargo target folder for a self-hosted Windows dry run of release.yml
# (`build (windows-x86_64)` and `desktop (windows-x86_64)`). docs/dev/ci-runners.md,
# "Release target folders (Windows)", says why and what is safe.
#
#   windows-target-dir.ps1 acquire   check or make the folder private, take the lock
#   windows-target-dir.ps1 release   give the lock back
#
# Everything comes from the environment, set by the workflow step, never from
# the command line or the checkout:
#   BATONLY_TARGET_DIR   the folder: <drive>:/ci-target/<name> (this is checked)
#   BATONLY_LOCK_OWNER   what the lock records: run, attempt and leg
#   RUNNER_NAME          the runner (recorded; also checked to be plain text)
#   BATONLY_MIN_FREE_GIB when the drive has less free than this, the folder's
#                        content is removed first (default 30)
#
# The folder is not emptied between runs: that is the point. It must be private
# to the account that runs the job, and the script refuses it otherwise.
# Windows PowerShell 5.1 and pwsh 7 both run it.
param([Parameter(Mandatory = $true)][ValidateSet('acquire', 'release')][string]$Action)

$ErrorActionPreference = 'Stop'

function Fail([string]$Text) {
  $Text = $Text -replace '[^\x20-\x7E]', '?'
  Write-Host "::error title=release target folder::$Text"
  exit 1
}

$dir = "$env:BATONLY_TARGET_DIR"
# One folder under a base named ci-target, on a drive letter: no `..`, no
# spaces, no UNC path, nothing the job could steer elsewhere.
if (-not ($dir -match '\A([A-Za-z]):[/\\]ci-target[/\\]([A-Za-z0-9][A-Za-z0-9._-]{0,80})\z')) {
  Fail "BATONLY_TARGET_DIR must be <drive>:/ci-target/<name>, not '$dir'"
}
$base = "$($Matches[1]):\ci-target"
$leaf = Join-Path $base $Matches[2]
$lock = Join-Path $base 'release.lock'
$owner = "$env:BATONLY_LOCK_OWNER"
if ($owner -notmatch '\A[A-Za-z0-9._-]{1,120}\z') { Fail 'BATONLY_LOCK_OWNER is empty or not plain text' }
$runner = ("$env:RUNNER_NAME" -replace '[^A-Za-z0-9._-]', '_')
$staleMinutes = 90
$waitMinutes = 30

$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$creator = New-Object System.Security.Principal.SecurityIdentifier('S-1-3-0')
# Who may hold more than read access: this account, SYSTEM and the
# administrators (who can do anything on the machine anyway).
$trusted = @($me.Value, $system.Value, $admins.Value, $creator.Value)
$writeBits = [System.Security.AccessControl.FileSystemRights]::WriteData -bor
  [System.Security.AccessControl.FileSystemRights]::AppendData -bor
  [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
  [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
  [System.Security.AccessControl.FileSystemRights]::Delete -bor
  [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
  [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
  [System.Security.AccessControl.FileSystemRights]::TakeOwnership

# '' when the folder is private to this account, else why not.
function Why-NotPrivate([string]$Path) {
  $item = Get-Item -LiteralPath $Path -Force
  if (-not $item.PSIsContainer) { return 'it is not a folder' }
  if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { return 'it is a link or junction' }
  $acl = Get-Acl -LiteralPath $Path
  $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if ($trusted -notcontains $ownerSid -or $ownerSid -eq $creator.Value) { return "its owner is $ownerSid" }
  foreach ($ace in $acl.Access) {
    if ($ace.AccessControlType -ne 'Allow') { continue }
    try { $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { return "an entry of its ACL cannot be read ($($ace.IdentityReference))" }
    if ($trusted -contains $sid) { continue }
    if (($ace.FileSystemRights -band $writeBits) -ne 0) { return "$($ace.IdentityReference) may write to it ($($ace.FileSystemRights))" }
  }
  return ''
}

# Make <Path> if it is not there, with an ACL that holds only this account,
# SYSTEM and the administrators, then check it. An existing folder is never
# changed: it is checked, and refused when not private (it may be someone
# else's, and changing its ACL would not make what is inside it ours).
function Ensure-Private([string]$Path) {
  $fresh = $false
  if (-not (Test-Path -LiteralPath $Path)) {
    New-Item -ItemType Directory -Path $Path | Out-Null
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($me, $system, $admins)) {
      $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
    $fresh = $true
  }
  $why = Why-NotPrivate $Path
  if ($why -ne '') { Fail "$Path is not private to this account: $why. Nothing is built there. If it is ours, an administrator removes it and the next run makes it again" }
  # The account itself must be able to write there (an ACL can be clean and still leave it out).
  $probe = Join-Path $Path ('.probe-' + [guid]::NewGuid().ToString('N'))
  try { [System.IO.File]::WriteAllText($probe, 'x'); [System.IO.File]::Delete($probe) } catch { Fail "this account cannot write to $Path" }
  # A folder made a moment ago holds nothing: whatever is in it was put there
  # in the short time before its ACL was set.
  if ($fresh -and @(Get-ChildItem -LiteralPath $Path -Force).Count -gt 0) { Fail "$Path was filled while it was made: not used" }
}

function Read-Lock {
  try {
    if (([System.IO.FileInfo]$lock).Length -gt 4096) { return 'too-long' }
    return [System.IO.File]::ReadAllText($lock)
  } catch { return $null }
}

$mine = "owner=$owner`nrunner=$runner`n"

if ($Action -eq 'release') {
  if (-not (Test-Path -LiteralPath $lock)) { Write-Host 'no lock to give back'; return }
  $text = Read-Lock
  if ($text -and $text.StartsWith($mine, [System.StringComparison]::Ordinal)) {
    [System.IO.File]::Delete($lock)
    Write-Host "lock given back: $lock"
  } else {
    Write-Host 'the lock is not this job''s: left as it is'
  }
  return
}

# --- acquire ---
Ensure-Private $base
Ensure-Private $leaf

$start = (Get-Date).ToUniversalTime()
$deadline = $start.AddMinutes($waitMinutes)
$nextLog = $start
$acquired = $false
while (-not $acquired) {
  $text = "$($mine)utc=$((Get-Date).ToUniversalTime().ToString('o'))`n"
  $stream = $null
  try {
    # CreateNew: of two jobs starting together, exactly one gets the file.
    $stream = [System.IO.File]::Open($lock, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
  } catch { $stream = $null }
  if ($stream) {
    try {
      $bytes = [System.Text.Encoding]::ASCII.GetBytes($text)
      $stream.Write($bytes, 0, $bytes.Length)
    } finally { $stream.Dispose() }
    # Of two jobs that replaced a stale lock at once, one sees the other's
    # text here and waits on.
    Start-Sleep -Seconds 2
    if ((Read-Lock) -ceq $text) { $acquired = $true; break }
    Write-Host 'the lock was taken by another job right after this one took it'
  } else {
    $old = Read-Lock
    $now = (Get-Date).ToUniversalTime()
    if ($old -and $old.StartsWith($mine, [System.StringComparison]::Ordinal)) {
      # This very job's lock (a step run again): it is ours.
      $acquired = $true; break
    }
    $fileTime = $null
    try { $fileTime = [System.IO.File]::GetLastWriteTimeUtc($lock) } catch { $fileTime = $null }
    $isStale = $false
    if ($fileTime -and ($now - $fileTime).TotalMinutes -ge $staleMinutes) { $isStale = $true }
    # A lock made but never written (the job was killed between the two) holds no owner.
    if ($fileTime -and $null -ne $old -and $old.Length -eq 0 -and ($now - $fileTime).TotalMinutes -ge 2) { $isStale = $true }
    if ($isStale) {
      # A job killed past its clean-up leaves one. Replaced only while it
      # still holds the text that was read.
      Write-Host "stale lock ($staleMinutes minutes or older): replacing it"
      try { if ((Read-Lock) -ceq $old) { [System.IO.File]::Delete($lock) } } catch { }
    } elseif ($now -ge $deadline) {
      Fail "another job on this machine held the release target lock for the whole $waitMinutes minute wait (one at a time; lock file $lock). This job stops no process"
    } elseif ($now -ge $nextLog) {
      $firstLine = 'unreadable'
      if ($old -and (($old -split "`n")[0] -match '\Aowner=[A-Za-z0-9._-]{1,120}\z')) { $firstLine = ($old -split "`n")[0] }
      Write-Host "waiting for the lock ($firstLine), $([int]($now - $start).TotalSeconds) s of $($waitMinutes * 60) s"
      $nextLog = $now.AddSeconds(30)
    }
  }
  if ((Get-Date).ToUniversalTime() -ge $deadline) { Fail "the lock $lock could not be taken within $waitMinutes minutes" }
  Start-Sleep -Seconds 5
}
Write-Host "lock taken: $lock"

# Under the lock: a full drive would fail this build and every one after it, so
# when little is free the kept folder goes (one cold build follows).
$minFree = 30
if ("$env:BATONLY_MIN_FREE_GIB" -match '\A[0-9]{1,4}\z') { $minFree = [int]$env:BATONLY_MIN_FREE_GIB }
$drive = New-Object System.IO.DriveInfo($base.Substring(0, 1))
$freeGib = [math]::Floor($drive.AvailableFreeSpace / 1GB)
Write-Host "free on $($drive.Name): $freeGib GiB (the kept folder is emptied below $minFree GiB)"
if ($freeGib -lt $minFree) {
  Write-Host "emptying $leaf"
  foreach ($child in @(Get-ChildItem -LiteralPath $leaf -Force)) {
    # A link is removed as a link, never entered.
    if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { $child.Delete() } else { Remove-Item -LiteralPath $child.FullName -Recurse -Force -ErrorAction Continue }
  }
}
# No `exit` here: the caller (`&` in the workflow step) goes on to its next line.
# Only Fail exits, with 1, which ends the step red.
