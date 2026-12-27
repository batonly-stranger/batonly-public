//! The backend's own SSH server on A's host (docs/protocol/mode3.md § 4.1, as
//! amended): Microsandbox serves one SSH transport per sandbox over stdin
//! and stdout (`msb ssh serve <sandbox> --stdio`). A's tunnel end runs one
//! such process per connection and pipes the stream into it.
//!
//! What lives here: the sandbox's host key (for `tunnel.offer`), the
//! authorised-keys file A writes itself (live attempts only), and the
//! command for one server process. Facts relied on, checked on msb 0.7.14:
//! the host key is per sandbox (`sandboxes/<name>/ssh/host_ed25519`), the
//! authorised-keys file is per home (`ssh/authorized_keys`) and read on every
//! connection, and the server refuses `-L`, `-W`, `-R` (TCP and Unix
//! sockets), agent and X11 forwarding and subsystems other than `sftp`.
//! `tests/msb_live.rs` checks those refusals, and the provider runs only
//! the msb versions they passed on ([`crate::msb::TESTED_MSB_VERSIONS`]).

use std::fmt::Write as _;
use std::io::Write;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use batonly_core::mode3::Ed25519PublicKey;

use crate::SandboxError;
use crate::SandboxName;
use crate::msb::MsbHome;

/// The most bytes of a host key file read.
const MAX_KEY_FILE: u64 = 16 * 1024;

/// The sandbox's SSH host public key, taken from the public part of
/// Microsandbox's host key file. Only the unencrypted header is parsed; the
/// private key is never decoded.
///
/// # Errors
///
/// I/O errors reading the file; [`SandboxError::Protocol`] if it isn't an
/// unencrypted `openssh-key-v1` file holding one Ed25519 key.
pub fn host_key(home: &MsbHome, name: &SandboxName) -> Result<Ed25519PublicKey, SandboxError> {
    let path = home
        .path()
        .join("sandboxes")
        .join(name.as_str())
        .join("ssh")
        .join("host_ed25519");
    let meta = std::fs::symlink_metadata(&path)?;
    if !meta.file_type().is_file() {
        return Err(protocol("host key is not a regular file"));
    }
    // Read through one handle with a limit, so a file that grows after the
    // check can't make A read more.
    let mut text = String::new();
    std::io::Read::read_to_string(
        &mut std::io::Read::take(std::fs::File::open(&path)?, MAX_KEY_FILE + 1),
        &mut text,
    )?;
    if text.len() as u64 > MAX_KEY_FILE {
        return Err(protocol("host key file is too large"));
    }
    parse_openssh_public(&text)
}

/// Like [`host_key`], but first makes Microsandbox create the key if the
/// sandbox has none yet: it creates it on the first `ssh serve`, so A runs
/// one with nothing on stdin, which creates the key and exits (checked on
/// msb 0.7.14, whose server is russh 0.65).
///
/// **Order:** `msb ssh serve` exits before creating the key when the
/// authorised-keys file is missing or empty, so call it after
/// [`write_authorized_keys`] has added this attempt's key, and before
/// sending the offer.
///
/// # Errors
///
/// As [`host_key`]; [`SandboxError::Backend`] with the server's message if
/// it left no key (e.g. no authorised keys); [`SandboxError::Timeout`] if
/// it doesn't exit.
pub async fn ensure_host_key(
    msb: &Path,
    home: &MsbHome,
    name: &SandboxName,
) -> Result<Ed25519PublicKey, SandboxError> {
    match host_key(home, name) {
        Err(SandboxError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
        other => return other,
    }
    let mut cmd = serve_command(msb, home, name);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    let child = cmd.spawn()?;
    // Its exit code is irrelevant (it fails on the empty transport); only
    // the key file it leaves behind matters.
    let out = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .map_err(|_| SandboxError::Timeout { op: "ssh" })??;
    match host_key(home, name) {
        Err(SandboxError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            let msg = String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(2048)]);
            Err(SandboxError::Backend {
                op: "ssh",
                detail: format!("no host key after ssh serve: {}", msg.trim()),
            })
        }
        other => other,
    }
}

/// Extracts the Ed25519 public key from an OpenSSH private key file
/// (`PROTOCOL.key`: magic, cipher, kdf, kdf options, key count, then the
/// public key blobs before the private section).
fn parse_openssh_public(pem: &str) -> Result<Ed25519PublicKey, SandboxError> {
    let body: String = pem
        .lines()
        .skip_while(|l| l.trim() != "-----BEGIN OPENSSH PRIVATE KEY-----")
        .skip(1)
        .take_while(|l| l.trim() != "-----END OPENSSH PRIVATE KEY-----")
        .collect();
    let raw = STANDARD
        .decode(body.trim())
        .map_err(|_| protocol("host key is not base64"))?;
    let mut r = Reader(&raw);
    if r.take(15)? != b"openssh-key-v1\0" {
        return Err(protocol("host key has the wrong magic"));
    }
    if r.string()? != b"none" || r.string()? != b"none" {
        return Err(protocol("host key file is encrypted"));
    }
    r.string()?; // kdf options (empty)
    if r.u32()? != 1 {
        return Err(protocol("host key file must hold one key"));
    }
    let mut blob = Reader(r.string()?);
    if blob.string()? != b"ssh-ed25519" {
        return Err(protocol("host key is not Ed25519"));
    }
    let key: [u8; 32] = blob
        .string()?
        .try_into()
        .map_err(|_| protocol("Ed25519 key is not 32 bytes"))?;
    Ed25519PublicKey::from_bytes(key).map_err(|e| protocol_owned(&e.to_string()))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SandboxError> {
        if self.0.len() < n {
            return Err(protocol("host key file is truncated"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32, SandboxError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    fn string(&mut self) -> Result<&'a [u8], SandboxError> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

/// One authorised client key: B's per-attempt public key and the attempt it
/// belongs to (the comment in the file, `[a-z0-9-]` only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedKey {
    /// The key.
    pub key: Ed25519PublicKey,
    /// A label for the attempt, e.g. its tunnel ID.
    pub label: String,
}

/// Rewrites the home's authorised-keys file to hold exactly `keys` (spec
/// § 4.1). Last writer wins, so A serialises all calls (one owner task) and
/// always passes the full set of live attempts: written to a temporary file with mode 0600 and renamed over the
/// old one, so a connection never sees a half-written file. Called when an
/// offer is sent, when an attempt ends, and at startup from the live
/// attempts.
///
/// # Errors
///
/// [`SandboxError::Invalid`] for a label outside `[a-z0-9-]{1,64}`; I/O
/// errors otherwise.
pub fn write_authorized_keys(home: &MsbHome, keys: &[AuthorizedKey]) -> Result<(), SandboxError> {
    // As the instance of its own, so it never drops another's keys.
    write_part(home, DEFAULT_INSTANCE, keys)
}

/// Why the authorised keys under the sandbox home `home` couldn't be
/// written now, or `None` when they could or nothing is there yet. Leaves
/// nothing behind: each probe file removes itself.
#[must_use]
pub fn keys_write_problem(home: &Path) -> Option<String> {
    let ssh = home.join("ssh");
    for dir in [ssh.clone(), ssh.join("keys.d")] {
        let problem = match std::fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => Some(e.to_string()),
            Ok(m) if !m.is_dir() => Some("not a directory".to_owned()),
            Ok(_) => tempfile::Builder::new()
                .prefix(".doctor.")
                .tempfile_in(&dir)
                .and_then(|mut f| f.write_all(b"x"))
                .err()
                .map(|e| e.to_string()),
        };
        if let Some(p) = problem {
            return Some(format!("{}: {p}", dir.display()));
        }
    }
    None
}

/// The instance of a provider started without an instance id (and of
/// [`write_authorized_keys`]). No registered instance may use it.
pub const DEFAULT_INSTANCE: &str = "default";

/// Drops `instance`'s keys from the home's authorised keys (an instance
/// that isn't running serves no connection; it writes its keys again when
/// it starts).
///
/// # Errors
///
/// As [`write_authorized_keys_for`].
pub fn forget_instance_keys(home: &MsbHome, instance: &str) -> Result<(), SandboxError> {
    if !valid_instance(instance) {
        return Err(SandboxError::Invalid("instance must be [a-z0-9]{1,32}"));
    }
    remove_part(home, instance)
}

/// Merges the parts again, under the lock (at provider start: repairs a
/// removal that stopped between its part and the merge).
///
/// # Errors
///
/// I/O errors (the home's file is removed first, so no stale key stays).
pub fn repair_authorized_keys(home: &MsbHome) -> Result<(), SandboxError> {
    let dir = ssh_dir(home)?;
    let parts = dir.join("keys.d");
    private_dir(&parts)?;
    let _lock = keys_lock(&dir)?;
    merge_or_clear(&dir, &parts)
}

fn remove_part(home: &MsbHome, instance: &str) -> Result<(), SandboxError> {
    let dir = ssh_dir(home)?;
    let parts = dir.join("keys.d");
    private_dir(&parts)?;
    let _lock = keys_lock(&dir)?;
    drop_part(&dir, &parts, instance)?;
    merge_or_clear(&dir, &parts)
}

/// Removes an instance's part (absent is fine). When it can't be removed
/// the part may name a key that has ended, so the home's file is dropped
/// (no key, no access) before the error is returned.
fn drop_part(dir: &Path, parts: &Path, instance: &str) -> Result<(), SandboxError> {
    match std::fs::remove_file(parts.join(instance)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            clear_authorized(dir);
            Err(e.into())
        }
        _ => Ok(()),
    }
}

/// Merges; when that fails, fails closed by removing the home's file.
fn merge_or_clear(dir: &Path, parts: &Path) -> Result<(), SandboxError> {
    merge(dir, parts).inspect_err(|_| clear_authorized(dir))
}

fn clear_authorized(dir: &Path) {
    // No key content: only that the file was dropped.
    tracing::warn!(target: "batonly_sandbox::ssh", code = "keys_file_dropped", "the home's authorized keys were dropped (fail closed)");
    let _ = std::fs::remove_file(dir.join("authorized_keys"));
}

/// [`write_authorized_keys`] for one A instance among several sharing a
/// home: Microsandbox reads one file per home, so each instance keeps its
/// own keys in `ssh/keys.d/<instance>` and the home's file is rebuilt from
/// all of them, under a lock (`ssh/.keys.lock`), so two instances never
/// drop each other's keys. Access stays per sandbox: each instance's tunnel
/// end alone decides which sandbox a connection is served from (spec § 4.1).
///
/// # Errors
///
/// [`SandboxError::Invalid`] for an `instance` outside `[a-z0-9]{1,32}` or
/// a bad label; I/O errors otherwise.
pub fn write_authorized_keys_for(
    home: &MsbHome,
    instance: &str,
    keys: &[AuthorizedKey],
) -> Result<(), SandboxError> {
    if !valid_instance(instance) {
        return Err(SandboxError::Invalid("instance must be [a-z0-9]{1,32}"));
    }
    write_part(home, instance, keys)
}

fn write_part(home: &MsbHome, instance: &str, keys: &[AuthorizedKey]) -> Result<(), SandboxError> {
    let text = key_lines(keys)?;
    if text.is_empty() {
        // A removal: no empty file to write that could fail, the part goes.
        return remove_part(home, instance);
    }
    let dir = ssh_dir(home)?;
    let parts = dir.join("keys.d");
    private_dir(&parts)?;
    let lock = keys_lock(&dir)?;
    if let Err(e) = persist(&parts, instance, &text) {
        // Whatever the part held before may name a key that has ended: it
        // goes, and the merge still runs.
        // When the part can't go, the home's file was dropped: no merge,
        // which would bring the old part's keys back.
        if drop_part(&dir, &parts, instance).is_ok() {
            let _ = merge_or_clear(&dir, &parts);
        }
        return Err(e);
    }
    merge_or_clear(&dir, &parts)?;
    drop(lock);
    Ok(())
}

fn keys_lock(dir: &Path) -> Result<std::fs::File, SandboxError> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(".keys.lock"))?;
    lock.lock()?;
    Ok(lock)
}

/// The home's file from every instance's keys (call under the lock). A part
/// that can't be read or isn't UTF-8 is skipped (logged by code, never its
/// content), so one bad file never stops a removal reaching the result.
fn merge(dir: &Path, parts: &Path) -> Result<(), SandboxError> {
    let mut names: Vec<String> = std::fs::read_dir(parts)?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| valid_part_name(n))
        .collect();
    names.sort();
    let mut all = String::new();
    for n in names {
        let Some(t) = read_part(&parts.join(&n)) else {
            tracing::warn!(target: "batonly_sandbox::ssh", code = "keys_part_skipped", "a key part was skipped");
            continue;
        };
        // Only lines of the shape this module writes.
        for line in t.lines().filter(|l| key_line_ok(l)) {
            all.push_str(line);
            all.push('\n');
        }
    }
    persist(dir, "authorized_keys", &all)
}

fn read_part(path: &Path) -> Option<String> {
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(std::fs::File::open(path).ok()?, 1 << 20),
        &mut bytes,
    )
    .ok()?;
    String::from_utf8(bytes).ok()
}

/// The shape of a part's file name: an instance id or [`DEFAULT_INSTANCE`].
fn valid_part_name(i: &str) -> bool {
    (1..=32).contains(&i.len())
        && i.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// An id an A instance may register and write keys under: `[a-z0-9]{1,32}`,
/// and not [`DEFAULT_INSTANCE`], which belongs to the single-owner path.
pub(crate) fn valid_instance(i: &str) -> bool {
    valid_part_name(i) && i != DEFAULT_INSTANCE
}

fn key_line_ok(line: &str) -> bool {
    let mut f = line.split(' ');
    matches!(
        (f.next(), f.next(), f.next(), f.next()),
        (Some("ssh-ed25519"), Some(b), Some(l), None)
            if b.len() == 68
                && b.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=')
                && (1..=64).contains(&l.len())
                && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    )
}

fn key_lines(keys: &[AuthorizedKey]) -> Result<String, SandboxError> {
    let mut text = String::new();
    for k in keys {
        let ok = (1..=64).contains(&k.label.len())
            && k.label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return Err(SandboxError::Invalid(
                "authorised key label must be [a-z0-9-]{1,64}",
            ));
        }
        let mut blob = Vec::with_capacity(51);
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(k.key.as_bytes());
        let _ = writeln!(text, "ssh-ed25519 {} {}", STANDARD.encode(&blob), k.label);
    }
    Ok(text)
}

fn ssh_dir(home: &MsbHome) -> Result<std::path::PathBuf, SandboxError> {
    let dir = home.path().join("ssh");
    private_dir(&dir)?;
    Ok(dir)
}

fn private_dir(dir: &Path) -> Result<(), SandboxError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e.into()),
            _ => {}
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)?;
    Ok(())
}

/// Writes `text` to `dir/name` through a 0600 temporary file renamed over
/// it, so a reader never sees a half-written file.
fn persist(dir: &Path, name: &str, text: &str) -> Result<(), SandboxError> {
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!(".{name}."))
        .tempfile_in(dir)?;
    tmp.write_all(text.as_bytes())?;
    tmp.as_file().sync_all()?;
    // tempfile creates the file with mode 0600 on Unix.
    tmp.persist(dir.join(name))
        .map_err(|e| SandboxError::Io(e.error))?;
    // The rename itself, so a crash never brings the old file back.
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// How long a served connection may sit with no SSH traffic before the
/// server closes it. Longer than B's `ServerAlive` window (30 s × 4) and the
/// stream's dead-link detection, so only a really dead connection hits it.
pub const SERVE_INACTIVITY: Duration = Duration::from_secs(600);

/// The command for one SSH server process for `name` (one per connection,
/// spec § 4.1). The caller pipes the stream into its stdin and stdout and
/// kills it when the connection is retired. **Check the sandbox is running
/// first:** a real SSH connection through `msb ssh serve` boots a stopped
/// sandbox (checked on msb 0.7.14), and a sandbox past its deadline must
/// stay dead. Its environment is [`crate::msb::command`]'s, as for every
/// `msb` call.
#[must_use]
pub fn serve_command(msb: &Path, home: &MsbHome, name: &SandboxName) -> tokio::process::Command {
    let mut cmd = crate::msb::command(msb, home);
    cmd.args([
        "ssh",
        "serve",
        name.as_str(),
        "--stdio",
        "--inactivity-timeout",
        &format!("{}s", SERVE_INACTIVITY.as_secs()),
    ]);
    cmd
}

fn protocol(why: &str) -> SandboxError {
    protocol_owned(why)
}

fn protocol_owned(why: &str) -> SandboxError {
    SandboxError::Protocol {
        op: "ssh",
        detail: why.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_keys_folder_that_cannot_be_written_is_reported() {
        let t = tempfile::tempdir().unwrap();
        assert_eq!(keys_write_problem(t.path()), None, "nothing there yet");
        std::fs::create_dir_all(t.path().join("ssh/keys.d")).unwrap();
        assert_eq!(keys_write_problem(t.path()), None);
        let left = |d: &str| std::fs::read_dir(t.path().join(d)).unwrap().count();
        assert_eq!((left("ssh"), left("ssh/keys.d")), (1, 0), "no probe left");
        std::fs::remove_dir(t.path().join("ssh/keys.d")).unwrap();
        std::fs::write(t.path().join("ssh/keys.d"), "x").unwrap();
        let why = keys_write_problem(t.path()).unwrap();
        assert!(why.ends_with("keys.d: not a directory"), "{why}");
    }

    /// A throwaway ed25519 key made by `ssh-keygen -t ed25519 -N ''` the first
    /// time a test asks for one, so the repo holds no key: the OpenSSH private
    /// file and the base64 blob of its `.pub` line. `None` (with a message)
    /// when `ssh-keygen` is not on `PATH`; the Windows runner and Windows 11
    /// ship it, macOS and Linux have it.
    fn throwaway_key() -> Option<&'static (String, String)> {
        static KEY: std::sync::OnceLock<Option<(String, String)>> = std::sync::OnceLock::new();
        KEY.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("id");
            let made = std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
                .arg(&file)
                .stdin(std::process::Stdio::null())
                .status();
            match made {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    eprintln!("skipping: ssh-keygen not found");
                    return None;
                }
                Err(e) => panic!("ssh-keygen did not start: {e}"),
                Ok(st) => assert!(st.success(), "ssh-keygen failed: {st}"),
            }
            let private = std::fs::read_to_string(&file).unwrap();
            let public = std::fs::read_to_string(dir.path().join("id.pub")).unwrap();
            let b64 = public.split_whitespace().nth(1).unwrap().to_string();
            Some((private, b64))
        })
        .as_ref()
    }

    /// Return from the test (it is skipped) when no key can be made;
    /// otherwise bind the private text and the public blob to the names given.
    macro_rules! need_key {
        () => {
            if throwaway_key().is_none() {
                return;
            }
        };
        ($pem:ident, $b64:ident) => {
            let Some(($pem, $b64)) = throwaway_key() else {
                return;
            };
        };
    }

    #[test]
    fn reads_the_public_half_of_an_openssh_key() {
        need_key!(key_pem, pub_b64);
        let k = parse_openssh_public(key_pem).unwrap();
        let blob = STANDARD.decode(pub_b64).unwrap();
        assert_eq!(k.as_bytes()[..], blob[19..]);
    }

    #[test]
    fn refuses_garbage_and_truncation() {
        assert!(parse_openssh_public("not a key").is_err());
        let short = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END OPENSSH PRIVATE KEY-----\n";
        assert!(parse_openssh_public(short).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn authorized_keys_are_rewritten_whole_and_private() {
        use std::os::unix::fs::PermissionsExt;
        need_key!(key_pem, pub_b64);
        let base = tempfile::Builder::new()
            .prefix("bt")
            .tempdir_in("/tmp")
            .unwrap();
        let home = MsbHome::at(base.path().join("h")).unwrap();
        let k = parse_openssh_public(key_pem).unwrap();
        write_authorized_keys(
            &home,
            &[AuthorizedKey {
                key: k,
                label: "t-019a7a3e".into(),
            }],
        )
        .unwrap();
        let path = home.path().join("ssh/authorized_keys");
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, format!("ssh-ed25519 {pub_b64} t-019a7a3e\n"));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        write_authorized_keys(&home, &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        assert!(
            write_authorized_keys(
                &home,
                &[AuthorizedKey {
                    key: k,
                    label: "bad label\nssh-ed25519 x".into(),
                }]
            )
            .is_err()
        );
    }

    #[test]
    fn serve_command_is_stdio_with_an_inactivity_timeout() {
        // /tmp on Unix keeps the home within the socket-path budget; Windows
        // has no /tmp and no such budget.
        let base = if cfg!(unix) {
            tempfile::Builder::new().prefix("bt").tempdir_in("/tmp")
        } else {
            tempfile::Builder::new().prefix("bt").tempdir()
        }
        .unwrap();
        let home = MsbHome::at(base.path().join("h")).unwrap();
        let name = SandboxName::parse("bt-0123abcd").unwrap();
        let cmd = serve_command(&PathBuf::from("msb"), &home, &name);
        let args: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "ssh",
                "serve",
                "bt-0123abcd",
                "--stdio",
                "--inactivity-timeout",
                "600s"
            ]
        );
    }

    #[test]
    fn two_instances_on_one_home_keep_each_others_keys() {
        need_key!(key_pem, _pub_b64);
        let (_base, home) = short_home();
        let k = parse_openssh_public(key_pem).unwrap();
        let key = |label: &str| AuthorizedKey {
            key: k,
            label: label.into(),
        };
        let file = || std::fs::read_to_string(home.path().join("ssh/authorized_keys")).unwrap();
        write_authorized_keys_for(&home, "aaaa", &[key("attempt-a")]).unwrap();
        write_authorized_keys_for(&home, "bbbb", &[key("attempt-b")]).unwrap();
        let both = file();
        assert!(
            both.contains("attempt-a") && both.contains("attempt-b"),
            "{both}"
        );
        // A's attempt ends: B's key stays.
        write_authorized_keys_for(&home, "aaaa", &[]).unwrap();
        let left = file();
        assert!(
            !left.contains("attempt-a") && left.contains("attempt-b"),
            "{left}"
        );
        // A line of another shape in an instance's file never reaches it.
        std::fs::write(
            home.path().join("ssh/keys.d/cccc"),
            "command=\"x\" ssh-ed25519 AAAA evil\n",
        )
        .unwrap();
        write_authorized_keys_for(&home, "aaaa", &[]).unwrap();
        assert!(!file().contains("evil"));
        assert!(write_authorized_keys_for(&home, "A/../x", &[]).is_err());
        // The single-owner call merges as an instance of its own.
        write_authorized_keys(&home, &[key("attempt-d")]).unwrap();
        let all = file();
        assert!(
            all.contains("attempt-b") && all.contains("attempt-d"),
            "{all}"
        );
        forget_instance_keys(&home, "bbbb").unwrap();
        let left = file();
        assert!(
            !left.contains("attempt-b") && left.contains("attempt-d"),
            "{left}"
        );
    }

    fn short_home() -> (tempfile::TempDir, MsbHome) {
        let base = tempfile::Builder::new()
            .prefix("bt")
            .tempdir_in(if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .unwrap();
        let home = MsbHome::at(base.path().join("h")).unwrap();
        (base, home)
    }

    fn key(label: &str) -> AuthorizedKey {
        AuthorizedKey {
            key: parse_openssh_public(&throwaway_key().unwrap().0).unwrap(),
            label: label.into(),
        }
    }

    #[test]
    fn a_corrupt_part_never_stops_a_removal() {
        need_key!();
        let (_base, home) = short_home();
        let file = || std::fs::read_to_string(home.path().join("ssh/authorized_keys")).unwrap();
        write_authorized_keys_for(&home, "aaaa", &[key("attempt-a")]).unwrap();
        write_authorized_keys_for(&home, "bbbb", &[key("attempt-b")]).unwrap();
        // A part that is not UTF-8, and a directory named like an instance.
        let parts = home.path().join("ssh/keys.d");
        std::fs::write(parts.join("cccc"), [0xff, 0xfe, 0xfd]).unwrap();
        std::fs::create_dir(parts.join("dddd")).unwrap();
        write_authorized_keys_for(&home, "aaaa", &[]).unwrap();
        let left = file();
        assert!(
            !left.contains("attempt-a") && left.contains("attempt-b"),
            "{left}"
        );
        forget_instance_keys(&home, "bbbb").unwrap();
        assert!(!file().contains("attempt-b"));
    }

    #[test]
    fn concurrent_writers_never_drop_each_others_keys() {
        need_key!();
        let (_base, home) = short_home();
        let home = std::sync::Arc::new(home);
        let ids: Vec<String> = (0..8).map(|i| format!("inst{i}")).collect();
        let run = |keys: bool| {
            let hs: Vec<_> = ids
                .iter()
                .map(|id| {
                    let (home, id) = (home.clone(), id.clone());
                    std::thread::spawn(move || {
                        let ks = if keys {
                            vec![key(&format!("at-{id}"))]
                        } else {
                            vec![]
                        };
                        write_authorized_keys_for(&home, &id, &ks).unwrap();
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap();
            }
        };
        run(true);
        let all = std::fs::read_to_string(home.path().join("ssh/authorized_keys")).unwrap();
        for id in &ids {
            assert!(all.contains(&format!("at-{id}")), "{id}: {all}");
        }
        run(false);
        let none = std::fs::read_to_string(home.path().join("ssh/authorized_keys")).unwrap();
        assert!(none.is_empty(), "{none}");
    }

    #[test]
    fn default_is_not_an_instance_id() {
        need_key!();
        let (_base, home) = short_home();
        assert!(write_authorized_keys_for(&home, "default", &[]).is_err());
        assert!(forget_instance_keys(&home, "default").is_err());
        assert!(!valid_instance("default") && valid_instance("aaaa"));
        // The single-owner path still writes as default and is merged.
        write_authorized_keys(&home, &[key("attempt-d")]).unwrap();
        write_authorized_keys_for(&home, "aaaa", &[key("attempt-a")]).unwrap();
        let all = std::fs::read_to_string(home.path().join("ssh/authorized_keys")).unwrap();
        assert!(
            all.contains("attempt-d") && all.contains("attempt-a"),
            "{all}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_removal_that_cant_persist_still_drops_the_key() {
        use std::os::unix::fs::PermissionsExt;
        need_key!();
        let (_base, home) = short_home();
        let file =
            || std::fs::read_to_string(home.path().join("ssh/authorized_keys")).unwrap_or_default();
        write_authorized_keys_for(&home, "aaaa", &[key("attempt-a")]).unwrap();
        write_authorized_keys_for(&home, "bbbb", &[key("attempt-b")]).unwrap();
        // The parts directory can't be written: the part can't be replaced
        // or removed, so the home's file is dropped altogether.
        let parts = home.path().join("ssh/keys.d");
        std::fs::set_permissions(&parts, std::fs::Permissions::from_mode(0o500)).unwrap();
        let denied = std::fs::File::create(parts.join(".probe")).is_err();
        let r = write_authorized_keys_for(&home, "aaaa", &[]);
        let after = file();
        std::fs::set_permissions(&parts, std::fs::Permissions::from_mode(0o700)).unwrap();
        if denied {
            assert!(r.is_err());
            assert!(!after.contains("attempt-a"), "{after}");
        }
        // A write (not a removal) that can't replace the part: the old part
        // can't go either, so the home's file is dropped, not left stale.
        std::fs::set_permissions(&parts, std::fs::Permissions::from_mode(0o700)).unwrap();
        write_authorized_keys_for(&home, "aaaa", &[key("attempt-a")]).unwrap();
        assert!(file().contains("attempt-a"));
        std::fs::set_permissions(&parts, std::fs::Permissions::from_mode(0o500)).unwrap();
        let denied = std::fs::File::create(parts.join(".probe")).is_err();
        let r = write_authorized_keys_for(&home, "aaaa", &[key("attempt-new")]);
        let after = file();
        std::fs::set_permissions(&parts, std::fs::Permissions::from_mode(0o700)).unwrap();
        if denied {
            assert!(r.is_err());
            assert!(after.is_empty(), "{after}");
        }
        // The next write repairs it.
        write_authorized_keys_for(&home, "aaaa", &[]).unwrap();
        let left = file();
        assert!(
            !left.contains("attempt-a") && left.contains("attempt-b"),
            "{left}"
        );
    }

    #[test]
    fn a_crashed_removal_is_repaired_by_a_merge() {
        need_key!();
        let (_base, home) = short_home();
        let file = || std::fs::read_to_string(home.path().join("ssh/authorized_keys")).unwrap();
        write_authorized_keys_for(&home, "aaaa", &[key("attempt-a")]).unwrap();
        write_authorized_keys_for(&home, "bbbb", &[key("attempt-b")]).unwrap();
        // The process died after the part went and before the merge.
        std::fs::remove_file(home.path().join("ssh/keys.d/aaaa")).unwrap();
        assert!(file().contains("attempt-a"));
        repair_authorized_keys(&home).unwrap();
        let left = file();
        assert!(
            !left.contains("attempt-a") && left.contains("attempt-b"),
            "{left}"
        );
    }
}
