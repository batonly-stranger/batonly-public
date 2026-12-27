//! The connector's control pipe (#387 PR E2c; ui-contract.md § 5.1,
//! *Windows named pipe*): its instances, each with the same owner-only
//! security descriptor, the server's check of each client's user, and the
//! client's check of the server's.
//!
//! - **Instances.** [`OwnerOnlyPipe::create_first`] makes the first
//!   instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a pipe of that name
//!   another process made first is refused, never joined; every instance
//!   rejects remote clients and carries the descriptor of
//!   [`crate::pipe_sddl`]: owned by this user, a protected access list that
//!   grants this user only, no system list and so no low-integrity label.
//! - **The client's user** ([`client_user`]): the server asks Windows
//!   which process opened the client end of the instance
//!   (`GetNamedPipeClientProcessId`, [`crate::client_pid`]), and reads that
//!   process's user ([`process_user`]). No impersonation, and only the
//!   pipe's handle is used: nothing is read from the pipe or written to it.
//! - **The server's user** ([`server_user`]): the client asks which process
//!   made the pipe instance it is connected to
//!   (`GetNamedPipeServerProcessId`, [`crate::server_pid`]), and reads that
//!   process's user the same way.
//! - **A process's user** ([`process_user`], one function for both ends):
//!   the process is opened with `PROCESS_QUERY_LIMITED_INFORMATION` and the
//!   handle held until the user is read; it must still be running
//!   (`STILL_ACTIVE`), and its token's user is the answer. A process that
//!   can't be opened, or whose token can't be read (another user's, an
//!   elevated one seen from a process that is not, a protected process),
//!   is an error: the caller refuses, never trusts.
//!
//! Every `unsafe` block is one Win32 call or one read of what such a call
//! wrote; the rest (the SID's bytes, the comparisons) is safe code.

use std::ffi::{OsStr, c_void};
use std::io;
use std::os::windows::ffi::OsStrExt as _;

use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions,
};
use windows_sys::Win32::Foundation::{HANDLE, STILL_ACTIVE};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::acl::{Handle, Local, SA_LEN};
use crate::sid::{UserSid, pipe_sddl};

/// The user this process runs as: its process token's user.
///
/// # Errors
///
/// Windows's error when the token can't be opened or read.
pub fn current_user() -> io::Result<UserSid> {
    token_user(&open_token(None)?)
}

/// The account `sid` names, as Windows shows it: its domain (the computer's
/// name for a local account) and its name, looked up on this computer
/// (`LookupAccountSidW`). For words on screen only, never for a decision.
///
/// # Errors
///
/// Windows's error when the SID names no account it can look up, or a name
/// longer than an account name can be.
pub fn account_name(sid: &UserSid) -> io::Result<(String, String)> {
    // An account name and a domain name each fit in 256 characters
    // (`UNLEN`, `DNLEN` is less); one more for the terminating zero.
    const CAP: u32 = 257;
    let mut name = [0u16; 257];
    let mut domain = [0u16; 257];
    let (mut name_len, mut domain_len) = (CAP, CAP);
    let mut kind = 0;
    let mut bytes = [0u8; crate::sid::SID_MAX_BYTES];
    bytes[..sid.as_bytes().len()].copy_from_slice(sid.as_bytes());
    // SAFETY: `bytes` holds a well-formed SID (a `UserSid` is checked) and
    // lives for the call; Windows only reads it. Each output buffer is a
    // live local whose length in characters is passed beside it, and the
    // other outputs are live locals Windows writes one value into.
    #[allow(unsafe_code)]
    let ok = unsafe {
        windows_sys::Win32::Security::LookupAccountSidW(
            std::ptr::null(),
            bytes.as_mut_ptr().cast::<c_void>(),
            name.as_mut_ptr(),
            &raw mut name_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut kind,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // On success each length is the characters written, without the zero.
    let read = |buf: &[u16], len: u32| {
        usize::try_from(len)
            .ok()
            .and_then(|len| buf.get(..len))
            .map(String::from_utf16_lossy)
            .ok_or_else(|| io::Error::other("the account name is longer than its buffer"))
    };
    Ok((read(&domain, domain_len)?, read(&name, name_len)?))
}

/// The token (`TOKEN_QUERY`) of `process`, or of this process (`None`).
pub(crate) fn open_token(process: Option<&Handle>) -> io::Result<Handle> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the process handle is open for the whole call: borrowed from
    // the caller's `Handle`, or `GetCurrentProcess`'s pseudo-handle, which
    // needs no closing. `token` is a live local Windows writes one handle
    // into, then owned by the returned `Handle` alone.
    #[allow(unsafe_code)]
    let ok = unsafe {
        let process = match process {
            Some(p) => p.0,
            None => GetCurrentProcess(),
        };
        OpenProcessToken(process, TOKEN_QUERY, &raw mut token)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(token))
}

/// The user a token (opened with `TOKEN_QUERY`) is for.
fn token_user(token: &Handle) -> io::Result<UserSid> {
    // A TOKEN_USER and the SID it points into: 16 bytes and at most 68, in
    // 8-byte aligned words.
    let mut buf = [0u64; 16];
    let size = u32::try_from(std::mem::size_of_val(&buf)).expect("128 bytes");
    let mut needed = 0u32;
    // SAFETY: `token.0` is an open token handle with TOKEN_QUERY, alive for
    // the call; `buf` is a writable, 8-byte aligned buffer of `size` bytes
    // owned by this frame, and Windows writes at most `size` bytes into it;
    // `needed` is a live local.
    #[allow(unsafe_code)]
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            size,
            &raw mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER, and the
    // buffer is aligned for it (8 bytes, its pointer member's alignment);
    // only the pointer value is read, never dereferenced here.
    #[allow(unsafe_code)]
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // The SID lies in the same buffer: as an offset into it, checked, and
    // read from a copy of its bytes in safe code.
    let at = sid.addr().checked_sub(buf.as_ptr().addr());
    let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
    at.and_then(|at| UserSid::within(&bytes, at))
        .ok_or_else(|| io::Error::other("the token's user is not a well-formed SID in its buffer"))
}

/// `s` as a NUL-terminated UTF-16 string.
fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Makes the instances of one pipe, each with the owner-only descriptor of
/// [`pipe_sddl`] for the user this process runs as.
#[derive(Debug)]
pub struct OwnerOnlyPipe {
    name: String,
    user: UserSid,
}

impl OwnerOnlyPipe {
    /// Create the pipe `name`'s first instance (`FILE_FLAG_FIRST_PIPE_INSTANCE`):
    /// if any process, this one included, already made a pipe of that name,
    /// this fails (Windows says `ERROR_ACCESS_DENIED`) and nothing is
    /// joined. Must be called within a Tokio runtime.
    ///
    /// # Errors
    ///
    /// Windows's error: the pipe exists, or this user's token or the
    /// descriptor could not be read or made.
    pub fn create_first(name: &str) -> io::Result<(Self, NamedPipeServer)> {
        let pipe = Self {
            name: name.to_owned(),
            user: current_user()?,
        };
        let first = pipe.create(true)?;
        Ok((pipe, first))
    }

    /// The pipe's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Create one more instance, with the same descriptor. `first`: with
    /// `FILE_FLAG_FIRST_PIPE_INSTANCE` (only when no instance of this pipe
    /// is open any more, so the name is made again rather than joined).
    ///
    /// # Errors
    ///
    /// Windows's error.
    pub fn create(&self, first: bool) -> io::Result<NamedPipeServer> {
        let sddl = wide(OsStr::new(&pipe_sddl(&self.user)));
        let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl` is a NUL-terminated UTF-16 string alive for the
        // call; `psd` is a live local Windows writes one pointer into (a
        // descriptor it allocates with LocalAlloc); the size out-parameter
        // is optional and null.
        #[allow(unsafe_code)]
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut psd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // Freed when this function returns: Windows copies the descriptor
        // into the pipe when it creates it.
        let descriptor = Local(psd);
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: SA_LEN,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first)
            .reject_remote_clients(true)
            .pipe_mode(PipeMode::Byte)
            .access_inbound(true)
            .access_outbound(true);
        // SAFETY: `sa` is a valid SECURITY_ATTRIBUTES on this frame, alive
        // for the call, whose descriptor (`descriptor`, a valid
        // self-relative descriptor Windows made just above) is freed only
        // after this function returns; `create_with_security_attributes_raw`
        // asks for exactly that (a null or valid pointer).
        #[allow(unsafe_code)]
        let server = unsafe {
            opts.create_with_security_attributes_raw(&self.name, (&raw mut sa).cast::<c_void>())
        };
        drop(descriptor);
        server
    }
}

/// The user of the client connected to `server`: the process that opened
/// the client end (`GetNamedPipeClientProcessId`), read by
/// `process_user` (below). Only `server`'s handle is used: nothing is read from
/// the pipe or written to it, so the caller decides before the first byte.
///
/// # Errors
///
/// Windows's error: no client, a client process that can't be opened or
/// whose token can't be read (another user's, an elevated one while this
/// process is not, a protected process), or one that has ended. The
/// caller refuses the connection then: such a client is never trusted.
pub fn client_user(server: &NamedPipeServer) -> io::Result<UserSid> {
    let pid = crate::client_pid(server)?;
    process_user(pid, "the pipe's client process has ended")
}

/// The user of the process that serves the pipe instance `client` is
/// connected to (`GetNamedPipeServerProcessId`), read by
/// `process_user` (below).
///
/// # Errors
///
/// Windows's error, or an error when the process has ended. Another
/// user's process may also refuse to be opened (access denied): either
/// way the caller sends nothing.
pub fn server_user(client: &NamedPipeClient) -> io::Result<UserSid> {
    let pid = crate::server_pid(client)?;
    process_user(pid, "the pipe's server process has ended")
}

/// The user of process `pid`, for both ends of the pipe: the process is
/// opened (`PROCESS_QUERY_LIMITED_INFORMATION`) and the handle held until
/// its user is read, so from the open on it names one process object; it
/// must still be running (`STILL_ACTIVE`, else `ended` is the error); its
/// token's user is the answer.
///
/// The pid can still name another process between Windows giving it and
/// the open, if the first one ended meanwhile. A process that ended has
/// closed its end of the pipe (unless it handed the handle on), so the
/// connection carries nothing more; and whichever process the pid names
/// then is checked like any other: another user's is refused.
fn process_user(pid: u32, ended: &str) -> io::Result<UserSid> {
    // SAFETY: a plain call with no pointers; it returns a new handle that
    // `Handle` alone owns and closes, or null.
    #[allow(unsafe_code)]
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = Handle(h);
    let mut code = 0u32;
    // SAFETY: `process.0` is the open handle above, with
    // PROCESS_QUERY_LIMITED_INFORMATION; `code` is a live local.
    #[allow(unsafe_code)]
    let ok = unsafe { GetExitCodeProcess(process.0, &raw mut code) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if code != STILL_ACTIVE.cast_unsigned() {
        return Err(io::Error::other(ended.to_owned()));
    }
    let user = token_user(&open_token(Some(&process))?);
    // The process handle is held until here.
    drop(process);
    user
}

/// Open the pipe `name` as a client, letting the server identify this
/// process but not act as it (`SECURITY_SQOS_PRESENT |
/// SECURITY_IDENTIFICATION`; the connector does not impersonate, and this
/// keeps any server from doing more than identify it). Nothing is written:
/// check [`server_user`] first. Must be called within a Tokio runtime.
///
/// # Errors
///
/// Windows's error: no such pipe (`NotFound`), every instance busy
/// (`ERROR_PIPE_BUSY`, 231), or access denied.
pub fn open_client(name: &str) -> io::Result<NamedPipeClient> {
    ClientOptions::new()
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .pipe_mode(PipeMode::Byte)
        .open(name)
}

#[cfg(test)]
mod tests {
    //! Windows only: they need the OS. A second user can't be made here,
    //! so "another user is refused" is tested through the decisions on
    //! [`UserSid`] values instead (`crate::sid`'s tests, and the
    //! connector's).

    use super::*;

    fn name(tag: &str) -> String {
        format!(
            r"\\.\pipe\batonly-winpipe-test-{tag}-{}-{}",
            std::process::id(),
            uuid_like()
        )
    }

    /// A short value unique enough within one test run.
    fn uuid_like() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    }

    #[test]
    fn this_process_user_is_read_and_named() {
        let me = current_user().unwrap();
        assert!(me.to_string().starts_with("S-1-"), "{me}");
        assert_eq!(current_user().unwrap(), me);
    }

    /// The SID Windows finds for `domain\name` (`LookupAccountNameW`): the
    /// independent way back from a looked-up name, for the tests; Windows's
    /// error when it finds none.
    fn sid_of(domain: &str, name: &str) -> Result<UserSid, io::Error> {
        let full: Vec<u16> = OsStr::new(&format!("{domain}\\{name}"))
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut sid = [0u8; crate::sid::SID_MAX_BYTES];
        let mut sid_len = u32::try_from(sid.len()).unwrap();
        let mut found_domain = [0u16; 257];
        let mut domain_len = 257;
        let mut kind = 0;
        // SAFETY: `full` is zero-terminated and lives for the call; each
        // output buffer is a live local whose size is passed beside it, and
        // the other outputs are live locals Windows writes one value into.
        #[allow(unsafe_code)]
        let ok = unsafe {
            windows_sys::Win32::Security::LookupAccountNameW(
                std::ptr::null(),
                full.as_ptr(),
                sid.as_mut_ptr().cast::<c_void>(),
                &raw mut sid_len,
                found_domain.as_mut_ptr(),
                &raw mut domain_len,
                &raw mut kind,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(UserSid::within(&sid, 0).unwrap())
    }

    /// The account domains whose `domain\name` form `LookupAccountNameW`
    /// may not take back although `LookupAccountSidW` gave it: a Microsoft
    /// account (`MicrosoftAccount\<email>`) and a Microsoft Entra account
    /// (`AzureAD\<name>`) (#1318 round 6).
    const CLOUD_DOMAINS: [&str; 2] = ["MicrosoftAccount", "AzureAD"];

    /// The account this process's token names, looked up, leads back to
    /// that very SID, whatever account runs the tests (the Windows CI
    /// runner is NETWORK SERVICE, whose `USERNAME` names another account,
    /// so the environment is no witness) and whatever the language: names
    /// are compared only through the SID they stand for.
    #[test]
    fn this_process_account_is_looked_up_from_its_token() {
        // A well-known SID first, on every computer: SYSTEM (S-1-5-18),
        // whose name Windows translates. It always has to round-trip.
        let system = UserSid::from_bytes(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]).unwrap();
        let (domain, name) = account_name(&system).unwrap();
        let back = sid_of(&domain, &name).unwrap_or_else(|e| panic!("{domain}\\{name}: {e}"));
        assert_eq!(back, system, "{domain}\\{name}");
        let me = current_user().unwrap();
        let (domain, name) = account_name(&me).unwrap();
        assert!(!name.is_empty() && !name.contains('\0'), "{domain}\\{name}");
        assert!(
            !domain.is_empty() && !domain.contains('\0'),
            "{domain}\\{name}"
        );
        match sid_of(&domain, &name) {
            // Found: it has to be this very SID, whatever the domain.
            Ok(back) => assert_eq!(back, me, "{domain}\\{name}"),
            // Not found, and only for a cloud account's form: no witness
            // here, said so, never counted as a pass of the round trip.
            Err(e) if CLOUD_DOMAINS.iter().any(|d| domain.eq_ignore_ascii_case(d)) => {
                eprintln!(
                    "this process's account round trip not checked: Windows does not look the \
                     {domain}\\ form up by name here ({e}); SYSTEM's was"
                );
            }
            // Any other form that does not come back is a failure, never a
            // skip: if it is another cloud domain, add it above once G18
            // step 24 has shown the box and Task Scheduler name it alike.
            Err(e) => panic!(
                "{domain}\\{name}: Windows did not look this name up again ({e}). If \
                 \"{domain}\" is a cloud account's domain, like MicrosoftAccount or AzureAD, \
                 record it with G18 step 24 (docs/dev/g18-windows-pack.md) and add it to \
                 CLOUD_DOMAINS"
            ),
        }
    }

    /// The server sees this process's user as the client's, and the client
    /// sees it as the server's, before either end reads or writes a byte.
    #[tokio::test]
    async fn both_ends_read_this_users_sid() {
        let n = name("both");
        let (pipe, server) = OwnerOnlyPipe::create_first(&n).unwrap();
        assert_eq!(pipe.name(), n);
        let client = open_client(&n).unwrap();
        server.connect().await.unwrap();
        let me = current_user().unwrap();
        assert_eq!(server_user(&client).unwrap(), me);
        assert_eq!(client_user(&server).unwrap(), me);
        // Asking again changes nothing (no state is left behind).
        assert_eq!(client_user(&server).unwrap(), me);
        // A second instance has the same descriptor and serves too.
        let second = pipe.create(false).unwrap();
        let client2 = open_client(&n).unwrap();
        second.connect().await.unwrap();
        assert_eq!(client_user(&second).unwrap(), me);
        assert_eq!(server_user(&client2).unwrap(), me);
    }

    /// The client is identified by its process, with nothing read: the
    /// pid Windows names for the client end is this process's, and the
    /// pipe still carries the client's first bytes afterwards, unread.
    #[tokio::test]
    async fn the_client_is_this_process_and_no_byte_is_read() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let n = name("client");
        let (_pipe, mut server) = OwnerOnlyPipe::create_first(&n).unwrap();
        let mut client = open_client(&n).unwrap();
        server.connect().await.unwrap();
        assert_eq!(crate::client_pid(&server).unwrap(), std::process::id());
        assert_eq!(client_user(&server).unwrap(), current_user().unwrap());
        client.write_all(b"hello\n").await.unwrap();
        let mut got = [0u8; 6];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello\n");
    }

    /// A pid with no running process behind it is an error, never a user.
    #[test]
    fn a_process_that_is_not_there_is_an_error() {
        // Pid 0 is the System Idle Process: `OpenProcess` refuses it
        // (`ERROR_INVALID_PARAMETER`) whoever asks.
        assert!(process_user(0, "ended").is_err());
    }

    /// A pipe of that name made first (here by this process, with the
    /// default descriptor) is refused, never joined.
    #[tokio::test]
    async fn a_pipe_made_first_elsewhere_is_refused() {
        let n = name("taken");
        let _theirs = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&n)
            .unwrap();
        let e = OwnerOnlyPipe::create_first(&n).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(5), "ERROR_ACCESS_DENIED: {e}");
        // And ours, once made, refuses a second first instance.
        let n2 = name("ours");
        let (_pipe, _first) = OwnerOnlyPipe::create_first(&n2).unwrap();
        assert!(OwnerOnlyPipe::create_first(&n2).is_err());
    }
}
