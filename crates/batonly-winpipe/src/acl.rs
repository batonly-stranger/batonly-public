//! Owner-only folders on Windows (#20 R2, audit CN-15, #668).
//!
//! A folder is **owner-only** when the current user owns it (or the
//! Administrators group does and this user is a member, below), its access
//! list is protected (it inherits nothing from its parent), and every entry
//! that allows access names the current user or `SYSTEM`. Deny entries are
//! ignored: they only take access away.
//!
//! [`create_owner_only_dir`] creates a folder with that access list in the
//! same call that creates it, so there is no moment at which it is open to
//! others, and checks it afterwards. [`owner_only`] checks an existing
//! folder through a handle opened without following a link or junction,
//! and [`make_owner_only`] sets the list on such a handle (the handle's own
//! object only: nothing below it is walked), so a folder swapped for a link
//! between the check and the change is never the one changed. A folder
//! another account owns is refused, never taken, as on Unix. Anything that
//! is not a plain directory is refused, and so is a drive whose file system
//! keeps no access lists (FAT, exFAT).
//!
//! The owner may also be the Administrators group when this user belongs
//! to it (enabled or not): Windows makes that group the owner of what an
//! elevated process creates with default settings (std, Explorer, an
//! installer run as administrator; [`create_owner_only_dir`] itself always
//! sets the user as owner). For a user who is not a member, a folder the
//! Administrators group owns is another account's and is refused: such a
//! folder can be moved under a path the user writes to without its owner
//! changing. A folder whose list shuts
//! this user out can't be opened to be repaired (opening asks for rights an
//! owner doesn't hold by default) and is an "access denied" error. Handles
//! another account opened before a folder was made owner-only keep the
//! access they were granted.
//!
//! [`create_owner_only_file`] does the same for one new file (the log
//! export bundle, #928): created with the list in the same call, read back,
//! and removed if it is not owner-only.
//!
//! Only the last path component is guarded: a link in a folder above is
//! followed, as with every other path the app opens (ancestors are not
//! checked on Windows).
//!
//! A folder's entries pass the same list on to new files and folders inside
//! it (both entries are inheritable). Files and folders that already exist
//! keep the access lists they have: setting a folder's list does not
//! rewrite its children.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION, AclSizeInformation, AddAccessAllowedAceEx,
    CONTAINER_INHERIT_ACE, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    GetAclInformation, GetLengthSid, GetSecurityDescriptorControl, GetTokenInformation,
    InitializeAcl, InitializeSecurityDescriptor, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
    SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES, SetKernelObjectSecurity,
    SetSecurityDescriptorControl, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner,
    TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER, TokenGroups, TokenUser, WELL_KNOWN_SID_TYPE,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    GetVolumeInformationByHandleW, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_PERSISTENT_ACLS,
    SECURITY_DESCRIPTOR_REVISION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// `SECURITY_ATTRIBUTES`' size, for its `nLength` (24 bytes, checked at
/// compile time to fit).
#[allow(clippy::cast_possible_truncation)]
pub(crate) const SA_LEN: u32 = {
    let n = std::mem::size_of::<SECURITY_ATTRIBUTES>();
    assert!(n <= 64);
    n as u32
};

/// What [`owner_only`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerOnly {
    /// Owned by the current user (or by Administrators, of which the user
    /// is a member), protected, and open only to that user
    /// and `SYSTEM`.
    Yes,
    /// Not a plain directory: a file, a symbolic link or a junction.
    NotADirectory,
    /// Owned by another account.
    OwnedByOther,
    /// Its access list inherits from its parent, or allows another account
    /// (or has no list at all, which allows everyone).
    OpenToOthers,
}

/// A SID in a buffer of its own (`SECURITY_MAX_SID_SIZE` bytes, the most
/// any SID takes, in 4-byte words: a SID is 4-byte aligned), so it outlives
/// the call that filled it.
struct Sid([u32; SID_WORDS]);

const SID_WORDS: usize = SECURITY_MAX_SID_SIZE as usize / 4;

impl Sid {
    fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    fn byte_len(&self) -> u32 {
        // SAFETY: the buffer holds a valid SID (filled by `CreateWellKnownSid`
        // or copied from a token whose SID length was checked), and
        // `GetLengthSid` only reads it.
        #[allow(unsafe_code)]
        unsafe {
            GetLengthSid(self.as_psid())
        }
    }

    /// `SYSTEM` (`S-1-5-18`).
    fn system() -> io::Result<Self> {
        Self::well_known(WinLocalSystemSid)
    }

    /// `BUILTIN\Administrators` (`S-1-5-32-544`).
    fn administrators() -> io::Result<Self> {
        Self::well_known(WinBuiltinAdministratorsSid)
    }

    /// Whether this process's token holds the Administrators group, enabled
    /// or deny-only (a standard token of an administrator holds it as
    /// deny-only). The process token, as [`Self::current_user`] reads: a
    /// thread impersonating someone else is not considered.
    fn current_user_is_administrator() -> io::Result<bool> {
        let admins = Self::administrators()?;
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: as in `current_user`.
        #[allow(unsafe_code)]
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle(token);
        let mut needed = 0u32;
        // SAFETY: a size query: no buffer, Windows writes only `needed`.
        #[allow(unsafe_code)]
        unsafe {
            GetTokenInformation(
                token.0,
                TokenGroups,
                std::ptr::null_mut(),
                0,
                &raw mut needed,
            );
        }
        if needed == 0 {
            return Err(io::Error::other("the token's groups could not be sized"));
        }
        // 8-byte aligned words, enough for `needed` bytes.
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let size = u32::try_from(buf.len() * 8)
            .map_err(|_| io::Error::other("the token's groups are too large"))?;
        // SAFETY: `token.0` is an open token handle with TOKEN_QUERY; `buf` is
        // a writable, 8-byte aligned buffer of `size` bytes, and Windows
        // writes at most `size` bytes into it.
        #[allow(unsafe_code)]
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenGroups,
                buf.as_mut_ptr().cast(),
                size,
                &raw mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let groups = buf.as_ptr().cast::<TOKEN_GROUPS>();
        // SAFETY: on success the buffer starts with a TOKEN_GROUPS (aligned
        // for it); only its count is read here.
        #[allow(unsafe_code)]
        let n = unsafe { (*groups).GroupCount } as usize;
        if n == 0 {
            return Ok(false);
        }
        // The entries must lie inside what was written.
        let end = n
            .checked_mul(std::mem::size_of::<SID_AND_ATTRIBUTES>())
            .and_then(|b| b.checked_add(std::mem::offset_of!(TOKEN_GROUPS, Groups)));
        if end.is_none_or(|e| e > needed as usize) {
            return Err(io::Error::other(
                "the token's groups do not fit their buffer",
            ));
        }
        // SAFETY: the `n` SID_AND_ATTRIBUTES entries lie inside the buffer
        // (checked just above), and their SIDs point into the same buffer,
        // alive until the end of this function.
        #[allow(unsafe_code)]
        let found = unsafe {
            let first = (&raw const (*groups).Groups).cast::<SID_AND_ATTRIBUTES>();
            (0..n).any(|i| admins.equals((*first.add(i)).Sid))
        };
        Ok(found)
    }

    fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Self> {
        let mut sid = Self([0; SID_WORDS]);
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: `sid.0` is a writable, 4-byte aligned buffer of `size`
        // bytes owned by this frame; Windows writes at most `size` bytes into
        // it and updates `size`. A null domain SID is allowed for this
        // well-known SID.
        #[allow(unsafe_code)]
        let ok = unsafe {
            CreateWellKnownSid(
                kind,
                std::ptr::null_mut(),
                sid.0.as_mut_ptr().cast(),
                &raw mut size,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sid)
    }

    /// The user this process runs as.
    fn current_user() -> io::Result<Self> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle that needs no
        // closing; `token` is a live local Windows writes one handle into.
        #[allow(unsafe_code)]
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle(token);
        // TOKEN_USER plus the SID it points into; 8-byte aligned words.
        let mut buf = [0u64; 16];
        let mut needed = 0u32;
        let size = u32::try_from(std::mem::size_of_val(&buf)).expect("128 bytes");
        // SAFETY: `token.0` is an open token handle with TOKEN_QUERY; `buf` is
        // a writable, 8-byte aligned buffer of `size` bytes owned by this
        // frame, and Windows writes at most `size` bytes into it.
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
        // SAFETY: on success the buffer starts with a TOKEN_USER (the buffer
        // is aligned for it), whose `User.Sid` points to a valid SID inside
        // the same buffer, which is still alive here.
        #[allow(unsafe_code)]
        let src = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        // SAFETY: `src` is the valid SID described above.
        #[allow(unsafe_code)]
        let len = unsafe { GetLengthSid(src) } as usize;
        if len == 0 || len > SECURITY_MAX_SID_SIZE as usize {
            return Err(io::Error::other("the user's SID has an unexpected length"));
        }
        let mut sid = Self([0; SID_WORDS]);
        // SAFETY: `src` points to `len` readable bytes (its own length, read
        // just above), `sid.0` has room for at least `len` bytes
        // (`SECURITY_MAX_SID_SIZE`, checked above), and the two buffers do
        // not overlap.
        #[allow(unsafe_code)]
        unsafe {
            std::ptr::copy_nonoverlapping(src.cast::<u8>(), sid.0.as_mut_ptr().cast::<u8>(), len);
        }
        Ok(sid)
    }

    fn equals(&self, other: PSID) -> bool {
        // SAFETY: both point to valid SIDs that live for this call
        // (`other` comes from a security descriptor or ACE still held by
        // the caller); `EqualSid` only reads them.
        #[allow(unsafe_code)]
        let eq = unsafe { EqualSid(self.as_psid(), other) };
        eq != 0
    }
}

/// A handle closed on drop.
pub(crate) struct Handle(pub(crate) HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned open by Windows to this value
        // alone, and is closed exactly once, here.
        #[allow(unsafe_code)]
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// A buffer `LocalFree`d on drop: a security descriptor Windows allocated,
/// from `GetSecurityInfo` (here) or
/// `ConvertStringSecurityDescriptorToSecurityDescriptorW` (the control
/// pipe's, `pipe.rs`).
pub(crate) struct Local(pub(crate) *mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer was allocated by Windows with LocalAlloc
            // (the descriptor `GetSecurityInfo` or
            // `ConvertStringSecurityDescriptorToSecurityDescriptorW`
            // returned, or the string
            // `ConvertSecurityDescriptorToStringSecurityDescriptorW` did;
            // `Local` wraps nothing else) and is freed once, here.
            #[allow(unsafe_code)]
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

/// The owner-only access list: the user and `SYSTEM`, full control, passed
/// on to new files and folders inside. In 8-byte words, room for two ACEs
/// with the largest SIDs.
struct OwnerAcl {
    buf: [u64; 32],
}

impl OwnerAcl {
    fn new(user: &Sid, system: &Sid) -> io::Result<Self> {
        let mut acl = Self { buf: [0; 32] };
        // ACL header (8) + per ACE: header and mask (8) + its SID.
        let size = 8 + (8 + user.byte_len()) + (8 + system.byte_len());
        let room = u32::try_from(std::mem::size_of_val(&acl.buf)).expect("256 bytes");
        if size > room {
            return Err(io::Error::other("access list too large"));
        }
        // SAFETY: `acl.buf` is a writable, 4-byte aligned buffer of at least
        // `size` bytes owned by `acl`; Windows initialises an empty ACL in
        // its first `size` bytes.
        #[allow(unsafe_code)]
        let ok = unsafe { InitializeAcl(acl.as_mut(), size, ACL_REVISION) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        for sid in [user, system] {
            // SAFETY: the ACL was initialised above with room for both ACEs;
            // `sid` is a valid SID alive for the call; Windows copies it in.
            #[allow(unsafe_code)]
            let ok = unsafe {
                AddAccessAllowedAceEx(
                    acl.as_mut(),
                    ACL_REVISION,
                    OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                    FILE_ALL_ACCESS,
                    sid.as_psid(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(acl)
    }

    fn as_mut(&mut self) -> *mut ACL {
        self.buf.as_mut_ptr().cast()
    }

    fn as_ptr(&self) -> *const ACL {
        self.buf.as_ptr().cast()
    }
}

/// `path` as a NUL-terminated wide string in the extended-length form
/// (`\\?\C:\…`, `\\?\UNC\server\share\…`), made absolute first (which
/// also resolves `.` and `..`), so paths past `MAX_PATH` work as they do
/// through std.
fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let abs = std::path::absolute(path)?;
    let w: Vec<u16> = abs.as_os_str().encode_wide().collect();
    if w.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path holds a NUL",
        ));
    }
    let bs = u16::from(b'\\');
    let starts = |pre: &str| {
        let pre: Vec<u16> = pre.encode_utf16().collect();
        w.starts_with(&pre)
    };
    let mut out: Vec<u16> = if starts(r"\\?\") || starts(r"\\.\") {
        Vec::new()
    } else if w.starts_with(&[bs, bs]) {
        // \\server\share\… becomes \\?\UNC\server\share\…
        let mut v: Vec<u16> = r"\\?\UNC".encode_utf16().collect();
        v.extend_from_slice(&w[1..]);
        v.push(0);
        return Ok(v);
    } else {
        r"\\?\".encode_utf16().collect()
    };
    out.extend_from_slice(&w);
    out.push(0);
    Ok(out)
}

/// Opens `path` itself (a link or junction is not followed) with `access`,
/// and returns `None` unless it is a plain directory.
fn open_dir(path: &Path, access: u32) -> io::Result<Option<Handle>> {
    let w = wide(path)?;
    // SAFETY: `w` is a NUL-terminated UTF-16 string alive for the call; no
    // security attributes or template are passed.
    #[allow(unsafe_code)]
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let h = Handle(h);
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value of
    // this plain-data struct.
    #[allow(unsafe_code)]
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `h.0` is the open handle above; `info` is a live local Windows
    // fills in.
    #[allow(unsafe_code)]
    let ok = unsafe { GetFileInformationByHandle(h.0, &raw mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let a = info.dwFileAttributes;
    let plain_dir = a & FILE_ATTRIBUTE_DIRECTORY != 0 && a & FILE_ATTRIBUTE_REPARSE_POINT == 0;
    if !plain_dir {
        return Ok(None);
    }
    if !persistent_acls(&h)? {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the drive keeps no access lists (FAT or exFAT), so the folder can't be made private",
        ));
    }
    Ok(Some(h))
}

/// Whether the file system `h` lives on keeps access lists (as NTFS does)
/// as opposed to FAT and exFAT.
fn persistent_acls(h: &Handle) -> io::Result<bool> {
    let mut flags = 0u32;
    // SAFETY: `h.0` is an open handle; only the flags are asked for (null
    // buffers of size 0 for the names, null for the serial and the
    // component length), and `flags` is a live local.
    #[allow(unsafe_code)]
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            h.0,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut flags,
            std::ptr::null_mut(),
            0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags & FILE_PERSISTENT_ACLS != 0)
}

/// Builds the owner-only security descriptor (owner: this user, protected
/// list: this user and `SYSTEM`) and calls `create` with `SECURITY_ATTRIBUTES`
/// that point to it. The descriptor and everything it points to live on this
/// frame, so they outlive `create` and are gone after it.
fn with_owner_attributes<T>(create: impl FnOnce(&SECURITY_ATTRIBUTES) -> T) -> io::Result<T> {
    let user = Sid::current_user()?;
    let system = Sid::system()?;
    let acl = OwnerAcl::new(&user, &system)?;
    // SAFETY: an all-zero SECURITY_DESCRIPTOR is valid storage for
    // `InitializeSecurityDescriptor`, which sets every field.
    #[allow(unsafe_code)]
    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let psd: *mut c_void = (&raw mut sd).cast();
    // SAFETY: `psd` points to `sd`, an absolute-format descriptor on this
    // frame that outlives every call below and `create`; the owner SID and
    // the ACL it is given (`user`, `acl`) live as long.
    #[allow(unsafe_code)]
    let ok = unsafe {
        InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION) != 0
            && SetSecurityDescriptorOwner(psd, user.as_psid(), 0) != 0
            && SetSecurityDescriptorDacl(psd, 1, acl.as_ptr(), 0) != 0
            && SetSecurityDescriptorControl(psd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0
    };
    if !ok {
        return Err(io::Error::last_os_error());
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: SA_LEN,
        lpSecurityDescriptor: psd,
        bInheritHandle: 0,
    };
    Ok(create(&sa))
}

/// Creates the file `path` owner-only, in the same call that creates it, and
/// returns it open for writing. Refuses a path where anything exists (a file,
/// a folder, a link, even a dangling one): the error is
/// [`io::ErrorKind::AlreadyExists`].
///
/// On a drive that keeps access lists the new file's list is read back and
/// must be owner-only, else the file is removed and this is an error. On a
/// drive that keeps none (FAT, exFAT: a USB stick) nothing can be enforced,
/// as with the mode on Unix, and the file is returned as it is.
///
/// # Errors
///
/// Windows's error, for example when the folder is missing.
pub fn create_owner_only_file(path: &Path) -> io::Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;

    let w = wide(path)?;
    let raw = with_owner_attributes(|sa| {
        // SAFETY: `w` is NUL-terminated and alive; `sa` and the descriptor,
        // SID and ACL it points to are alive for the call; no template.
        // CREATE_NEW fails if anything is there, so no existing file or link
        // is opened.
        #[allow(unsafe_code)]
        unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_GENERIC_WRITE | READ_CONTROL,
                FILE_SHARE_READ,
                std::ptr::from_ref(sa),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        }
    })?;
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let h = Handle(raw);
    let found = match persistent_acls(&h) {
        Ok(true) => check_handle(&h),
        Ok(false) => Ok(OwnerOnly::Yes),
        Err(e) => Err(e),
    };
    match found {
        Ok(OwnerOnly::Yes) => {
            // The handle now belongs to the `File`, which closes it.
            let raw = h.0;
            std::mem::forget(h);
            // SAFETY: `raw` is the open file handle created above, owned by
            // no one else now (its `Handle` was forgotten, not closed).
            #[allow(unsafe_code)]
            let file = unsafe { std::fs::File::from_raw_handle(raw.cast()) };
            Ok(file)
        }
        other => {
            // Not left behind: closed first, then removed by path (a link
            // put there since is removed, never its target).
            drop(h);
            let _ = std::fs::remove_file(path);
            match other {
                Ok(not_yes) => Err(io::Error::other(format!(
                    "the new file is not owner-only: {not_yes:?}"
                ))),
                Err(e) => Err(e),
            }
        }
    }
}

/// Creates the folder `path` owner-only. Returns `Ok(false)` without
/// changing anything if something already exists there (check it with
/// [`owner_only`]).
///
/// # Errors
///
/// Windows's error, for example when the parent folder is missing.
pub fn create_owner_only_dir(path: &Path) -> io::Result<bool> {
    let w = wide(path)?;
    let ok = with_owner_attributes(|sa| {
        // SAFETY: `w` is NUL-terminated and alive; `sa` and the descriptor,
        // SID and ACL it points to are alive for the call.
        #[allow(unsafe_code)]
        unsafe {
            CreateDirectoryW(w.as_ptr(), std::ptr::from_ref(sa))
        }
    })?;
    if ok != 0 {
        // A file system without access lists ignores the descriptor
        // silently; anything other than owner-only is an error.
        let found = owner_only(path);
        if !matches!(found, Ok(OwnerOnly::Yes)) {
            // Not left behind. Removed by path: whatever is there now is
            // only removed if it is an empty folder or a link (never a
            // link's target).
            let _ = std::fs::remove_dir(path);
        }
        return match found? {
            OwnerOnly::Yes => Ok(true),
            other => Err(io::Error::other(format!(
                "the new folder is not owner-only: {other:?}"
            ))),
        };
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(ERROR_ALREADY_EXISTS.cast_signed()) {
        return Ok(false);
    }
    Err(e)
}

/// Whether the existing folder `path` is owner-only (see the module
/// documentation).
///
/// # Errors
///
/// Windows's error when `path` can't be opened or its security read.
pub fn owner_only(path: &Path) -> io::Result<OwnerOnly> {
    let Some(h) = open_dir(path, READ_CONTROL)? else {
        return Ok(OwnerOnly::NotADirectory);
    };
    check_handle(&h)
}

/// The account that owns the file or folder at `path`. An owner may rewrite
/// the access list whatever it says. A link (a junction or a symbolic link)
/// is refused: it can be pointed elsewhere after it was looked at.
///
/// # Errors
///
/// Windows's error when it can't be opened or its owner read.
pub fn owner_of(path: &Path) -> io::Result<crate::UserSid> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::os::windows::io::AsRawHandle as _;
    // `FILE_FLAG_BACKUP_SEMANTICS`, which opening a folder needs, and
    // `FILE_FLAG_OPEN_REPARSE_POINT`, so that a link is seen as one.
    // `FILE_READ_ATTRIBUTES` is for that look.
    let file = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | 0x80)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(path)?;
    // `FILE_ATTRIBUTE_REPARSE_POINT`.
    if file.metadata()?.file_attributes() & 0x400 != 0 {
        return Err(io::Error::other("it is a link to another place"));
    }
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: *mut c_void = std::ptr::null_mut();
    // SAFETY: the handle is open with READ_CONTROL for the whole call; the
    // out pointers are live locals. `owner` points into `sd`, which Windows
    // allocates and which `Local` frees after the last use of `owner`.
    #[allow(unsafe_code)]
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle().cast(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc.cast_signed()));
    }
    let _sd = Local(sd);
    if owner.is_null() {
        return Err(io::Error::other("it has no owner"));
    }
    // SAFETY: `owner` is a SID in the descriptor Windows returned, alive
    // until `_sd` is dropped; `GetLengthSid` reads only that.
    #[allow(unsafe_code)]
    let len = unsafe { GetLengthSid(owner) } as usize;
    // SAFETY: a valid SID is `len` readable bytes from its start.
    #[allow(unsafe_code)]
    let bytes = unsafe { std::slice::from_raw_parts(owner.cast::<u8>(), len) };
    crate::UserSid::from_bytes(bytes).ok_or_else(|| io::Error::other("its owner is not a SID"))
}

/// The access list (DACL) of the file or folder at `path` in SDDL, the
/// `D:` part, as Windows converts it in this process (no program is
/// started). For the permission check, which reads the list with `icacls`
/// (#1497): when icacls' `D:` line for the folder equals this, its answer
/// may be kept and given again while this still reads the same, without
/// another icacls. A link (a junction or a symbolic link) is refused, as in
/// [`owner_of`].
///
/// # Errors
///
/// Windows's error when it can't be opened or its access list read.
pub fn dacl_sddl(path: &Path) -> io::Result<String> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
    };
    // As in `owner_of`: READ_CONTROL and FILE_READ_ATTRIBUTES, a folder
    // opened as one, a link seen as one.
    let file = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | 0x80)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(path)?;
    // `FILE_ATTRIBUTE_REPARSE_POINT`.
    if file.metadata()?.file_attributes() & 0x400 != 0 {
        return Err(io::Error::other("it is a link to another place"));
    }
    let mut sd: *mut c_void = std::ptr::null_mut();
    // SAFETY: the handle is open with READ_CONTROL for the whole call; the
    // only out pointer asked for is `sd`, a live local, which Windows sets
    // to a descriptor it allocates and `Local` frees.
    #[allow(unsafe_code)]
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle().cast(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc.cast_signed()));
    }
    let sd = Local(sd);
    let mut text: *mut u16 = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: `sd.0` is the descriptor Windows returned above, alive until
    // `sd` drops, and only read; `text` and `len` are live locals, and
    // Windows sets `text` to a string it allocates, freed by `Local` below.
    #[allow(unsafe_code)]
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut text,
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let text = Local(text.cast());
    if text.0.is_null() {
        return Err(io::Error::other("its access list has no text"));
    }
    // `len` is the string's length in characters, written as one run; it
    // is read up to the first NUL, whether `len` counts it or not.
    let n = usize::try_from(len).unwrap_or(0);
    // SAFETY: Windows wrote `len` characters at `text`, alive until `text`
    // drops after the copy.
    #[allow(unsafe_code)]
    let wide = unsafe { std::slice::from_raw_parts(text.0.cast::<u16>(), n) };
    let wide = wide.split(|&c| c == 0).next().unwrap_or_default();
    String::from_utf16(wide).map_err(|_| io::Error::other("its access list is not text"))
}

fn check_handle(h: &Handle) -> io::Result<OwnerOnly> {
    let user = Sid::current_user()?;
    let system = Sid::system()?;
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: *mut c_void = std::ptr::null_mut();
    // SAFETY: `h.0` is open with READ_CONTROL; the out pointers are live
    // locals. `owner` and `dacl` point into `sd`, which Windows allocates
    // and which `Local` frees after the last use of either.
    #[allow(unsafe_code)]
    let rc = unsafe {
        GetSecurityInfo(
            h.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            &raw mut dacl,
            std::ptr::null_mut(),
            &raw mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc.cast_signed()));
    }
    let sd = Local(sd);
    // This user, or the Administrators group if this user belongs to it
    // (what an elevated create with default settings gives; such a user
    // could take the folder anyway). For anyone else that group is another
    // account: a folder it owns can be moved under a path they write to.
    let owner_ok = !owner.is_null()
        && (user.equals(owner)
            || (Sid::administrators()?.equals(owner) && Sid::current_user_is_administrator()?));
    if !owner_ok {
        return Ok(OwnerOnly::OwnedByOther);
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `sd.0` is the descriptor Windows returned above, alive until
    // `sd` drops; the out pointers are live locals.
    #[allow(unsafe_code)]
    let ok = unsafe { GetSecurityDescriptorControl(sd.0, &raw mut control, &raw mut revision) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // No list at all allows everyone; an unprotected one takes in its
    // parent's inheritable entries.
    if dacl.is_null() || control & SE_DACL_PROTECTED == 0 {
        return Ok(OwnerOnly::OpenToOthers);
    }
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    let size = u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).expect("small");
    // SAFETY: `dacl` points into `sd`, still alive; `info` is a live local
    // of the size passed.
    #[allow(unsafe_code)]
    let ok = unsafe { GetAclInformation(dacl, (&raw mut info).cast(), size, AclSizeInformation) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    for i in 0..info.AceCount {
        let mut ace: *mut c_void = std::ptr::null_mut();
        // SAFETY: `dacl` is valid (above) and `i` is below its ACE count;
        // Windows sets `ace` to point at the ACE inside the list.
        #[allow(unsafe_code)]
        let ok = unsafe { GetAce(dacl, i, &raw mut ace) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every ACE starts with an ACE_HEADER, and `ace` points at
        // one inside the list, which `sd` keeps alive.
        #[allow(unsafe_code)]
        let header = unsafe { *ace.cast::<ACE_HEADER>() };
        match u32::from(header.AceType) {
            // A deny entry only takes access away.
            t if t == ACCESS_DENIED_ACE_TYPE => {}
            t if t == ACCESS_ALLOWED_ACE_TYPE => {
                // Header and mask (8), then at least a SID's fixed part (8).
                if header.AceSize < 16 {
                    return Ok(OwnerOnly::OpenToOthers);
                }
                // An ACCESS_ALLOWED_ACE: header (4), mask (4), then the SID.
                // SAFETY: an allowed ACE holds its SID at offset 8; `AceSize`
                // (at least 16, checked above) keeps that offset inside the
                // ACE, which lies inside the live list.
                #[allow(unsafe_code)]
                let sid: PSID = unsafe { ace.cast::<u8>().add(8).cast() };
                // SAFETY: the SID's fixed part (8 bytes, holding its
                // sub-authority count) is inside the ACE, as above;
                // `GetLengthSid` reads only that.
                #[allow(unsafe_code)]
                let len = unsafe { GetLengthSid(sid) };
                if u32::from(header.AceSize) < 8 + len {
                    return Ok(OwnerOnly::OpenToOthers);
                }
                if !(user.equals(sid) || system.equals(sid)) {
                    return Ok(OwnerOnly::OpenToOthers);
                }
            }
            // Object, callback and other allow types: not ours, so not
            // owner-only.
            _ => return Ok(OwnerOnly::OpenToOthers),
        }
    }
    Ok(OwnerOnly::Yes)
}

/// Makes the existing folder `path`, which this user owns (or the
/// Administrators group, the user being a member), owner-only: the
/// owner-only list, protected, set on the folder's own handle. Nothing
/// below it is walked or changed (see the module documentation).
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] if `path` is not a plain directory (a
/// file, a link or a junction); [`io::ErrorKind::PermissionDenied`] if
/// another account owns it (it is refused, not taken);
/// [`io::ErrorKind::Unsupported`] on a drive without access lists;
/// otherwise Windows's error.
pub fn make_owner_only(path: &Path) -> io::Result<()> {
    let Some(h) = open_dir(path, READ_CONTROL | WRITE_DAC)? else {
        return Err(not_a_dir());
    };
    if check_handle(&h)? == OwnerOnly::OwnedByOther {
        return Err(owned_by_other());
    }
    let user = Sid::current_user()?;
    let system = Sid::system()?;
    let acl = OwnerAcl::new(&user, &system)?;
    // SAFETY: an all-zero SECURITY_DESCRIPTOR is valid storage for
    // `InitializeSecurityDescriptor`, which sets every field.
    #[allow(unsafe_code)]
    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let psd: *mut c_void = (&raw mut sd).cast();
    // SAFETY: `psd` points to `sd`, an absolute-format descriptor on this
    // frame; the ACL it is given lives until after the set below, and
    // `h.0` is open with WRITE_DAC. `SetKernelObjectSecurity` changes this
    // handle's object only (no walk of the folder's children).
    #[allow(unsafe_code)]
    let ok = unsafe {
        InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION) != 0
            && SetSecurityDescriptorDacl(psd, 1, acl.as_ptr(), 0) != 0
            && SetSecurityDescriptorControl(psd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0
            && SetKernelObjectSecurity(
                h.0,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                psd,
            ) != 0
    };
    if !ok {
        return Err(io::Error::last_os_error());
    }
    match check_handle(&h)? {
        OwnerOnly::Yes => Ok(()),
        other => Err(io::Error::other(format!(
            "the access list did not take: {other:?}"
        ))),
    }
}

/// The error [`make_owner_only`] and [`ensure_owner_only_dir`] give for a
/// folder another account owns; [`is_owned_by_other`] tells it apart from
/// any other "access denied".
#[derive(Debug)]
struct OwnedByOtherError;

impl std::fmt::Display for OwnedByOtherError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the folder belongs to another account")
    }
}

impl std::error::Error for OwnedByOtherError {}

fn owned_by_other() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, OwnedByOtherError)
}

/// Whether `e` is the refusal of a folder another account owns (not any
/// other "access denied", such as a folder whose list shuts this user out).
#[must_use]
pub fn is_owned_by_other(e: &io::Error) -> bool {
    e.get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<OwnedByOtherError>)
}

fn not_a_dir() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "not a plain directory (a file, link or junction)",
    )
}

/// Makes sure `path` is an owner-only folder: creates it so if missing, and
/// makes an existing one this user owns (as [`owner_only`] counts owners)
/// owner-only. Returns whether it
/// created it.
///
/// # Errors
///
/// As [`make_owner_only`] (another account's folder is refused); a missing
/// parent folder is Windows's error.
pub fn ensure_owner_only_dir(path: &Path) -> io::Result<bool> {
    if create_owner_only_dir(path)? {
        return Ok(true);
    }
    match owner_only(path)? {
        OwnerOnly::Yes => Ok(false),
        OwnerOnly::NotADirectory => Err(not_a_dir()),
        OwnerOnly::OwnedByOther => Err(owned_by_other()),
        OwnerOnly::OpenToOthers => make_owner_only(path).map(|()| false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn icacls(path: &Path, args: &[&str]) {
        let st = Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .unwrap();
        assert!(st.status.success(), "{st:?}");
    }

    /// What `icacls` lists for `path`, lowercased; the call must succeed, so
    /// a failed call can't pass a "does not contain" assertion.
    fn acl_text(path: &Path) -> String {
        let out = Command::new("icacls").arg(path).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
        assert!(!text.trim().is_empty(), "icacls listed nothing: {out:?}");
        text
    }

    #[test]
    fn a_new_file_and_folder_are_owned_by_this_account_and_a_link_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, "x").unwrap();
        let me = crate::current_user().unwrap().to_string();
        for path in [dir.path(), file.as_path()] {
            let owner = super::owner_of(path).unwrap().to_string();
            // An elevated process's files belong to the Administrators.
            assert!(owner == me || owner == "S-1-5-32-544", "{owner}");
        }
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = dir.path().join("link");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success());
        assert!(super::owner_of(&link).is_err());
    }

    #[test]
    fn a_created_folder_is_owner_only_and_children_inherit_it() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("d");
        assert!(create_owner_only_dir(&dir).unwrap());
        assert_eq!(owner_only(&dir).unwrap(), OwnerOnly::Yes);
        assert!(!create_owner_only_dir(&dir).unwrap(), "already there");
        let child = dir.join("c");
        std::fs::create_dir(&child).unwrap();
        // The child inherits (so its list is not protected), but every
        // entry it got is the user's or SYSTEM's.
        let text = acl_text(&child);
        assert!(
            !text.contains("everyone") && !text.contains("users:"),
            "{text}"
        );
    }

    // Windows says AlreadyExists for a file but PermissionDenied for a folder or
    // junction at the path; either way it was refused, not followed.
    fn refused(k: io::ErrorKind) -> bool {
        matches!(
            k,
            io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
        )
    }

    #[test]
    fn a_created_file_is_owner_only_and_never_over_something() {
        use std::io::Write as _;
        let base = tempfile::tempdir().unwrap();
        let path = base.path().join("f.txt");
        let mut f = create_owner_only_file(&path).unwrap();
        f.write_all(b"hello").unwrap();
        f.sync_all().unwrap();
        drop(f);
        assert_eq!(std::fs::read(&path).unwrap(), b"hello");
        // Protected, and every entry is the user's or SYSTEM's (by SID, so
        // the system language doesn't matter).
        let text = acl_text(&path);
        assert!(
            !text.contains("everyone") && !text.contains("users:") && !text.contains("(i)"),
            "{text}"
        );
        // A second create, over the file or over a folder, is refused.
        assert!(refused(create_owner_only_file(&path).unwrap_err().kind()));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"hello",
            "the file is untouched"
        );
        assert!(refused(
            create_owner_only_file(base.path()).unwrap_err().kind()
        ));
        // A missing folder is Windows's error, and nothing is made.
        let deep = base.path().join("missing").join("f.txt");
        assert!(create_owner_only_file(&deep).is_err());
    }

    #[test]
    fn a_created_file_does_not_take_the_folders_open_list() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        // Everyone may read what is made in this folder.
        icacls(&dir, &["/grant", "*S-1-1-0:(OI)(CI)(R)"]);
        let path = dir.join("f.txt");
        drop(create_owner_only_file(&path).unwrap());
        let text = acl_text(&path);
        assert!(!text.contains("everyone"), "{text}");
    }

    /// A link at the path, live or dangling, is refused (`CREATE_NEW` finds
    /// the link itself) and is not followed: the target is left alone.
    /// Junctions need no privilege, unlike file symbolic links.
    #[test]
    fn a_live_or_dangling_link_at_the_path_is_refused_and_not_followed() {
        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("t");
        std::fs::create_dir(&target).unwrap();
        let link = base.path().join("l");
        let st = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(st.status.success(), "{st:?}");
        // Live.
        assert!(refused(create_owner_only_file(&link).unwrap_err().kind()));
        assert!(
            std::fs::read_dir(&target).unwrap().next().is_none(),
            "nothing was made in the target"
        );
        // Dangling: the target folder is gone.
        std::fs::remove_dir(&target).unwrap();
        assert!(refused(create_owner_only_file(&link).unwrap_err().kind()));
        assert!(!target.exists(), "the target was not created through it");
        // A file symbolic link, where this account may make one (it takes
        // developer mode or elevation): the file it points to is untouched.
        let real = base.path().join("real.txt");
        std::fs::write(&real, b"keep").unwrap();
        let sym = base.path().join("s.txt");
        if std::os::windows::fs::symlink_file(&real, &sym).is_ok() {
            assert_eq!(
                create_owner_only_file(&sym).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(std::fs::read(&real).unwrap(), b"keep");
            std::fs::remove_file(&real).unwrap();
            assert_eq!(
                create_owner_only_file(&sym).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists,
                "dangling"
            );
            assert!(!real.exists(), "the target was not created through it");
        }
    }

    #[test]
    fn an_added_entry_is_seen_and_repaired() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("d");
        assert!(create_owner_only_dir(&dir).unwrap());
        // S-1-1-0 is Everyone, by SID so the system language doesn't matter.
        icacls(&dir, &["/grant", "*S-1-1-0:(R)"]);
        assert_eq!(owner_only(&dir).unwrap(), OwnerOnly::OpenToOthers);
        make_owner_only(&dir).unwrap();
        assert_eq!(owner_only(&dir).unwrap(), OwnerOnly::Yes);
    }

    #[test]
    fn an_inheriting_folder_is_not_owner_only_until_made_so() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(owner_only(&dir).unwrap(), OwnerOnly::OpenToOthers);
        make_owner_only(&dir).unwrap();
        assert_eq!(owner_only(&dir).unwrap(), OwnerOnly::Yes);
    }

    #[test]
    fn a_junction_or_file_is_refused() {
        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("t");
        assert!(create_owner_only_dir(&target).unwrap());
        let junction = base.path().join("j");
        let st = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .unwrap();
        assert!(st.status.success(), "{st:?}");
        assert_eq!(owner_only(&junction).unwrap(), OwnerOnly::NotADirectory);
        assert_eq!(
            make_owner_only(&junction).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let file = base.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(owner_only(&file).unwrap(), OwnerOnly::NotADirectory);
        assert_eq!(
            ensure_owner_only_dir(&junction).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn making_a_folder_owner_only_leaves_its_children_alone() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        let child = dir.join("c");
        std::fs::create_dir(&child).unwrap();
        make_owner_only(&dir).unwrap();
        assert_eq!(owner_only(&dir).unwrap(), OwnerOnly::Yes);
        // Not walked: the child still inherits what it had (unprotected).
        assert_eq!(owner_only(&child).unwrap(), OwnerOnly::OpenToOthers);
    }

    #[test]
    fn a_path_past_max_path_works() {
        let base = tempfile::tempdir().unwrap();
        let mut dir = base.path().to_path_buf();
        for i in 0..6 {
            dir.push(format!("{i}{}", "a".repeat(60)));
            assert!(create_owner_only_dir(&dir).unwrap());
        }
        assert!(dir.as_os_str().len() > 300);
        assert_eq!(owner_only(&dir).unwrap(), OwnerOnly::Yes);
    }

    /// Callers tell the owned-by-another-account refusal apart from every
    /// other "access denied" (a folder whose list shuts this user out, a
    /// parent it can't create in): only the first is owned-by-other, and it
    /// keeps the `PermissionDenied` kind.
    #[test]
    fn only_the_other_account_refusal_is_owned_by_other() {
        let e = owned_by_other();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(is_owned_by_other(&e));
        for other in [
            io::Error::from(io::ErrorKind::PermissionDenied),
            io::Error::from_raw_os_error(5), // ERROR_ACCESS_DENIED
            io::Error::new(io::ErrorKind::PermissionDenied, "access denied"),
            not_a_dir(),
        ] {
            assert!(!is_owned_by_other(&other), "{other}");
        }
    }

    /// The membership check agrees with the groups Windows lists for this
    /// process (`whoami /groups`, by SID so the language doesn't matter);
    /// where the process is a member, a folder the Administrators group
    /// owns, with the owner-only list, is owner-only (when it may set that
    /// owner: elevated). The other direction, a non-member refusing such a
    /// folder, needs a second account and is not run here.
    #[test]
    fn the_administrators_owner_counts_only_for_a_member() {
        let out = Command::new("whoami").arg("/groups").output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let listed = String::from_utf8_lossy(&out.stdout).contains("S-1-5-32-544");
        let member = Sid::current_user_is_administrator().unwrap();
        assert_eq!(member, listed);
        if !member {
            return;
        }
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("d");
        assert!(create_owner_only_dir(&dir).unwrap());
        // Setting another owner needs elevation; without it the case is
        // not reachable here.
        let set = Command::new("icacls")
            .arg(&dir)
            .args(["/setowner", "*S-1-5-32-544"])
            .output()
            .unwrap();
        if set.status.success() {
            assert_eq!(owner_only(&dir).unwrap(), OwnerOnly::Yes);
        }
    }

    #[test]
    fn ensure_creates_or_repairs() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("d");
        assert!(ensure_owner_only_dir(&dir).unwrap(), "created");
        assert!(!ensure_owner_only_dir(&dir).unwrap(), "already owner-only");
        icacls(&dir, &["/grant", "*S-1-1-0:(R)"]);
        assert!(!ensure_owner_only_dir(&dir).unwrap());
        assert_eq!(owner_only(&dir).unwrap(), OwnerOnly::Yes, "repaired");
    }
}
