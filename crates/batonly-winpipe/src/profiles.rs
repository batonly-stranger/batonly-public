//! What the elevated uninstall step needs to clean up after every account
//! (#1480): the computer's list of user profiles, whether this process runs
//! elevated, and the removal of one plain file that follows no link.
//!
//! The profiles come from the registry's `ProfileList` (written by Windows,
//! changed only by administrators), never from `USERPROFILE`, which in the
//! Windows Installer service is `C:\Users\Default`.

use std::ffi::{OsString, c_void};
use std::io;
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Component, Path, PathBuf};

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TokenElevation};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileDispositionInfo, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    OPEN_EXISTING, SetFileInformationByHandle, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ,
    RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

use crate::acl::Handle;

const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

fn win32(code: u32) -> io::Error {
    // A WIN32_ERROR fits in an i32 as Windows' own error numbers do.
    io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
}

/// An open registry key, closed on drop.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened by `RegOpenKeyExW` for this value alone
        // and is closed exactly once, here.
        #[allow(unsafe_code)]
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

/// Every entry of the registry's `ProfileList`: the name of its key (a SID
/// in text, or whatever else is there; the caller checks it) and its
/// `ProfileImagePath` exactly as stored, with no variable expanded. An entry
/// without a readable path is left out.
///
/// # Errors
///
/// Windows's error when the list itself cannot be opened or read.
pub fn profile_list() -> io::Result<Vec<(String, OsString)>> {
    let mut key: HKEY = std::ptr::null_mut();
    let name = wide(PROFILE_LIST.as_ref());
    // SAFETY: `name` is NUL-terminated and lives for the call; `key` is a
    // live local Windows writes one key handle into, then owned by `Key`.
    #[allow(unsafe_code)]
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            name.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &raw mut key,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(win32(rc));
    }
    let key = Key(key);
    let mut found = Vec::new();
    for index in 0u32.. {
        // A key name is at most 255 characters.
        let mut sub = [0u16; 256];
        let mut len = 256u32;
        // SAFETY: `key.0` is open for the call; `sub` is a writable buffer of
        // `len` characters owned by this frame; the other pointers are null
        // (not asked for).
        #[allow(unsafe_code)]
        let rc = unsafe {
            RegEnumKeyExW(
                key.0,
                index,
                sub.as_mut_ptr(),
                &raw mut len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc != ERROR_SUCCESS {
            return Err(win32(rc));
        }
        let sub = &sub[..usize::try_from(len).unwrap_or(0).min(sub.len())];
        let Some(path) = image_path(&key, sub) else {
            continue;
        };
        found.push((String::from_utf16_lossy(sub), path));
    }
    Ok(found)
}

/// `ProfileImagePath` under the subkey `sub` of `key`, unexpanded.
fn image_path(key: &Key, sub: &[u16]) -> Option<OsString> {
    let sub: Vec<u16> = sub.iter().copied().chain(Some(0)).collect();
    let value = wide("ProfileImagePath".as_ref());
    // A path of up to 32767 characters and its NUL, in bytes.
    let mut buf = vec![0u16; 32_768];
    let mut bytes = u32::try_from(buf.len() * 2).ok()?;
    // SAFETY: `key.0` is open for the call; `sub` and `value` are
    // NUL-terminated and live for it; `buf` is writable for `bytes` bytes
    // and owned by this frame; the type is not asked for.
    #[allow(unsafe_code)]
    let rc = unsafe {
        RegGetValueW(
            key.0,
            sub.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast::<c_void>(),
            &raw mut bytes,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let chars = (usize::try_from(bytes).ok()? / 2).min(buf.len());
    let text = &buf[..chars];
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    Some(OsString::from_wide(&text[..end]))
}

/// The Windows folder of the whole computer (`GetSystemWindowsDirectoryW`),
/// for a profile path that starts with `%SystemRoot%`: never the
/// surroundings' variables.
///
/// # Errors
///
/// Windows's error when it cannot be read.
pub fn windows_dir() -> io::Result<PathBuf> {
    let mut buf = [0u16; 261];
    let cap = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: `buf` is a writable buffer of `cap` characters owned by this
    // frame.
    #[allow(unsafe_code)]
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), cap) };
    if n == 0 || n >= cap {
        return Err(io::Error::last_os_error());
    }
    let n = usize::try_from(n).unwrap_or(0);
    Ok(PathBuf::from(OsString::from_wide(&buf[..n])))
}

/// The folder Batonly is installed in, from the installer's own registry
/// value `Folder` (`HKLM\Software\Batonly\Installer`, written by
/// connector-task.wxs): where this install's desktop app
/// (`batonly-desktop.exe`) lives, so the installer's `stop` step ends only
/// that app's process (C109 #1943).
///
/// # Errors
///
/// Windows's error when the value cannot be read.
pub fn install_folder() -> io::Result<PathBuf> {
    let key = wide("Software\\Batonly\\Installer".as_ref());
    let value = wide("Folder".as_ref());
    // A path of up to 32767 characters and its NUL, in bytes.
    let mut buf = vec![0u16; 32_768];
    let mut bytes = u32::try_from(buf.len() * 2).unwrap_or(u32::MAX);
    // SAFETY: `key` and `value` are NUL-terminated and live for the call;
    // `buf` is writable for `bytes` bytes and owned by this frame; the type
    // is not asked for. Read from HKLM, so it is this computer's install,
    // whatever this process's own folder is.
    #[allow(unsafe_code)]
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast::<c_void>(),
            &raw mut bytes,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(win32(rc));
    }
    let chars = (usize::try_from(bytes).unwrap_or(0) / 2).min(buf.len());
    let text = &buf[..chars];
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    Ok(PathBuf::from(OsString::from_wide(&text[..end])))
}

/// Whether this process runs elevated (`TokenElevation`).
///
/// # Errors
///
/// Windows's error when the token cannot be read.
pub fn is_elevated() -> io::Result<bool> {
    let token = crate::pipe::open_token(None)?;
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let size = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(0);
    let mut needed = 0u32;
    // SAFETY: `token.0` is open with TOKEN_QUERY for the call; `elevation`
    // is a live local of exactly `size` bytes; `needed` is a live local.
    #[allow(unsafe_code)]
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            (&raw mut elevation).cast::<c_void>(),
            size,
            &raw mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(elevation.TokenIsElevated != 0)
}

/// Remove the file at `path` only if it is one plain file there: not a
/// folder, not a link of any kind, with no other name (hard link), reached
/// through no link, junction or mount point on the way. `Ok(false)` when
/// there is nothing at `path`.
///
/// The file is opened without following a link at its own name, checked
/// through that handle (the path Windows resolved it to must be `path`
/// itself), and removed through the same handle, so nothing swapped in after
/// the check is removed.
///
/// # Errors
///
/// Anything else at `path`, or Windows's error.
pub fn remove_plain_file(path: &Path) -> io::Result<bool> {
    let refuse = |why: &str| {
        Err(io::Error::other(format!(
            "{} was left: {why}",
            path.display()
        )))
    };
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return refuse("not a plain absolute path");
    }
    let name = wide(path.as_os_str());
    // SAFETY: `name` is NUL-terminated and lives for the call; no security
    // attributes or template are given. The handle returned is owned by
    // `Handle` alone.
    #[allow(unsafe_code)]
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            DELETE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        let e = io::Error::last_os_error();
        let gone = [ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND]
            .iter()
            .any(|&c| e.raw_os_error() == i32::try_from(c).ok());
        return if gone { Ok(false) } else { Err(e) };
    }
    let file = Handle(raw);
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is valid (plain
    // integers).
    #[allow(unsafe_code)]
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file.0` is open for the call; `info` is a live local Windows
    // fills.
    #[allow(unsafe_code)]
    let ok = unsafe { GetFileInformationByHandle(file.0, &raw mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return refuse("it is a folder or a link");
    }
    if info.nNumberOfLinks != 1 {
        return refuse("it has another name (a hard link)");
    }
    let mut real = vec![0u16; 32_768];
    let cap = u32::try_from(real.len()).unwrap_or(0);
    // SAFETY: `file.0` is open for the call; `real` is writable for `cap`
    // characters and owned by this frame.
    #[allow(unsafe_code)]
    let n = unsafe {
        GetFinalPathNameByHandleW(
            file.0,
            real.as_mut_ptr(),
            cap,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    };
    if n == 0 || n >= cap {
        return Err(io::Error::last_os_error());
    }
    let real = String::from_utf16_lossy(&real[..usize::try_from(n).unwrap_or(0)]);
    if !same_path(&real, &path.to_string_lossy()) {
        return refuse("it is reached through a link, junction or mount point");
    }
    let dispose = FILE_DISPOSITION_INFO { DeleteFile: true };
    let size = u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(0);
    // SAFETY: `file.0` is open with DELETE for the call; `dispose` is a live
    // local of `size` bytes Windows only reads.
    #[allow(unsafe_code)]
    let ok = unsafe {
        SetFileInformationByHandle(
            file.0,
            FileDispositionInfo,
            (&raw const dispose).cast::<c_void>(),
            size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // Removed when `file` is closed.
    Ok(true)
}

/// Whether the path Windows resolved a handle to (`\\?\C:\…`) is `asked`,
/// letter case aside. Anything else (another folder, a network path, a
/// short name) is not.
fn same_path(resolved: &str, asked: &str) -> bool {
    let strip = |p: &str| {
        p.strip_prefix(r"\\?\")
            .map_or_else(|| p.to_owned(), str::to_owned)
    };
    let (resolved, asked) = (strip(resolved), strip(asked));
    // Only ASCII letters are folded: Unicode's lower case is not NTFS's
    // (the Kelvin sign is a `k` to one and not the other), and a name that
    // differs in any other letter is not taken for the same.
    !resolved.starts_with("UNC\\") && resolved.eq_ignore_ascii_case(&asked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resolved_path_is_the_same_only_when_it_names_the_asked_one() {
        let asked = r"C:\Users\tuser\AppData\Local\BatonlyConnector\sign-in-task.txt";
        assert!(same_path(
            r"\\?\c:\users\TUSER\AppData\Local\BatonlyConnector\sign-in-task.txt",
            asked
        ));
        assert!(!same_path(
            r"\\?\C:\Windows\System32\sign-in-task.txt",
            asked
        ));
        // Unicode's lower case is not NTFS's: the Kelvin sign is no `k`.
        assert!(!same_path("\\\\?\\C:\\\u{212A}\\x", r"C:\k\x"));
        assert!(!same_path(
            r"\\?\UNC\host\share\sign-in-task.txt",
            r"UNC\host\share\sign-in-task.txt"
        ));
    }

    #[test]
    fn a_plain_file_is_removed_and_a_link_or_folder_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sign-in-task.txt");
        std::fs::write(&file, "x").unwrap();
        let real = std::fs::canonicalize(&file).unwrap();
        // Through its own resolved name it goes.
        let plain = PathBuf::from(real.to_string_lossy().trim_start_matches(r"\\?\"));
        assert!(remove_plain_file(&plain).unwrap());
        assert!(!plain.exists());
        assert!(!remove_plain_file(&plain).unwrap());
        // A folder at the name stays.
        std::fs::create_dir(&plain).unwrap();
        assert!(remove_plain_file(&plain).is_err());
        assert!(plain.is_dir());
    }
}
