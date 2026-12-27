//! The full name of this process's Windows user, for the owner's name an
//! invite link carries (C12, #1413; N15). The connector takes the first
//! word of it; the computer's own name is never read.
//!
//! Two places are asked, in order: the local account database
//! (`NetUserGetInfo`, level 10: a local account, and a Microsoft account
//! signed in on this computer, which Windows keeps as a local account with
//! the Microsoft account's name), then the directory for a domain account
//! (`GetUserNameExW` with `NameDisplay`). A local account made without a
//! full name, as "Add someone else" without a Microsoft account makes it,
//! has none, and `None` is the answer: no fallback is picked here.
//! [`login`] gives the login name, only for the connector to tell a full
//! name that is the login name again (which is no name).

use std::ffi::c_void;

use windows_sys::Win32::NetworkManagement::NetManagement::{
    NERR_Success, NetApiBufferFree, NetUserGetInfo, UNLEN, USER_INFO_10,
};
use windows_sys::Win32::Security::Authentication::Identity::{GetUserNameExW, NameDisplay};
use windows_sys::Win32::System::WindowsProgramming::GetUserNameW;

/// The longest display name read from the directory, in characters.
const DISPLAY_MAX: u32 = 1024;

/// This process's user's full name, or `None` when Windows holds none or
/// cannot be asked. Never the account's login name and never the
/// computer's name.
#[must_use]
pub fn full_name() -> Option<String> {
    local_full_name().or_else(domain_display_name)
}

/// This process's user's login name (`GetUserNameW`), or `None` when it
/// cannot be read. Only to compare with: a full name that is the login
/// name again is no name (Dee, 16 Dec); it is never a name friends see.
#[must_use]
pub fn login() -> Option<String> {
    let name = login_name()?;
    // Without the terminating zero `GetUserNameW` counted.
    let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    from_wide(&name[..end])
}

fn from_wide(buf: &[u16]) -> Option<String> {
    let s = String::from_utf16(buf).ok()?;
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

fn login_name() -> Option<Vec<u16>> {
    let mut buf = [0u16; UNLEN as usize + 1];
    let mut len = UNLEN + 1;
    // SAFETY: `buf` is a live local of `len` characters, the only memory
    // Windows writes through the first pointer; `len` is a live local it
    // writes one value into. Both are read only after the call returns.
    #[allow(unsafe_code)]
    let ok = unsafe { GetUserNameW(buf.as_mut_ptr(), &raw mut len) };
    if ok == 0 || len == 0 {
        return None;
    }
    // On success `len` counts the terminating zero, which is kept.
    let len = usize::try_from(len).ok()?.min(buf.len());
    Some(buf[..len].to_vec())
}

fn local_full_name() -> Option<String> {
    let name = login_name()?;
    if name.last() != Some(&0) {
        return None;
    }
    let mut info: *mut u8 = std::ptr::null_mut();
    // SAFETY: `name` is a zero-terminated wide string that lives for the
    // call; a null server name is this computer. Windows allocates the
    // buffer it writes `info` to, which is freed below exactly once.
    #[allow(unsafe_code)]
    let status = unsafe { NetUserGetInfo(std::ptr::null(), name.as_ptr(), 10, &raw mut info) };
    if status != NERR_Success || info.is_null() {
        if !info.is_null() {
            // SAFETY: allocated by `NetUserGetInfo`, freed once.
            #[allow(unsafe_code)]
            unsafe {
                NetApiBufferFree(info.cast::<c_void>());
            }
        }
        return None;
    }
    // SAFETY: on success `info` points to a `USER_INFO_10` that Windows
    // allocated (`NetApiBufferAllocate` memory, aligned for any structure
    // it returns), whose `usri10_full_name` is null or a zero-terminated
    // wide string in the same allocation; both are read before it is freed.
    #[allow(unsafe_code, clippy::cast_ptr_alignment)]
    let full = unsafe {
        let rec = &*info.cast::<USER_INFO_10>();
        let p = rec.usri10_full_name;
        if p.is_null() {
            None
        } else {
            let mut n = 0usize;
            while n < 4096 && *p.add(n) != 0 {
                n += 1;
            }
            from_wide(std::slice::from_raw_parts(p, n))
        }
    };
    // SAFETY: allocated by `NetUserGetInfo`, freed once, not read after.
    #[allow(unsafe_code)]
    unsafe {
        NetApiBufferFree(info.cast::<c_void>());
    }
    full
}

fn domain_display_name() -> Option<String> {
    let mut buf = vec![0u16; DISPLAY_MAX as usize + 1];
    let mut len = DISPLAY_MAX + 1;
    // SAFETY: `buf` is a live buffer of `len` characters, the only memory
    // Windows writes through the pointer; `len` is a live local it writes
    // one value into.
    #[allow(unsafe_code)]
    let ok = unsafe { GetUserNameExW(NameDisplay, buf.as_mut_ptr(), &raw mut len) };
    if !ok {
        return None;
    }
    // On success `len` counts the characters without the terminating zero.
    let len = usize::try_from(len).ok()?.min(buf.len());
    from_wide(&buf[..len])
}

#[cfg(test)]
mod tests {
    /// The call runs on a real Windows account and gives either a name with
    /// something drawn in it, or none.
    #[test]
    fn the_full_name_is_a_name_or_none() {
        if let Some(n) = super::full_name() {
            assert_ne!(n.trim(), "");
            assert!(!n.contains('\0'));
        }
    }

    /// A process always runs as some account: its login name is there,
    /// with no terminating zero.
    #[test]
    fn the_login_name_is_read() {
        let l = super::login().expect("a login name");
        assert_ne!(l.trim(), "");
        assert!(!l.contains('\0'));
    }
}
