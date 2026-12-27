//! Starting the app through Explorer's shell (#1481).
//!
//! The icon runs in the sign-in task's job, which on Windows 10 and later
//! does not let a child leave it. A program Explorer starts is Explorer's
//! child: never in that job, so ending the task (turning sharing off) can't
//! end it. Explorer is asked through its desktop window's automation object,
//! the documented way to have the shell start a program (Raymond Chen, "How
//! can I launch an unelevated process from my elevated process, redux"):
//!
//! `ShellWindows` → `FindWindowSW(desktop)` → `IServiceProvider` →
//! `QueryService(SID_STopLevelBrowser, IShellBrowser)` →
//! `QueryActiveShellView` → `GetItemObject(background, IDispatch)` →
//! `IShellFolderViewDual::Application` → `IShellDispatch2::ShellExecute`.
//!
//! `windows-sys` has the functions and constants but not the COM interfaces;
//! the few methods used are called through their vtable slots, the slot
//! numbers taken from the `windows` crate's definitions of these interfaces
//! (each one: `IUnknown`'s 3, `IDispatch`'s 4, `IOleWindow`'s 2, then the
//! interface's own in declaration order).
//!
//! Called on its own thread: it makes that thread a single-threaded
//! apartment for the call and leaves it again.

use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::ptr::NonNull;

use windows_sys::Win32::Foundation::{SysAllocString, SysFreeString};
use windows_sys::Win32::System::Com::{
    CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    CoAllowSetForegroundWindow, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::Variant::{VARIANT, VT_BSTR, VT_I4};
use windows_sys::Win32::UI::Shell::{
    CSIDL_DESKTOP, SID_STopLevelBrowser, SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH,
    ShellWindows,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows_sys::core::{BSTR, GUID, HRESULT};

const IID_ISHELLWINDOWS: GUID = GUID::from_u128(0x85cb_6900_4d95_11cf_960c_0080_c7f4_ee85);
const IID_ISERVICEPROVIDER: GUID = GUID::from_u128(0x6d51_40c1_7436_11ce_8034_00aa_0060_09fa);
const IID_ISHELLBROWSER: GUID = GUID::from_u128(0x0002_14e2_0000_0000_c000_0000_0000_0046);
const IID_IDISPATCH: GUID = GUID::from_u128(0x0002_0400_0000_0000_c000_0000_0000_0046);
const IID_ISHELLFOLDERVIEWDUAL: GUID = GUID::from_u128(0xe7a1_af80_4d96_11cf_960c_0080_c7f4_ee85);
const IID_ISHELLDISPATCH2: GUID = GUID::from_u128(0xa4c6_892c_3ba9_11d2_9dea_00c0_4fb1_6162);

/// Vtable slots (see the module's documentation).
const QUERY_INTERFACE: usize = 0;
const RELEASE: usize = 2;
/// `IServiceProvider::QueryService`: `IUnknown` + 0.
const QUERY_SERVICE: usize = 3;
/// `IShellWindows::FindWindowSW`: `IDispatch` + 8 (`Count`, `Item`,
/// `_NewEnum`, `Register`, `RegisterPending`, `Revoke`, `OnNavigate`,
/// `OnActivated`).
const FIND_WINDOW_SW: usize = 15;
/// `IShellBrowser::QueryActiveShellView`: `IOleWindow` + 10.
const QUERY_ACTIVE_SHELL_VIEW: usize = 15;
/// `IShellView::GetItemObject`: `IOleWindow` + 10.
const GET_ITEM_OBJECT: usize = 15;
/// `IShellFolderViewDual::Application`: `IDispatch` + 0.
const GET_APPLICATION: usize = 7;
/// `IShellDispatch2::ShellExecute`: `IDispatch` + `IShellDispatch`'s 23 +
/// `IsRestricted`.
const SHELL_EXECUTE: usize = 31;

const RPC_E_CHANGED_MODE: HRESULT = 0x8001_0106_u32.cast_signed();

type QueryInterfaceFn =
    unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT;
type ReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;
type QueryServiceFn =
    unsafe extern "system" fn(*mut c_void, *const GUID, *const GUID, *mut *mut c_void) -> HRESULT;
type FindWindowSwFn = unsafe extern "system" fn(
    *mut c_void,
    *const VARIANT,
    *const VARIANT,
    i32,
    *mut i32,
    i32,
    *mut *mut c_void,
) -> HRESULT;
type OutObjectFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT;
type GetItemObjectFn =
    unsafe extern "system" fn(*mut c_void, u32, *const GUID, *mut *mut c_void) -> HRESULT;
type ShellExecuteFn =
    unsafe extern "system" fn(*mut c_void, BSTR, VARIANT, VARIANT, VARIANT, VARIANT) -> HRESULT;

/// Ask Explorer to start `file` with `args` (empty: none) in `dir`.
///
/// # Errors
/// COM could not be used on this thread, Explorer's desktop is not there
/// (no shell running), or one of the calls failed: the step and its code.
pub fn open(file: &Path, args: &str, dir: &Path) -> io::Result<()> {
    #[allow(unsafe_code)]
    // SAFETY: a null reserved pointer and a valid flag set; called on this
    // (fresh) thread, undone below only when it succeeded.
    let hr = unsafe {
        CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).cast_unsigned(),
        )
    };
    if hr < 0 && hr != RPC_E_CHANGED_MODE {
        return Err(failed("COM could not be started", hr));
    }
    // Every interface is released inside, before COM is left.
    let result = execute(file, args, dir);
    if hr >= 0 {
        #[allow(unsafe_code)]
        // SAFETY: pairs the successful CoInitializeEx above, on this thread.
        unsafe {
            CoUninitialize();
        }
    }
    result
}

fn execute(file: &Path, args: &str, dir: &Path) -> io::Result<()> {
    let windows = create_shell_windows()?;
    let desktop = find_desktop(&windows)?;
    let provider = desktop.query(&IID_ISERVICEPROVIDER, "the desktop's services")?;
    let browser = query_service(&provider)?;
    let view = out_object(&browser, QUERY_ACTIVE_SHELL_VIEW, "the desktop's view")?;
    let background = item_object(&view)?;
    let folder_view = background.query(&IID_ISHELLFOLDERVIEWDUAL, "the desktop's folder view")?;
    let app = out_object(
        &folder_view,
        GET_APPLICATION,
        "the shell's application object",
    )?;
    let shell = app.query(&IID_ISHELLDISPATCH2, "the shell's ShellExecute")?;
    shell_execute(&shell, file, args, dir)
}

/// One COM interface pointer, released once when dropped.
struct Com(NonNull<c_void>);

impl Com {
    /// Take ownership of `p` (one reference); `None` when null.
    fn new(p: *mut c_void) -> Option<Self> {
        NonNull::new(p).map(Self)
    }

    fn raw(&self) -> *mut c_void {
        self.0.as_ptr()
    }

    /// The method in vtable slot `i`, as the function type `F`.
    ///
    /// # Safety
    /// The object's interface must have a method in slot `i` whose
    /// signature is `F` (a plain `extern "system"` function pointer).
    #[allow(unsafe_code)]
    unsafe fn slot<F: Copy>(&self, i: usize) -> F {
        const { assert!(size_of::<F>() == size_of::<*const c_void>()) };
        // SAFETY: a COM object's first field is its vtable pointer, a table
        // of function pointers holding at least slot `i` (the caller's
        // promise); `F` is a function pointer of that slot's signature.
        unsafe {
            let vtbl = *self.raw().cast::<*const *const c_void>();
            let f = *vtbl.add(i);
            std::mem::transmute_copy::<*const c_void, F>(&f)
        }
    }

    /// `QueryInterface` for `iid`.
    fn query(&self, iid: &GUID, what: &str) -> io::Result<Self> {
        let mut out = std::ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: slot 0 of every COM interface is QueryInterface; `iid` and
        // `out` are valid for the call; a returned pointer holds one
        // reference, which `Com` releases.
        let hr = unsafe {
            let f: QueryInterfaceFn = self.slot(QUERY_INTERFACE);
            f(self.raw(), iid, &raw mut out)
        };
        object(hr, out, what)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        // SAFETY: slot 2 of every COM interface is Release; this value holds
        // exactly one reference and is dropped once.
        unsafe {
            let f: ReleaseFn = self.slot(RELEASE);
            f(self.raw());
        }
    }
}

/// A `BSTR`, freed once when dropped.
struct Bstr(BSTR);

impl Bstr {
    fn new(s: &std::ffi::OsStr) -> io::Result<Self> {
        use std::os::windows::ffi::OsStrExt as _;
        let w: Vec<u16> = s.encode_wide().chain(std::iter::once(0)).collect();
        if w[..w.len() - 1].contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a nul in a path",
            ));
        }
        #[allow(unsafe_code)]
        // SAFETY: `w` is nul-terminated and lives across the call, which
        // copies it.
        let b = unsafe { SysAllocString(w.as_ptr()) };
        if b.is_null() {
            return Err(io::Error::from(io::ErrorKind::OutOfMemory));
        }
        Ok(Self(b))
    }

    /// A `VT_BSTR` variant that borrows this string (the callee does not
    /// free an argument passed by value; this `Bstr` does).
    fn variant(&self) -> VARIANT {
        let mut v = VARIANT::default();
        // Writing union fields is safe; only reading them is not.
        v.Anonymous.Anonymous.vt = VT_BSTR;
        v.Anonymous.Anonymous.Anonymous.bstrVal = self.0;
        v
    }
}

impl Drop for Bstr {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        // SAFETY: allocated by SysAllocString, freed once here.
        unsafe {
            SysFreeString(self.0);
        }
    }
}

fn int_variant(n: i32) -> VARIANT {
    let mut v = VARIANT::default();
    v.Anonymous.Anonymous.vt = VT_I4;
    v.Anonymous.Anonymous.Anonymous.lVal = n;
    v
}

fn failed(what: &str, hr: HRESULT) -> io::Error {
    io::Error::other(format!("{what}: 0x{:08X}", hr.cast_unsigned()))
}

/// The object a call returned, or why there is none. `S_FALSE` with a
/// null object (as `FindWindowSW` answers "no such window") is a failure.
fn object(hr: HRESULT, out: *mut c_void, what: &str) -> io::Result<Com> {
    if hr < 0 {
        return Err(failed(what, hr));
    }
    Com::new(out).ok_or_else(|| io::Error::other(format!("{what}: not there")))
}

fn create_shell_windows() -> io::Result<Com> {
    let mut out = std::ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: valid class and interface ids, no outer object, `out` valid;
    // a returned pointer holds one reference.
    let hr = unsafe {
        CoCreateInstance(
            &ShellWindows,
            std::ptr::null_mut(),
            CLSCTX_LOCAL_SERVER,
            &IID_ISHELLWINDOWS,
            &raw mut out,
        )
    };
    object(hr, out, "Explorer's shell windows")
}

fn find_desktop(windows: &Com) -> io::Result<Com> {
    let location = int_variant(i32::try_from(CSIDL_DESKTOP).unwrap_or(0));
    let root = VARIANT::default();
    let mut hwnd = 0i32;
    let mut out = std::ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: `windows` is an IShellWindows, whose slot FIND_WINDOW_SW is
    // FindWindowSW of this signature; every pointer is valid for the call.
    let hr = unsafe {
        let f: FindWindowSwFn = windows.slot(FIND_WINDOW_SW);
        f(
            windows.raw(),
            &raw const location,
            &raw const root,
            SWC_DESKTOP,
            &raw mut hwnd,
            SWFO_NEEDDISPATCH,
            &raw mut out,
        )
    };
    object(hr, out, "Explorer's desktop")
}

fn query_service(provider: &Com) -> io::Result<Com> {
    let mut out = std::ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: `provider` is an IServiceProvider, whose slot QUERY_SERVICE is
    // QueryService of this signature; the ids and `out` are valid.
    let hr = unsafe {
        let f: QueryServiceFn = provider.slot(QUERY_SERVICE);
        f(
            provider.raw(),
            &SID_STopLevelBrowser,
            &IID_ISHELLBROWSER,
            &raw mut out,
        )
    };
    object(hr, out, "the desktop's browser")
}

/// A method that only gives one object back (`QueryActiveShellView`,
/// `IShellFolderViewDual::Application`).
fn out_object(on: &Com, slot: usize, what: &str) -> io::Result<Com> {
    let mut out = std::ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: the callers pass the slot of such a method of `on`'s
    // interface (IShellBrowser::QueryActiveShellView,
    // IShellFolderViewDual::Application); `out` is valid.
    let hr = unsafe {
        let f: OutObjectFn = on.slot(slot);
        f(on.raw(), &raw mut out)
    };
    object(hr, out, what)
}

fn item_object(view: &Com) -> io::Result<Com> {
    let mut out = std::ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: `view` is an IShellView, whose slot GET_ITEM_OBJECT is
    // GetItemObject of this signature; the id and `out` are valid.
    let hr = unsafe {
        let f: GetItemObjectFn = view.slot(GET_ITEM_OBJECT);
        f(
            view.raw(),
            SVGIO_BACKGROUND.cast_unsigned(),
            &IID_IDISPATCH,
            &raw mut out,
        )
    };
    object(hr, out, "the desktop's background")
}

fn shell_execute(shell: &Com, file: &Path, args: &str, dir: &Path) -> io::Result<()> {
    let file = Bstr::new(file.as_os_str())?;
    let dir = Bstr::new(dir.as_os_str())?;
    let verb = Bstr::new("open".as_ref())?;
    let args = if args.is_empty() {
        None
    } else {
        Some(Bstr::new(args.as_ref())?)
    };
    let args_v = args.as_ref().map_or_else(VARIANT::default, Bstr::variant);
    // The click gave this program the right to bring a window to the front;
    // pass it to Explorer, or the app may open behind other windows. Not
    // needed for the start itself: a refusal is ignored.
    #[allow(unsafe_code)]
    // SAFETY: `shell` is a live proxy to Explorer's object; the reserved
    // pointer must be null.
    unsafe {
        CoAllowSetForegroundWindow(shell.raw(), std::ptr::null());
    }
    #[allow(unsafe_code)]
    // SAFETY: `shell` is an IShellDispatch2, whose slot SHELL_EXECUTE is
    // ShellExecute of this signature. The strings live until after the
    // call (the variants only borrow them) and are freed by their `Bstr`.
    let hr = unsafe {
        let f: ShellExecuteFn = shell.slot(SHELL_EXECUTE);
        f(
            shell.raw(),
            file.0,
            args_v,
            dir.variant(),
            verb.variant(),
            int_variant(SW_SHOWNORMAL),
        )
    };
    if hr < 0 {
        return Err(failed("Explorer's ShellExecute", hr));
    }
    Ok(())
}
