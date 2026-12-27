//! The Windows tray: the icon, its menu, the hint, the check for the app,
//! and opening the app.
//!
//! The icon and menu are `tray-icon` (with its `muda`), at Tauri's
//! versions. The few Win32 calls it lacks are here, each `unsafe` block
//! with its SAFETY note: the main thread's message loop, the app's mutex,
//! the hint (a notification on the icon), removing the icon at the end of
//! input, the signed-in user's fresh environment for the app, and asking
//! Explorer to start the app ([`shell`]) when Windows refuses to start
//! it outside the sharing part's job (#1481).

use std::ffi::OsString;
use std::io;
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, DETACHED_PROCESS, GetCurrentProcess, OpenMutexW,
    OpenProcessToken, SYNCHRONIZATION_SYNCHRONIZE,
};
use windows_sys::Win32::UI::Shell::{
    NIF_GUID, NIF_INFO, NIIF_INFO, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, MSG, MsgWaitForMultipleObjects, PM_REMOVE, PeekMessageW, QS_ALLINPUT,
    TranslateMessage, WM_QUIT,
};
use windows_sys::core::GUID;

use crate::hint::{self, HintRule};
use crate::launch::{self, Starter, Way};
use crate::lock::{self, NotTaken};
use crate::log::Log;
use crate::menu::{self, Action, Entry};
use crate::state::{Belief, Lines, Sharing};

mod shell;

/// The icon's fixed id with Windows: the person's choice to keep it on the
/// taskbar is kept under it, also across updates.
const ICON_GUID: u128 = 0x1940_2bb3_9945_4055_b356_c446_2458_655e;
/// The picture: the app's 32×32 icon as raw RGBA (made from
/// `apps/desktop/src-tauri/icons/32x32.png`).
const ICON_RGBA: &[u8] = include_bytes!("icon-32.rgba");
/// How long one turn of the loop waits for a message.
const TICK: Duration = Duration::from_millis(200);
/// How often the icon looks whether the app runs.
const APP_CHECK_EVERY: Duration = Duration::from_secs(1);
/// Tries to put the icon in the tray, [`TRY_EVERY`] apart. A window that
/// can't be made that often ends the program (the sharing part's restart
/// rule then applies); an icon Windows did not take is waited for instead
/// (tray-icon adds it again when Explorer's tray starts).
const BUILD_TRIES: u32 = 3;
const TRY_EVERY: Duration = Duration::from_secs(5);
/// How long `reg query` may take.
const REG_WITHIN: Duration = Duration::from_secs(2);
/// How long a click waits for the app to be started before another click
/// may try again (a hung Explorer must not leave the menu dead).
const OPEN_WAIT: Duration = Duration::from_secs(30);

/// The tray window, once the icon exists (for messages on the icon).
static TRAY_HWND: AtomicUsize = AtomicUsize::new(0);
/// Held while the icon is being added, and by the end of input while it
/// takes the icon away and ends: so the end never comes between an add and
/// the record of it, which would leave the icon behind.
static ICON_GATE: Mutex<()> = Mutex::new(());

/// The program: see the crate's documentation.
#[must_use]
pub fn run() -> ExitCode {
    let data_dir = match crate::args::parse(std::env::args_os().skip(1)) {
        Ok(d) => d,
        Err(why) => {
            eprintln!("batonly-sharing: {why}");
            return ExitCode::from(crate::args::EXIT_USAGE);
        }
    };
    keep_std_handles_to_ourselves();
    let log = Log::new(&data_dir);
    let _lock = match lock::take(&lock::path(&data_dir), lock::WAIT) {
        Ok(file) => file,
        Err(NotTaken::Held) => return ExitCode::from(lock::EXIT_HELD),
        Err(NotTaken::Io(e)) => {
            log.line(&format!("the lock could not be taken: {e}"));
            return ExitCode::FAILURE;
        }
    };
    let belief = Arc::new(Mutex::new(Belief::new(Instant::now())));
    let shared = Arc::clone(&belief);
    let input_log = log.clone();
    let reader = std::thread::Builder::new()
        .name("batonly-sharing-input".into())
        .spawn(move || read_input(&shared, &input_log));
    if let Err(e) = reader {
        log.line(&format!("the input could not be read: {e}"));
        return ExitCode::FAILURE;
    }
    Tray::new(log).run(&belief)
}

/// Read the parent's lines, each believed from the moment it arrives (only
/// the newest is kept, never a queue); at the end of input (the parent
/// closed it or ended), take the icon away and end at once, whatever the
/// main thread is doing (an open menu runs its own loop there).
fn read_input(belief: &Mutex<Belief>, log: &Log) {
    let mut lines = Lines::new(io::stdin().lock());
    let code = loop {
        match lines.next_line() {
            Ok(Some(line)) => lock_ignoring_poison(belief).line(&line, Instant::now()),
            Ok(None) => break 0,
            // Not the end the parent made: said by the code, so the sharing
            // part counts it like a crash (#1346).
            Err(e) => {
                log.line(&format!("the input could not be read: {e}"));
                break i32::from(crate::state::EXIT_INPUT_ERROR);
            }
        }
    };
    let _gate = lock_ignoring_poison(&ICON_GATE);
    remove_icon();
    std::process::exit(code);
}

fn lock_ignoring_poison<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Tray {
    log: Log,
    icon: Option<Built>,
    failed_builds: u32,
    add_tries: u32,
    last_try: Option<Instant>,
    app_running: bool,
    hint: HintRule,
    /// The look at the taskbar setting, running off this thread.
    looking: Option<mpsc::Receiver<Option<bool>>>,
    /// The app being started, off this thread: whether it was, and since when.
    opening: Option<(mpsc::Receiver<bool>, Instant)>,
}

struct Built {
    tray: TrayIcon,
    shown: Option<Sharing>,
    visible: bool,
    /// Whether Windows has the icon (tray-icon does not report a refused
    /// add): [`icon_known`].
    in_tray: bool,
}

impl Tray {
    fn new(log: Log) -> Self {
        Self {
            log,
            icon: None,
            failed_builds: 0,
            add_tries: 0,
            last_try: None,
            app_running: false,
            hint: HintRule::default(),
            looking: None,
            opening: None,
        }
    }

    fn run(mut self, belief: &Mutex<Belief>) -> ExitCode {
        let mut app_checked: Option<Instant> = None;
        loop {
            if !pump(TICK) {
                return ExitCode::SUCCESS;
            }
            let now = Instant::now();
            if app_checked.is_none_or(|t| now.duration_since(t) >= APP_CHECK_EVERY) {
                app_checked = Some(now);
                self.app_running = app_runs();
                self.hint.app(self.app_running);
            }
            let shown = lock_ignoring_poison(belief).shown(Instant::now());
            if let Err(code) = self.show(shown, now) {
                return code;
            }
            self.hint_answer(shown);
            self.opened();
            while TrayIconEvent::receiver().try_recv().is_ok() {}
            while let Ok(event) = MenuEvent::receiver().try_recv() {
                if let Some(action) = menu::action(event.id().as_ref()) {
                    self.open(action);
                }
            }
        }
    }

    /// Show, hide or update the icon for `shown`.
    fn show(&mut self, shown: Option<Sharing>, now: Instant) -> Result<(), ExitCode> {
        let visible = menu::visible(self.app_running, shown);
        if !visible {
            if let Some(b) = self.icon.as_mut().filter(|b| b.visible) {
                let _ = b.tray.set_visible(false);
                b.visible = false;
            }
            return Ok(());
        }
        let Some(sharing) = shown else {
            return Ok(());
        };
        let due = self
            .last_try
            .is_none_or(|t| now.duration_since(t) >= TRY_EVERY);
        if self.icon.is_none() {
            if !due {
                return Ok(());
            }
            self.last_try = Some(now);
            match build(sharing) {
                Ok(b) => self.icon = Some(b),
                Err(e) => {
                    self.failed_builds += 1;
                    self.log
                        .line(&format!("the tray icon's window could not be made: {e}"));
                    if self.failed_builds >= BUILD_TRIES {
                        return Err(ExitCode::FAILURE);
                    }
                    return Ok(());
                }
            }
        }
        let Some(b) = self.icon.as_mut() else {
            return Ok(());
        };
        if !b.visible {
            let _gate = lock_ignoring_poison(&ICON_GATE);
            if b.tray.set_visible(true).is_err() {
                return Ok(());
            }
            b.visible = true;
            b.in_tray = false;
        }
        if !b.in_tray {
            b.in_tray = icon_known(&b.tray);
            let due = self
                .last_try
                .is_none_or(|t| now.duration_since(t) >= TRY_EVERY);
            if !b.in_tray && due && self.add_tries < BUILD_TRIES {
                // Windows did not take it: Explorer's tray is not there yet,
                // or a ghost of an earlier icon (or the same icon id from
                // another copy of this program) holds the id. Start again.
                self.add_tries += 1;
                self.last_try = Some(now);
                self.log.line(&format!(
                    "Windows has not taken the icon (try {} of {BUILD_TRIES}); trying again",
                    self.add_tries
                ));
                self.icon = None;
                return Ok(());
            }
        }
        if b.shown != Some(sharing) {
            // The item under the line follows the state too (C52): the
            // menu is made again, as at the start.
            match menu_for(sharing) {
                Ok(menu) => b.tray.set_menu(Some(Box::new(menu))),
                Err(e) => self.log.line(&format!("the menu was not made again: {e}")),
            }
            let _ = b.tray.set_tooltip(Some(sharing.tooltip()));
            b.shown = Some(sharing);
        }
        if b.in_tray && self.looking.is_none() && self.hint.check_due(sharing) {
            let (tx, rx) = mpsc::channel();
            let started = std::thread::Builder::new()
                .name("batonly-sharing-taskbar".into())
                .spawn(move || {
                    let _ = tx.send(promoted());
                });
            if started.is_ok() {
                self.looking = Some(rx);
            }
        }
        Ok(())
    }

    /// When the look at the taskbar setting has answered: show the hint if
    /// it is due and the icon still says sharing.
    fn hint_answer(&mut self, shown: Option<Sharing>) {
        let Some(rx) = &self.looking else {
            return;
        };
        let answer = match rx.try_recv() {
            Ok(a) => a,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => None,
        };
        self.looking = None;
        let still = shown.is_some_and(Sharing::is_sharing);
        let icon = self.icon.as_ref().filter(|b| b.visible && b.in_tray);
        match icon {
            Some(b) if still => {
                if self.hint.decide(answer) {
                    notify(&b.tray, hint::HIDDEN_ICON);
                }
            }
            _ => self.hint.retry(),
        }
    }

    /// Start the app for `action` off this thread (Explorer may be slow to
    /// answer); [`Self::opened`] takes the answer. A click while an earlier
    /// one is still being started does nothing more.
    fn open(&mut self, action: Action) {
        if self
            .opening
            .as_ref()
            .is_some_and(|(_, since)| since.elapsed() < OPEN_WAIT)
        {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let log = self.log.clone();
        let started = std::thread::Builder::new()
            .name("batonly-sharing-open".into())
            .spawn(move || {
                let _ = tx.send(open_app(action, &log));
            });
        match started {
            Ok(_) => self.opening = Some((rx, Instant::now())),
            Err(e) => {
                self.log.line(&format!(
                    "Batonly was not opened: no thread to start it: {e}"
                ));
                self.cant_open();
            }
        }
    }

    /// When the app's start has answered: say so on the icon if every way
    /// failed. No answer within [`OPEN_WAIT`] counts as failed (logged, and
    /// a new click may try again).
    fn opened(&mut self) {
        let Some((rx, since)) = &self.opening else {
            return;
        };
        let worked = match rx.try_recv() {
            Ok(worked) => worked,
            Err(mpsc::TryRecvError::Empty) if since.elapsed() < OPEN_WAIT => return,
            Err(mpsc::TryRecvError::Empty) => {
                self.log.line(&format!(
                    "Batonly was not opened: its start has not answered in {} s",
                    OPEN_WAIT.as_secs()
                ));
                false
            }
            Err(mpsc::TryRecvError::Disconnected) => false,
        };
        self.opening = None;
        if !worked {
            self.cant_open();
        }
    }

    fn cant_open(&self) {
        if let Some(b) = self.icon.as_ref().filter(|b| b.visible) {
            notify(&b.tray, hint::CANT_OPEN);
        }
    }
}

/// The menu for `sharing` ([`menu::entries`]): the state line, not
/// clickable, then the items.
fn menu_for(sharing: Sharing) -> Result<Menu, String> {
    let menu = Menu::new();
    for entry in menu::entries(sharing) {
        let item = match entry {
            Entry::Status(words) => MenuItem::new(words, false, None),
            Entry::Item(id, words) => MenuItem::with_id(id, words, true, None),
        };
        menu.append(&item).map_err(|e| e.to_string())?;
    }
    Ok(menu)
}

fn build(sharing: Sharing) -> Result<Built, String> {
    let picture = Icon::from_rgba(ICON_RGBA.to_vec(), 32, 32).map_err(|e| e.to_string())?;
    let menu = menu_for(sharing)?;
    let _gate = lock_ignoring_poison(&ICON_GATE);
    // A ghost of an earlier icon of this program (ended without taking it
    // away) would make Windows refuse the add: take it away first.
    remove_icon();
    let tray = TrayIconBuilder::new()
        .with_id("batonly-sharing")
        .with_icon(picture)
        .with_tooltip(sharing.tooltip())
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(true)
        .with_guid(ICON_GUID)
        .build()
        .map_err(|e| e.to_string())?;
    TRAY_HWND.store(tray.window_handle() as usize, Ordering::Release);
    let in_tray = icon_known(&tray);
    Ok(Built {
        tray,
        shown: Some(sharing),
        visible: true,
        in_tray,
    })
}

/// One turn of the main thread's message loop: wait up to `wait` for a
/// message, then handle all there are. `false` once `WM_QUIT` came.
fn pump(wait: Duration) -> bool {
    let ms = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX);
    #[allow(unsafe_code)]
    // SAFETY: no handles are passed (count 0, null array); the call only
    // waits for this thread's message queue or the timeout. `msg` is a
    // plain struct this function owns, valid for every call that writes or
    // reads it; a null window means "any window of this thread".
    unsafe {
        MsgWaitForMultipleObjects(0, std::ptr::null(), 0, ms, QS_ALLINPUT);
        let mut msg: MSG = std::mem::zeroed();
        while PeekMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
            if msg.message == WM_QUIT {
                return false;
            }
            TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
    }
    true
}

/// Whether the app runs in this session: it holds [`launch::APP_MUTEX`]
/// (#1316 PR 2). Only opened to look, and closed again.
fn app_runs() -> bool {
    let name = wide(launch::APP_MUTEX);
    #[allow(unsafe_code)]
    // SAFETY: `name` is a nul-terminated UTF-16 string that lives across
    // the call. A non-null handle is ours and is closed once; the error is
    // read right after the call that set it.
    unsafe {
        let h = OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr());
        if h.is_null() {
            // It exists but is not ours to open: still the app running.
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        CloseHandle(h);
        true
    }
}

/// The handles this program was given (its input pipe, its null output)
/// must not reach the app it opens: they are made not inheritable.
fn keep_std_handles_to_ourselves() {
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        #[allow(unsafe_code)]
        // SAFETY: GetStdHandle returns this process's own handle (or null
        // or INVALID_HANDLE_VALUE, which are skipped); changing its inherit
        // flag does not close or move it.
        unsafe {
            let h = GetStdHandle(which);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

/// A notification on the icon (the hint, or that Batonly was not opened).
fn notify(tray: &TrayIcon, text: &str) {
    let mut data = icon_data(tray.window_handle() as usize);
    data.uFlags |= NIF_INFO;
    data.dwInfoFlags = NIIF_INFO;
    copy_wide(&mut data.szInfoTitle, hint::TITLE);
    copy_wide(&mut data.szInfo, text);
    #[allow(unsafe_code)]
    // SAFETY: `data` is a complete NOTIFYICONDATAW with its size set, alive
    // for the call; the shell copies what it needs.
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &raw const data);
    }
}

/// Whether Windows knows the icon: a change of nothing to it, by its GUID,
/// succeeds only then (also while it sits hidden under the arrow, where its
/// place on screen can't be read).
fn icon_known(tray: &TrayIcon) -> bool {
    let data = icon_data(tray.window_handle() as usize);
    #[allow(unsafe_code)]
    // SAFETY: as in `notify`; with only NIF_GUID set nothing is changed.
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &raw const data) != 0
    }
}

/// Take the icon away (the end of input, and a ghost before an add).
/// Windows does not do it when a program ends; the icon would stay until
/// the mouse passes over it.
fn remove_icon() {
    // By the GUID; the window, when there is one, as well.
    let data = icon_data(TRAY_HWND.load(Ordering::Acquire));
    #[allow(unsafe_code)]
    // SAFETY: as in `notify`. The icon is named by its GUID; removing one
    // that is already gone is a refused call, not a fault.
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &raw const data);
    }
}

fn icon_data(hwnd: usize) -> NOTIFYICONDATAW {
    #[allow(unsafe_code)]
    // SAFETY: NOTIFYICONDATAW is plain data (integers, arrays, a GUID, raw
    // handles); all zeros is a valid value of it.
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0);
    data.hWnd = hwnd as _;
    data.uFlags = NIF_GUID;
    data.guidItem = GUID::from_u128(ICON_GUID);
    data
}

/// Open the app for `action` ([`launch::open`]: outside the job, else
/// through Explorer), every failure written to `log`. Whether it started.
fn open_app(action: Action, log: &Log) -> bool {
    let app = std::env::current_exe().and_then(|own| {
        launch::app_path(&own)
            .filter(|p| p.is_file())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "the app is not beside this program",
                )
            })
    });
    let app = match app {
        Ok(app) => app,
        Err(e) => {
            log.line(&format!("Batonly was not opened: {e}"));
            return false;
        }
    };
    let mut starter = WindowsStarter { app: &app, action };
    launch::open(action, &mut starter, |l| log.line(l)).is_some()
}

/// Windows's two ways to start the app at its fixed path.
struct WindowsStarter<'a> {
    app: &'a Path,
    action: Action,
}

impl Starter for WindowsStarter<'_> {
    fn start(&mut self, way: Way) -> io::Result<()> {
        let dir = self.app.parent().unwrap_or(Path::new("."));
        match way {
            Way::OutsideJob => start_outside_job(self.app, dir, self.action),
            Way::Shell => shell::open(self.app, &launch::command_line(self.action), dir),
        }
    }
}

/// Start the app directly: fixed arguments, null streams, the user's fresh
/// environment, asking to leave the sharing part's job.
///
/// # Errors
/// The environment could not be made, or Windows refused (access denied
/// when the job does not allow leaving it: #1481).
fn start_outside_job(app: &Path, dir: &Path, action: Action) -> io::Result<()> {
    let env = fresh_environment()?;
    let mut cmd = Command::new(app);
    cmd.args(launch::args(action))
        .env_clear()
        .envs(env)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS);
    cmd.spawn().map(drop)
}

/// The signed-in user's environment as Windows makes it for a new
/// program, not the one this program was given.
fn fresh_environment() -> io::Result<Vec<(OsString, OsString)>> {
    /// The longest block read (in UTF-16 units), so a broken one can't run on.
    const MAX_UNITS: usize = 1 << 20;
    #[allow(unsafe_code)]
    // SAFETY: the token handle is ours and closed once. CreateEnvironmentBlock
    // gives a block that ends with two nul units, read unit by unit up to
    // that end (or MAX_UNITS), then freed once with DestroyEnvironmentBlock.
    let units = unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE,
            &raw mut token,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut block: *mut core::ffi::c_void = std::ptr::null_mut();
        let ok = CreateEnvironmentBlock(&raw mut block, token, 0);
        let err = io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 || block.is_null() {
            return Err(err);
        }
        let p = block.cast::<u16>();
        let mut units = Vec::new();
        let mut prev_nul = false;
        for i in 0..MAX_UNITS {
            let u = *p.add(i);
            units.push(u);
            if u == 0 && (prev_nul || i == 0) {
                break;
            }
            prev_nul = u == 0;
        }
        DestroyEnvironmentBlock(block);
        units
    };
    launch::env_block(&units)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a broken environment block"))
}

/// Whether this program's icon is on the taskbar (`None`: can't tell).
fn promoted() -> Option<bool> {
    let root =
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let reg = root.join("System32").join("reg.exe");
    let mut child = Command::new(reg)
        .args(["query", r"HKCU\Control Panel\NotifyIconSettings", "/s"])
        .env_clear()
        .env("SystemRoot", &root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()?;
    let mut out = child.stdout.take()?;
    let read = std::thread::spawn(move || {
        let mut s = Vec::new();
        io::Read::read_to_end(&mut io::Read::take(&mut out, 4 << 20), &mut s).map(|_| s)
    });
    let until = Instant::now() + REG_WITHIN;
    let ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    let text = read.join().ok()?.ok()?;
    let text = String::from_utf8_lossy(&text);
    hint::promoted(ok.then_some(text.as_ref()))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Copy `s` into a fixed UTF-16 field, cut to fit and nul-terminated.
fn copy_wide(field: &mut [u16], s: &str) {
    let max = field.len().saturating_sub(1);
    let mut n = 0;
    for (slot, u) in field.iter_mut().zip(s.encode_utf16().take(max)) {
        *slot = u;
        n += 1;
    }
    if let Some(end) = field.get_mut(n) {
        *end = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_cut_to_the_field_and_ended() {
        let mut f = [7u16; 5];
        copy_wide(&mut f, "abcdefgh");
        assert_eq!(f, [97, 98, 99, 100, 0]);
        let mut f = [7u16; 5];
        copy_wide(&mut f, "ab");
        assert_eq!(&f[..3], &[97, 98, 0]);
        assert_eq!(wide("a"), [97, 0]);
    }

    #[test]
    fn the_picture_is_a_32_pixel_square() {
        assert_eq!(ICON_RGBA.len(), 32 * 32 * 4);
        assert!(Icon::from_rgba(ICON_RGBA.to_vec(), 32, 32).is_ok());
    }

    #[test]
    fn the_fresh_environment_is_the_users_own() {
        let env = fresh_environment().unwrap();
        let has = |name: &str| env.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));
        for name in ["SystemRoot", "USERPROFILE", "Path"] {
            assert!(has(name), "{name} missing");
        }
        assert!(env.iter().all(|(k, _)| !k.is_empty()));
    }

    #[test]
    fn the_taskbar_check_answers_in_time() {
        let t = Instant::now();
        // Whatever this machine's settings: an answer or "can't tell", soon.
        let _ = promoted();
        assert!(t.elapsed() < REG_WITHIN + Duration::from_secs(2));
    }

    #[test]
    fn the_app_is_not_seen_running_when_its_mutex_is_absent() {
        // No Batonly app runs in the test session.
        assert!(!app_runs());
    }
}
