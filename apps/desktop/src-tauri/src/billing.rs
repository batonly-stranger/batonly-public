//! Settings → AI billing (#324, first step of #285): A's OpenRouter
//! management key, set from the app instead of a hand-made file.
//!
//! The key is write-only from the web view: commands take it in, and only
//! ever answer "set or not", its last four characters, and what OpenRouter
//! said about it. Problems cross as a code plus parameters ([`IpcError`]);
//! the front end writes the words.
//!
//! A key is checked with OpenRouter **before** it replaces the stored one
//! ([`save`]): a key that doesn't work, or isn't a management key, never
//! takes the place of one that does; and while keys of A's tasks exist,
//! neither does a key that can't see them all (another account's), or one
//! that couldn't be checked against them. There is no way to save such a
//! key anyway: every earlier one led to tasks spending past their caps.
//!
//! Save, Test and Remove run **one at a time, in the order they were
//! asked for** ([`Billing::queue`]): a save still waiting for OpenRouter
//! finishes before a later Remove or Save starts, so the later one is
//! what holds in the end, never an earlier one that finished late.
//!
//! Every command is `async`, and its file work runs on a blocking thread:
//! none of it (an fsync on a slow or synced home folder) holds up the
//! window.

use std::path::Path;
use std::sync::Arc;

use batonly_client::credentials::management_key::{
    FileKeyStore, KeyCheck, KeyCheckError, KeyProblem, KeyStatus, ManagementKey,
    ManagementKeyStore, MemoryKeyStore, check_key, sees_keys,
};
use batonly_client::relay_backend::ModelKeys;
use serde_json::{Map, Value};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_opener::OpenerExt;
use zeroize::Zeroizing;

/// Where A makes, and deletes, management keys. Fixed here: the web view
/// can't name a page to open. (OpenRouter's "Management API keys" guide
/// names it; the older `/settings/provisioning-keys` redirects to it.)
const KEYS_PAGE: &str = "https://openrouter.ai/settings/management-keys";

/// Where A sees the account's balance and turns auto top-up off: what
/// firmly limits what A can be charged. Fixed here too.
pub(crate) const SETTINGS_PAGE: &str = "https://openrouter.ai/settings/credits";

/// The app's management key store, and the API it is checked against.
pub struct Billing {
    store: Arc<dyn ManagementKeyStore>,
    /// Shown in problems, so A can find the file. Empty when there is none.
    path: String,
    /// The OpenRouter API base. Never taken from the web view, the
    /// environment or a file: it is where the key is sent. `None` with the
    /// simulated backend: nothing is sent anywhere.
    api_base: Option<String>,
    /// Whether this backend needs the key to send a task A pays for (the
    /// simulated one doesn't).
    needed: bool,
    /// Windows: the data directory is outside the user's profile, so the
    /// key file's inherited ACL may let other users of the computer read
    /// it.
    outside_profile: bool,
    /// One Save, Test or Remove at a time, first come first served (the
    /// lock is fair: waiters get it in the order they asked).
    queue: tauri::async_runtime::Mutex<()>,
}

/// Whether A pays for the AI in this compute mode, with a key minted from
/// A's own management key: "You pay" (Mode 2), and Mode 3, which uses the
/// same key of A's and also runs the agent's tools on A's computer. (The
/// front end's `paysForAi`, `apps/desktop/src/lib/billing.ts`.)
/// The backend's own rule (`requester::a_pays_mode`), so the two can't drift.
#[must_use]
pub fn pays_for_ai(mode: u8) -> bool {
    batonly_client::requester::a_pays_mode(mode)
}

/// Whether a send of `mode` takes a turn ([`Billing::turn`]) before it goes: a task A pays for mints a key, and a
/// free send (Mode 1) may, when "use my key automatically" is on and none is left. Every Mode 1 send takes it, so a
/// setting turned on and a key save started just after the setting was read can't let a mint run with the old key.
#[must_use]
pub fn send_takes_turn(mode: u8) -> bool {
    pays_for_ai(mode) || mode == 1
}

impl Billing {
    /// The key the backend mints with, in `data_dir`'s store (the OS key
    /// store once the device's secrets are there, else the key file;
    /// #285). Temporary files an interrupted save left there (each a copy
    /// of a key) are deleted.
    pub fn in_data_dir(data_dir: &Path) -> Self {
        let keys = ModelKeys::in_data_dir(data_dir);
        FileKeyStore::new(&keys.file).sweep();
        Self {
            path: keys.file.display().to_string(),
            store: keys.store(data_dir),
            api_base: Some(keys.api_base),
            needed: true,
            outside_profile: batonly_relay_client::device_dir::exposed_outside_profile(data_dir),
            queue: tauri::async_runtime::Mutex::new(()),
        }
    }

    /// Take a turn in the queue of Save, Test and Remove, for a send that
    /// mints a key for a task A pays for. While a save is checking a new
    /// management key, such a send waits for it, and then mints with the
    /// key that was saved (the backend reads the key file again before it
    /// mints); and a save waits for a send under way, and then sees its
    /// key among the running ones. So no task key is ever minted with the
    /// old management key once a new one is saved.
    pub async fn turn(&self) -> impl Sized {
        self.queue.lock().await
    }

    /// For the simulated backend: a key typed there is kept in memory
    /// only. No key file is read, written or removed, whatever the data
    /// directory is, and nothing is sent to OpenRouter.
    pub fn simulated() -> Self {
        Self {
            store: Arc::new(MemoryKeyStore::new()),
            path: String::new(),
            api_base: None,
            needed: false,
            outside_profile: false,
            queue: tauri::async_runtime::Mutex::new(()),
        }
    }
}

/// A problem, as it crosses to the web view.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct IpcError {
    code: &'static str,
    params: Map<String, Value>,
}

impl IpcError {
    pub(crate) fn new(code: &'static str) -> Self {
        Self {
            code,
            params: Map::new(),
        }
    }

    pub(crate) fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.params.insert(name.to_owned(), value.into());
        self
    }

    fn of_problem(problem: KeyProblem, path: &str) -> Self {
        let e = Self::new(problem.code());
        match problem {
            // About what A typed, not about the file.
            KeyProblem::Empty | KeyProblem::BadFormat => e,
            KeyProblem::LoosePermissions { mode } => {
                e.with("path", path).with("mode", format!("{mode:o}"))
            }
            KeyProblem::Unreadable(kind) | KeyProblem::WriteFailed(kind) => {
                e.with("path", path).with("kind", format!("{kind:?}"))
            }
            _ => e.with("path", path),
        }
    }

    /// `inconclusive`: the check couldn't be made, so it says nothing
    /// about the key, and A may save it unchecked.
    fn of_check(error: KeyCheckError) -> Self {
        let e = Self::new(error.code()).with("inconclusive", error.inconclusive());
        match error {
            KeyCheckError::Provider { status } => e.with("status", status),
            _ => e,
        }
    }

    /// A blocking task that didn't finish (it panicked).
    pub(crate) fn internal() -> Self {
        Self::new("internal")
    }
}

/// What the web view may know about the stored key.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct BillingStatus {
    /// Whether sending a task A pays for needs the key.
    needed: bool,
    /// `not_set`, `set` or `unusable`.
    state: &'static str,
    /// The key's last four characters, when set (none for a very short key).
    last4: Option<String>,
    /// Why it is unusable.
    problem: Option<IpcError>,
    /// Windows: the key is kept in a folder other users of this computer
    /// may be able to read (outside the user's profile); the folder.
    exposed_dir: Option<String>,
}

/// From the store's remembered status: the key file is read again only
/// when it changed, not on every refresh.
fn status(b: &Billing) -> BillingStatus {
    let (state, last4, problem) = match b.store.status() {
        KeyStatus::NotSet => ("not_set", None, None),
        KeyStatus::Set { last4 } => ("set", Some(last4).filter(|t| !t.is_empty()), None),
        KeyStatus::Unusable(p) => ("unusable", None, Some(IpcError::of_problem(p, &b.path))),
    };
    BillingStatus {
        needed: b.needed,
        state,
        last4,
        problem,
        exposed_dir: b.outside_profile.then(|| {
            Path::new(&b.path)
                .parent()
                .map(|d| d.display().to_string())
                .unwrap_or_default()
        }),
    }
}

/// What A decided when a save was first refused.
#[derive(Debug, Clone, Copy, Default, serde::Deserialize)]
#[serde(default)]
pub struct SaveChoices {
    /// Save although OpenRouter couldn't be asked about the key itself
    /// (the network, rate limiting, an outage). Never overrides an answer,
    /// and never the check against the keys of running tasks.
    unchecked: bool,
}

/// Reads the handles of the keys of A's tasks that still exist.
type Running = Arc<dyn Fn() -> Result<Vec<String>, IpcError> + Send + Sync>;

/// A saved key: the new status, and what OpenRouter said about it (nothing
/// when it was saved unchecked, or with the simulated backend).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Saved {
    status: BillingStatus,
    check: Option<KeyCheck>,
}

/// Check `key` with OpenRouter, then store it; the stored key is replaced
/// only if every check passes:
///
/// 1. It must work and be a management key ([`check_key`]). A check that
///    couldn't be made is not an answer: A may save `unchecked`.
/// 2. With keys of A's tasks still in existence (`running`, read once this
///    save has its turn, off the async runtime), it must be able to see
///    **all** of them ([`sees_keys`]). One it can't see is in another
///    account or workspace: Batonly could never switch it off or read
///    what it spent, and the task's spend cap could no longer be kept.
///    Refused as `other_account`. If that couldn't be found out for every
///    key (the network, a 429 or 5xx, too many keys for the time
///    allowed), refused as `running_unchecked`. **There is no way past
///    either**: A waits for the tasks to finish or cancels them, or tries
///    again. An HTTP answer to the question (401, 402, 403) is an answer
///    about the key.
///
/// After any error the stored key is the one that was there before.
/// Waits its turn behind any Save, Test or Remove asked for earlier.
async fn save(
    b: &Billing,
    running: Running,
    typed: &str,
    choices: SaveChoices,
) -> Result<Saved, IpcError> {
    let key = ManagementKey::parse(typed).map_err(|p| IpcError::of_problem(p, &b.path))?;
    let _turn = b.queue.lock().await;
    let mut check = None;
    if let Some(api_base) = &b.api_base {
        match check_key(api_base, &key).await {
            Ok(c) => check = Some(c),
            Err(e) if e.inconclusive() && choices.unchecked => {}
            Err(e) => return Err(IpcError::of_check(e)),
        }
        // As they are now, not as they were when this save was queued.
        // A read of the store: off the async runtime.
        let running = blocking(move || running()).await??;
        if !running.is_empty() {
            let refused = |code, unseen: usize, unchecked: usize| {
                IpcError::new(code)
                    .with("running", running.len())
                    .with("unseen", unseen)
                    .with("unchecked", unchecked)
            };
            match sees_keys(api_base, &key, &running).await {
                Ok(c) if c.unseen == 0 && c.unchecked == 0 => {}
                Ok(c) if c.unseen > 0 => {
                    return Err(refused("other_account", c.unseen, c.unchecked));
                }
                Ok(c) => return Err(refused("running_unchecked", 0, c.unchecked)),
                // Couldn't be asked: the network, a 429 or 5xx, or a handle
                // in the ledger that can't be put into a request.
                Err(e) if e.inconclusive() || e == KeyCheckError::NotSent => {
                    return Err(refused("running_unchecked", 0, running.len()));
                }
                Err(e) => return Err(IpcError::of_check(e)),
            }
        }
    }
    let store = Arc::clone(&b.store);
    let path = b.path.clone();
    tauri::async_runtime::spawn_blocking(move || store.set(&key))
        .await
        .map_err(|_| IpcError::internal())?
        .map_err(|p| IpcError::of_problem(p, &path))?;
    Ok(Saved {
        status: status(b),
        check,
    })
}

/// Forget the stored key. Waits its turn behind any Save or Test asked
/// for earlier, so a save that was still checking can't put a key back
/// after this.
///
/// Refused (`tasks_running`) while keys of A's tasks still exist and the
/// stored key is usable: those keys can only be switched off, read and
/// deleted with this management key, and their tasks only given more
/// budget with it. A stored key that can't be used anyway (unreadable,
/// not a key) can always be removed.
async fn remove(b: &Billing, running: Running) -> Result<BillingStatus, IpcError> {
    let _turn = b.queue.lock().await;
    if status(b).state == "set" {
        let running = blocking(move || running()).await??;
        if !running.is_empty() {
            return Err(IpcError::new("tasks_running").with("running", running.len()));
        }
    }
    let store = Arc::clone(&b.store);
    blocking(move || store.remove())
        .await?
        .map_err(|p| IpcError::of_problem(p, &b.path))?;
    Ok(status(b))
}

/// Check the key A typed, or the stored one when there is none typed.
async fn test(b: &Billing, typed: Option<&str>) -> Result<KeyCheck, IpcError> {
    let problem = |p| IpcError::of_problem(p, &b.path);
    let _turn = b.queue.lock().await;
    let key = match typed.filter(|t| !t.trim().is_empty()) {
        Some(t) => ManagementKey::parse(t).map_err(problem)?,
        None => b
            .store
            .get()
            .map_err(problem)?
            .ok_or_else(|| IpcError::new("not_set"))?,
    };
    // Simulated peers: the key goes nowhere.
    let api_base = b
        .api_base
        .as_deref()
        .ok_or_else(|| IpcError::new("simulated"))?;
    check_key(api_base, &key).await.map_err(IpcError::of_check)
}

/// Run `f` off the main thread and the async workers.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, IpcError> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|_| IpcError::internal())
}

/// Run `work` with the backend's key housekeeping held off (#417: it
/// mints nothing, renewals included, so none mints with a management key
/// that is being replaced or removed). `after` runs on the answer while the
/// hold is still on, so the pass that follows reads the new state. The
/// hold waits for a pass under way (up to its bound, `KEY_PASS_LIMIT` plus
/// 10 s; a pass still running after that is not waited for, and may mint
/// with the old key once), so it is taken off the async runtime, and is
/// released when this returns, however it ends.
async fn with_mints_held<T>(
    backend: &Arc<dyn batonly_client::backend::AppBackend>,
    work: impl std::future::Future<Output = T>,
    after: impl FnOnce(&T),
) -> Result<T, IpcError> {
    let held = {
        let backend = Arc::clone(backend);
        blocking(move || backend.hold_model_key_mints()).await?
    };
    let out = work.await;
    after(&out);
    drop(held);
    Ok(out)
}

/// Whether a key is set, and at most its last four characters.
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code)]
#[tauri::command]
pub async fn ai_billing_status(
    billing: State<'_, Arc<Billing>>,
) -> Result<BillingStatus, IpcError> {
    let b = Arc::clone(&billing);
    blocking(move || status(&b)).await
}

/// Check the key A typed with OpenRouter and, if it passes, store it.
/// Answers the new status and the check, never the key.
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code)]
#[tauri::command]
pub async fn ai_billing_save(
    app: AppHandle,
    billing: State<'_, Arc<Billing>>,
    state: State<'_, crate::AppState>,
    key: String,
    choices: Option<SaveChoices>,
) -> Result<Saved, IpcError> {
    // Wiped when this returns. (The copy inside the IPC message, and the
    // web view's own, are not ours to wipe: threat model R17.)
    let key = Zeroizing::new(key);
    crate::terms::require(&app)?;
    let backend = Arc::clone(&state.backend);
    let running: Running = Arc::new(move || {
        backend
            .live_model_key_handles()
            .map_err(|_| IpcError::new("store_failed"))
    });
    // While the key is checked and saved, the backend's housekeeping mints
    // nothing, renewals included (#417): none can mint with the old key
    // once the new one is saved.
    let backend = Arc::clone(&state.backend);
    let saved = with_mints_held(
        &state.backend,
        save(&billing, running, &key, choices.unwrap_or_default()),
        // Still held: the pass that follows reads the new key.
        |saved| {
            if saved.is_ok() {
                // The backend stops using the key it has in memory now.
                backend.model_key_changed();
            }
        },
    )
    .await?;
    let _ = app.emit_to(crate::windows::MAIN, crate::STATUS_EVENT, ());
    saved
}

/// Ask OpenRouter about the key A typed (`key`), or the stored one.
/// Nothing is stored.
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code)]
#[tauri::command]
pub async fn ai_billing_test(
    app: AppHandle,
    billing: State<'_, Arc<Billing>>,
    key: Option<String>,
) -> Result<KeyCheck, IpcError> {
    crate::terms::require(&app)?;
    let key = key.map(Zeroizing::new);
    test(&billing, key.as_ref().map(|k| k.as_str())).await
}

/// Forget the stored key, here and in the running backend. The key itself
/// stays valid at OpenRouter until A deletes it there.
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code)]
#[tauri::command]
pub async fn ai_billing_remove(
    app: AppHandle,
    billing: State<'_, Arc<Billing>>,
    state: State<'_, crate::AppState>,
) -> Result<BillingStatus, IpcError> {
    crate::terms::require(&app)?;
    let backend = Arc::clone(&state.backend);
    let running: Running = Arc::new(move || {
        backend
            .live_model_key_handles()
            .map_err(|_| IpcError::new("store_failed"))
    });
    // As a save (#417): no renewal mints while the key is taken away.
    let backend = Arc::clone(&state.backend);
    let removed = with_mints_held(&state.backend, remove(&billing, running), |_| {
        // Whether or not the file could be removed: look again now.
        backend.model_key_changed();
    })
    .await?;
    let _ = app.emit_to(crate::windows::MAIN, crate::STATUS_EVENT, ());
    removed
}

/// Open OpenRouter's management keys page in the system browser.
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code, clippy::unused_async)]
#[tauri::command]
pub async fn ai_billing_open_keys_page(app: AppHandle) -> Result<(), IpcError> {
    app.opener()
        .open_url(KEYS_PAGE, None::<&str>)
        .map_err(|_| IpcError::new("open_failed").with("url", KEYS_PAGE))
}

/// Open OpenRouter's settings page for the account's balance and auto
/// top-up in the system browser.
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code, clippy::unused_async)]
#[tauri::command]
pub async fn ai_billing_open_settings_page(app: AppHandle) -> Result<(), IpcError> {
    app.opener()
        .open_url(SETTINGS_PAGE, None::<&str>)
        .map_err(|_| IpcError::new("open_failed").with("url", SETTINGS_PAGE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_client::credentials::mock::{MGMT_KEY, MockOpenRouter, OTHER_MGMT_KEY};

    /// Not a real key.
    const KEY: &str = "sk-or-v1-test-0123456789abwxyz";

    /// The real store in `dir`, checked against `api_base` (the mock).
    fn billing(dir: &Path, api_base: &str) -> Billing {
        let mut b = Billing::in_data_dir(dir);
        b.api_base = Some(api_base.to_owned());
        b
    }

    /// The keys of A's tasks that still exist: `handles`.
    fn live(handles: &[String]) -> Running {
        let handles = handles.to_vec();
        Arc::new(move || Ok(handles.clone()))
    }

    fn wire<T: serde::Serialize>(v: &T) -> String {
        serde_json::to_string(v).unwrap()
    }

    /// #417: while a key is saved or removed (`with_mints_held`) the
    /// backend's housekeeping does not read the key file, so mints nothing;
    /// and it does again once the call is over. A key file that is not a
    /// key shows when the backend looks at it (`model_key_warning`).
    #[test]
    fn key_housekeeping_is_held_off_for_the_call_and_goes_on_after() {
        use batonly_client::backend::AppBackend;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("openrouter-mgmt-test");
        let backend: Arc<dyn AppBackend> = Arc::new(
            batonly_client::relay_backend::RelayBackend::start_with_keys(
                dir.path(),
                None,
                ModelKeys {
                    file: file.clone(),
                    api_base: "http://127.0.0.1:9/api/v1".into(),
                },
            )
            .unwrap(),
        );
        rt().block_on(async {
            let held = with_mints_held(
                &backend,
                async {
                    std::fs::write(&file, "not a key\n").unwrap();
                    // Housekeeping tries again every 2 s while held.
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    backend.model_key_warning()
                },
                |_| (),
            )
            .await
            .unwrap();
            assert_eq!(held, None, "housekeeping read the key file during the call");
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            while backend.model_key_warning().is_none() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "housekeeping never went on after the call"
                );
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        });
        drop(backend);
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn file(dir: &Path) -> std::path::PathBuf {
        dir.join("openrouter-mgmt")
    }

    const NOT_SET: &str =
        r#"{"needed":true,"state":"not_set","last4":null,"problem":null,"exposed_dir":null}"#;

    #[test]
    fn a_pays_for_the_ai_in_modes_2_and_3_only() {
        assert!(!pays_for_ai(1), "the other person pays");
        assert!(pays_for_ai(2), "You pay");
        assert!(pays_for_ai(3), "runs on A's computer, with A's key");
        for mode in [0, 4, 5, u8::MAX] {
            assert!(!pays_for_ai(mode), "mode {mode} is none A pays for");
        }
    }

    #[test]
    fn the_key_goes_in_and_only_its_last_four_characters_come_out() {
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            assert_eq!(wire(&status(&b)), NOT_SET);

            let saved = save(&b, live(&[]), &format!("  {MGMT_KEY}\n"), SaveChoices::default())
                .await
                .unwrap();
            let tail = &MGMT_KEY[MGMT_KEY.len() - 4..];
            assert_eq!(
                wire(&saved),
                format!(
                    r#"{{"status":{{"needed":true,"state":"set","last4":"{tail}","problem":null,"exposed_dir":null}},"check":{{"limit_usd":null,"limit_remaining_usd":null,"expires_at":null,"kind_unknown":false,"workspace_budget":{{"state":"not_available"}},"balance_usd":null,"auto_topup":"unknown"}}}}"#
                )
            );
            assert_eq!(wire(&status(&b)), wire(&saved.status));
            assert!(!wire(&saved).contains(&MGMT_KEY[..MGMT_KEY.len() - 4]));
            // It is the file the backend mints with.
            assert_eq!(
                std::fs::read_to_string(file(dir.path())).unwrap(),
                format!("{MGMT_KEY}\n")
            );

            assert_eq!(wire(&remove(&b, live(&[])).await.unwrap()), NOT_SET);
            assert!(!file(dir.path()).exists());
            // Removing nothing is not an error.
            assert!(remove(&b, live(&[])).await.is_ok());
        });
    }

    /// Review M1, scenario 2: a key that doesn't work, or isn't a
    /// management key, never replaces the stored one.
    #[test]
    fn a_key_that_fails_the_check_is_not_saved_and_the_old_one_stays() {
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            let none = SaveChoices::default();
            let all = SaveChoices { unchecked: true };
            save(&b, live(&[]), MGMT_KEY, none).await.unwrap();
            let before = std::fs::read(file(dir.path())).unwrap();

            // OpenRouter doesn't know it.
            let e = save(&b, live(&[]), KEY, none).await.unwrap_err();
            assert_eq!(
                wire(&e),
                r#"{"code":"invalid","params":{"inconclusive":false}}"#
            );
            // An ordinary API key (one the mock minted).
            let hash = mock.state.insert("batonly-test-child");
            let child = mock
                .state
                .all()
                .into_iter()
                .find(|k| k.hash == hash)
                .unwrap();
            let e = save(&b, live(&[]), &child.key, none).await.unwrap_err();
            assert_eq!(e.code, "not_management_key");
            // "Save without checking" doesn't override an answer from
            // OpenRouter.
            assert_eq!(
                save(&b, live(&[]), KEY, all).await.unwrap_err().code,
                "invalid"
            );
            assert_eq!(
                save(&b, live(&[]), &child.key, all).await.unwrap_err().code,
                "not_management_key"
            );
            // Not a key at all: nothing is sent.
            let e = save(&b, live(&[]), &format!("{KEY} oops"), none)
                .await
                .unwrap_err();
            assert_eq!(wire(&e), r#"{"code":"bad_format","params":{}}"#);
            assert_eq!(
                save(&b, live(&[]), "  ", none).await.unwrap_err().code,
                "empty"
            );

            assert_eq!(std::fs::read(file(dir.path())).unwrap(), before);
            assert_eq!(status(&b).state, "set");
        });
    }

    /// A check that couldn't be made is not an answer: refused at first,
    /// saved if A says so.
    #[test]
    fn a_key_can_be_saved_unchecked_only_when_openrouter_cant_be_asked() {
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            *mock.state.key_answer.lock().unwrap() = Some((429, Value::Null));
            let e = save(&b, live(&[]), KEY, SaveChoices::default())
                .await
                .unwrap_err();
            assert_eq!(
                wire(&e),
                r#"{"code":"rate_limited","params":{"inconclusive":true}}"#
            );
            assert!(!file(dir.path()).exists(), "not saved");
            let unchecked = SaveChoices { unchecked: true };
            let saved = save(&b, live(&[]), KEY, unchecked).await.unwrap();
            assert_eq!((saved.status.state, saved.check), ("set", None));

            // And when it can't be reached at all.
            let port = {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            };
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &format!("http://127.0.0.1:{port}/api/v1"));
            let e = save(&b, live(&[]), KEY, SaveChoices::default())
                .await
                .unwrap_err();
            assert_eq!(
                (e.code, &e.params["inconclusive"]),
                ("network", &Value::Bool(true))
            );
            assert!(!file(dir.path()).exists());
            assert_eq!(
                save(&b, live(&[]), KEY, unchecked)
                    .await
                    .unwrap()
                    .status
                    .state,
                "set"
            );
        });
    }

    /// Review M1, scenario 1: with tasks running, a working management key
    /// of another account is refused, and the old key stays. No choice of
    /// A's gets past it.
    #[test]
    fn a_key_of_another_account_is_refused_while_tasks_are_running() {
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            let none = SaveChoices::default();
            save(&b, live(&[]), MGMT_KEY, none).await.unwrap();
            let running = vec![
                mock.state.insert("batonly-test-task-1"),
                mock.state.insert("batonly-test-task-2"),
            ];

            let e = save(&b, live(&running), OTHER_MGMT_KEY, none)
                .await
                .unwrap_err();
            assert_eq!(
                wire(&e),
                r#"{"code":"other_account","params":{"running":2,"unchecked":0,"unseen":2}}"#
            );
            // Saving "unchecked" is for when OpenRouter can't be asked; it
            // answered here.
            let unchecked = SaveChoices { unchecked: true };
            assert_eq!(
                save(&b, live(&running), OTHER_MGMT_KEY, unchecked)
                    .await
                    .unwrap_err()
                    .code,
                "other_account"
            );
            assert_eq!(
                std::fs::read_to_string(file(dir.path())).unwrap(),
                format!("{MGMT_KEY}\n"),
                "the old key stays"
            );
            // Nothing was done to the running keys.
            assert!(mock.state.live().iter().all(|k| !k.disabled));

            // The same account's key (here: the same key) sees them.
            assert!(save(&b, live(&running), MGMT_KEY, none).await.is_ok());
            // No task's key exists: any working management key will do.
            assert!(save(&b, live(&[]), OTHER_MGMT_KEY, none).await.is_ok());
            assert_eq!(
                std::fs::read_to_string(file(dir.path())).unwrap(),
                format!("{OTHER_MGMT_KEY}\n")
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_that_cant_be_used_says_why_and_where() {
        use std::os::unix::fs::PermissionsExt as _;
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            let file = file(dir.path());
            std::fs::write(&file, format!("{KEY}\n")).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            let s = status(&b);
            assert_eq!(s.state, "unusable");
            assert_eq!(
                s.problem,
                Some(
                    IpcError::new("loose_permissions")
                        .with("path", file.display().to_string())
                        .with("mode", "644")
                )
            );
            assert!(!wire(&s).contains("wxyz"), "{}", wire(&s));
            // Saving from the app replaces it with a private file.
            let saved = save(&b, live(&[]), MGMT_KEY, SaveChoices::default())
                .await
                .unwrap();
            assert_eq!(saved.status.state, "set");
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        });
    }

    /// Review R2-m3: Save, Remove and Test run in the order they were
    /// asked for. A save still waiting for OpenRouter finishes first, so
    /// what was asked for last is what holds.
    #[test]
    fn a_slow_save_never_overtakes_a_later_remove_or_save() {
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            let none = SaveChoices::default();
            let slow = std::time::Duration::from_millis(400);
            let later = std::time::Duration::from_millis(100);

            // Save (slow check), then Remove while it is still checking.
            *mock.state.key_delay.lock().unwrap() = slow;
            let (saved, removed) = tokio::join!(save(&b, live(&[]), MGMT_KEY, none), async {
                tokio::time::sleep(later).await;
                // OpenRouter answers at once from here on: without the
                // queue, the remove would finish first and the save would
                // put the key back.
                remove(&b, live(&[])).await
            });
            assert_eq!(saved.unwrap().status.state, "set");
            assert_eq!(removed.unwrap().state, "not_set");
            assert_eq!(status(&b).state, "not_set", "the later Remove holds");
            assert!(!file(dir.path()).exists());

            // Save a key (slow), then save another: the second one holds.
            let (first, second) = tokio::join!(save(&b, live(&[]), MGMT_KEY, none), async {
                tokio::time::sleep(later).await;
                *mock.state.key_delay.lock().unwrap() = std::time::Duration::ZERO;
                save(&b, live(&[]), OTHER_MGMT_KEY, none).await
            });
            assert!(first.is_ok() && second.is_ok());
            assert_eq!(
                std::fs::read_to_string(file(dir.path())).unwrap(),
                format!("{OTHER_MGMT_KEY}\n"),
                "the later Save holds"
            );
        });
    }

    /// Review R2-m4: an HTTP answer to the running-keys question (the key
    /// may not read other keys) is an answer, not "couldn't check": it
    /// can't be saved "unchecked". Only A's other choice applies.
    #[test]
    fn a_refusal_from_the_running_keys_check_cant_be_saved_unchecked() {
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            let none = SaveChoices::default();
            save(&b, live(&[]), MGMT_KEY, none).await.unwrap();
            let running = vec![mock.state.insert("batonly-test-task-1")];
            let unchecked = SaveChoices { unchecked: true };
            for (http, code) in [(403, "forbidden"), (401, "invalid"), (402, "out_of_credit")] {
                *mock.state.read_answer.lock().unwrap() = Some((http, Value::Null));
                for choices in [none, unchecked] {
                    let e = save(&b, live(&running), OTHER_MGMT_KEY, choices)
                        .await
                        .unwrap_err();
                    assert_eq!(
                        (e.code, &e.params["inconclusive"]),
                        (code, &Value::Bool(false)),
                        "HTTP {http}"
                    );
                }
            }
            // Review R3-m5: a running-keys check that couldn't be made (an
            // outage) is not waved through by "unchecked": A is told
            // to try again, or to wait for the tasks to finish.
            *mock.state.read_answer.lock().unwrap() = Some((503, Value::Null));
            for choices in [none, unchecked] {
                let e = save(&b, live(&running), OTHER_MGMT_KEY, choices)
                    .await
                    .unwrap_err();
                assert_eq!(
                    wire(&e),
                    r#"{"code":"running_unchecked","params":{"running":1,"unchecked":1,"unseen":0}}"#
                );
            }
            assert_eq!(
                std::fs::read_to_string(file(dir.path())).unwrap(),
                format!("{MGMT_KEY}\n"),
                "the old key stays through all of it"
            );
        });
    }

    /// Review R3-m2: a key that sees only some of the running keys is not
    /// "the same account": A is told how many it can't see.
    #[test]
    fn a_key_that_sees_only_some_running_keys_is_refused_with_the_count() {
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            let none = SaveChoices::default();
            // Newest first: a key of another account, then two of this one.
            let running = vec![
                "0000otheraccount".to_owned(),
                mock.state.insert("batonly-test-task-1"),
                mock.state.insert("batonly-test-task-2"),
            ];
            let e = save(&b, live(&running), MGMT_KEY, none).await.unwrap_err();
            assert_eq!(
                wire(&e),
                r#"{"code":"other_account","params":{"running":3,"unchecked":0,"unseen":1}}"#
            );
            assert!(!file(dir.path()).exists(), "not saved");
            // No choice of A's gets past it.
            let unchecked = SaveChoices { unchecked: true };
            assert_eq!(
                save(&b, live(&running), MGMT_KEY, unchecked)
                    .await
                    .unwrap_err()
                    .code,
                "other_account"
            );
            // A busy user's own key sees all 25 of their keys: saved.
            let many: Vec<String> = (0..25)
                .map(|n| mock.state.insert(&format!("batonly-test-many-{n}")))
                .collect();
            assert!(save(&b, live(&many), MGMT_KEY, none).await.is_ok());
        });
    }

    /// From review: Remove is refused while keys of A's tasks still
    /// exist. They can only be closed, and their tasks given more budget,
    /// with this management key.
    #[test]
    fn remove_is_refused_while_tasks_keys_exist() {
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            save(&b, live(&[]), MGMT_KEY, SaveChoices::default())
                .await
                .unwrap();
            let running = vec![
                mock.state.insert("batonly-test-task-1"),
                mock.state.insert("batonly-test-task-2"),
            ];
            let e = remove(&b, live(&running)).await.unwrap_err();
            assert_eq!(
                wire(&e),
                r#"{"code":"tasks_running","params":{"running":2}}"#
            );
            assert_eq!(
                std::fs::read_to_string(file(dir.path())).unwrap(),
                format!("{MGMT_KEY}\n"),
                "still there"
            );
            assert_eq!(status(&b).state, "set");
            // Once they are gone, it goes.
            assert_eq!(remove(&b, live(&[])).await.unwrap().state, "not_set");
            assert!(!file(dir.path()).exists());

            // A stored key that can't be used closes nothing: it can
            // always be removed.
            std::fs::write(file(dir.path()), "two words\n").unwrap();
            assert_eq!(status(&b).state, "unusable");
            assert_eq!(remove(&b, live(&running)).await.unwrap().state, "not_set");
        });
    }

    /// Review R5-m3: a task sent while a save is checking a new key waits
    /// for the save, and mints with the key that was saved; and a save
    /// asked for while a send is minting waits for it, and sees its key.
    /// No task key is minted with the old management key once a new one
    /// is saved.
    #[test]
    fn a_send_and_a_save_never_overlap() {
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            let none = SaveChoices::default();
            let slow = std::time::Duration::from_millis(300);
            let later = std::time::Duration::from_millis(60);

            // A save is checking the key (slowly); then A presses Send.
            *mock.state.key_delay.lock().unwrap() = slow;
            let (saved, minted_with) = tokio::join!(save(&b, live(&[]), MGMT_KEY, none), async {
                tokio::time::sleep(later).await;
                let _turn = b.turn().await;
                // What the backend mints with: the key file, read again.
                std::fs::read_to_string(file(dir.path())).ok()
            });
            assert!(saved.is_ok());
            assert_eq!(
                minted_with.as_deref(),
                Some(format!("{MGMT_KEY}\n").as_str()),
                "the send waited, and minted with the saved key"
            );
            *mock.state.key_delay.lock().unwrap() = std::time::Duration::ZERO;

            // A send is minting (with the stored key); then A saves another
            // account's key. The save waits, then sees the new task's key,
            // which that key can't see: refused.
            let keys = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let running: Running = {
                let keys = Arc::clone(&keys);
                Arc::new(move || Ok(keys.lock().unwrap().clone()))
            };
            let ((), saved) = tokio::join!(
                async {
                    let _turn = b.turn().await;
                    tokio::time::sleep(slow).await;
                    let minted = mock.state.insert("batonly-test-task-new");
                    keys.lock().unwrap().push(minted);
                },
                async {
                    tokio::time::sleep(later).await;
                    save(&b, running, OTHER_MGMT_KEY, none).await
                }
            );
            assert_eq!(saved.unwrap_err().code, "other_account");
            assert_eq!(
                std::fs::read_to_string(file(dir.path())).unwrap(),
                format!("{MGMT_KEY}\n")
            );
        });
    }

    /// A send takes the turn when it mints a key, and every Mode 1 send does (#957): the free-task setting can be
    /// turned on just after it was read, with a key save starting, so no Mode 1 send goes without waiting its turn.
    #[test]
    fn every_send_that_may_mint_takes_the_turn() {
        assert!(
            send_takes_turn(1),
            "free send: may mint when the setting is on"
        );
        assert!(send_takes_turn(2));
        assert!(send_takes_turn(3));
        assert!(!send_takes_turn(0));
        assert!(!send_takes_turn(4));
    }

    /// Review R3-n7: the running keys are read when the save has its
    /// turn, not when it was queued.
    #[test]
    fn the_running_keys_are_read_when_the_save_has_its_turn() {
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            let none = SaveChoices::default();
            let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let asked_at = Arc::new(std::sync::Mutex::new(None));
            let started = std::time::Instant::now();
            let running: Running = {
                let (asked, asked_at) = (Arc::clone(&asked), Arc::clone(&asked_at));
                Arc::new(move || {
                    asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    *asked_at.lock().unwrap() = Some(started.elapsed());
                    Ok(Vec::new())
                })
            };
            // A slow save is ahead in the queue.
            *mock.state.key_delay.lock().unwrap() = std::time::Duration::from_millis(300);
            let (_, second) = tokio::join!(save(&b, live(&[]), MGMT_KEY, none), async {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                *mock.state.key_delay.lock().unwrap() = std::time::Duration::ZERO;
                save(&b, running, MGMT_KEY, none).await
            });
            assert!(second.is_ok());
            assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert!(
                asked_at.lock().unwrap().unwrap() >= std::time::Duration::from_millis(300),
                "only after the save ahead of it was done"
            );
        });
    }

    /// A copy of a key that an interrupted save left in the data directory
    /// is deleted when the app starts.
    #[test]
    fn a_stale_temporary_key_file_is_deleted_at_startup() {
        let dir = tempfile::tempdir().unwrap();
        let stale = dir.path().join(".openrouter-mgmt.00000000deadbeef.tmp");
        std::fs::write(&stale, format!("{KEY}\n")).unwrap();
        let other = dir.path().join("identity.json");
        std::fs::write(&other, "{}").unwrap();
        let b = Billing::in_data_dir(dir.path());
        assert!(!stale.exists());
        assert!(other.exists());
        assert_eq!(wire(&status(&b)), NOT_SET);
    }

    #[test]
    fn test_key_asks_openrouter_about_the_typed_or_the_stored_key() {
        rt().block_on(async {
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);

            // Nothing typed, nothing stored.
            assert_eq!(test(&b, None).await.unwrap_err(), IpcError::new("not_set"));
            assert_eq!(
                test(&b, Some(" ")).await.unwrap_err(),
                IpcError::new("not_set")
            );
            // A typed key is checked without being stored.
            assert!(test(&b, Some(MGMT_KEY)).await.is_ok());
            assert_eq!(status(&b).state, "not_set");
            assert_eq!(test(&b, Some(KEY)).await.unwrap_err().code, "invalid");
            assert_eq!(
                test(&b, Some("two words")).await.unwrap_err(),
                IpcError::new("bad_format")
            );
            for (http, code) in [(402, "out_of_credit"), (403, "forbidden")] {
                *mock.state.key_answer.lock().unwrap() = Some((http, Value::Null));
                assert_eq!(test(&b, Some(KEY)).await.unwrap_err().code, code);
            }
            *mock.state.key_answer.lock().unwrap() = None;
            assert_eq!(
                IpcError::of_check(KeyCheckError::Provider { status: 503 }),
                IpcError::new("provider")
                    .with("inconclusive", true)
                    .with("status", 503)
            );
            // The stored key.
            save(&b, live(&[]), MGMT_KEY, SaveChoices::default())
                .await
                .unwrap();
            assert!(test(&b, None).await.is_ok());
            // Only looked at: nothing was minted.
            assert!(mock.state.all().is_empty());
        });
    }

    /// A check also answers what firmly limits the account, as the web
    /// view gets it: the workspace budget, the balance, auto top-up. No
    /// budget is an answer, not a failure.
    #[test]
    fn a_check_says_what_firmly_limits_the_account() {
        rt().block_on(async {
            use serde_json::json;
            let mock = MockOpenRouter::start().await;
            let dir = tempfile::tempdir().unwrap();
            let b = billing(dir.path(), &mock.base_url);
            let firm = |check: &KeyCheck| {
                let v = serde_json::to_value(check).unwrap();
                (
                    v["workspace_budget"].clone(),
                    v["balance_usd"].clone(),
                    v["auto_topup"].clone(),
                )
            };
            // Neither a budgets list nor credit figures to read.
            let check = test(&b, Some(MGMT_KEY)).await.unwrap();
            assert_eq!(
                firm(&check),
                (
                    json!({"state": "not_available"}),
                    json!(null),
                    json!("unknown")
                )
            );
            // No budget on the workspace, $20.50 left: saved all the same.
            *mock.state.budgets.lock().unwrap() = Some(json!([]));
            *mock.state.credits.lock().unwrap() = Some((25.0, 4.5));
            let saved = save(&b, live(&[]), MGMT_KEY, SaveChoices::default())
                .await
                .unwrap();
            assert_eq!(saved.status.state, "set");
            assert_eq!(
                firm(&saved.check.unwrap()),
                (json!({"state": "none"}), json!("20.5"), json!("unknown"))
            );
            // A budget: its amount and how often it starts again.
            *mock.state.budgets.lock().unwrap() = Some(json!([
                {"scope": "workspace", "limit_usd": 2, "reset_interval": "daily"},
            ]));
            let check = test(&b, None).await.unwrap();
            assert_eq!(
                firm(&check),
                (
                    json!({"state": "set", "limit_usd": "2", "reset": "daily"}),
                    json!("20.5"),
                    json!("unknown")
                )
            );
            assert!(mock.state.all().is_empty(), "only read");
        });
    }

    /// Review m4: with the simulated backend nothing touches a key file,
    /// even when the data directory is the real one, and nothing is sent.
    #[test]
    fn the_simulated_backend_never_touches_a_key_file() {
        rt().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            // The real key file of a real data directory.
            let real = file(dir.path());
            std::fs::write(&real, format!("{MGMT_KEY}\n")).unwrap();
            let before = std::fs::read(&real).unwrap();

            let b = Billing::simulated();
            assert_eq!(
                wire(&status(&b)),
                r#"{"needed":false,"state":"not_set","last4":null,"problem":null,"exposed_dir":null}"#
            );
            // Not checked (there is nowhere to send it), kept in memory.
            let saved = save(&b, live(&[]), KEY, SaveChoices::default()).await.unwrap();
            assert_eq!(
                (saved.status.state, saved.status.last4.as_deref(), saved.check),
                ("set", Some("wxyz"), None)
            );
            assert_eq!(
                test(&b, None).await.unwrap_err(),
                IpcError::new("simulated")
            );
            assert_eq!(remove(&b, live(&[])).await.unwrap().state, "not_set");
            assert_eq!(std::fs::read(&real).unwrap(), before);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        });
    }

    /// The address the key is sent to is fixed in the code: the real store
    /// has OpenRouter's, over TLS, whatever the data directory is.
    #[test]
    fn the_key_is_only_ever_sent_to_openrouter() {
        for dir in [
            "/nonexistent/batonly",
            "nonexistent-relative",
            "https://evil.example/api/v1",
        ] {
            let b = Billing::in_data_dir(Path::new(dir));
            assert_eq!(b.api_base.as_deref(), Some("https://openrouter.ai/api/v1"));
        }
        assert!(KEYS_PAGE.starts_with("https://openrouter.ai/"));
        assert!(SETTINGS_PAGE.starts_with("https://openrouter.ai/"));
    }
}
