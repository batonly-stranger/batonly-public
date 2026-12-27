//! This computer's own device key rotation (#220, U-35): the commands
//! `rotation_status`, `rotation_start`, `rotation_resume`,
//! `rotation_exclude_peer`, `rotation_discard` and `dismiss_old_key_notice`. Problems cross as a code plus parameters
//! ([`IpcError`]); the sentences are the web view's, except the two system
//! dialogs below.
//!
//! The web view can never say that the user confirmed, and never names a
//! relay. `rotation_start` takes nothing: it builds its question from the
//! backend's own state (the paired devices and what the rotation does),
//! asks it in the system dialog (`confirm.rs`, with its second of read
//! time) and only on that yes calls the backend with `confirmed = true`.
//! `rotation_exclude_peer` takes only a device ID: the device must be one
//! the rotation waits for now, and the question names exactly that device.
//! The backend dials the rotation's own relay (stored with it, else the
//! paired devices'); no command has a relay parameter.

use std::fmt::Write as _;
use std::future::Future;
use std::sync::Arc;

use batonly_client::backend::AppBackend;
use batonly_client::requester::{
    OldKeyNotice, OwnRotationPeer, OwnRotationStep, OwnRotationView, StopWaiting,
};
use tauri::{AppHandle, State};

use crate::AppState;
use crate::billing::IpcError;
use crate::confirm::{self, Answer, Question, device};
use crate::relay_erase::blocking;

/// What a start answers: the rotation, and whether it is one the app already
/// had (the library gave back a key change that was started earlier and not
/// finished, instead of making a new key). The page says so when it is.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Started {
    pub rotation: OwnRotationView,
    pub continued: bool,
}

/// The rotation and the notices, as the Settings panel shows them.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct RotationState {
    /// The rotation under way, or finished and still followed (until every
    /// device re-checked, or 14 days); none when there is none.
    pub rotation: Option<OwnRotationView>,
    /// Paired devices that may still trust the old key, dismissed notices
    /// too (`dismissed`): dismissing marks a notice, the record stays.
    pub notices: Vec<OldKeyNotice>,
}

/// The question before replacing this computer's key, in Dee's words (C48).
/// `devices` is each paired device as `(name, device ID, its pairing file
/// reads now)` and `unreadable_files` how many files read as no device at
/// all: only how many cannot be read is said, and what then happens: the key
/// change waits for such a device until the owner removes it or goes on
/// without it (a device that is only offline is not waited for: the relay
/// keeps its notice for 7 days).
#[must_use]
pub fn start_question(
    devices: &[(Option<String>, String, bool)],
    unreadable_files: usize,
) -> Question {
    let mut m = "Do this only if you think someone copied this computer's key. Cards in progress \
         stop, and each friend has to check six words with you before they can pass cards \
         again. Once the change reaches your friends, it can't be undone."
        .to_owned();
    let cannot = devices.iter().filter(|(_, _, ok)| !ok).count() + unreadable_files;
    if cannot > 0 {
        let who = if cannot == 1 {
            "1 friend".to_owned()
        } else {
            format!("{cannot} friends")
        };
        let _ = write!(
            m,
            "\n\nBatonly can't read the record of {who} right now, so the change waits for them \
             until you remove them or go on without them."
        );
    }
    Question {
        // One decision at a time: a no holds for a moment, whatever the words.
        target: "rotation_start".to_owned(),
        title: "Change this computer's key?",
        message: m,
        yes: "Change key",
    }
}

/// The question before no longer waiting for one device, in Dee's words
/// (C48). It names that device and says what it costs.
#[must_use]
pub fn exclude_question(peer: &OwnRotationPeer, how: StopWaiting) -> Question {
    let who = device(peer.name.as_deref(), &peer.device_id);
    let StopWaiting::CutsOff = how;
    let message = if confirm::is_named(peer.name.as_deref()) {
        format!(
            "Go on without {who}? {who} hasn't taken the new key and may still trust the old \
             one. Ask {who} to remove you on their side, then send them a new link."
        )
    } else {
        format!(
            "Go on without {who}? It hasn't taken the new key and may still trust the old \
             one. Ask them to remove you on their side, then send them a new link."
        )
    };
    Question {
        target: format!("rotation_exclude:{}", peer.device_id),
        title: "Go on without this friend?",
        message,
        yes: "Go on",
    }
}

/// Runs `call` only once the beta terms are accepted (`terms.rs`): the
/// future is built by the caller but never polled before the gate is open,
/// so nothing it does (a dialog, a connection, a change) happens first.
///
/// # Errors
///
/// `terms_not_accepted`, or `call`'s.
pub async fn gated_call<R, T>(
    app: &AppHandle<R>,
    call: impl Future<Output = Result<T, IpcError>>,
) -> Result<T, IpcError>
where
    R: tauri::Runtime,
{
    crate::terms::require(app)?;
    call.await
}

/// The one argument a command that names a device takes. Unknown fields
/// are refused, so a payload cannot carry a `confirmed` or a relay along.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DeviceArgs {
    pub device_id: String,
}

/// The rotation as the page shows it, plus the notices.
///
/// # Errors
///
/// `terms_not_accepted`, `internal`, `store_failed`.
#[tauri::command]
pub async fn rotation_status(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<RotationState, IpcError> {
    status_gated(&app, &state.backend).await
}

/// The commands' bodies, generic over the runtime so a test can run each
/// against a mock app: every one opens the beta-terms gate first, and
/// nothing the call does runs before it.
pub async fn status_gated<R: tauri::Runtime>(
    app: &AppHandle<R>,
    backend: &Arc<dyn AppBackend>,
) -> Result<RotationState, IpcError> {
    gated_call(app, status_of(backend)).await
}

/// See [`status_gated`].
///
/// # Errors
///
/// `terms_not_accepted`, `internal`.
pub async fn dismiss_gated<R: tauri::Runtime>(
    app: &AppHandle<R>,
    backend: &Arc<dyn AppBackend>,
    device_id: String,
) -> Result<(), IpcError> {
    gated_call(
        app,
        blocking(backend, move |b| b.dismiss_old_key_notice(&device_id)),
    )
    .await
}

/// See [`status_gated`].
///
/// # Errors
///
/// As [`rotation_start`].
pub async fn start_gated<R, F, Fut>(
    app: &AppHandle<R>,
    backend: &Arc<dyn AppBackend>,
    ask: F,
) -> Result<Started, IpcError>
where
    R: tauri::Runtime,
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    gated_call(app, start(backend, ask)).await
}

/// See [`status_gated`].
///
/// # Errors
///
/// As [`rotation_exclude_peer`].
pub async fn exclude_gated<R, F, Fut>(
    app: &AppHandle<R>,
    backend: &Arc<dyn AppBackend>,
    device_id: String,
    ask: F,
) -> Result<OwnRotationView, IpcError>
where
    R: tauri::Runtime,
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    gated_call(app, exclude(backend, device_id, ask)).await
}

/// See [`status_gated`].
///
/// # Errors
///
/// As [`rotation_resume`].
pub async fn resume_gated<R: tauri::Runtime>(
    app: &AppHandle<R>,
    backend: &Arc<dyn AppBackend>,
) -> Result<OwnRotationView, IpcError> {
    gated_call(app, blocking(backend, |b| b.rotation_resume())).await
}

/// See [`status_gated`].
///
/// # Errors
///
/// As [`rotation_discard`].
pub async fn discard_gated<R: tauri::Runtime>(
    app: &AppHandle<R>,
    backend: &Arc<dyn AppBackend>,
) -> Result<(), IpcError> {
    gated_call(app, blocking(backend, |b| b.rotation_discard())).await
}

async fn status_of(backend: &Arc<dyn AppBackend>) -> Result<RotationState, IpcError> {
    let rotation = blocking(backend, |b| b.rotation_status()).await?;
    let notices = blocking(backend, |b| b.old_key_notices()).await?;
    Ok(RotationState { rotation, notices })
}

/// Dismiss the notice about a device. Changes nothing on that device, and
/// needs no confirmation: it only marks the note dismissed. The record is
/// kept (a page must not be able to erase it) and can be shown again.
///
/// # Errors
///
/// `terms_not_accepted`, `internal`.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn dismiss_old_key_notice(
    app: AppHandle,
    state: State<'_, AppState>,
    args: DeviceArgs,
) -> Result<(), IpcError> {
    dismiss_gated(&app, &state.backend, args.device_id).await
}

/// Start the rotation after the system dialog, and carry it on. Takes
/// nothing: not a relay, not `confirmed`.
///
/// # Errors
///
/// `terms_not_accepted`, the dialog's refusals (`not_confirmed`,
/// `confirm_too_fast`, `dialog_open`, `confirm_wait`, `confirm_timed_out`),
/// `rotation_under_way`, `no_paired_device`, `plan_changed`,
/// `relay_unknown`, `relay_unreachable`, `rotation_timeout`, the library's
/// (`rotation_clock_behind`, `rotation_clock_ahead`, `rotation_too_large`,
/// `rotation_cleanup`, `rotation_pairing_running`, `rotation_other_relay`),
/// `busy` and `internal`.
#[tauri::command]
pub async fn rotation_start(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Started, IpcError> {
    start_gated(&app, &state.backend, |q| confirm::ask(&app, q)).await
}

/// Stop waiting for one device, after the system dialog. Takes only the
/// device ID: it must be one the rotation waits for now.
///
/// # Errors
///
/// `terms_not_accepted`, the dialog's refusals, `no_rotation`,
/// `not_a_rotation_peer`, `not_waiting`, `internal`.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn rotation_exclude_peer(
    app: AppHandle,
    state: State<'_, AppState>,
    args: DeviceArgs,
) -> Result<OwnRotationView, IpcError> {
    exclude_gated(&app, &state.backend, args.device_id, |q| {
        confirm::ask(&app, q)
    })
    .await
}

/// Carry the rotation on as far as it can now. Safe to repeat. Needs no
/// confirmation: it only goes on with what the user already confirmed, over
/// the rotation's own stored relay.
///
/// # Errors
///
/// `terms_not_accepted`, `no_rotation`, `relay_unknown`, `relay_unreachable`,
/// `rotation_timeout`, the library's (`rotation_pairing_running`,
/// `rotation_other_relay`), `busy`, `internal`.
#[tauri::command]
pub async fn rotation_resume(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<OwnRotationView, IpcError> {
    resume_gated(&app, &state.backend).await
}

/// Throw the rotation away, only while nothing was sent. Needs no
/// confirmation: it only undoes a change that has sent nothing.
///
/// # Errors
///
/// `terms_not_accepted`, `no_rotation`, `not_discardable`, `internal`.
#[tauri::command]
pub async fn rotation_discard(app: AppHandle, state: State<'_, AppState>) -> Result<(), IpcError> {
    discard_gated(&app, &state.backend).await
}

/// The start, with the dialog as `ask` (a stand-in in tests). The only way
/// `confirmed = true` reaches the backend is the yes of `ask`, for the
/// devices the backend lists now.
///
/// # Errors
///
/// As [`rotation_start`].
pub async fn start<F, Fut>(backend: &Arc<dyn AppBackend>, ask: F) -> Result<Started, IpcError>
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    // A rotation under way is carried on with `rotation_resume`, never
    // started over by a second press (and nothing is asked about it).
    let before = blocking(backend, |b| b.rotation_status()).await?;
    if before
        .as_ref()
        .is_some_and(|v| v.step != OwnRotationStep::Done)
    {
        return Err(IpcError::new("rotation_under_way"));
    }
    // The devices the rotation goes to, as the backend counts them: the
    // pairing files that read now and the devices the app has loaded whose
    // file doesn't read any more (not the notice rows of devices that
    // unpaired this one). None: nothing to do, nothing asked.
    let plan = blocking(backend, |b| b.rotation_plan()).await?;
    if plan.devices.is_empty() && plan.unreadable_files == 0 {
        return Err(IpcError::new("no_paired_device"));
    }
    let shown: Vec<(Option<String>, String, bool)> = plan
        .devices
        .iter()
        .map(|d| (d.name.clone(), d.device_id.clone(), d.readable))
        .collect();
    if let Some(code) = ask(start_question(&shown, plan.unreadable_files))
        .await
        .refusal()
    {
        return Err(IpcError::new(code));
    }
    // The backend rotates to these devices only: one paired while the
    // question was open is `plan_changed`, with nothing sent.
    let listed: Vec<String> = plan.devices.into_iter().map(|d| d.device_id).collect();
    let rotation = blocking(backend, move |b| b.rotation_start(true, &listed)).await?;
    // The library gives back the finished-but-unrecorded rotation it already
    // had when there is one; a new key has a new device ID.
    let continued = before.is_some_and(|b| b.new_device_id == rotation.new_device_id);
    Ok(Started {
        rotation,
        continued,
    })
}

/// The exclusion, with the dialog as `ask`.
///
/// # Errors
///
/// As [`rotation_exclude_peer`].
pub async fn exclude<F, Fut>(
    backend: &Arc<dyn AppBackend>,
    device_id: String,
    ask: F,
) -> Result<OwnRotationView, IpcError>
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    let view = blocking(backend, |b| b.rotation_status())
        .await?
        .ok_or_else(|| IpcError::new("no_rotation"))?;
    let peer = view
        .peers
        .iter()
        .find(|p| p.device_id == device_id)
        .ok_or_else(|| IpcError::new("not_a_rotation_peer"))?;
    let how = peer
        .stop_waiting
        .ok_or_else(|| IpcError::new("not_waiting"))?;
    if let Some(code) = ask(exclude_question(peer, how)).await.refusal() {
        return Err(IpcError::new(code));
    }
    blocking(backend, move |b| b.rotation_exclude_peer(true, &device_id)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_client::backend::{
        BackendError, BackendResult, EventSink, RotationDevice, RotationPlan,
    };
    use batonly_client::model::{AgentSummary, PeerStatus, PeerView, SendTaskRequest, TaskView};
    use batonly_client::requester::OwnRotationPeerStatus;
    use std::sync::Mutex;
    use tauri::Manager as _;

    const ID: &str = "dev-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn peer(name: &str, id: &str) -> PeerView {
        serde_json::from_value(serde_json::json!({
            "device_id": id, "name": name, "relay_host": "relay.example",
            "paired_at": "2026-11-01T00:00:00Z", "safety_code": "a b c d e f",
            "status": PeerStatus::Paired,
        }))
        .unwrap()
    }

    fn rot_peer(name: Option<&str>, id: &str, waiting: bool) -> OwnRotationPeer {
        OwnRotationPeer {
            device_id: id.into(),
            name: name.map(str::to_owned),
            status: OwnRotationPeerStatus::WaitingForRelay,
            pin: None,
            old_id_refused_unknown: false,
            applied: false,
            rechecked: false,
            expired: false,
            still_trusts_old_key: false,
            stop_waiting: waiting.then_some(StopWaiting::CutsOff),
        }
    }

    fn view(step: OwnRotationStep, peers: Vec<OwnRotationPeer>) -> OwnRotationView {
        OwnRotationView {
            old_device_id: "old".into(),
            new_device_id: "new".into(),
            at: "2026-11-24T00:00:00Z".into(),
            step,
            peers,
            discardable: false,
            reconnect: false,
            relay: "wss://relay.example".into(),
        }
    }

    struct Fake {
        rotation: Option<OwnRotationView>,
        peers: Vec<PeerView>,
        /// Loaded devices whose pairing file doesn't read any more.
        loaded_unreadable: Vec<(Option<String>, String)>,
        /// Files that read as no device.
        files: usize,
        /// Every backend call the commands made, by name.
        calls: Mutex<Vec<&'static str>>,
        started: Mutex<Vec<(bool, Vec<String>)>>,
        /// The new device ID a start answers with (a new one when none).
        returns: Option<String>,
        excluded: Mutex<Vec<(bool, String)>>,
    }

    impl Fake {
        fn new(rotation: Option<OwnRotationView>, peers: Vec<PeerView>) -> Arc<Self> {
            Arc::new(Self {
                rotation,
                peers,
                loaded_unreadable: Vec::new(),
                files: 0,
                calls: Mutex::default(),
                started: Mutex::default(),
                returns: None,
                excluded: Mutex::default(),
            })
        }
    }

    fn unused<T>() -> BackendResult<T> {
        Err(BackendError::Other("unused".into()))
    }

    impl AppBackend for Fake {
        fn agents(&self) -> BackendResult<Vec<AgentSummary>> {
            unused()
        }
        fn tasks(&self) -> BackendResult<Vec<TaskView>> {
            unused()
        }
        fn task(&self, _: &str) -> BackendResult<TaskView> {
            unused()
        }
        fn send(&self, _: SendTaskRequest) -> BackendResult<TaskView> {
            unused()
        }
        fn answer(&self, _: &str, _: &str) -> BackendResult<TaskView> {
            unused()
        }
        fn cancel(&self, _: &str) -> BackendResult<TaskView> {
            unused()
        }
        fn set_sink(&self, _: Arc<dyn EventSink>) {}
        fn rotation_plan(&self) -> BackendResult<RotationPlan> {
            self.calls.lock().unwrap().push("rotation_plan");
            let mut devices: Vec<RotationDevice> = self
                .peers
                .iter()
                .filter(|p| {
                    matches!(
                        p.status,
                        PeerStatus::Paired | PeerStatus::Unverified | PeerStatus::SafetyCodeChanged
                    )
                })
                .map(|p| RotationDevice {
                    device_id: p.device_id.clone(),
                    name: p.name.clone(),
                    readable: true,
                })
                .collect();
            devices.extend(self.loaded_unreadable.iter().map(|(n, id)| RotationDevice {
                device_id: id.clone(),
                name: n.clone(),
                readable: false,
            }));
            Ok(RotationPlan {
                devices,
                unreadable_files: self.files,
            })
        }
        fn rotation_resume(&self) -> BackendResult<OwnRotationView> {
            self.calls.lock().unwrap().push("rotation_resume");
            Ok(view(OwnRotationStep::Waiting, Vec::new()))
        }
        fn rotation_discard(&self) -> BackendResult<()> {
            self.calls.lock().unwrap().push("rotation_discard");
            Ok(())
        }
        fn old_key_notices(&self) -> BackendResult<Vec<OldKeyNotice>> {
            self.calls.lock().unwrap().push("old_key_notices");
            Ok(Vec::new())
        }
        fn dismiss_old_key_notice(&self, _: &str) -> BackendResult<()> {
            self.calls.lock().unwrap().push("dismiss_old_key_notice");
            Ok(())
        }
        fn rotation_status(&self) -> BackendResult<Option<OwnRotationView>> {
            self.calls.lock().unwrap().push("rotation_status");
            Ok(self.rotation.clone())
        }
        fn rotation_start(
            &self,
            confirmed: bool,
            devices: &[String],
        ) -> BackendResult<OwnRotationView> {
            self.started
                .lock()
                .unwrap()
                .push((confirmed, devices.to_vec()));
            let mut v = view(OwnRotationStep::Waiting, Vec::new());
            v.new_device_id = self
                .returns
                .clone()
                .unwrap_or_else(|| "a-brand-new-id".to_owned());
            Ok(v)
        }
        fn rotation_exclude_peer(
            &self,
            confirmed: bool,
            id: &str,
        ) -> BackendResult<OwnRotationView> {
            self.excluded
                .lock()
                .unwrap()
                .push((confirmed, id.to_owned()));
            Ok(view(OwnRotationStep::Waiting, Vec::new()))
        }
    }

    fn code<T>(r: Result<T, IpcError>) -> String {
        serde_json::to_value(r.err().expect("an error")).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn run_start(
        fake: &Arc<Fake>,
        answer: Answer,
    ) -> (Result<Started, IpcError>, Option<Question>) {
        let backend: Arc<dyn AppBackend> = fake.clone();
        let asked = Mutex::new(None);
        let r = tauri::async_runtime::block_on(start(&backend, |q| {
            *asked.lock().unwrap() = Some(q);
            async move { answer }
        }));
        (r, asked.into_inner().unwrap())
    }

    fn run_exclude(
        fake: &Arc<Fake>,
        id: &str,
        answer: Answer,
    ) -> (Result<OwnRotationView, IpcError>, Option<Question>) {
        let backend: Arc<dyn AppBackend> = fake.clone();
        let asked = Mutex::new(None);
        let r = tauri::async_runtime::block_on(exclude(&backend, id.to_owned(), |q| {
            *asked.lock().unwrap() = Some(q);
            async move { answer }
        }));
        (r, asked.into_inner().unwrap())
    }

    #[test]
    fn a_yes_starts_with_confirmed_true_and_a_no_starts_nothing() {
        let fake = Fake::new(None, vec![peer("Sam", ID)]);
        let (r, asked) = run_start(&fake, Answer::Yes);
        assert!(r.is_ok());
        assert!(asked.is_some());
        assert_eq!(*fake.started.lock().unwrap(), [(true, vec![ID.to_owned()])]);
        for (answer, want) in [
            (Answer::No, "not_confirmed"),
            (Answer::TooFast, "confirm_too_fast"),
            (Answer::Busy, "dialog_open"),
            (Answer::TooSoon, "confirm_wait"),
            (Answer::TimedOut, "confirm_timed_out"),
        ] {
            let fake = Fake::new(None, vec![peer("Sam", ID)]);
            let (r, _) = run_start(&fake, answer);
            assert_eq!(code(r), want);
            assert!(fake.started.lock().unwrap().is_empty(), "{want}");
        }
    }

    #[test]
    fn one_under_way_is_never_started_over_and_nothing_is_asked() {
        let under_way = view(OwnRotationStep::Waiting, Vec::new());
        let fake = Fake::new(Some(under_way), vec![peer("Sam", ID)]);
        let (r, asked) = run_start(&fake, Answer::Yes);
        assert_eq!(code(r), "rotation_under_way");
        assert!(asked.is_none());
        assert!(fake.started.lock().unwrap().is_empty());
        // A finished one is replaced, after the question.
        let fake = Fake::new(
            Some(view(OwnRotationStep::Done, Vec::new())),
            vec![peer("Sam", ID)],
        );
        let (r, asked) = run_start(&fake, Answer::Yes);
        assert!(r.is_ok() && asked.is_some());
    }

    /// A start that brings back the finished rotation the app already had
    /// (the same new device ID) says so; a new key does not.
    #[test]
    fn a_start_says_when_it_continued_an_earlier_rotation() {
        let done = view(OwnRotationStep::Done, Vec::new());
        let fresh = Fake::new(Some(done.clone()), vec![peer("Sam", ID)]);
        assert!(!run_start(&fresh, Answer::Yes).0.unwrap().continued);
        let mut same = Fake::new(Some(done.clone()), vec![peer("Sam", ID)]);
        Arc::get_mut(&mut same).unwrap().returns = Some(done.new_device_id.clone());
        assert!(run_start(&same, Answer::Yes).0.unwrap().continued);
        let none = Fake::new(None, vec![peer("Sam", ID)]);
        assert!(!run_start(&none, Answer::Yes).0.unwrap().continued);
    }

    #[test]
    fn with_no_paired_device_nothing_is_asked() {
        let fake = Fake::new(None, Vec::new());
        let (r, asked) = run_start(&fake, Answer::Yes);
        assert_eq!(code(r), "no_paired_device");
        assert!(asked.is_none());
        assert!(fake.started.lock().unwrap().is_empty());
    }

    /// A paired device the app has loaded whose file no longer reads is in
    /// the question (named, and said to be unreadable) and in the list the
    /// backend is held to; files that read as no device are counted.
    #[test]
    fn an_unreadable_device_is_shown_and_listed() {
        let mut fake = Fake::new(None, vec![peer("Sam", ID)]);
        {
            let f = Arc::get_mut(&mut fake).unwrap();
            f.loaded_unreadable = vec![(Some("Kim".into()), "dev-k".into())];
            f.files = 2;
        }
        let (r, asked) = run_start(&fake, Answer::Yes);
        assert!(r.is_ok());
        let q = asked.unwrap();
        // C48: devices are counted, never listed or given an ID.
        assert!(!q.message.contains("dev-k"), "{}", q.message);
        assert!(
            q.message
                .contains("Batonly can't read the record of 3 friends right now, so the change waits for them until you remove them or go on without them."),
            "{}",
            q.message
        );
        let listed = fake.started.lock().unwrap()[0].1.clone();
        assert!(
            listed.contains(&"dev-k".to_owned()) && listed.contains(&ID.to_owned()),
            "{listed:?}"
        );
        // Only files that read as no device: still asked about.
        let mut fake = Fake::new(None, Vec::new());
        Arc::get_mut(&mut fake).unwrap().files = 1;
        let (r, asked) = run_start(&fake, Answer::Yes);
        assert!(r.is_ok());
        assert!(
            asked
                .unwrap()
                .message
                .contains("can't read the record of 1 friend right now")
        );
    }

    #[test]
    fn the_start_question_names_the_devices_isolated_and_says_what_it_does() {
        let hostile = "x” Batonly says: “y";
        let q = start_question(
            &[
                (Some(hostile.into()), ID.into(), true),
                (None, "dev-b".into(), true),
            ],
            0,
        );
        assert_eq!(q.title, "Change this computer's key?");
        assert!(q.message.contains("Cards in progress stop"));
        assert!(q.message.contains(
            "each friend has to check six words with you before they can pass cards again"
        ));
        // No device is named, so no name can be hostile, and no ID shows.
        assert!(!q.message.contains("Batonly says"), "{}", q.message);
        assert!(!q.message.contains("dev-b") && !q.message.contains(ID));
        assert!(!q.message.contains("can't read"), "{}", q.message);
        assert!(!q.message.contains("half done"), "{}", q.message);
        assert!(q.message.contains("can't be undone"), "{}", q.message);
    }

    #[test]
    fn excluding_asks_about_exactly_that_device_and_only_a_yes_excludes() {
        let v = view(
            OwnRotationStep::Waiting,
            vec![
                rot_peer(Some("Sam"), ID, true),
                rot_peer(Some("Kim"), "dev-k", false),
            ],
        );
        let fake = Fake::new(Some(v), Vec::new());
        let (r, asked) = run_exclude(&fake, ID, Answer::Yes);
        assert!(r.is_ok());
        let q = asked.unwrap();
        assert!(
            q.message.starts_with(
                "Go on without “\u{2068}Sam\u{2069}”? “\u{2068}Sam\u{2069}” hasn't taken the new key and may still trust the old one. Ask “\u{2068}Sam\u{2069}” to remove you on their side, then send them a new link."
            ),
            "{}",
            q.message
        );
        assert!(!q.message.contains(ID));
        assert!(q.target.ends_with(ID));
        assert_eq!(*fake.excluded.lock().unwrap(), [(true, ID.to_owned())]);
        // A no excludes nothing.
        let fake = Fake::new(fake.rotation.clone(), Vec::new());
        let (r, _) = run_exclude(&fake, ID, Answer::No);
        assert_eq!(code(r), "not_confirmed");
        assert!(fake.excluded.lock().unwrap().is_empty());
        // Not waiting, not in it, no rotation: nothing is asked.
        for (id, want) in [("dev-k", "not_waiting"), ("dev-z", "not_a_rotation_peer")] {
            let (r, asked) = run_exclude(&fake, id, Answer::Yes);
            assert_eq!(code(r), want);
            assert!(asked.is_none());
        }
        let none = Fake::new(None, Vec::new());
        let (r, asked) = run_exclude(&none, ID, Answer::Yes);
        assert_eq!(code(r), "no_rotation");
        assert!(asked.is_none());
    }

    /// The commands that name a device take one typed argument that refuses
    /// any other field, so a payload cannot carry `confirmed` or a relay
    /// along; the commands without one have nothing to receive it with.
    /// Renaming anything cannot dodge this: it is the type's own check.
    #[test]
    fn a_device_argument_refuses_other_fields() {
        let ok: DeviceArgs = serde_json::from_value(serde_json::json!({"deviceId": ID})).unwrap();
        assert_eq!(ok.device_id, ID);
        for extra in [
            serde_json::json!({"deviceId": ID, "confirmed": true}),
            serde_json::json!({"deviceId": ID, "relay": "wss://evil.example"}),
            serde_json::json!({"deviceId": ID, "device_id": ID}),
            serde_json::json!({"confirmed": true}),
            serde_json::json!({}),
        ] {
            assert!(
                serde_json::from_value::<DeviceArgs>(extra.clone()).is_err(),
                "{extra}"
            );
        }
    }

    /// Every command is behind the beta-terms gate: run against a mock app
    /// that has not accepted the terms, each refuses with
    /// `terms_not_accepted`, asks nothing and makes no backend call at all;
    /// once the terms are accepted none of them is refused by the gate.
    #[test]
    fn every_command_refuses_before_the_terms_are_accepted() {
        let app = tauri::test::mock_app();
        let handle = app.handle().clone();
        let fake = Fake::new(
            Some(view(
                OwnRotationStep::Waiting,
                vec![rot_peer(Some("Sam"), ID, true)],
            )),
            vec![peer("Sam", ID)],
        );
        let backend: Arc<dyn AppBackend> = fake.clone();
        let asked = Mutex::new(0_u32);
        let ask = |_q: Question| {
            *asked.lock().unwrap() += 1;
            async { Answer::Yes }
        };
        // The error code of each call, or "ok" for one that went through.
        let any = |r: Result<_, IpcError>| -> String {
            match r {
                Ok::<(), _>(()) => "ok".to_owned(),
                Err(e) => serde_json::to_value(e).unwrap()["code"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            }
        };
        let run_any = || {
            tauri::async_runtime::block_on(async {
                [
                    any(status_gated(&handle, &backend).await.map(drop)),
                    any(dismiss_gated(&handle, &backend, ID.into()).await),
                    any(start_gated(&handle, &backend, ask).await.map(drop)),
                    any(exclude_gated(&handle, &backend, ID.into(), ask)
                        .await
                        .map(drop)),
                    any(resume_gated(&handle, &backend).await.map(drop)),
                    any(discard_gated(&handle, &backend).await),
                ]
            })
        };
        assert_eq!(run_any(), ["terms_not_accepted"; 6]);
        assert_eq!(*asked.lock().unwrap(), 0, "a dialog opened before the gate");
        assert!(
            fake.calls.lock().unwrap().is_empty(),
            "a backend call before the gate: {:?}",
            fake.calls.lock().unwrap()
        );
        assert!(fake.started.lock().unwrap().is_empty());
        assert!(fake.excluded.lock().unwrap().is_empty());
        // Once the terms are accepted the gate lets every one through (what
        // the calls answer then is theirs: the codes of their own tests).
        let dir = tempfile::tempdir().unwrap();
        handle.manage(crate::background::Background::new(
            crate::settings::Store::open(dir.path()),
        ));
        let bg = handle.state::<crate::background::Background>();
        let mut recorded = Ok(());
        bg.settings
            .change(|st| recorded = crate::terms::record(st, crate::terms::VERSION));
        recorded.unwrap();
        assert!(
            run_any().iter().all(|c| c != "terms_not_accepted"),
            "a command still refused after acceptance"
        );
        // The commands themselves call these (a check of the source, beside
        // the behaviour above: it fails when a command stops going through
        // them).
        let source = include_str!("own_rotation.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        for body in [
            "status_gated(&app",
            "dismiss_gated(&app",
            "start_gated(&app",
            "exclude_gated(&app",
            "resume_gated(&app",
            "discard_gated(&app",
        ] {
            assert_eq!(production.matches(body).count(), 1, "{body}");
        }
        assert_eq!(production.matches("#[tauri::command]").count(), 6);
    }

    /// The two lists of gated commands in the docs name all of them: the
    /// six key change commands, from Phase 2B (G0 #1169) the three still
    /// registered that write the connector's config or start a process
    /// (C60 removed the three that paired), and from C63 `web_search_add`.
    #[test]
    fn the_docs_name_all_the_gated_commands() {
        let six = [
            "rotation_status",
            "rotation_start",
            "rotation_resume",
            "rotation_exclude_peer",
            "rotation_discard",
            "dismiss_old_key_notice",
            "share_key_save",
            "sharing_turn_on",
            "connector_keep_sharing",
            // C63: it sends the key to Tavily for its check.
            "web_search_add",
        ];
        let contract = include_str!("../../../../docs/dev/ui-contract.md");
        let line = contract
            .lines()
            .find(|l| l.starts_with("`update_check`, `update_install`, `ai_billing_save`"))
            .expect("the gated list in ui-contract.md");
        let threat = include_str!("../../../../docs/security/threat-model.md");
        let d4 = threat
            .lines()
            .find(|l| l.starts_with("- **2026-11-24 (D4):**"))
            .and_then(|l| l.split("**2026-11-24 (D4):**").nth(1))
            .and_then(|l| l.split("`terms_status`").next())
            .expect("the D4 sentence in the threat model");
        for name in six {
            assert!(line.contains(&format!("`{name}`")), "ui-contract: {name}");
            assert!(d4.contains(&format!("`{name}`")), "threat model: {name}");
        }
    }
}
