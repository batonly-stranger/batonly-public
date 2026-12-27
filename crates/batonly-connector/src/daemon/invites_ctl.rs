//! The connector's invite links (Phase 2D, C12, #1413): the background
//! service holds every invite link the owner makes, across a closed window,
//! sleep and a restart, for its lifetime (N4). A thin layer over the shared
//! code ([`crate::invites`]); the app and the terminal (`batonly invite`)
//! both come through here, so a link made either way is the same link.
//!
//! **Ops** (ui-contract.md § 5.5, group `invites`):
//! - `invite.make` (queued): makes a link and opens its relay token on this
//!   connector's relay connection. Its result is `{invite, expires_at,
//!   name}`: **no link**, since a command's result is stored on disk.
//! - `invite.link {invite, terminal?}` (a read, from memory): the link itself, once.
//!   `terminal` (C89): shown in a terminal, not copied, so no time of copying is kept.
//!   A link nobody takes within [`crate::invites::LINK_TAKEN_WITHIN`] is
//!   deleted, as the six-word invitation's is.
//! - `invite.stop` (queued): `{invite}` or `{link_ref}` (what the terminal
//!   computes from a pasted link, never the link) ends one link; `{all:
//!   true}` ends every link. Whoever a link let in stays in: removing
//!   people is "Remove" and "Remove everyone's access" (C14, C52), which
//!   withdraw with [`invites::Withdrawal::HolderRemoved`].
//! - `invite.name` (queued): `{name}` puts the owner's chosen name in place
//!   of the computer's, `{computer: true}` goes back; no member reads it.
//!
//! - `invite.six_words` (queued, a read): `{on}`, whether "Always check
//!   new people with six words" is on (C15). `invite.six_words_on` turns it
//!   on and stops every link, link only (it narrows: no question);
//!   `invite.six_words_off` turns it off (it widens: `confirmed: true`,
//!   N10 § 2.3). While it is on, `invite.make` is refused
//!   [`batonly_core::invite::code::SIX_WORDS_ON`] and new people get in
//!   only with the six words (`pair.invite`).
//!
//! No op lists links (Sam, 13 Dec, "Yes, drop it").
//!
//! **The relay.** `pair.open` with `kind: "invite"` runs on the relay loop's
//! own connection ([`open_pending`]), which the command waits for. While
//! there is no paired device, a kept link's relay is what the loop dials,
//! so an owner's first link connects the connector.
//!
//! **Expiry.** The ticker sweeps the records once a minute ([`Shared::invites_tick`]):
//! a record goes `clock_slack` after its link ran out, its secret first.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use batonly_core::crypto::KeyStore;
use batonly_relay_client::client::{Client, ClientError};
use batonly_relay_client::frames::ErrorCode;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::{Shared, cmd_code, command_refusal, lock};
use crate::invites::{self, InviteRelay, InviteStore, OpenRefusal};

/// Command op: make a link.
pub(crate) const OP_MAKE: &str = "invite.make";
/// Command op: end one link, or all.
pub(crate) const OP_STOP: &str = "invite.stop";
/// Command op: the owner's name for links made from now on.
pub(crate) const OP_NAME: &str = "invite.name";
/// Command op: whether the six-word check is on (C15).
pub(crate) const OP_SIX_WORDS: &str = "invite.six_words";
/// Command op: turn the six-word check on (narrows).
pub(crate) const OP_SIX_WORDS_ON: &str = "invite.six_words_on";
/// Command op: turn the six-word check off (widens).
pub(crate) const OP_SIX_WORDS_OFF: &str = "invite.six_words_off";

/// Why `invite.make` made no link while the six-word check is on: the
/// terminal's two lines (`batonly invite make` prints them as they are;
/// Dee, 15 Dec). The app words the code itself.
pub(crate) const INVITE_MAKE_REFUSED: &str = "No invite link was made, because \"Always check new people with six words\" is on.\nTo let someone in, run batonly pair show and compare the six words with them.";

/// `invite.make`'s refusal while the six-word check is on (C15).
fn six_words_refusal() -> Value {
    command_refusal(
        batonly_core::invite::code::SIX_WORDS_ON,
        INVITE_MAKE_REFUSED,
        json!({}),
    )
}

/// How long `invite.make` waits for the relay to open the token.
const OPEN_WAIT: Duration = Duration::from_secs(30);
/// How often the ticker sweeps.
const SWEEP_EVERY: Duration = Duration::from_secs(60);
/// How long an `invite.make` may wait in the queue: one nobody waits for
/// any more makes no link.
pub(crate) const MAKE_MAX_AGE_MS: i64 = 60_000;

/// One `pair.open` the relay loop runs for `invite.make`.
struct OpenRequest {
    n: u64,
    /// The relay the link names: the token is opened there only.
    relay: String,
    token: Zeroizing<String>,
    link_expires_at_ms: i64,
    max_uses: u32,
    reply: oneshot::Sender<Result<(), OpenRefusal>>,
}

/// Links made and not handed out yet, by record ID. Memory only: never
/// stored, never an event, never logged.
#[derive(Default)]
pub(crate) struct Links {
    inner: Mutex<HashMap<String, (Zeroizing<String>, Instant)>>,
    /// The records, so a link is handed out only while its record is open,
    /// and marked handed out first.
    store: Mutex<Option<InviteStore>>,
}

impl std::fmt::Debug for Links {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Links(..)")
    }
}

impl Links {
    fn put(&self, id: &str, link: Zeroizing<String>) {
        lock(&self.inner).insert(id.to_owned(), (link, Instant::now()));
    }

    /// The link of record `id`, handed out once.
    pub(crate) fn take(&self, id: &str) -> Option<Zeroizing<String>> {
        lock(&self.inner).remove(id).map(|(l, _)| l)
    }

    /// The IDs whose link waited longer than `within`, taken out.
    fn untaken(&self, within: Duration) -> Vec<String> {
        let mut m = lock(&self.inner);
        let old: Vec<String> = m
            .iter()
            .filter(|(_, (_, at))| at.elapsed() > within)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &old {
            m.remove(id);
        }
        old
    }

    /// Every link not taken yet goes (a stop of every link).
    fn clear(&self) {
        lock(&self.inner).clear();
    }

    /// `invite.link`'s answer for `id`: `{link}`, or a refusal. With a
    /// store, only for a record still open, marked handed out first.
    /// `terminal` (C89): the link is shown in a terminal (`batonly invite
    /// make`), so it was not copied and no time of copying is kept: the
    /// owner's notice then does not say "the link you copied at 22:58".
    pub(crate) fn view(&self, id: &str, terminal: bool) -> Result<Value, Value> {
        let taken = self.take(id).filter(|_| {
            let store = lock(&self.store).clone();
            store.is_none_or(|s| {
                s.update(id, |r| {
                    if r.state != invites::State::Open {
                        return Err(invites::StateError::Wrong(r.state.as_str()));
                    }
                    r.handed_out = true;
                    r.handed_out_at = (!terminal).then(batonly_core::types::Timestamp::now);
                    Ok(())
                })
                .is_ok()
            })
        });
        match taken {
            Some(l) => Ok(json!({"link": l.as_str()})),
            None => Err(command_refusal(
                LINK_GONE,
                "this link was handed out already, or nobody took it in time; make a new one",
                json!({}),
            )),
        }
    }
}

/// `invite.link`'s refusal: no link to hand out for that ID.
pub(crate) const LINK_GONE: &str = batonly_core::invite::code::LINK_GONE;

/// The daemon's invite links.
pub(crate) struct Hub {
    store: InviteStore,
    opens: Mutex<VecDeque<OpenRequest>>,
    next: std::sync::atomic::AtomicU64,
    pub(crate) links: Arc<Links>,
    last_sweep: Mutex<Option<Instant>>,
    /// The relay loop is to close the tokens of stopped links nobody used
    /// ([`close_stopped`], C82): set at start (so links stopped before this
    /// version are closed too), by a stop, and by each sweep, so a close
    /// that failed is tried again within a minute.
    closes_wanted: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hub(..)")
    }
}

impl Hub {
    /// The hub of `data_dir`, secrets in `keys`. Records a stop or a crash
    /// left before their relay token opened are deleted: nobody holds
    /// their link.
    ///
    /// # Errors
    ///
    /// The invites folder could not be made private.
    pub(crate) fn new(
        data_dir: &std::path::Path,
        keys: Arc<dyn KeyStore>,
    ) -> Result<Self, invites::StoreError> {
        let store = InviteStore::open(data_dir, keys)?;
        if let Err(e) = store.withdraw_never_handed_out() {
            batonly_core::elog!("batonly-connector: invite links: {e}");
        }
        let links = Arc::new(Links::default());
        *lock(&links.store) = Some(store.clone());
        Ok(Self {
            store,
            opens: Mutex::new(VecDeque::new()),
            next: std::sync::atomic::AtomicU64::new(1),
            links,
            last_sweep: Mutex::new(None),
            closes_wanted: std::sync::atomic::AtomicBool::new(true),
        })
    }

    /// The store.
    pub(crate) fn store(&self) -> &InviteStore {
        &self.store
    }

    /// The relay of a kept link, for a connector that has no other relay to
    /// dial yet.
    pub(crate) fn relay(&self) -> Option<String> {
        let now = batonly_core::types::Timestamp::now();
        self.store
            .records()
            .ok()?
            .into_iter()
            .filter(|r| !r.due_for_deletion(now))
            .max_by_key(|r| r.made_at)
            .map(|r| r.relay)
    }
}

/// [`InviteRelay`] over the relay loop's connection.
struct LoopRelay<'a> {
    shared: &'a Shared,
    relay: &'a str,
}

impl InviteRelay for LoopRelay<'_> {
    async fn open_invite_token(
        &mut self,
        token: &str,
        link_expires_at_ms: i64,
        max_uses: u32,
    ) -> Result<(), OpenRefusal> {
        let hub = &self.shared.invites;
        let n = hub.next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        lock(&hub.opens).push_back(OpenRequest {
            n,
            relay: self.relay.to_owned(),
            token: Zeroizing::new(token.to_owned()),
            link_expires_at_ms,
            max_uses,
            reply: tx,
        });
        self.shared.sealer.notify.notify_one();
        let asked = Instant::now();
        let answered = tokio::time::timeout(OPEN_WAIT, rx).await;
        // C100 (#1818): the link waits for the relay loop's one connection;
        // a wait this long is logged, so the log can say what held it (the
        // slow relay calls are logged by name beside it).
        if asked.elapsed() >= Duration::from_secs(5) {
            batonly_core::elog!(
                "batonly-connector: an invite link waited {} ms for the relay connection",
                asked.elapsed().as_millis()
            );
        }
        if let Ok(Ok(r)) = answered {
            r
        } else {
            // The loop dropped it (its connection ended), or no answer in
            // time: take it out if it is still waiting, so it is not sent
            // later for a link that no longer exists.
            lock(&hub.opens).retain(|r| r.n != n);
            Err(OpenRefusal::NotConnected)
        }
    }
}

/// Run the `pair.open`s `invite.make` asked for, on the relay loop's
/// connection. `Err`: the connection must end (each request still waiting
/// is answered not connected when its sender is dropped).
pub(super) async fn open_pending(
    shared: &Shared,
    client: &mut Client,
    limit: Duration,
) -> Result<(), batonly_relay_client::client::DisconnectCause> {
    loop {
        let Some(req) = lock(&shared.invites.opens).pop_front() else {
            return Ok(());
        };
        // Only on the relay the link names, byte for byte.
        if client.url() != req.relay {
            let _ = req.reply.send(Err(OpenRefusal::OtherRelay));
            continue;
        }
        let relay_now = client.relay_now_ms();
        // A link that would already have run out by the relay's clock
        // (this computer's clock is a day or more off): nothing is sent.
        if req.link_expires_at_ms <= relay_now.saturating_add(60_000) {
            let _ = req.reply.send(Err(OpenRefusal::ClockOff));
            continue;
        }
        let expires = invites::token_expires_at(req.link_expires_at_ms, relay_now);
        let r =
            super::relay::bounded_as("pair.open (invite)".to_owned(), limit, client, async |c| {
                c.pair_open_invite(&req.token, expires, req.max_uses).await
            })
            .await?;
        let answer = match r {
            Ok(()) => Ok(()),
            Err(ClientError::Relay { code, .. }) => Err(match code {
                ErrorCode::BadRequest => {
                    invites::bad_request_refusal(shared.now().unix_millis(), relay_now)
                }
                ErrorCode::QuotaExceeded => OpenRefusal::TooManyLinks,
                c => OpenRefusal::Other(c.as_str().to_owned()),
            }),
            Err(e) => {
                let _ = req.reply.send(Err(OpenRefusal::NotConnected));
                return Err(client.disconnect_cause(&e));
            }
        };
        let _ = req.reply.send(answer);
    }
}

/// Close, on the relay loop's connection, the relay token of each link the
/// owner stopped while nobody had used it ([`invites::InviteRecord::close_due`],
/// C82, #1751), so it frees its place among the relay's live invite tokens
/// at once. Only a link naming this connection's relay, byte for byte; a
/// close the relay answers with an error, or one the connection lost, stays
/// due and is tried again at the next sweep. Closing a token the relay no
/// longer holds is answered `ok` (relay.md § pair.open and pair.close).
/// `Err`: the connection must end.
pub(super) async fn close_stopped(
    shared: &Shared,
    client: &mut Client,
    limit: Duration,
) -> Result<(), batonly_relay_client::client::DisconnectCause> {
    use std::sync::atomic::Ordering;
    let hub = &shared.invites;
    if !hub.closes_wanted.swap(false, Ordering::SeqCst) {
        return Ok(());
    }
    let due = match hub.store.closes_due(shared.now()) {
        Ok(d) => d,
        Err(e) => {
            batonly_core::elog!("batonly-connector: invite links: {e}");
            return Ok(());
        }
    };
    for (id, relay) in due {
        if client.url() != relay {
            continue;
        }
        let Ok(token) = hub.store.relay_token(&id) else {
            continue;
        };
        let r =
            super::relay::bounded_as("pair.close (invite)".to_owned(), limit, client, async |c| {
                c.pair_close(&token).await
            })
            .await;
        match r {
            Ok(Ok(())) => {
                if let Err(e) = hub.store.mark_relay_closed(&id, shared.now()) {
                    batonly_core::elog!("batonly-connector: invite links: {e}");
                }
            }
            Ok(Err(ClientError::Relay { .. })) => {}
            Ok(Err(e)) => {
                hub.closes_wanted.store(true, Ordering::SeqCst);
                return Err(client.disconnect_cause(&e));
            }
            Err(cause) => {
                hub.closes_wanted.store(true, Ordering::SeqCst);
                return Err(cause);
            }
        }
    }
    Ok(())
}

impl Shared {
    /// Ask the relay loop to close the tokens of stopped links nobody used
    /// now ([`close_stopped`], C82), rather than at the next sweep.
    pub(super) fn want_invite_closes(&self) {
        self.invites
            .closes_wanted
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.sealer.notify.notify_one();
    }

    /// `invite.*` commands; `None` for another op.
    pub(super) async fn invite_command(&self, op: &str, body: &Value) -> Option<Value> {
        Some(match op {
            OP_MAKE => self.invite_make().await,
            OP_STOP => self.invite_stop(body).await,
            OP_NAME => self.invite_name(body).await,
            OP_SIX_WORDS => self.invite_six_words(None).await,
            OP_SIX_WORDS_ON => self.invite_six_words(Some(true)).await,
            OP_SIX_WORDS_OFF => self.invite_six_words(Some(false)).await,
            _ => return None,
        })
    }

    /// Whether the six-word check is on now, for `invite.make` (a switch
    /// that cannot be read counts as on, and is logged).
    fn six_words_on(&self) -> bool {
        let (on, why) = self.invites.store().six_words();
        if let Some(why) = why {
            batonly_core::elog!("batonly-connector: invite links: {why}; taken as on");
        }
        on
    }

    async fn invite_make(&self) -> Value {
        if self.six_words_on() {
            return six_words_refusal();
        }
        let relay = self.relay_url().unwrap_or_else(|| {
            std::env::var("BATONLY_RELAY")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| super::pair_invite::DEFAULT_RELAY.to_owned())
        });
        // A fixed sentence: the address may hold a secret, and a command's
        // result is stored on disk.
        if batonly_core::pairing::check_relay_url(&relay).is_err() {
            return command_refusal(
                "bad_relay",
                "this computer's relay address can't be used",
                json!({}),
            );
        }
        let (device_id, enc_key) = {
            let ring = self.keys.ring();
            (
                ring.device.device_id(),
                ring.enc_keys.current_statement().clone(),
            )
        };
        let owner = invites::Owner {
            relay: &relay,
            device_id,
            enc_key: &enc_key,
        };
        let store = self.invites.store().clone();
        let mut via = LoopRelay {
            shared: self,
            relay: &relay,
        };
        let made = invites::make(&store, &owner, &mut via, self.now()).await;
        match made {
            Ok(m) => {
                // The six-word check turned on while the link was being
                // made: it is withdrawn and not handed out.
                if self.six_words_on() {
                    let _ = self
                        .invites
                        .store()
                        .withdraw(&m.id, invites::Withdrawal::LinkOnly);
                    self.want_invite_closes();
                    return six_words_refusal();
                }
                // A stop that ran while the link was being made: it is not
                // handed out.
                if !matches!(
                    self.invites.store().get(&m.id).map(|r| r.state),
                    Ok(invites::State::Open)
                ) {
                    return command_refusal(
                        batonly_core::invite::code::STOPPED,
                        invites::STOPPED,
                        json!({}),
                    );
                }
                let link = match self.invites.store().link(&m.id) {
                    Ok(l) => l.to_link(),
                    Err(e) => {
                        let _ = self.invites.store().discard(&m.id);
                        return command_refusal(
                            batonly_core::invite::code::NOT_KEPT,
                            e.to_string(),
                            json!({}),
                        );
                    }
                };
                self.invites.links.put(&m.id, link);
                // A turn-on between the look above and the put: the link
                // goes again, and is not handed out.
                if self.six_words_on() {
                    let _ = self.invites.links.take(&m.id);
                    let _ = self
                        .invites
                        .store()
                        .withdraw(&m.id, invites::Withdrawal::LinkOnly);
                    self.want_invite_closes();
                    return six_words_refusal();
                }
                self.sealer.notify.notify_one();
                json!({
                    "ok": true,
                    "invite": m.id,
                    "expires_at": m.expires_at.to_string(),
                    "name": m.name,
                })
            }
            Err(e) => command_refusal(e.code(), e.to_string(), json!({})),
        }
    }

    async fn invite_stop(&self, body: &Value) -> Value {
        let store = self.invites.store().clone();
        let all = body.get("all").and_then(Value::as_bool) == Some(true);
        let id = body
            .get("invite")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let link_ref = body
            .get("link_ref")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let links = Arc::clone(&self.invites.links);
        let now = self.now();
        let r = tokio::task::spawn_blocking(move || -> Result<Value, Value> {
            let refuse = |e: invites::StoreError| match e {
                invites::StoreError::NotFound => command_refusal(
                    UNKNOWN_LINK,
                    "this computer has no such invite link: it ran out, or it was made on another computer",
                    json!({}),
                ),
                e => command_refusal(cmd_code::COMMAND_FAILED, e.to_string(), json!({})),
            };
            if all {
                links.clear();
                let n = store
                    .withdraw_all(invites::Withdrawal::LinkOnly, now)
                    .map_err(refuse)?;
                return Ok(json!({"ok": true, "stopped": n}));
            }
            let id = match (id, link_ref) {
                (Some(id), None) => id,
                (None, Some(r)) => store
                    .find_by_ref(&r)
                    .map_err(refuse)?
                    .ok_or_else(|| refuse(invites::StoreError::NotFound))?
                    .id,
                _ => {
                    return Err(command_refusal(
                        cmd_code::BAD_REQUEST,
                        "`invite.stop` names one link (`invite` or `link_ref`), or `all: true`",
                        json!({}),
                    ));
                }
            };
            // A link not handed out yet goes with it.
            let _ = links.take(&id);
            let changed = store
                .withdraw(&id, invites::Withdrawal::LinkOnly)
                .map_err(refuse)?;
            Ok(json!({"ok": true, "stopped": usize::from(changed)}))
        })
        .await;
        // A link nobody used frees its place at the relay now (C82).
        self.want_invite_closes();
        match r {
            Ok(Ok(v) | Err(v)) => v,
            Err(_) => command_refusal(
                cmd_code::COMMAND_FAILED,
                "the connector failed while stopping invite links",
                json!({}),
            ),
        }
    }

    async fn invite_name(&self, body: &Value) -> Value {
        let store = self.invites.store().clone();
        let chosen = body.get("name").and_then(Value::as_str).map(str::to_owned);
        let computer = body.get("computer").and_then(Value::as_bool) == Some(true);
        let r = tokio::task::spawn_blocking(move || -> Result<Value, Value> {
            let failed = |e: invites::StoreError| {
                let code = match &e {
                    invites::StoreError::Io(m) if m == invites::name::NAME_REFUSED => {
                        cmd_code::BAD_REQUEST
                    }
                    _ => cmd_code::COMMAND_FAILED,
                };
                command_refusal(code, e.to_string(), json!({}))
            };
            match (chosen, computer) {
                (Some(n), false) => store.set_owner_name(Some(&n)).map_err(failed)?,
                (None, true) => store.set_owner_name(None).map_err(failed)?,
                (None, false) => {}
                (Some(_), true) => {
                    return Err(command_refusal(
                        cmd_code::BAD_REQUEST,
                        "`invite.name` takes `name` or `computer: true`, not both",
                        json!({}),
                    ));
                }
            }
            let (name, from) = store.owner_name_from().map_err(failed)?;
            Ok(json!({"ok": true, "name": name, "from": from.as_str()}))
        })
        .await;
        match r {
            Ok(Ok(v) | Err(v)) => v,
            Err(_) => command_refusal(
                cmd_code::COMMAND_FAILED,
                "the connector failed while saving the name",
                json!({}),
            ),
        }
    }

    /// `invite.six_words` (`set` `None`), `invite.six_words_on` and
    /// `invite.six_words_off`: `{on}` after the change, and for a turn-on
    /// `stopped`, how many links that still worked were stopped.
    async fn invite_six_words(&self, set: Option<bool>) -> Value {
        let store = self.invites.store().clone();
        let links = Arc::clone(&self.invites.links);
        let now = self.now();
        let r = tokio::task::spawn_blocking(move || -> Result<Value, Value> {
            let failed = |e: invites::StoreError| {
                command_refusal(cmd_code::COMMAND_FAILED, e.to_string(), json!({}))
            };
            let mut v = json!({"ok": true});
            if let Some(on) = set {
                if on {
                    // A link made and not handed out yet goes too.
                    links.clear();
                }
                let stopped = store.set_six_words(on, now).map_err(failed)?;
                if on {
                    v["stopped"] = json!(stopped);
                }
            }
            let (on, why) = store.six_words();
            if let Some(why) = why {
                batonly_core::elog!("batonly-connector: invite links: {why}; taken as on");
            }
            v["on"] = json!(on);
            Ok(v)
        })
        .await;
        // A turn-on stopped every link: those nobody used are closed now.
        self.want_invite_closes();
        match r {
            Ok(Ok(v) | Err(v)) => v,
            Err(_) => command_refusal(
                cmd_code::COMMAND_FAILED,
                "the connector failed while saving the six-word switch",
                json!({}),
            ),
        }
    }

    /// Once a minute, from the ticker: records past keeping go (the secret
    /// first), and links made but not taken in time go with their record.
    pub(super) fn invites_tick(&self) {
        let hub = &self.invites;
        for id in hub.links.untaken(invites::LINK_TAKEN_WITHIN) {
            // Withdrawn, not deleted: its relay token is closed (C82).
            let _ = hub.store.withdraw(&id, invites::Withdrawal::LinkOnly);
            hub.closes_wanted
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        {
            let mut last = lock(&hub.last_sweep);
            if last.is_some_and(|t| t.elapsed() < SWEEP_EVERY) {
                return;
            }
            *last = Some(Instant::now());
        }
        // A stopped link whose close failed is tried again (C82).
        hub.closes_wanted
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // A record whose holder's admission was never finished is kept until
        // the admission pass has undone it (C13): the sweep never removes
        // the only trace of a device that is half in.
        match hub
            .store
            .sweep_keeping(self.now(), |r| self.admission_unfinished(r))
        {
            Ok(s) if s.damaged > 0 => batonly_core::elog!(
                "batonly-connector: invite links: deleted {} damaged record(s)",
                s.damaged
            ),
            Ok(_) => {}
            Err(e) => batonly_core::elog!("batonly-connector: invite links: {e}"),
        }
    }
}

/// `invite.stop`'s refusal: no such link here.
pub(crate) const UNKNOWN_LINK: &str = "invite.unknown_link";

#[cfg(test)]
mod tests {
    use super::*;

    /// The terminal's words for `invite.make` while the six-word check is on
    /// are Dee's two lines, exactly, with the code.
    #[test]
    fn invite_make_refused_while_six_words_is_on_says_the_one_constant() {
        let v = six_words_refusal();
        assert_eq!(v["code"], batonly_core::invite::code::SIX_WORDS_ON);
        assert_eq!(v["error"], INVITE_MAKE_REFUSED);
        assert_eq!(v["ok"], false);
        assert_eq!(
            INVITE_MAKE_REFUSED.lines().collect::<Vec<_>>(),
            [
                "No invite link was made, because \"Always check new people with six words\" is on.",
                "To let someone in, run batonly pair show and compare the six words with them.",
            ]
        );
    }

    /// `invite.link` hands a link out once; one nobody takes in time goes.
    #[test]
    fn invite_link_is_handed_out_once() {
        let links = Links::default();
        links.put("a", Zeroizing::new("https://batonly.ai/pair#x".into()));
        let v = links.view("a", false).unwrap();
        assert_eq!(v["link"], "https://batonly.ai/pair#x");
        let again = links.view("a", false).unwrap_err();
        assert_eq!(again["code"], LINK_GONE);
        assert_eq!(links.view("nothing", false).unwrap_err()["code"], LINK_GONE);
        links.put("b", Zeroizing::new("l".into()));
        assert_eq!(links.untaken(Duration::from_secs(60)), Vec::<String>::new());
        assert_eq!(links.untaken(Duration::ZERO), vec!["b".to_owned()]);
        assert!(links.take("b").is_none());
        // A stop of every link drops what was not taken.
        links.put("d", Zeroizing::new("l".into()));
        links.clear();
        assert_eq!(links.view("d", false).unwrap_err()["code"], LINK_GONE);
        // Its debug form says nothing of the links.
        links.put("c", Zeroizing::new("secret-link".into()));
        assert!(!format!("{links:?}").contains("secret-link"));
    }
}
