//! Keys another management key minted (#324 review): after A changes the
//! OpenRouter management key, the per-task keys the old one minted may be
//! in an account the new one can't see.
//!
//! To a provider, "no such key" on a delete or a disable means "already
//! gone". For those keys that is wrong: they are live, and can spend, in
//! the other account, and recording them as disabled or deleted would hide
//! it. [`ForeignKeyGuard`] stands between the requester and the provider
//! and decides **for each operation**, from the ledger row as stored now
//! and the provider's own fingerprint (never from a list made earlier).
//!
//! A key is in one of three states ([`KeyState`]) for the current
//! management key:
//!
//! - **seen**: this key minted it (the row says so), or was found to see
//!   it, or it isn't in the ledger at all. Operations are passed on.
//! - **unseen**: OpenRouter answered "no such key" to this management
//!   key. Until the key's deadline, operations are refused and the row
//!   stays as it is (never "gone" on a 404). In spend accounting the key
//!   counts at its **full limit**, for good: what it spent in the other
//!   account can never be read, so when its row is at last marked deleted
//!   (past its deadline, when the key is dead wherever it is), the full
//!   limit is written into it as its final spend
//!   ([`ForeignKeyGuard::charged_in_full`]).
//! - **unknown**: not asked yet, or the question failed or was cut short
//!   (every key minted before rows noted who minted them starts here). A
//!   delete or a spend read first asks (`GET /keys/{hash}`); if that
//!   fails, the operation fails the same way and nothing is recorded. A
//!   **disable** is tried first, and the question asked only if the
//!   provider says it has no such key: stopping a finished task's key
//!   from spending must never wait on a lookup that is rate limited or
//!   failing. An unknown key is never "gone", and nothing is decided on
//!   its spend.
//!
//! The verdicts are kept in the store, beside the ledger
//! (`requester/key_verdict/<ledger ID>`: which management key, seen or
//! not, and when to ask again), not in the rows: a row is rewritten by
//! whoever last read it, and by older builds that don't know the newer
//! fields. So they last through a restart and are shared with the CLI:
//! an unseen key is asked about again only after a growing wait (30 s
//! doubling to 10 minutes). It is reported when first found unseen; two
//! processes that ask at the same moment may both report it, and one's
//! longer wait may be lost to the other's (asking again is the safe
//! side). One verdict is kept per key: processes using different
//! management keys each ask again after the other wrote its own.
//!
//! A key's row is found through an index of the ledger's rows by handle.
//! A handle that isn't in the index is never taken for "not in the
//! ledger" on the index's word: the ledger is read again first (another
//! process may just have written the row).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use batonly_core::grant::{Mode2Format, Mode2Provider};
use batonly_core::types::Usd;
use serde::{Deserialize, Serialize};

use super::mode2::{LEDGER, LedgerEntry};
use super::now_ms;
use crate::credentials::{CredentialError, CredentialProvider, KeyInfo, MintRequest, MintedKey};
use crate::store::Store;

/// By ledger ID: what the management key with fingerprint `by` found.
pub(super) const VERDICT: &str = "requester/key_verdict/";
/// How long after a key was found unseen it is asked about again, at first.
const FIRST_WAIT_MS: u64 = 30_000;
/// The longest wait between two questions about one unseen key.
const MAX_WAIT_MS: u64 = 10 * 60 * 1000;

/// What the current management key is to a key in the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyState {
    /// Handled as usual. See the module docs.
    Seen,
    /// OpenRouter told this management key there is no such key.
    Unseen,
    /// Not asked yet, or the question failed.
    Unknown,
}

/// A stored verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Verdict {
    /// The fingerprint of the management key that asked.
    by: String,
    seen: bool,
    /// Unseen: not asked again before this (ms since the epoch).
    #[serde(default)]
    again_at_ms: u64,
    /// Unseen: the wait that led to `again_at_ms`.
    #[serde(default)]
    wait_ms: u64,
}

/// Handles of the ledger's rows that aren't deleted, by handle.
#[derive(Debug, Default)]
struct Index {
    ids: HashMap<String, String>,
    /// Handles of rows that don't parse as a [`LedgerEntry`].
    unreadable: HashSet<String>,
    /// How often the ledger was read (tests).
    builds: u64,
}

/// As much of a ledger row as the index needs.
#[derive(Deserialize)]
struct RowHead {
    state: String,
    #[serde(default)]
    handle: Option<String>,
}

/// See the module docs.
pub(super) struct ForeignKeyGuard {
    inner: Arc<dyn CredentialProvider>,
    store: Arc<Store>,
    index: Mutex<Index>,
}

fn refused() -> CredentialError {
    CredentialError::Refused(
        "made with another management key, which the current one can't see; left to expire".into(),
    )
}

impl ForeignKeyGuard {
    pub(super) fn new(inner: Arc<dyn CredentialProvider>, store: Arc<Store>) -> Self {
        let guard = Self {
            inner,
            store,
            index: Mutex::default(),
        };
        guard.drop_stale_verdicts();
        guard
    }

    /// Delete the verdicts of keys that are deleted or no longer in the
    /// ledger. (Not of a key past its deadline: its verdict is what says
    /// its row must be closed at its full limit.)
    fn drop_stale_verdicts(&self) {
        for (key, _) in self.store.meta_prefixed(VERDICT).unwrap_or_default() {
            let live = self
                .store
                .meta(&format!("{LEDGER}{}", &key[VERDICT.len()..]))
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_str::<LedgerEntry>(&v).ok())
                .is_some_and(|r| r.state != "deleted");
            if !live {
                let _ = self.store.delete_meta(&key);
            }
        }
    }

    /// Read the ledger once: which handle is which row. Each row is
    /// parsed (its state and handle only; never matched as text).
    fn rebuild(&self, index: &mut Index) -> Result<(), CredentialError> {
        let rows = self
            .store
            .meta_prefixed(LEDGER)
            .map_err(|e| CredentialError::Skipped(format!("the key ledger can't be read: {e}")))?;
        index.ids.clear();
        index.unreadable.clear();
        index.builds += 1;
        for (key, v) in rows {
            match serde_json::from_str::<RowHead>(&v) {
                Ok(head) if head.state == "deleted" => {}
                // Whether the whole row reads is found out when it is
                // looked up; here only where it is.
                Ok(RowHead {
                    handle: Some(h), ..
                }) => {
                    index.ids.insert(h, key[LEDGER.len()..].to_owned());
                }
                Ok(_) => {}
                // A row this build can't read at all: its key is not to
                // be touched on the strength of "it isn't in the ledger".
                Err(_) => {
                    let handle = serde_json::from_str::<serde_json::Value>(&v)
                        .ok()
                        .and_then(|j| j.get("handle")?.as_str().map(str::to_owned));
                    if let Some(h) = handle {
                        index.unreadable.insert(h);
                    }
                }
            }
        }
        Ok(())
    }

    /// The ledger row of the key with `handle`, as stored now; `None` when
    /// it has none (or a deleted one). A handle the index knows is read
    /// by its row's ID. One it doesn't know is looked for in the ledger
    /// itself before it is called absent: the index is never trusted for
    /// "not there".
    ///
    /// # Errors
    ///
    /// The ledger can't be read, or the handle's row can't be parsed.
    fn row(&self, handle: &str) -> Result<Option<LedgerEntry>, CredentialError> {
        let unreadable =
            || CredentialError::Refused("its ledger row can't be read; left alone".into());
        let mut index = self
            .index
            .lock()
            .map_err(|_| CredentialError::Skipped("the key index is unusable".into()))?;
        for reread in [false, true] {
            if reread {
                self.rebuild(&mut index)?;
            }
            if index.unreadable.contains(handle) {
                return Err(unreadable());
            }
            let Some(id) = index.ids.get(handle) else {
                continue;
            };
            let text = self.store.meta(&format!("{LEDGER}{id}")).map_err(|e| {
                CredentialError::Skipped(format!("the key ledger can't be read: {e}"))
            })?;
            match text.as_deref().map(serde_json::from_str::<LedgerEntry>) {
                Some(Ok(r)) if r.handle.as_deref() == Some(handle) => {
                    return Ok(Some(r).filter(|r| r.state != "deleted"));
                }
                // There, but this build can't read it.
                Some(Err(_)) => return Err(unreadable()),
                // Changed under the index: read the ledger again.
                _ => {
                    index.ids.remove(handle);
                }
            }
        }
        Ok(None)
    }

    fn verdict(&self, credential_id: &str) -> Option<Verdict> {
        let current = self.inner.fingerprint()?;
        self.store
            .meta(&format!("{VERDICT}{credential_id}"))
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str::<Verdict>(&v).ok())
            // Another management key's verdict says nothing about this one.
            .filter(|v| v.by == current)
    }

    fn note(&self, credential_id: &str, verdict: &Verdict) {
        if let Ok(v) = serde_json::to_string(verdict) {
            let _ = self
                .store
                .set_meta(&format!("{VERDICT}{credential_id}"), &v);
        }
    }

    /// The state of `row`'s key, and its verdict if it has one.
    fn state_of(&self, row: &LedgerEntry) -> (KeyState, Option<Verdict>) {
        // A provider without a fingerprint has no "other" keys.
        let Some(current) = self.inner.fingerprint() else {
            return (KeyState::Seen, None);
        };
        if row.minted_by.as_deref() == Some(current.as_str()) {
            return (KeyState::Seen, None);
        }
        match self.verdict(&row.credential_id) {
            Some(v) if v.seen => (KeyState::Seen, Some(v)),
            Some(v) => (KeyState::Unseen, Some(v)),
            None => (KeyState::Unknown, None),
        }
    }

    /// What the current management key is to the key with `handle`. A
    /// ledger that can't be read, or a row that can't: unknown.
    pub(super) fn state(&self, handle: &str) -> KeyState {
        match self.row(handle) {
            Ok(None) => KeyState::Seen,
            Ok(Some(row)) => self.state_of(&row).0,
            Err(_) => KeyState::Unknown,
        }
    }

    /// Whether `row`'s key must be closed at its full limit: it is not
    /// known to be the current management key's (unseen, or never
    /// successfully asked about), so what it spent can't have been read
    /// to the end. For the moment its row is marked deleted.
    pub(super) fn charged_in_full(&self, row: &LedgerEntry) -> bool {
        self.state_of(row).0 != KeyState::Seen
    }

    /// Pass `handle` on (`Ok`), or refuse it. See the module docs.
    pub(super) async fn check(&self, handle: &str) -> Result<(), CredentialError> {
        let Some(row) = self.row(handle)? else {
            return Ok(());
        };
        let (state, verdict) = self.state_of(&row);
        let now = now_ms();
        // Past its deadline a key is dead wherever it is: an unseen one
        // is passed on (the requester closes its row at the full limit).
        let dead = now >= row.deadline_ms;
        match (state, &verdict) {
            (KeyState::Seen, _) => return Ok(()),
            (KeyState::Unseen, _) if dead => return Ok(()),
            // Found unseen lately: not asked again yet.
            (KeyState::Unseen, Some(v)) if now < v.again_at_ms => return Err(refused()),
            _ => {}
        }
        let Some(by) = self.inner.fingerprint() else {
            return Ok(());
        };
        // Fails (the network, an HTTP error): not passed on, and no
        // verdict: the key stays unknown (or unseen, as it was).
        if self.inner.knows(handle).await? {
            self.note(
                &row.credential_id,
                &Verdict {
                    by,
                    seen: true,
                    again_at_ms: 0,
                    wait_ms: 0,
                },
            );
            return Ok(());
        }
        let wait_ms = verdict.as_ref().map_or(FIRST_WAIT_MS, |v| {
            v.wait_ms.saturating_mul(2).min(MAX_WAIT_MS)
        });
        self.note(
            &row.credential_id,
            &Verdict {
                by,
                seen: false,
                again_at_ms: now.saturating_add(wait_ms),
                wait_ms,
            },
        );
        if verdict.is_none() {
            batonly_core::elog!(
                "batonly: model key {} was made with another management key, in an account (or workspace) the current one can't see: left as it is until it expires, and counted at its full limit",
                row.name
            );
        }
        if dead { Ok(()) } else { Err(refused()) }
    }
}

#[async_trait]
impl CredentialProvider for ForeignKeyGuard {
    fn provider(&self) -> Mode2Provider {
        self.inner.provider()
    }
    fn format(&self) -> Mode2Format {
        self.inner.format()
    }
    fn base_url(&self) -> String {
        self.inner.base_url()
    }
    async fn mint(&self, req: &MintRequest) -> Result<MintedKey, CredentialError> {
        self.inner.mint(req).await
    }
    async fn renew(&self, req: &MintRequest) -> Result<MintedKey, CredentialError> {
        self.inner.renew(req).await
    }
    async fn revoke(&self, handle: &str) -> Result<(), CredentialError> {
        self.check(handle).await?;
        self.inner.revoke(handle).await
    }
    /// A key whose state is unknown is disabled first, and only asked
    /// about if the provider has no such key: a disable that works shows
    /// the key is this account's, and it must not wait on the lookup.
    async fn disable(&self, handle: &str) -> Result<bool, CredentialError> {
        let unknown = match self.row(handle)? {
            Some(row) => (self.state_of(&row).0 == KeyState::Unknown).then_some(row),
            None => None,
        };
        let Some(row) = unknown else {
            self.check(handle).await?;
            return self.inner.disable(handle).await;
        };
        if let Some(done) = self.inner.disable_if_exists(handle).await? {
            // It exists here: this account's, from now on.
            if let Some(by) = self.inner.fingerprint() {
                self.note(
                    &row.credential_id,
                    &Verdict {
                        by,
                        seen: true,
                        again_at_ms: 0,
                        wait_ms: 0,
                    },
                );
            }
            Ok(done)
        } else {
            // "No such key": gone, or in an account this one can't see?
            // Asked now (and recorded); refused unless it is seen after
            // all, or dead.
            self.check(handle).await?;
            Ok(true)
        }
    }
    async fn disable_if_exists(&self, handle: &str) -> Result<Option<bool>, CredentialError> {
        self.disable(handle).await.map(Some)
    }
    async fn set_limit(&self, handle: &str, limit: &Usd) -> Result<Option<Usd>, CredentialError> {
        self.check(handle).await?;
        self.inner.set_limit(handle, limit).await
    }
    async fn usage(&self, handle: &str) -> Result<Option<Usd>, CredentialError> {
        self.check(handle).await?;
        self.inner.usage(handle).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<KeyInfo>, CredentialError> {
        self.inner.list(prefix).await
    }
    fn fingerprint(&self) -> Option<String> {
        self.inner.fingerprint()
    }
    /// Whether the provider can see the key, the answer recorded as its
    /// verdict (asked only if there is none yet, or its wait is over).
    async fn knows(&self, handle: &str) -> Result<bool, CredentialError> {
        match self.check(handle).await {
            Ok(()) => Ok(true),
            Err(CredentialError::Refused(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::mode2::{CREDREQ, mintable, usd_from_pico, usd_minus};
    use super::*;
    use crate::model::TaskView;
    use crate::requester::Requester;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// A provider whose management key sees only the handles in `seen`.
    /// As OpenRouter, "not found" on a delete or disable is "already
    /// gone", and on a spend read "nothing".
    #[derive(Default)]
    struct Fake {
        fingerprint: &'static str,
        seen: Mutex<Vec<String>>,
        /// `knows` fails (the network).
        down: AtomicBool,
        /// A disable fails too: nothing about a key gets an answer.
        no_disable: AtomicBool,
        asked: AtomicUsize,
        calls: AtomicUsize,
        /// The limit of each key minted.
        minted: Mutex<Vec<String>>,
        /// The handles disabled.
        disabled: Mutex<Vec<String>>,
        /// The limits lowered: handle and new limit.
        lowered: Mutex<Vec<(String, String)>>,
    }

    impl Fake {
        fn sees(&self, handle: &str) -> bool {
            self.seen.lock().unwrap().iter().any(|h| h == handle)
        }
    }

    #[async_trait]
    impl CredentialProvider for Fake {
        fn provider(&self) -> Mode2Provider {
            Mode2Provider::OpenRouter
        }
        fn format(&self) -> Mode2Format {
            Mode2Format::OpenAiChatCompletions
        }
        fn base_url(&self) -> String {
            "https://openrouter.ai/api/v1".into()
        }
        async fn mint(&self, req: &MintRequest) -> Result<MintedKey, CredentialError> {
            let mut minted = self.minted.lock().unwrap();
            minted.push(req.limit_usd.to_string());
            Ok(MintedKey {
                key: batonly_proxy::Secret::new("sk-or-v1-test-child"),
                handle: format!("minted{}", minted.len()),
            })
        }
        async fn revoke(&self, _: &str) -> Result<(), CredentialError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn disable(&self, _: &str) -> Result<bool, CredentialError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }
        // As OpenRouter: it can only disable a key it can see.
        async fn disable_if_exists(&self, handle: &str) -> Result<Option<bool>, CredentialError> {
            if self.no_disable.load(Ordering::SeqCst) {
                return Err(CredentialError::Dropped("down".into()));
            }
            if !self.sees(handle) {
                return Ok(None);
            }
            self.disabled.lock().unwrap().push(handle.to_owned());
            self.disable(handle).await.map(Some)
        }
        async fn set_limit(
            &self,
            handle: &str,
            limit: &Usd,
        ) -> Result<Option<Usd>, CredentialError> {
            if !self.sees(handle) {
                return Err(CredentialError::Provider("no such key".into()));
            }
            self.lowered
                .lock()
                .unwrap()
                .push((handle.to_owned(), limit.to_string()));
            Ok(Some(limit.clone()))
        }
        async fn usage(&self, handle: &str) -> Result<Option<Usd>, CredentialError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.sees(handle).then(|| "1.5".parse().unwrap()))
        }
        async fn list(&self, _: &str) -> Result<Vec<KeyInfo>, CredentialError> {
            Ok(Vec::new())
        }
        fn fingerprint(&self) -> Option<String> {
            Some(self.fingerprint.to_owned())
        }
        async fn knows(&self, handle: &str) -> Result<bool, CredentialError> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if self.down.load(Ordering::SeqCst) {
                return Err(CredentialError::Dropped("down".into()));
            }
            Ok(self.sees(handle))
        }
    }

    fn fake(fingerprint: &'static str, seen: &[&str]) -> Arc<Fake> {
        Arc::new(Fake {
            fingerprint,
            seen: Mutex::new(seen.iter().map(|h| (*h).to_owned()).collect()),
            ..Fake::default()
        })
    }

    fn put(r: &Requester, e: &LedgerEntry) {
        r.store()
            .set_meta(
                &format!("{LEDGER}{}", e.credential_id),
                &serde_json::to_string(e).unwrap(),
            )
            .unwrap();
    }

    /// A live key's row: `handle`, minted by `minted_by`, limit `limit`,
    /// its deadline `life_ms` from now (negative: past).
    fn key(
        r: &Requester,
        handle: &str,
        minted_by: Option<&str>,
        limit: Option<&str>,
        life_ms: i64,
    ) -> LedgerEntry {
        let now = i64::try_from(now_ms()).unwrap();
        let e = LedgerEntry {
            credential_id: format!("id-{handle}"),
            name: format!("{}{handle}", r.key_prefix()),
            handle: Some(handle.to_owned()),
            local_id: "task-1".into(),
            peer: r.device_id().as_str().to_owned(),
            deadline_ms: u64::try_from(now + life_ms).unwrap(),
            state: "live".into(),
            created_ms: now_ms(),
            superseded_ms: None,
            usage_usd: None,
            read_usd: None,
            usage_read_ms: None,
            usage_rose_ms: None,
            usage_gap_ms: None,
            pending: false,
            unsent: false,
            disabled_ms: None,
            disable_failed_ms: None,
            minted_by: minted_by.map(str::to_owned),
            limit_usd: limit.map(str::to_owned),
            over_ceiling: false,
            provide_env: None,
            withheld_ms: None,
            reask_ms: None,
            provide_taken_ms: None,
            unused_missing_ms: None,
            lowered_ms: None,
            auto_attempt_ms: None,
            ceiling_limit_usd: None,
            lower_failed_ms: None,
            extra: serde_json::Map::new(),
        };
        put(r, &e);
        e
    }

    fn stored(r: &Requester, handle: &str) -> LedgerEntry {
        r.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.handle.as_deref() == Some(handle))
            .unwrap()
    }

    /// Let an unseen key be asked about again now.
    fn wait_over(r: &Requester, handle: &str) -> u64 {
        let key = format!("{VERDICT}id-{handle}");
        let mut v: Verdict = serde_json::from_str(&r.store().meta(&key).unwrap().unwrap()).unwrap();
        let wait = v.wait_ms;
        v.again_at_ms = 0;
        r.store()
            .set_meta(&key, &serde_json::to_string(&v).unwrap())
            .unwrap();
        wait
    }

    const HOUR: i64 = 3_600_000;

    #[tokio::test]
    async fn a_key_of_another_account_is_never_reported_gone_before_its_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        let other = fake("key-b", &["sameaccount"]);
        key(&r, "unseen", Some("key-a"), Some("5"), HOUR);
        key(&r, "sameaccount", Some("key-a"), Some("5"), HOUR);
        key(&r, "expired", Some("key-a"), Some("5"), -1);
        key(&r, "ownkey", Some("key-b"), Some("5"), HOUR);
        r.set_credential_provider(other.clone());
        let guard = r.guard.clone().unwrap();
        assert_eq!(guard.state("unseen"), KeyState::Unknown, "not asked yet");

        // Live in an account this key can't see: refused, not "gone".
        assert!(matches!(
            guard.disable("unseen").await,
            Err(CredentialError::Refused(_))
        ));
        assert!(matches!(
            guard.revoke("unseen").await,
            Err(CredentialError::Refused(_))
        ));
        assert!(matches!(
            guard.usage("unseen").await,
            Err(CredentialError::Refused(_))
        ));
        assert_eq!(other.calls.load(Ordering::SeqCst), 0, "never passed on");
        assert_eq!(guard.state("unseen"), KeyState::Unseen);
        let row = stored(&r, "unseen");
        assert_eq!((row.state.as_str(), row.disabled_ms), ("live", None));

        // Minted with another key the new one can see (the same account,
        // the key rotated): handled as usual from then on. The row itself
        // is not rewritten.
        assert!(guard.disable("sameaccount").await.unwrap());
        assert_eq!(guard.state("sameaccount"), KeyState::Seen);
        assert_eq!(
            stored(&r, "sameaccount").minted_by.as_deref(),
            Some("key-a")
        );
        // Past its deadline a key is dead wherever it is: as usual.
        assert!(guard.disable("expired").await.unwrap());
        // A key this provider minted itself isn't looked up at all, nor
        // is one that isn't in the ledger (an orphan the sweep listed).
        let asked = other.asked.load(Ordering::SeqCst);
        assert!(guard.disable("ownkey").await.unwrap());
        assert!(guard.disable("notinledger").await.unwrap());
        assert!(guard.disable("sameaccount").await.unwrap());
        assert_eq!(other.asked.load(Ordering::SeqCst), asked);
    }

    /// Review R2-m5, R3-n2: a key found unseen is not asked about on
    /// every pass, nor by every new process: the verdict is in the store.
    #[tokio::test]
    async fn an_unseen_key_is_asked_about_again_only_after_a_growing_wait() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        let other = fake("key-b", &[]);
        key(&r, "unseen", Some("key-a"), Some("5"), HOUR);
        r.set_credential_provider(other.clone());
        let guard = r.guard.clone().unwrap();
        for _ in 0..50 {
            assert!(guard.disable("unseen").await.is_err());
            assert!(guard.usage("unseen").await.is_err());
        }
        assert_eq!(other.asked.load(Ordering::SeqCst), 1, "asked once");
        // A new process (the CLI's next command, the app restarted) with
        // the same management key: it knows already.
        r.set_credential_provider(other.clone());
        let guard = r.guard.clone().unwrap();
        assert_eq!(guard.state("unseen"), KeyState::Unseen);
        assert!(guard.disable("unseen").await.is_err());
        assert_eq!(other.asked.load(Ordering::SeqCst), 1, "still once");
        // When its wait is over it is asked again, and the wait doubles,
        // up to ten minutes.
        let mut waits = Vec::new();
        for _ in 0..7 {
            waits.push(wait_over(&r, "unseen") / 1000);
            assert!(guard.disable("unseen").await.is_err());
        }
        assert_eq!(waits, [30, 60, 120, 240, 480, 600, 600]);
        assert_eq!(other.asked.load(Ordering::SeqCst), 8);
        // Another management key's verdict says nothing about this one.
        let third = fake("key-c", &["unseen"]);
        r.set_credential_provider(third.clone());
        let guard = r.guard.clone().unwrap();
        assert_eq!(guard.state("unseen"), KeyState::Unknown);
        assert!(guard.disable("unseen").await.unwrap());
        assert_eq!(guard.state("unseen"), KeyState::Seen);
    }

    /// Review R2-m1, R3-m1: a key minted before rows noted who minted them
    /// is asked about, within the housekeeping pass, after the finished
    /// keys were disabled; and after a question that fails, the rest wait.
    #[tokio::test]
    async fn a_key_with_no_fingerprint_is_verified_within_the_pass() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        let p = fake("key-b", &["legacyseen"]);
        key(&r, "legacyseen", None, None, HOUR);
        key(&r, "legacyunseen", None, None, HOUR);
        r.set_credential_provider(p.clone());
        let guard = r.guard.clone().unwrap();
        assert_eq!(guard.state("legacyseen"), KeyState::Unknown);

        // At startup and on a key change: each is asked about once.
        r.service_credentials().await.unwrap();
        assert_eq!(p.asked.load(Ordering::SeqCst), 2);
        assert_eq!(guard.state("legacyseen"), KeyState::Seen);
        assert_eq!(guard.state("legacyunseen"), KeyState::Unseen);
        assert!(!r.verify_keys, "done");
        r.service_credentials().await.unwrap();
        assert_eq!(p.asked.load(Ordering::SeqCst), 2, "not asked again");
        // Never recorded as gone on "not found".
        assert!(guard.disable("legacyunseen").await.is_err());
        assert!(guard.revoke("legacyunseen").await.is_err());
        let row = stored(&r, "legacyunseen");
        assert_eq!((row.state.as_str(), row.disabled_ms), ("live", None));
        assert_eq!(p.calls.load(Ordering::SeqCst), 0);

        // The question itself failing (the network) is not an answer: the
        // key stays unknown, the rest aren't asked, and the next passes
        // wait before trying again.
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        let p = fake("key-b", &["legacy1", "legacy2"]);
        p.down.store(true, Ordering::SeqCst);
        key(&r, "legacy1", None, None, HOUR);
        key(&r, "legacy2", None, None, HOUR);
        r.set_credential_provider(p.clone());
        let guard = r.guard.clone().unwrap();
        r.service_credentials().await.unwrap();
        assert_eq!(p.asked.load(Ordering::SeqCst), 1, "stopped at the first");
        assert_eq!(guard.state("legacy1"), KeyState::Unknown);
        assert!(r.verify_keys && r.verify_wait_ms == 30_000);
        for _ in 0..3 {
            r.service_credentials().await.unwrap();
        }
        assert_eq!(p.asked.load(Ordering::SeqCst), 1, "backing off");
        // A delete still asks first, and fails as the question does.
        assert!(matches!(
            guard.revoke("legacy1").await,
            Err(CredentialError::Dropped(_))
        ));
        assert_eq!(p.calls.load(Ordering::SeqCst), 0);
        // Reachable again, and the wait over: verified, and handled.
        p.down.store(false, Ordering::SeqCst);
        r.verify_after_ms = 0;
        r.service_credentials().await.unwrap();
        assert_eq!(guard.state("legacy1"), KeyState::Seen);
        assert_eq!(guard.state("legacy2"), KeyState::Seen);
        assert!(!r.verify_keys);
    }

    /// From review: a key minted before the upgrade has no
    /// fingerprint, so its state is unknown. When its task ends it must be
    /// disabled even though the question "is it this account's?" can't be
    /// asked just then (rate limited, failing): the disable goes first.
    #[tokio::test]
    async fn a_finished_unknown_key_is_disabled_even_when_the_lookup_is_rate_limited() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        r.store().put_task(&task(&r, "5")).unwrap();
        // A pre-upgrade row, of a task that has ended ("released").
        let mut k1 = key(&r, "k1", None, None, HOUR);
        k1.state = "released".into();
        put(&r, &k1);
        let p = fake("key-a", &["k1"]);
        // Every visibility lookup fails: 429 from OpenRouter.
        p.down.store(true, Ordering::SeqCst);
        r.set_credential_provider(p.clone());
        r.service_credentials().await.unwrap();
        assert_eq!(*p.disabled.lock().unwrap(), ["k1"], "disabled all the same");
        let row = stored(&r, "k1");
        assert!(row.disabled_ms.is_some(), "{row:?}");
        // And the disable having worked is the answer: this account's.
        assert_eq!(r.key_state("k1"), KeyState::Seen);

        // A pre-upgrade key that is in another account: the disable finds
        // no such key, the question is asked, and nothing is recorded as
        // disabled or gone.
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        r.store().put_task(&task(&r, "5")).unwrap();
        let mut k2 = key(&r, "k2", None, None, HOUR);
        k2.state = "released".into();
        put(&r, &k2);
        let other = fake("key-b", &[]);
        r.set_credential_provider(other.clone());
        r.service_credentials().await.unwrap();
        assert_eq!(other.disabled.lock().unwrap().len(), 0);
        let row = stored(&r, "k2");
        assert_eq!((row.state.as_str(), row.disabled_ms), ("released", None));
        assert_eq!(r.key_state("k2"), KeyState::Unseen);
        // The same with the lookup failing: unknown stays unknown, and
        // nothing is recorded.
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        r.store().put_task(&task(&r, "5")).unwrap();
        let mut k3 = key(&r, "k3", None, None, HOUR);
        k3.state = "released".into();
        put(&r, &k3);
        let other = fake("key-b", &[]);
        other.down.store(true, Ordering::SeqCst);
        r.set_credential_provider(other.clone());
        r.service_credentials().await.unwrap();
        let row = stored(&r, "k3");
        assert_eq!((row.state.as_str(), row.disabled_ms), ("released", None));
        assert_eq!(r.key_state("k3"), KeyState::Unknown);
    }

    /// Review R2-m2: the guard reads the row as stored at each operation.
    /// A key another process (the CLI, with another key file) minted after
    /// this provider was set is still not this provider's.
    #[tokio::test]
    async fn a_key_minted_elsewhere_after_the_provider_was_set_is_guarded_too() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        let p = fake("key-x", &[]);
        r.set_credential_provider(p.clone());
        let guard = r.guard.clone().unwrap();
        // Written to the shared ledger later, by a process using key Y.
        key(&r, "mintedlater", Some("key-y"), Some("2"), HOUR);
        assert!(matches!(
            guard.disable("mintedlater").await,
            Err(CredentialError::Refused(_))
        ));
        assert_eq!(p.calls.load(Ordering::SeqCst), 0);
        // And the fingerprint compared is the provider's now: the same
        // row is this provider's own once the row says so.
        key(&r, "mintedlater", Some("key-x"), Some("2"), HOUR);
        assert!(guard.disable("mintedlater").await.unwrap());
    }

    /// Review R3-m3: rows an older build wrote, or rewrote (dropping the
    /// fields it doesn't know), read as "not known", never as another
    /// account's; fields a newer build wrote survive a rewrite here; and a
    /// row that can't be read is left alone.
    #[tokio::test]
    async fn older_and_newer_rows_are_read_and_kept() {
        let old = r#"{"credential_id":"id-old","name":"batonly-x-old","handle":"old",
            "local_id":"task-1","peer":"p","deadline_ms":99999999999999,"state":"live",
            "created_ms":1}"#;
        let e: LedgerEntry = serde_json::from_str(old).unwrap();
        assert_eq!((e.minted_by.clone(), e.limit_usd.clone()), (None, None));
        assert_eq!(e.extra.len(), 0);
        // Written back as it was: no new fields appear.
        let again = serde_json::to_string(&e).unwrap();
        assert!(!again.contains("minted_by") && !again.contains("limit_usd"));
        assert!(!again.contains("extra"));

        let newer = old.replace(
            r#""created_ms":1"#,
            r#""created_ms":1,"later_field":{"a":[1,2]}"#,
        );
        let mut e: LedgerEntry = serde_json::from_str(&newer).unwrap();
        e.usage_usd = Some("1".into());
        let again: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(again["later_field"]["a"][1], 2, "kept through a rewrite");

        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        // An unreadable row's key is left alone, not taken for an orphan.
        r.store()
            .set_meta(&format!("{LEDGER}id-odd"), r#"{"handle":"odd","state":7}"#)
            .unwrap();
        let p = fake("key-a", &["odd"]);
        r.set_credential_provider(p.clone());
        let guard = r.guard.clone().unwrap();
        assert!(matches!(
            guard.revoke("odd").await,
            Err(CredentialError::Refused(_))
        ));
        assert_eq!(guard.state("odd"), KeyState::Unknown);
        assert_eq!(p.calls.load(Ordering::SeqCst), 0);
    }

    /// Review R3-m4: a long history of deleted keys isn't read and parsed
    /// for each operation: a live key's row is read by its ID.
    #[tokio::test]
    async fn a_long_history_is_not_scanned_for_each_operation() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        for n in 0..300 {
            let mut e = key(&r, &format!("old{n}"), Some("key-a"), Some("1"), HOUR);
            e.state = "deleted".into();
            put(&r, &e);
        }
        key(&r, "live", Some("key-b"), Some("5"), HOUR);
        let p = fake("key-b", &[]);
        r.set_credential_provider(p);
        let guard = r.guard.clone().unwrap();
        assert_eq!(guard.state("live"), KeyState::Seen);
        assert_eq!(guard.index.lock().unwrap().builds, 1);
        assert_eq!(
            guard.index.lock().unwrap().ids.len(),
            1,
            "deleted rows aren't indexed"
        );
        for _ in 0..200 {
            assert_eq!(guard.state("live"), KeyState::Seen);
            assert!(guard.disable("live").await.unwrap());
        }
        assert_eq!(guard.index.lock().unwrap().builds, 1, "not read again");
        // A deleted key's handle is "not in the ledger": found out by
        // reading the ledger, not on the index's word.
        assert_eq!(guard.state("old7"), KeyState::Seen);
        assert_eq!(guard.index.lock().unwrap().builds, 2);
    }

    /// Review R4-m1: a handle the index doesn't know is never passed
    /// through as "not in the ledger" without reading the ledger again. A
    /// row another process wrote a moment ago (the CLI minting with
    /// another key file) is guarded at once.
    #[tokio::test]
    async fn a_row_another_process_just_wrote_is_guarded_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        key(&r, "mine", Some("key-y"), Some("5"), HOUR);
        let p = fake("key-y", &[]);
        r.set_credential_provider(p.clone());
        let guard = r.guard.clone().unwrap();
        assert!(guard.disable("mine").await.unwrap());
        // Another process, on its own connection to the same store.
        let other = crate::requester::open_store(dir.path()).unwrap();
        let mut row = stored(&r, "mine");
        row.credential_id = "id-theirs".into();
        row.handle = Some("theirs".into());
        row.minted_by = Some("key-x".into());
        other
            .set_meta(
                &format!("{LEDGER}id-theirs"),
                &serde_json::to_string(&row).unwrap(),
            )
            .unwrap();
        // At once, with nothing written on this connection in between.
        assert_eq!(guard.state("theirs"), KeyState::Unknown);
        assert!(matches!(
            guard.revoke("theirs").await,
            Err(CredentialError::Refused(_))
        ));
        assert_eq!(p.calls.load(Ordering::SeqCst), 1, "only the first disable");
        // A row whose text merely contains what a deleted row would
        // (review R4-n1) is still a live row.
        let mut nested = stored(&r, "mine");
        nested.credential_id = "id-nested".into();
        nested.handle = Some("nested".into());
        nested.minted_by = Some("key-x".into());
        nested
            .extra
            .insert("history".into(), serde_json::json!([{"state":"deleted"}]));
        let text = serde_json::to_string(&nested).unwrap();
        assert!(text.contains(r#""state":"deleted""#));
        other
            .set_meta(&format!("{LEDGER}id-nested"), &text)
            .unwrap();
        assert!(matches!(
            guard.revoke("nested").await,
            Err(CredentialError::Refused(_))
        ));
    }

    fn dollars(pico: u128) -> u128 {
        pico / 1_000_000_000_000
    }

    /// Review R2-M1, R3-M1: only a key OpenRouter said isn't there counts
    /// at its full limit. One that couldn't be asked about counts as
    /// noted, and the figure is flagged as unknown.
    #[tokio::test]
    async fn only_an_unseen_key_counts_at_its_full_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        r.store().put_task(&task(&r, "5")).unwrap();
        let other = fake("key-b", &["sameaccount"]);
        // The task's first key: limit $5 (its cap), $3 noted so far, live
        // in the old account.
        let mut k1 = key(&r, "unseen", Some("key-a"), Some("5"), HOUR);
        k1.usage_usd = Some("3".into());
        put(&r, &k1);
        r.set_credential_provider(other.clone());
        let provider = r.credentials.clone().unwrap();

        let (spent, unknown) = r
            .provider_spend(&provider, std::slice::from_ref(&k1))
            .await
            .unwrap();
        assert_eq!((dollars(spent), unknown), (5, false), "its whole limit");
        // What a renewal would be minted with: nothing.
        let cap: Usd = "5".parse().unwrap();
        let as_usd = usd_from_pico(spent).unwrap();
        assert_eq!(usd_minus(&cap, &as_usd).filter(mintable), None);
        // A bigger cap leaves only what the old key can't spend.
        let cap: Usd = "8".parse().unwrap();
        assert_eq!(dollars(usd_minus(&cap, &as_usd).unwrap().picodollars()), 3);

        // A key the new management key can see (the same account, the key
        // rotated): its real spend.
        let k2 = key(&r, "sameaccount", Some("key-a"), Some("5"), HOUR);
        let (spent, unknown) = r.provider_spend(&provider, &[k2]).await.unwrap();
        assert_eq!((spent, unknown), (1_500_000_000_000, false));

        // Unseen, with no limit on record (a row from before the upgrade):
        // the task's own cap, which no key of it was above.
        let k3 = key(&r, "legacyunseen", None, None, HOUR);
        let (spent, unknown) = r.provider_spend(&provider, &[k3]).await.unwrap();
        assert_eq!((dollars(spent), unknown), (5, false));

        // Unseen and disabled, however long ago (review R4-M1): what was
        // noted before the switch says nothing about what it spent since.
        let mut k4 = key(&r, "disabled", Some("key-a"), Some("5"), HOUR);
        k4.usage_usd = Some("2".into());
        k4.disabled_ms = Some(now_ms() - r.usage_settle_ms - 1);
        put(&r, &k4);
        let (spent, unknown) = r.provider_spend(&provider, &[k4]).await.unwrap();
        assert_eq!((dollars(spent), unknown), (5, false));

        // Unseen and past its deadline: it can't spend any more, but what
        // it did spend was never read. Still its whole limit.
        let mut k5 = key(&r, "expired", Some("key-a"), Some("5"), -1);
        k5.usage_usd = Some("3".into());
        put(&r, &k5);
        let (spent, unknown) = r.provider_spend(&provider, &[k5]).await.unwrap();
        assert_eq!((dollars(spent), unknown), (5, false));

        // Not asked about yet, and the question fails (the network): what
        // was noted, flagged unknown. Never its limit.
        other.down.store(true, Ordering::SeqCst);
        let mut k6 = key(&r, "unknown", None, Some("5"), HOUR);
        k6.usage_usd = Some("1".into());
        let (spent, unknown) = r.provider_spend(&provider, &[k6]).await.unwrap();
        assert_eq!((dollars(spent), unknown), (1, true));
    }

    /// Review R4-M1 (the scenario): task T has a $10 cap. Its key K1
    /// (limit $10) was last read at $1, then the management key became
    /// another account's. B spends the whole $10 on K1 in the old account.
    /// K1 passes its deadline and is deleted. Its row must not keep the
    /// stale $1: a resubmission would otherwise get $9 more, $19 on a $10
    /// cap. It is closed at its full limit, so nothing is left.
    #[tokio::test]
    async fn an_unseen_key_is_closed_at_its_full_limit_not_its_stale_figure() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        r.store().put_task(&task(&r, "10")).unwrap();
        let mut k1 = key(&r, "k1", Some("key-x"), Some("10"), HOUR);
        k1.usage_usd = Some("1".into());
        put(&r, &k1);
        let y = fake("key-y", &[]);
        r.set_credential_provider(y.clone());
        // Found unseen while it is live: held, counted in full.
        r.service_credentials().await.unwrap();
        assert_eq!(r.key_state("k1"), KeyState::Unseen);
        assert_eq!(stored(&r, "k1").state, "live");

        // Its deadline passes (the task ended, interrupted).
        let mut row = stored(&r, "k1");
        row.deadline_ms = now_ms() - 1;
        put(&r, &row);
        r.set_usage_settle(std::time::Duration::ZERO);
        for _ in 0..3 {
            r.service_credentials().await.unwrap();
        }
        let closed = r.ledger_entry("id-k1").unwrap().unwrap();
        assert_eq!(closed.state, "deleted");
        let noted: Usd = closed.usage_usd.as_deref().unwrap().parse().unwrap();
        assert_eq!(dollars(noted.picodollars()), 10, "not the stale $1");

        // What a resubmission counts for the attempt: all of the cap.
        let provider = r.credentials.clone().unwrap();
        let (spent, unknown) = r.provider_spend(&provider, &[closed]).await.unwrap();
        assert_eq!((dollars(spent), unknown), (10, false));
        let cap: Usd = "10".parse().unwrap();
        assert_eq!(usd_minus(&cap, &usd_from_pico(spent).unwrap()), None);

        // The same for a key that was disabled before the switch, with a
        // figure from before: closed at its limit too.
        let mut k2 = key(&r, "k2", Some("key-x"), Some("4"), -1);
        k2.usage_usd = Some("0.5".into());
        k2.disabled_ms = Some(now_ms() - 3_600_000);
        k2.state = "released".into();
        put(&r, &k2);
        for _ in 0..3 {
            r.service_credentials().await.unwrap();
        }
        let closed = r.ledger_entry("id-k2").unwrap().unwrap();
        assert_eq!(closed.state, "deleted");
        let noted: Usd = closed.usage_usd.as_deref().unwrap().parse().unwrap();
        assert_eq!(dollars(noted.picodollars()), 4);

        // A key this account manages is closed at what it really spent.
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        r.store().put_task(&task(&r, "10")).unwrap();
        let mut k3 = key(&r, "k3", Some("key-x"), Some("10"), -1);
        k3.usage_usd = Some("1".into());
        put(&r, &k3);
        r.set_credential_provider(fake("key-x", &["k3"]));
        r.set_usage_settle(std::time::Duration::ZERO);
        for _ in 0..3 {
            r.service_credentials().await.unwrap();
        }
        let closed = r.ledger_entry("id-k3").unwrap().unwrap();
        assert_eq!(closed.state, "deleted");
        assert_eq!(closed.usage_usd.as_deref(), Some("1.5"));
    }

    /// Review R4-m4: a failed spend read (OpenRouter answers 5xx) of a key
    /// this account manages makes the figure unknown too: the renewal
    /// request is kept, not answered on the last figure noted.
    #[tokio::test]
    async fn a_failed_spend_read_keeps_the_renewal_request() {
        struct FailingReads(Arc<Fake>, AtomicBool);
        #[async_trait]
        impl CredentialProvider for FailingReads {
            fn provider(&self) -> Mode2Provider {
                self.0.provider()
            }
            fn format(&self) -> Mode2Format {
                self.0.format()
            }
            fn base_url(&self) -> String {
                self.0.base_url()
            }
            async fn mint(&self, req: &MintRequest) -> Result<MintedKey, CredentialError> {
                self.0.mint(req).await
            }
            async fn revoke(&self, h: &str) -> Result<(), CredentialError> {
                self.0.revoke(h).await
            }
            async fn usage(&self, h: &str) -> Result<Option<Usd>, CredentialError> {
                if self.1.load(Ordering::SeqCst) {
                    return Err(CredentialError::Provider(
                        "OpenRouter read key: HTTP 502".into(),
                    ));
                }
                self.0.usage(h).await
            }
            async fn list(&self, p: &str) -> Result<Vec<KeyInfo>, CredentialError> {
                self.0.list(p).await
            }
            fn fingerprint(&self) -> Option<String> {
                self.0.fingerprint()
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        renewals_at_once(&mut r);
        r.pin_in_memory(&r.device_id());
        grant(&r);
        r.store().put_task(&task(&r, "5")).unwrap();
        // This account's own key (limit $2), last read at $1; it has spent
        // more since.
        let mut k1 = key(&r, "k1", Some("key-a"), Some("2"), HOUR);
        k1.usage_usd = Some("1".into());
        put(&r, &k1);
        request(&r, "k1");
        let inner = fake("key-a", &["k1"]);
        let p = Arc::new(FailingReads(inner.clone(), AtomicBool::new(true)));
        r.set_credential_provider(p.clone());
        for _ in 0..2 {
            let _ = r.service_credentials().await;
            assert!(request_waits(&r), "kept for a later pass");
            assert_eq!(inner.minted.lock().unwrap().len(), 0, "not minted on $1");
        }
        // Review R5-m2: held, but not yet for long: A isn't bothered.
        assert_eq!(r.spend_holds().len(), 0);
        // Held for long (here: at all): A is told which task, and the
        // hold goes on. Nothing is minted on the old figure.
        r.set_spend_hold_warn(std::time::Duration::ZERO);
        assert_eq!(r.spend_holds(), ["t"]);
        let _ = r.service_credentials().await;
        assert!(request_waits(&r));
        assert_eq!(inner.minted.lock().unwrap().len(), 0);
        assert_eq!(r.spend_holds(), ["t"]);
        // The read works again ($1.50 spent); no longer held. This
        // provider can't disable keys: the key B called missing is deleted
        // instead, and the new one is sized on the pass after. A key that
        // was never switched off could spend until it was deleted, and
        // what it spent then is booked late: it counts at its full limit,
        // $2, not at the $1.50 read, so $3 is left.
        p.1.store(false, Ordering::SeqCst);
        let _ = r.service_credentials().await;
        assert_eq!(inner.minted.lock().unwrap().len(), 0, "the old key first");
        let k1 = stored(&r, "k1");
        assert_eq!(k1.state, "deleted");
        assert_eq!(k1.usage_usd.as_deref(), Some("2.00"));
        let _ = r.service_credentials().await;
        assert_eq!(*inner.minted.lock().unwrap(), ["3.00"]);
        r.service_credentials().await.ok();
        assert_eq!(r.spend_holds().len(), 0);
    }

    /// A renewal is sized from its first read of the provider's figure:
    /// the wait for it to settle has its own tests.
    fn renewals_at_once(r: &mut Requester) {
        r.set_renewal_settle(
            std::time::Duration::ZERO,
            std::time::Duration::ZERO,
            std::time::Duration::from_secs(3600),
        );
    }

    /// A running Mode 2 task of this device's, spend cap `cap`.
    fn task(r: &Requester, cap: &str) -> TaskView {
        let mut t: TaskView = serde_json::from_value(serde_json::json!({
            "local_id": "task-1",
            "task_id": "remote-task-1",
            "context_id": "ctx",
            "agent_key": format!("{}/agent", r.device_id().as_str()),
            "agent_name": "agent",
            "peer_name": "peer",
            "skill_id": null,
            "mode": 2,
            "caps": {"spend_usd": cap, "wall_clock_s": 600},
            "title": "t",
            "prompt": "p",
            "attachments": [],
            "delivery": "acked",
            "state": "TASK_STATE_WORKING",
            "reason": null,
            "waiting_on": null,
            "status_message": null,
            "resubmittable": null,
            "artifacts": [],
            "usage": null,
            "timeline": [],
            "results_dir": null,
            "created_at": "2026-11-16T00:00:00Z",
            "updated_at": "2026-11-16T00:00:00Z",
            "version": 1,
            "status": "delivered",
            "status_label": ""
        }))
        .unwrap();
        // Sent just now: its wall clock runs (renewals stop once it ends).
        t.created_at = crate::clock::rfc3339(now_ms());
        t.refresh_status();
        t
    }

    /// B asks for a new key in place of `handle`'s ("missing").
    /// A grant held from the device the task names, sharing its agent in
    /// Mode 2: a renewal is answered only under one.
    fn grant(r: &Requester) {
        let mut g: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../docs/protocol/examples/grant.valid.json"
        ))
        .unwrap();
        g["expires_at"] = serde_json::json!("2099-01-01T00:00:00Z");
        g["agents"][0]["agent_id"] = serde_json::json!("agent");
        r.store()
            .set_meta(
                &format!("requester/grant/{}", r.device_id()),
                &g.to_string(),
            )
            .unwrap();
        assert!(r.grant(&r.device_id()).unwrap().is_some());
    }

    fn request(r: &Requester, handle: &str) {
        request_for(r, handle, "missing");
    }

    /// B asks for a new key in place of `handle`'s, for `reason`.
    fn request_for(r: &Requester, handle: &str, reason: &str) {
        r.store()
            .set_meta(
                &format!("{CREDREQ}req-1"),
                &serde_json::json!({
                    "peer": r.device_id().as_str(),
                    "task_id": "remote-task-1",
                    "credential_id": format!("id-{handle}"),
                    "reason": reason,
                })
                .to_string(),
            )
            .unwrap();
    }

    fn request_waits(r: &Requester) -> bool {
        r.store()
            .meta(&format!("{CREDREQ}req-1"))
            .unwrap()
            .is_some_and(|v| !v.is_empty())
    }

    /// Review R3-M1 (the scenario): A upgrades while a task runs. Its key
    /// has a row from before the upgrade, minted by this same management
    /// key. OpenRouter fails while B asks for a renewal. The request must
    /// be kept, not answered with "nothing left", and renewed in full
    /// once OpenRouter answers.
    #[tokio::test]
    async fn a_renewal_is_kept_while_openrouter_cant_be_asked_about_a_pre_upgrade_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        renewals_at_once(&mut r);
        r.pin_in_memory(&r.device_id());
        grant(&r);
        r.store().put_task(&task(&r, "5")).unwrap();
        let mut k1 = key(&r, "k1", None, None, HOUR);
        k1.usage_usd = Some("2".into());
        put(&r, &k1);
        request(&r, "k1");
        let p = fake("key-a", &["k1"]);
        p.down.store(true, Ordering::SeqCst);
        p.no_disable.store(true, Ordering::SeqCst);
        r.set_credential_provider(p.clone());
        // A disable that got no answer is tried again on every pass here.
        r.set_key_disable_backoff(std::time::Duration::ZERO);

        for _ in 0..3 {
            let _ = r.service_credentials().await;
            assert!(request_waits(&r), "kept for a later pass");
            assert!(
                p.minted.lock().unwrap().is_empty(),
                "nothing minted on a guess"
            );
        }
        // B called it missing: released, to be switched off as soon as
        // OpenRouter answers.
        let row = stored(&r, "k1");
        assert_eq!((row.state.as_str(), row.disabled_ms), ("released", None));

        // OpenRouter answers again: the key is switched off and is this
        // account's, its real spend is read ($1.50 at the provider, $2
        // noted: the larger), and the request is answered. A key switched
        // off may still book calls that were running, and this one is not
        // deleted yet: it counts at its limit (with none on record, the
        // task's $5 cap), so nothing is left for a new key.
        p.down.store(false, Ordering::SeqCst);
        p.no_disable.store(false, Ordering::SeqCst);
        r.verify_after_ms = 0;
        let _ = r.service_credentials().await;
        assert!(!request_waits(&r), "answered");
        assert!(p.minted.lock().unwrap().is_empty());
        assert_eq!(stored(&r, "k1").usage_usd.as_deref(), Some("2"));
    }

    /// A rotated key of the same account: the running task's key was
    /// minted by the old management key, the new one sees it. Renewed as
    /// if nothing had changed: its limit is lowered through the new key,
    /// and the new key gets the rest.
    #[tokio::test]
    async fn a_renewal_after_a_same_account_rotation_gets_what_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        renewals_at_once(&mut r);
        r.pin_in_memory(&r.device_id());
        grant(&r);
        r.store().put_task(&task(&r, "5")).unwrap();
        // Within the renewal window of its deadline.
        key(&r, "k1", Some("key-old"), Some("5"), 5 * 60 * 1000);
        request_for(&r, "k1", "expiring");
        let p = fake("key-new", &["k1"]);
        r.set_credential_provider(p.clone());
        let _ = r.service_credentials().await;
        // $1.50 spent, read through the new key. The old key keeps a tenth
        // of the $3.50 left ($1.85 in all), the new one the rest.
        assert_eq!(
            *p.lowered.lock().unwrap(),
            [("k1".to_owned(), "1.85".to_owned())]
        );
        assert_eq!(*p.minted.lock().unwrap(), ["3.15"]);
        assert_eq!(stored(&r, "k1").limit_usd.as_deref(), Some("1.85"));
    }

    /// Holding back a queued key takes its envelope out of the outbox and
    /// writes the ledger in one transaction: a store failure part way
    /// changes nothing, and a key is marked held back only if its envelope
    /// was still in the outbox.
    #[test]
    fn holding_back_a_queued_key_is_all_or_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        let peer = r.device_id();
        r.pin_in_memory(&peer);
        r.store().put_task(&task(&r, "5")).unwrap();
        // The key B has, deleted by now; its renewal, queued; and a key
        // whose envelope the relay already confirmed (not in the outbox).
        let mut k1 = key(&r, "k1", Some("key-a"), Some("5"), HOUR);
        k1.state = "deleted".into();
        k1.created_ms -= 2000;
        put(&r, &k1);
        let mut k2 = key(&r, "k2", Some("key-a"), Some("4"), HOUR);
        k2.provide_env = Some("env-2".into());
        put(&r, &k2);
        let mut k3 = key(&r, "k3", Some("key-a"), Some("4"), HOUR);
        k3.local_id = "task-2".into();
        k3.provide_env = Some("env-3".into());
        put(&r, &k3);
        r.store()
            .outbox_add(&crate::store::OutboxEntry {
                envelope_id: "env-2".into(),
                peer: peer.as_str().to_owned(),
                seq: 1,
                bytes: vec![1],
                local_id: None,
                created_ms: now_ms(),
            })
            .unwrap();
        let rows = |r: &Requester| {
            let mut all = r.ledger().unwrap();
            all.sort_by(|a, b| a.credential_id.cmp(&b.credential_id));
            all
        };
        let queued = |r: &Requester| r.store().outbox_pending().unwrap().len();
        let before = rows(&r);

        // The ledger can't be written: the envelope stays, and so do the rows.
        r.store()
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER no_insert BEFORE INSERT ON meta BEGIN SELECT RAISE(ABORT, 'full'); END;
                 CREATE TRIGGER no_update BEFORE UPDATE ON meta BEGIN SELECT RAISE(ABORT, 'full'); END;",
            )
            .unwrap();
        assert!(r.withhold_queued_keys(&peer).is_err());
        assert_eq!(queued(&r), 1, "the envelope is still queued");
        assert_eq!(rows(&r), before, "no row changed");
        r.store()
            .lock_for_tests()
            .execute_batch("DROP TRIGGER no_insert; DROP TRIGGER no_update;")
            .unwrap();

        // Now it goes through: once, and only for the queued key.
        assert_eq!(r.withhold_queued_keys(&peer).unwrap(), 1);
        assert_eq!(queued(&r), 0);
        let after = rows(&r);
        let (k1, k2, k3) = (&after[0], &after[1], &after[2]);
        // Held back, not unsent: released, so it is disabled and its spend
        // read and counted before it is deleted.
        assert_eq!((k2.state.as_str(), k2.unsent), ("released", false));
        assert!(k2.withheld_ms.is_some() && k2.provide_env.is_none());
        assert!(r.may_spend(k2));
        // It counts as a renewal, like any key past the task's first.
        assert_eq!(r.chain_renewals(&task(&r, "5")).unwrap(), 1);
        // The key it replaced may be asked for again, deleted as it is.
        assert_eq!(k1.state, "deleted");
        assert!(k1.reask_ms.is_some());
        // The confirmed one is untouched.
        assert_eq!(k3, &before[2]);
        assert_eq!(r.withhold_queued_keys(&peer).unwrap(), 0);
        assert_eq!(rows(&r), after);
    }

    /// A pair flagged unverified (a failed or incomplete safety code
    /// check) gets no keys, not even renewals for a running task: the
    /// request waits until a re-verification matches.
    #[tokio::test]
    async fn a_flagged_pair_gets_no_renewal() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        r.store().put_task(&task(&r, "5")).unwrap();
        key(&r, "k1", Some("key-old"), Some("5"), HOUR);
        request(&r, "k1");
        let me = r.device_id();
        r.peers.insert(
            me.clone(),
            batonly_core::pairing::PeerRecord {
                device_id: me,
                name: None,
                enc_key: r.identity.enc_keys.current_statement().clone(),
                relay: "ws://127.0.0.1:1/v1/ws".into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: batonly_core::types::Timestamp::now(),
                safety_code: batonly_core::pairing::SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: false,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: batonly_core::pairing::Role::Joiner,
                own_device: false,
                joined_by_link: false,
            },
        );
        let p = fake("key-new", &["k1"]);
        r.set_credential_provider(p.clone());
        let _ = r.service_credentials().await;
        assert!(p.minted.lock().unwrap().is_empty());
        assert!(request_waits(&r), "held, not answered");
        assert_eq!(
            r.store()
                .task("task-1")
                .unwrap()
                .unwrap()
                .waiting_on
                .as_deref(),
            Some(super::super::mode2::WAITING_REVERIFY)
        );
    }

    /// A pair whose pinned encryption key can't be sealed to gets no key:
    /// nothing is minted, and the request is dropped, not held.
    #[tokio::test]
    async fn a_pair_with_an_unusable_key_gets_no_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        r.store().put_task(&task(&r, "5")).unwrap();
        key(&r, "k1", Some("key-old"), Some("5"), HOUR);
        request(&r, "k1");
        let me = r.device_id();
        let device = batonly_core::crypto::DeviceKey::generate().unwrap();
        r.peers.insert(
            me.clone(),
            batonly_core::pairing::PeerRecord {
                device_id: me,
                name: None,
                enc_key: batonly_core::crypto::EncKeyStatement::sign(
                    &device,
                    &[0; 32],
                    batonly_core::types::Timestamp::now(),
                ),
                relay: "ws://127.0.0.1:1/v1/ws".into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: batonly_core::types::Timestamp::now(),
                safety_code: batonly_core::pairing::SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: true,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: batonly_core::pairing::Role::Joiner,
                own_device: false,
                joined_by_link: false,
            },
        );
        let p = fake("key-new", &["k1"]);
        r.set_credential_provider(p.clone());
        let _ = r.service_credentials().await;
        assert!(p.minted.lock().unwrap().is_empty());
        assert!(!request_waits(&r), "dropped");
        assert_eq!(stored(&r, "k1").state, "live");
    }

    /// A Mode 2 resubmission to a pair whose pinned encryption key can't
    /// be used is refused by the check that comes before the files are
    /// uploaded and the key minted: nothing is minted (so nothing is left
    /// to delete), and nothing is queued.
    #[tokio::test]
    async fn a_mode_2_resubmission_to_a_pair_with_an_unusable_key_mints_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        let me = r.device_id();
        let mut t = task(&r, "5");
        t.agent_key = format!("{me}/research");
        t.agent_name = "research".into();
        t.state = Some(crate::model::TaskState::Failed);
        t.reason = Some("interrupted".into());
        t.resubmittable = Some(true);
        t.refresh_status();
        r.store().put_task(&t).unwrap();
        // A grant that shares the agent in Mode 2.
        let mut grant: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../docs/protocol/examples/grant.valid.json"
        ))
        .unwrap();
        grant["expires_at"] = serde_json::json!("2099-01-01T00:00:00Z");
        r.store()
            .set_meta(
                &format!("{}{me}", crate::requester::GRANT),
                &grant.to_string(),
            )
            .unwrap();
        let p = fake("key-new", &[]);
        r.set_credential_provider(p.clone());
        // With a key that can be used the check passes: what refuses below
        // is the key.
        r.pin_in_memory(&me);
        r.resubmit_check("task-1").unwrap();
        r.peers.get_mut(&me).unwrap().enc_key = batonly_core::crypto::EncKeyStatement::sign(
            &batonly_core::crypto::DeviceKey::generate().unwrap(),
            &[0; 32],
            batonly_core::types::Timestamp::now(),
        );
        // The callers run this before they upload the task's files.
        let why = r.resubmit_check("task-1").unwrap_err().to_string();
        assert!(why.contains("encryption key can't be used"), "{why}");
        let why = r
            .resubmit_task_minting("task-1", Vec::new())
            .await
            .unwrap_err()
            .to_string();
        assert!(why.contains("encryption key can't be used"), "{why}");
        assert!(p.minted.lock().unwrap().is_empty(), "no key was minted");
        assert_eq!(p.calls.load(Ordering::SeqCst), 0, "none to delete");
        assert!(r.ledger().unwrap().is_empty(), "no key was noted");
        assert!(
            r.store().outbox_pending().unwrap().is_empty(),
            "nothing was queued"
        );
        assert!(!r.store().task("task-1").unwrap().unwrap().resubmitted);
    }

    /// A Mode 2 task an earlier build stored with an ID of B's longer than
    /// A takes can never be updated: the first reconciliation ends it here
    /// (`FAILED`, `task_id_too_long`, nothing asked of B), and its live key
    /// is released by the key housekeeping that is then due.
    #[tokio::test]
    async fn a_stored_task_with_an_id_too_long_is_ended_and_its_key_released() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        let me = r.device_id();
        r.pin_in_memory(&me);
        let mut t = task(&r, "5");
        t.task_id = Some("x".repeat(crate::bounds::MAX_TASK_ID_BYTES + 1));
        r.store().put_task(&t).unwrap();
        // A task within the limit stays as it is, and is asked about.
        let mut ok = task(&r, "5");
        ok.local_id = "task-2".into();
        ok.task_id = Some("y".repeat(crate::bounds::MAX_TASK_ID_BYTES));
        r.store().put_task(&ok).unwrap();
        key(&r, "k1", Some("key-a"), Some("5"), HOUR);
        let p = fake("key-a", &["k1"]);
        r.set_credential_provider(p.clone());
        assert!(!r.take_keys_wanted());

        assert_eq!(
            r.reconcile().unwrap(),
            1,
            "only the other task is asked about"
        );
        let ended = r.store().task("task-1").unwrap().unwrap();
        assert_eq!(ended.state, Some(crate::model::TaskState::Failed));
        assert_eq!(ended.reason.as_deref(), Some("task_id_too_long"));
        assert_eq!(ended.resubmittable, Some(false));
        assert_eq!(ended.status, crate::model::DisplayStatus::Failed);
        assert!(ended.has_ended());
        let pending = r.store().outbox_pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].local_id.as_deref(), Some("task-2"));
        assert_eq!(
            r.store().task("task-2").unwrap().unwrap().state,
            Some(crate::model::TaskState::Working)
        );
        // Its key: housekeeping is due, and disables it.
        assert!(stored(&r, "k1").disabled_ms.is_none());
        assert!(r.take_keys_wanted());
        let _ = r.service_credentials().await;
        let row = stored(&r, "k1");
        assert!(row.disabled_ms.is_some(), "{row:?}");
        assert!(p.calls.load(Ordering::SeqCst) >= 1);
        // Seen once: a later pass leaves the ended task alone. (Its key is
        // only switched off: no final provider figure is written, M2-05.)
        let version = ended.version;
        assert_eq!(r.store().task("task-1").unwrap().unwrap().version, version);
        assert_eq!(r.reconcile().unwrap(), 0);
        assert_eq!(r.store().task("task-1").unwrap().unwrap().version, version);
        assert!(!r.take_keys_wanted());
    }

    /// What B wrote as a key request's reason is logged only when it is a
    /// reason the protocol names; otherwise only its length.
    #[test]
    fn a_key_requests_reason_is_logged_only_when_known() {
        use super::super::mode2::shown_request_reason;
        assert_eq!(shown_request_reason("missing"), "missing");
        assert_eq!(shown_request_reason("expiring"), "expiring");
        assert_eq!(shown_request_reason(""), "a reason of 0 bytes");
        let odd = "x\n\u{1b}[31m".repeat(100);
        assert_eq!(
            shown_request_reason(&odd),
            format!("a reason of {} bytes", odd.len())
        );
    }

    /// Review R2-M1: the management key is now another account's, which
    /// OpenRouter says can't see the task's key. That key counts in full,
    /// nothing is left, and no renewal is minted: the task ends when its
    /// key runs out, without more than its cap.
    #[tokio::test]
    async fn no_renewal_on_top_of_a_key_in_another_account() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        renewals_at_once(&mut r);
        r.pin_in_memory(&r.device_id());
        grant(&r);
        r.store().put_task(&task(&r, "5")).unwrap();
        // B under-reports: nothing noted, no usage record.
        key(&r, "k1", Some("key-a"), Some("5"), HOUR);
        request(&r, "k1");
        let p = fake("key-b", &[]);
        r.set_credential_provider(p.clone());
        let _ = r.service_credentials().await;
        assert_eq!(p.minted.lock().unwrap().len(), 0);
        assert!(!request_waits(&r), "answered: nothing left");
        // B called it missing, so it was released; in another account, it
        // can't be switched off from here.
        let row = stored(&r, "k1");
        assert_eq!((row.state.as_str(), row.disabled_ms), ("released", None));
    }

    /// Review R2-m5: a disabled key the current management key can't see
    /// doesn't keep housekeeping running every few seconds.
    #[tokio::test]
    async fn an_unseen_key_is_not_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        let mut e = key(&r, "k1", Some("key-a"), Some("5"), HOUR);
        e.disabled_ms = Some(now_ms());
        put(&r, &e);
        // With its own account's key it is settling: looked at soon.
        r.set_credential_provider(fake("key-a", &["k1"]));
        assert!(r.keys_settling().unwrap());
        // With another account's key, once that is known: nothing to wait
        // for.
        r.settle_polled_ms = 0;
        r.set_credential_provider(fake("key-b", &[]));
        assert!(r.keys_settling().unwrap(), "unknown: still looked at");
        assert!(r.guard.clone().unwrap().usage("k1").await.is_err());
        r.settle_polled_ms = 0;
        assert!(!r.keys_settling().unwrap());
    }
}
