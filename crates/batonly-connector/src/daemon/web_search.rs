//! Web search's key and state in the connector (C63, #1464): the control
//! ops behind the "Add web search" and "Web search" screens, and what the
//! lookup tool tells of each search.
//!
//! - **`websearch.key.set`** checks the key's form, checks it with Tavily
//!   (no search is spent), and puts it in the connector's own key store
//!   ([`crate::lookup::search::KEY_ENTRY`]), where the lookup tool reads it
//!   when it runs. The key comes in once and never goes out: no answer,
//!   event, log line or file holds it. It is served straight from the
//!   socket, never through the command queue, whose table keeps each body
//!   on disk.
//! - **`websearch.key.remove`** takes it out.
//! - **`websearch.state`** says whether a key is kept, until when the
//!   month's searches are used up, and whether Tavily no longer accepts
//!   the key; never the key.
//! - **`websearch.searched`** comes from the lookup tool after each
//!   search: the outcome only, never the search words. A refused search
//!   marks the card running on that agent ([`LookupCounts::search_refused`]).
//!
//! What it keeps besides the key: `connector/web-search.json` (owner-only),
//! the date the searches come back and whether Tavily refused the key.
//! Taking the key out, or putting a new one in, clears it.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use batonly_core::crypto::KeyStore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::daemon::lookup_count::LookupCounts;
use crate::lookup::search::{self, KeyCheck, Outcome};

/// The refusal codes of the web search ops (ui-contract.md, "Web search").
pub mod code {
    /// This build does not offer web search ([`crate::lookup::search::offered`]).
    pub const NOT_OFFERED: &str = "web_search_not_offered";
    /// Not the form of a Tavily key.
    pub const BAD_KEY: &str = "web_search_bad_key";
    /// Tavily does not accept the key.
    pub const KEY_REFUSED: &str = "web_search_key_refused";
    /// Tavily could not be reached to check the key.
    pub const UNREACHABLE: &str = "web_search_unreachable";
    /// The key store could not be read or written. Its params say why, as
    /// far as the connector can tell ([`super::not_kept`]).
    pub const NOT_KEPT: &str = "web_search_not_kept";
    /// Every code above (errors.md, "Web search codes").
    pub const ALL: &[&str] = &[NOT_OFFERED, BAD_KEY, KEY_REFUSED, UNREACHABLE, NOT_KEPT];
}

/// The state file, in the connector's folder.
pub const STATE_FILE: &str = "web-search.json";

/// Checks a key with Tavily.
pub type CheckKey =
    Arc<dyn Fn(Zeroizing<String>) -> Pin<Box<dyn Future<Output = KeyCheck> + Send>> + Send + Sync>;

/// What `web-search.json` holds.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    /// `YYYY-MM-DD`: the day the month's searches come back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    used_up_until: Option<String>,
    /// Tavily refused the kept key at a search.
    #[serde(default)]
    key_refused: bool,
}

/// The connector's web search: its key store, its state file, the card
/// marks.
pub struct WebSearch {
    connector_dir: PathBuf,
    keys: Arc<dyn KeyStore>,
    check: CheckKey,
    counts: Arc<LookupCounts>,
    /// Held over each change of the key and the state file.
    lock: Mutex<()>,
}

impl std::fmt::Debug for WebSearch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WebSearch { .. }")
    }
}

fn refusal(code: &str, error: &str) -> Value {
    crate::daemon::command_refusal(code, error, json!({}))
}

/// `web_search_not_kept`, with `os_store` (the OS key store failed, not a
/// file) and `locked` (it refused access: a locked macOS keychain), for
/// the app's words (Dee, C63). The error's text goes to the log only.
fn not_kept(e: &batonly_core::crypto::KeyStoreError, what: &str) -> Value {
    // The error never holds the secret (`SecretBackend`).
    batonly_core::elog!("batonly-connector: web search: {what}: {e}");
    crate::daemon::command_refusal(
        code::NOT_KEPT,
        "the key store could not be read or written",
        json!({"os_store": e.in_os_store(), "locked": e.refused_access()}),
    )
}

/// Today, `YYYY-MM-DD`, UTC.
fn today(now_secs: i64) -> String {
    let (y, m, d) = search::civil(now_secs);
    format!("{y:04}-{m:02}-{d:02}")
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl WebSearch {
    /// Web search for the connector of `data_dir`, its key in `keys`,
    /// checked by `check`, marking cards in `counts`.
    #[must_use]
    pub fn new(
        data_dir: &Path,
        keys: Arc<dyn KeyStore>,
        check: CheckKey,
        counts: Arc<LookupCounts>,
    ) -> Self {
        Self {
            connector_dir: crate::daemon::connector_dir(data_dir),
            keys,
            check,
            counts,
            lock: Mutex::new(()),
        }
    }

    /// Keys checked with the real Tavily, through the lookup tool's own
    /// network checks.
    #[must_use]
    pub fn tavily_check() -> CheckKey {
        Arc::new(|key: Zeroizing<String>| {
            Box::pin(async move {
                match crate::lookup::fetch::Deps::system() {
                    Ok(deps) => search::check_key(&deps, &key).await,
                    Err(_) => KeyCheck::Unreachable,
                }
            })
        })
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn state_path(&self) -> PathBuf {
        self.connector_dir.join(STATE_FILE)
    }

    fn read_state(&self) -> State {
        std::fs::read(self.state_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn write_state(&self, st: &State) {
        let path = self.state_path();
        let done = if *st == State::default() {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        } else {
            serde_json::to_string(st)
                .map_err(std::io::Error::other)
                .and_then(|t| write_private(&path, &t))
        };
        if let Err(e) = done {
            batonly_core::elog!("batonly-connector: web search: {}: {e}", path.display());
        }
    }

    /// `websearch.state`: `{offered, key, used_up_until, key_refused}`,
    /// `used_up_until` `null` once that day has come.
    ///
    /// # Errors
    ///
    /// The key store could not be read (`web_search_not_kept`).
    pub fn state(&self) -> Result<Value, Value> {
        self.state_at(now_secs())
    }

    fn state_at(&self, now: i64) -> Result<Value, Value> {
        let key = match self.keys.get(search::KEY_ENTRY) {
            Ok(k) => k.is_some(),
            Err(e) => return Err(not_kept(&e, "the key store could not be read")),
        };
        let st = self.read_state();
        let until = st
            .used_up_until
            .filter(|u| key && today(now).as_str() < u.as_str());
        Ok(json!({
            "offered": search::offered(),
            "key": key,
            "used_up_until": until,
            "key_refused": key && st.key_refused,
        }))
    }

    /// `websearch.key.set`: check `key` and keep it. `{key: true}`.
    ///
    /// # Errors
    ///
    /// `web_search_not_offered`, `not_confirmed`, `web_search_bad_key`,
    /// `web_search_key_refused`, `web_search_unreachable`,
    /// `web_search_not_kept`.
    pub async fn set(&self, key: &str, confirmed: bool) -> Result<Value, Value> {
        if !search::offered() {
            return Err(refusal(
                code::NOT_OFFERED,
                "this build does not offer web search",
            ));
        }
        if !confirmed {
            return Err(not_confirmed());
        }
        let Some(key) = search::key_form(key) else {
            return Err(refusal(code::BAD_KEY, "a Tavily key starts with tvly-"));
        };
        let key = Zeroizing::new(key.to_owned());
        match (self.check)(key.clone()).await {
            KeyCheck::Accepted => {}
            KeyCheck::Refused => {
                return Err(refusal(
                    code::KEY_REFUSED,
                    "Tavily does not accept this key",
                ));
            }
            KeyCheck::Unreachable => {
                return Err(refusal(
                    code::UNREACHABLE,
                    "Tavily could not be reached to check the key",
                ));
            }
        }
        let _g = self.guard();
        if let Err(e) = self.keys.put(search::KEY_ENTRY, key.as_bytes()) {
            return Err(not_kept(&e, "the key was not kept"));
        }
        self.write_state(&State::default());
        Ok(json!({"key": true}))
    }

    /// `websearch.key.remove`: take the key out. `{key: false}`.
    ///
    /// # Errors
    ///
    /// `not_confirmed`, `web_search_not_kept`.
    pub fn remove(&self, confirmed: bool) -> Result<Value, Value> {
        if !confirmed {
            return Err(not_confirmed());
        }
        let _g = self.guard();
        if let Err(e) = self.keys.delete(search::KEY_ENTRY) {
            return Err(not_kept(&e, "the key was not taken out"));
        }
        self.write_state(&State::default());
        Ok(json!({"key": false}))
    }

    /// `websearch.searched`: the lookup tool's search for `agent` ended
    /// with `outcome`. `{marked}`: whether a refusal marked a card.
    pub fn searched(&self, agent: &str, outcome: Outcome) -> Value {
        self.searched_at(agent, outcome, now_secs())
    }

    fn searched_at(&self, agent: &str, outcome: Outcome, now: i64) -> Value {
        {
            let _g = self.guard();
            let mut st = self.read_state();
            let before = st.clone();
            match outcome {
                Outcome::Done => st = State::default(),
                Outcome::UsedUp => st.used_up_until = Some(search::first_of_next_month(now)),
                Outcome::KeyRefused => st.key_refused = true,
                Outcome::NoKey => {}
            }
            if st != before {
                self.write_state(&st);
            }
        }
        let marked = outcome.refused() && self.counts.search_refused(agent);
        json!({"marked": marked})
    }
}

fn not_confirmed() -> Value {
    refusal(
        crate::daemon::commands::CODE_NOT_CONFIRMED,
        "this op needs `confirmed: true`, which the app sends only from its sharing window",
    )
}

/// Write `text` to `path` owner-only: a new temporary file, then renamed
/// over `path`.
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = o.open(&tmp)?;
    let written = f.write_all(text.as_bytes()).and_then(|()| f.sync_all());
    drop(f);
    let done = written.and_then(|()| std::fs::rename(&tmp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_core::crypto::MemoryKeyStore;

    const KEY: &str = "tvly-dev-0123456789abcdef";

    fn web(
        check: KeyCheck,
    ) -> (
        tempfile::TempDir,
        WebSearch,
        Arc<MemoryKeyStore>,
        Arc<LookupCounts>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(crate::daemon::connector_dir(dir.path())).unwrap();
        let keys = Arc::new(MemoryKeyStore::default());
        let counts = Arc::new(LookupCounts::default());
        let w = WebSearch::new(
            dir.path(),
            Arc::clone(&keys) as Arc<dyn KeyStore>,
            Arc::new(move |_| Box::pin(std::future::ready(check))),
            Arc::clone(&counts),
        );
        (dir, w, keys, counts)
    }

    fn code_of(v: &Value) -> &str {
        v["code"].as_str().unwrap_or_default()
    }

    #[tokio::test]
    async fn a_key_is_checked_kept_and_never_given_back() {
        let (_d, w, keys, _) = web(KeyCheck::Accepted);
        assert_eq!(w.state().unwrap()["key"], false);
        let v = w.set(&format!("  {KEY}\n"), true).await.unwrap();
        assert_eq!(v, json!({"key": true}));
        assert_eq!(
            keys.get(search::KEY_ENTRY).unwrap().unwrap().as_slice(),
            KEY.as_bytes()
        );
        let st = w.state().unwrap();
        assert_eq!(st["key"], true);
        assert!(!st.to_string().contains("tvly"), "{st}");
        assert_eq!(w.remove(true).unwrap(), json!({"key": false}));
        assert!(keys.get(search::KEY_ENTRY).unwrap().is_none());
    }

    #[tokio::test]
    async fn a_key_is_refused_before_it_is_kept() {
        let (_d, w, keys, _) = web(KeyCheck::Refused);
        assert_eq!(
            code_of(&w.set(KEY, false).await.unwrap_err()),
            "not_confirmed"
        );
        assert_eq!(
            code_of(&w.set("sk-or-v1-x", true).await.unwrap_err()),
            code::BAD_KEY
        );
        assert_eq!(
            code_of(&w.set(KEY, true).await.unwrap_err()),
            code::KEY_REFUSED
        );
        let (_d2, w2, _, _) = web(KeyCheck::Unreachable);
        assert_eq!(
            code_of(&w2.set(KEY, true).await.unwrap_err()),
            code::UNREACHABLE
        );
        assert!(keys.get(search::KEY_ENTRY).unwrap().is_none());
        assert_eq!(code_of(&w.remove(false).unwrap_err()), "not_confirmed");
    }

    #[tokio::test]
    async fn a_locked_key_store_is_said() {
        let (_d, w, _, _) = web(KeyCheck::Accepted);
        let keys = Arc::new(LockedStore);
        let w = WebSearch { keys, ..w };
        let e = w.set(KEY, true).await.unwrap_err();
        assert_eq!(code_of(&e), code::NOT_KEPT);
        assert_eq!(e["params"], json!({"os_store": true, "locked": false}));
        assert_eq!(code_of(&w.state().unwrap_err()), code::NOT_KEPT);
    }

    struct LockedStore;
    impl KeyStore for LockedStore {
        fn get(
            &self,
            _: &str,
        ) -> Result<Option<Zeroizing<Vec<u8>>>, batonly_core::crypto::KeyStoreError> {
            Err(batonly_core::crypto::KeyStoreError::OsStore(
                "locked".into(),
            ))
        }
        fn put(&self, _: &str, _: &[u8]) -> Result<(), batonly_core::crypto::KeyStoreError> {
            Err(batonly_core::crypto::KeyStoreError::OsStore(
                "locked".into(),
            ))
        }
        fn delete(&self, _: &str) -> Result<(), batonly_core::crypto::KeyStoreError> {
            Err(batonly_core::crypto::KeyStoreError::OsStore(
                "locked".into(),
            ))
        }
        fn lock(
            &self,
        ) -> Result<batonly_core::crypto::StoreLock<'_>, batonly_core::crypto::KeyStoreError>
        {
            Ok(batonly_core::crypto::StoreLock::new(()))
        }
    }

    #[tokio::test]
    async fn used_up_lasts_until_the_first_of_next_month() {
        let (_d, w, _, counts) = web(KeyCheck::Accepted);
        w.set(KEY, true).await.unwrap();
        // 2026-12-15, UTC.
        let dec15 = 1_797_292_800;
        let t = counts.begin("shared");
        assert_eq!(
            w.searched_at("shared", Outcome::UsedUp, dec15),
            json!({"marked": true})
        );
        assert!(counts.finish(t).search_refused);
        let st = w.state_at(dec15).unwrap();
        assert_eq!(st["used_up_until"], "2027-01-01");
        // On 1 January it is over.
        assert!(w.state_at(dec15 + 17 * 86_400).unwrap()["used_up_until"].is_null());
        // A search that works clears it.
        w.searched_at("shared", Outcome::Done, dec15);
        assert!(w.state_at(dec15).unwrap()["used_up_until"].is_null());
        // A refused key is said until a new key is put in.
        w.searched_at("shared", Outcome::KeyRefused, dec15);
        assert_eq!(w.state_at(dec15).unwrap()["key_refused"], true);
        w.set(KEY, true).await.unwrap();
        assert_eq!(w.state_at(dec15).unwrap()["key_refused"], false);
        // No key: nothing used up or refused is said.
        w.searched_at("shared", Outcome::UsedUp, dec15);
        w.remove(true).unwrap();
        let st = w.state_at(dec15).unwrap();
        assert!(st["used_up_until"].is_null());
        assert_eq!(
            w.searched_at("shared", Outcome::Done, dec15),
            json!({"marked": false})
        );
    }

    /// errors.md's "Web search codes" table lists exactly [`code::ALL`].
    #[test]
    fn the_documented_codes_are_the_ones_sent() {
        const DOC: &str = include_str!("../../../../docs/protocol/errors.md");
        let section = DOC
            .split("\n## Web search codes (B only, C63)")
            .nth(1)
            .expect("errors.md has the web search codes section");
        let section = section.split("\n## ").next().unwrap_or(section);
        let mut documented: Vec<&str> = section
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .filter_map(|l| l.split_once("` |").map(|(c, _)| c))
            .collect();
        documented.sort_unstable();
        let mut sent = code::ALL.to_vec();
        sent.sort_unstable();
        assert_eq!(documented, sent);
    }
}
