//! The Hermes adapter as the connector daemon runs it: the
//! [`HermesAdapter`], the home's `.env` it shares with the gateway, and (when
//! the connector runs the gateway) the [`GatewaySupervisor`].
//!
//! Peer tokens: Hermes reads `A2A_PEER_TOKENS` once, at gateway start. When a
//! grant is issued to a requester without a token
//! ([`RuntimeAdapter::provision_peer`]), a new one is minted, written to
//! `.env` with the others, given to the adapter, and the gateway is
//! restarted; when a grant is revoked ([`RuntimeAdapter::drop_peer`]), the
//! token is removed the same way, so a revoked requester's token stops
//! working on the loopback listener too.

use std::sync::Mutex;

use async_trait::async_trait;
use batonly_core::types::DeviceId;
use tokio::sync::mpsc;

use super::HermesAdapter;
use super::identity::Coded;
use super::profile::{GatewayEnv, HermesHome, PeerToken};
#[cfg(any(unix, windows))]
use super::supervisor::GatewaySupervisor;
use crate::runtime::{
    AdapterCapabilities, AdapterError, CancelOutcome, FileLimits, Readiness, RuntimeAdapter,
    RuntimeHandle, RuntimeInfo, RuntimeSubmission, RuntimeUpdate, SessionRecovery, TaskPresence,
};

/// How long after a restart the connector asked for an unreachable gateway
/// counts as warming up: the 30 s drain, the start, and slack.
const RESTART_GRACE: std::time::Duration = std::time::Duration::from_secs(120);

/// Status of the Hermes runtime, serialised under `hermes`
/// (`hermes.gateway_managed`, `hermes.gateway_launch`,
/// `hermes.gateway_refusal`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HermesStatus {
    /// Always `true`: the connector runs the gateway (a gateway B runs is
    /// refused, #438). Kept for the app.
    pub gateway_managed: bool,
    /// Who starts the gateway, as `{code, params}` for the app: always
    /// [`GATEWAY_LAUNCH_CONNECTOR`].
    pub gateway_launch: Coded,
    /// Why the connector will not use the gateway serving the home now
    /// (`{code, params}`: [`super::identity::GatewayRefusal::coded`], or
    /// [`crate::daemon::config::HERMES_SELF_RUN_CODE`] for a config that
    /// asks for a gateway B runs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_refusal: Option<Coded>,
}

/// [`HermesStatus::gateway_launch`]: the connector runs the gateway.
pub const GATEWAY_LAUNCH_CONNECTOR: &str = "connector";

impl Default for HermesStatus {
    fn default() -> Self {
        Self {
            gateway_managed: true,
            gateway_launch: Coded::bare(GATEWAY_LAUNCH_CONNECTOR),
            gateway_refusal: None,
        }
    }
}

impl HermesStatus {
    /// The status of a config that asks for a gateway B runs
    /// (`manage_gateway = false`): refused, with the shared agent's `home`.
    #[must_use]
    pub fn self_run_refused(home: Option<&std::path::Path>) -> Self {
        let mut c = Coded::bare(crate::daemon::config::HERMES_SELF_RUN_CODE);
        if let Some(h) = home {
            c.params.insert(
                "home".into(),
                serde_json::Value::from(h.to_string_lossy().into_owned()),
            );
        }
        Self {
            gateway_refusal: Some(c),
            ..Self::default()
        }
    }
}

/// [`HermesAdapter`] plus the gateway's `.env` and, optionally, its
/// supervisor.
pub struct ManagedHermes {
    adapter: HermesAdapter,
    home: HermesHome,
    env: Mutex<GatewayEnv>,
    #[cfg(any(unix, windows))]
    supervisor: Option<GatewaySupervisor>,
    /// Serialises `.env` rewrites.
    write: tokio::sync::Mutex<()>,
    /// When the connector last restarted the gateway itself.
    restarted_at: Mutex<Option<std::time::Instant>>,
}

impl std::fmt::Debug for ManagedHermes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedHermes")
            .field("home", &self.home.root())
            .finish_non_exhaustive()
    }
}

impl ManagedHermes {
    /// `adapter` for the gateway of `home`, whose `.env` holds `env`. With
    /// a supervisor, token changes restart the gateway; without one (B runs
    /// the gateway), they take effect at B's next gateway restart.
    /// With a supervisor, the adapter asks it before readiness sends
    /// anything to the gateway ([`GatewaySupervisor::gate`], #438).
    #[must_use]
    pub fn new(
        adapter: HermesAdapter,
        home: HermesHome,
        env: GatewayEnv,
        #[cfg(any(unix, windows))] supervisor: Option<GatewaySupervisor>,
    ) -> Self {
        #[cfg(any(unix, windows))]
        if let Some(s) = &supervisor {
            adapter.set_gate(s.gate(), s.connection_check());
        }
        Self {
            adapter,
            home,
            env: Mutex::new(env),
            #[cfg(any(unix, windows))]
            supervisor,
            write: tokio::sync::Mutex::new(()),
            restarted_at: Mutex::new(None),
        }
    }

    /// The supervisor's gate, if there is one.
    #[cfg(any(unix, windows))]
    fn gate_now(&self) -> Option<super::identity::GateState> {
        self.supervisor.as_ref().map(|s| s.status().gate)
    }

    /// What the app and status output may show about this runtime.
    #[must_use]
    pub fn status(&self) -> HermesStatus {
        #[cfg(any(unix, windows))]
        let gate = self.gate_now().and_then(|g| g.refusal());
        #[cfg(not(any(unix, windows)))]
        let gate = None;
        HermesStatus {
            gateway_refusal: gate.or_else(|| self.adapter.refusal()),
            ..HermesStatus::default()
        }
    }

    /// The adapter.
    #[must_use]
    pub fn adapter(&self) -> &HermesAdapter {
        &self.adapter
    }

    /// The supervisor, if the connector runs the gateway.
    #[cfg(any(unix, windows))]
    #[must_use]
    pub fn supervisor(&self) -> Option<&GatewaySupervisor> {
        self.supervisor.as_ref()
    }

    /// The peer tokens in `.env` now.
    #[must_use]
    pub fn peer_names(&self) -> Vec<String> {
        self.lock_env()
            .peers
            .iter()
            .map(|p| p.name.clone())
            .collect()
    }

    fn lock_env(&self) -> std::sync::MutexGuard<'_, GatewayEnv> {
        self.env
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Apply `f` to the `.env` and, if it changed something, write it and
    /// restart the gateway.
    /// Callers hold the `write` lock.
    fn change_locked(&self, f: impl FnOnce(&mut GatewayEnv) -> bool) -> Result<(), AdapterError> {
        let next = {
            let mut env = self.lock_env().clone();
            if !f(&mut env) {
                return Ok(());
            }
            env
        };
        self.home
            .write_env(&next)
            .map_err(|e| AdapterError::Protocol(e.to_string()))?;
        *self.lock_env() = next;
        self.restart_gateway();
        Ok(())
    }

    fn restart_gateway(&self) {
        #[cfg(any(unix, windows))]
        if let Some(s) = &self.supervisor {
            *self
                .restarted_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(std::time::Instant::now());
            s.restart();
            return;
        }
        batonly_core::elog!(
            "batonly-connector: Hermes peer tokens changed; restart the gateway of {} to apply them",
            self.home.root().display()
        );
    }
}

#[async_trait]
impl RuntimeAdapter for ManagedHermes {
    fn info(&self) -> RuntimeInfo {
        self.adapter.info()
    }

    fn capabilities(&self) -> AdapterCapabilities {
        self.adapter.capabilities()
    }

    async fn readiness(&self) -> Readiness {
        // A gateway the connector will not use is not one it is restarting.
        #[cfg(any(unix, windows))]
        if let Some(super::identity::GateState::Refused(r)) = self.gate_now() {
            return Readiness::Unavailable(format!("{}: {r}", super::identity::NOT_VERIFIED));
        }
        match self.adapter.readiness().await {
            // A gateway the connector is restarting (new peer tokens) is
            // coming back: tasks wait for it rather than fail
            // `runtime_unavailable`.
            Readiness::Unavailable(_)
                if self
                    .restarted_at
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_some_and(|t| t.elapsed() < RESTART_GRACE) =>
            {
                Readiness::WarmingUp
            }
            r => r,
        }
    }

    fn warm_up_detail(&self) -> Option<String> {
        self.adapter.warm_up_detail()
    }

    fn subscription_check(&self) -> Option<crate::runtime::SubscriptionCheck> {
        let root = self.home.root().to_path_buf();
        Some(Box::new(move || {
            crate::runtime::subscription::detect_hermes(&root)
        }))
    }

    fn session_key(&self, submission: &RuntimeSubmission) -> Option<String> {
        self.adapter.session_key(submission)
    }

    async fn submit(&self, submission: RuntimeSubmission) -> Result<RuntimeHandle, AdapterError> {
        self.adapter.submit(submission).await
    }

    async fn status(&self, handle: &RuntimeHandle) -> Result<RuntimeUpdate, AdapterError> {
        self.adapter.status(handle).await
    }

    async fn subscribe(
        &self,
        handle: &RuntimeHandle,
    ) -> Result<Option<mpsc::Receiver<RuntimeUpdate>>, AdapterError> {
        self.adapter.subscribe(handle).await
    }

    async fn cancel(&self, handle: &RuntimeHandle) -> Result<CancelOutcome, AdapterError> {
        self.adapter.cancel(handle).await
    }

    async fn lookup(&self, handle: &RuntimeHandle) -> Result<TaskPresence, AdapterError> {
        self.adapter.lookup(handle).await
    }

    async fn follow_session(&self, session_key: &str) -> Result<SessionRecovery, AdapterError> {
        self.adapter.follow_session(session_key).await
    }

    async fn follow_task(
        &self,
        session_key: &str,
        handle: Option<&RuntimeHandle>,
    ) -> Result<SessionRecovery, AdapterError> {
        self.adapter.follow_task(session_key, handle).await
    }

    async fn after_unrequested_cancel(
        &self,
        handle: &RuntimeHandle,
    ) -> Result<SessionRecovery, AdapterError> {
        self.adapter.after_unrequested_cancel(handle).await
    }

    async fn drop_peer(&self, peer: &DeviceId) -> Result<(), AdapterError> {
        let _w = self.write.lock().await;
        self.adapter.drop_peer(peer).await?;
        let name = PeerToken::name_for(peer);
        self.change_locked(|env| {
            let before = env.peers.len();
            env.peers.retain(|p| p.name != name);
            env.peers.len() != before
        })
    }

    async fn provision_peer(&self, peer: &DeviceId) -> Result<(), AdapterError> {
        let name = PeerToken::name_for(peer);
        // Under the write lock up to `set_peer`, so two grants at once mint
        // one token and a revocation cannot slip in between.
        let _w = self.write.lock().await;
        let minted = PeerToken::mint(name.clone());
        self.change_locked(|env| {
            if env.peers.iter().any(|p| p.name == name) {
                return false;
            }
            env.peers.push(minted);
            true
        })?;
        let token = self
            .lock_env()
            .peers
            .iter()
            .find(|p| p.name == name)
            .cloned()
            .ok_or_else(|| {
                AdapterError::Protocol("peer token missing after provisioning".into())
            })?;
        self.adapter.set_peer(peer.clone(), token);
        Ok(())
    }

    fn provision_restarts(&self, peer: &DeviceId) -> bool {
        // `provision_peer` changes the `.env` (and restarts the gateway)
        // only when the peer has no token there yet.
        let name = PeerToken::name_for(peer);
        !self.lock_env().peers.iter().any(|p| p.name == name)
    }

    fn file_limits(&self) -> Option<FileLimits> {
        self.adapter.file_limits()
    }

    fn lost_turn_blocks_context(&self) -> bool {
        self.adapter.lost_turn_blocks_context()
    }

    fn one_turn_per_context(&self) -> bool {
        self.adapter.one_turn_per_context()
    }

    async fn context_idle(
        &self,
        session_key: Option<&str>,
        handle: Option<&RuntimeHandle>,
    ) -> Option<bool> {
        self.adapter.context_idle(session_key, handle).await
    }

    async fn stop(&self) {
        self.adapter.stop().await;
        #[cfg(any(unix, windows))]
        if let Some(s) = &self.supervisor {
            s.stop().await;
        }
    }
}

#[cfg(test)]
mod status_tests {
    use super::HermesStatus;
    use crate::runtime::hermes::identity::GatewayRefusal;

    #[test]
    fn the_status_field_names_are_stable() {
        let v = serde_json::json!({"hermes": HermesStatus::default()});
        assert_eq!(
            v.to_string(),
            r#"{"hermes":{"gateway_launch":{"code":"connector","params":{}},"gateway_managed":true}}"#
        );
        // A config asking for a gateway B runs: refused, with a code.
        let h = std::path::Path::new("/d/h");
        let v = serde_json::to_value(HermesStatus::self_run_refused(Some(h))).unwrap();
        assert_eq!(v["gateway_managed"], serde_json::json!(true));
        assert_eq!(
            v["gateway_refusal"],
            serde_json::json!({"code": "hermes_gateway_self_run", "params": {"home": "/d/h"}})
        );
        let st = HermesStatus {
            gateway_refusal: Some(
                GatewayRefusal::NotOurs {
                    home: "/d/h".into(),
                    pid: 9,
                }
                .coded(),
            ),
            ..HermesStatus::default()
        };
        let v = serde_json::to_value(&st).unwrap();
        assert_eq!(
            v["gateway_refusal"],
            serde_json::json!({"code": "hermes_gateway_not_ours", "params": {"home": "/d/h", "pid": 9}})
        );
    }
}
