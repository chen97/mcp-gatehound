//! MCP Gatehound — the gateway that runs on the laptop.
//!
//! It authenticates inbound MCP requests arriving from the public internet through a
//! Cloudflare Tunnel, applies per-identity tool policy, routes each call to a declared action
//! (an upstream REST/MCP server, or a local command), and logs everything. The Tauri shell in
//! `gatehound-app` and the binary in `gatehound-headless` are both thin wrappers around this
//! crate: the core owns all state.

pub mod actions;
pub mod approval;
pub mod auth;
pub mod bundle;
pub mod config;
pub mod connect;
pub mod events;
pub mod mcp;
pub mod pack;
pub mod policy;
pub mod protocol;
pub mod publish;
pub mod redact;
pub mod scripts;
pub mod store;
pub mod tokens;
pub mod upstreams;

use crate::actions::ActionEngine;
use crate::approval::{ApprovalQueue, Resolution};
use crate::auth::Authenticator;
use crate::config::{Config, Decision};
use crate::events::{EventBus, GatewayEvent, GatewayStatus};
use crate::policy::Policy;
use crate::store::{IdentityRule, NewRequestLog, PendingRow, RequestLog, Store};
use anyhow::{Context, Result};
use axum::Router;
use chrono::{DateTime, Utc};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// How often upstream health is re-checked for the tray colour.
const HEALTH_INTERVAL: Duration = Duration::from_secs(30);
/// How often old log bodies are pruned.
const PRUNE_INTERVAL: Duration = Duration::from_secs(6 * 3600);

/// Where the database lives when config does not say. The Tauri shell passes its
/// own `app_data_dir()` instead.
pub fn default_db_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("mcp-gatehound").join("gatehound.db")
}

/// Everything the gateway owns. Shells hold an `Arc<Gateway>` and nothing else.
/// Fixtures shared by this crate's own tests and its integration tests.
///
/// Only the exec paths need this, and only because they spawn something real. Everything here
/// resolves to the same behaviour on Unix and Windows, which is what lets one suite cover both.
#[doc(hidden)]
pub mod testing {
    /// The helper program, by absolute path.
    ///
    /// `CARGO_BIN_EXE_*` is set for integration tests and not for unit tests, so resolve it from
    /// the running test binary instead. Cargo puts a built example in `target/<profile>/examples/`
    /// and the test binary somewhere below `target/<profile>/`: in `deps/` up to Rust 1.99, in
    /// `build/<package>/<hash>/out/` from 1.100. So look for `examples/` in each folder above the
    /// test binary, nearest first, rather than counting levels.
    pub fn helper() -> String {
        let exe = std::env::current_exe().expect("the running test binary has a path");
        let name = format!("testproc{}", std::env::consts::EXE_SUFFIX);
        exe.ancestors()
            .skip(1)
            .map(|dir| dir.join("examples").join(&name))
            .find(|p| p.is_file())
            .unwrap_or_else(|| {
                panic!(
                    "no examples/{name} in any folder above {} — `cargo test` builds it; a bare \
                     `cargo test --lib` does not",
                    exe.display()
                )
            })
            .display()
            .to_string()
    }

    /// Arguments for the helper, as owned strings.
    pub fn args(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_string()).collect()
    }
}

pub struct Gateway {
    pub cfg: Arc<Config>,
    pub store: Arc<Store>,
    pub auth: Arc<Authenticator>,
    pub policy: Arc<Policy>,
    pub approvals: Arc<ApprovalQueue>,
    pub engine: Arc<ActionEngine>,
    pub events: EventBus,
    pub started_at: DateTime<Utc>,
    status: Mutex<GatewayStatus>,
    /// Upstreams that did not answer their last health probe, by name.
    ///
    /// Kept per-upstream rather than folded into `status`, because they answer different
    /// questions. The gateway's status is whether *this* is up; an upstream not answering is a
    /// fact about that upstream, and a shell that only had the rolled-up version had to show a
    /// red light on the gateway to say a service somewhere behind it was down.
    unhealthy: Mutex<Vec<String>>,
}

impl Gateway {
    /// Build the gateway. `db_path` overrides `config.db_path`, which the Tauri shell uses to
    /// put the database in the platform's application-data directory.
    pub fn build(cfg: Config, db_path: Option<PathBuf>) -> Result<Arc<Self>> {
        cfg.validate()?;

        let path = db_path
            .or_else(|| cfg.db_path.as_ref().map(PathBuf::from))
            .unwrap_or_else(default_db_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let store = Arc::new(Store::open(&path.to_string_lossy())?);

        // A held approval cannot survive a restart: its caller is long gone.
        store.clear_pending()?;

        // Seed config-declared identities without overwriting anything decided in the GUI.
        for seed in &cfg.identities {
            store.seed_decision(&seed.identity, &seed.tool, seed.decision)?;
        }

        let cfg = Arc::new(cfg);
        let events = EventBus::new();
        let auth = Arc::new(Authenticator::new(&cfg.auth)?.with_tokens(store.clone()));
        let policy = Arc::new(Policy::new(store.clone()));
        let approvals = Arc::new(ApprovalQueue::new(
            store.clone(),
            events.clone(),
            cfg.approval_timeout_secs,
        ));
        let engine = Arc::new(ActionEngine::build(cfg.clone(), store.clone())?);

        if !auth.access_required() {
            tracing::warn!(
                "Cloudflare Access is not configured: the bearer token is the only factor. \
                 Set CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD before exposing this through a tunnel."
            );
        }

        Ok(Arc::new(Self {
            cfg,
            store,
            auth,
            policy,
            approvals,
            engine,
            events,
            started_at: Utc::now(),
            status: Mutex::new(GatewayStatus::Paused),
            unhealthy: Mutex::new(Vec::new()),
        }))
    }

    pub fn router(self: &Arc<Self>) -> Router {
        mcp::router(self.clone())
    }

    /// Bind the configured listen address. Loopback only — public exposure belongs
    /// to cloudflared, not to this listener.
    pub async fn bind(&self) -> Result<tokio::net::TcpListener> {
        let addr: SocketAddr =
            self.cfg.listen_addr.parse().with_context(|| {
                format!("listen_addr '{}' is not an address", self.cfg.listen_addr)
            })?;
        if !addr.ip().is_loopback() {
            tracing::error!(
                %addr,
                "refusing to bind a non-loopback address; publish the gateway with cloudflared instead"
            );
            anyhow::bail!("listen_addr must be a loopback address, got {addr}");
        }
        tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding {addr}"))
    }

    /// Bind and serve until `cancel` fires.
    pub async fn serve(self: Arc<Self>, cancel: CancellationToken) -> Result<()> {
        let listener = self.bind().await?;
        self.serve_on(listener, cancel).await
    }

    /// Serve on an already-bound listener until `cancel` fires, then drain in-flight calls,
    /// release held approvals and checkpoint the WAL.
    pub async fn serve_on(
        self: Arc<Self>,
        listener: tokio::net::TcpListener,
        cancel: CancellationToken,
    ) -> Result<()> {
        let addr = listener.local_addr()?;
        self.set_status(GatewayStatus::Listening, None);
        tracing::info!(
            %addr,
            auth = self.auth.label(),
            tools = self.cfg.tools.len(),
            upstreams = ?self.engine.upstreams().names(),
            "MCP Gatehound listening on POST /mcp"
        );

        let health = self.clone().spawn_health_monitor(cancel.clone());
        let prune = self.clone().spawn_pruner(cancel.clone());

        let shutdown = {
            let cancel = cancel.clone();
            async move { cancel.cancelled().await }
        };
        let result = axum::serve(listener, self.router())
            .with_graceful_shutdown(shutdown)
            .await;

        // Queued approvals get a clear error rather than hanging until the process dies.
        self.approvals.cancel_all();
        self.set_status(GatewayStatus::Paused, Some("stopped".into()));
        health.abort();
        prune.abort();
        if let Err(e) = self.store.checkpoint() {
            tracing::warn!(error = %e, "WAL checkpoint failed");
        }
        tracing::info!("gateway stopped");
        result.map_err(Into::into)
    }

    fn spawn_health_monitor(
        self: Arc<Self>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let down = self.engine.upstreams().unhealthy().await;
                *self.unhealthy.lock().unwrap() = down.clone();
                if down.is_empty() {
                    self.set_status(GatewayStatus::Listening, None);
                } else {
                    self.set_status(
                        GatewayStatus::Degraded,
                        Some(format!("not answering: {}", down.join(", "))),
                    );
                }
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(HEALTH_INTERVAL) => {}
                }
            }
        })
    }

    fn spawn_pruner(self: Arc<Self>, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.store.prune(self.cfg.log_retention_days) {
                    Ok(n) if n > 0 => tracing::info!(rows = n, "pruned old log entries"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "log pruning failed"),
                }
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(PRUNE_INTERVAL) => {}
                }
            }
        })
    }

    /// Write a log row and push it to any attached shell. Logging must never fail a request,
    /// so a failure is reported and swallowed; the row's id comes back when there is one.
    pub fn log(&self, entry: NewRequestLog) -> Option<i64> {
        match self.store.log_request(entry) {
            Ok(id) => {
                if let Ok(Some(row)) = self.store.get_request(id) {
                    self.events.emit(GatewayEvent::RequestLogged(Box::new(row)));
                }
                Some(id)
            }
            Err(e) => {
                tracing::error!(error = %e, "could not write the audit log");
                None
            }
        }
    }

    /// Fire a tool from the window, as the owner — the Debug tab, and "Run again" on a logged
    /// call, which is the same thing pre-filled.
    ///
    /// There is no listener on this path and no new one: the window reaches it over the shell's
    /// own IPC, and from there it takes exactly the path a client's call takes through
    /// [`mcp::run_call`] — policy, the approval queue, rate limits, idempotency and the action's
    /// own guards. A tool not marked `read_only` waits in Approvals every time; see `run_call`.
    ///
    /// `replay_of` names the logged request this was fired again from. It must exist: a link to
    /// nothing would be an audit trail that points nowhere.
    pub async fn fire(
        self: &Arc<Self>,
        tool: &str,
        args: serde_json::Value,
        replay_of: Option<i64>,
    ) -> Result<mcp::CallOutcome> {
        if !args.is_object() {
            anyhow::bail!("arguments must be a JSON object, like {{\"path\": \"Notes/a.md\"}}");
        }
        if let Some(id) = replay_of {
            if self.store.get_request(id)?.is_none() {
                anyhow::bail!("request #{id} is not in the log any more");
            }
        }
        let owner = self.cfg.auth.bearer_identity.clone();
        Ok(mcp::run_call(
            self,
            &owner,
            None,
            tool,
            args,
            mcp::Origin::Debug { replay_of },
        )
        .await)
    }

    // ---- the API a shell drives ------------------------------------------

    pub fn status(&self) -> GatewayStatus {
        *self.status.lock().unwrap()
    }

    /// Upstreams that did not answer their last probe.
    pub fn unhealthy(&self) -> Vec<String> {
        self.unhealthy.lock().unwrap().clone()
    }

    fn set_status(&self, status: GatewayStatus, detail: Option<String>) {
        let mut current = self.status.lock().unwrap();
        if *current == status {
            return;
        }
        *current = status;
        drop(current);
        self.events
            .emit(GatewayEvent::StatusChanged { status, detail });
    }

    pub fn pending(&self) -> Result<Vec<PendingRow>> {
        self.approvals.list()
    }

    pub fn resolve_approval(&self, id: &str, resolution: Resolution) -> Result<()> {
        self.approvals.resolve(id, resolution)
    }

    pub fn recent_requests(&self, limit: i64) -> Result<Vec<RequestLog>> {
        self.store.recent_requests(limit.clamp(1, 1000))
    }

    /// The same log with the operator's own actions left out — what the clients did.
    pub fn recent_calls(&self, limit: i64) -> Result<Vec<RequestLog>> {
        self.store.recent_calls(limit.clamp(1, 1000))
    }

    pub fn identities(&self) -> Result<Vec<IdentityRule>> {
        self.store.list_identities()
    }

    pub fn set_identity(&self, identity: &str, tool: &str, decision: Decision) -> Result<()> {
        self.store.set_decision(identity, tool, decision)
    }

    pub fn forget_identity(&self, identity: &str, tool: &str) -> Result<usize> {
        self.store.forget_decision(identity, tool)
    }

    /// The tool catalog with each tool's action, for the "Upstreams & actions" screen.
    pub fn catalog(&self) -> Vec<serde_json::Value> {
        let base_dir = self.cfg.script_dir();
        self.cfg
            .tools
            .iter()
            .map(|t| {
                // Exactly what will be spawned, caller values left as <name>. A tool that runs
                // a local command should say which one on the screen that lists it, rather
                // than only in the configuration file — "exec" on its own tells an operator
                // nothing about what they are about to allow.
                let command = match &t.action {
                    crate::config::Action::Exec(spec) => {
                        Some(crate::actions::exec::preview_argv(spec, &t.arguments).join(" "))
                    }
                    crate::config::Action::Script(spec) => self
                        .cfg
                        .script(&spec.script)
                        .and_then(|def| spec.lower(def, &base_dir).ok())
                        .map(|lowered| {
                            crate::actions::exec::preview_argv(&lowered, &t.arguments).join(" ")
                        }),
                    crate::config::Action::Proxy { .. } => None,
                };
                serde_json::json!({
                    "name": t.name,
                    "description": t.description,
                    "action": t.action.kind(),
                    "upstream": t.action.upstream(),
                    // Which script backs it, so the screen can file a tool under the file it
                    // runs rather than under a catch-all "local" group that says nothing about
                    // where it goes.
                    "script": t.action.script(),
                    "command": command,
                    "rate_limit": t.rate_limit,
                    "idempotent": t.idempotent,
                    // What the Debug tab needs to fire it: the arguments it takes, and whether
                    // a fire runs at once or waits in Approvals.
                    "schema": t.schema(),
                    "read_only": t.read_only,
                })
            })
            .collect()
    }
}
