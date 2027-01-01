//! Kernel facade: owns store, router, scheduler, executor tasks,
//! cancellation tokens, and command surface used by http/cli.
//! Representations are clients of this state, never owners.

use crate::accretion;
use crate::executor;
use crate::model::*;
use crate::process::ProcessManager;
use crate::redact::Redactor;
use crate::store::{resolve_state_home, OwnerStore, ReadOnlyStore, StoreError};
use crate::worktree;
use anyhow::{anyhow, Result};
use router::service::{CancelToken, RouterService};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// Bounded graceful-shutdown budget: abort + await scheduler,
/// executors, and process monitors, kill/reap non-keep-alive
/// children. On expiry shutdown fails and the instance lock is
/// kept (verdict 2) — never released while an executor may
/// still write.
use tools::registry::ToolRegistry;

pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);

pub type RegistryFactory = Arc<dyn Fn(&Path) -> ToolRegistry + Send + Sync>;

pub(crate) struct KernelInner {
    pub store: OwnerStore,
    pub router: RouterService,
    pub config: KernelConfig,
    pub boot_id: String,
    pub processes: ProcessManager,
    pub notify: Arc<Notify>,
    pub cancels: Mutex<HashMap<String, CancelToken>>,
    pub active: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,
    pub registry_factory: RegistryFactory,
    pub last_recovery: Mutex<Value>,
    pub scheduler: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Set the moment shutdown begins: command paths on every
    /// Kernel clone reject, scheduler/executor spawn refuse,
    /// and `start` after shutdown is an error (shutdown is
    /// terminal for this instance).
    pub closed: AtomicBool,
    /// Set only after every task is dead and the instance lock
    /// has been released.
    pub shutdown_complete: AtomicBool,
    /// Serializes explicit shutdown against the Drop finisher
    /// so neither can release the lock under the other.
    pub shutdown_lock: tokio::sync::Mutex<()>,
    /// Commands currently executing on Kernel clones. Shutdown
    /// sets `closed`, then waits for this to drain before
    /// releasing the lock, so a command that started before
    /// shutdown (e.g. worktree cleanup) cannot still be
    /// writing when a successor opens.
    pub inflight_commands: std::sync::atomic::AtomicUsize,
    /// Serializes keyed process kill/input commands so an
    /// idempotency replay check + effect + record cannot
    /// interleave into a duplicate stdin write (M11).
    pub process_command_lock: tokio::sync::Mutex<()>,
    /// Serializes child handoff writes (slice 2 §12.1): the
    /// executor finish path and the scheduler handoff sweep
    /// both call `write_child_handoff`, whose
    /// check-then-create is not atomic in the store. One
    /// kernel instance owns the state home, so an in-process
    /// lock closes the duplicate-artifact/event race; a
    /// crash between artifact create and the `child.handoff`
    /// event is healed by the sweep, which also selects
    /// artifact-without-event children, and
    /// `record_child_handoff` is idempotent per artifact.
    pub handoff_lock: Mutex<()>,
}

/// RAII in-flight command marker; see `inflight_commands`.
pub(crate) struct CommandGuard {
    inner: Arc<KernelInner>,
}

impl Drop for CommandGuard {
    fn drop(&mut self) {
        self.inner.inflight_commands.fetch_sub(1, Ordering::SeqCst);
    }
}

impl KernelInner {
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

pub struct Kernel {
    pub(crate) inner: Arc<KernelInner>,
    /// Live Kernel clones sharing this instance. Dropping the
    /// last one shuts the instance down (B3): closed flag set
    /// synchronously, non-keep-alive children signalled, and a
    /// finisher task aborts+awaits scheduler/executors/monitors
    /// before releasing the single-instance lock. Explicit
    /// `shutdown().await` is the path that reports failure;
    /// Drop can only log it and keep the lock.
    clones: Arc<std::sync::atomic::AtomicUsize>,
}

impl Clone for Kernel {
    fn clone(&self) -> Self {
        self.clones.fetch_add(1, Ordering::SeqCst);
        Self {
            inner: self.inner.clone(),
            clones: self.clones.clone(),
        }
    }
}

impl Drop for Kernel {
    fn drop(&mut self) {
        if self.clones.fetch_sub(1, Ordering::SeqCst) != 1 {
            return;
        }
        if self.inner.shutdown_complete.load(Ordering::SeqCst) {
            return;
        }
        // Close synchronously so no clone (there are none left,
        // but executor/scheduler tasks hold the inner) can issue
        // commands or spawn work from here on, and signal
        // children immediately in case no runtime survives to
        // run the finisher.
        self.inner.closed.store(true, Ordering::SeqCst);
        // Store generation closes at Drop start: external
        // clones taken earlier refuse mutations from here, so
        // none can write into a successor's DB (verdict 3).
        self.inner.store.close_for_shutdown();
        self.inner.notify.notify_waiters();
        self.inner.processes.signal_kill_non_keep_alive();
        // Fast path: nothing was ever started (or everything
        // already finished) — release synchronously so a
        // successor can open immediately after drop.
        let scheduler_done = self
            .inner
            .scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|h| h.is_finished())
            .unwrap_or(true);
        let active_done = self
            .inner
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .all(|h| h.is_finished());
        if scheduler_done && active_done && self.inner.processes.is_idle() {
            self.inner.store.release_instance_lock();
            self.inner.shutdown_complete.store(true, Ordering::SeqCst);
            return;
        }
        let inner = self.inner.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    if let Err(e) = shutdown_inner(&inner, SHUTDOWN_TIMEOUT).await {
                        tracing::error!(
                            "kernel drop shutdown incomplete, instance lock kept: {e:#}"
                        );
                    }
                });
            }
            Err(_) => {
                // No runtime: nothing async can be awaited.
                // Release only if every tracked task already
                // finished and no monitor is live; otherwise
                // keep the lock rather than let a successor
                // recover under a possibly-live executor.
                let scheduler_done = self
                    .inner
                    .scheduler
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .map(|h| h.is_finished())
                    .unwrap_or(true);
                let active_done = self
                    .inner
                    .active
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .values()
                    .all(|h| h.is_finished());
                if scheduler_done && active_done && self.inner.processes.is_idle() {
                    self.inner.store.release_instance_lock();
                    self.inner.shutdown_complete.store(true, Ordering::SeqCst);
                } else {
                    tracing::error!(
                        "kernel dropped without a runtime while tasks may be live; instance lock kept"
                    );
                }
            }
        }
    }
}

/// Abort and await scheduler + executor tasks and process
/// monitors within `timeout`, kill/reap non-keep-alive
/// children, and only then release the instance lock. On
/// timeout the lock is kept, unfinished handles are retained
/// for a retry, and Err names what is still alive.
async fn shutdown_inner(inner: &Arc<KernelInner>, timeout: Duration) -> Result<()> {
    // Closed at shutdown start, before the lock: external
    // store clones and commands refuse from this moment, even
    // while a previous shutdown attempt is still draining.
    inner.closed.store(true, Ordering::SeqCst);
    inner.store.close_for_shutdown();
    inner.notify.notify_waiters();
    let _guard = inner.shutdown_lock.lock().await;
    if inner.shutdown_complete.load(Ordering::SeqCst) {
        return Ok(());
    }
    inner.closed.store(true, Ordering::SeqCst);
    inner.store.close_for_shutdown();
    inner.notify.notify_waiters();
    let deadline = tokio::time::Instant::now() + timeout;
    // Drain in passes (rereview2 verdict 7): a command that
    // started before shutdown can insert a tracked task
    // (cancel-kill) after the first active drain, and a spawn
    // racing the drain can register a monitor after the first
    // process drain. Repeat until a full pass finds no
    // scheduler/executor/monitor work and no in-flight
    // commands, only then release the lock.
    loop {
        let mut handles: Vec<(String, tokio::task::JoinHandle<()>)> = Vec::new();
        if let Some(handle) = inner
            .scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            handles.push(("__scheduler".to_string(), handle));
        }
        {
            let mut active = inner.active.lock().unwrap_or_else(|e| e.into_inner());
            for (key, handle) in active.drain() {
                handles.push((key, handle));
            }
        }
        for (_, handle) in &handles {
            handle.abort();
        }
        // Kill/reap children and abort+await monitors while the
        // aborted executors wind down.
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let process_result = inner.processes.shutdown(remaining).await;
        let mut unfinished: Vec<(String, tokio::task::JoinHandle<()>)> = Vec::new();
        for (key, mut handle) in handles {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if tokio::time::timeout(remaining, &mut handle).await.is_err() {
                unfinished.push((key, handle));
            }
        }
        if !unfinished.is_empty() || process_result.is_err() {
            let names: Vec<String> = unfinished.iter().map(|(k, _)| k.clone()).collect();
            // Retain unfinished handles so a retry shutdown can
            // await the same tasks; the lock stays held meanwhile.
            let mut active = inner.active.lock().unwrap_or_else(|e| e.into_inner());
            for (key, handle) in unfinished {
                if key == "__scheduler" {
                    *inner.scheduler.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
                } else {
                    active.insert(key, handle);
                }
            }
            drop(active);
            let process_detail = match &process_result {
                Ok(()) => String::new(),
                Err(e) => format!("; {e:#}"),
            };
            return Err(anyhow!(
                "kernel shutdown timed out after {:?}: task(s) {} still alive{}; instance lock kept, successor must not open this home yet",
                timeout,
                if names.is_empty() {
                    "none".to_string()
                } else {
                    names.join(", ")
                },
                process_detail
            ));
        }
        // Drain commands that started before shutdown began.
        while inner.inflight_commands.load(Ordering::SeqCst) > 0 {
            if tokio::time::Instant::now() >= deadline {
                return Err(anyhow!(
                    "kernel shutdown timed out after {:?}: {} command(s) still in flight; instance lock kept",
                    timeout,
                    inner.inflight_commands.load(Ordering::SeqCst)
                ));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Second-drain check: work inserted during the pass
        // above (tracked task, monitor, live child) sends us
        // around again instead of leaking past the lock.
        let scheduler_pending = inner
            .scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        let active_pending = !inner
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty();
        if !scheduler_pending && !active_pending && inner.processes.is_idle() {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(anyhow!(
                "kernel shutdown timed out after {:?}: late-registered task(s) still draining; instance lock kept",
                timeout
            ));
        }
    }
    inner.store.release_instance_lock();
    inner.shutdown_complete.store(true, Ordering::SeqCst);
    Ok(())
}

pub struct KernelBuilder {
    home: Option<PathBuf>,
    router: RouterService,
    config: KernelConfig,
    known_secrets: Vec<String>,
    registry_factory: Option<RegistryFactory>,
}

impl KernelBuilder {
    pub fn new(router: RouterService) -> Self {
        Self {
            home: None,
            router,
            config: KernelConfig::default(),
            known_secrets: Vec::new(),
            registry_factory: None,
        }
    }
    pub fn home(mut self, home: PathBuf) -> Self {
        self.home = Some(home);
        self
    }
    pub fn config(mut self, config: KernelConfig) -> Self {
        self.config = config;
        self
    }
    pub fn known_secrets(mut self, secrets: Vec<String>) -> Self {
        self.known_secrets = secrets;
        self
    }
    pub fn registry_factory(mut self, factory: RegistryFactory) -> Self {
        self.registry_factory = Some(factory);
        self
    }
    pub fn build(mut self) -> Result<Kernel> {
        // Invalid caps/lease fail startup named, before any
        // lock or DB is touched.
        self.config.validate().map_err(|e| anyhow!(e))?;
        let home = self.home.clone().unwrap_or_else(resolve_state_home);
        // Seed the protected registry from resolved runtime
        // paths (review B3: unconfigured meant unprotected).
        // Explicit [accretion] live_* config wins; main adds
        // config/ledger paths it resolves.
        let current_exe = std::env::current_exe().ok();
        self.config
            .accretion
            .seed_defaults(Some(&home), None, current_exe.as_deref(), None);
        // OwnerStore::open takes the exclusive instance lock
        // before migrating (B3); a second kernel on the same
        // home fails here naming the holder, and boot recovery
        // below only ever runs under the lock. The daemon
        // config (child caps) installs on the store before
        // recovery so spawn transactions enforce it.
        let store = OwnerStore::open_with_config(
            &home,
            Redactor::new(self.known_secrets),
            self.config.clone(),
        )?;
        let boot_id = new_id("boot");
        let recovery = store.recover(&boot_id)?;
        // From here the store is kernel-internal: internal
        // writes run through the shutdown drain and stop at
        // the seal; Kernel::owner_store() downgrades to an
        // external clone that closes at shutdown start
        // (verdict 3).
        let store = store.internal_clone();
        let processes = ProcessManager::new(
            store.clone(),
            boot_id.clone(),
            self.config.artifact_cap_bytes,
        );
        let registry_factory = self.registry_factory.unwrap_or_else(|| {
            Arc::new(|_workspace: &Path| ToolRegistry::new(tools::gate::PermissionPolicy::Ask))
        });
        Ok(Kernel {
            inner: Arc::new(KernelInner {
                store,
                router: self.router,
                config: self.config,
                boot_id,
                processes,
                notify: Arc::new(Notify::new()),
                cancels: Mutex::new(HashMap::new()),
                active: Mutex::new(HashMap::new()),
                registry_factory,
                last_recovery: Mutex::new(recovery),
                scheduler: Mutex::new(None),
                closed: AtomicBool::new(false),
                shutdown_complete: AtomicBool::new(false),
                shutdown_lock: tokio::sync::Mutex::new(()),
                inflight_commands: std::sync::atomic::AtomicUsize::new(0),
                process_command_lock: tokio::sync::Mutex::new(()),
                handoff_lock: Mutex::new(()),
            }),
            clones: Arc::new(std::sync::atomic::AtomicUsize::new(1)),
        })
    }
}

/// Canonical remote identity for self-detection (review
/// medium: `…/casuconsulto/./343-harness`, `//343-harness`,
/// `343-harness/.git` spellings evaded normalization).
/// Dot segments fold, duplicate slashes collapse, trailing
/// `.git`/`/.git` strip, host/path lowercase.
pub fn canonical_remote_identity(url: &str) -> String {
    let normalized = accretion::normalize_remote_url(url);
    let mut parts: Vec<&str> = Vec::new();
    for segment in normalized.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut identity = parts.join("/");
    if let Some(stripped) = identity.strip_suffix("/.git") {
        identity = stripped.to_string();
    }
    if let Some(stripped) = identity.strip_suffix(".git") {
        identity = stripped.to_string();
    }
    identity.trim_end_matches('/').to_string()
}

/// All remote urls of a repo, every remote (not just origin),
/// resolved through git so `url.<base>.insteadOf` rewriting
/// applies. Removed-origin / non-origin-remote evasion
/// (review medium) fails against this.
fn repo_remote_urls(repo_path: &Path) -> Vec<String> {
    let mut urls = Vec::new();
    let remotes = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .arg("remote")
        .output();
    if let Ok(output) = remotes {
        if output.status.success() {
            for remote in String::from_utf8_lossy(&output.stdout).lines() {
                let remote = remote.trim();
                if remote.is_empty() {
                    continue;
                }
                if let Ok(out) = std::process::Command::new("git")
                    .arg("-C")
                    .arg(repo_path)
                    .args(["remote", "get-url", "--all", remote])
                    .output()
                {
                    if out.status.success() {
                        for url in String::from_utf8_lossy(&out.stdout).lines() {
                            let url = url.trim();
                            if !url.is_empty() {
                                urls.push(url.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    if urls.is_empty() {
        if let Some(url) = accretion::repo_remote_url(repo_path) {
            urls.push(url);
        }
    }
    urls
}

/// Self identity: any remote canonicalizing to the registered
/// harness remote, the registered repo key, or the repo path
/// canonicalizing to the live checkout path.
pub(crate) fn repo_is_self(
    repo_path: Option<&str>,
    repo_key: Option<&str>,
    cfg: &crate::model::AccretionConfig,
) -> bool {
    if let (Some(key), Some(registered)) = (repo_key, cfg.harness_repo_key.as_deref()) {
        if !key.is_empty() && key == registered {
            return true;
        }
    }
    if let (Some(repo), Some(live)) = (repo_path, cfg.live_checkout_path.as_deref()) {
        if crate::model::canonicalize_path(Path::new(repo))
            == crate::model::canonicalize_path(Path::new(live))
        {
            return true;
        }
    }
    if let (Some(repo), Some(registered)) = (repo_path, cfg.harness_repo_remote.as_deref()) {
        let want = canonical_remote_identity(registered);
        if repo_remote_urls(Path::new(repo))
            .iter()
            .any(|url| canonical_remote_identity(url) == want)
        {
            return true;
        }
    }
    false
}

impl Kernel {
    pub fn builder(router: RouterService) -> KernelBuilder {
        KernelBuilder::new(router)
    }

    /// Owner store clone (slice 2 §13 store type split):
    /// full mutation authority while the generation is open;
    /// mutations refuse from shutdown/Drop start (shared
    /// closed flag, rechecked under the conn lock), so a
    /// clone taken earlier can never write into a successor
    /// kernel's DB or re-acquire the flock. This is the
    /// daemon owner's surface — the http layer reads through
    /// it and mutations go through the Kernel command
    /// surface. Child agents and any in-process consumer that
    /// only reads must use `read_only_store()`; never hand a
    /// child this clone. (The former `Kernel::store()` name
    /// is removed: authority is visible at the call site.)
    pub fn owner_store(&self) -> OwnerStore {
        self.inner.store.external_clone()
    }

    /// Explicit read-only store view (children-safe api):
    /// queries/redaction only, by type — `ReadOnlyStore`
    /// names no mutator, clones stay read-only, and there is
    /// no upgrade path. This is the only store surface child
    /// agents get.
    pub fn read_only_store(&self) -> ReadOnlyStore {
        self.inner.store.read_only_view()
    }

    pub fn boot_id(&self) -> &str {
        &self.inner.boot_id
    }

    /// Seeded protected-path registry (canonical roots) for
    /// wiring the legacy gate / api surfaces.
    pub fn protected_paths(&self) -> Vec<PathBuf> {
        self.inner.config.accretion.protected_path_list()
    }

    /// Promotion/prod surfaces require a valid operator
    /// token; loopback alone never suffices (review B1).
    /// The api layer must refuse these routes tokenless
    /// whether or not a token is configured.
    pub fn promotion_surface_requires_token(method: &str, path: &str) -> bool {
        crate::model::promotion_surface_requires_token(method, path)
    }

    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    fn ensure_open(&self) -> std::result::Result<CommandGuard, StoreError> {
        // Increment before checking closed: shutdown sets
        // closed then waits for the count to drain, so a
        // command either registers before closed (shutdown
        // waits for it) or sees closed and refuses.
        self.inner.inflight_commands.fetch_add(1, Ordering::SeqCst);
        if self.inner.is_closed() {
            self.inner.inflight_commands.fetch_sub(1, Ordering::SeqCst);
            return Err(StoreError::Conflict(
                "kernel is shut down; commands on a shut-down kernel are refused".to_string(),
            ));
        }
        Ok(CommandGuard {
            inner: self.inner.clone(),
        })
    }

    fn ensure_open_anyhow(&self) -> Result<CommandGuard> {
        self.ensure_open().map_err(|e| anyhow!("{e}"))
    }

    /// Start the scheduler. Errors are returned, never logged
    /// and swallowed: start after shutdown (terminal) or a
    /// failed instance-lock re-acquire must not serve.
    pub fn start(&self) -> Result<()> {
        // Scheduler lock held across closed-check, lock
        // acquire, and spawn: shutdown sets closed then takes
        // this lock to drain, so a start racing shutdown either
        // spawns before the drain (and is drained) or sees
        // closed and refuses — it can never re-acquire the
        // flock after shutdown released it (verdict 3).
        let mut guard = self
            .inner
            .scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.is_some() && !self.inner.is_closed() {
            return Ok(());
        }
        if self.inner.is_closed() {
            return Err(anyhow!(
                "kernel already shut down; start after shutdown is refused (shutdown is terminal for this instance)"
            ));
        }
        self.inner.store.acquire_instance_lock()?;
        if self.inner.is_closed() {
            return Err(anyhow!("kernel shut down during start; refusing to serve"));
        }
        if guard.is_some() {
            return Ok(());
        }
        let inner = self.inner.clone();
        *guard = Some(tokio::spawn(async move {
            executor::scheduler_loop(inner).await;
        }));
        Ok(())
    }

    /// Graceful shutdown (verdict 2): set the closed flag so
    /// every clone's commands refuse, abort AND await the
    /// scheduler, executor, and process-monitor futures within
    /// a bounded timeout, kill/reap non-keep-alive children,
    /// and only then release the single-instance lock. On
    /// timeout this returns Err and keeps the lock — a
    /// successor must not open/recover this home while an
    /// executor blocked in sync work may still write. Shutdown
    /// is terminal; retrying shutdown after a timeout awaits
    /// the same retained tasks.
    pub async fn shutdown(&self) -> Result<()> {
        self.shutdown_with_timeout(SHUTDOWN_TIMEOUT).await
    }

    pub async fn shutdown_with_timeout(&self, timeout: Duration) -> Result<()> {
        shutdown_inner(&self.inner, timeout).await
    }

    /// Read-only store open for `--direct` inspection (B3): no
    /// instance lock, no directory/DB creation, no migrations.
    /// Safe to run while a daemon kernel holds the home; writes
    /// through it fail at the sqlite layer.
    pub fn open_read_only_store(home: &Path) -> Result<ReadOnlyStore> {
        ReadOnlyStore::open_read_only(home, Redactor::new(Vec::new()))
    }

    fn wake(&self) {
        self.inner.notify.notify_waiters();
    }

    pub fn create_task(
        &self,
        req: &CreateTaskRequest,
        idempotency_key: Option<&str>,
    ) -> std::result::Result<crate::store::CreatedTask, StoreError> {
        let _command = self.ensure_open()?;
        // Idempotency replay before workspace validation (M11):
        // a retry after the repo moved returns the original
        // task, not a validation error.
        if let Some(key) = idempotency_key {
            if let Some(replayed) = self.inner.store.create_task_replay(req, key)? {
                return Ok(replayed);
            }
        }
        // Validate workspace target up front so preparation failures
        // are clear at creation, not discovered mid-run.
        let mut repo_key = None;
        let mut base_commit = None;
        match req.workspace_mode {
            WorkspaceMode::Worktree => {
                let repo = req.repo_path.as_deref().ok_or_else(|| {
                    StoreError::Conflict("worktree mode requires repo_path".into())
                })?;
                let repo_path = Path::new(repo);
                if worktree::is_git_work_tree(repo_path) {
                    repo_key = worktree::repo_key_for(repo_path).ok();
                    base_commit = Some(
                        worktree::resolve_base_commit(repo_path, req.base_ref.as_deref())
                            .map_err(|e| StoreError::Conflict(format!("{e:#}")))?,
                    );
                } else if !req
                    .grants
                    .iter()
                    .any(|g| g.capability.as_deref() == Some("shared_workspace_write"))
                {
                    return Err(StoreError::Conflict(format!(
                        "repo_path {repo} is not a git work tree; worktree mode requires git or an explicit shared_workspace_write grant"
                    )));
                }
            }
            WorkspaceMode::ReadOnlyShared | WorkspaceMode::ExistingCheckout => {
                let repo = req
                    .repo_path
                    .as_deref()
                    .ok_or_else(|| StoreError::Conflict("repo_path is required".into()))?;
                if !Path::new(repo).is_dir() {
                    return Err(StoreError::Conflict(format!(
                        "repo_path {repo} is not a directory"
                    )));
                }
                if worktree::is_git_work_tree(Path::new(repo)) {
                    repo_key = worktree::repo_key_for(Path::new(repo)).ok();
                    base_commit =
                        worktree::resolve_base_commit(Path::new(repo), req.base_ref.as_deref())
                            .ok();
                }
            }
        }
        // Slice 4 §5.1: self-modification is derived by the
        // kernel from repo identity (canonical remote or
        // registered repo key), never asserted by the client.
        // Existing-checkout/read-only modes refuse for
        // self-tasks: worktree only, the live deployment is a
        // protected path. (Brief spec/defect reference check
        // is accretion::check_brief_reference; carding at
        // creation is the api layer's surface.)
        let accretion_cfg = &self.inner.config.accretion;
        let is_self = repo_is_self(req.repo_path.as_deref(), repo_key.as_deref(), accretion_cfg);
        accretion::check_self_task_mode(is_self, req.workspace_mode)
            .map_err(StoreError::Conflict)?;
        // Derived both ways: self stamps self_modification;
        // a client-asserted self_modification on a foreign
        // repo is stripped (review medium), never preserved.
        let mut owned_req;
        let req = if is_self && req.source_kind != "self_modification" {
            owned_req = req.clone();
            owned_req.source_kind = "self_modification".to_string();
            &owned_req
        } else if !is_self && req.source_kind == "self_modification" {
            owned_req = req.clone();
            owned_req.source_kind = "http".to_string();
            &owned_req
        } else {
            req
        };
        let created = self.inner.store.create_task(
            req,
            idempotency_key,
            repo_key.as_deref(),
            base_commit.as_deref(),
        )?;
        self.wake();
        Ok(created)
    }

    pub fn cancel_run(&self, run_id: &str) -> std::result::Result<RunRow, StoreError> {
        self.cancel_run_with_key(run_id, None)
    }

    pub fn cancel_run_with_key(
        &self,
        run_id: &str,
        idempotency_key: Option<&str>,
    ) -> std::result::Result<RunRow, StoreError> {
        Ok(self.cancel_run_with_key_seq(run_id, idempotency_key)?.0)
    }

    pub fn cancel_run_with_key_seq(
        &self,
        run_id: &str,
        idempotency_key: Option<&str>,
    ) -> std::result::Result<(RunRow, Option<i64>), StoreError> {
        let _command = self.ensure_open()?;
        // Slice 2 §9.4: cancelling a run whose task has
        // descendants cascades down the whole subtree
        // (approvals voided, parked/queued direct-cancelled,
        // active executors flagged). Single-task runs keep
        // the slice-1 path exactly.
        if let Ok(Some(target_run)) = self.inner.store.get_run(run_id) {
            let has_descendants = self
                .inner
                .store
                .tree_tasks(&target_run.task_id)
                .map(|tasks| tasks.len() > 1)
                .unwrap_or(false);
            if has_descendants {
                let cascade = self.inner.store.cancel_task_tree(
                    &target_run.task_id,
                    "human",
                    "operator_cancel",
                    idempotency_key,
                )?;
                for cancelled_run_id in &cascade.cancelled_run_ids {
                    if let Some(token) = self
                        .inner
                        .cancels
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(cancelled_run_id)
                    {
                        token.cancel();
                    }
                }
                let inner = self.inner.clone();
                let run_ids = cascade.cancelled_run_ids.clone();
                let handle = tokio::spawn(async move {
                    crate::executor::cancel_cleanup(&inner, &run_ids).await;
                });
                {
                    let mut active = self.inner.active.lock().unwrap_or_else(|e| e.into_inner());
                    active.insert(
                        format!("cancel-cascade:{run_id}:{}", new_id("task")),
                        handle,
                    );
                }
                self.wake();
                let run = self
                    .inner
                    .store
                    .get_run(run_id)?
                    .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
                return Ok((run, cascade.event_seq));
            }
        }
        let (run, seq) =
            self.inner
                .store
                .request_cancel_with_key_seq(run_id, "human", idempotency_key)?;
        if let Some(token) = self
            .inner
            .cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(run_id)
        {
            token.cancel();
        }
        let processes = self.inner.processes.clone();
        let rid = run_id.to_string();
        // Tracked in `active` so shutdown aborts+awaits it
        // instead of letting it signal/write past the lock.
        let handle = tokio::spawn(async move {
            processes.kill_run_processes(&rid).await;
        });
        {
            // Insert-under-lock with the closed check inside:
            // shutdown drains `active` under the same lock and
            // re-drains after in-flight commands, so this task
            // is always tracked before the lock releases.
            let mut active = self.inner.active.lock().unwrap_or_else(|e| e.into_inner());
            active.insert(format!("cancel-kill:{run_id}:{}", new_id("task")), handle);
        }
        self.wake();
        Ok((run, seq))
    }

    pub fn resume_run(
        &self,
        run_id: &str,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
    ) -> std::result::Result<(RunRow, bool), StoreError> {
        self.resume_run_with_options(run_id, idempotency_key, fresh_worktree, false)
    }

    /// Resume with the B4 guard; `force` additionally allows
    /// succeeded_verified / failed_verification sources. Live
    /// sources reject regardless of force.
    pub fn resume_run_with_options(
        &self,
        run_id: &str,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> std::result::Result<(RunRow, bool), StoreError> {
        let (run, replayed, _seq) =
            self.resume_run_with_options_seq(run_id, idempotency_key, fresh_worktree, force)?;
        Ok((run, replayed))
    }

    pub fn resume_run_with_options_seq(
        &self,
        run_id: &str,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> std::result::Result<(RunRow, bool, Option<i64>), StoreError> {
        let _command = self.ensure_open()?;
        let result = self.inner.store.queue_resume_run_with_options_seq(
            run_id,
            idempotency_key,
            fresh_worktree,
            force,
        )?;
        self.wake();
        Ok(result)
    }

    /// Queue a new run for a task (POST /api/tasks/{id}/runs):
    /// same guard as resume, and `from_run_id` must belong to
    /// the task.
    pub fn queue_run_for_task(
        &self,
        task_id: &str,
        from_run_id: Option<&str>,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> std::result::Result<(RunRow, bool), StoreError> {
        let (run, replayed, _seq) = self.queue_run_for_task_seq(
            task_id,
            from_run_id,
            idempotency_key,
            fresh_worktree,
            force,
        )?;
        Ok((run, replayed))
    }

    pub fn queue_run_for_task_seq(
        &self,
        task_id: &str,
        from_run_id: Option<&str>,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> std::result::Result<(RunRow, bool, Option<i64>), StoreError> {
        let _command = self.ensure_open()?;
        let result = self.inner.store.queue_run_for_task_seq(
            task_id,
            from_run_id,
            idempotency_key,
            fresh_worktree,
            force,
        )?;
        self.wake();
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decide_approval(
        &self,
        approval_id: &str,
        approve: bool,
        decided_by: &str,
        note: Option<&str>,
        grant_scope: Option<GrantScope>,
        grant_for: &str,
        grant_expires_at_ms: Option<i64>,
    ) -> std::result::Result<ApprovalRow, StoreError> {
        self.decide_approval_with_key(
            approval_id,
            approve,
            decided_by,
            note,
            grant_scope,
            grant_for,
            grant_expires_at_ms,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decide_approval_with_key(
        &self,
        approval_id: &str,
        approve: bool,
        decided_by: &str,
        note: Option<&str>,
        grant_scope: Option<GrantScope>,
        grant_for: &str,
        grant_expires_at_ms: Option<i64>,
        idempotency_key: Option<&str>,
    ) -> std::result::Result<ApprovalRow, StoreError> {
        Ok(self
            .decide_approval_with_key_seq(
                approval_id,
                approve,
                decided_by,
                note,
                grant_scope,
                grant_for,
                grant_expires_at_ms,
                idempotency_key,
            )?
            .0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decide_approval_with_key_seq(
        &self,
        approval_id: &str,
        approve: bool,
        decided_by: &str,
        note: Option<&str>,
        grant_scope: Option<GrantScope>,
        grant_for: &str,
        grant_expires_at_ms: Option<i64>,
        idempotency_key: Option<&str>,
    ) -> std::result::Result<(ApprovalRow, Option<i64>), StoreError> {
        let _command = self.ensure_open()?;
        // Default scope: the requested scope when approving without
        // an explicit narrower one. A corrupt requested scope is
        // an error, not a silent empty grant.
        let scope = match (approve, grant_scope) {
            (true, None) => match self.inner.store.get_approval(approval_id)? {
                Some(approval) => Some(
                    serde_json::from_str(&approval.requested_scope_json).map_err(|e| {
                        StoreError::Other(anyhow!(
                            "approval {approval_id} requested_scope_json is corrupt: {e}"
                        ))
                    })?,
                ),
                None => None,
            },
            (_, scope) => scope,
        };
        let result = self.inner.store.decide_approval_with_key_seq(
            approval_id,
            approve,
            decided_by,
            note,
            scope,
            grant_for,
            grant_expires_at_ms,
            idempotency_key,
        )?;
        self.wake();
        Ok(result)
    }

    /// Revoke a grant by id (event appended by the store).
    /// Returns false when the grant does not exist or was
    /// already revoked.
    pub fn revoke_grant(&self, grant_id: &str) -> std::result::Result<bool, StoreError> {
        Ok(self.revoke_grant_seq(grant_id)?.0)
    }

    pub fn revoke_grant_seq(
        &self,
        grant_id: &str,
    ) -> std::result::Result<(bool, Option<i64>), StoreError> {
        let _command = self.ensure_open()?;
        let result = self.inner.store.revoke_grant_seq(grant_id)?;
        if result.0 {
            self.wake();
        }
        Ok(result)
    }

    /// Explicit human waive of a failed required process
    /// (verdict 8): unblocks `succeeded_*` for the task.
    /// There is deliberately no agent tool surface for this;
    /// the store also refuses agent/model actors. Idempotent
    /// replay returns the original record (`replayed: true`).
    pub fn waive_required_process(
        &self,
        task_id: &str,
        process_id: &str,
        actor: &str,
        reason: Option<&str>,
    ) -> std::result::Result<RequiredProcessWaive, StoreError> {
        let _command = self.ensure_open()?;
        let result = self
            .inner
            .store
            .waive_required_process(task_id, process_id, actor, reason)?;
        self.wake();
        Ok(result)
    }

    /// Explicit recorded checkout grant (`harness ui --yes`,
    /// cli grant-at-create): mint or reuse the expiring
    /// task/run-NULL checkout grant for this path+capability.
    pub fn ensure_checkout_grant(
        &self,
        scope: &GrantScope,
        source: &str,
        expires_at_ms: Option<i64>,
    ) -> std::result::Result<(GrantRow, bool), StoreError> {
        let _command = self.ensure_open()?;
        let result = self
            .inner
            .store
            .ensure_checkout_grant(scope, source, expires_at_ms)?;
        self.wake();
        Ok(result)
    }

    /// Operator integration marking for a child diff
    /// (slice 2 §11.1): an event + status only, never moves
    /// code. Actor is derived from the calling surface by
    /// the api layer, never client-asserted. Re-marking the
    /// same status replays without a second event.
    pub fn mark_integration(
        &self,
        child_task_id: &str,
        status: IntegrationStatus,
        actor: &str,
        note: Option<&str>,
        accept_unverified: bool,
    ) -> std::result::Result<IntegrationMark, StoreError> {
        let _command = self.ensure_open()?;
        let result = self.inner.store.mark_integration(
            child_task_id,
            status,
            actor,
            note,
            accept_unverified,
        )?;
        if !result.replayed {
            self.wake();
        }
        Ok(result)
    }

    pub fn message_run(&self, run_id: &str, message: &str) -> std::result::Result<i64, StoreError> {
        self.message_run_with_key(run_id, message, None)
    }

    pub fn message_run_with_key(
        &self,
        run_id: &str,
        message: &str,
        idempotency_key: Option<&str>,
    ) -> std::result::Result<i64, StoreError> {
        let _command = self.ensure_open()?;
        let seq = self
            .inner
            .store
            .message_run(run_id, message, "human", idempotency_key)?;
        self.wake();
        Ok(seq)
    }

    pub async fn process_input(&self, process_id: &str, data: &str) -> Result<()> {
        self.process_input_with_key(process_id, data, None)
            .await
            .map(|_| ())
    }

    /// Process stdin with an idempotency key (M11, spec §5.5):
    /// a retry with the same key + same data replays the
    /// original result instead of writing stdin twice; the
    /// same key with different data conflicts. Returns the
    /// seq of this command's own `process.input` event.
    pub async fn process_input_with_key(
        &self,
        process_id: &str,
        data: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Value> {
        let _command = self.ensure_open_anyhow()?;
        let _serialized = self.inner.process_command_lock.lock().await;
        let request_hash = OwnerStore::command_request_hash(&[
            "process_input",
            process_id,
            &crate::sha256::sha256_hex(data.as_bytes()),
        ]);
        if let Some(key) = idempotency_key {
            if let Some(mut resp) = self.inner.store.command_replay(key, &request_hash)? {
                if let Some(obj) = resp.as_object_mut() {
                    obj.insert("replayed".to_string(), json!(true));
                }
                return Ok(resp);
            }
        }
        self.inner.processes.write_stdin(process_id, data).await?;
        let row = self.inner.store.get_process(process_id)?;
        let seq = self.inner.store.append_event(
            row.as_ref()
                .map(|r| {
                    self.inner
                        .store
                        .get_run(&r.run_id)
                        .ok()
                        .flatten()
                        .map(|run| run.task_id)
                })
                .flatten()
                .as_deref(),
            row.as_ref().map(|r| r.run_id.as_str()),
            "process.input",
            "human",
            json!({"process_id": process_id, "bytes": data.len()}),
        )?;
        let response =
            json!({"ok": true, "process_id": process_id, "event_seq": seq, "replayed": false});
        if let Some(key) = idempotency_key {
            self.inner.store.command_record(
                key,
                "process_input",
                Some(process_id),
                &request_hash,
                response.clone(),
            )?;
        }
        Ok(response)
    }

    pub async fn process_kill(&self, process_id: &str) -> Result<Value> {
        self.process_kill_with_key(process_id, None).await
    }

    /// Process kill with an idempotency key (M11): replay
    /// returns the original kill result; the command appends
    /// its own `process.kill_requested` event and names its
    /// seq. Kill itself is also naturally replay-safe for
    /// exited processes.
    pub async fn process_kill_with_key(
        &self,
        process_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Value> {
        let _command = self.ensure_open_anyhow()?;
        let _serialized = self.inner.process_command_lock.lock().await;
        let request_hash = OwnerStore::command_request_hash(&["process_kill", process_id]);
        if let Some(key) = idempotency_key {
            if let Some(mut resp) = self.inner.store.command_replay(key, &request_hash)? {
                if let Some(obj) = resp.as_object_mut() {
                    obj.insert("replayed".to_string(), json!(true));
                }
                return Ok(resp);
            }
        }
        let mut value = self.inner.processes.kill(process_id).await?;
        let row = self.inner.store.get_process(process_id)?;
        let task_id = row.as_ref().and_then(|r| {
            self.inner
                .store
                .get_run(&r.run_id)
                .ok()
                .flatten()
                .map(|run| run.task_id)
        });
        let seq = self.inner.store.append_event(
            task_id.as_deref(),
            row.as_ref().map(|r| r.run_id.as_str()),
            "process.kill_requested",
            "human",
            json!({"process_id": process_id, "status": value.get("status").cloned().unwrap_or(Value::Null)}),
        )?;
        if let Some(obj) = value.as_object_mut() {
            obj.insert("event_seq".to_string(), json!(seq));
            obj.insert("ok".to_string(), json!(true));
            obj.insert("replayed".to_string(), json!(false));
        }
        if let Some(key) = idempotency_key {
            self.inner.store.command_record(
                key,
                "process_kill",
                Some(process_id),
                &request_hash,
                value.clone(),
            )?;
        }
        Ok(value)
    }

    pub fn process_poll(&self, process_id: &str) -> Result<Value> {
        self.inner.processes.poll(process_id)
    }

    /// Explicit human cleanup: clean worktrees only, branch kept
    /// unless delete_branch is set (spec §7.6).
    pub fn cleanup_run_worktree(
        &self,
        run_id: &str,
        delete_branch: bool,
    ) -> std::result::Result<Value, StoreError> {
        let _command = self.ensure_open()?;
        let run = self
            .inner
            .store
            .get_run(run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
        let task = self
            .inner
            .store
            .get_task(&run.task_id)?
            .ok_or_else(|| StoreError::NotFound(run.task_id.clone()))?;
        let worktree_path = run
            .worktree_path
            .clone()
            .ok_or_else(|| StoreError::Conflict("run has no worktree".into()))?;
        let repo_path = task
            .repo_path
            .clone()
            .ok_or_else(|| StoreError::Conflict("task has no repo_path".into()))?;
        worktree::cleanup_worktree(Path::new(&repo_path), Path::new(&worktree_path))
            .map_err(|e| StoreError::Conflict(format!("{e:#}")))?;
        let mut branch_deleted = false;
        if delete_branch {
            if let Some(branch) = &run.branch_name {
                worktree::delete_branch(Path::new(&repo_path), branch)
                    .map_err(|e| StoreError::Conflict(format!("{e:#}")))?;
                branch_deleted = true;
            }
        }
        let seq = self.inner.store.append_event(
            Some(&run.task_id),
            Some(run_id),
            "run.workspace_cleaned",
            "human",
            json!({"worktree_path": worktree_path, "branch_deleted": branch_deleted}),
        )?;
        Ok(json!({"ok": true, "branch_deleted": branch_deleted, "event_seq": seq}))
    }

    pub fn health(&self) -> Value {
        let counts = self.inner.store.health_counts().unwrap_or(json!({}));
        let heartbeats = self.inner.store.worker_heartbeats().unwrap_or_default();
        json!({
            "ok": !self.inner.is_closed(),
            "closed": self.inner.is_closed(),
            "boot_id": self.inner.boot_id,
            "kernel": counts,
            "scheduler": {
                "max_concurrent_runs": self.inner.config.max_concurrent_runs,
                "max_concurrent_writing_runs_per_repo": self.inner.config.max_concurrent_writing_runs_per_repo,
                "max_child_depth": self.inner.config.max_child_depth,
                "max_fanout_per_run": self.inner.config.max_fanout_per_run,
                "max_children_per_task": self.inner.config.max_children_per_task,
                "max_tree_tasks": self.inner.config.max_tree_tasks,
                "max_concurrent_runs_per_tree": self.inner.config.max_concurrent_runs_per_tree,
                "workers": heartbeats,
            },
            "router": {
                "entries": self.inner.router.provider_readiness().iter().map(|(name, ready)| json!({"name": name, "configured": ready})).collect::<Vec<_>>(),
                "active_inferences": self.inner.router.active_inferences(),
            },
            "last_recovery": self.inner.last_recovery.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            "version": env!("CARGO_PKG_VERSION"),
        })
    }

    pub fn recover_dry_run(&self) -> Value {
        // Report what a boot recovery would reconcile, without
        // mutating state.
        let store = &self.inner.store;
        json!({
            "boot_id": self.inner.boot_id,
            "counts": store.health_counts().unwrap_or(json!({})),
            "waiting_approval_runs": store.waiting_approval_runs().map(|r| r.len()).unwrap_or(0),
            "note": "dry run: no state changed; recovery runs at kernel open",
        })
    }

    pub fn ensure_started(&self) -> Result<()> {
        self.start()
    }

    pub fn _unused(&self) -> Result<()> {
        Err(anyhow!("unused"))
    }
}

#[cfg(test)]
mod self_identity_tests {
    use super::canonical_remote_identity;

    #[test]
    fn remote_spellings_canonicalize_to_self() {
        // Review medium probes.
        let want = "github.com/casuconsulto/343-harness";
        for url in [
            "https://github.com/casuconsulto/343-harness",
            "git@github.com:casuconsulto/343-harness.git",
            "https://github.com/casuconsulto/./343-harness",
            "https://github.com//casuconsulto//343-harness",
            "https://github.com/casuconsulto/343-harness/.git",
            "ssh://git@github.com:22/CasuConsulto/343-Harness.git/",
            "https://github.com/other/../casuconsulto/343-harness",
        ] {
            assert_eq!(canonical_remote_identity(url), want, "{url}");
        }
        assert_ne!(
            canonical_remote_identity("https://github.com/someone/343-harness"),
            want
        );
    }
}
