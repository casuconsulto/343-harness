//! Kernel facade: owns store, router, scheduler, executor tasks,
//! cancellation tokens, and command surface used by http/cli.
//! Representations are clients of this state, never owners.

use crate::executor;
use crate::model::*;
use crate::process::ProcessManager;
use crate::redact::Redactor;
use crate::store::{resolve_state_home, KernelStore, StoreError};
use crate::worktree;
use anyhow::{anyhow, Result};
use router::service::{CancelToken, RouterService};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use tools::registry::ToolRegistry;

pub type RegistryFactory = Arc<dyn Fn(&Path) -> ToolRegistry + Send + Sync>;

pub struct KernelInner {
    pub store: KernelStore,
    pub router: RouterService,
    pub config: KernelConfig,
    pub boot_id: String,
    pub processes: ProcessManager,
    pub notify: Arc<Notify>,
    pub cancels: Mutex<HashMap<String, CancelToken>>,
    pub active: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,
    pub registry_factory: RegistryFactory,
    pub last_recovery: Mutex<Value>,
}

#[derive(Clone)]
pub struct Kernel {
    pub inner: Arc<KernelInner>,
    scheduler: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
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
    pub fn build(self) -> Result<Kernel> {
        let home = self.home.unwrap_or_else(resolve_state_home);
        let store = KernelStore::open(&home, Redactor::new(self.known_secrets))?;
        let boot_id = new_id("boot");
        let recovery = store.recover(&boot_id)?;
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
            }),
            scheduler: Arc::new(Mutex::new(None)),
        })
    }
}

impl Kernel {
    pub fn builder(router: RouterService) -> KernelBuilder {
        KernelBuilder::new(router)
    }

    pub fn store(&self) -> &KernelStore {
        &self.inner.store
    }

    pub fn boot_id(&self) -> &str {
        &self.inner.boot_id
    }

    pub fn start(&self) {
        let mut guard = self.scheduler.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return;
        }
        let inner = self.inner.clone();
        *guard = Some(tokio::spawn(async move {
            executor::scheduler_loop(inner).await;
        }));
    }

    /// Stop scheduler and executor tasks without touching durable
    /// state. Used on shutdown and by restart tests: the next boot's
    /// recovery reconciles whatever was active.
    pub fn shutdown(&self) {
        if let Some(handle) = self
            .scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            handle.abort();
        }
        let mut active = self.inner.active.lock().unwrap_or_else(|e| e.into_inner());
        for (_, handle) in active.drain() {
            handle.abort();
        }
    }

    fn wake(&self) {
        self.inner.notify.notify_waiters();
    }

    pub fn create_task(
        &self,
        req: &CreateTaskRequest,
        idempotency_key: Option<&str>,
    ) -> std::result::Result<crate::store::CreatedTask, StoreError> {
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
        let run = self.inner.store.request_cancel(run_id, "human")?;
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
        tokio::spawn(async move {
            processes.kill_run_processes(&rid).await;
        });
        self.wake();
        Ok(run)
    }

    pub fn resume_run(
        &self,
        run_id: &str,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
    ) -> std::result::Result<(RunRow, bool), StoreError> {
        let result = self
            .inner
            .store
            .queue_resume_run(run_id, idempotency_key, fresh_worktree)?;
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
        // Default scope: the requested scope when approving without
        // an explicit narrower one.
        let scope = match (approve, grant_scope) {
            (true, None) => self
                .inner
                .store
                .get_approval(approval_id)?
                .and_then(|a| serde_json::from_str(&a.requested_scope_json).ok()),
            (_, scope) => scope,
        };
        let approval = self.inner.store.decide_approval(
            approval_id,
            approve,
            decided_by,
            note,
            scope,
            grant_for,
            grant_expires_at_ms,
        )?;
        self.wake();
        Ok(approval)
    }

    pub fn message_run(&self, run_id: &str, message: &str) -> std::result::Result<i64, StoreError> {
        let run = self
            .inner
            .store
            .get_run(run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
        if run_is_terminal(&run.status) {
            return Err(StoreError::InvalidTransition(format!(
                "run {run_id} is {} (terminal); resume it instead of messaging",
                run.status
            )));
        }
        let seq = self.inner.store.append_event(
            Some(&run.task_id),
            Some(run_id),
            "message.user",
            "human",
            json!({"content": message, "queued": true}),
        )?;
        self.wake();
        Ok(seq)
    }

    pub async fn process_input(&self, process_id: &str, data: &str) -> Result<()> {
        self.inner.processes.write_stdin(process_id, data).await
    }

    pub async fn process_kill(&self, process_id: &str) -> Result<Value> {
        self.inner.processes.kill(process_id).await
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
        self.inner.store.append_event(
            Some(&run.task_id),
            Some(run_id),
            "run.workspace_cleaned",
            "human",
            json!({"worktree_path": worktree_path, "branch_deleted": branch_deleted}),
        )?;
        Ok(json!({"ok": true, "branch_deleted": branch_deleted}))
    }

    pub fn health(&self) -> Value {
        let counts = self.inner.store.health_counts().unwrap_or(json!({}));
        let heartbeats = self.inner.store.worker_heartbeats().unwrap_or_default();
        json!({
            "ok": true,
            "boot_id": self.inner.boot_id,
            "kernel": counts,
            "scheduler": {
                "max_concurrent_runs": self.inner.config.max_concurrent_runs,
                "max_concurrent_writing_runs_per_repo": self.inner.config.max_concurrent_writing_runs_per_repo,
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
        self.start();
        Ok(())
    }

    pub fn _unused(&self) -> Result<()> {
        Err(anyhow!("unused"))
    }
}
