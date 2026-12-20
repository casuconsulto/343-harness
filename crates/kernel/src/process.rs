//! Managed process runtime (spec §7.9): argv-first execution plus
//! shell compatibility through one manager. Stdout/stderr drain
//! concurrently, environments are allowlisted, timeout/cancel
//! kills the process tree, and previous-boot pids are never
//! killed on unproven identity.
//!
//! Output accounting (H15): each stream keeps a bounded head+tail
//! window in memory and counts true total bytes. Artifacts carry
//! head + explicit omission marker + tail when the stream exceeds
//! the cap; metadata/events/model text report true totals and a
//! truncated flag, never the capped length as the total.
//!
//! Grandchildren (H16): the monitor does not finalize on child
//! exit alone. It waits for drain EOF with a bounded grace, then
//! kills the process group if anything remains, and snapshots
//! only after the drains settle, so late grandchild output lands
//! in the artifact and the row is not `exited` while group
//! members live. Residual: a grandchild that calls `setsid`
//! leaves the process group and can still escape both the drain
//! wait (if it also closes the pipes) and the group kill; closing
//! that needs cgroup/Job-object containment, out of slice scope.

use crate::model::now_ms;
use crate::store::KernelStore;
use anyhow::{anyhow, Result};
use router::service::CancelToken;
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::Notify;

const ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "TERM",
    "SystemRoot",
    "windir",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "ProgramFiles",
    "ProgramData",
    "COMSPEC",
    "PATHEXT",
    "SHELL",
    "USER",
    "LOGNAME",
    "TZ",
];

/// Model-supplied env overrides that hijack the loader, shell, or
/// PATH resolution are refused outright (review low: env override
/// could set LD_PRELOAD/PATH past the allowlist).
const ENV_OVERRIDE_DENY: &[&str] = &[
    "PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "SystemRoot",
    "windir",
    "COMSPEC",
    "PATHEXT",
    "SHELL",
    "HOME",
    "USERPROFILE",
];

pub fn env_override_denied(key: &str) -> bool {
    ENV_OVERRIDE_DENY
        .iter()
        .any(|d| d.eq_ignore_ascii_case(key))
        || key.to_ascii_uppercase().starts_with("LD_")
        || key.to_ascii_uppercase().starts_with("DYLD_")
}

#[derive(Debug, Clone)]
pub struct SpawnSpec {
    pub argv: Option<Vec<String>>,
    pub shell_command: Option<String>,
    pub shell_selection: String,
    pub cwd: PathBuf,
    pub env: HashMap<String, String>,
    pub stdin_data: Option<String>,
    pub background: bool,
    pub purpose: String,
    pub required_for_completion: bool,
    pub keep_alive_after_run: bool,
    pub tool_call_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProcessOutcome {
    pub process_id: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_artifact_id: Option<String>,
    pub stderr_artifact_id: Option<String>,
    pub truncated: bool,
    pub stdout_total_bytes: u64,
    pub stderr_total_bytes: u64,
    pub killed: bool,
    pub timed_out: bool,
    pub cancelled: bool,
}

/// Bounded head+tail window over one stream with true totals.
#[derive(Debug)]
pub struct OutputBuffer {
    head: Vec<u8>,
    tail: Vec<u8>,
    head_cap: usize,
    tail_cap: usize,
    total: u64,
}

impl OutputBuffer {
    pub fn new(cap: usize) -> Self {
        let head_cap = cap / 2;
        Self {
            head: Vec::new(),
            tail: Vec::new(),
            head_cap,
            tail_cap: cap - head_cap,
            total: 0,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) {
        self.total += chunk.len() as u64;
        if self.head.len() < self.head_cap {
            let take = (self.head_cap - self.head.len()).min(chunk.len());
            self.head.extend_from_slice(&chunk[..take]);
        }
        if self.tail_cap > 0 {
            if chunk.len() >= self.tail_cap {
                self.tail.clear();
                self.tail
                    .extend_from_slice(&chunk[chunk.len() - self.tail_cap..]);
            } else {
                self.tail.extend_from_slice(chunk);
                if self.tail.len() > self.tail_cap {
                    let excess = self.tail.len() - self.tail_cap;
                    self.tail.drain(..excess);
                }
            }
        }
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn truncated(&self) -> bool {
        self.total > (self.head_cap + self.tail_cap) as u64
    }

    pub fn omitted_bytes(&self) -> u64 {
        self.total
            .saturating_sub((self.head.len() + self.tail.len()) as u64)
    }

    /// Latest bytes (poll tail is the tail window, not near-cap
    /// head bytes).
    pub fn tail_string(&self, cap: usize) -> String {
        let start = self.tail.len().saturating_sub(cap);
        // When the whole stream fits the head, tail may be shorter
        // than the stream; prefer the fuller reconstruction.
        if !self.truncated() && (self.total as usize) <= cap {
            return String::from_utf8_lossy(&self.snapshot()).to_string();
        }
        String::from_utf8_lossy(&self.tail[start..]).to_string()
    }

    /// Artifact/model snapshot: exact bytes when the stream fits
    /// the cap; head + omission marker + tail when it does not.
    pub fn snapshot(&self) -> Vec<u8> {
        if !self.truncated() {
            // head holds the first head_cap bytes; tail holds the
            // last tail.len() bytes and may overlap the head.
            let tail_start = self.total as usize - self.tail.len();
            if tail_start >= self.head.len() {
                let mut out = self.head.clone();
                out.extend_from_slice(&self.tail);
                return out;
            }
            let skip = self.head.len() - tail_start;
            let mut out = self.head.clone();
            out.extend_from_slice(&self.tail[skip.min(self.tail.len())..]);
            return out;
        }
        let mut out = self.head.clone();
        out.extend_from_slice(
            format!(
                "\n[output truncated: {} of {} bytes omitted; head and tail preserved]\n",
                self.omitted_bytes(),
                self.total
            )
            .as_bytes(),
        );
        out.extend_from_slice(&self.tail);
        out
    }
}

struct LiveProcess {
    /// 0 until the child is spawned; the live entry is registered
    /// before spawn so a cancel/kill racing the spawn window finds
    /// it and the kill is honored as soon as the pid lands (H9/M18).
    pid: AtomicU32,
    stdin: Arc<tokio::sync::Mutex<Option<ChildStdin>>>,
    stdout_buf: Arc<Mutex<OutputBuffer>>,
    stderr_buf: Arc<Mutex<OutputBuffer>>,
    exit: Arc<Mutex<Option<Option<i32>>>>,
    done: Arc<Notify>,
    killed: Arc<AtomicBool>,
    /// Set by the monitor when it snapshots output for
    /// finalization: drain tasks suppress `process.output`
    /// events from here on, so a pipe-holding grandchild
    /// cannot append events after the row is `exited` (H15).
    /// A mutex, not an atomic (rereview3 verdict 8): the
    /// drain's check+append and the monitor's finalize-set
    /// must be atomic against each other, or a drain blocked
    /// on the store conn mutex appends `process.output`
    /// after the monitor commits `process.exited`.
    finalized: Arc<Mutex<bool>>,
    keep_alive_after_run: bool,
}

impl LiveProcess {
    fn exited(&self) -> bool {
        self.exit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }
}

#[derive(Clone)]
pub struct ProcessManager {
    store: KernelStore,
    boot_id: String,
    output_cap: usize,
    live: Arc<Mutex<HashMap<String, Arc<LiveProcess>>>>,
    /// Monitor (and stdin-writer) task handles, tracked so
    /// kernel shutdown can abort AND await them before
    /// releasing the instance lock: an untracked monitor could
    /// finalize into a successor kernel's DB (verdict 2).
    monitors: Arc<Mutex<HashMap<String, tokio::task::JoinHandle<()>>>>,
    /// Set when shutdown begins; spawn refuses afterwards so a
    /// dying executor cannot create a child shutdown missed.
    shutting_down: Arc<AtomicBool>,
    /// Serializes spawn registration against shutdown drain
    /// (rereview2 verdict 7): spawn holds it from the
    /// shutting-down check until live entry + drain/monitor
    /// handles are tracked; shutdown sets the flag, then takes
    /// the gate before draining, so no spawn can insert a live
    /// child or monitor after the drain passed it.
    spawn_gate: Arc<tokio::sync::Mutex<()>>,
}

impl ProcessManager {
    pub fn new(store: KernelStore, boot_id: String, output_cap: usize) -> Self {
        Self {
            store,
            boot_id,
            output_cap,
            live: Arc::new(Mutex::new(HashMap::new())),
            monitors: Arc::new(Mutex::new(HashMap::new())),
            shutting_down: Arc::new(AtomicBool::new(false)),
            spawn_gate: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Synchronously signal every non-keep-alive child (Drop
    /// path, where no await is possible). Sets the killed flag
    /// so monitors finalize as killed; reaping is the async
    /// shutdown finisher's job.
    pub fn signal_kill_non_keep_alive(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        for process in live.values() {
            if !process.keep_alive_after_run && !process.exited() {
                process.killed.store(true, Ordering::SeqCst);
                let pid = process.pid.load(Ordering::SeqCst);
                if pid > 0 {
                    kill_tree(pid, false);
                }
            }
        }
    }

    /// No live children and every monitor/stdin task finished:
    /// shutdown has nothing to await.
    pub fn is_idle(&self) -> bool {
        self.live_count() == 0
            && self
                .monitors
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .all(|h| h.is_finished())
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    fn track_task(&self, key: String, handle: tokio::task::JoinHandle<()>) {
        let mut monitors = self.monitors.lock().unwrap_or_else(|e| e.into_inner());
        monitors.retain(|_, h| !h.is_finished());
        monitors.insert(key, handle);
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// Number of live-registry entries (test/observability hook;
    /// finalized processes evict, M17).
    pub fn live_count(&self) -> usize {
        self.live.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn resolve_command(&self, spec: &SpawnSpec) -> Result<(String, Vec<String>, Option<String>)> {
        if let Some(argv) = &spec.argv {
            if argv.is_empty() {
                return Err(anyhow!("argv must not be empty"));
            }
            return Ok((argv[0].clone(), argv[1..].to_vec(), None));
        }
        let command = spec
            .shell_command
            .clone()
            .ok_or_else(|| anyhow!("either argv or shell command is required"))?;
        let (bin, mut args) =
            tools::builtin::shell::resolve_shell(&spec.shell_selection).map_err(|e| anyhow!(e))?;
        args.push(command);
        Ok((bin, args, Some(spec.shell_selection.clone())))
    }

    /// Spawn and register a managed process. Returns process id.
    pub async fn spawn(&self, task_id: &str, run_id: &str, spec: SpawnSpec) -> Result<String> {
        // Hold the spawn gate for the whole registration:
        // shutdown sets `shutting_down` then waits on this
        // gate before draining, so a spawn either registers
        // fully before the drain or sees the flag and refuses.
        let _spawn_gate = self.spawn_gate.lock().await;
        if self.is_shutting_down() {
            return Err(anyhow!(
                "kernel is shutting down; refusing to spawn a process shutdown would miss"
            ));
        }
        for key in spec.env.keys() {
            if env_override_denied(key) {
                return Err(anyhow!(
                    "env override '{}' is denied (loader/PATH hijack keys cannot be set by tool args)",
                    key
                ));
            }
        }
        let (bin, args, shell_kind) = self.resolve_command(&spec)?;
        let row = self.store.create_process(
            run_id,
            task_id,
            spec.tool_call_id.as_deref(),
            &spec.purpose,
            spec.argv.as_deref(),
            shell_kind.as_deref(),
            spec.shell_command.as_deref(),
            &spec.cwd.display().to_string(),
            &self.boot_id,
            spec.required_for_completion,
            spec.keep_alive_after_run,
        )?;
        // Register the live entry before spawning: a cancel landing
        // in the spawn window finds the entry, sets `killed`, and
        // the kill is applied the moment the pid exists instead of
        // leaking an unregistered child (H9/M18).
        let live = Arc::new(LiveProcess {
            pid: AtomicU32::new(0),
            stdin: Arc::new(tokio::sync::Mutex::new(None)),
            stdout_buf: Arc::new(Mutex::new(OutputBuffer::new(self.output_cap))),
            stderr_buf: Arc::new(Mutex::new(OutputBuffer::new(self.output_cap))),
            exit: Arc::new(Mutex::new(None)),
            done: Arc::new(Notify::new()),
            killed: Arc::new(AtomicBool::new(false)),
            finalized: Arc::new(Mutex::new(false)),
            keep_alive_after_run: spec.keep_alive_after_run,
        });
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(row.id.clone(), live.clone());

        let mut cmd = Command::new(&bin);
        cmd.args(&args)
            .current_dir(&spec.cwd)
            .env_clear()
            .stdin(if spec.background || spec.stdin_data.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(false);
        for key in ENV_ALLOWLIST {
            if let Ok(value) = std::env::var(key) {
                cmd.env(key, value);
            }
        }
        for (key, value) in &spec.env {
            cmd.env(key, value);
        }
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                self.evict(&row.id);
                let _ = self.store.update_process(
                    &row.id,
                    task_id,
                    run_id,
                    "failed",
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some("process.exited"),
                    json!({"process_id": row.id, "error": format!("spawn failed: {e}")}),
                );
                return Err(anyhow!(
                    "spawn {} failed: {}",
                    self.store.redactor().redact(&bin),
                    e
                ));
            }
        };
        let pid = child.id().unwrap_or(0);
        live.pid.store(pid, Ordering::SeqCst);
        *live.stdin.lock().await = child.stdin.take();
        if let Some(data) = &spec.stdin_data {
            let stdin_clone = live.stdin.clone();
            let data = data.clone();
            let stdin_handle = tokio::spawn(async move {
                let mut guard = stdin_clone.lock().await;
                if let Some(handle) = guard.as_mut() {
                    let _ = handle.write_all(data.as_bytes()).await;
                    let _ = handle.shutdown().await;
                }
                *guard = None;
            });
            self.track_task(format!("{}:stdin", row.id), stdin_handle);
        }
        // Record pid/fingerprint durably; a failed update is
        // propagated, not swallowed — an unrecorded live child is
        // an orphan the store cannot account for (M18).
        let fingerprint = process_fingerprint(pid, &self.boot_id);
        if let Err(e) = self.store.update_process(
            &row.id,
            task_id,
            run_id,
            "running",
            Some(pid as i64),
            Some(&fingerprint),
            None,
            None,
            None,
            Some("process.spawned"),
            json!({
                "process_id": row.id,
                "pid": pid,
                "purpose": spec.purpose,
                "argv": spec.argv,
                "shell_kind": shell_kind,
                "command": spec.shell_command,
                "cwd": spec.cwd.display().to_string(),
                "background": spec.background,
                "required_for_completion": spec.required_for_completion,
                "keep_alive_after_run": spec.keep_alive_after_run,
            }),
        ) {
            kill_tree(pid, true);
            let _ = child.wait().await;
            self.evict(&row.id);
            let _ = self.store.update_process(
                &row.id,
                task_id,
                run_id,
                "failed",
                Some(pid as i64),
                Some(&fingerprint),
                None,
                None,
                None,
                Some("process.exited"),
                json!({"process_id": row.id, "error": format!("spawn record failed: {e}")}),
            );
            return Err(anyhow!(
                "recording spawned process {} failed: {}",
                row.id,
                e
            ));
        }
        // Concurrent drains: output size cannot deadlock the
        // child. Handles are tracked in the manager registry
        // (shutdown aborts+awaits them; aborting the monitor
        // alone would detach a drain that writes output
        // events); the monitor polls done flags for EOF.
        let mut drains: Vec<Arc<AtomicBool>> = Vec::new();
        if let Some(mut out) = child.stdout.take() {
            let buf = live.stdout_buf.clone();
            let finalized = live.finalized.clone();
            let store = self.store.clone();
            let (tid, rid, pid_id) = (task_id.to_string(), run_id.to_string(), row.id.clone());
            let done = Arc::new(AtomicBool::new(false));
            let done_flag = done.clone();
            let handle = tokio::spawn(async move {
                drain_stream(
                    &mut out, buf, &store, &tid, &rid, &pid_id, "stdout", &finalized,
                )
                .await;
                done_flag.store(true, Ordering::SeqCst);
            });
            self.track_task(format!("{}:stdout", row.id), handle);
            drains.push(done);
        }
        if let Some(mut err) = child.stderr.take() {
            let buf = live.stderr_buf.clone();
            let finalized = live.finalized.clone();
            let store = self.store.clone();
            let (tid, rid, pid_id) = (task_id.to_string(), run_id.to_string(), row.id.clone());
            let done = Arc::new(AtomicBool::new(false));
            let done_flag = done.clone();
            let handle = tokio::spawn(async move {
                drain_stream(
                    &mut err, buf, &store, &tid, &rid, &pid_id, "stderr", &finalized,
                )
                .await;
                done_flag.store(true, Ordering::SeqCst);
            });
            self.track_task(format!("{}:stderr", row.id), handle);
            drains.push(done);
        }
        // A kill that raced the spawn window applies now.
        if live.killed.load(Ordering::SeqCst) {
            kill_tree(pid, false);
        }
        // Monitor: finalize row + artifacts on exit + group death.
        {
            let manager = self.clone();
            let live = live.clone();
            let (tid, rid, process_id) = (task_id.to_string(), run_id.to_string(), row.id.clone());
            let monitor_handle = tokio::spawn(async move {
                manager
                    .monitor(child, drains, live, tid, rid, process_id)
                    .await;
            });
            self.track_task(row.id.clone(), monitor_handle);
        }
        Ok(row.id)
    }

    fn evict(&self, process_id: &str) {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(process_id);
    }

    async fn monitor(
        &self,
        mut child: Child,
        drains: Vec<Arc<AtomicBool>>,
        live: Arc<LiveProcess>,
        task_id: String,
        run_id: String,
        process_id: String,
    ) {
        let status = child.wait().await;
        let exit_code = status.ok().and_then(|s| s.code());
        let pid = live.pid.load(Ordering::SeqCst);
        // H16: child exit is not process-group death. Give drains
        // a bounded grace to reach EOF (final-burst flush), then
        // kill the group if grandchildren remain, and only then
        // snapshot. Keep-alive processes are exempt from the group
        // kill: their daemon children are the point of the grant.
        let grace_deadline = Instant::now() + Duration::from_millis(750);
        while drains.iter().any(|d| !d.load(Ordering::SeqCst)) && Instant::now() < grace_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let drains_open = drains.iter().any(|d| !d.load(Ordering::SeqCst));
        if !live.keep_alive_after_run && pid > 0 && (drains_open || group_alive(pid)) {
            kill_tree(pid, false);
            let term_deadline = Instant::now() + Duration::from_secs(1);
            while drains.iter().any(|d| !d.load(Ordering::SeqCst)) && Instant::now() < term_deadline
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if drains.iter().any(|d| !d.load(Ordering::SeqCst)) || group_alive(pid) {
                kill_tree(pid, true);
            }
        }
        // Final bounded drain wait; a pipe held open forever
        // cannot wedge finalization (the drain task stays
        // tracked in the manager registry for shutdown).
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        while drains.iter().any(|d| !d.load(Ordering::SeqCst)) && Instant::now() < drain_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Finalization point: output events stop here (H15),
        // before artifacts/row update, so nothing appends
        // after the exited transition. Taking the mutex here
        // waits out any drain append already in flight, so
        // that append lands before the exited event below;
        // later drains see the flag and skip (verdict 8).
        mark_finalized(&live.finalized);
        let killed = live.killed.load(Ordering::SeqCst);
        let (stdout_bytes, stdout_total, stdout_truncated, stdout_omitted) = {
            let buf = live.stdout_buf.lock().unwrap_or_else(|e| e.into_inner());
            (
                buf.snapshot(),
                buf.total(),
                buf.truncated(),
                buf.omitted_bytes(),
            )
        };
        let (stderr_bytes, stderr_total, stderr_truncated, stderr_omitted) = {
            let buf = live.stderr_buf.lock().unwrap_or_else(|e| e.into_inner());
            (
                buf.snapshot(),
                buf.total(),
                buf.truncated(),
                buf.omitted_bytes(),
            )
        };
        let stdout_artifact = self
            .store
            .create_artifact(
                Some(&task_id),
                Some(&run_id),
                "process_stdout",
                "text/plain",
                &stdout_bytes,
                Some(&format!("stdout of {}", process_id)),
                json!({
                    "process_id": process_id,
                    "total_bytes": stdout_total,
                    "truncated": stdout_truncated,
                    "omitted_bytes": stdout_omitted,
                }),
            )
            .ok()
            .map(|a| a.id);
        let stderr_artifact = self
            .store
            .create_artifact(
                Some(&task_id),
                Some(&run_id),
                "process_stderr",
                "text/plain",
                &stderr_bytes,
                Some(&format!("stderr of {}", process_id)),
                json!({
                    "process_id": process_id,
                    "total_bytes": stderr_total,
                    "truncated": stderr_truncated,
                    "omitted_bytes": stderr_omitted,
                }),
            )
            .ok()
            .map(|a| a.id);
        // A natural exit (real exit code) during a kill grace is
        // `exited`, not `killed` (review low).
        let final_status = if killed && exit_code.is_none() {
            "killed"
        } else {
            "exited"
        };
        let update = self.store.update_process(
            &process_id,
            &task_id,
            &run_id,
            final_status,
            None,
            None,
            exit_code.map(|c| c as i64),
            stdout_artifact.as_deref(),
            stderr_artifact.as_deref(),
            Some(if final_status == "killed" {
                "process.killed"
            } else {
                "process.exited"
            }),
            json!({
                "process_id": process_id,
                "exit_code": exit_code,
                "stdout_artifact_id": stdout_artifact,
                "stderr_artifact_id": stderr_artifact,
                "stdout_bytes": stdout_total,
                "stderr_bytes": stderr_total,
                "stdout_truncated": stdout_truncated,
                "stderr_truncated": stderr_truncated,
                "killed": killed,
            }),
        );
        if let Err(e) = update {
            // Exited truth must not be silently lost (M18): retry
            // once, then leave the row for recovery to mark unknown
            // rather than claiming a finalize that did not land.
            tracing::warn!(
                "process {process_id} finalize update failed: {}; retrying",
                self.store.redactor().redact(&e.to_string())
            );
            let _ = self.store.update_process(
                &process_id,
                &task_id,
                &run_id,
                final_status,
                None,
                None,
                exit_code.map(|c| c as i64),
                stdout_artifact.as_deref(),
                stderr_artifact.as_deref(),
                None,
                json!({}),
            );
        }
        // Abort drain tasks still holding pipes open (setsid
        // pipe holder): their late bytes must not event or
        // extend artifact totals after finalization (H15).
        {
            let mut monitors = self.monitors.lock().unwrap_or_else(|e| e.into_inner());
            for stream in ["stdout", "stderr"] {
                if let Some(handle) = monitors.remove(&format!("{process_id}:{stream}")) {
                    handle.abort();
                }
            }
        }
        *live.exit.lock().unwrap_or_else(|e| e.into_inner()) = Some(exit_code);
        live.done.notify_waiters();
        // M17: evict on finalize; buffers are in artifacts now and
        // waiters already holding the Arc keep their snapshot.
        self.evict(&process_id);
    }

    fn live_process(&self, process_id: &str) -> Option<Arc<LiveProcess>> {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(process_id)
            .cloned()
    }

    pub fn is_live(&self, process_id: &str) -> bool {
        self.live_process(process_id)
            .map(|live| !live.exited())
            .unwrap_or(false)
    }

    /// Wait for exit with timeout/cancel; on either, kill the tree.
    pub async fn wait(
        &self,
        process_id: &str,
        timeout: Option<Duration>,
        cancel: Option<CancelToken>,
    ) -> Result<ProcessOutcome> {
        let live = match self.live_process(process_id) {
            Some(live) => live,
            None => {
                // Already finalized and evicted: answer from the
                // durable row + artifacts instead of erroring.
                return self.outcome_from_store(process_id);
            }
        };
        let mut timed_out = false;
        let mut cancelled = false;
        let wait_done = async {
            loop {
                if live.exited() {
                    return;
                }
                let notified = live.done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if live.exited() {
                    return;
                }
                notified.await;
            }
        };
        tokio::pin!(wait_done);
        match (timeout, cancel) {
            (Some(limit), Some(token)) => {
                tokio::select! {
                    _ = &mut wait_done => {}
                    _ = tokio::time::sleep(limit) => { timed_out = true; }
                    _ = token.cancelled() => { cancelled = true; }
                }
            }
            (Some(limit), None) => {
                tokio::select! {
                    _ = &mut wait_done => {}
                    _ = tokio::time::sleep(limit) => { timed_out = true; }
                }
            }
            (None, Some(token)) => {
                tokio::select! {
                    _ = &mut wait_done => {}
                    _ = token.cancelled() => { cancelled = true; }
                }
            }
            (None, None) => {
                wait_done.await;
            }
        }
        if timed_out || cancelled {
            let _ = self.kill(process_id).await;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !live.exited() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        Ok(self.outcome(process_id, &live, timed_out, cancelled))
    }

    fn outcome(
        &self,
        process_id: &str,
        live: &LiveProcess,
        timed_out: bool,
        cancelled: bool,
    ) -> ProcessOutcome {
        let row = self.store.get_process(process_id).ok().flatten();
        let (stdout, stdout_total, stdout_truncated) = {
            let buf = live.stdout_buf.lock().unwrap_or_else(|e| e.into_inner());
            (
                String::from_utf8_lossy(&buf.snapshot()).to_string(),
                buf.total(),
                buf.truncated(),
            )
        };
        let (stderr, stderr_total, stderr_truncated) = {
            let buf = live.stderr_buf.lock().unwrap_or_else(|e| e.into_inner());
            (
                String::from_utf8_lossy(&buf.snapshot()).to_string(),
                buf.total(),
                buf.truncated(),
            )
        };
        ProcessOutcome {
            process_id: process_id.to_string(),
            exit_code: live
                .exit
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .flatten()
                .or_else(|| row.as_ref().and_then(|r| r.exit_code).map(|c| c as i32)),
            stdout,
            stderr,
            stdout_artifact_id: row.as_ref().and_then(|r| r.stdout_artifact_id.clone()),
            stderr_artifact_id: row.as_ref().and_then(|r| r.stderr_artifact_id.clone()),
            truncated: stdout_truncated || stderr_truncated,
            stdout_total_bytes: stdout_total,
            stderr_total_bytes: stderr_total,
            killed: live.killed.load(Ordering::SeqCst),
            timed_out,
            cancelled,
        }
    }

    fn outcome_from_store(&self, process_id: &str) -> Result<ProcessOutcome> {
        let row = self
            .store
            .get_process(process_id)?
            .ok_or_else(|| anyhow!("process {} not found", process_id))?;
        if matches!(row.status.as_str(), "starting" | "running") {
            return Err(anyhow!(
                "process {} is not managed by this boot",
                process_id
            ));
        }
        let read = |artifact_id: &Option<String>| -> (String, u64, bool) {
            match artifact_id {
                Some(id) => match self.store.read_artifact_bytes(id) {
                    Ok(Some((artifact, bytes))) => {
                        let meta: serde_json::Value =
                            serde_json::from_str(&artifact.metadata_json).unwrap_or(json!({}));
                        let total = meta
                            .get("total_bytes")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(bytes.len() as u64);
                        let truncated = meta
                            .get("truncated")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        (
                            String::from_utf8_lossy(&bytes).to_string(),
                            total,
                            truncated,
                        )
                    }
                    _ => (String::new(), 0, false),
                },
                None => (String::new(), 0, false),
            }
        };
        let (stdout, stdout_total, stdout_truncated) = read(&row.stdout_artifact_id);
        let (stderr, stderr_total, stderr_truncated) = read(&row.stderr_artifact_id);
        Ok(ProcessOutcome {
            process_id: process_id.to_string(),
            exit_code: row.exit_code.map(|c| c as i32),
            stdout,
            stderr,
            stdout_artifact_id: row.stdout_artifact_id.clone(),
            stderr_artifact_id: row.stderr_artifact_id.clone(),
            truncated: stdout_truncated || stderr_truncated,
            stdout_total_bytes: stdout_total,
            stderr_total_bytes: stderr_total,
            killed: row.status == "killed",
            timed_out: false,
            cancelled: false,
        })
    }

    /// Poll current state without waiting.
    pub fn poll(&self, process_id: &str) -> Result<serde_json::Value> {
        let row = self
            .store
            .get_process(process_id)?
            .ok_or_else(|| anyhow!("process {} not found", process_id))?;
        let live = self.live_process(process_id);
        let (stdout_tail, stderr_tail, stdout_total, stderr_total, truncated) = match &live {
            Some(live) => {
                let out = live.stdout_buf.lock().unwrap_or_else(|e| e.into_inner());
                let err = live.stderr_buf.lock().unwrap_or_else(|e| e.into_inner());
                (
                    out.tail_string(4096),
                    err.tail_string(4096),
                    out.total(),
                    err.total(),
                    out.truncated() || err.truncated(),
                )
            }
            None => {
                // Evicted after finalize: tail from artifacts.
                let tail_of = |artifact_id: &Option<String>| -> (String, u64, bool) {
                    match artifact_id {
                        Some(id) => match self.store.read_artifact_bytes(id) {
                            Ok(Some((artifact, bytes))) => {
                                let meta: serde_json::Value =
                                    serde_json::from_str(&artifact.metadata_json)
                                        .unwrap_or(json!({}));
                                (
                                    tail(&bytes, 4096),
                                    meta.get("total_bytes")
                                        .and_then(|v| v.as_u64())
                                        .unwrap_or(bytes.len() as u64),
                                    meta.get("truncated")
                                        .and_then(|v| v.as_bool())
                                        .unwrap_or(false),
                                )
                            }
                            _ => (String::new(), 0, false),
                        },
                        None => (String::new(), 0, false),
                    }
                };
                let (o, ot, otr) = tail_of(&row.stdout_artifact_id);
                let (e, et, etr) = tail_of(&row.stderr_artifact_id);
                (o, e, ot, et, otr || etr)
            }
        };
        Ok(json!({
            "process_id": row.id,
            "status": row.status,
            "pid": row.pid,
            "exit_code": row.exit_code,
            "stdout_tail": self.store.redactor().redact(&stdout_tail),
            "stderr_tail": self.store.redactor().redact(&stderr_tail),
            "stdout_total_bytes": stdout_total,
            "stderr_total_bytes": stderr_total,
            "truncated": truncated,
            "stdout_artifact_id": row.stdout_artifact_id,
            "stderr_artifact_id": row.stderr_artifact_id,
            "managed_by_this_boot": live.is_some(),
        }))
    }

    pub async fn write_stdin(&self, process_id: &str, data: &str) -> Result<()> {
        let live = self
            .live_process(process_id)
            .ok_or_else(|| anyhow!("process {} is not managed by this boot", process_id))?;
        let mut guard = live.stdin.lock().await;
        match guard.as_mut() {
            Some(handle) => {
                handle.write_all(data.as_bytes()).await?;
                handle.flush().await?;
                Ok(())
            }
            None => Err(anyhow!("process {} stdin is closed", process_id)),
        }
    }

    /// Kill the process tree. Idempotent for exited processes.
    /// Previous-boot / unknown processes are never killed by pid:
    /// identity cannot be proven after restart (spec §7.9).
    /// Returns the verified final status when finalization lands
    /// inside the bounded wait, else `killing`.
    pub async fn kill(&self, process_id: &str) -> Result<serde_json::Value> {
        let row = self
            .store
            .get_process(process_id)?
            .ok_or_else(|| anyhow!("process {} not found", process_id))?;
        if matches!(row.status.as_str(), "exited" | "killed" | "failed") {
            return Ok(
                json!({"process_id": process_id, "status": row.status, "already_finished": true}),
            );
        }
        let live = match self.live_process(process_id) {
            Some(live) => live,
            None => {
                return Err(anyhow!(
                    "process {} is not managed by this boot (status {}); refusing to kill by pid without proven identity",
                    process_id, row.status
                ));
            }
        };
        live.killed.store(true, Ordering::SeqCst);
        // Spawn window: pid may not have landed yet. Wait briefly
        // for it; spawn() also checks `killed` right after spawn.
        let mut pid = live.pid.load(Ordering::SeqCst);
        let pid_deadline = Instant::now() + Duration::from_secs(2);
        while pid == 0 && !live.exited() && Instant::now() < pid_deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
            pid = live.pid.load(Ordering::SeqCst);
        }
        if pid > 0 {
            kill_tree(pid, false);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while !live.exited() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if !live.exited() && pid > 0 {
            kill_tree(pid, true);
            let force_deadline = Instant::now() + Duration::from_secs(2);
            while !live.exited() && Instant::now() < force_deadline {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        if live.exited() {
            let status = self
                .store
                .get_process(process_id)
                .ok()
                .flatten()
                .map(|r| r.status)
                .unwrap_or_else(|| "killed".to_string());
            return Ok(
                json!({"process_id": process_id, "status": status, "pid": pid, "verified": true}),
            );
        }
        Ok(json!({"process_id": process_id, "status": "killing", "pid": pid, "verified": false}))
    }

    /// Kill all live processes owned by a run except keep-alive
    /// ones, in parallel, awaiting bounded finalization (H7/H9:
    /// terminal transitions happen after this returns, so a resume
    /// cannot start while old processes still write).
    pub async fn kill_run_processes(&self, run_id: &str) {
        self.kill_run_processes_inner(run_id, false).await;
    }

    /// Like `kill_run_processes` but required-for-completion
    /// processes survive (needs_attention preserves them for
    /// inspection/resume; task-wide settle gates on them).
    pub async fn kill_run_processes_preserving_required(&self, run_id: &str) {
        self.kill_run_processes_inner(run_id, true).await;
    }

    async fn kill_run_processes_inner(&self, run_id: &str, preserve_required: bool) {
        let ids: Vec<String> = match self.store.processes_for_run(run_id) {
            Ok(processes) => processes
                .into_iter()
                .filter(|p| !p.keep_alive_after_run)
                .filter(|p| !preserve_required || !p.required_for_completion)
                .filter(|p| matches!(p.status.as_str(), "starting" | "running"))
                .map(|p| p.id)
                .collect(),
            Err(_) => Vec::new(),
        };
        let mut set = tokio::task::JoinSet::new();
        for id in ids {
            let manager = self.clone();
            set.spawn(async move {
                let _ = manager.kill(&id).await;
            });
        }
        while set.join_next().await.is_some() {}
    }

    /// Graceful shutdown (verdict 2): refuse new spawns, kill
    /// and reap every non-keep-alive child this boot manages,
    /// then abort AND await every monitor/stdin task so none
    /// can finalize into a successor kernel's DB. Keep-alive
    /// children are left running (that is their grant) but
    /// their monitors are aborted, so their rows stay
    /// `running` for successor recovery to mark
    /// interrupted_unknown rather than being finalized by a
    /// dead boot. Bounded by `timeout`; on expiry returns Err
    /// and retains unfinished handles so shutdown can retry —
    /// the caller must keep the instance lock.
    pub async fn shutdown(&self, timeout: Duration) -> Result<()> {
        self.shutting_down.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + timeout;
        // Wait out any in-flight spawn registration before
        // draining (verdict 7): a spawn that passed the flag
        // check completes live+monitor registration under the
        // gate, then this drain sees it. Bounded by the same
        // deadline; on expiry the caller keeps the lock and a
        // retry re-enters here.
        {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, self.spawn_gate.lock()).await {
                Ok(_gate) => {}
                Err(_) => {
                    return Err(anyhow!(
                        "process shutdown timed out after {:?}: spawn registration still in flight; instance lock must be kept",
                        timeout
                    ));
                }
            }
        }
        // Kill non-keep-alive children first, while their
        // monitors are still alive to finalize rows/artifacts.
        // Retry-safe (verdict 7): a previous attempt may have
        // aborted monitors before they set `live.exit`; dead
        // children are reaped in-memory below instead of
        // wedging every retry on a flag nobody will set.
        self.reap_dead_live();
        let ids: Vec<String> = {
            let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
            live.iter()
                .filter(|(_, p)| !p.keep_alive_after_run && !p.exited())
                .map(|(id, _)| id.clone())
                .collect()
        };
        if !ids.is_empty() {
            let mut set = tokio::task::JoinSet::new();
            for id in ids {
                let manager = self.clone();
                set.spawn(async move {
                    let _ = manager.kill(&id).await;
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let _ = tokio::time::timeout(remaining, async {
                while set.join_next().await.is_some() {}
            })
            .await;
        }
        // Abort and await every tracked task (keep-alive
        // monitors, stdin writers, stragglers).
        let handles: Vec<(String, tokio::task::JoinHandle<()>)> = {
            let mut monitors = self.monitors.lock().unwrap_or_else(|e| e.into_inner());
            monitors.drain().collect()
        };
        let mut unfinished = Vec::new();
        for (key, mut handle) in handles {
            handle.abort();
            let remaining = deadline.saturating_duration_since(Instant::now());
            if tokio::time::timeout(remaining, &mut handle).await.is_err() {
                unfinished.push((key, handle));
            }
        }
        if !unfinished.is_empty() {
            let count = unfinished.len();
            let mut monitors = self.monitors.lock().unwrap_or_else(|e| e.into_inner());
            for (key, handle) in unfinished {
                monitors.insert(key, handle);
            }
            return Err(anyhow!(
                "process shutdown timed out after {:?}: {} monitor task(s) still alive; instance lock must be kept",
                timeout,
                count
            ));
        }
        // Monitors are dead now. Any non-keep-alive child that
        // is actually dead gets its in-memory exit finalized
        // here (the aborted monitor never will); a child still
        // alive is a survivor and fails loudly for retry.
        self.reap_dead_live();
        let survivors: Vec<String> = {
            let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
            live.iter()
                .filter(|(_, p)| !p.keep_alive_after_run && !p.exited())
                .map(|(id, _)| id.clone())
                .collect()
        };
        if !survivors.is_empty() {
            return Err(anyhow!(
                "process shutdown incomplete: non-keep-alive process(es) {} still alive; instance lock must be kept",
                survivors.join(", ")
            ));
        }
        // Keep-alive children keep running by grant; their
        // monitors are aborted and rows stay `running` for
        // successor recovery. Evict the live entries so this
        // manager is idle and nothing finalizes from here.
        {
            let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
            live.retain(|_, p| !p.keep_alive_after_run);
        }
        Ok(())
    }

    /// Finalize in-memory exit for live entries whose child is
    /// provably dead but whose monitor was aborted before it
    /// could set `live.exit` (shutdown timeout wedge, verdict
    /// 7). Only used on the shutdown path, where monitors are
    /// being torn down anyway; the durable row is left for
    /// successor recovery if the monitor never finalized it.
    fn reap_dead_live(&self) {
        let entries: Vec<(String, Arc<LiveProcess>)> = {
            let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
            live.iter()
                .filter(|(_, p)| !p.keep_alive_after_run && !p.exited())
                .map(|(id, p)| (id.clone(), p.clone()))
                .collect()
        };
        for (id, process) in entries {
            // Only when the monitor is gone (aborted by a prior
            // shutdown attempt or the drain above): a live
            // monitor still owns finalizing the durable row,
            // and reaping under it would strand the row as
            // `running` for successor recovery.
            let monitor_gone = self
                .monitors
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&id)
                .map(|h| h.is_finished())
                .unwrap_or(true);
            if !monitor_gone {
                continue;
            }
            let pid = process.pid.load(Ordering::SeqCst);
            if pid == 0 || !process_alive(pid) {
                mark_finalized(&process.finalized);
                *process.exit.lock().unwrap_or_else(|e| e.into_inner()) = Some(None);
                process.done.notify_waiters();
                self.evict(&id);
            }
        }
    }
}

fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        // No cheap liveness probe: assume alive (fail closed,
        // shutdown reports the survivor instead of lying).
        true
    }
}

fn tail(bytes: &[u8], cap: usize) -> String {
    let start = bytes.len().saturating_sub(cap);
    String::from_utf8_lossy(&bytes[start..]).to_string()
}

/// Mark a process finalized under the same mutex drains hold
/// across check+append (verdict 8). Never call store code
/// while holding it: the lock order is finalized -> store
/// conn, and the monitor only sets the flag here.
fn mark_finalized(finalized: &Mutex<bool>) {
    *finalized.lock().unwrap_or_else(|e| e.into_inner()) = true;
}

/// Run `append` iff not finalized, atomically against
/// `mark_finalized`: the flag check and the append happen
/// under one lock hold, so an append either completes before
/// finalization begins (its event precedes `process.exited`)
/// or never runs. Returns whether `append` ran.
fn append_if_not_finalized(finalized: &Mutex<bool>, append: impl FnOnce()) -> bool {
    let guard = finalized.lock().unwrap_or_else(|e| e.into_inner());
    if *guard {
        return false;
    }
    append();
    true
}

/// `process.output` events are rate-capped/coalesced (M17): at
/// most one per stream per second, and only after 64KiB of new
/// output; the finalize event always carries true totals.
async fn drain_stream<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: Arc<Mutex<OutputBuffer>>,
    store: &KernelStore,
    task_id: &str,
    run_id: &str,
    process_id: &str,
    stream: &str,
    finalized: &Mutex<bool>,
) {
    let mut chunk = [0u8; 8192];
    let mut since_event: usize = 0;
    // First coalesced event may fire as soon as 64KiB lands;
    // the 1s cap applies between events.
    let mut last_event = Instant::now() - Duration::from_secs(1);
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                let total = {
                    let mut guard = buf.lock().unwrap_or_else(|e| e.into_inner());
                    guard.push(&chunk[..n]);
                    guard.total()
                };
                since_event += n;
                // H15/verdict 8: no output events after
                // finalization begins; the finalize event
                // carries totals and late pipe-holder bytes
                // are not evented past the exited row / diff
                // capture. Check+append is atomic against the
                // monitor's finalize-set under one mutex, so
                // blocking on the store conn lock inside the
                // append cannot land this event after
                // `process.exited`.
                if since_event >= 65_536 && last_event.elapsed() >= Duration::from_secs(1) {
                    let truncated = buf.lock().unwrap_or_else(|e| e.into_inner()).truncated();
                    let appended = append_if_not_finalized(finalized, || {
                        let _ = store.append_event(
                            Some(task_id),
                            Some(run_id),
                            "process.output",
                            "process",
                            json!({
                                "process_id": process_id,
                                "stream": stream,
                                "bytes_total": total,
                                "truncated": truncated,
                                "at_ms": now_ms(),
                            }),
                        );
                    });
                    if appended {
                        since_event = 0;
                        last_event = Instant::now();
                    }
                }
            }
            Err(_) => break,
        }
    }
}

pub fn process_fingerprint(pid: u32, boot_id: &str) -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{}/stat", pid)) {
            // Field 22 (starttime) after the comm in parentheses.
            if let Some(close) = stat.rfind(')') {
                let fields: Vec<&str> = stat[close + 2..].split_whitespace().collect();
                if let Some(starttime) = fields.get(19) {
                    return format!("{}:{}:{}", boot_id, pid, starttime);
                }
            }
        }
    }
    format!("{}:{}", boot_id, pid)
}

fn group_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        // Signal 0 to the negative pid probes group existence.
        std::process::Command::new("kill")
            .args(["-0", "--", &format!("-{}", pid)])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn kill_tree(pid: u32, force: bool) {
    #[cfg(unix)]
    {
        let signal = if force { "-KILL" } else { "-TERM" };
        // Negative pid targets the process group created at spawn.
        let _ = std::process::Command::new("kill")
            .args([signal, "--", &format!("-{}", pid)])
            .output();
        let _ = std::process::Command::new("kill")
            .args([signal, &pid.to_string()])
            .output();
    }
    #[cfg(windows)]
    {
        let _ = force;
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output();
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (pid, force);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_buffer_head_tail_totals_honest() {
        let mut buf = OutputBuffer::new(100);
        buf.push(&vec![b'a'; 40]);
        buf.push(&vec![b'b'; 40]);
        assert_eq!(buf.total(), 80);
        assert!(!buf.truncated());
        assert_eq!(buf.snapshot().len(), 80);
        buf.push(&vec![b'c'; 100]);
        buf.push(b"TAIL-MARKER");
        assert_eq!(buf.total(), 191);
        assert!(buf.truncated());
        let snap = String::from_utf8_lossy(&buf.snapshot()).to_string();
        assert!(
            snap.starts_with(&format!("{}{}", "a".repeat(40), "b".repeat(10))),
            "{snap}"
        );
        assert!(snap.ends_with("TAIL-MARKER"), "{snap}");
        assert!(snap.contains("91 of 191 bytes omitted"), "{snap}");
        assert_eq!(buf.omitted_bytes(), 91);
        assert!(buf.tail_string(20).ends_with("TAIL-MARKER"));
    }

    #[test]
    fn env_override_hijack_keys_denied() {
        for key in [
            "LD_PRELOAD",
            "ld_library_path",
            "PATH",
            "DYLD_INSERT_LIBRARIES",
        ] {
            assert!(env_override_denied(key), "{key}");
        }
        assert!(!env_override_denied("MY_FLAG"));
    }
    #[tokio::test]
    async fn shutdown_retry_finalizes_dead_child_with_aborted_monitor() {
        // Wedge shape (verdict 7): monitor aborted before it
        // set live.exit, child already dead. Retry shutdown
        // must finalize in-memory instead of waiting forever
        // on a flag nobody sets.
        let home = std::env::temp_dir().join(format!("kernel-proc-wedge-{}", uuid::Uuid::new_v4()));
        let store =
            crate::store::KernelStore::open(&home, crate::redact::Redactor::default()).unwrap();
        let manager = ProcessManager::new(store, "boot-test".to_string(), 1024);
        #[cfg(unix)]
        let pid = {
            let mut child = std::process::Command::new("true").spawn().unwrap();
            let pid = child.id();
            child.wait().unwrap();
            pid
        };
        #[cfg(not(unix))]
        let pid = 0;
        let live = Arc::new(LiveProcess {
            pid: AtomicU32::new(pid),
            stdin: Arc::new(tokio::sync::Mutex::new(None)),
            stdout_buf: Arc::new(Mutex::new(OutputBuffer::new(1024))),
            stderr_buf: Arc::new(Mutex::new(OutputBuffer::new(1024))),
            exit: Arc::new(Mutex::new(None)),
            done: Arc::new(Notify::new()),
            killed: Arc::new(AtomicBool::new(true)),
            finalized: Arc::new(Mutex::new(false)),
            keep_alive_after_run: false,
        });
        manager
            .live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert("process_wedge".to_string(), live.clone());
        // No monitor handle tracked: it was aborted/drained by
        // the timed-out first attempt.
        manager
            .shutdown(Duration::from_secs(2))
            .await
            .expect("retry shutdown finalizes instead of wedging");
        assert!(live.exited());
        assert_eq!(manager.live_count(), 0);
        assert!(manager.is_idle());
    }

    #[tokio::test]
    async fn drain_suppresses_output_events_after_finalize() {
        let home = std::env::temp_dir().join(format!("kernel-proc-drain-{}", uuid::Uuid::new_v4()));
        let store =
            crate::store::KernelStore::open(&home, crate::redact::Redactor::default()).unwrap();
        let created = store
            .create_task(
                &crate::model::CreateTaskRequest::new("drain"),
                None,
                None,
                None,
            )
            .unwrap();
        let data = vec![b'x'; 70_000];
        // Finalized: late pipe-holder bytes append no event.
        let buf = Arc::new(Mutex::new(OutputBuffer::new(1024)));
        let finalized = Mutex::new(true);
        let mut reader: &[u8] = &data;
        drain_stream(
            &mut reader,
            buf,
            &store,
            &created.task.id,
            &created.run.id,
            "process_drain",
            "stdout",
            &finalized,
        )
        .await;
        let events = store.events_after(0, Some(&created.run.id), 100).unwrap();
        assert!(
            events.iter().all(|e| e.kind != "process.output"),
            "no process.output after finalize: {:?}",
            events.iter().map(|e| &e.kind).collect::<Vec<_>>()
        );
        // Not finalized: the coalesced event does fire.
        let buf = Arc::new(Mutex::new(OutputBuffer::new(1024)));
        let finalized = Mutex::new(false);
        let mut reader: &[u8] = &data;
        drain_stream(
            &mut reader,
            buf,
            &store,
            &created.task.id,
            &created.run.id,
            "process_drain",
            "stdout",
            &finalized,
        )
        .await;
        let events = store.events_after(0, Some(&created.run.id), 100).unwrap();
        assert!(events.iter().any(|e| e.kind == "process.output"));
    }

    #[test]
    fn drain_append_and_finalize_set_are_atomic() {
        // Rereview3 verdict 8 deterministic interleaving: a
        // drain whose append is in flight (blocked, as on the
        // store conn mutex) must finish that append before
        // the monitor's finalize-set can land, and any append
        // attempted after finalization must not run at all.
        // With the old AtomicBool check-then-append, the
        // finalize-set below completed immediately and the
        // in-flight append landed after `process.exited`.
        use std::sync::mpsc;
        let finalized = Arc::new(Mutex::new(false));
        let (append_started_tx, append_started_rx) = mpsc::channel::<()>();
        let (release_append_tx, release_append_rx) = mpsc::channel::<()>();
        let drain_finalized = finalized.clone();
        let drain = std::thread::spawn(move || {
            append_if_not_finalized(&drain_finalized, || {
                append_started_tx.send(()).unwrap();
                release_append_rx.recv().unwrap();
            })
        });
        append_started_rx.recv().unwrap();

        let (finalized_tx, finalized_rx) = mpsc::channel::<()>();
        let monitor_finalized = finalized.clone();
        let monitor = std::thread::spawn(move || {
            mark_finalized(&monitor_finalized);
            finalized_tx.send(()).unwrap();
        });
        // Finalize cannot interleave between check and append.
        assert!(
            finalized_rx
                .recv_timeout(Duration::from_millis(200))
                .is_err(),
            "finalize-set landed while a drain append was in flight"
        );
        release_append_tx.send(()).unwrap();
        assert!(drain.join().unwrap(), "in-flight append ran");
        finalized_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("finalize-set lands after the append completes");
        monitor.join().unwrap();

        // After finalization, appends are suppressed entirely.
        let ran = std::sync::atomic::AtomicBool::new(false);
        assert!(!append_if_not_finalized(&finalized, || {
            ran.store(true, Ordering::SeqCst);
        }));
        assert!(!ran.load(Ordering::SeqCst));
    }
}
