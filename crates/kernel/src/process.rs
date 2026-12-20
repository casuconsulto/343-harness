//! Managed process runtime (spec §7.9): argv-first execution plus
//! shell compatibility through one manager. Stdout/stderr drain
//! concurrently to artifacts, environments are allowlisted,
//! timeout/cancel kills the process tree, and previous-boot pids
//! are never killed on unproven identity.

use crate::model::now_ms;
use crate::store::KernelStore;
use anyhow::{anyhow, Result};
use router::service::CancelToken;
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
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
    pub killed: bool,
    pub timed_out: bool,
    pub cancelled: bool,
}

struct LiveProcess {
    pid: u32,
    stdin: Arc<tokio::sync::Mutex<Option<ChildStdin>>>,
    stdout_buf: Arc<Mutex<Vec<u8>>>,
    stderr_buf: Arc<Mutex<Vec<u8>>>,
    truncated: Arc<Mutex<bool>>,
    exit: Arc<Mutex<Option<Option<i32>>>>,
    done: Arc<Notify>,
    killed: Arc<Mutex<bool>>,
}

#[derive(Clone)]
pub struct ProcessManager {
    store: KernelStore,
    boot_id: String,
    output_cap: usize,
    live: Arc<Mutex<HashMap<String, Arc<LiveProcess>>>>,
}

impl ProcessManager {
    pub fn new(store: KernelStore, boot_id: String, output_cap: usize) -> Self {
        Self {
            store,
            boot_id,
            output_cap,
            live: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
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
                return Err(anyhow!("spawn {} failed: {}", bin, e));
            }
        };
        let pid = child.id().unwrap_or(0);
        let stdin = Arc::new(tokio::sync::Mutex::new(child.stdin.take()));
        if let Some(data) = &spec.stdin_data {
            let stdin_clone = stdin.clone();
            let data = data.clone();
            tokio::spawn(async move {
                let mut guard = stdin_clone.lock().await;
                if let Some(handle) = guard.as_mut() {
                    let _ = handle.write_all(data.as_bytes()).await;
                    let _ = handle.shutdown().await;
                }
                *guard = None;
            });
        }
        let live = Arc::new(LiveProcess {
            pid,
            stdin,
            stdout_buf: Arc::new(Mutex::new(Vec::new())),
            stderr_buf: Arc::new(Mutex::new(Vec::new())),
            truncated: Arc::new(Mutex::new(false)),
            exit: Arc::new(Mutex::new(None)),
            done: Arc::new(Notify::new()),
            killed: Arc::new(Mutex::new(false)),
        });
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(row.id.clone(), live.clone());
        let fingerprint = process_fingerprint(pid, &self.boot_id);
        let _ = self.store.update_process(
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
            }),
        );
        // Concurrent drains: output size cannot deadlock the child.
        if let Some(mut out) = child.stdout.take() {
            let buf = live.stdout_buf.clone();
            let truncated = live.truncated.clone();
            let cap = self.output_cap;
            let store = self.store.clone();
            let (tid, rid, pid_id) = (task_id.to_string(), run_id.to_string(), row.id.clone());
            tokio::spawn(async move {
                drain_stream(
                    &mut out, buf, truncated, cap, &store, &tid, &rid, &pid_id, "stdout",
                )
                .await;
            });
        }
        if let Some(mut err) = child.stderr.take() {
            let buf = live.stderr_buf.clone();
            let truncated = live.truncated.clone();
            let cap = self.output_cap;
            let store = self.store.clone();
            let (tid, rid, pid_id) = (task_id.to_string(), run_id.to_string(), row.id.clone());
            tokio::spawn(async move {
                drain_stream(
                    &mut err, buf, truncated, cap, &store, &tid, &rid, &pid_id, "stderr",
                )
                .await;
            });
        }
        // Monitor: finalize row + artifacts on exit.
        {
            let manager = self.clone();
            let live = live.clone();
            let (tid, rid, process_id) = (task_id.to_string(), run_id.to_string(), row.id.clone());
            tokio::spawn(async move {
                manager.monitor(child, live, tid, rid, process_id).await;
            });
        }
        Ok(row.id)
    }

    async fn monitor(
        &self,
        mut child: Child,
        live: Arc<LiveProcess>,
        task_id: String,
        run_id: String,
        process_id: String,
    ) {
        let status = child.wait().await;
        // Give drains a brief chance to flush final bytes.
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let exit_code = status.ok().and_then(|s| s.code());
        let killed = *live.killed.lock().unwrap_or_else(|e| e.into_inner());
        let stdout_bytes = live
            .stdout_buf
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let stderr_bytes = live
            .stderr_buf
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let stdout_artifact = self
            .store
            .create_artifact(
                Some(&task_id),
                Some(&run_id),
                "process_stdout",
                "text/plain",
                &stdout_bytes,
                Some(&format!("stdout of {}", process_id)),
                json!({"process_id": process_id}),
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
                json!({"process_id": process_id}),
            )
            .ok()
            .map(|a| a.id);
        let final_status = if killed { "killed" } else { "exited" };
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
            Some(if killed {
                "process.killed"
            } else {
                "process.exited"
            }),
            json!({
                "process_id": process_id,
                "exit_code": exit_code,
                "stdout_artifact_id": stdout_artifact,
                "stderr_artifact_id": stderr_artifact,
                "stdout_bytes": stdout_bytes.len(),
                "stderr_bytes": stderr_bytes.len(),
            }),
        );
        *live.exit.lock().unwrap_or_else(|e| e.into_inner()) = Some(exit_code);
        live.done.notify_waiters();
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
            .map(|live| {
                live.exit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_none()
            })
            .unwrap_or(false)
    }

    /// Wait for exit with timeout/cancel; on either, kill the tree.
    pub async fn wait(
        &self,
        process_id: &str,
        timeout: Option<std::time::Duration>,
        cancel: Option<CancelToken>,
    ) -> Result<ProcessOutcome> {
        let live = self
            .live_process(process_id)
            .ok_or_else(|| anyhow!("process {} is not managed by this boot", process_id))?;
        let mut timed_out = false;
        let mut cancelled = false;
        let wait_done = async {
            loop {
                if live
                    .exit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                {
                    return;
                }
                let notified = live.done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if live
                    .exit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                {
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
            // Bounded wait for the monitor to finalize.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    if live
                        .exit
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_some()
                    {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await;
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
        ProcessOutcome {
            process_id: process_id.to_string(),
            exit_code: live
                .exit
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .flatten(),
            stdout: String::from_utf8_lossy(
                &live.stdout_buf.lock().unwrap_or_else(|e| e.into_inner()),
            )
            .to_string(),
            stderr: String::from_utf8_lossy(
                &live.stderr_buf.lock().unwrap_or_else(|e| e.into_inner()),
            )
            .to_string(),
            stdout_artifact_id: row.as_ref().and_then(|r| r.stdout_artifact_id.clone()),
            stderr_artifact_id: row.as_ref().and_then(|r| r.stderr_artifact_id.clone()),
            truncated: *live.truncated.lock().unwrap_or_else(|e| e.into_inner()),
            killed: *live.killed.lock().unwrap_or_else(|e| e.into_inner()),
            timed_out,
            cancelled,
        }
    }

    /// Poll current state without waiting.
    pub fn poll(&self, process_id: &str) -> Result<serde_json::Value> {
        let row = self
            .store
            .get_process(process_id)?
            .ok_or_else(|| anyhow!("process {} not found", process_id))?;
        let live = self.live_process(process_id);
        let (stdout_tail, stderr_tail) = match &live {
            Some(live) => (
                tail(
                    &live.stdout_buf.lock().unwrap_or_else(|e| e.into_inner()),
                    4096,
                ),
                tail(
                    &live.stderr_buf.lock().unwrap_or_else(|e| e.into_inner()),
                    4096,
                ),
            ),
            None => (String::new(), String::new()),
        };
        Ok(json!({
            "process_id": row.id,
            "status": row.status,
            "pid": row.pid,
            "exit_code": row.exit_code,
            "stdout_tail": self.store.redactor().redact(&stdout_tail),
            "stderr_tail": self.store.redactor().redact(&stderr_tail),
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
        *live.killed.lock().unwrap_or_else(|e| e.into_inner()) = true;
        kill_tree(live.pid, false);
        // Grace period, then force.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if live
                .exit
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        if live
            .exit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
        {
            kill_tree(live.pid, true);
        }
        Ok(json!({"process_id": process_id, "status": "killing", "pid": live.pid}))
    }

    /// Kill all live processes owned by a run (cancel path), except
    /// keep-alive processes.
    pub async fn kill_run_processes(&self, run_id: &str) {
        if let Ok(processes) = self.store.processes_for_run(run_id) {
            for process in processes {
                if process.keep_alive_after_run {
                    continue;
                }
                if matches!(process.status.as_str(), "starting" | "running") {
                    let _ = self.kill(&process.id).await;
                }
            }
        }
    }
}

fn tail(bytes: &[u8], cap: usize) -> String {
    let start = bytes.len().saturating_sub(cap);
    String::from_utf8_lossy(&bytes[start..]).to_string()
}

async fn drain_stream<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: Arc<Mutex<Vec<u8>>>,
    truncated: Arc<Mutex<bool>>,
    cap: usize,
    store: &KernelStore,
    task_id: &str,
    run_id: &str,
    process_id: &str,
    stream: &str,
) {
    let mut chunk = [0u8; 8192];
    let mut since_event: usize = 0;
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                {
                    let mut guard = buf.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.len() < cap {
                        let take = (cap - guard.len()).min(n);
                        guard.extend_from_slice(&chunk[..take]);
                        if take < n {
                            *truncated.lock().unwrap_or_else(|e| e.into_inner()) = true;
                        }
                    } else {
                        *truncated.lock().unwrap_or_else(|e| e.into_inner()) = true;
                    }
                }
                since_event += n;
                if since_event >= 65_536 {
                    since_event = 0;
                    let total = buf.lock().unwrap_or_else(|e| e.into_inner()).len();
                    let _ = store.append_event(
                        Some(task_id),
                        Some(run_id),
                        "process.output",
                        "process",
                        json!({
                            "process_id": process_id,
                            "stream": stream,
                            "bytes_total": total,
                            "at_ms": now_ms(),
                        }),
                    );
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
