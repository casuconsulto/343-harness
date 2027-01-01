use crate::engine::{run_turn, AgentEvent, ApprovalDecision, PlanStep, TurnOptions};
use agy_session::discovery::{list_agy_sessions, DiscoveredSession};
use agy_session::importer::import_agy_session;
use agy_session::models::{CanonicalSession, Role};
use agy_session::storage::{load_session, save_session_redacted};
use crossterm::{
    event::{
        self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
        MouseEventKind,
    },
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
    Frame, Terminal,
};
use router::compactor::compact_session_if_needed;
use router::ledger::Ledger;
use router::service::{CancelToken, RouterService};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tools::registry::ToolRegistry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidebarTab {
    Ledger,
    Plan,
    Sessions,
}

impl SidebarTab {
    fn next(self) -> Self {
        match self {
            SidebarTab::Ledger => SidebarTab::Plan,
            SidebarTab::Plan => SidebarTab::Sessions,
            SidebarTab::Sessions => SidebarTab::Ledger,
        }
    }

    fn title(self) -> &'static str {
        match self {
            SidebarTab::Ledger => "API Ledger & Quotas [Ctrl+L]",
            SidebarTab::Plan => "Plan & Files [Ctrl+L]",
            SidebarTab::Sessions => "Sessions [Ctrl+L]",
        }
    }
}

struct PendingApproval {
    tool_name: String,
    summary: String,
    diff_preview: Option<String>,
    responder: oneshot::Sender<ApprovalDecision>,
}

struct ChatEntry {
    kind: String, // "user" | "assistant" | "tool" | "system" | "error" | "diff"
    header: String,
    body: String,
}

struct TerminalGuard;
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture);
    }
}

struct TurnHandle {
    done_rx: oneshot::Receiver<CanonicalSession>,
    event_rx: mpsc::UnboundedReceiver<AgentEvent>,
    approval_rx: mpsc::UnboundedReceiver<PendingApproval>,
    cancel: CancelToken,
}

pub async fn run_tui(
    session: CanonicalSession,
    router: RouterService,
    registry: ToolRegistry,
    initial_provider: Option<String>,
) -> anyhow::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let registry = Arc::new(registry);
    let ledger = router.ledger().clone();
    let provider_readiness = router.provider_readiness();
    let workspace_root = session.workspace_root.clone();

    let mut entries: Vec<ChatEntry> = Vec::new();
    entries.push(ChatEntry {
        kind: "system".to_string(),
        header: "343-harness TUI".to_string(),
        body: format!(
            "Session {} | Workspace: {} | Type a prompt (use @file to attach) or /provider, /ledger, /quota, /sessions, /resume <id>, /compact, /clear, /exit",
            session.session_id,
            workspace_root.display()
        ),
    });

    // Hydrate existing conversation history (last 30 messages) if resuming a session
    let hist_start = session.messages.len().saturating_sub(30);
    for m in &session.messages[hist_start..] {
        if m.content.trim().is_empty() {
            continue;
        }
        match m.role {
            Role::User => entries.push(ChatEntry {
                kind: "user".to_string(),
                header: "you".to_string(),
                body: m.content.clone(),
            }),
            Role::Assistant => entries.push(ChatEntry {
                kind: "assistant".to_string(),
                header: m
                    .provider_entry
                    .clone()
                    .unwrap_or_else(|| "assistant".to_string()),
                body: m.content.clone(),
            }),
            Role::Tool => {
                let snippet = if m.content.len() > 220 {
                    format!("{}...", &m.content[..220])
                } else {
                    m.content.clone()
                };
                entries.push(ChatEntry {
                    kind: "tool".to_string(),
                    header: "tool result".to_string(),
                    body: snippet,
                });
            }
            Role::System => {}
        }
    }

    let mut plan_steps: Vec<PlanStep> = session
        .plan_state
        .checklist
        .iter()
        .map(|s| PlanStep {
            title: s.clone(),
            status: "pending".to_string(),
        })
        .collect();
    let mut touched_files: Vec<String> = session
        .plan_state
        .touched_files
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    let mut discovered_sessions: Vec<DiscoveredSession> = list_agy_sessions(Some(&workspace_root));

    let mut session_id_label = session.session_id.clone();
    // Session-local provider pin: /provider affects only this TUI session.
    let mut pinned_entry: Option<String> = initial_provider;
    let mut active_provider_label = pinned_entry
        .clone()
        .unwrap_or_else(|| "auto-pool".to_string());
    let mut focus_label = "Idle — ready for prompt".to_string();

    let mut idle_state: Option<CanonicalSession> = Some(session);
    let mut active_turn: Option<TurnHandle> = None;
    let mut pending_approval: Option<PendingApproval> = None;

    let mut input = String::new();
    let mut input_history: Vec<String> = Vec::new();
    let mut history_idx: Option<usize> = None;

    let mut scroll_from_bottom: u16 = 0;
    let mut show_sidebar = true;
    let mut sidebar_tab = SidebarTab::Ledger;
    let mut spinner_tick: usize = 0;
    let mut should_quit = false;

    while !should_quit {
        spinner_tick = spinner_tick.wrapping_add(1);

        // 1. Drain events from any active turn
        let mut turn_finished = false;
        if let Some(ref mut turn) = active_turn {
            while let Ok(ev) = turn.event_rx.try_recv() {
                match ev {
                    AgentEvent::ContextAttached { files } => {
                        entries.push(ChatEntry {
                            kind: "system".to_string(),
                            header: "attached".to_string(),
                            body: files.join(", "),
                        });
                    }
                    AgentEvent::Thinking {
                        provider_hint,
                        iteration,
                    } => {
                        focus_label =
                            format!("Thinking via {} (step {})...", provider_hint, iteration);
                    }
                    AgentEvent::FocusUpdated { focus } => {
                        focus_label = focus;
                    }
                    AgentEvent::PlanUpdated { steps } => {
                        plan_steps = steps;
                        sidebar_tab = SidebarTab::Plan;
                    }
                    AgentEvent::AssistantMessage { provider, content } => {
                        active_provider_label = provider.clone();
                        entries.push(ChatEntry {
                            kind: "assistant".to_string(),
                            header: provider,
                            body: content,
                        });
                        scroll_from_bottom = 0;
                    }
                    AgentEvent::ToolProposed {
                        name,
                        summary,
                        diff_preview,
                        needs_approval,
                        ..
                    } => {
                        focus_label = format!("Running tool: {}", name);
                        if !needs_approval {
                            entries.push(ChatEntry {
                                kind: "tool".to_string(),
                                header: format!("tool: {}", name),
                                body: summary,
                            });
                            if let Some(diff) = diff_preview {
                                entries.push(ChatEntry {
                                    kind: "diff".to_string(),
                                    header: format!("diff ({})", name),
                                    body: diff,
                                });
                            }
                            scroll_from_bottom = 0;
                        }
                    }
                    AgentEvent::ToolCompleted {
                        name,
                        success,
                        output_preview,
                        ..
                    } => {
                        let status = if success { "OK" } else { "FAILED" };
                        entries.push(ChatEntry {
                            kind: if success { "tool" } else { "error" }.to_string(),
                            header: format!("{} [{}]", name, status),
                            body: output_preview,
                        });
                        scroll_from_bottom = 0;
                    }
                    AgentEvent::SessionSaved { filename } => {
                        focus_label = format!("Saved {}", filename);
                    }
                    AgentEvent::Error { message } => {
                        entries.push(ChatEntry {
                            kind: "error".to_string(),
                            header: "error".to_string(),
                            body: message,
                        });
                        scroll_from_bottom = 0;
                    }
                    AgentEvent::TurnFinished { cancelled } => {
                        focus_label = if cancelled {
                            "Turn cancelled".to_string()
                        } else {
                            "Idle — ready for prompt".to_string()
                        };
                        turn_finished = true;
                    }
                }
            }

            if pending_approval.is_none() {
                if let Ok(req) = turn.approval_rx.try_recv() {
                    pending_approval = Some(req);
                }
            }

            if turn_finished {
                if let Ok(s) = turn.done_rx.try_recv() {
                    touched_files = s
                        .plan_state
                        .touched_files
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect();
                    active_provider_label = pinned_entry
                        .clone()
                        .unwrap_or_else(|| "auto-pool".to_string());
                    idle_state = Some(s);
                    active_turn = None;
                }
            } else if let Ok(s) = turn.done_rx.try_recv() {
                touched_files = s
                    .plan_state
                    .touched_files
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                idle_state = Some(s);
                active_turn = None;
                focus_label = "Idle — ready for prompt".to_string();
            }
        }

        // 2. Render frame
        let is_busy = active_turn.is_some();
        terminal.draw(|f| {
            draw_ui(
                f,
                &session_id_label,
                &active_provider_label,
                &focus_label,
                is_busy,
                spinner_tick,
                &entries,
                scroll_from_bottom,
                show_sidebar,
                sidebar_tab,
                &ledger,
                &provider_readiness,
                &plan_steps,
                &touched_files,
                &discovered_sessions,
                &input,
                pending_approval.as_ref(),
            );
        })?;

        // 3. Poll keyboard & mouse input (non-blocking 50ms tick)
        if event::poll(Duration::from_millis(50))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    // Handle approval modal first if active
                    if pending_approval.is_some() {
                        match key.code {
                            KeyCode::Char('y') | KeyCode::Char('Y') => {
                                if let Some(req) = pending_approval.take() {
                                    let _ = req.responder.send(ApprovalDecision::Approve);
                                }
                            }
                            KeyCode::Char('a') | KeyCode::Char('A') => {
                                if let Some(req) = pending_approval.take() {
                                    let _ =
                                        req.responder.send(ApprovalDecision::ApproveAlwaysSession);
                                }
                            }
                            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                                if let Some(req) = pending_approval.take() {
                                    let _ = req.responder.send(ApprovalDecision::Deny);
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }

                    // Global hotkeys
                    if key.modifiers.contains(KeyModifiers::CONTROL) {
                        match key.code {
                            KeyCode::Char('c') | KeyCode::Char('q') => {
                                if let Some(ref s) = idle_state {
                                    let _ = save_session_redacted(s, &|text| {
                                        router.ledger().redact_text(text)
                                    });
                                }
                                should_quit = true;
                                continue;
                            }
                            KeyCode::Char('b') => {
                                show_sidebar = !show_sidebar;
                                continue;
                            }
                            KeyCode::Char('l') => {
                                sidebar_tab = sidebar_tab.next();
                                show_sidebar = true;
                                if sidebar_tab == SidebarTab::Sessions {
                                    discovered_sessions = list_agy_sessions(Some(&workspace_root));
                                }
                                continue;
                            }
                            _ => {}
                        }
                    }

                    match key.code {
                        KeyCode::Esc => {
                            if let Some(ref turn) = active_turn {
                                turn.cancel.cancel();
                                focus_label = "Cancelling turn...".to_string();
                            }
                        }
                        KeyCode::PageUp => {
                            scroll_from_bottom = scroll_from_bottom.saturating_add(8);
                        }
                        KeyCode::PageDown => {
                            scroll_from_bottom = scroll_from_bottom.saturating_sub(8);
                        }
                        KeyCode::Up => {
                            if !input_history.is_empty() {
                                let idx = match history_idx {
                                    None => input_history.len().saturating_sub(1),
                                    Some(i) => i.saturating_sub(1),
                                };
                                history_idx = Some(idx);
                                input = input_history[idx].clone();
                            }
                        }
                        KeyCode::Down => {
                            if let Some(i) = history_idx {
                                if i + 1 < input_history.len() {
                                    history_idx = Some(i + 1);
                                    input = input_history[i + 1].clone();
                                } else {
                                    history_idx = None;
                                    input.clear();
                                }
                            }
                        }
                        KeyCode::Backspace => {
                            input.pop();
                        }
                        KeyCode::Char(c) => {
                            input.push(c);
                        }
                        KeyCode::Enter => {
                            let trimmed = input.trim().to_string();
                            if trimmed.is_empty() {
                                continue;
                            }
                            input.clear();
                            history_idx = None;
                            input_history.push(trimmed.clone());

                            if trimmed.starts_with('/') {
                                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                                match parts[0] {
                                    "/exit" | "/quit" => {
                                        if let Some(ref s) = idle_state {
                                            let _ = save_session_redacted(s, &|text| {
                                                router.ledger().redact_text(text)
                                            });
                                        }
                                        should_quit = true;
                                    }
                                    "/clear" => {
                                        entries.clear();
                                        scroll_from_bottom = 0;
                                    }
                                    "/ledger" | "/quota" => {
                                        sidebar_tab = SidebarTab::Ledger;
                                        show_sidebar = true;
                                    }
                                    "/plan" => {
                                        sidebar_tab = SidebarTab::Plan;
                                        show_sidebar = true;
                                    }
                                    "/sessions" => {
                                        discovered_sessions =
                                            list_agy_sessions(Some(&workspace_root));
                                        sidebar_tab = SidebarTab::Sessions;
                                        show_sidebar = true;
                                    }
                                    "/provider" => {
                                        if idle_state.is_some() {
                                            if let Some(name) = parts.get(1) {
                                                if router
                                                    .config()
                                                    .pool
                                                    .iter()
                                                    .any(|e| e.name == *name)
                                                {
                                                    pinned_entry = Some((*name).to_string());
                                                    active_provider_label = (*name).to_string();
                                                    entries.push(ChatEntry {
                                                        kind: "system".to_string(),
                                                        header: "provider".to_string(),
                                                        body: format!(
                                                            "Pinned active provider to '{}'",
                                                            name
                                                        ),
                                                    });
                                                } else {
                                                    entries.push(ChatEntry {
                                                        kind: "error".to_string(),
                                                        header: "provider".to_string(),
                                                        body: format!(
                                                            "Provider '{}' not found in pool",
                                                            name
                                                        ),
                                                    });
                                                }
                                            } else {
                                                pinned_entry = None;
                                                active_provider_label = "auto-pool".to_string();
                                                entries.push(ChatEntry {
                                                    kind: "system".to_string(),
                                                    header: "provider".to_string(),
                                                    body: "Reset to automatic pool routing."
                                                        .to_string(),
                                                });
                                            }
                                        }
                                    }
                                    "/resume" => {
                                        if let (Some(target_id), Some(ref mut s)) =
                                            (parts.get(1), idle_state.as_mut())
                                        {
                                            let _ = save_session_redacted(s, &|text| {
                                                router.ledger().redact_text(text)
                                            });
                                            let ws = s.workspace_root.clone();
                                            match load_session(&ws, target_id)
                                                .or_else(|_| import_agy_session(target_id, &ws))
                                            {
                                                Ok(loaded) => {
                                                    let _ =
                                                        save_session_redacted(&loaded, &|text| {
                                                            router.ledger().redact_text(text)
                                                        });
                                                    session_id_label = loaded.session_id.clone();
                                                    entries.clear();
                                                    entries.push(ChatEntry {
                                                        kind: "system".to_string(),
                                                        header: "session".to_string(),
                                                        body: format!(
                                                            "Resumed {} ({} messages)",
                                                            loaded.session_id,
                                                            loaded.messages.len()
                                                        ),
                                                    });
                                                    let start =
                                                        loaded.messages.len().saturating_sub(25);
                                                    for m in &loaded.messages[start..] {
                                                        if m.content.trim().is_empty() {
                                                            continue;
                                                        }
                                                        let (k, h) = match m.role {
                                                            Role::User => {
                                                                ("user", "you".to_string())
                                                            }
                                                            Role::Assistant => (
                                                                "assistant",
                                                                m.provider_entry
                                                                    .clone()
                                                                    .unwrap_or_else(|| {
                                                                        "assistant".to_string()
                                                                    }),
                                                            ),
                                                            Role::Tool => {
                                                                ("tool", "tool".to_string())
                                                            }
                                                            Role::System => continue,
                                                        };
                                                        entries.push(ChatEntry {
                                                            kind: k.to_string(),
                                                            header: h,
                                                            body: m.content.clone(),
                                                        });
                                                    }
                                                    **s = loaded;
                                                    scroll_from_bottom = 0;
                                                }
                                                Err(e) => {
                                                    entries.push(ChatEntry {
                                                        kind: "error".to_string(),
                                                        header: "resume".to_string(),
                                                        body: e.to_string(),
                                                    });
                                                }
                                            }
                                        }
                                    }
                                    "/compact" => {
                                        if let Some(ref mut s) = idle_state {
                                            let compacted = compact_session_if_needed(
                                                s,
                                                128000,
                                                &router.config().routing,
                                                router.ollama_router(),
                                            )
                                            .await;
                                            entries.push(ChatEntry {
                                                kind: "system".to_string(),
                                                header: "compact".to_string(),
                                                body: if compacted {
                                                    let _ = save_session_redacted(s, &|text| {
                                                        router.ledger().redact_text(text)
                                                    });
                                                    "Session history compacted.".to_string()
                                                } else {
                                                    "Session does not require compaction."
                                                        .to_string()
                                                },
                                            });
                                        }
                                    }
                                    _ => {
                                        entries.push(ChatEntry {
                                            kind: "system".to_string(),
                                            header: "help".to_string(),
                                            body: "Commands: /provider [name], /ledger, /quota, /plan, /sessions, /resume <id>, /compact, /clear, /exit".to_string(),
                                        });
                                    }
                                }
                                continue;
                            }

                            // Normal prompt: launch background AgentEngine turn if idle
                            if let Some(mut s) = idle_state.take() {
                                entries.push(ChatEntry {
                                    kind: "user".to_string(),
                                    header: "you".to_string(),
                                    body: trimmed.clone(),
                                });
                                scroll_from_bottom = 0;

                                let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                                let (app_tx, app_rx) = mpsc::unbounded_channel();
                                let (done_tx, done_rx) = oneshot::channel();
                                let cancel = CancelToken::new();
                                let cancel_clone = cancel.clone();
                                let reg_clone = registry.clone();
                                let router_clone = router.clone();
                                let turn_pin = pinned_entry.clone();

                                tokio::spawn(async move {
                                    run_turn(
                                        &mut s,
                                        &router_clone,
                                        &reg_clone,
                                        trimmed,
                                        ev_tx,
                                        TurnOptions {
                                            pinned_entry: turn_pin,
                                            client: "tui".to_string(),
                                            cancel: cancel_clone,
                                        },
                                        move |tool_name, summary, diff_preview| {
                                            let app_tx = app_tx.clone();
                                            async move {
                                                let (resp_tx, resp_rx) = oneshot::channel();
                                                let _ = app_tx.send(PendingApproval {
                                                    tool_name,
                                                    summary,
                                                    diff_preview,
                                                    responder: resp_tx,
                                                });
                                                resp_rx.await.unwrap_or(ApprovalDecision::Deny)
                                            }
                                        },
                                    )
                                    .await;
                                    let _ = done_tx.send(s);
                                });

                                active_turn = Some(TurnHandle {
                                    done_rx,
                                    event_rx: ev_rx,
                                    approval_rx: app_rx,
                                    cancel,
                                });
                            } else {
                                entries.push(ChatEntry {
                                    kind: "system".to_string(),
                                    header: "busy".to_string(),
                                    body: "A turn is currently running. Press Esc to cancel."
                                        .to_string(),
                                });
                            }
                        }
                        _ => {}
                    }
                }
                Event::Mouse(mouse) => match mouse.kind {
                    MouseEventKind::ScrollUp => {
                        scroll_from_bottom = scroll_from_bottom.saturating_add(3);
                    }
                    MouseEventKind::ScrollDown => {
                        scroll_from_bottom = scroll_from_bottom.saturating_sub(3);
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn draw_ui(
    f: &mut Frame,
    session_id: &str,
    active_provider: &str,
    focus_label: &str,
    is_busy: bool,
    spinner_tick: usize,
    entries: &[ChatEntry],
    scroll_from_bottom: u16,
    show_sidebar: bool,
    sidebar_tab: SidebarTab,
    ledger: &Ledger,
    provider_readiness: &[(String, bool)],
    plan_steps: &[PlanStep],
    touched_files: &[String],
    sessions: &[DiscoveredSession],
    input: &str,
    pending_approval: Option<&PendingApproval>,
) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(4),
            Constraint::Length(1),
        ])
        .split(f.area());

    // --- 1. Top Status Bar ---
    let stats = ledger.compute_stats();
    let spinner = if is_busy {
        const FRAMES: &[&str] = &["|", "/", "-", "\\"];
        format!("[{}] ", FRAMES[(spinner_tick / 2) % FRAMES.len()])
    } else {
        "[*] ".to_string()
    };

    let short_sid = if session_id.len() > 14 {
        &session_id[..14]
    } else {
        session_id
    };

    let top_line = Line::from(vec![
        Span::styled(
            " 343-HARNESS ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            format!("sess:{}", short_sid),
            Style::default().fg(Color::DarkGray),
        ),
        Span::raw(" | "),
        Span::styled(
            format!("pool:{}", active_provider),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" | "),
        Span::styled(
            format!("{}{}", spinner, focus_label),
            Style::default().fg(if is_busy {
                Color::LightMagenta
            } else {
                Color::Green
            }),
        ),
        Span::raw(" | "),
        Span::styled(
            format!(
                "Today: {} reqs / {} tok / ${:.4}",
                stats.calls_today, stats.tokens_today, stats.cost_today
            ),
            Style::default().fg(Color::LightCyan),
        ),
    ]);

    let header = Paragraph::new(top_line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    f.render_widget(header, root[0]);

    // --- 2. Center Conversation + Optional Sidebar ---
    let body_chunks = if show_sidebar {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
            .split(root[1])
    } else {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(100)])
            .split(root[1])
    };

    // Build styled lines for conversation
    let mut chat_lines: Vec<Line> = Vec::new();
    for entry in entries {
        let (hdr_color, prefix) = match entry.kind.as_str() {
            "user" => (Color::Green, "> "),
            "assistant" => (Color::Cyan, ""),
            "tool" => (Color::Magenta, "  "),
            "diff" => (Color::Yellow, "  "),
            "error" => (Color::Red, "! "),
            _ => (Color::DarkGray, "# "),
        };

        chat_lines.push(Line::from(vec![Span::styled(
            format!("{}[{}]", prefix, entry.header),
            Style::default().fg(hdr_color).add_modifier(Modifier::BOLD),
        )]));

        for raw_line in entry.body.lines() {
            let style = if entry.kind == "diff" {
                if raw_line.starts_with('+') && !raw_line.starts_with("+++") {
                    Style::default().fg(Color::Green)
                } else if raw_line.starts_with('-') && !raw_line.starts_with("---") {
                    Style::default().fg(Color::Red)
                } else if raw_line.starts_with("@@") {
                    Style::default().fg(Color::Cyan)
                } else {
                    Style::default().fg(Color::DarkGray)
                }
            } else if entry.kind == "error" {
                Style::default().fg(Color::LightRed)
            } else if entry.kind == "system" || entry.kind == "tool" {
                Style::default().fg(Color::Gray)
            } else {
                Style::default().fg(Color::White)
            };
            chat_lines.push(Line::from(Span::styled(format!("  {}", raw_line), style)));
        }
        chat_lines.push(Line::from(""));
    }

    let chat_height = body_chunks[0].height.saturating_sub(2) as usize;
    let total_lines = chat_lines.len();
    let max_scroll = total_lines.saturating_sub(chat_height) as u16;
    let scroll_y = max_scroll.saturating_sub(scroll_from_bottom.min(max_scroll));

    let chat_widget = Paragraph::new(chat_lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0))
        .block(
            Block::default()
                .title(" Conversation ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Blue)),
        );
    f.render_widget(chat_widget, body_chunks[0]);

    // Sidebar
    if show_sidebar && body_chunks.len() > 1 {
        let mut side_lines: Vec<Line> = Vec::new();
        match sidebar_tab {
            SidebarTab::Ledger => {
                let quotas = ledger.quota_statuses(provider_readiness);
                side_lines.push(Line::from(Span::styled(
                    format!(
                        "Total: {} reqs | {} tok | ${:.4}",
                        stats.total_calls, stats.total_tokens, stats.total_estimated_cost_usd
                    ),
                    Style::default()
                        .fg(Color::LightCyan)
                        .add_modifier(Modifier::BOLD),
                )));
                side_lines.push(Line::from(""));
                for q in quotas {
                    let badge = if q.paused {
                        Span::styled("PAUSED", Style::default().fg(Color::Yellow))
                    } else if q.cooling_down {
                        Span::styled(
                            format!("CD {}s", q.cooldown_remaining_secs),
                            Style::default().fg(Color::Red),
                        )
                    } else if q.exhausted {
                        Span::styled("EXHAUSTED", Style::default().fg(Color::Red))
                    } else if q.in_rotation {
                        Span::styled("READY", Style::default().fg(Color::Green))
                    } else {
                        Span::styled("NO KEY", Style::default().fg(Color::DarkGray))
                    };
                    let pct = q
                        .pct_tokens
                        .or(q.pct_requests)
                        .map(|p| format!(" ({:.0}%)", p))
                        .unwrap_or_default();
                    side_lines.push(Line::from(vec![
                        Span::styled(
                            format!("{} ", q.provider),
                            Style::default()
                                .fg(Color::White)
                                .add_modifier(Modifier::BOLD),
                        ),
                        badge,
                    ]));
                    side_lines.push(Line::from(Span::styled(
                        format!("  reqs:{} tok:{}{}", q.daily_requests, q.daily_tokens, pct),
                        Style::default().fg(Color::Gray),
                    )));
                    // Per-key breakdown from stats
                    if let Some(p_sum) = stats.by_provider.get(&q.provider.to_lowercase()) {
                        for (alias, k) in &p_sum.key_breakdown {
                            let k_color = if k.rate_limit_429_calls > 0 {
                                Color::Yellow
                            } else {
                                Color::DarkGray
                            };
                            side_lines.push(Line::from(Span::styled(
                                format!(
                                    "   key {}: {} req / {} tok ({} 429)",
                                    alias, k.total_calls, k.total_tokens, k.rate_limit_429_calls
                                ),
                                Style::default().fg(k_color),
                            )));
                        }
                    }
                }
            }
            SidebarTab::Plan => {
                if plan_steps.is_empty() {
                    side_lines.push(Line::from(Span::styled(
                        "No active plan steps yet.",
                        Style::default().fg(Color::DarkGray),
                    )));
                } else {
                    for s in plan_steps {
                        let (icon, color) = match s.status.as_str() {
                            "done" => ("[x]", Color::Green),
                            "in_progress" => ("[>]", Color::Yellow),
                            "failed" => ("[!]", Color::Red),
                            "skipped" => ("[-]", Color::DarkGray),
                            _ => ("[ ]", Color::White),
                        };
                        side_lines.push(Line::from(vec![
                            Span::styled(
                                format!("{} ", icon),
                                Style::default().fg(color).add_modifier(Modifier::BOLD),
                            ),
                            Span::raw(s.title.clone()),
                        ]));
                    }
                }
                if !touched_files.is_empty() {
                    side_lines.push(Line::from(""));
                    side_lines.push(Line::from(Span::styled(
                        "Touched Files:",
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    )));
                    for tf in touched_files {
                        side_lines.push(Line::from(Span::styled(
                            format!("  {}", tf),
                            Style::default().fg(Color::Gray),
                        )));
                    }
                }
            }
            SidebarTab::Sessions => {
                side_lines.push(Line::from(Span::styled(
                    "Use /resume <id> to switch:",
                    Style::default().fg(Color::DarkGray),
                )));
                side_lines.push(Line::from(""));
                for s in sessions.iter().take(15) {
                    let short = if s.session_id.len() > 12 {
                        &s.session_id[..12]
                    } else {
                        &s.session_id
                    };
                    let title = s.title.as_deref().or(s.preview.as_deref()).unwrap_or("");
                    let title_clip = if title.len() > 28 {
                        &title[..28]
                    } else {
                        title
                    };
                    side_lines.push(Line::from(vec![
                        Span::styled(format!("{} ", short), Style::default().fg(Color::Cyan)),
                        Span::styled(
                            format!("({}m) ", s.message_count),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::raw(title_clip.to_string()),
                    ]));
                }
            }
        }

        let side_widget = Paragraph::new(side_lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .title(format!(" {} ", sidebar_tab.title()))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        f.render_widget(side_widget, body_chunks[1]);
    }

    // --- 3. Bottom Input Box ---
    let input_widget = Paragraph::new(format!("> {}_", input))
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .title(if is_busy {
                    " Input (busy — Esc to cancel) "
                } else {
                    " Prompt (@file to attach, /help for commands) "
                })
                .borders(Borders::ALL)
                .border_style(Style::default().fg(if is_busy {
                    Color::Yellow
                } else {
                    Color::Green
                })),
        );
    f.render_widget(input_widget, root[2]);

    // --- 4. Footer Keybindings ---
    let footer = Paragraph::new(Line::from(Span::styled(
        " Enter: Send | PgUp/PgDn/Wheel: Scroll | Ctrl+L: Cycle Ledger/Plan/Sessions | Ctrl+B: Toggle Sidebar | Esc: Cancel | Ctrl+C: Quit ",
        Style::default().fg(Color::DarkGray),
    )));
    f.render_widget(footer, root[3]);

    // --- 5. Centered Approval Modal Overlay ---
    if let Some(req) = pending_approval {
        let area = centered_rect(76, 60, f.area());
        f.render_widget(Clear, area);

        let mut modal_lines = vec![
            Line::from(Span::styled(
                format!("Tool '{}' requests permission:", req.tool_name),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                req.summary.clone(),
                Style::default().fg(Color::White),
            )),
            Line::from(""),
        ];

        if let Some(ref diff) = req.diff_preview {
            for line in diff.lines().take(20) {
                let c = if line.starts_with('+') {
                    Color::Green
                } else if line.starts_with('-') {
                    Color::Red
                } else {
                    Color::Gray
                };
                modal_lines.push(Line::from(Span::styled(
                    line.to_string(),
                    Style::default().fg(c),
                )));
            }
            modal_lines.push(Line::from(""));
        }

        modal_lines.push(Line::from(vec![
            Span::styled(
                " [Y] Approve ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled(
                " [A] Always: this tool class, this session, 24h max ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled(
                " [N] Deny ",
                Style::default()
                    .fg(Color::White)
                    .bg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));

        let modal = Paragraph::new(modal_lines)
            .alignment(Alignment::Left)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" Tool Approval Required ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Yellow)),
            );
        f.render_widget(modal, area);
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
