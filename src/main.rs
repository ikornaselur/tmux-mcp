mod redact;

use std::collections::HashMap;
use std::future::Future;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use rmcp::{
    ErrorData as McpError, ServerHandler, ServiceExt,
    handler::server::{tool::ToolCallContext, wrapper::Parameters},
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, CancelTaskParams, ContentBlock,
        CreateTaskResult, GetTaskParams, GetTaskResult, ServerCapabilities, ServerConfig,
        UpdateTaskParams,
    },
    service::{RequestContext, RoleServer},
    task_manager::{TaskExit, TaskManager, TaskOptions},
    schemars, tool, tool_handler, tool_router,
    transport::stdio,
};
use serde::Deserialize;
use tokio::process::Command;
use tokio::time::Instant;
use tracing_subscriber::{self, EnvFilter};

use redact::{redact, redact_from};

const MAX_NAME_LEN: usize = 20;
const MAX_CMD_LEN: usize = 16;

/// Lines read above the requested ones, to recognize secrets that begin there.
const REDACT_CONTEXT_LINES: u32 = 200;

const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(250);
const WATCH_HISTORY_LINES: u32 = 2000;
const DEFAULT_WATCH_MAX_LINES: u32 = 50;
const MAX_WATCH_MAX_LINES: u32 = 1000;
const DEFAULT_WATCH_DEBOUNCE_MS: u64 = 2000;
const DEFAULT_WATCH_TIMEOUT_SECS: u64 = 600;
// Claude Code aborts a stdio tool call that sends nothing for 30 minutes.
const MAX_WATCH_TIMEOUT_SECS: u64 = 25 * 60;

#[derive(Clone)]
struct TmuxMcp {
    /// The pane ID (e.g. %47) this server process is running in, from $TMUX_PANE.
    current_pane_id: Option<String>,
    /// Last pane contents returned by watch_pane, keyed by pane ID.
    watch_baselines: Arc<Mutex<HashMap<String, Vec<String>>>>,
    tasks: TaskManager,
}

// -- Helper types and functions --

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let truncated: String = s.chars().take(max.saturating_sub(3)).collect();
        format!("{truncated}...")
    }
}

fn align_columns(rows: &[Vec<String>]) -> Vec<String> {
    if rows.is_empty() {
        return Vec::new();
    }
    let col_count = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    let mut widths = vec![0usize; col_count];
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }
    rows.iter()
        .map(|row| {
            row.iter()
                .enumerate()
                .map(|(i, cell)| {
                    if i + 1 < row.len() {
                        format!("{:width$}", cell, width = widths[i])
                    } else {
                        cell.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("  ")
        })
        .collect()
}

struct PaneInfo {
    pane_index: u32,
    width: u32,
    height: u32,
    current_command: String,
    is_active: bool,
    pane_id: String,
}

async fn fetch_panes(session: &str, window_index: &str) -> Result<Vec<PaneInfo>, String> {
    let target = format!("{session}:{window_index}");
    let format =
        "#{pane_index}\t#{pane_width}\t#{pane_height}\t#{pane_current_command}\t#{?pane_active,1,0}\t#{pane_id}";
    let output = run_tmux(&["list-panes", "-t", &target, "-F", format]).await?;
    let mut panes = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 6 {
            continue;
        }
        panes.push(PaneInfo {
            pane_index: fields[0].parse().unwrap_or(0),
            width: fields[1].parse().unwrap_or(0),
            height: fields[2].parse().unwrap_or(0),
            current_command: fields[3].to_string(),
            is_active: fields[4] == "1",
            pane_id: fields[5].to_string(),
        });
    }
    Ok(panes)
}

// -- Tool parameter types --

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ListSessionsRequest {
    #[schemars(
        description = "When true, show a full tree with sessions, windows, and panes. Defaults to false."
    )]
    verbose: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ListWindowsRequest {
    #[schemars(
        description = "Optional session name to filter by. If omitted, lists windows from all sessions."
    )]
    session: Option<String>,

    #[schemars(
        description = "When true, show pane details beneath each window. Defaults to false."
    )]
    verbose: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct GetPaneContentsRequest {
    #[schemars(
        description = "Target pane. Formats:\n- \"x\" - pane x in current window\n- \"y.x\" - pane x in window y (current session)\n- \"sess:y.x\" - pane x in window y in session sess\nExamples: \"1\", \"5.1\", \"API:5.1\""
    )]
    target: String,

    #[schemars(
        description = "Number of lines of scrollback history to include. 0 means visible area only. Defaults to 0 (visible area only)."
    )]
    scroll_back_lines: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct WatchPaneRequest {
    #[schemars(
        description = "Target pane. Formats:\n- \"x\" - pane x in current window\n- \"y.x\" - pane x in window y (current session)\n- \"sess:y.x\" - pane x in window y in session sess\nExamples: \"1\", \"5.1\", \"API:5.1\""
    )]
    target: String,

    #[schemars(
        description = "Maximum number of new lines to return. If more lines appeared, only the last ones are returned. Defaults to 50, max 1000."
    )]
    max_lines: Option<u32>,

    #[schemars(
        description = "Return only after the pane has had no changes for this many milliseconds. Defaults to 2000."
    )]
    debounce_ms: Option<u64>,

    #[schemars(
        description = "Return after this many seconds even if nothing changed, or if the pane never stopped changing. Defaults to 600, max 1500."
    )]
    timeout_secs: Option<u64>,
}

impl WatchPaneRequest {
    fn timeout_secs(&self) -> u64 {
        self.timeout_secs
            .unwrap_or(DEFAULT_WATCH_TIMEOUT_SECS)
            .clamp(1, MAX_WATCH_TIMEOUT_SECS)
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct GetWindowContentsRequest {
    #[schemars(
        description = "Target window. Formats:\n- \"y\" - window y in current session\n- \"sess:y\" - window y in session sess\nExamples: \"5\", \"API:5\"\nIf omitted, defaults to the current window."
    )]
    target: Option<String>,

    #[schemars(
        description = "Number of lines of scrollback history to include. 0 means visible area only. Defaults to 0 (visible area only)."
    )]
    scroll_back_lines: Option<u32>,
}

// -- Helpers --

async fn run_tmux(args: &[&str]) -> Result<String, String> {
    let output = Command::new("tmux")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| format!("Failed to run tmux: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tmux error: {stderr}"));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Given a pane ID like %47, query tmux for session:window or session:window.pane.
async fn resolve_pane_id(pane_id: &str, format: &str) -> Result<String, String> {
    run_tmux(&["display-message", "-t", pane_id, "-p", format])
        .await
        .map(|s| s.trim().to_string())
}

/// Pane contents with secrets masked.
async fn capture_pane(target: &str, scroll_back: u32) -> String {
    match capture_with_context(target, scroll_back).await {
        Ok((text, from)) => redact_from(&text, from),
        Err(e) => format!("Error capturing {target}: {e}\n"),
    }
}

/// Capture the pane with extra lines above. Returns the text and where the requested part begins,
/// which can be in the middle of a wrapped line.
async fn capture_with_context(target: &str, scroll_back: u32) -> Result<(String, usize), String> {
    let start_line = format!("-{scroll_back}");
    let context_start = format!("-{}", scroll_back.saturating_add(REDACT_CONTEXT_LINES));
    let nanos = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_nanos());
    let marker = format!("tmux-mcp-{nanos}");
    // One tmux call, so that the pane does not change between the two captures.
    let output = run_tmux(&[
        "capture-pane", "-p", "-J", "-t", target, "-S", &start_line, ";",
        "display-message", "-p", "-t", target, &marker, ";",
        "capture-pane", "-p", "-J", "-t", target, "-S", &context_start,
    ])
    .await?;

    let (requested, with_context) = output
        .split_once(&format!("{marker}\n"))
        .ok_or("unexpected output from tmux")?;
    Ok(match with_context.strip_suffix(requested) {
        Some(context) => (with_context.to_string(), context.len()),
        None => (requested.to_string(), 0),
    })
}

async fn capture_for_watch(pane_id: &str) -> Result<Vec<String>, String> {
    let start_line = format!("-{WATCH_HISTORY_LINES}");
    let output = run_tmux(&["capture-pane", "-p", "-J", "-t", pane_id, "-S", &start_line]).await?;
    let mut lines: Vec<String> = output.lines().map(|l| l.trim_end().to_string()).collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    Ok(lines)
}

struct PaneDiff {
    lines: Vec<String>,
    /// No overlap with the old contents was found (screen cleared, TUI redraw, or output
    /// larger than the capture window), so `lines` is the whole new capture.
    redrawn: bool,
}

/// Number of leading lines of `new` that continue the longest possible tail of `old`.
fn overlap_len(old: &[String], new: &[String]) -> Option<usize> {
    (0..old.len())
        .map(|start| &old[start..])
        .find(|tail| new.starts_with(tail))
        .map(|tail| tail.len())
}

fn diff_lines(old: &[String], new: &[String]) -> PaneDiff {
    // The last line is often edited in place, e.g. a command typed at a shell prompt.
    for base in [old, &old[..old.len().saturating_sub(1)]] {
        let overlap = if base.is_empty() { Some(0) } else { overlap_len(base, new) };
        if let Some(n) = overlap {
            return PaneDiff { lines: new[n..].to_vec(), redrawn: false };
        }
    }
    PaneDiff { lines: new.to_vec(), redrawn: true }
}

/// The last `count` lines with secrets masked. The lines before them serve as context.
fn redact_last_lines(lines: &[String], count: usize) -> Vec<String> {
    let redacted = redact(&lines.join("\n"));
    redacted.split('\n').skip(lines.len() - count).map(String::from).collect()
}

fn format_diff(target: &str, diff: &PaneDiff, max_lines: usize) -> String {
    let total = diff.lines.len();
    let shown = &diff.lines[total.saturating_sub(max_lines)..];
    let mut header = if diff.redrawn {
        format!("=== {target}: screen redrawn")
    } else {
        format!("=== {target}: {total} new line{}", if total == 1 { "" } else { "s" })
    };
    if shown.len() < total {
        header.push_str(&format!(", showing last {}", shown.len()));
    }
    header.push_str(" ===\n");
    header + &shown.join("\n")
}

// -- Tool implementations --

#[tool_router]
impl TmuxMcp {
    fn new() -> Self {
        let current_pane_id = std::env::var("TMUX_PANE").ok();
        Self {
            current_pane_id,
            watch_baselines: Arc::default(),
            tasks: TaskManager::new(),
        }
    }

    /// Resolve a pane target ("x", "y.x" or "sess:y.x") to "sess:window.pane".
    async fn resolve_pane_target(&self, target: &str) -> Result<String, String> {
        let t = target.trim().to_string();

        let resolved = if t.contains(':') {
            // "sess:y.x" - fully qualified
            if !t.contains('.') {
                return Err(format!("Invalid target \"{t}\": expected \"sess:window.pane\" but no pane specifier found. Use get_window_contents to read an entire window."));
            }
            t
        } else if t.contains('.') {
            // "y.x" - window.pane, prepend current session
            let Some(pane_id) = &self.current_pane_id else {
                return Err("Not running inside tmux".into());
            };
            let session = resolve_pane_id(pane_id, "#{session_name}").await?;
            format!("{session}:{t}")
        } else {
            // "x" - bare pane index, prepend current session:window
            let Some(pane_id) = &self.current_pane_id else {
                return Err("Not running inside tmux".into());
            };
            let current_window =
                resolve_pane_id(pane_id, "#{session_name}:#{window_index}").await?;
            format!("{current_window}.{t}")
        };

        Ok(resolved)
    }

    #[tool(
        description = "List all tmux sessions with their properties. Set verbose=true for a full tree showing sessions, windows, and panes."
    )]
    async fn list_sessions(
        &self,
        Parameters(req): Parameters<ListSessionsRequest>,
    ) -> String {
        let verbose = req.verbose.unwrap_or(false);

        let format =
            "#{session_name}\t#{session_windows}\t#{?session_attached,attached,detached}";
        let output = match run_tmux(&["list-sessions", "-F", format]).await {
            Ok(o) => o,
            Err(e) => return e,
        };

        struct SessionRow {
            name: String,
            window_count: String,
            state: String,
        }

        let sessions: Vec<SessionRow> = output
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split('\t').collect();
                if f.len() < 3 {
                    return None;
                }
                Some(SessionRow {
                    name: f[0].to_string(),
                    window_count: f[1].to_string(),
                    state: f[2].to_string(),
                })
            })
            .collect();

        if !verbose {
            let rows: Vec<Vec<String>> = sessions
                .iter()
                .map(|s| {
                    vec![
                        truncate(&s.name, MAX_NAME_LEN),
                        format!("({})", s.state),
                        format!(
                            "{} window{}",
                            s.window_count,
                            if s.window_count == "1" { "" } else { "s" }
                        ),
                    ]
                })
                .collect();
            return align_columns(&rows).join("\n");
        }

        // Verbose: full tree
        let mut out = String::new();
        for session in &sessions {
            let wcount: u32 = session.window_count.parse().unwrap_or(0);
            out.push_str(&format!(
                "{} ({})  {} window{}\n",
                truncate(&session.name, MAX_NAME_LEN),
                session.state,
                wcount,
                if wcount == 1 { "" } else { "s" }
            ));

            // Fetch windows for this session
            let win_format = "#{window_index}\t#{window_name}\t#{window_panes}";
            let wins = match run_tmux(&[
                "list-windows",
                "-t",
                &format!("{}:", session.name),
                "-F",
                win_format,
            ])
            .await
            {
                Ok(w) => w,
                Err(_) => continue,
            };

            for win_line in wins.lines() {
                let wf: Vec<&str> = win_line.split('\t').collect();
                if wf.len() < 3 {
                    continue;
                }
                let win_idx = wf[0];
                let win_name = wf[1];
                let pane_count: u32 = wf[2].parse().unwrap_or(0);

                out.push_str(&format!(
                    "  {}:  {}  {} pane{}\n",
                    win_idx,
                    truncate(&redact(win_name), MAX_NAME_LEN),
                    pane_count,
                    if pane_count == 1 { "" } else { "s" }
                ));

                // Fetch panes
                let panes = match fetch_panes(&session.name, win_idx).await {
                    Ok(p) => p,
                    Err(_) => continue,
                };

                let pane_rows: Vec<Vec<String>> = panes
                    .iter()
                    .map(|p| {
                        let mut cols = vec![
                            format!("    .{}", p.pane_index),
                            format!("{}x{}", p.width, p.height),
                            truncate(&p.current_command, MAX_CMD_LEN),
                        ];
                        let mut suffix = String::new();
                        if p.is_active {
                            suffix.push_str("(active)");
                        }
                        if self.current_pane_id.as_deref() == Some(p.pane_id.as_str()) {
                            if !suffix.is_empty() {
                                suffix.push_str("  ");
                            }
                            suffix.push_str("<-- current");
                        }
                        if !suffix.is_empty() {
                            cols.push(suffix);
                        }
                        cols
                    })
                    .collect();

                for line in align_columns(&pane_rows) {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
        }

        out.trim_end().to_string()
    }

    #[tool(
        description = "List tmux windows. Optionally filter by session name. Set verbose=true to include pane details beneath each window."
    )]
    async fn list_windows(
        &self,
        Parameters(req): Parameters<ListWindowsRequest>,
    ) -> String {
        let verbose = req.verbose.unwrap_or(false);

        let format = "#{session_name}\t#{window_index}\t#{window_name}\t#{window_panes}\t#{?window_active,active,}";

        let result = match &req.session {
            Some(session) => {
                let target = format!("{session}:");
                run_tmux(&["list-windows", "-t", &target, "-F", format]).await
            }
            None => run_tmux(&["list-windows", "-a", "-F", format]).await,
        };

        let output = match result {
            Ok(output) => output,
            Err(e) => return e,
        };

        // Resolve current window/pane for markers
        let current_window = match &self.current_pane_id {
            Some(pane_id) => {
                resolve_pane_id(pane_id, "#{session_name}:#{window_index}")
                    .await
                    .ok()
            }
            None => None,
        };

        struct WinRow {
            session: String,
            index: String,
            name: String,
            pane_count: String,
            active: String,
        }

        let windows: Vec<WinRow> = output
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split('\t').collect();
                if f.len() < 5 {
                    return None;
                }
                Some(WinRow {
                    session: f[0].to_string(),
                    index: f[1].to_string(),
                    name: f[2].to_string(),
                    pane_count: f[3].to_string(),
                    active: f[4].to_string(),
                })
            })
            .collect();

        if !verbose {
            let rows: Vec<Vec<String>> = windows
                .iter()
                .map(|w| {
                    let key = format!("{}:{}", w.session, w.index);
                    let pcount: u32 = w.pane_count.parse().unwrap_or(0);
                    let mut cols = vec![
                        key.clone(),
                        truncate(&redact(&w.name), MAX_NAME_LEN),
                        format!(
                            "{} pane{}",
                            pcount,
                            if pcount == 1 { "" } else { "s" }
                        ),
                    ];
                    if w.active == "active" {
                        cols.push("active".to_string());
                    }
                    if current_window.as_deref() == Some(&key) {
                        cols.push("<-- current".to_string());
                    }
                    cols
                })
                .collect();
            return align_columns(&rows).join("\n");
        }

        // Verbose: windows with panes expanded
        let mut out = String::new();
        for w in &windows {
            let key = format!("{}:{}", w.session, w.index);
            let pcount: u32 = w.pane_count.parse().unwrap_or(0);
            let is_current_window = current_window.as_deref() == Some(&key);

            out.push_str(&format!(
                "{}:  {}  {} pane{}",
                key,
                truncate(&redact(&w.name), MAX_NAME_LEN),
                pcount,
                if pcount == 1 { "" } else { "s" }
            ));
            if w.active == "active" {
                out.push_str("  active");
            }
            out.push('\n');

            // Fetch panes if this window is accessible
            let panes = match fetch_panes(&w.session, &w.index).await {
                Ok(p) => p,
                Err(_) => continue,
            };

            let pane_rows: Vec<Vec<String>> = panes
                .iter()
                .map(|p| {
                    let mut cols = vec![
                        format!("  .{}", p.pane_index),
                        format!("{}x{}", p.width, p.height),
                        truncate(&p.current_command, MAX_CMD_LEN),
                    ];
                    let mut suffix = String::new();
                    if p.is_active {
                        suffix.push_str("(active)");
                    }
                    if is_current_window
                        && self.current_pane_id.as_deref() == Some(p.pane_id.as_str())
                    {
                        if !suffix.is_empty() {
                            suffix.push_str("  ");
                        }
                        suffix.push_str("<-- current");
                    }
                    if !suffix.is_empty() {
                        cols.push(suffix);
                    }
                    cols
                })
                .collect();

            for line in align_columns(&pane_rows) {
                out.push_str(&line);
                out.push('\n');
            }
        }

        out.trim_end().to_string()
    }

    #[tool(
        description = "Get the current tmux session name and window that this MCP server is running in."
    )]
    async fn get_current_session(&self) -> String {
        let Some(pane_id) = &self.current_pane_id else {
            return "Not running inside tmux (TMUX_PANE not set)".into();
        };

        match resolve_pane_id(pane_id, "#{session_name}:#{window_index}\t#{window_name}")
            .await
        {
            Ok(info) => {
                let (window, name) = info.split_once('\t').unwrap_or((&info, ""));
                format!("{window} (window: {})", redact(name))
            }
            Err(e) => e,
        }
    }

    #[tool(
        description = "Get the current tmux window index and name that this MCP server is running in."
    )]
    async fn get_current_window(&self) -> String {
        let Some(pane_id) = &self.current_pane_id else {
            return "Not running inside tmux (TMUX_PANE not set)".into();
        };

        match resolve_pane_id(
            pane_id,
            "#{session_name}:#{window_index}\t#{window_name}\t#{window_panes} panes",
        )
        .await
        {
            Ok(info) => match info.split_once('\t') {
                Some((window, rest)) => format!("{window}\t{}", redact(rest)),
                None => info,
            },
            Err(e) => e,
        }
    }

    #[tool(
        description = "Get the contents of a specific tmux pane. Supports scrollback history. Secrets (passwords, tokens, keys) are detected automatically and replaced with ********, so that is not the real value."
    )]
    async fn get_pane_contents(
        &self,
        Parameters(req): Parameters<GetPaneContentsRequest>,
    ) -> String {
        let scroll_back = req.scroll_back_lines.unwrap_or(0);
        let target = match self.resolve_pane_target(&req.target).await {
            Ok(t) => t,
            Err(e) => return e,
        };

        capture_pane(&target, scroll_back).await
    }

    #[tool(
        description = "Wait for new output in a tmux pane. Blocks until the pane changes and then has no further changes for debounce_ms, and returns the new lines. The server remembers what it last returned for each pane, so call it again to keep watching without missing output. The first call for a pane only reports changes made after the call. Secrets (passwords, tokens, keys) are detected automatically and replaced with ********, so that is not the real value."
    )]
    async fn watch_pane(
        &self,
        Parameters(req): Parameters<WatchPaneRequest>,
        ctx: RequestContext<RoleServer>,
    ) -> String {
        self.watch(req, ctx.ct.cancelled())
            .await
            .unwrap_or_else(|| "Watch cancelled".into())
    }

    /// The watch_pane loop. Returns None if `cancelled` resolves first.
    async fn watch(
        &self,
        req: WatchPaneRequest,
        cancelled: impl Future<Output = ()>,
    ) -> Option<String> {
        tokio::pin!(cancelled);
        let max_lines = req
            .max_lines
            .unwrap_or(DEFAULT_WATCH_MAX_LINES)
            .clamp(1, MAX_WATCH_MAX_LINES) as usize;
        let debounce = Duration::from_millis(req.debounce_ms.unwrap_or(DEFAULT_WATCH_DEBOUNCE_MS));
        let timeout_secs = req.timeout_secs();
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);

        let target = match self.resolve_pane_target(&req.target).await {
            Ok(t) => t,
            Err(e) => return Some(e),
        };
        // display-message falls back to the active pane for a missing target; capture-pane errors.
        if let Err(e) = run_tmux(&["capture-pane", "-p", "-t", &target, "-S", "0", "-E", "0"]).await {
            return Some(e);
        }
        let pane_id = match resolve_pane_id(&target, "#{pane_id}").await {
            Ok(id) => id,
            Err(e) => return Some(e),
        };

        let stored = self.watch_baselines.lock().unwrap().get(&pane_id).cloned();
        let baseline = match stored {
            Some(b) => b,
            None => match capture_for_watch(&pane_id).await {
                Ok(b) => {
                    self.watch_baselines
                        .lock()
                        .unwrap()
                        .insert(pane_id.clone(), b.clone());
                    b
                }
                Err(e) => return Some(e),
            },
        };

        let mut latest = baseline.clone();
        let mut last_change: Option<Instant> = None;
        loop {
            tokio::select! {
                _ = &mut cancelled => return None,
                _ = tokio::time::sleep(WATCH_POLL_INTERVAL) => {}
            }

            let current = match capture_for_watch(&pane_id).await {
                Ok(c) => c,
                Err(e) => return Some(e),
            };
            let now = Instant::now();
            if current != latest {
                latest = current;
                last_change = Some(now);
            }

            let settled = last_change.is_some_and(|t| now - t >= debounce);
            if (settled || now >= deadline) && latest != baseline {
                // Compare the real contents, so that a change inside a secret counts too.
                let mut diff = diff_lines(&baseline, &latest);
                diff.lines = redact_last_lines(&latest, diff.lines.len());
                self.watch_baselines
                    .lock()
                    .unwrap()
                    .insert(pane_id.clone(), latest);
                return Some(format_diff(&format!("{target} ({pane_id})"), &diff, max_lines));
            }
            if now >= deadline {
                return Some(format!("=== {target} ({pane_id}): no changes in {timeout_secs}s ==="));
            }
        }
    }

    #[tool(
        description = "Get the contents of all panes in a tmux window. Supports scrollback history. If target is omitted, defaults to the current window. Secrets (passwords, tokens, keys) are detected automatically and replaced with ********, so that is not the real value."
    )]
    async fn get_window_contents(
        &self,
        Parameters(req): Parameters<GetWindowContentsRequest>,
    ) -> String {
        let scroll_back = req.scroll_back_lines.unwrap_or(0);

        let target = match req.target {
            Some(t) if t.contains(':') => t,
            Some(t) => {
                // Bare window index, prepend current session
                let Some(pane_id) = &self.current_pane_id else {
                    return "Not running inside tmux".into();
                };
                match resolve_pane_id(pane_id, "#{session_name}").await {
                    Ok(session) => format!("{session}:{t}"),
                    Err(e) => return e,
                }
            }
            None => {
                let Some(pane_id) = &self.current_pane_id else {
                    return "No target specified and not running inside tmux".into();
                };
                match resolve_pane_id(pane_id, "#{session_name}:#{window_index}").await {
                    Ok(t) => t,
                    Err(e) => return e,
                }
            }
        };

        let pane_format = "#{session_name}:#{window_index}.#{pane_index}\t#{pane_title}\t#{pane_width}x#{pane_height}\t#{?pane_active,active,}";

        let panes = match run_tmux(&["list-panes", "-t", &target, "-F", pane_format]).await {
            Ok(p) => p,
            Err(e) => return e,
        };

        let mut output = String::new();
        for line in panes.lines() {
            let pane_target = line.split('\t').next().unwrap_or("");
            if pane_target.is_empty() {
                continue;
            }

            // Shells often put the running command in the title.
            let fields: Vec<String> = line.split('\t').map(redact).collect();
            let info = fields[1..].join("\t");
            output.push_str(&format!("=== Pane {pane_target} ({pane_target}\t{info}) ===\n"));
            output.push_str(&capture_pane(pane_target, scroll_back).await);
            output.push('\n');
        }
        output
    }
}

#[tool_handler]
impl ServerHandler for TmuxMcp {
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let client_supports_tasks = context
            .client_capabilities()
            .is_some_and(|caps| caps.supports_tasks());
        if request.name == "watch_pane" && client_supports_tasks {
            let req: WatchPaneRequest = serde_json::from_value(serde_json::Value::Object(
                request.arguments.unwrap_or_default(),
            ))
            .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
            let timeout_secs = req.timeout_secs();
            // The task manager fails tasks older than their TTL, so outlive the watch timeout.
            let options = TaskOptions::new().with_ttl_ms((timeout_secs + 60) * 1000);
            let server = self.clone();
            let task = self.tasks.spawn(options, move |task_ctx| {
                Box::pin(async move {
                    match server.watch(req, task_ctx.cancelled()).await {
                        Some(text) => Ok(CallToolResult::success(vec![ContentBlock::text(text)])),
                        None => Err(TaskExit::Cancelled),
                    }
                })
            });
            return Ok(CallToolResponse::Task(CreateTaskResult::new(task)));
        }

        let tcc = ToolCallContext::new(self, request, context);
        Self::tool_router().call(tcc).await
    }

    async fn get_task(
        &self,
        request: GetTaskParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetTaskResult, McpError> {
        Ok(GetTaskResult::new(self.tasks.get_task(&request.task_id)?))
    }

    async fn update_task(
        &self,
        request: UpdateTaskParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.tasks.update_task(&request.task_id, request.input_responses)
    }

    async fn cancel_task(
        &self,
        request: CancelTaskParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.tasks.cancel_task(&request.task_id)
    }

    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools().enable_tasks().build();
        ServerConfig::new(capabilities).with_instructions(
            "MCP server for interacting with tmux sessions, windows, and panes. \
             Use list_sessions to discover sessions, list_windows to see windows, \
             get_pane_contents to read a specific pane, get_window_contents to read all panes in a window, \
             and watch_pane to wait for new output in a pane. \
             Secrets in pane contents are replaced with ********.",
        )
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive(tracing::Level::DEBUG.into()))
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    tracing::info!("Starting tmux-mcp server");

    let service = TmuxMcp::new().serve(stdio()).await.inspect_err(|e| {
        tracing::error!("serving error: {:?}", e);
    })?;

    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(s: &[&str]) -> Vec<String> {
        s.iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn appended_lines() {
        let d = diff_lines(&lines(&["a", "b"]), &lines(&["a", "b", "c", "d"]));
        assert_eq!(d.lines, lines(&["c", "d"]));
        assert!(!d.redrawn);
    }

    #[test]
    fn scrolled_out_of_capture_window() {
        let d = diff_lines(&lines(&["a", "b", "c"]), &lines(&["b", "c", "d"]));
        assert_eq!(d.lines, lines(&["d"]));
        assert!(!d.redrawn);
    }

    #[test]
    fn last_line_edited_in_place() {
        let d = diff_lines(
            &lines(&["out", "$"]),
            &lines(&["out", "$ make", "building", "$"]),
        );
        assert_eq!(d.lines, lines(&["$ make", "building", "$"]));
        assert!(!d.redrawn);
    }

    #[test]
    fn single_prompt_line_baseline() {
        let d = diff_lines(&lines(&["$"]), &lines(&["$ ls", "file", "$"]));
        assert_eq!(d.lines, lines(&["$ ls", "file", "$"]));
        assert!(!d.redrawn);
    }

    #[test]
    fn no_overlap_is_redraw() {
        let d = diff_lines(&lines(&["a", "b"]), &lines(&["x", "y"]));
        assert_eq!(d.lines, lines(&["x", "y"]));
        assert!(d.redrawn);
    }

    #[test]
    fn empty_baseline_returns_everything() {
        let d = diff_lines(&[], &lines(&["x"]));
        assert_eq!(d.lines, lines(&["x"]));
        assert!(!d.redrawn);
    }

    #[test]
    fn format_truncates_to_last_lines() {
        let d = PaneDiff { lines: lines(&["1", "2", "3"]), redrawn: false };
        assert_eq!(format_diff("t", &d, 2), "=== t: 3 new lines, showing last 2 ===\n2\n3");
    }
}
