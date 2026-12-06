//! Built-in Interactive Terminal UI (`unimount tui` via `ratatui` + `crossterm`)
//!
//! Zero-X11 / Zero-Wayland full-keyboard control center compiled directly into the
//! static `musl` `unimount` binary (64-bit & 32-bit `i686`/`armv7`) — ideal for
//! headless Linux servers over SSH, TTY rescue consoles, and tiling WM power users.

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Tabs, Wrap};
use ratatui::Terminal;
use serde_json::{json, Value};
use std::io;
use std::time::{Duration, Instant};

struct TerminalGuard;
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, LeaveAlternateScreen, crossterm::cursor::Show);
    }
}

struct TuiApp {
    tab: usize,
    state: Value,
    table_state: TableState,
    scroll_offset: u16,
    toast: String,
    last_refresh: Instant,
}

impl TuiApp {
    fn new(initial: Value) -> Self {
        let mut app = Self {
            tab: 0,
            state: initial,
            table_state: TableState::default(),
            scroll_offset: 0,
            toast: "Keys: [1-4/Tab/S-Tab] Tabs | [j/k/PgUp/PgDn] Scroll | [m] RW [o] RO [s] CoW [u] Unmount [w] WB [c] Rescue [h] Health [H] Hash [t] fstrim | [a] LVM [A] RAID | [p] Profile [r] Refresh [q/Ctrl+C] Quit".to_string(),
            last_refresh: Instant::now(),
        };
        app.clamp_selection();
        app
    }

    fn partitions(&self) -> Vec<Value> {
        self.state["partitions"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    fn current_table_len(&self) -> usize {
        match self.tab {
            0 => self.partitions().len(),
            1 => self.state["mounted_images"].as_array().map(|a| a.len()).unwrap_or(0),
            _ => 0,
        }
    }

    fn clamp_selection(&mut self) {
        if self.tab <= 1 {
            let len = self.current_table_len();
            if len == 0 {
                self.table_state.select(None);
            } else {
                let idx = self.table_state.selected().unwrap_or(0).min(len - 1);
                self.table_state.select(Some(idx));
            }
        }
    }

    fn switch_tab(&mut self, new_tab: usize) {
        self.tab = new_tab % 4;
        self.scroll_offset = 0;
        self.table_state.select(Some(0));
        self.clamp_selection();
    }

    fn selected_partition(&self) -> Option<Value> {
        let parts = self.partitions();
        let idx = self.table_state.selected()?;
        parts.get(idx).cloned()
    }

    fn selected_image(&self) -> Option<Value> {
        let imgs = self.state["mounted_images"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let idx = self.table_state.selected()?;
        imgs.get(idx).cloned()
    }

    fn move_selection(&mut self, delta: isize) {
        if self.tab >= 2 {
            let next = (self.scroll_offset as isize + delta).clamp(0, 5000) as u16;
            self.scroll_offset = next;
            return;
        }
        let len = self.current_table_len();
        if len == 0 {
            self.table_state.select(None);
            return;
        }
        let cur = self.table_state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(len as isize) as usize;
        self.table_state.select(Some(next));
    }
}

pub fn run_tui<F>(mut call_api: F) -> Result<(), String>
where
    F: FnMut(&str, Value) -> Value,
{
    enable_raw_mode().map_err(|e| format!("Failed enabling TTY raw mode: {}", e))?;
    let mut stdout = io::stdout();
    if let Err(e) = execute!(stdout, EnterAlternateScreen) {
        let _ = disable_raw_mode();
        return Err(e.to_string());
    }
    let _guard = TerminalGuard;

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, LeaveAlternateScreen, crossterm::cursor::Show);
        prev_hook(info);
    }));

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(|e| e.to_string())?;

    let initial = call_api("status", json!({}));
    let mut app = TuiApp::new(initial);

    let loop_res: Result<(), String> = (|| -> Result<(), String> {
        loop {
        terminal
            .draw(|f| draw_ui(f, &mut app))
            .map_err(|e| e.to_string())?;

        if app.last_refresh.elapsed() >= Duration::from_secs(5) {
            app.state = call_api("status", json!({}));
            app.clamp_selection();
            app.last_refresh = Instant::now();
        }

        if event::poll(Duration::from_millis(200)).map_err(|e| e.to_string())? {
            if let Event::Key(key) = event::read().map_err(|e| e.to_string())? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                if ctrl && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C') | KeyCode::Char('q') | KeyCode::Char('Q')) {
                    break;
                }
                if ctrl {
                    continue;
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Tab => app.switch_tab((app.tab + 1) % 4),
                    KeyCode::BackTab => app.switch_tab((app.tab + 3) % 4),
                    KeyCode::Char('1') => app.switch_tab(0),
                    KeyCode::Char('2') => app.switch_tab(1),
                    KeyCode::Char('3') => app.switch_tab(2),
                    KeyCode::Char('4') => app.switch_tab(3),
                    KeyCode::Down | KeyCode::Char('j') => app.move_selection(1),
                    KeyCode::Up | KeyCode::Char('k') => app.move_selection(-1),
                    KeyCode::PageDown => app.move_selection(10),
                    KeyCode::PageUp => app.move_selection(-10),
                    KeyCode::Char('r') => {
                        app.state = call_api("status", json!({ "refresh_engines": true }));
                        app.clamp_selection();
                        app.last_refresh = Instant::now();
                        app.toast = "Refreshed live disk & engine telemetry.".to_string();
                    }
                    KeyCode::Char('p') => {
                        let cur = app.state["mount_profile"].as_str().unwrap_or("normal");
                        let next = match cur {
                            "normal" => "forensic",
                            "forensic" => "minimalist",
                            _ => "normal",
                        };
                        let res = call_api("set_mount_profile", json!({ "profile": next }));
                        app.toast = res["message"].as_str().unwrap_or("Profile switched.").to_string();
                        app.state = call_api("status", json!({}));
                        app.clamp_selection();
                    }
                    KeyCode::Char('m') if app.tab == 0 => {
                        if let Some(p) = app.selected_partition() {
                            let id = p["gpt_uuid"].as_str().unwrap_or("");
                            let res = call_api("mount", json!({ "id": id, "mode": "rw" }));
                            app.toast = res["message"].as_str().unwrap_or("Mount R/W done.").to_string();
                            app.state = call_api("status", json!({}));
                            app.clamp_selection();
                        }
                    }
                    KeyCode::Char('o') if app.tab == 0 => {
                        if let Some(p) = app.selected_partition() {
                            let id = p["gpt_uuid"].as_str().unwrap_or("");
                            let res = call_api("mount", json!({ "id": id, "mode": "ro" }));
                            app.toast = res["message"].as_str().unwrap_or("Mount R/O done.").to_string();
                            app.state = call_api("status", json!({}));
                            app.clamp_selection();
                        }
                    }
                    KeyCode::Char('u') if app.tab == 0 => {
                        if let Some(p) = app.selected_partition() {
                            let id = p["gpt_uuid"].as_str().unwrap_or("");
                            let res = call_api("unmount", json!({ "id": id, "force": false }));
                            app.toast = res["message"].as_str().unwrap_or("Unmount done.").to_string();
                            app.state = call_api("status", json!({}));
                            app.clamp_selection();
                        }
                    }
                    KeyCode::Char('w') if app.tab == 0 => {
                        if let Some(p) = app.selected_partition() {
                            let id = p["gpt_uuid"].as_str().unwrap_or("");
                            let cur_wb = p["rule"]["write_blocker"].as_bool().unwrap_or(false);
                            let res = call_api("toggle_write_blocker", json!({ "id": id, "enabled": !cur_wb }));
                            app.toast = res["message"].as_str().unwrap_or("Toggled Write-Blocker.").to_string();
                            app.state = call_api("status", json!({}));
                            app.clamp_selection();
                        }
                    }
                    KeyCode::Char('h') if app.tab == 0 => {
                        if let Some(p) = app.selected_partition() {
                            let id = p["gpt_uuid"].as_str().unwrap_or("");
                            let res = call_api("health", json!({ "id": id }));
                            app.toast = res["message"].as_str().unwrap_or("Health check done.").to_string();
                        }
                    }
                    KeyCode::Char('t') if app.tab == 0 => {
                        if let Some(p) = app.selected_partition() {
                            let id = p["gpt_uuid"].as_str().unwrap_or("");
                            let res = call_api("fstrim_partition", json!({ "id": id }));
                            app.toast = res["message"].as_str().unwrap_or("fstrim done.").to_string();
                        }
                    }
                    KeyCode::Char('c') if app.tab == 0 => {
                        if let Some(p) = app.selected_partition() {
                            let id = p["gpt_uuid"].as_str().unwrap_or("");
                            let res = call_api("mount_rescue", json!({ "id": id }));
                            app.toast = res["message"].as_str().unwrap_or("OS Rescue processed.").to_string();
                            app.state = call_api("status", json!({}));
                            app.clamp_selection();
                        }
                    }
                    KeyCode::Char('s') if app.tab == 0 => {
                        if let Some(p) = app.selected_partition() {
                            let id = p["gpt_uuid"].as_str().unwrap_or("");
                            let res = call_api("mount_cow_sandbox", json!({ "id": id }));
                            app.toast = res["message"].as_str().unwrap_or("CoW Sandbox processed.").to_string();
                            app.state = call_api("status", json!({}));
                            app.clamp_selection();
                        }
                    }
                    KeyCode::Char('H') if app.tab == 0 => {
                        if let Some(p) = app.selected_partition() {
                            let id = p["gpt_uuid"].as_str().unwrap_or("");
                            let global_forensic = app.state["mount_profile"].as_str() == Some("forensic");
                            let wb = global_forensic || p["rule"]["write_blocker"].as_bool().unwrap_or(false);
                            let res = call_api("hash_device", json!({ "id": id, "require_blkroset": wb, "save_report": true }));
                            app.toast = res["message"].as_str().unwrap_or("Chain-of-Custody hash complete.").to_string();
                        }
                    }
                    KeyCode::Char('u') if app.tab == 1 => {
                        if let Some(im) = app.selected_image() {
                            let id = im["id"].as_str().unwrap_or("");
                            let res = call_api("unmount_image", json!({ "id": id, "overlay_action": "discard" }));
                            app.toast = res["message"].as_str().unwrap_or("Image unmounted.").to_string();
                            app.state = call_api("status", json!({}));
                            app.clamp_selection();
                        }
                    }
                    KeyCode::Char('v') if app.tab == 1 => {
                        if let Some(im) = app.selected_image() {
                            let mp = im["mount_point"].as_str().unwrap_or("");
                            let res = call_api("virtiofs_start", json!({ "target": mp }));
                            app.toast = res["message"].as_str().unwrap_or("virtiofs started.").to_string();
                            app.state = call_api("status", json!({}));
                            app.clamp_selection();
                        }
                    }
                    KeyCode::Char('a') if app.tab == 2 => {
                        let res = call_api("lvm_activate", json!({}));
                        app.toast = res["message"].as_str().unwrap_or("LVM2 activation done.").to_string();
                        app.state = call_api("status", json!({}));
                    }
                    KeyCode::Char('A') if app.tab == 2 => {
                        let res = call_api("raid_assemble_ro", json!({}));
                        app.toast = res["message"].as_str().unwrap_or("Forensic RAID assembly done.").to_string();
                        app.state = call_api("status", json!({}));
                    }
                    _ => {}
                }
            }
        }
        }
        Ok(())
    })();

    let _ = terminal.show_cursor();
    loop_res
}

fn draw_ui(f: &mut ratatui::Frame<'_>, app: &mut TuiApp) {
    let footer_h = if f.area().width < 110 { 4 } else { 3 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(footer_h),
        ])
        .split(f.area());

    let profile = app.state["mount_profile"]
        .as_str()
        .unwrap_or("normal")
        .to_uppercase();
    let running = app.state["engines"]["system_daemon"]["running"]
        .as_bool()
        .unwrap_or(false);
    let alerts_len = app.state["storage_alerts"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);

    let titles = [
        "1: Partitions",
        "2: Images & Overlays",
        "3: LVM / Remote / virtiofs",
        "4: Alerts & Logs",
    ]
    .iter()
    .map(|t| Line::from(Span::styled(*t, Style::default().fg(Color::Cyan))))
    .collect::<Vec<_>>();

    let header_title = format!(
        " UniMount v{} Linux TUI | Daemon: {} | Profile: {} | Alerts: {} ",
        unimount_core::VERSION,
        if running { "ACTIVE" } else { "OFFLINE" },
        profile,
        alerts_len
    );
    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title(header_title))
        .select(app.tab)
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, chunks[0]);

    match app.tab {
        0 => {
            let rows: Vec<Row> = app
                .partitions()
                .into_iter()
                .map(|p| {
                    let dev = p["bsd_name"].as_str().unwrap_or("-").to_string();
                    let mut name = p["resolved_name"].as_str().unwrap_or("-").to_string();
                    if p["usb_bottleneck"].as_bool().unwrap_or(false) {
                        name.push_str(" [USB2]");
                    }
                    if p["luks_tokens"].as_array().map(|a| !a.is_empty()).unwrap_or(false) {
                        name.push_str(" [KEY]");
                    }
                    let fs = p["filesystem"].as_str().unwrap_or("-").to_string();
                    let gb = p["size_bytes"].as_u64().unwrap_or(0) as f64 / (1024.0 * 1024.0 * 1024.0);
                    let sz = format!("{:.1} GB", gb);
                    let wb = p["rule"]["write_blocker"].as_bool().unwrap_or(false);
                    let state = if p["is_host_os_drive"].as_bool().unwrap_or(false) {
                        "HOST-OS".to_string()
                    } else if p["encrypted"].as_bool().unwrap_or(false)
                        && !p["mounted"].as_bool().unwrap_or(false)
                    {
                        "LOCKED".to_string()
                    } else if p["mounted"].as_bool().unwrap_or(false) {
                        if p["read_write"].as_bool().unwrap_or(false) {
                            "RW".to_string()
                        } else if wb {
                            "RO [WB]".to_string()
                        } else {
                            "RO".to_string()
                        }
                    } else if wb {
                        "UNMOUNTED [WB]".to_string()
                    } else {
                        "UNMOUNTED".to_string()
                    };
                    let temp = p["smart_temp_c"]
                        .as_i64()
                        .map(|t| format!("{}°C", t))
                        .unwrap_or_else(|| "-".to_string());
                    let mp = p["mount_point"].as_str().unwrap_or("-").to_string();
                    Row::new(vec![
                        Cell::from(dev),
                        Cell::from(name),
                        Cell::from(fs),
                        Cell::from(sz),
                        Cell::from(state),
                        Cell::from(temp),
                        Cell::from(mp),
                    ])
                })
                .collect();

            let table = Table::new(
                rows,
                [
                    Constraint::Percentage(12),
                    Constraint::Percentage(20),
                    Constraint::Percentage(10),
                    Constraint::Percentage(10),
                    Constraint::Percentage(15),
                    Constraint::Percentage(7),
                    Constraint::Percentage(26),
                ],
            )
            .header(
                Row::new(vec!["DEV", "NAME", "FS", "SIZE", "STATE", "TEMP", "MOUNT POINT"])
                    .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            )
            .block(Block::default().borders(Borders::ALL).title(" Discovered Partitions "))
            .row_highlight_style(Style::default().bg(Color::DarkGray).add_modifier(Modifier::BOLD));
            f.render_stateful_widget(table, chunks[1], &mut app.table_state);
        }
        1 => {
            let imgs = app.state["mounted_images"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let rows: Vec<Row> = imgs
                .into_iter()
                .map(|im| {
                    Row::new(vec![
                        Cell::from(im["file_name"].as_str().unwrap_or("-").to_string()),
                        Cell::from(im["format"].as_str().unwrap_or("-").to_string()),
                        Cell::from(im["engine"].as_str().unwrap_or("-").to_string()),
                        Cell::from(im["mode"].as_str().unwrap_or("-").to_string()),
                        Cell::from(im["mount_point"].as_str().unwrap_or("-").to_string()),
                    ])
                })
                .collect();
            let table = Table::new(
                rows,
                [
                    Constraint::Percentage(24),
                    Constraint::Percentage(12),
                    Constraint::Percentage(18),
                    Constraint::Percentage(14),
                    Constraint::Percentage(32),
                ],
            )
            .header(
                Row::new(vec!["IMAGE", "FORMAT", "ENGINE", "MODE", "MOUNT POINT"])
                    .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            )
            .block(Block::default().borders(Borders::ALL).title(" Active Mounted Images & CoW / RAM Overlays ([u] Unmount | [v] virtiofs) "))
            .row_highlight_style(Style::default().bg(Color::DarkGray).add_modifier(Modifier::BOLD));
            f.render_stateful_widget(table, chunks[1], &mut app.table_state);
        }
        2 => {
            let mut lines: Vec<Line> = Vec::new();
            lines.push(Line::from(Span::styled(
                "LVM2 Volume Groups:",
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )));
            for vg in app.state["lvm_vgs"].as_array().cloned().unwrap_or_default() {
                lines.push(Line::from(format!(
                    "  VG {} | LVs: {} | Attr: {}",
                    vg["name"].as_str().unwrap_or("-"),
                    vg["lv_count"].as_u64().unwrap_or(0),
                    vg["attrs"].as_str().unwrap_or("-")
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Remote Mounts (SSHFS / NBD / Ceph RBD):",
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )));
            for rm in app.state["remote_mounts"].as_array().cloned().unwrap_or_default() {
                lines.push(Line::from(format!(
                    "  [{}] {} -> {} ({})",
                    rm["protocol"].as_str().unwrap_or("-").to_uppercase(),
                    rm["target"].as_str().unwrap_or("-"),
                    rm["mount_point"].as_str().unwrap_or(rm["dev_node"].as_str().unwrap_or("-")),
                    rm["mode"].as_str().unwrap_or("-")
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "QEMU/KVM virtiofs Bridges:",
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )));
            for br in app.state["virtiofs_bridges"].as_array().cloned().unwrap_or_default() {
                lines.push(Line::from(format!(
                    "  tag={} | dir={} | sock={}",
                    br["tag"].as_str().unwrap_or("-"),
                    br["shared_dir"].as_str().unwrap_or("-"),
                    br["socket_path"].as_str().unwrap_or("-")
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Active OS Rescue / Chroot Sessions:",
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )));
            for rs in app.state["rescue_sessions"].as_array().cloned().unwrap_or_default() {
                lines.push(Line::from(format!(
                    "  {} ({}) -> {}",
                    rs["resolved_name"].as_str().unwrap_or("-"),
                    rs["device_node"].as_str().unwrap_or("-"),
                    rs["rescue_root"].as_str().unwrap_or("-")
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Software mdadm RAID Arrays ([A] Forensic Assemble R/O):",
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )));
            for md in app.state["mdadm_arrays"].as_array().cloned().unwrap_or_default() {
                lines.push(Line::from(format!(
                    "  {} ({}) | state={} | members={}",
                    md["device_node"].as_str().unwrap_or("-"),
                    md["level"].as_str().unwrap_or("-"),
                    md["state"].as_str().unwrap_or("-"),
                    md["members"].as_array().map(|a| a.len()).unwrap_or(0)
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Active ddrescue Bad-Sector Clone Jobs:",
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )));
            for cj in app.state["clone_jobs"].as_array().cloned().unwrap_or_default() {
                lines.push(Line::from(format!(
                    "  [{}] {} -> {} ({})",
                    cj["status"].as_str().unwrap_or("-").to_uppercase(),
                    cj["source_device"].as_str().unwrap_or("-"),
                    cj["output_path"].as_str().unwrap_or("-"),
                    cj["message"].as_str().unwrap_or("")
                )));
            }
            let p = Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .scroll((app.scroll_offset, 0))
                .block(Block::default().borders(Borders::ALL).title(" Linux Exclusive Storage & Virtualization ([a] Activate LVM | [A] Forensic RAID R/O | [j/k] Scroll) "));
            f.render_widget(p, chunks[1]);
        }
        _ => {
            let mut lines: Vec<Line> = Vec::new();
            for al in app.state["storage_alerts"].as_array().cloned().unwrap_or_default() {
                lines.push(Line::from(Span::styled(
                    format!(
                        "[ALERT:{}] {} — {}",
                        al["category"].as_str().unwrap_or("kernel"),
                        al["summary"].as_str().unwrap_or(""),
                        al["advice"].as_str().unwrap_or("")
                    ),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )));
            }
            for l in app.state["recent_logs"].as_array().cloned().unwrap_or_default().iter().rev().take(80) {
                lines.push(Line::from(l.as_str().unwrap_or("").to_string()));
            }
            let p = Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .scroll((app.scroll_offset, 0))
                .block(Block::default().borders(Borders::ALL).title(" Kernel /dev/kmsg Alerts & Live Audit Logs ([j/k/PgUp/PgDn] Scroll) "));
            f.render_widget(p, chunks[1]);
        }
    }

    let footer = Paragraph::new(app.toast.as_str())
        .wrap(Wrap { trim: true })
        .style(Style::default().fg(Color::Green))
        .block(Block::default().borders(Borders::ALL).title(" Status & Hotkeys "));
    f.render_widget(footer, chunks[2]);
}
