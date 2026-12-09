//! Interactive Terminal UI (`unimount tui`) powered by `ratatui` + `crossterm`

use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState};
use ratatui::Terminal;
use serde_json::{json, Value};
use std::io;
use std::time::{Duration, Instant};

struct TerminalCleanupGuard;
impl Drop for TerminalCleanupGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, LeaveAlternateScreen);
    }
}

pub fn run_tui(call_api: impl Fn(&str, Value) -> Value) -> Result<(), String> {
    enable_raw_mode().map_err(|e| format!("Failed enabling raw mode: {}", e))?;
    let _guard = TerminalCleanupGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).map_err(|e| e.to_string())?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(|e| e.to_string())?;

    let mut snap = call_api("status", json!({ "force": true }));
    let mut selected: usize = 0;
    let mut toast = if snap["success"] != true {
        format!(
            "Daemon error: {} (Press [R] to retry or [q]/Ctrl+C to quit)",
            snap["message"].as_str().unwrap_or("unable to contact unimountd")
        )
    } else {
        String::from("Keys: [Up/Down] Select | [m] RW | [r] RO | [u] Unmount | [U] Force | [K] Kill-Eject | [o] Finder | [w] WB | [f] Forensic | [R] Refresh | [q] Quit")
    };
    let mut last_refresh = Instant::now();

    let res: Result<(), String> = (|| {
        loop {
            let parts = snap["partitions"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if selected >= parts.len() && !parts.is_empty() {
                selected = parts.len() - 1;
            }

            terminal
                .draw(|f| {
                    let chunks = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([
                            Constraint::Length(3),
                            Constraint::Min(8),
                            Constraint::Length(5),
                            Constraint::Length(3),
                        ])
                        .split(f.area());

                    let os_ver = snap["capabilities"]["os_version"].as_str().unwrap_or("macOS");
                    let hw = snap["capabilities"]["hardware_class"].as_str().unwrap_or("mac");
                    let prof = snap["mount_profile"].as_str().unwrap_or("normal").to_uppercase();
                    let header_txt = format!(
                        " UniMount macOS Rust v{}  |  macOS {} ({})  |  Profile: {}  |  Partitions: {}  |  Images: {}",
                        unimount_core::VERSION,
                        os_ver,
                        hw,
                        prof,
                        parts.len(),
                        snap["mounted_images"].as_array().map(|a| a.len()).unwrap_or(0)
                    );
                    let header = Paragraph::new(header_txt)
                        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                        .block(Block::default().borders(Borders::ALL).title(" Control Center "));
                    f.render_widget(header, chunks[0]);

                    let rows: Vec<Row> = parts
                        .iter()
                        .map(|p| {
                            let bsd = p["bsd_name"].as_str().unwrap_or("-");
                            let name = p["resolved_name"].as_str().unwrap_or("-");
                            let fs = p["filesystem"].as_str().unwrap_or("-").to_uppercase();
                            let gb = p["size_bytes"].as_u64().unwrap_or(0) as f64 / (1024.0 * 1024.0 * 1024.0);
                            let mounted = p["mounted"].as_bool().unwrap_or(false);
                            let rw = p["read_write"].as_bool().unwrap_or(false);
                            let wb = p["rule"]["write_blocker"].as_bool().unwrap_or(false);
                            let state = if mounted {
                                if rw { "MOUNTED R/W" } else { "MOUNTED R/O" }
                            } else {
                                "UNMOUNTED"
                            };
                            let mp = p["mount_point"].as_str().unwrap_or("");
                            let wb_s = if wb { "0-BIT ON" } else { "-" };
                            Row::new(vec![
                                Cell::from(bsd.to_string()),
                                Cell::from(name.to_string()),
                                Cell::from(fs),
                                Cell::from(format!("{:.1} GB", gb)),
                                Cell::from(state),
                                Cell::from(wb_s),
                                Cell::from(mp.to_string()),
                            ])
                        })
                        .collect();

                    let table = Table::new(
                        rows,
                        [
                            Constraint::Length(10),
                            Constraint::Length(20),
                            Constraint::Length(10),
                            Constraint::Length(10),
                            Constraint::Length(14),
                            Constraint::Length(10),
                            Constraint::Min(18),
                        ],
                    )
                    .header(
                        Row::new(vec!["BSD", "Volume", "FS", "Size", "State", "WB", "Mount Point"])
                            .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                    )
                    .block(Block::default().borders(Borders::ALL).title(" Disks & Partitions "))
                    .row_highlight_style(Style::default().bg(Color::Blue).fg(Color::White).add_modifier(Modifier::BOLD));

                    let mut tstate = TableState::default();
                    if !parts.is_empty() {
                        tstate.select(Some(selected));
                    }
                    f.render_stateful_widget(table, chunks[1], &mut tstate);

                    let logs = snap["recent_logs"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .rev()
                                .take(3)
                                .rev()
                                .filter_map(|v| v.as_str())
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                        .unwrap_or_default();
                    let log_box = Paragraph::new(logs)
                        .style(Style::default().fg(Color::Gray))
                        .block(Block::default().borders(Borders::ALL).title(" Recent Audit Logs "));
                    f.render_widget(log_box, chunks[2]);

                    let footer = Paragraph::new(toast.as_str())
                        .style(Style::default().fg(Color::Green))
                        .block(Block::default().borders(Borders::ALL));
                    f.render_widget(footer, chunks[3]);
                })
                .map_err(|e| e.to_string())?;

            if last_refresh.elapsed() >= Duration::from_secs(5) {
                snap = call_api("status", json!({}));
                last_refresh = Instant::now();
            }

            if event::poll(Duration::from_millis(150)).map_err(|e| e.to_string())? {
                if let Event::Key(k) = event::read().map_err(|e| e.to_string())? {
                    let cur_id = parts
                        .get(selected)
                        .and_then(|p| p["gpt_uuid"].as_str())
                        .unwrap_or("")
                        .to_string();
                    let cur_wb = parts
                        .get(selected)
                        .and_then(|p| p["rule"]["write_blocker"].as_bool())
                        .unwrap_or(false);

                    let cur_mp = parts
                        .get(selected)
                        .and_then(|p| p["mount_point"].as_str())
                        .unwrap_or("")
                        .to_string();

                    if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
                        break;
                    }
                    match k.code {
                        KeyCode::Char('q') | KeyCode::Esc => break,
                        KeyCode::Down | KeyCode::Char('j') => {
                            if !parts.is_empty() {
                                selected = (selected + 1) % parts.len();
                            }
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            if !parts.is_empty() {
                                selected = if selected == 0 { parts.len() - 1 } else { selected - 1 };
                            }
                        }
                        KeyCode::Char('R') => {
                            snap = call_api("status", json!({ "force": true }));
                            toast = if snap["success"] != true {
                                format!("Refresh error: {}", snap["message"].as_str().unwrap_or("failed"))
                            } else {
                                "Refreshed partition status.".to_string()
                            };
                        }
                        KeyCode::Char('m') if !cur_id.is_empty() => {
                            let r = call_api("mount", json!({ "id": cur_id, "mode": "rw" }));
                            toast = r["message"].as_str().unwrap_or("Done").to_string();
                            snap = call_api("status", json!({ "force": true }));
                        }
                        KeyCode::Char('r') if !cur_id.is_empty() => {
                            let r = call_api("mount", json!({ "id": cur_id, "mode": "ro" }));
                            toast = r["message"].as_str().unwrap_or("Done").to_string();
                            snap = call_api("status", json!({ "force": true }));
                        }
                        KeyCode::Char('u') if !cur_id.is_empty() => {
                            let r = call_api("unmount", json!({ "id": cur_id, "force": false }));
                            toast = r["message"].as_str().unwrap_or("Done").to_string();
                            snap = call_api("status", json!({ "force": true }));
                        }
                        KeyCode::Char('U') if !cur_id.is_empty() => {
                            let r = call_api("unmount", json!({ "id": cur_id, "force": true }));
                            toast = r["message"].as_str().unwrap_or("Done").to_string();
                            snap = call_api("status", json!({ "force": true }));
                        }
                        KeyCode::Char('K') if !cur_id.is_empty() => {
                            let r = call_api("kill_locks_and_eject", json!({ "id": cur_id }));
                            toast = r["message"].as_str().unwrap_or("Done").to_string();
                            snap = call_api("status", json!({ "force": true }));
                        }
                        KeyCode::Char('o') if !cur_mp.is_empty() => {
                            let _ = std::process::Command::new("/usr/bin/open").arg(&cur_mp).spawn();
                            toast = format!("Opened {} in Finder.", cur_mp);
                        }
                        KeyCode::Char('w') if !cur_id.is_empty() => {
                            let r = call_api(
                                "toggle_write_blocker",
                                json!({ "gpt_uuid": cur_id, "enabled": !cur_wb }),
                            );
                            toast = r["message"].as_str().unwrap_or("Done").to_string();
                            snap = call_api("status", json!({ "force": true }));
                        }
                        KeyCode::Char('f') => {
                            let cur_p = snap["mount_profile"].as_str().unwrap_or("normal");
                            let next = if cur_p == "forensic" { "normal" } else { "forensic" };
                            let r = call_api("set_mount_profile", json!({ "profile": next }));
                            toast = r["message"].as_str().unwrap_or("Done").to_string();
                            snap = call_api("status", json!({ "force": true }));
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    })();

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    res
}

