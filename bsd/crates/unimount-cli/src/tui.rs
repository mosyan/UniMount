//! Interactive 4-Tab Terminal UI (`ratatui` + `crossterm`) for UniMount BSD Family
//! Works identically over SSH, serial console, tmux, and legacy BSD terminals!

use crossterm::event::{self, Event, KeyCode};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Tabs};
use ratatui::Terminal;
use serde_json::{json, Value};
use std::io;
use std::time::Duration;

pub fn run_tui<F>(mut call_api: F) -> io::Result<()>
where
    F: FnMut(&str, Value) -> Value,
{
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut active_tab: usize = 0;
    let mut selected: usize = 0;
    let mut status_msg = String::from("q: quit | Tab: switch | r: refresh | m: mount | u: unmount");
    let mut state = call_api("status", json!({}));
    let mut doctor_state = call_api("doctor", json!({}));
    let mut logs_state = call_api("logs", json!({ "limit": 80 }));

    let tabs = ["Disks", "Images", "Doctor", "Logs"];

    loop {
        let parts = state["partitions"].as_array().cloned().unwrap_or_default();
        let imgs = state["mounted_images"].as_array().cloned().unwrap_or_default();
        let checks = doctor_state["checks"].as_array().cloned().unwrap_or_default();
        let logs = logs_state["logs"].as_array().cloned().unwrap_or_default();

        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(8),
                    Constraint::Length(3),
                ])
                .split(f.area());

            let tab_titles: Vec<Line> = tabs
                .iter()
                .map(|t| Line::from(Span::styled(*t, Style::default().fg(Color::Cyan))))
                .collect();
            let header = Tabs::new(tab_titles)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(format!(
                            " UniMount BSD TUI ({}) — Profile: {} ",
                            state["bsd_flavor"].as_str().unwrap_or("bsd"),
                            state["mount_profile"].as_str().unwrap_or("normal")
                        )),
                )
                .select(active_tab)
                .highlight_style(
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                );
            f.render_widget(header, chunks[0]);

            match active_tab {
                0 => {
                    let items: Vec<ListItem> = if parts.is_empty() {
                        vec![ListItem::new("No non-system partitions detected (or run as root / start unimountd).")]
                    } else {
                        parts
                            .iter()
                            .enumerate()
                            .map(|(i, p)| {
                                let marker = if i == selected { "> " } else { "  " };
                                let st = if p["mounted"] == true {
                                    format!("MOUNTED ({})", p["mount_point"].as_str().unwrap_or(""))
                                } else {
                                    "UNMOUNTED".to_string()
                                };
                                let line = format!(
                                    "{}{:<10} {:<8} {:<16} {}",
                                    marker,
                                    p["bsd_name"].as_str().unwrap_or(""),
                                    p["filesystem"].as_str().unwrap_or(""),
                                    p["resolved_name"].as_str().unwrap_or(""),
                                    st
                                );
                                let style = if i == selected {
                                    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
                                } else {
                                    Style::default()
                                };
                                ListItem::new(line).style(style)
                            })
                            .collect()
                    };
                    let list = List::new(items)
                        .block(Block::default().borders(Borders::ALL).title(" BSD Partitions "));
                    f.render_widget(list, chunks[1]);
                }
                1 => {
                    let items: Vec<ListItem> = if imgs.is_empty() {
                        vec![ListItem::new("No mounted disk images.")]
                    } else {
                        imgs.iter()
                            .map(|im| {
                                ListItem::new(format!(
                                    "{} [{}] -> {}",
                                    im["file_name"].as_str().unwrap_or(""),
                                    im["format"].as_str().unwrap_or(""),
                                    im["mount_point"].as_str().unwrap_or("")
                                ))
                            })
                            .collect()
                    };
                    let list = List::new(items)
                        .block(Block::default().borders(Borders::ALL).title(" Mounted Images "));
                    f.render_widget(list, chunks[1]);
                }
                2 => {
                    let items: Vec<ListItem> = checks
                        .iter()
                        .map(|c| {
                            let ok = if c["ok"] == true { "[OK]" } else { "[WARN]" };
                            ListItem::new(format!(
                                "{} {} — {}",
                                ok,
                                c["name"].as_str().unwrap_or(""),
                                c["detail"].as_str().unwrap_or("")
                            ))
                        })
                        .collect();
                    let list = List::new(items)
                        .block(Block::default().borders(Borders::ALL).title(" BSD System Doctor "));
                    f.render_widget(list, chunks[1]);
                }
                _ => {
                    let items: Vec<ListItem> = logs
                        .iter()
                        .rev()
                        .take(30)
                        .map(|l| ListItem::new(l.as_str().unwrap_or("").to_string()))
                        .collect();
                    let list = List::new(items)
                        .block(Block::default().borders(Borders::ALL).title(" Recent Daemon Logs "));
                    f.render_widget(list, chunks[1]);
                }
            }

            let footer = Paragraph::new(status_msg.as_str())
                .block(Block::default().borders(Borders::ALL).title(" Status "));
            f.render_widget(footer, chunks[2]);
        })?;

        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Tab | KeyCode::Right => {
                        active_tab = (active_tab + 1) % tabs.len();
                        selected = 0;
                    }
                    KeyCode::BackTab | KeyCode::Left => {
                        active_tab = (active_tab + tabs.len() - 1) % tabs.len();
                        selected = 0;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if !parts.is_empty() && active_tab == 0 {
                            selected = (selected + 1) % parts.len();
                        }
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        if !parts.is_empty() && active_tab == 0 {
                            selected = (selected + parts.len() - 1) % parts.len();
                        }
                    }
                    KeyCode::Char('r') => {
                        state = call_api("status", json!({}));
                        doctor_state = call_api("doctor", json!({}));
                        logs_state = call_api("logs", json!({ "limit": 80 }));
                        status_msg = "Refreshed.".to_string();
                    }
                    KeyCode::Char('m') if active_tab == 0 => {
                        if let Some(p) = parts.get(selected) {
                            let id = p["gpt_uuid"].as_str().unwrap_or("");
                            let res = call_api("mount", json!({ "gpt_uuid": id }));
                            status_msg = res["message"].as_str().unwrap_or("Done").to_string();
                            state = call_api("status", json!({}));
                        }
                    }
                    KeyCode::Char('u') if active_tab == 0 => {
                        if let Some(p) = parts.get(selected) {
                            let id = p["gpt_uuid"].as_str().unwrap_or("");
                            let res = call_api("unmount", json!({ "gpt_uuid": id }));
                            status_msg = res["message"].as_str().unwrap_or("Done").to_string();
                            state = call_api("status", json!({}));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}
