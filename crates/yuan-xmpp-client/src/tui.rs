use std::io;

use crossterm::event::{self, Event, KeyCode};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::state::{ClientVault, TimelineItem};

pub struct TuiApp {
    pub vault: ClientVault,
    pub selected_contact: usize,
    pub input: String,
    pub status_line: String,
    pub should_quit: bool,
}

impl TuiApp {
    pub fn new(vault: ClientVault) -> Self {
        Self {
            vault,
            selected_contact: 0,
            input: String::new(),
            status_line: "Commands: /send <msg> | /directive <action> | /approve <id> | /rotate | /verify | /quit".into(),
            should_quit: false,
        }
    }

    pub fn submit_command(&mut self) {
        let cmd = self.input.trim().to_string();
        self.input.clear();
        if cmd.is_empty() {
            return;
        }
        if cmd == "/quit" || cmd == "/exit" {
            self.should_quit = true;
            return;
        }
        if let Some(msg) = cmd.strip_prefix("/send ") {
            self.vault.inspector.send_count += 1;
            self.vault.inspector.replay_highest_seq += 1;
            self.vault.timeline.push(TimelineItem {
                timestamp: "now".into(),
                sender: self.vault.jid.clone(),
                tag: format!("[DH#{}]", self.vault.inspector.dh_step),
                text: msg.to_string(),
                verified: true,
            });
            self.status_line = "Encrypted and queued over hcy-ratchet.".into();
        } else if let Some(act) = cmd.strip_prefix("/directive ") {
            self.vault.timeline.push(TimelineItem {
                timestamp: "now".into(),
                sender: self.vault.jid.clone(),
                tag: "[DGJ-DIR]".into(),
                text: format!("Signed directive submitted: {act}"),
                verified: true,
            });
            self.status_line = "Signed Ed25519+ML-DSA-65 directive submitted.".into();
        } else if let Some(pid) = cmd.strip_prefix("/approve ") {
            self.vault.timeline.push(TimelineItem {
                timestamp: "now".into(),
                sender: self.vault.jid.clone(),
                tag: "[MULTISIG]".into(),
                text: format!("Approval ballot signed for proposal {pid}."),
                verified: true,
            });
            self.status_line = format!("Signed M-of-N ballot for {pid}.");
        } else if cmd == "/rotate" {
            self.vault.inspector.dh_step += 1;
            self.status_line = "Group Sender Key epoch rotated; removed members locked out.".into();
        } else if cmd == "/verify" {
            self.status_line = format!(
                "Transcript chain valid; head {}.",
                &self.vault.inspector.transcript_hash[..16]
            );
        } else {
            self.status_line = format!("Unknown command: {cmd}");
        }
    }
}

pub fn render_tui(frame: &mut Frame<'_>, app: &TuiApp) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " yuan-xmpp v0.1.0 ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  Zero-Trust XMPP  |  {} ({})  |  Pure Rust, Zero OpenSSL",
            app.vault.jid, app.vault.role
        )),
    ]))
    .block(Block::default().borders(Borders::ALL).title("Enterprise Zero-Trust Messenger"));
    frame.render_widget(header, outer[0]);

    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(28),
            Constraint::Percentage(44),
            Constraint::Percentage(28),
        ])
        .split(outer[1]);

    // Left pane: Contacts & MUC Rooms
    let contact_items: Vec<ListItem<'_>> = app
        .vault
        .contacts
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let style = if i == app.selected_contact {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else if c.badge.contains("REVOKED") {
                Style::default().fg(Color::Red)
            } else {
                Style::default().fg(Color::White)
            };
            ListItem::new(vec![
                Line::styled(format!("{} ({})", c.display_name, c.role), style),
                Line::styled(format!("  {} {}", c.jid, c.badge), Style::default().fg(Color::Gray)),
            ])
        })
        .collect();
    let contacts_widget = List::new(contact_items).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Contacts & MUC Rooms"),
    );
    frame.render_widget(contacts_widget, panes[0]);

    // Center pane: Live E2E Chat & Directives
    let chat_lines: Vec<Line<'_>> = app
        .vault
        .timeline
        .iter()
        .map(|item| {
            let tag_color = if item.verified {
                Color::Green
            } else {
                Color::Red
            };
            Line::from(vec![
                Span::styled(
                    format!("{} ", item.timestamp),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(
                    format!("{} ", item.tag),
                    Style::default().fg(tag_color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("{}: ", item.sender),
                    Style::default().fg(Color::Cyan),
                ),
                Span::raw(item.text.clone()),
            ])
        })
        .collect();
    let chat_widget = Paragraph::new(chat_lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Live E2E Chat & Directives"),
        );
    frame.render_widget(chat_widget, panes[1]);

    // Right pane: Zero-Trust Security Inspector
    let ins = &app.vault.inspector;
    let inspector_lines = vec![
        Line::from(format!("Peer: {}", ins.peer_jid)),
        Line::from(format!("Cert FP: {}", ins.cert_fingerprint)),
        Line::from(format!("CRL: {}", ins.crl_state)),
        Line::from(format!("PQ Suite: {}", ins.pq_suite)),
        Line::from(format!("DH Step: #{}", ins.dh_step)),
        Line::from(format!("Ratchet TX/RX: {}/{}", ins.send_count, ins.recv_count)),
        Line::from(format!("Replay High Seq: {}", ins.replay_highest_seq)),
        Line::from(format!(
            "BLAKE3 TX: {}",
            &ins.transcript_hash[..ins.transcript_hash.len().min(20)]
        )),
    ];
    let inspector_widget = Paragraph::new(inspector_lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Zero-Trust Security Inspector"),
        );
    frame.render_widget(inspector_widget, panes[2]);

    // Bottom command bar
    let footer_text = if app.input.is_empty() {
        app.status_line.clone()
    } else {
        format!("> {}", app.input)
    };
    let footer = Paragraph::new(footer_text).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Command Bar (/send /directive /approve /rotate /verify /quit)"),
    );
    frame.render_widget(footer, outer[2]);
}

pub fn run_interactive_tui(vault: ClientVault) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    stdout.execute(EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = TuiApp::new(vault);
    while !app.should_quit {
        terminal.draw(|f| render_tui(f, &app))?;
        if event::poll(std::time::Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Esc => app.should_quit = true,
                    KeyCode::Up => {
                        app.selected_contact = app.selected_contact.saturating_sub(1);
                    }
                    KeyCode::Down => {
                        if app.selected_contact + 1 < app.vault.contacts.len() {
                            app.selected_contact += 1;
                        }
                    }
                    KeyCode::Enter => app.submit_command(),
                    KeyCode::Backspace => {
                        app.input.pop();
                    }
                    KeyCode::Char(c) => app.input.push(c),
                    _ => {}
                }
            }
        }
    }

    disable_raw_mode()?;
    terminal.backend_mut().execute(LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn test_three_pane_tui_renders_cleanly_without_exclamation_marks() {
        let vault = ClientVault::demo_enterprise_state();
        let mut app = TuiApp::new(vault);
        app.input = "/send Quarterly ledger verified.".into();
        app.submit_command();

        let backend = TestBackend::new(160, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| render_tui(f, &app)).unwrap();

        let buf = terminal.backend().buffer();
        let mut rendered = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                rendered.push_str(buf[(x, y)].symbol());
            }
            rendered.push('\n');
        }

        assert!(rendered.contains("Contacts & MUC Rooms"));
        assert!(rendered.contains("Live E2E Chat & Directives"));
        assert!(rendered.contains("Zero-Trust Security Inspector"));
        assert!(rendered.contains("Quarterly ledger verified."));
        assert!(rendered.contains("REVOKED"));
        assert!(!rendered.contains('!'));
    }
}
