//! Interactive TUI. Scanning and killing run on a worker thread that sends
//! results back over a channel, so the UI never blocks.

use crate::output::{address_label, path_label, pid_label, project_label};
use anyhow::Result;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Flex, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};
use ratatui::{DefaultTerminal, Frame};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;
use strayport_core::display::{format_bytes, format_duration, home_dir, now_secs, summary};
use strayport_core::kill::{self, KillOutcome, KillPlan};
use strayport_core::sys::ProcessSource;
use strayport_core::{Config, Listener, ProtectionLevel, Scan, Scanner};

const SCAN_INTERVAL: Duration = Duration::from_secs(2);
/// Brand orange from the logo (xterm-256 colour 214, safe on every terminal).
const ACCENT: Color = Color::Indexed(214);

enum Cmd {
    Refresh,
    Kill(KillPlan),
}

enum Msg {
    Ready { elevated: bool },
    Scan(Scan),
    Status(String),
    Error(String),
}

fn worker(config: Config, cmds: Receiver<Cmd>, msgs: Sender<Msg>) {
    let scanner = Scanner::new(&config);
    let grace = Duration::from_millis(config.kill.grace_period_ms);
    if msgs
        .send(Msg::Ready {
            elevated: scanner.source().is_elevated(),
        })
        .is_err()
    {
        return;
    }
    let send_scan = |msgs: &Sender<Msg>| -> Option<Scan> {
        match scanner.scan().map(crate::demo::filter) {
            Ok(scan) => {
                let _ = msgs.send(Msg::Scan(scan.clone()));
                Some(scan)
            }
            Err(e) => {
                let _ = msgs.send(Msg::Error(e.to_string()));
                None
            }
        }
    };
    send_scan(&msgs);
    loop {
        match cmds.recv_timeout(SCAN_INTERVAL) {
            Ok(Cmd::Refresh) | Err(RecvTimeoutError::Timeout) => {
                send_scan(&msgs);
            }
            Ok(Cmd::Kill(plan)) => {
                let results = kill::execute(scanner.source(), &plan, grace);
                let failed: Vec<String> = results
                    .iter()
                    .filter(|r| {
                        matches!(
                            r.outcome,
                            KillOutcome::PermissionDenied | KillOutcome::StillRunning
                        )
                    })
                    .map(|r| format!("{} (pid {})", r.name, r.pid))
                    .collect();
                let ports: Vec<u16> = plan
                    .targets
                    .iter()
                    .flat_map(|t| t.ports.iter().copied())
                    .collect();
                if let Some(after) = send_scan(&msgs) {
                    let busy = kill::still_listening(&after, &ports);
                    let free: Vec<String> = ports
                        .iter()
                        .filter(|p| !busy.contains(p))
                        .map(|p| format!(":{p}"))
                        .collect();
                    let mut status = String::new();
                    if !free.is_empty() {
                        status.push_str(&format!("Freed {}", free.join(" ")));
                    }
                    if !busy.is_empty() {
                        let b: Vec<String> = busy.iter().map(|p| format!(":{p}")).collect();
                        if !status.is_empty() {
                            status.push_str(" · ");
                        }
                        status.push_str(&format!("still in use: {}", b.join(" ")));
                    }
                    if !failed.is_empty() {
                        status.push_str(&format!(" · could not stop {}", failed.join(", ")));
                    }
                    let _ = msgs.send(Msg::Status(status));
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

enum Mode {
    Normal,
    Filter,
    Confirm { plan: KillPlan, typed: String },
}

struct App {
    scan: Option<Scan>,
    elevated: bool,
    show_all: bool,
    filter: String,
    mode: Mode,
    table: TableState,
    selected_port: Option<u16>,
    status: Option<(String, bool)>,
    cmds: Sender<Cmd>,
}

impl App {
    fn visible(&self) -> Vec<&Listener> {
        let Some(scan) = &self.scan else {
            return Vec::new();
        };
        let needle = self.filter.to_lowercase();
        let home = home_dir();
        scan.listeners
            .iter()
            .filter(|l| self.show_all || !l.is_system())
            .filter(|l| {
                if needle.is_empty() {
                    return true;
                }
                let hay = format!(
                    "{} {} {} {}",
                    l.port,
                    l.processes
                        .iter()
                        .map(|p| p.name.as_str())
                        .collect::<Vec<_>>()
                        .join(" "),
                    project_label(l),
                    path_label(l, home.as_deref())
                )
                .to_lowercase();
                hay.contains(&needle)
            })
            .collect()
    }

    /// Keep the selection on the same port across rescans and filtering.
    fn sync_selection(&mut self) {
        let ports: Vec<u16> = self.visible().iter().map(|l| l.port).collect();
        if ports.is_empty() {
            self.table.select(None);
            return;
        }
        let idx = self
            .selected_port
            .and_then(|p| ports.iter().position(|&x| x == p))
            .unwrap_or_else(|| self.table.selected().unwrap_or(0).min(ports.len() - 1));
        self.table.select(Some(idx));
        self.selected_port = Some(ports[idx]);
    }

    fn move_selection(&mut self, delta: isize) {
        let ports: Vec<u16> = self.visible().iter().map(|l| l.port).collect();
        if ports.is_empty() {
            return;
        }
        let cur = self.table.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, ports.len() as isize - 1) as usize;
        self.table.select(Some(next));
        self.selected_port = Some(ports[next]);
    }

    fn selected(&self) -> Option<&Listener> {
        let port = self.selected_port?;
        self.scan
            .as_ref()?
            .listeners
            .iter()
            .find(|l| l.port == port)
    }

    fn start_kill(&mut self) {
        let (Some(scan), Some(port)) = (&self.scan, self.selected_port) else {
            return;
        };
        // In the TUI, typing the port in the dialog is the explicit opt-in
        // that `--force` + typed confirmation gives on the command line.
        let plan = kill::plan(scan, &[port], true, self.elevated);
        if plan.targets.is_empty() {
            let why = plan
                .refused
                .first()
                .map(|r| r.to_string())
                .unwrap_or_else(|| "nothing to stop".into());
            self.status = Some((why, true));
            return;
        }
        self.mode = Mode::Confirm {
            plan,
            typed: String::new(),
        };
    }

    /// Returns `false` to quit.
    fn on_key(&mut self, code: KeyCode, mods: KeyModifiers) -> bool {
        if code == KeyCode::Char('c') && mods.contains(KeyModifiers::CONTROL) {
            return false;
        }
        if matches!(self.mode, Mode::Normal) {
            // A status message lasts until the next key press.
            self.status = None;
        }
        match &mut self.mode {
            Mode::Normal => match code {
                KeyCode::Char('q') => return false,
                KeyCode::Esc if !self.filter.is_empty() => {
                    self.filter.clear();
                    self.sync_selection();
                }
                KeyCode::Esc => return false,
                KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
                KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
                KeyCode::PageDown => self.move_selection(10),
                KeyCode::PageUp => self.move_selection(-10),
                KeyCode::Home | KeyCode::Char('g') => self.move_selection(-100_000),
                KeyCode::End | KeyCode::Char('G') => self.move_selection(100_000),
                KeyCode::Char('/') => self.mode = Mode::Filter,
                KeyCode::Char('a') => {
                    self.show_all = !self.show_all;
                    self.sync_selection();
                }
                KeyCode::Char('r') => {
                    let _ = self.cmds.send(Cmd::Refresh);
                }
                KeyCode::Char('x') | KeyCode::Delete | KeyCode::Backspace => self.start_kill(),
                _ => {}
            },
            Mode::Filter => {
                match code {
                    KeyCode::Esc => {
                        self.filter.clear();
                        self.mode = Mode::Normal;
                    }
                    KeyCode::Enter => self.mode = Mode::Normal,
                    KeyCode::Backspace => {
                        self.filter.pop();
                    }
                    KeyCode::Char(c) => self.filter.push(c),
                    _ => {}
                }
                self.sync_selection();
            }
            Mode::Confirm { plan, typed } => {
                let needs_typed = plan.ports_needing_typed_confirmation();
                match code {
                    KeyCode::Esc | KeyCode::Char('n') if needs_typed.is_empty() => {
                        self.mode = Mode::Normal
                    }
                    KeyCode::Esc => self.mode = Mode::Normal,
                    KeyCode::Char('y') | KeyCode::Enter if needs_typed.is_empty() => {
                        let plan = std::mem::take(plan);
                        self.status = Some(("Stopping…".into(), false));
                        let _ = self.cmds.send(Cmd::Kill(plan));
                        self.mode = Mode::Normal;
                    }
                    KeyCode::Char(c) if c.is_ascii_digit() && !needs_typed.is_empty() => {
                        typed.push(c)
                    }
                    KeyCode::Backspace => {
                        typed.pop();
                    }
                    KeyCode::Enter => {
                        let ok = needs_typed.iter().all(|p| *typed == p.to_string());
                        if ok {
                            let plan = std::mem::take(plan);
                            self.status = Some(("Stopping…".into(), false));
                            let _ = self.cmds.send(Cmd::Kill(plan));
                        } else {
                            self.status = Some((
                                "Confirmation did not match; nothing was stopped".into(),
                                true,
                            ));
                        }
                        self.mode = Mode::Normal;
                    }
                    _ => {}
                }
            }
        }
        true
    }

    fn on_msg(&mut self, msg: Msg) {
        match msg {
            Msg::Ready { elevated } => self.elevated = elevated,
            Msg::Scan(scan) => {
                self.scan = Some(scan);
                self.sync_selection();
            }
            Msg::Status(s) => self.status = Some((s, false)),
            Msg::Error(e) => self.status = Some((e, true)),
        }
    }
}

pub fn run(config: Config) -> Result<()> {
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let (msg_tx, msg_rx) = mpsc::channel();
    thread::spawn(move || worker(config, cmd_rx, msg_tx));

    let mut app = App {
        scan: None,
        elevated: false,
        show_all: false,
        filter: String::new(),
        mode: Mode::Normal,
        table: TableState::default(),
        selected_port: None,
        status: None,
        cmds: cmd_tx,
    };

    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, &mut app, &msg_rx);
    ratatui::restore();
    result
}

fn event_loop(terminal: &mut DefaultTerminal, app: &mut App, msgs: &Receiver<Msg>) -> Result<()> {
    loop {
        while let Ok(msg) = msgs.try_recv() {
            app.on_msg(msg);
        }
        terminal.draw(|f| draw(f, app))?;
        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press && !app.on_key(key.code, key.modifiers) {
                    return Ok(());
                }
            }
        }
    }
}

fn draw(f: &mut Frame, app: &mut App) {
    let [header, body, detail, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(5),
        Constraint::Length(7),
        Constraint::Length(1),
    ])
    .areas(f.area());

    draw_header(f, app, header);
    draw_table(f, app, body);
    draw_detail(f, app, detail);
    draw_footer(f, app, footer);
    if let Mode::Confirm { plan, typed } = &app.mode {
        draw_confirm(f, plan, typed);
    }
}

fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let mut spans = vec![Span::styled(
        " Strayport ",
        Style::new().fg(Color::Black).bg(ACCENT).bold(),
    )];
    match &app.scan {
        Some(scan) => {
            let shown = app.visible().len();
            let hidden = scan.listeners.iter().filter(|l| l.is_system()).count();
            spans.push(Span::raw(format!("  {shown} listening")));
            if !app.show_all && hidden > 0 {
                spans.push(Span::raw(format!(" · {hidden} system hidden")).dim());
            }
            spans.push(
                Span::raw(format!(
                    " · scan {:.1} ms",
                    scan.duration_us as f64 / 1000.0
                ))
                .dim(),
            );
        }
        None => spans.push(Span::raw("  scanning…").dim()),
    }
    if matches!(app.mode, Mode::Filter) || !app.filter.is_empty() {
        spans.push(Span::raw("   filter: ").dim());
        spans.push(Span::raw(app.filter.clone()).yellow());
        if matches!(app.mode, Mode::Filter) {
            spans.push(Span::raw("▏").yellow());
        }
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_table(f: &mut Frame, app: &mut App, area: Rect) {
    let now = now_secs();
    let home = home_dir();
    let rows: Vec<Row> = app
        .visible()
        .iter()
        .map(|l| {
            let p = l.primary();
            let style = match &l.protection {
                Some(pr) if pr.level == ProtectionLevel::System => Style::new().yellow(),
                _ if l.is_system() => Style::new().dim(),
                _ => Style::new(),
            };
            Row::new(vec![
                Cell::from(l.port.to_string()).bold(),
                Cell::from(address_label(&l.addresses)),
                Cell::from(pid_label(l)),
                Cell::from(p.map(|p| p.name.clone()).unwrap_or_default()),
                Cell::from(project_label(l)).cyan(),
                Cell::from(l.memory_bytes().map(format_bytes).unwrap_or_default()),
                Cell::from(
                    p.and_then(|p| p.start_time)
                        .map(|s| format_duration(now.saturating_sub(s)))
                        .unwrap_or_default(),
                ),
                Cell::from(path_label(l, home.as_deref())).dim(),
            ])
            .style(style)
        })
        .collect();
    let empty = rows.is_empty();
    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(16),
            Constraint::Min(18),
            Constraint::Length(8),
            Constraint::Length(7),
            Constraint::Fill(1),
        ],
    )
    .header(
        Row::new([
            "PORT", "ADDR", "PID", "PROCESS", "PROJECT", "MEM", "UP", "PATH",
        ])
        .style(Style::new().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)),
    )
    .row_highlight_style(
        Style::new()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");
    f.render_stateful_widget(table, area, &mut app.table);
    if empty && app.scan.is_some() {
        let msg = if app.filter.is_empty() {
            "No listening ports. Press a to include system services."
        } else {
            "No ports match the filter."
        };
        let [_, mid, _] = Layout::vertical([
            Constraint::Fill(1),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        f.render_widget(Paragraph::new(msg).dim().centered(), mid);
    }
}

fn draw_detail(f: &mut Frame, app: &App, area: Rect) {
    let block = Block::bordered()
        .title(" Details ")
        .border_style(Style::new().dim());
    let Some(l) = app.selected() else {
        f.render_widget(block, area);
        return;
    };
    let home = home_dir();
    let mut lines = vec![Line::from(vec![
        Span::raw(format!(":{}  ", l.port)).bold(),
        Span::raw(summary(l, home.as_deref(), now_secs())),
    ])];
    if let Some(p) = &l.protection {
        lines.push(Line::from(format!("⚠ {}", p.reason)).yellow());
    }
    for p in &l.processes {
        let cmd = if p.cmd.is_empty() {
            p.name.clone()
        } else {
            p.cmd.join(" ")
        };
        lines.push(Line::from(vec![
            Span::raw(format!("pid {}  ", p.pid)).dim(),
            Span::raw(cmd),
        ]));
    }
    let addrs: Vec<String> = l.addresses.iter().map(|a| a.to_string()).collect();
    lines.push(Line::from(format!("bound on {}", addrs.join(", "))).dim());
    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let line = match (&app.status, &app.mode) {
        (_, Mode::Filter) => Line::from(" type to filter · enter keep · esc clear").dim(),
        (Some((s, true)), _) => Line::from(format!(" {s}")).red(),
        (Some((s, false)), _) => Line::from(format!(" {s}")).green(),
        (None, _) => {
            let all = if app.show_all {
                "hide system"
            } else {
                "show all"
            };
            Line::from(format!(
                " ↑↓ move · x kill · / filter · a {all} · r refresh · q quit"
            ))
            .dim()
        }
    };
    f.render_widget(Paragraph::new(line), area);
}

fn draw_confirm(f: &mut Frame, plan: &KillPlan, typed: &str) {
    let needs_typed = plan.ports_needing_typed_confirmation();
    let mut lines: Vec<Line> = vec![Line::from("This will stop:").bold(), Line::raw("")];
    for t in &plan.targets {
        let ports: Vec<String> = t.ports.iter().map(|p| format!(":{p}")).collect();
        let project = t
            .project
            .as_ref()
            .map(|p| format!(" · {p}"))
            .unwrap_or_default();
        lines.push(Line::from(format!(
            "  {}  {} (pid {}){project}",
            ports.join(" "),
            t.name,
            t.pid
        )));
    }
    for r in &plan.refused {
        lines.push(Line::from(format!("  skip: {r}")).dim());
    }
    lines.push(Line::raw(""));
    if needs_typed.is_empty() {
        lines.push(Line::from("y / enter to confirm · n / esc to cancel").dim());
    } else {
        let port = needs_typed
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(
            Line::from(format!(
                "⚠ Protected system process. Type {port} to confirm:"
            ))
            .yellow(),
        );
        lines.push(Line::from(format!("> {typed}▏")).bold());
        lines.push(Line::from("enter to confirm · esc to cancel").dim());
    }

    let height = lines.len() as u16 + 2;
    let area = centered(f.area(), 70, height);
    f.render_widget(Clear, area);
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::bordered()
                .title(" Kill ")
                .border_style(Style::new().red()),
        ),
        area,
    );
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let [v] = Layout::vertical([Constraint::Length(height)])
        .flex(Flex::Center)
        .areas(area);
    let [h] = Layout::horizontal([Constraint::Length(width.min(area.width))])
        .flex(Flex::Center)
        .areas(v);
    h
}
