//! Plain-text rendering for `list` and `who`.

use std::io::IsTerminal;
use std::path::Path;
pub use strayport_core::display::address_label;
use strayport_core::display::{
    display_path, format_bytes, format_duration, home_dir, now_secs, summary,
};
use strayport_core::stale::StaleReport;
use strayport_core::{Listener, ProcessInfo, ProtectionLevel};

pub struct Style {
    color: bool,
}

impl Style {
    pub fn detect() -> Self {
        let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        Self { color }
    }
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    pub fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    pub fn yellow(&self, s: &str) -> String {
        self.paint("33", s)
    }
    pub fn red(&self, s: &str) -> String {
        self.paint("31", s)
    }
    pub fn green(&self, s: &str) -> String {
        self.paint("32", s)
    }
    pub fn cyan(&self, s: &str) -> String {
        self.paint("36", s)
    }
}

pub fn project_label(l: &Listener) -> String {
    match &l.project {
        Some(p) => match p.framework {
            Some(fw) => format!("{} ({})", p.name, fw.label()),
            None => p.name.clone(),
        },
        None => match l.primary() {
            Some(p) if !p.accessible => "(system)".into(),
            _ => String::new(),
        },
    }
}

pub fn path_label(l: &Listener, home: Option<&Path>) -> String {
    l.project
        .as_ref()
        .map(|p| display_path(&p.root, home))
        .unwrap_or_default()
}

pub fn pid_label(l: &Listener) -> String {
    match l.processes.as_slice() {
        [] => String::new(),
        [one] => one.pid.to_string(),
        [first, rest @ ..] => format!("{}+{}", first.pid, rest.len()),
    }
}

/// Word-wrap `text` to `width` columns.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(20);
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        if !cur.is_empty() && cur.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(word);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn truncate(s: &str, width: usize) -> String {
    if s.chars().count() <= width {
        return s.to_string();
    }
    if width <= 1 {
        return "…".chars().take(width).collect();
    }
    let mut out: String = s.chars().take(width - 1).collect();
    out.push('…');
    out
}

/// Width to fit the table into; `None` when piped (no truncation).
fn terminal_width() -> Option<usize> {
    if !std::io::stdout().is_terminal() {
        return None;
    }
    ratatui::crossterm::terminal::size()
        .ok()
        .map(|(w, _)| w as usize)
}

pub fn print_list(listeners: &[&Listener], hidden: usize, duration_us: u64, style: &Style) {
    let home = home_dir();
    let now = now_secs();
    if listeners.is_empty() {
        println!("No listening ports.");
    } else {
        let rows: Vec<[String; 8]> = listeners
            .iter()
            .map(|l| {
                let p = l.primary();
                [
                    l.port.to_string(),
                    address_label(&l.addresses),
                    pid_label(l),
                    p.map(|p| p.name.clone()).unwrap_or_default(),
                    project_label(l),
                    l.memory_bytes().map(format_bytes).unwrap_or_default(),
                    p.and_then(|p| p.start_time)
                        .map(|s| format_duration(now.saturating_sub(s)))
                        .unwrap_or_default(),
                    path_label(l, home.as_deref()),
                ]
            })
            .collect();
        let headers = [
            "PORT", "ADDR", "PID", "PROCESS", "PROJECT", "MEM", "UP", "PATH",
        ];
        let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
        for r in &rows {
            for (i, cell) in r.iter().enumerate() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
        // Cap the free-text columns so the table fits the terminal.
        if let Some(term) = terminal_width() {
            widths[3] = widths[3].min(18);
            widths[4] = widths[4].min(32);
            let fixed: usize = widths[..7].iter().sum::<usize>() + 2 * 7;
            widths[7] = widths[7].min(term.saturating_sub(fixed).max(10));
        }

        // Pad first, then colour, so ANSI codes don't break the alignment.
        let pad = |i: usize, c: &str, last: bool| {
            let t = truncate(c, widths[i]);
            if last {
                t
            } else {
                format!("{:<w$}", t, w = widths[i])
            }
        };
        let header: Vec<String> = headers
            .iter()
            .enumerate()
            .map(|(i, h)| pad(i, h, i == headers.len() - 1))
            .collect();
        println!("{}", style.bold(&header.join("  ")));
        for (l, r) in listeners.iter().zip(rows) {
            let system = l
                .protection
                .as_ref()
                .is_some_and(|p| matches!(p.level, ProtectionLevel::Os | ProtectionLevel::System));
            let cells: Vec<String> = r
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let t = pad(i, c, i == r.len() - 1);
                    match i {
                        _ if system => style.yellow(&t),
                        0 => style.bold(&t),
                        4 => style.cyan(&t),
                        1 | 2 | 7 => style.dim(&t),
                        _ => t,
                    }
                })
                .collect();
            println!("{}", cells.join("  "));
        }
        // One notice per reason (AirPlay holds both 5000 and 7000).
        let mut notices: Vec<(Vec<String>, &str)> = Vec::new();
        for l in listeners {
            if let Some(p) = l.protection.as_ref().filter(|p| p.always_show) {
                match notices.iter_mut().find(|(_, r)| *r == p.reason) {
                    Some((ports, _)) => ports.push(format!(":{}", l.port)),
                    None => notices.push((vec![format!(":{}", l.port)], &p.reason)),
                }
            }
        }
        for (ports, reason) in notices {
            println!();
            println!("{}", style.yellow(&format!("⚠ {}", ports.join(" "))));
            for line in wrap(reason, terminal_width().unwrap_or(100).saturating_sub(2)) {
                println!("  {line}");
            }
        }
    }
    let mut footer = format!(
        "{} listening · scanned in {:.1} ms",
        listeners.len(),
        duration_us as f64 / 1000.0
    );
    if hidden > 0 {
        footer.push_str(&format!(" · {hidden} system hidden (--all to show)"));
    }
    println!("{}", style.dim(&footer));
}

pub fn print_stale(report: &StaleReport, older_than: u64, check_secs: u64, style: &Style) {
    let home = home_dir();
    let now = now_secs();
    if report.servers.is_empty() {
        println!("No forgotten servers.");
    } else {
        println!(
            "{}",
            style.bold(&format!(
                "Forgotten servers ({}) · {}",
                report.servers.len(),
                format_bytes(report.memory_bytes)
            ))
        );
        let rows: Vec<[String; 7]> = report
            .servers
            .iter()
            .map(|s| {
                let l = &s.listener;
                let p = l.primary();
                [
                    format!(":{}", l.port),
                    project_label(l),
                    s.reasons
                        .iter()
                        .map(|r| r.label())
                        .collect::<Vec<_>>()
                        .join(", "),
                    l.memory_bytes().map(format_bytes).unwrap_or_default(),
                    p.and_then(|p| p.start_time)
                        .map(|t| format!("up {}", format_duration(now.saturating_sub(t))))
                        .unwrap_or_default(),
                    l.origin
                        .as_ref()
                        .map(|o| format!("from {}", o.label()))
                        .unwrap_or_default(),
                    path_label(l, home.as_deref()),
                ]
            })
            .collect();
        let mut widths = [0usize; 7];
        for r in &rows {
            for (i, c) in r.iter().enumerate() {
                widths[i] = widths[i].max(c.chars().count());
            }
        }
        for r in rows {
            let cell = |i: usize| format!("{:<w$}", r[i], w = widths[i]);
            println!(
                "  {}  {}  {}  {}  {}  {}  {}",
                style.bold(&cell(0)),
                style.cyan(&cell(1)),
                style.yellow(&cell(2)),
                cell(3),
                cell(4),
                cell(5),
                style.dim(&r[6])
            );
        }
    }
    println!(
        "{}",
        style.dim(&format!(
            "Orphaned: the terminal or tool that started it is gone. Idle: up more than {} with no client connected during a {}-second check.",
            format_duration(older_than),
            check_secs
        ))
    );
}

fn owner_label(p: &ProcessInfo) -> &'static str {
    if !p.accessible {
        "(system)"
    } else if p.owned_by_current_user {
        "you"
    } else {
        "another user"
    }
}

pub fn print_who(l: &Listener, style: &Style) {
    let home = home_dir();
    let now = now_secs();
    println!(
        "{} {}",
        style.bold(&format!("Port {}", l.port)),
        summary(l, home.as_deref(), now)
    );
    let row = |k: &str, v: String| println!("  {:<10} {}", style.dim(k), v);
    row(
        "Address",
        l.addresses
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(", "),
    );
    if let Some(p) = &l.protection {
        let level = match p.level {
            ProtectionLevel::Os => "system service, never stopped",
            ProtectionLevel::System => "protected",
            ProtectionLevel::StaleOnly => "never stale",
        };
        row("Protected", style.yellow(&format!("{level}: {}", p.reason)));
    }
    if let Some(origin) = &l.origin {
        row("From", origin.label());
    }
    for p in &l.processes {
        println!();
        let parent = p
            .parent_pid
            .map(|pp| format!(", parent {pp}"))
            .unwrap_or_default();
        row(
            "Process",
            format!("{} (pid {}{parent})", style.cyan(&p.name), p.pid),
        );
        row("Owner", owner_label(p).to_string());
        if !p.cmd.is_empty() {
            row("Command", p.cmd.join(" "));
        }
        if let Some(exe) = &p.exe {
            row("Exe", display_path(exe, home.as_deref()));
        }
        if let Some(cwd) = &p.cwd {
            row("Cwd", display_path(cwd, home.as_deref()));
        }
        if let Some(m) = p.memory_bytes {
            row("Memory", format_bytes(m));
        }
        if let Some(s) = p.start_time {
            row(
                "Started",
                format!("{} ago", format_duration(now.saturating_sub(s))),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_on_word_boundaries() {
        let lines = wrap(
            "one two three four five six seven eight nine ten eleven",
            20,
        );
        assert!(lines.iter().all(|l| l.chars().count() <= 20));
        assert_eq!(
            lines.join(" "),
            "one two three four five six seven eight nine ten eleven"
        );
    }

    #[test]
    fn truncates_with_ellipsis() {
        assert_eq!(truncate("school-system", 6), "schoo…");
        assert_eq!(truncate("api", 6), "api");
    }
}
