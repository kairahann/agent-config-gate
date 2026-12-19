pub mod json;
pub(crate) mod limits;
pub mod markdown;
pub mod pretty;
pub mod sarif;

use std::io::IsTerminal;

use crate::model::{Finding, ScanReport, Severity};
use crate::parse::markdown::sanitize_url;
use crate::rules::security::redact_secrets_in_text;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Pretty,
    Json,
    Sarif,
    Markdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

fn active_findings(report: &ScanReport) -> impl Iterator<Item = &Finding> + Clone {
    report.findings.iter().filter(|f| !f.suppressed)
}

fn severity_counts<'a>(findings: impl Iterator<Item = &'a Finding>) -> [usize; 3] {
    let mut counts = [0; 3];
    for f in findings {
        let index = match f.severity {
            Severity::Error => 0,
            Severity::Warn => 1,
            Severity::Info => 2,
        };
        counts[index] += 1;
    }
    counts
}

pub(crate) const RICH_PRETTY_COLS: usize = 82;

pub fn should_use_color(choice: ColorChoice) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            let no_color = std::env::var_os("NO_COLOR").is_some();
            let term = std::env::var("TERM").ok();
            let columns = std::env::var("COLUMNS").ok();
            let is_tty = std::io::stdout().is_terminal();
            let win_modern = detect_windows_modern_tty();
            env_supports_rich_color(
                is_tty,
                no_color,
                term.as_deref(),
                columns.as_deref(),
                win_modern,
            )
        }
    }
}

pub(crate) fn env_is_truthy(val: Option<&str>) -> bool {
    val.map(str::trim).is_some_and(|v| {
        v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
    })
}

pub(crate) fn should_show_logo(compact: bool) -> bool {
    !compact && !env_is_truthy(std::env::var("ACG_NO_LOGO").ok().as_deref())
}

pub(crate) fn env_supports_rich_color(
    is_terminal: bool,
    no_color: bool,
    term: Option<&str>,
    columns: Option<&str>,
    windows_modern_tty: bool,
) -> bool {
    if !is_terminal || no_color {
        return false;
    }
    if let Some(cols) = columns.and_then(|raw| raw.trim().parse::<usize>().ok()) {
        if cols < RICH_PRETTY_COLS {
            return false;
        }
    }
    if let Some(t) = term {
        if is_legacy_term(t) {
            return false;
        }
    }
    if cfg!(windows) {
        windows_modern_tty
    } else {
        term.is_some()
    }
}

fn is_legacy_term(term: &str) -> bool {
    let trimmed = term.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("dumb")
        || trimmed.eq_ignore_ascii_case("vt100")
        || trimmed.eq_ignore_ascii_case("vt102")
        || trimmed.eq_ignore_ascii_case("vt220")
        || trimmed.eq_ignore_ascii_case("linux")
        || trimmed.eq_ignore_ascii_case("cons25")
        || trimmed.eq_ignore_ascii_case("ansi")
        || trimmed.eq_ignore_ascii_case("cygwin")
}

#[cfg(windows)]
fn detect_windows_modern_tty() -> bool {
    let has_non_empty = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    let conemu_on = std::env::var("ConEmuANSI")
        .ok()
        .is_some_and(|v| v.eq_ignore_ascii_case("ON"));
    let colorterm_true = std::env::var("COLORTERM").ok().is_some_and(|v| {
        let low = v.to_ascii_lowercase();
        low.contains("truecolor") || low.contains("24bit")
    });
    let modern_term = std::env::var("TERM").ok().is_some_and(|v| {
        let low = v.to_ascii_lowercase();
        !is_legacy_term(&v)
            && (low.contains("256color") || low.contains("direct") || low.contains("xterm"))
    });
    has_non_empty("WT_SESSION")
        || has_non_empty("TERM_PROGRAM")
        || colorterm_true
        || conemu_on
        || modern_term
}

#[cfg(not(windows))]
fn detect_windows_modern_tty() -> bool {
    true
}

/// Global redaction filter (P0-3): sanitizes every URL (userinfo/query/fragment stripped)
/// AND redacts all recognized secret token patterns in a single pass.
pub fn redact_string(input: &str) -> String {
    let urls_clean = sanitize_urls_in_text(input);
    redact_secrets_in_text(&urls_clean)
}

fn sanitize_urls_in_text(input: &str) -> String {
    if !input.contains("://") && !input.contains("//") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while cursor < bytes.len() {
        let Some((start, end)) = find_next_url_span(input, cursor) else {
            out.push_str(&input[cursor..]);
            break;
        };
        out.push_str(&input[cursor..start]);
        let raw_url = &input[start..end];
        out.push_str(&sanitize_url(raw_url));
        cursor = end;
    }
    out
}

fn find_next_url_span(input: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let mut i = from;
    while i + 2 < bytes.len() {
        // Case 1: any RFC 3986 `<scheme>://` (case-insensitive: http, HTTPS, postgres, mysql, redis, etc.)
        if bytes[i] == b':' && bytes[i + 1] == b'/' && bytes[i + 2] == b'/' {
            let mut s = i;
            while s > from
                && (bytes[s - 1].is_ascii_alphanumeric()
                    || matches!(bytes[s - 1], b'+' | b'-' | b'.'))
            {
                s -= 1;
            }
            if s < i && bytes[s].is_ascii_alphabetic() {
                let end = scan_url_end(input, i + 3);
                return Some((s, end));
            }
        }
        // Case 2: protocol-relative `//user:pass@host/...` (must contain `@` in authority)
        if bytes[i] == b'/'
            && bytes[i + 1] == b'/'
            && (i == from || (i > 0 && bytes[i - 1] != b':' && bytes[i - 1] != b'/'))
        {
            let end = scan_url_end(input, i + 2);
            let authority_end = input[i + 2..end]
                .find(['/', '?', '#'])
                .map(|p| i + 2 + p)
                .unwrap_or(end);
            if input[i + 2..authority_end].contains('@') {
                return Some((i, end));
            }
        }
        i += 1;
    }
    None
}

fn scan_url_end(input: &str, start: usize) -> usize {
    let mut end = start;
    for (off, ch) in input[start..].char_indices() {
        if ch.is_whitespace() || matches!(ch, ')' | ']' | '>' | '"' | '\'') {
            break;
        }
        end = start + off + ch.len_utf8();
    }
    end
}

/// Enforces P0-3 global redaction across EVERY repo-derived string in the report before serialization.
pub fn redact_report(report: &mut ScanReport) {
    redact_report_with_literals(report, &[]);
}

/// Enforces global redaction for URLs, provider patterns, AND generic R09b plaintext literals
/// detected anywhere in the scan so cross-rule echoes (e.g. R13b hook paths) never leak credentials.
pub fn redact_report_with_literals(report: &mut ScanReport, raw_literals: &[String]) {
    let mut literals: Vec<&str> = raw_literals
        .iter()
        .map(String::as_str)
        .filter(|s| s.len() >= 6)
        .collect();
    literals.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    literals.dedup();

    let scrub_path = |s: &str| scrub_literals(&redact_string(s), &literals, false);
    let scrub_prose = |s: &str| scrub_literals(&redact_string(s), &literals, true);

    report.runtime_profile = scrub_prose(&report.runtime_profile);
    for src in &mut report.unmeasured_sources {
        *src = scrub_prose(src);
    }
    for skip in &mut report.skips {
        if let Some(ref mut f) = skip.file {
            *f = scrub_path(f);
        }
        skip.reason = scrub_prose(&skip.reason);
    }
    for finding in &mut report.findings {
        if let Some(ref mut f) = finding.file {
            *f = scrub_path(f);
        }
        finding.message = scrub_prose(&finding.message);
        finding.suggestion = scrub_prose(&finding.suggestion);
        for loc in &mut finding.related_locations {
            loc.file = scrub_path(&loc.file);
            loc.message = scrub_prose(&loc.message);
        }
    }
    if let Some(ref mut cmp) = report.compare {
        cmp.baseline_file = scrub_path(&cmp.baseline_file);
        cmp.baseline_schema_version = scrub_prose(&cmp.baseline_schema_version);
    }
}

fn scrub_literals(input: &str, literals: &[&str], prose_mode: bool) -> String {
    if literals.is_empty() {
        return input.to_string();
    }
    let mut out = input.to_string();
    for &lit in literals {
        if prose_mode && lit.len() < 10 && lit.bytes().all(|b| b.is_ascii_lowercase()) {
            // Avoid corrupting static lowercase English template words (e.g. "secret", "config")
            // unless the literal appears inside quotes or path separators.
            let quoted_single = format!("'{lit}'");
            let quoted_double = format!("\"{lit}\"");
            let path_seg = format!("/{lit}");
            if out.contains(&quoted_single) {
                let rep = format!("'***[REDACTED len={}]'", lit.len());
                out = out.replace(&quoted_single, &rep);
            }
            if out.contains(&quoted_double) {
                let rep = format!("\"***[REDACTED len={}]\"", lit.len());
                out = out.replace(&quoted_double, &rep);
            }
            if out.contains(&path_seg) {
                let rep = format!("/***[REDACTED len={}]", lit.len());
                out = out.replace(&path_seg, &rep);
            }
            continue;
        }
        if out.contains(lit) {
            let rep = format!("***[REDACTED len={}]", lit.len());
            out = out.replace(lit, &rep);
        }
    }
    out
}

/// Strips ASCII C0 control chars (incl. ESC `\x1b`) and DEL `\x7f` for terminal/Markdown safety.
pub fn strip_c0_controls(input: &str) -> String {
    if !input.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let cp = ch as u32;
        if (cp < 0x20 && ch != '\t') || cp == 0x7f {
            continue;
        }
        out.push(ch);
    }
    out
}
