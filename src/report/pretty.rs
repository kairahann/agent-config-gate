use std::fmt::Write;

use crate::model::{Completeness, ScanReport, Severity};
use crate::report::{strip_c0_controls, RICH_PRETTY_COLS as COLS};
const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const FG_FLAME: &str = "\x1b[38;2;255;90;31m";
const FG_RUST: &str = "\x1b[38;2;184;59;16m";
const BG_RUST: &str = "\x1b[48;2;184;59;16m";
const FG_SMOKE: &str = "\x1b[38;2;244;243;241m";
const FG_TEXT: &str = "\x1b[38;2;210;212;220m";
const FG_GREY: &str = "\x1b[38;2;92;96;105m";
const FG_MUTED: &str = "\x1b[38;2;142;149;162m";
const FG_WARN: &str = "\x1b[38;2;229;169;59m";

const LOGO_ROWS: [&str; 18] = [
    "..........W..........",
    ".........WWW.........",
    "........WWTWW........",
    "WWWW....WTKRW....WWWW",
    "WWWWW...WLFRW...WWWWW",
    ".WWWWW..WLFRW..WWWWW.",
    "..WWWWW.WLFRW.WWWWW..",
    "...WWWW.WLFRW.WWWW...",
    "....WWW.WLFRW.WWW....",
    "....WWW.WLFRW.WWW....",
    "...WWWW.WLFRW.WWWW...",
    "..WWWWW.WLFRW.WWWWW..",
    ".WWWWW..WLFRW..WWWWW.",
    "WWWWW...WLFRW...WWWWW",
    "WWWW....WMBDW....WWWW",
    "........WWBWW........",
    ".........WWW.........",
    "..........W..........",
];

const LOGO_SUBTITLE: &str = "A G E N T   C O N F I G   G A T E";

pub fn render_pretty(report: &ScanReport, color: bool, max_active_bytes: u64) -> String {
    render_pretty_internal(report, color, max_active_bytes, None, false, true)
}

pub(crate) fn render_pretty_for_cli(
    report: &ScanReport,
    color: bool,
    max_active_bytes: u64,
    exit_code: i32,
    is_check: bool,
    show_logo: bool,
) -> String {
    render_pretty_internal(
        report,
        color,
        max_active_bytes,
        Some(exit_code),
        is_check,
        show_logo,
    )
}

fn render_pretty_internal(
    report: &ScanReport,
    color: bool,
    max_active_bytes: u64,
    exit_code: Option<i32>,
    is_check: bool,
    show_logo: bool,
) -> String {
    if !color {
        return render_plain(report, max_active_bytes);
    }
    render_rich(report, max_active_bytes, exit_code, is_check, show_logo)
}

fn unsupported_runtime_notice(report: &ScanReport) -> Option<String> {
    let mut names = Vec::new();
    for src in &report.unmeasured_sources {
        if let Some(raw) = src.strip_prefix("unsupported_runtime_detected:") {
            let clean = strip_c0_controls(raw.trim());
            if !clean.is_empty() && !names.contains(&clean) {
                names.push(clean);
            }
        }
    }
    if names.is_empty() {
        None
    } else {
        Some(format!(
            "Note: detected unsupported runtime config ({}); acg models Antigravity, Claude Code, OpenCode, Cursor, and GitHub Copilot only (pass --runtime <profile> to silence).",
            names.join(", ")
        ))
    }
}

fn unevaluated_profile_notice(report: &ScanReport) -> Option<String> {
    let mut names = Vec::new();
    for src in &report.unmeasured_sources {
        if let Some(raw) = src.strip_prefix("unevaluated_profile:") {
            let clean = strip_c0_controls(raw.trim());
            if !clean.is_empty() && !names.contains(&clean) {
                names.push(clean);
            }
        }
    }
    if names.is_empty() {
        None
    } else {
        Some(format!(
            "Note: detected additional modeled runtime config ({}); --runtime auto evaluated '{}' only (re-run with --runtime <profile> to check each profile).",
            names.join(", "),
            report.runtime.as_str()
        ))
    }
}

fn render_plain(report: &ScanReport, max_active_bytes: u64) -> String {
    let mut out = String::with_capacity(2048);

    let _ = writeln!(
        out,
        "acg v{} ({} / {})",
        strip_c0_controls(&report.tool_version),
        report.runtime.as_str(),
        strip_c0_controls(&report.runtime_profile)
    );
    let _ = writeln!(
        out,
        "Completeness: {} | Prefix: {} B (~{} proxy tok/turn, {:.2}% of {} window)",
        report.completeness.as_str(),
        report.budget.modeled_prefix_bytes,
        report.scenarios.cold_proxy_tokens_per_turn,
        report.scenarios.window_percent_scenario,
        report.scenarios.window_tokens_scenario
    );

    let bar = render_ascii_bar(report.budget.modeled_prefix_bytes, max_active_bytes, 24);
    let _ = writeln!(
        out,
        "Budget bar: {bar} | Rules: {} B | Imports: {} B | Skills: {} B | EstSave: {} B (on-demand: {} B)",
        report.budget.rule_bytes,
        report.budget.import_bytes,
        report.budget.active_skill_modeled_bytes,
        report.budget.est_total_save_bytes,
        report.budget.est_on_demand_save_bytes
    );

    let active_findings = super::active_findings(report);
    let [err_cnt, warn_cnt, info_cnt] = super::severity_counts(active_findings.clone());
    let _ = writeln!(
        out,
        "Findings: {err_cnt} error, {warn_cnt} warn, {info_cnt} info | Suppressed: {} | Skips: {}",
        report.suppressed_count,
        report.skips.len()
    );

    let mut notice = String::new();
    super::limits::write_notice(&mut notice, report);
    if !notice.is_empty() {
        out.push_str(&strip_c0_controls(notice.trim_end()));
        out.push('\n');
    }
    if let Some(scope_note) = unsupported_runtime_notice(report) {
        let _ = writeln!(out, "{scope_note}");
    }
    if let Some(profile_note) = unevaluated_profile_notice(report) {
        let _ = writeln!(out, "{profile_note}");
    }
    if err_cnt + warn_cnt + info_cnt > 0 {
        out.push_str("\nFindings:\n");
        for f in active_findings {
            let loc = format_finding_loc(f);
            let _ = writeln!(
                out,
                "  [{}] {} {} - {}",
                f.severity.as_str(),
                strip_c0_controls(&f.rule_id),
                loc,
                strip_c0_controls(&f.message)
            );
            let _ = writeln!(out, "         Fix: {}", strip_c0_controls(&f.suggestion));
        }
    }

    if !report.skips.is_empty() {
        out.push_str("\nSkips:\n");
        for sk in &report.skips {
            let tag = if sk.security_relevant {
                "SECURITY"
            } else {
                "info"
            };
            let loc = strip_c0_controls(sk.file.as_deref().unwrap_or("<global>"));
            let _ = writeln!(
                out,
                "  [{tag}] {} ({loc}) - {}",
                sk.code.as_str(),
                strip_c0_controls(&sk.reason)
            );
        }
    }

    out
}

fn render_rich(
    report: &ScanReport,
    max_active_bytes: u64,
    exit_code: Option<i32>,
    is_check: bool,
    show_logo: bool,
) -> String {
    let mut out = String::with_capacity(4096);
    let active_findings = super::active_findings(report);
    let [err_cnt, warn_cnt, info_cnt] = super::severity_counts(active_findings.clone());

    render_header_card(
        &mut out,
        report,
        max_active_bytes,
        [err_cnt, warn_cnt, info_cnt],
    );

    if report.truncation.is_some() {
        let mut notice = String::new();
        super::limits::write_notice(&mut notice, report);
        let notice_clean = strip_c0_controls(notice.trim_end());
        if !notice_clean.is_empty() {
            out.push('\n');
            write_box_top(
                &mut out,
                FG_WARN,
                false,
                Some(("[notice] truncated", FG_WARN, true)),
            );
            for line in wrap_chars(&notice_clean, inner_text_width(false)) {
                write_box_row(
                    &mut out,
                    FG_WARN,
                    false,
                    &format!(" {FG_TEXT}{line}{RESET}"),
                    1 + char_len(&line),
                );
            }
            write_box_bot(&mut out, FG_WARN, false);
        }
    }

    if let Some(scope_note) = unsupported_runtime_notice(report) {
        out.push('\n');
        write_box_top(
            &mut out,
            FG_GREY,
            false,
            Some(("[info] scope notice", FG_MUTED, true)),
        );
        for line in wrap_chars(&scope_note, inner_text_width(false)) {
            write_box_row(
                &mut out,
                FG_GREY,
                false,
                &format!(" {FG_MUTED}{line}{RESET}"),
                1 + char_len(&line),
            );
        }
        write_box_bot(&mut out, FG_GREY, false);
    }

    if let Some(profile_note) = unevaluated_profile_notice(report) {
        out.push('\n');
        write_box_top(
            &mut out,
            FG_GREY,
            false,
            Some(("[info] scope notice", FG_MUTED, true)),
        );
        for line in wrap_chars(&profile_note, inner_text_width(false)) {
            write_box_row(
                &mut out,
                FG_GREY,
                false,
                &format!(" {FG_MUTED}{line}{RESET}"),
                1 + char_len(&line),
            );
        }
        write_box_bot(&mut out, FG_GREY, false);
    }

    if err_cnt + warn_cnt + info_cnt > 0 {
        out.push('\n');
        for f in active_findings {
            render_finding_card(&mut out, f);
        }
    }

    if !report.skips.is_empty() {
        out.push('\n');
        for sk in &report.skips {
            render_skip_card(&mut out, sk);
        }
    }

    out.push('\n');
    render_footer_card(
        &mut out,
        exit_code,
        is_check,
        [err_cnt, warn_cnt, info_cnt],
        report.skips.len(),
    );
    if show_logo {
        out.push('\n');
        render_ansi_logo(&mut out);
    }

    out
}

fn render_header_card(
    out: &mut String,
    report: &ScanReport,
    max_active_bytes: u64,
    counts: [usize; 3],
) {
    let [err_cnt, warn_cnt, info_cnt] = counts;
    let ver_raw = strip_c0_controls(&report.tool_version);
    let rt = report.runtime.as_str();
    let prof_raw = strip_c0_controls(&report.runtime_profile);
    let inner_w = COLS - 2;

    write_box_top(out, FG_GREY, false, None);

    // Top identity row: " >|< ACG v{ver}  ·  {rt} / {prof}" ... "OFFLINE · READ-ONLY "
    let right_plain = "OFFLINE · READ-ONLY ";
    let ver = truncate_chars(&ver_raw, 16);
    let prefix_plain = format!(" >|< ACG v{ver}  ·  {rt} / ");
    let avail_prof = inner_w
        .saturating_sub(char_len(&prefix_plain))
        .saturating_sub(char_len(right_plain))
        .saturating_sub(1);
    let prof = truncate_chars(&prof_raw, avail_prof);
    let left_plain = format!("{prefix_plain}{prof}");
    let left_len = char_len(&left_plain);
    let right_len = char_len(right_plain);
    let gap = inner_w.saturating_sub(left_len).saturating_sub(right_len);
    let left_styled = format!(
        " {FG_FLAME}{BOLD}>|< ACG{RESET} {FG_SMOKE}{BOLD}v{ver}{RESET}{FG_MUTED}  ·  {rt} / {prof}{RESET}"
    );
    let right_styled = format!("{FG_TEXT}{BOLD}OFFLINE · READ-ONLY{RESET} ");
    let row1 = format!("{left_styled}{}{right_styled}", " ".repeat(gap));
    write_box_row(out, FG_GREY, false, &row1, left_len + gap + right_len);

    write_box_sep(out, FG_GREY, false);

    // Completeness & prefix row
    let comp_str = report.completeness.as_str();
    let comp_color = match report.completeness {
        Completeness::Complete => FG_SMOKE,
        Completeness::Incomplete => FG_WARN,
    };
    let prefix_num = format_u64_commas(report.budget.modeled_prefix_bytes);
    let tok_num = format_u64_commas(report.scenarios.cold_proxy_tokens_per_turn);
    let comp_plain = format!(
        " Completeness: {comp_str}  |  Prefix: {prefix_num} B (~{tok_num} tok/turn, {:.2}% window)",
        report.scenarios.window_percent_scenario
    );
    if char_len(&comp_plain) <= inner_w {
        let comp_styled = format!(
            " {FG_MUTED}Completeness:{RESET} {comp_color}{BOLD}{comp_str}{RESET}{FG_MUTED}  |  Prefix:{RESET} {FG_SMOKE}{BOLD}{prefix_num} B{RESET}{FG_MUTED} (~{tok_num} tok/turn, {:.2}% window){RESET}",
            report.scenarios.window_percent_scenario
        );
        write_box_row(out, FG_GREY, false, &comp_styled, char_len(&comp_plain));
    } else {
        let trimmed = truncate_chars(&comp_plain, inner_w);
        write_box_row(
            out,
            FG_GREY,
            false,
            &format!("{FG_MUTED}{trimmed}{RESET}"),
            char_len(&trimmed),
        );
    }

    // Two-tone 25-col Budget bar
    let (bar_styled, bar_plain_len) =
        render_unicode_bar(report.budget.modeled_prefix_bytes, max_active_bytes);
    let over_budget = report.budget.modeled_prefix_bytes > max_active_bytes;
    let cur_col = if over_budget { FG_FLAME } else { FG_SMOKE };
    let limit_num = format_u64_commas(max_active_bytes);
    let label_prefix = " Budget bar:   ";
    let label_suffix = format!("  {prefix_num} B / {limit_num} B limit");
    let total_bar_len = char_len(label_prefix) + bar_plain_len + char_len(&label_suffix);
    if total_bar_len <= inner_w {
        let bar_row = format!(
            "{FG_MUTED}{label_prefix}{RESET}{bar_styled}  {cur_col}{BOLD}{prefix_num} B{RESET}{FG_MUTED} / {limit_num} B limit{RESET}"
        );
        write_box_row(out, FG_GREY, false, &bar_row, total_bar_len);
    } else {
        let compact_suffix = format!("  {prefix_num}/{limit_num} B");
        let compact_len = char_len(label_prefix) + bar_plain_len + char_len(&compact_suffix);
        if compact_len <= inner_w {
            let bar_row = format!(
                "{FG_MUTED}{label_prefix}{RESET}{bar_styled}  {cur_col}{BOLD}{prefix_num}/{limit_num} B{RESET}"
            );
            write_box_row(out, FG_GREY, false, &bar_row, compact_len);
        } else {
            let fallback = truncate_chars(
                &format!("{label_prefix}{prefix_num} B / {limit_num} B limit"),
                inner_w,
            );
            write_box_row(
                out,
                FG_GREY,
                false,
                &format!("{FG_MUTED}{fallback}{RESET}"),
                char_len(&fallback),
            );
        }
    }

    // Breakdown row
    let rules_num = format_u64_commas(report.budget.rule_bytes);
    let imports_num = format_u64_commas(report.budget.import_bytes);
    let skills_num = format_u64_commas(report.budget.active_skill_modeled_bytes);
    let save_num = format_u64_commas(report.budget.est_total_save_bytes);
    let bd_body = format!(
        "Rules: {rules_num} B · Imports: {imports_num} B · Skills: {skills_num} B · Save: {save_num} B"
    );
    let bd_indent = if 15 + char_len(&bd_body) < inner_w {
        "               "
    } else {
        " "
    };
    let bd_plain = format!("{bd_indent}{bd_body}");
    if char_len(&bd_plain) <= inner_w {
        let imp_col = if report.budget.import_bytes > max_active_bytes {
            FG_FLAME
        } else {
            FG_TEXT
        };
        let save_col = if report.budget.est_total_save_bytes > 0 {
            FG_WARN
        } else {
            FG_TEXT
        };
        let bd_styled = format!(
            "{bd_indent}{FG_MUTED}Rules:{RESET} {FG_TEXT}{rules_num} B{RESET}{FG_MUTED} · Imports:{RESET} {imp_col}{imports_num} B{RESET}{FG_MUTED} · Skills:{RESET} {FG_TEXT}{skills_num} B{RESET}{FG_MUTED} · Save:{RESET} {save_col}{save_num} B{RESET}"
        );
        write_box_row(out, FG_GREY, false, &bd_styled, char_len(&bd_plain));
    } else {
        let trimmed = truncate_chars(&bd_plain, inner_w);
        write_box_row(
            out,
            FG_GREY,
            false,
            &format!("{FG_MUTED}{trimmed}{RESET}"),
            char_len(&trimmed),
        );
    }

    // Findings summary row
    let err_col = if err_cnt > 0 { FG_FLAME } else { FG_SMOKE };
    let warn_col = if warn_cnt > 0 { FG_WARN } else { FG_MUTED };
    let sum_plain = format!(
        " Findings:     {err_cnt} error · {warn_cnt} warn · {info_cnt} info  |  Suppressed: {}  |  Skips: {}",
        report.suppressed_count,
        report.skips.len()
    );
    if char_len(&sum_plain) <= inner_w {
        let sum_styled = format!(
            " {FG_MUTED}Findings:{RESET}     {err_col}{BOLD}{err_cnt} error{RESET}{FG_GREY} · {RESET}{warn_col}{BOLD}{warn_cnt} warn{RESET}{FG_GREY} · {RESET}{FG_MUTED}{BOLD}{info_cnt} info{RESET}{FG_MUTED}  |  Suppressed: {}  |  Skips: {RESET}{FG_SMOKE}{BOLD}{}{RESET}",
            report.suppressed_count,
            report.skips.len()
        );
        write_box_row(out, FG_GREY, false, &sum_styled, char_len(&sum_plain));
    } else {
        let trimmed = truncate_chars(&sum_plain, inner_w);
        write_box_row(
            out,
            FG_GREY,
            false,
            &format!("{FG_MUTED}{trimmed}{RESET}"),
            char_len(&trimmed),
        );
    }

    write_box_bot(out, FG_GREY, false);
}

fn render_finding_card(out: &mut String, f: &crate::model::Finding) {
    let accent = f.severity == Severity::Error
        && (f.rule_id == "R08a" || f.rule_id == "R12a" || f.rule_id.starts_with("R09"));
    let border_col = if accent { FG_RUST } else { FG_GREY };
    let sev_col = match f.severity {
        Severity::Error => FG_FLAME,
        Severity::Warn => FG_WARN,
        Severity::Info => FG_MUTED,
    };
    let sev_tag = format!("[{}]", f.severity.as_str());
    let rule_id = truncate_chars(&strip_c0_controls(&f.rule_id), 24);
    let loc_raw = format_finding_loc(f);
    let inner_w = COLS - 2 - usize::from(accent);
    // Reserve: "─ " + sev_tag + " " + rule_id + "  " + loc + " " + "─"
    let fixed_prefix_len = 2 + char_len(&sev_tag) + 1 + char_len(&rule_id) + 2;
    let max_loc_len = inner_w.saturating_sub(fixed_prefix_len + 2);
    let loc = truncate_chars(&loc_raw, max_loc_len);
    let loc_col = if accent { FG_FLAME } else { FG_TEXT };
    let loc_bold = if accent { BOLD } else { "" };

    let title_plain = format!(" {sev_tag} {rule_id}  {loc} ");
    let title_styled = format!(
        " {sev_col}{BOLD}{sev_tag}{RESET} {FG_SMOKE}{BOLD}{rule_id}{RESET}  {loc_col}{loc_bold}{loc}{RESET} "
    );
    write_box_top_styled(
        out,
        border_col,
        accent,
        &title_styled,
        char_len(&title_plain),
    );

    let text_w = inner_text_width(accent);
    let msg = strip_c0_controls(&f.message);
    for line in wrap_chars(&msg, text_w) {
        let row = format!(" {FG_TEXT}{line}{RESET}");
        write_box_row(out, border_col, accent, &row, 1 + char_len(&line));
    }

    let sug = strip_c0_controls(&f.suggestion);
    if !sug.is_empty() {
        let fix_text = format!("Fix: {sug}");
        for (i, line) in wrap_chars(&fix_text, text_w).into_iter().enumerate() {
            let styled = if i == 0 {
                if let Some(rest) = line.strip_prefix("Fix:") {
                    format!(" {FG_MUTED}{BOLD}Fix:{RESET}{FG_MUTED}{rest}{RESET}")
                } else {
                    format!(" {FG_MUTED}{line}{RESET}")
                }
            } else {
                format!(" {FG_MUTED}{line}{RESET}")
            };
            write_box_row(out, border_col, accent, &styled, 1 + char_len(&line));
        }
    }

    write_box_bot(out, border_col, accent);
}

fn render_skip_card(out: &mut String, sk: &crate::model::SkipEntry) {
    let accent = sk.security_relevant;
    let border_col = if accent { FG_RUST } else { FG_GREY };
    let tag_col = if accent { FG_FLAME } else { FG_MUTED };
    let tag = if accent { "[SECURITY]" } else { "[info]" };
    let code = sk.code.as_str();
    let loc_raw = strip_c0_controls(sk.file.as_deref().unwrap_or("<global>"));
    let inner_w = COLS - 2 - usize::from(accent);
    // Reserve: "─ " + tag + " SKIP  " + code + " (" + loc + ") ─"
    let fixed_prefix_len = 2 + char_len(tag) + 7 + char_len(code) + 2;
    let max_loc_len = inner_w.saturating_sub(fixed_prefix_len + 3);
    let loc = truncate_chars(&loc_raw, max_loc_len);
    let title_plain = format!(" {tag} SKIP  {code} ({loc}) ");
    let title_styled = format!(
        " {tag_col}{BOLD}{tag}{RESET} {FG_SMOKE}{BOLD}SKIP{RESET}  {FG_TEXT}{code} ({loc}){RESET} "
    );
    write_box_top_styled(
        out,
        border_col,
        accent,
        &title_styled,
        char_len(&title_plain),
    );

    let text_w = inner_text_width(accent);
    let reason = strip_c0_controls(&sk.reason);
    for line in wrap_chars(&reason, text_w) {
        let row = format!(" {FG_TEXT}{line}{RESET}");
        write_box_row(out, border_col, accent, &row, 1 + char_len(&line));
    }

    write_box_bot(out, border_col, accent);
}

fn render_footer_card(
    out: &mut String,
    exit_code: Option<i32>,
    is_check: bool,
    counts: [usize; 3],
    skip_cnt: usize,
) {
    let [err_cnt, warn_cnt, info_cnt] = counts;
    let inner_w = COLS - 2;

    let (border_col, badge_styled, badge_plain, status_col, status_plain) = if is_check {
        match exit_code.unwrap_or(0) {
            1 => (
                FG_FLAME,
                format!("{BG_RUST}{FG_SMOKE}{BOLD} EXIT 1 {RESET}"),
                " EXIT 1 ",
                FG_FLAME,
                "MERGE BLOCKED",
            ),
            2 => (
                FG_WARN,
                format!("{FG_WARN}{BOLD} EXIT 2 {RESET}"),
                " EXIT 2 ",
                FG_WARN,
                "BLOCKED",
            ),
            _ => (
                FG_GREY,
                format!("{FG_SMOKE}{BOLD} EXIT 0 {RESET}"),
                " EXIT 0 ",
                FG_SMOKE,
                "PASS",
            ),
        }
    } else {
        (
            FG_GREY,
            format!("{BG_RUST}{FG_SMOKE}{BOLD} SCAN {RESET}"),
            " SCAN ",
            FG_SMOKE,
            "REPORT COMPLETE",
        )
    };

    let counts_plain =
        format!(" · {err_cnt} error, {warn_cnt} warn, {info_cnt} info, {skip_cnt} skip");
    let right_plain = "0 files modified";
    let left_full_len =
        1 + char_len(badge_plain) + 2 + char_len(status_plain) + char_len(&counts_plain);
    let right_len = char_len(right_plain) + 1;

    write_box_top(out, border_col, false, None);
    if left_full_len + 1 + right_len <= inner_w {
        let gap = inner_w - left_full_len - right_len;
        let row = format!(
            " {badge_styled}  {status_col}{BOLD}{status_plain}{RESET}{FG_TEXT}{counts_plain}{RESET}{}{FG_MUTED}{right_plain}{RESET} ",
            " ".repeat(gap)
        );
        write_box_row(
            out,
            border_col,
            false,
            &row,
            left_full_len + gap + right_len,
        );
    } else if left_full_len < inner_w {
        let row = format!(" {badge_styled}  {status_col}{BOLD}{status_plain}{RESET}{FG_TEXT}{counts_plain}{RESET}");
        write_box_row(out, border_col, false, &row, left_full_len);
    } else {
        let compact = truncate_chars(
            &format!(" {badge_plain}  {status_plain}{counts_plain}"),
            inner_w,
        );
        write_box_row(
            out,
            border_col,
            false,
            &format!("{status_col}{BOLD}{compact}{RESET}"),
            char_len(&compact),
        );
    }
    write_box_bot(out, border_col, false);
}

fn render_ansi_logo(out: &mut String) {
    let logo_pad = " ".repeat((COLS - 21) / 2);
    let mut y = 0usize;
    while y < LOGO_ROWS.len() {
        let top = LOGO_ROWS[y].as_bytes();
        let bot = LOGO_ROWS[y + 1].as_bytes();
        out.push_str(&logo_pad);
        let mut last_fg: Option<&'static str> = None;
        let mut last_bg: Option<&'static str> = None;
        for x in 0..21 {
            let tc = logo_color(top[x]);
            let bc = logo_color(bot[x]);
            match (tc, bc) {
                (None, None) => {
                    if last_fg.is_some() || last_bg.is_some() {
                        out.push_str(RESET);
                        last_fg = None;
                        last_bg = None;
                    }
                    out.push(' ');
                }
                (Some((fg, _)), None) => {
                    if last_bg.is_some() {
                        out.push_str(RESET);
                        last_fg = None;
                        last_bg = None;
                    }
                    if last_fg != Some(fg) {
                        out.push_str(fg);
                        last_fg = Some(fg);
                    }
                    out.push('▀');
                }
                (None, Some((fg, _))) => {
                    if last_bg.is_some() {
                        out.push_str(RESET);
                        last_fg = None;
                        last_bg = None;
                    }
                    if last_fg != Some(fg) {
                        out.push_str(fg);
                        last_fg = Some(fg);
                    }
                    out.push('▄');
                }
                (Some((fg, _)), Some((_, bg))) => {
                    if last_fg != Some(fg) {
                        out.push_str(fg);
                        last_fg = Some(fg);
                    }
                    if last_bg != Some(bg) {
                        out.push_str(bg);
                        last_bg = Some(bg);
                    }
                    out.push('▀');
                }
            }
        }
        if last_fg.is_some() || last_bg.is_some() {
            out.push_str(RESET);
        }
        out.push('\n');
        y += 2;
    }
    let sub_pad = " ".repeat((COLS - char_len(LOGO_SUBTITLE)) / 2);
    let _ = writeln!(out, "{sub_pad}{FG_GREY}{LOGO_SUBTITLE}{RESET}");
}

fn logo_color(code: u8) -> Option<(&'static str, &'static str)> {
    match code {
        b'W' => Some(("\x1b[38;2;244;243;241m", "\x1b[48;2;244;243;241m")), // #F4F3F1
        b'L' => Some(("\x1b[38;2;255;116;61m", "\x1b[48;2;255;116;61m")),   // #FF743D
        b'F' => Some(("\x1b[38;2;255;90;31m", "\x1b[48;2;255;90;31m")),     // #FF5A1F
        b'R' => Some(("\x1b[38;2;117;33;6m", "\x1b[48;2;117;33;6m")),       // #752106
        b'T' => Some(("\x1b[38;2;227;81;27m", "\x1b[48;2;227;81;27m")),     // #E3511B
        b'K' => Some(("\x1b[38;2;125;35;7m", "\x1b[48;2;125;35;7m")),       // #7D2307
        b'M' => Some(("\x1b[38;2;176;55;15m", "\x1b[48;2;176;55;15m")),     // #B0370F
        b'B' => Some(("\x1b[38;2;255;138;87m", "\x1b[48;2;255;138;87m")),   // #FF8A57
        b'D' => Some(("\x1b[38;2;105;29;5m", "\x1b[48;2;105;29;5m")),       // #691D05
        _ => None,
    }
}

fn render_unicode_bar(current: u64, limit: u64) -> (String, usize) {
    const BAR_WIDTH: usize = 25;
    if current <= limit && limit > 0 {
        let ratio = (current as f64 / limit as f64).clamp(0.0, 1.0);
        let filled = (ratio * BAR_WIDTH as f64).round() as usize;
        let empty = BAR_WIDTH.saturating_sub(filled);
        let styled = format!(
            "{FG_SMOKE}{}{FG_GREY}{}{RESET}",
            "█".repeat(filled),
            "░".repeat(empty)
        );
        return (styled, BAR_WIDTH);
    }
    if limit == 0 {
        let styled = if current == 0 {
            format!("{FG_GREY}{}{RESET}", "░".repeat(BAR_WIDTH))
        } else {
            format!(
                "{FG_SMOKE}{BOLD}▏{RESET}{FG_FLAME}{}{RESET}",
                "█".repeat(BAR_WIDTH - 1)
            )
        };
        return (styled, BAR_WIDTH);
    }
    let inner_bar = BAR_WIDTH - 1;
    let limit_cols = (((limit as f64 / current as f64) * inner_bar as f64).round() as usize)
        .clamp(1, inner_bar - 1);
    let over_cols = inner_bar - limit_cols;
    let styled = format!(
        "{FG_SMOKE}{}{BOLD}▏{RESET}{FG_FLAME}{}{RESET}",
        "█".repeat(limit_cols),
        "█".repeat(over_cols)
    );
    (styled, BAR_WIDTH)
}

fn inner_text_width(accent: bool) -> usize {
    COLS - 2 - usize::from(accent) - 2
}

fn write_lead(out: &mut String, accent: bool) {
    if accent {
        out.push_str(FG_FLAME);
        out.push_str(BOLD);
        out.push('┃');
        out.push_str(RESET);
    }
}

fn write_box_top(
    out: &mut String,
    border_col: &str,
    accent: bool,
    title: Option<(&str, &str, bool)>,
) {
    if let Some((text, col, is_bold)) = title {
        let bold_seq = if is_bold { BOLD } else { "" };
        let styled = format!(" {col}{bold_seq}{text}{RESET} ");
        write_box_top_styled(out, border_col, accent, &styled, char_len(text) + 2);
        return;
    }
    let inner_w = COLS - 2 - usize::from(accent);
    write_lead(out, accent);
    let _ = writeln!(out, "{border_col}╭{}╮{RESET}", "─".repeat(inner_w));
}

fn write_box_top_styled(
    out: &mut String,
    border_col: &str,
    accent: bool,
    title_styled: &str,
    title_plain_len: usize,
) {
    let inner_w = COLS - 2 - usize::from(accent);
    let rem = inner_w.saturating_sub(1 + title_plain_len);
    write_lead(out, accent);
    let _ = writeln!(
        out,
        "{border_col}╭─{RESET}{title_styled}{border_col}{}╮{RESET}",
        "─".repeat(rem)
    );
}

fn write_box_sep(out: &mut String, border_col: &str, accent: bool) {
    let inner_w = COLS - 2 - usize::from(accent);
    write_lead(out, accent);
    let _ = writeln!(out, "{border_col}├{}┤{RESET}", "─".repeat(inner_w));
}

fn write_box_bot(out: &mut String, border_col: &str, accent: bool) {
    let inner_w = COLS - 2 - usize::from(accent);
    write_lead(out, accent);
    let _ = writeln!(out, "{border_col}╰{}╯{RESET}", "─".repeat(inner_w));
}

fn write_box_row(
    out: &mut String,
    border_col: &str,
    accent: bool,
    content_styled: &str,
    content_plain_len: usize,
) {
    let inner_w = COLS - 2 - usize::from(accent);
    let pad = inner_w.saturating_sub(content_plain_len);
    write_lead(out, accent);
    let _ = writeln!(
        out,
        "{border_col}│{RESET}{content_styled}{}{border_col}│{RESET}",
        " ".repeat(pad)
    );
}

fn format_finding_loc(f: &crate::model::Finding) -> String {
    match (&f.file, f.range) {
        (Some(path), Some(r)) => {
            format!(
                "{}:{}:{}",
                strip_c0_controls(path),
                r.start_line,
                r.start_col
            )
        }
        (Some(path), None) => strip_c0_controls(path),
        (None, _) => "<aggregate>".to_string(),
    }
}

fn char_len(s: &str) -> usize {
    s.chars().count()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = char_len(s);
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn push_word_chunks(
    word: &str,
    max_w: usize,
    lines: &mut Vec<String>,
    cur: &mut String,
    cur_len: &mut usize,
) {
    if char_len(word) <= max_w {
        cur.push_str(word);
        *cur_len = char_len(word);
        return;
    }
    let chars: Vec<char> = word.chars().collect();
    for chunk in chars.chunks(max_w) {
        if chunk.len() == max_w {
            lines.push(chunk.iter().collect());
        } else {
            *cur = chunk.iter().collect();
            *cur_len = chunk.len();
        }
    }
}

fn wrap_chars(text: &str, max_w: usize) -> Vec<String> {
    if max_w == 0 {
        return vec![String::new()];
    }
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut cur_len = 0usize;

    for word in text.split_whitespace() {
        let wlen = char_len(word);
        if cur.is_empty() {
            push_word_chunks(word, max_w, &mut lines, &mut cur, &mut cur_len);
        } else if cur_len + 1 + wlen <= max_w {
            cur.push(' ');
            cur.push_str(word);
            cur_len += 1 + wlen;
        } else {
            lines.push(std::mem::take(&mut cur));
            cur_len = 0;
            push_word_chunks(word, max_w, &mut lines, &mut cur, &mut cur_len);
        }
    }

    if !cur.is_empty() {
        lines.push(cur);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn format_u64_commas(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

fn render_ascii_bar(current: u64, limit: u64, width: usize) -> String {
    let ratio = if limit == 0 {
        1.0
    } else {
        (current as f64 / limit as f64).clamp(0.0, 1.0)
    };
    let filled = (ratio * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);
    format!("[{}{}]", "#".repeat(filled), "-".repeat(empty))
}

#[cfg(test)]
mod tests {
    #[test]
    fn env_supports_rich_color_matrix() {
        assert!(!crate::report::env_supports_rich_color(
            false,
            false,
            Some("xterm-256color"),
            None,
            true
        ));
        assert!(!crate::report::env_supports_rich_color(
            true,
            true,
            Some("xterm-256color"),
            None,
            true
        ));
        for legacy in [
            "", "dumb", "DUMB", "vt100", "vt102", "vt220", "linux", "cons25", "ansi", "cygwin",
        ] {
            assert!(
                !crate::report::env_supports_rich_color(true, false, Some(legacy), None, true),
                "expected legacy TERM={legacy:?} to fall back to plain ASCII"
            );
        }
        for narrow in ["0", "80", "81", " 40 "] {
            assert!(
                !crate::report::env_supports_rich_color(
                    true,
                    false,
                    Some("xterm-256color"),
                    Some(narrow),
                    true
                ),
                "expected narrow COLUMNS={narrow:?} to fall back to plain ASCII"
            );
        }
        for wide_or_ignored in ["82", "120", "", "invalid"] {
            assert!(
                crate::report::env_supports_rich_color(
                    true,
                    false,
                    Some("xterm-256color"),
                    Some(wide_or_ignored),
                    true
                ),
                "expected COLUMNS={wide_or_ignored:?} to keep rich output enabled"
            );
        }
        if cfg!(windows) {
            assert!(!crate::report::env_supports_rich_color(
                true, false, None, None, false
            ));
            assert!(crate::report::env_supports_rich_color(
                true, false, None, None, true
            ));
            assert!(crate::report::env_supports_rich_color(
                true,
                false,
                Some("xterm-256color"),
                None,
                true
            ));
        } else {
            assert!(!crate::report::env_supports_rich_color(
                true, false, None, None, false
            ));
            assert!(crate::report::env_supports_rich_color(
                true,
                false,
                Some("xterm-256color"),
                None,
                false
            ));
        }
    }

    #[test]
    fn env_is_truthy_matrix() {
        for truthy in ["1", "true", "TRUE", "True", "yes", "YES", " 1 "] {
            assert!(crate::report::env_is_truthy(Some(truthy)), "{truthy:?}");
        }
        for falsy in [
            None,
            Some(""),
            Some("0"),
            Some("false"),
            Some("no"),
            Some("2"),
        ] {
            assert!(!crate::report::env_is_truthy(falsy), "{falsy:?}");
        }
    }
}
