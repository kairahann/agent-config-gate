//! Shared shell invocation, flag, quoting, and env-prefix helpers.

use std::borrow::Cow;

pub(crate) const MAX_ENV_UNWRAP_STEPS: usize = 16;
pub(crate) const MAX_WRAPPER_STEPS: usize = 16;

fn normalize_bin_slice(name: &str) -> &str {
    let name = name.trim_matches(['"', '\'']);
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    if base.len() >= 4 && base.as_bytes()[base.len() - 4..].eq_ignore_ascii_case(b".exe") {
        &base[..base.len() - 4]
    } else {
        base
    }
}

pub(crate) fn is_posix_shell_bin(name: &str) -> bool {
    let base = normalize_bin_slice(name);
    [
        "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "csh", "tcsh",
    ]
    .iter()
    .any(|s| base.eq_ignore_ascii_case(s))
}

pub(crate) fn is_powershell_bin(name: &str) -> bool {
    let base = normalize_bin_slice(name);
    base.eq_ignore_ascii_case("pwsh") || base.eq_ignore_ascii_case("powershell")
}

pub(crate) fn is_cmd_bin(name: &str) -> bool {
    normalize_bin_slice(name).eq_ignore_ascii_case("cmd")
}

pub(crate) fn is_any_shell_bin(name: &str) -> bool {
    is_posix_shell_bin(name) || is_powershell_bin(name) || is_cmd_bin(name)
}

pub(crate) fn is_env_bin(name: &str) -> bool {
    normalize_bin_slice(name).eq_ignore_ascii_case("env")
}

pub(crate) fn is_launch_wrapper_bin(name: &str) -> bool {
    let base = normalize_bin_slice(name);
    [
        "env", "sudo", "timeout", "nice", "nohup", "setsid", "busybox", "command", "exec", "time",
        "stdbuf", "ionice", "xargs", "strace", "doas", "taskset", "flock", "chrt", "unshare",
    ]
    .iter()
    .any(|s| base.eq_ignore_ascii_case(s))
}

fn is_ps_flag_prefix(tok_low: &str, min_prefix: &str, full: &str) -> bool {
    tok_low.len() >= min_prefix.len()
        && tok_low.len() <= full.len()
        && tok_low.starts_with(min_prefix)
        && full.starts_with(tok_low)
}

pub(crate) fn is_shell_cmd_flag(flag: &str, is_powershell: bool) -> bool {
    let low = flag.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "-c" | "-lc" | "-ic" | "/c" | "/k" | "-command"
    ) {
        return true;
    }
    if is_powershell {
        return low == "-c"
            || is_ps_flag_prefix(&low, "-com", "-command")
            || matches!(low.as_str(), "-e" | "-ec" | "-enc")
            || is_ps_flag_prefix(&low, "-en", "-encodedcommand");
    }
    let Some(rest) = low.strip_prefix('-') else {
        return false;
    };
    rest.len() >= 2
        && rest.len() <= 6
        && rest.contains('c')
        && rest.bytes().all(|b| b.is_ascii_lowercase())
}

pub(crate) fn is_shell_two_token_flag(
    shell_base_low: &str,
    tok_low: &str,
    next_tok: Option<&str>,
) -> bool {
    let base = normalize_bin_slice(shell_base_low);
    let tok = tok_low.to_ascii_lowercase();
    if base.eq_ignore_ascii_case("pwsh") || base.eq_ignore_ascii_case("powershell") {
        if matches!(tok.as_str(), "-ep" | "-w" | "-if" | "-of" | "-cf" | "-wd")
            || is_ps_flag_prefix(&tok, "-ex", "-executionpolicy")
            || is_ps_flag_prefix(&tok, "-wi", "-windowstyle")
            || is_ps_flag_prefix(&tok, "-in", "-inputformat")
            || is_ps_flag_prefix(&tok, "-ou", "-outputformat")
            || is_ps_flag_prefix(&tok, "-configurationn", "-configurationname")
            || is_ps_flag_prefix(&tok, "-configurationf", "-configurationfile")
            || is_ps_flag_prefix(&tok, "-wo", "-workingdirectory")
            || is_ps_flag_prefix(&tok, "-se", "-settingsfile")
            || is_ps_flag_prefix(&tok, "-cu", "-custompipename")
            || is_ps_flag_prefix(&tok, "-ps", "-psconsolefile")
            || is_ps_flag_prefix(&tok, "-ve", "-version")
        {
            return true;
        }
        return base.eq_ignore_ascii_case("powershell")
            && tok == "-v"
            && next_tok.is_some_and(|n| !is_shell_cmd_flag(n, true));
    }
    is_posix_shell_bin(base) && matches!(tok.as_str(), "-o" | "+o" | "--rcfile" | "--init-file")
}

pub(crate) fn split_quoted_tokens(s: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    match chars.peek().copied() {
                        Some('"') | Some('\\') => {
                            if let Some(next) = chars.next() {
                                cur.push(next);
                            }
                        }
                        _ => cur.push('\\'),
                    }
                } else {
                    cur.push(ch);
                }
            }
            Some(_) => {}
            None => {
                if ch.is_whitespace() {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                } else if ch == '$' && chars.peek() == Some(&'\'') {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\'' {
                            break;
                        }
                        if c == '\\' {
                            push_ansi_c_escape(chars.next(), &mut cur);
                        } else {
                            cur.push(c);
                        }
                    }
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else if ch == '\\' {
                    let peek = chars.peek().copied();
                    let is_windows_path = (cur.len() >= 2
                        && cur.as_bytes()[0].is_ascii_alphabetic()
                        && cur.as_bytes()[1] == b':')
                        || cur.starts_with("\\\\");
                    if !is_windows_path && matches!(peek, Some('"' | '\'' | '\\' | ' ' | '\t')) {
                        if let Some(next) = chars.next() {
                            cur.push(next);
                        }
                    } else {
                        cur.push('\\');
                    }
                } else {
                    cur.push(ch);
                }
            }
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

pub(crate) fn push_ansi_c_escape(next: Option<char>, cur: &mut String) {
    match next {
        Some('t') => cur.push('\t'),
        Some('n') => cur.push('\n'),
        Some('r') => cur.push('\r'),
        Some('f') => cur.push('\x0c'),
        Some('v') => cur.push('\x0b'),
        Some('\\') => cur.push('\\'),
        Some('\'') => cur.push('\''),
        Some('"') => cur.push('"'),
        Some(other) => {
            cur.push('\\');
            cur.push(other);
        }
        None => cur.push('\\'),
    }
}

fn split_leading_ansi_c_wrapper(s: &str) -> Option<(String, &str)> {
    let rest = s.strip_prefix("$'")?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\'' {
            return Some((out, &rest[idx + 1..]));
        }
        if ch == '\\' {
            push_ansi_c_escape(chars.next().map(|(_, c)| c), &mut out);
        } else {
            out.push(ch);
        }
    }
    None
}

pub(crate) fn is_env_assignment_token(tok: &str) -> bool {
    let Some((lhs, _)) = tok.split_once('=') else {
        return false;
    };
    let bytes = lhs.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

pub(crate) fn is_shell_control_flow_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "!" | "if"
            | "then"
            | "else"
            | "elif"
            | "do"
            | "while"
            | "until"
            | "for"
            | "{"
            | "("
            | "builtin"
    )
}

pub(crate) fn starts_with_wrapper_or_env(tok: &str) -> bool {
    is_launch_wrapper_bin(tok) || is_env_assignment_token(tok.trim_matches(['"', '\'']))
}

pub(crate) fn is_timeout_duration(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let mut digits = 0usize;
        let mut dots = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() {
                digits += 1;
                i += 1;
            } else if b == b'.' && dots == 0 {
                dots += 1;
                i += 1;
            } else {
                break;
            }
        }
        if digits == 0 {
            return false;
        }
        if i < bytes.len() {
            if matches!(bytes[i], b's' | b'm' | b'h' | b'd') {
                i += 1;
            } else {
                return false;
            }
        }
    }
    true
}

fn has_unescaped_quote(s: &str, quote: u8) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return true;
        }
        i += 1;
    }
    false
}

fn strip_matching_outer_env_quotes(trimmed: &str) -> &str {
    if trimmed.len() < 2 {
        return trimmed;
    }
    let bytes = trimmed.as_bytes();
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    let matching = (first == b'\'' && last == b'\'') || (first == b'"' && last == b'"');
    if matching && !has_unescaped_quote(&trimmed[1..trimmed.len() - 1], first) {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn push_env_token(tokens: &mut Vec<String>, cur: &mut String) {
    if !cur.is_empty() {
        tokens.push(std::mem::take(cur));
    }
}

fn split_env_split_value(sv: &str) -> Vec<String> {
    let outer = strip_matching_outer_env_quotes(sv.trim());
    let decoded: String;
    let input: &str = if let Some((head, tail)) = split_leading_ansi_c_wrapper(outer) {
        decoded = if tail.is_empty() {
            head
        } else {
            format!("{head}{tail}")
        };
        decoded.as_str()
    } else {
        outer
    };
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\\' && matches!(chars.peek(), Some('\'' | '\\')) {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else if ch == '\'' {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    match chars.next() {
                        Some('_') => cur.push(' '),
                        Some('t') => cur.push('\t'),
                        Some('n') => cur.push('\n'),
                        Some('r') => cur.push('\r'),
                        Some(c @ ('"' | '\\' | '$' | '#')) => cur.push(c),
                        Some(other) => {
                            cur.push('\\');
                            cur.push(other);
                        }
                        None => cur.push('\\'),
                    }
                } else {
                    cur.push(ch);
                }
            }
            Some(_) => cur.push(ch),
            None => {
                if ch.is_whitespace() {
                    push_env_token(&mut tokens, &mut cur);
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else if ch == '\\' {
                    match chars.next() {
                        Some('_') | Some('t') | Some('n') | Some('r') | Some('f') | Some('v') => {
                            push_env_token(&mut tokens, &mut cur);
                        }
                        Some('c') => {
                            push_env_token(&mut tokens, &mut cur);
                            break;
                        }
                        Some(c @ ('\\' | '"' | '\'' | '$' | '#' | ' ')) => cur.push(c),
                        Some(other) => {
                            cur.push('\\');
                            cur.push(other);
                        }
                        None => cur.push('\\'),
                    }
                } else {
                    cur.push(ch);
                }
            }
        }
    }
    push_env_token(&mut tokens, &mut cur);
    tokens
}

fn attached_env_split_payload(tok: &str) -> Option<&str> {
    let bytes = tok.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'-' || bytes[1] == b'-' {
        return None;
    }
    for (idx, &b) in bytes[1..].iter().enumerate() {
        if b == b'S' || b == b's' {
            let payload = &tok[idx + 2..];
            return if payload.is_empty() {
                None
            } else {
                Some(payload)
            };
        }
        if !matches!(b, b'v' | b'i' | b'0') {
            return None;
        }
    }
    None
}

fn is_trailing_env_split_cluster(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'-' || bytes[1] == b'-' {
        return false;
    }
    if !matches!(bytes[bytes.len() - 1], b'S' | b's') {
        return false;
    }
    bytes[1..bytes.len() - 1]
        .iter()
        .all(|b| matches!(b, b'v' | b'i' | b'0'))
}

fn unwrap_env_in_place(cur: &mut Vec<String>, offset: &mut usize, env_split_steps: &mut usize) {
    loop {
        while *offset < cur.len() && is_env_assignment_token(&cur[*offset]) {
            *offset += 1;
        }
        if *offset >= cur.len() {
            return;
        }
        if !is_env_bin(&cur[*offset]) {
            return;
        }
        *offset += 1;
        loop {
            if *offset >= cur.len() {
                return;
            }
            let t = cur[*offset].as_str();
            if t == "--" {
                *offset += 1;
                break;
            }
            if matches!(
                t,
                "-u" | "--unset" | "-C" | "-c" | "--chdir" | "-a" | "--argv0"
            ) {
                *offset += 2;
                continue;
            }
            if matches!(t, "-S" | "-s" | "--split-string") || is_trailing_env_split_cluster(t) {
                if *env_split_steps >= MAX_ENV_UNWRAP_STEPS {
                    return;
                }
                if *offset + 1 >= cur.len() {
                    *offset += 1;
                    continue;
                }
                let expanded = split_env_split_value(&cur[*offset + 1]);
                *env_split_steps += 1;
                cur.splice(*offset..*offset + 2, expanded);
                continue;
            }
            let split_value: Option<String> = {
                let t = cur[*offset].as_str();
                t.strip_prefix("-S=")
                    .or_else(|| t.strip_prefix("-s="))
                    .or_else(|| t.strip_prefix("--split-string="))
                    .or_else(|| attached_env_split_payload(t))
                    .map(str::to_string)
            };
            if let Some(sv) = split_value {
                if *env_split_steps >= MAX_ENV_UNWRAP_STEPS {
                    return;
                }
                *env_split_steps += 1;
                let expanded = split_env_split_value(&sv);
                cur.splice(*offset..*offset + 1, expanded);
                continue;
            }
            let t = cur[*offset].as_str();
            if is_env_assignment_token(t) {
                *offset += 1;
                continue;
            }
            if t.starts_with('-') && t.len() >= 2 && t != "-" {
                *offset += 1;
                continue;
            }
            break;
        }
    }
}

#[cfg(test)]
pub(crate) fn unwrap_env_prefix(tokens: &[String]) -> Vec<String> {
    let mut cur = tokens.to_vec();
    let mut offset = 0usize;
    let mut env_split_steps = 0usize;
    unwrap_env_in_place(&mut cur, &mut offset, &mut env_split_steps);
    if offset >= cur.len() {
        cur.clear();
    } else if offset > 0 {
        cur.drain(..offset);
    }
    cur
}

pub(crate) const SUDO_VALUE_FLAGS: &[&str] = &[
    "-u",
    "--user",
    "-a",
    "--auth-type",
    "-g",
    "--group",
    "-C",
    "--close-from",
    "-h",
    "--host",
    "-p",
    "--prompt",
    "-r",
    "--role",
    "-t",
    "--type",
    "-T",
    "--command-timeout",
    "-U",
    "--other-user",
    "-D",
    "--chdir",
    "-R",
    "--chroot",
];
pub(crate) const TIMEOUT_VALUE_FLAGS: &[&str] = &["-k", "--kill-after", "-s", "--signal"];
pub(crate) const NICE_VALUE_FLAGS: &[&str] = &["-n", "--adjustment"];
pub(crate) const STDBUF_VALUE_FLAGS: &[&str] =
    &["-i", "-o", "-e", "--input", "--output", "--error"];
pub(crate) const IONICE_VALUE_FLAGS: &[&str] = &[
    "-c",
    "-n",
    "-p",
    "-P",
    "-u",
    "--class",
    "--classdata",
    "--pid",
    "--pgid",
    "--uid",
];
pub(crate) const XARGS_VALUE_FLAGS: &[&str] = &[
    "-n",
    "-P",
    "-I",
    "-L",
    "-S",
    "-s",
    "-d",
    "-a",
    "-E",
    "-J",
    "--max-args",
    "--max-procs",
    "--max-chars",
    "--delimiter",
    "--arg-file",
    "--process-slot-var",
];
const EXEC_VALUE_FLAGS: &[&str] = &["-a"];
const TIME_VALUE_FLAGS: &[&str] = &["-o", "--output", "-f", "--format"];
const DOAS_VALUE_FLAGS: &[&str] = &["-u", "-C"];
const STRACE_VALUE_FLAGS: &[&str] = &[
    "-e",
    "-o",
    "-p",
    "-P",
    "-s",
    "-S",
    "-u",
    "-E",
    "-I",
    "-b",
    "-a",
    "-O",
    "-U",
    "--trace",
    "--output",
    "--attach",
    "--string-limit",
    "--user",
    "--env",
];
const UNSHARE_VALUE_FLAGS: &[&str] = &[
    "-R",
    "--root",
    "-w",
    "--wd",
    "-S",
    "--setuid",
    "-G",
    "--setgid",
    "--propagation",
    "--map-user",
    "--map-group",
];

struct WrapperSpec {
    names: &'static [&'static str],
    allow_env_assignments: bool,
    value_flags: &'static [&'static str],
    short_value_clusters: &'static [(&'static [u8], u8)],
}

const WRAPPER_SPECS: &[WrapperSpec] = &[
    WrapperSpec {
        names: &["sudo"],
        allow_env_assignments: true,
        value_flags: SUDO_VALUE_FLAGS,
        short_value_clusters: &[],
    },
    WrapperSpec {
        names: &["nice"],
        allow_env_assignments: false,
        value_flags: NICE_VALUE_FLAGS,
        short_value_clusters: &[],
    },
    WrapperSpec {
        names: &["nohup", "setsid", "busybox"],
        allow_env_assignments: false,
        value_flags: &[],
        short_value_clusters: &[],
    },
    WrapperSpec {
        names: &["exec"],
        allow_env_assignments: false,
        value_flags: EXEC_VALUE_FLAGS,
        short_value_clusters: &[(b"cl", b'a')],
    },
    WrapperSpec {
        names: &["time"],
        allow_env_assignments: false,
        value_flags: TIME_VALUE_FLAGS,
        short_value_clusters: &[(b"pvaq", b'o'), (b"pvaq", b'f')],
    },
    WrapperSpec {
        names: &["stdbuf"],
        allow_env_assignments: false,
        value_flags: STDBUF_VALUE_FLAGS,
        short_value_clusters: &[],
    },
    WrapperSpec {
        names: &["ionice"],
        allow_env_assignments: false,
        value_flags: IONICE_VALUE_FLAGS,
        short_value_clusters: &[],
    },
    WrapperSpec {
        names: &["xargs"],
        allow_env_assignments: false,
        value_flags: XARGS_VALUE_FLAGS,
        short_value_clusters: &[],
    },
    WrapperSpec {
        names: &["doas"],
        allow_env_assignments: false,
        value_flags: DOAS_VALUE_FLAGS,
        short_value_clusters: &[],
    },
    WrapperSpec {
        names: &["strace"],
        allow_env_assignments: false,
        value_flags: STRACE_VALUE_FLAGS,
        short_value_clusters: &[],
    },
    WrapperSpec {
        names: &["unshare"],
        allow_env_assignments: false,
        value_flags: UNSHARE_VALUE_FLAGS,
        short_value_clusters: &[],
    },
];

fn is_short_flag_cluster(t: &str, allowed_prefix: &[u8], last: u8) -> bool {
    let Some(rest) = t.strip_prefix('-') else {
        return false;
    };
    let bytes = rest.as_bytes();
    if bytes.is_empty() || bytes[0] == b'-' || bytes[bytes.len() - 1] != last {
        return false;
    }
    bytes[..bytes.len() - 1]
        .iter()
        .all(|b| allowed_prefix.contains(b))
}

fn skip_wrapper_options(tokens: &[String], spec: &WrapperSpec) -> usize {
    let mut i = 1usize;
    while i < tokens.len() {
        let t = tokens[i].trim_matches(['"', '\'']);
        if t == "--" {
            i += 1;
            break;
        }
        if spec.allow_env_assignments && is_env_assignment_token(t) {
            i += 1;
            continue;
        }
        if spec.value_flags.contains(&t)
            || spec
                .short_value_clusters
                .iter()
                .any(|(prefix, last)| is_short_flag_cluster(t, prefix, *last))
        {
            i += 2;
            continue;
        }
        if t.starts_with('-') && t.len() >= 2 {
            i += 1;
            continue;
        }
        break;
    }
    i
}

fn skip_timeout_options(tokens: &[String]) -> usize {
    let mut i = 1usize;
    let mut saw_duration = false;
    while i < tokens.len() {
        let t = tokens[i].trim_matches(['"', '\'']);
        if t == "--" {
            i += 1;
            continue;
        }
        if TIMEOUT_VALUE_FLAGS.contains(&t) {
            i += 2;
            continue;
        }
        if t.starts_with('-') && t.len() >= 2 {
            i += 1;
            continue;
        }
        if !saw_duration && is_timeout_duration(t) {
            saw_duration = true;
            i += 1;
            continue;
        }
        break;
    }
    i
}

fn skip_command_options(tokens: &[String]) -> usize {
    let mut i = 1usize;
    while i < tokens.len() {
        let t = tokens[i].trim_matches(['"', '\'']);
        if t == "--" {
            i += 1;
            break;
        }
        if t.strip_prefix('-').is_some_and(|rest| {
            !rest.is_empty() && rest.bytes().all(|b| matches!(b, b'p' | b'v' | b'V'))
        }) {
            i += 1;
            continue;
        }
        break;
    }
    i
}

fn is_taskset_cpu_mask(t: &str) -> bool {
    let bytes = t.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_hexdigit()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_hexdigit() || matches!(b, b'x' | b'X' | b',' | b'-' | b':'))
}

fn skip_taskset_options(tokens: &[String]) -> usize {
    let mut i = 1usize;
    let mut used_pid = false;
    let mut saw_mask = false;
    while i < tokens.len() {
        let t = tokens[i].trim_matches(['"', '\'']);
        if t == "--" {
            i += 1;
            break;
        }
        if matches!(t, "-p" | "--pid") {
            used_pid = true;
            i += 2;
            continue;
        }
        if t.starts_with('-') && t.len() >= 2 {
            i += 1;
            continue;
        }
        if !used_pid && !saw_mask && is_taskset_cpu_mask(t) {
            saw_mask = true;
            i += 1;
            continue;
        }
        break;
    }
    i
}

fn skip_flock_options(tokens: &[String]) -> usize {
    let mut i = 1usize;
    let mut saw_target = false;
    while i < tokens.len() {
        let t = tokens[i].trim_matches(['"', '\'']);
        if t == "--" {
            i += 1;
            break;
        }
        if matches!(t, "-w" | "--timeout" | "-E" | "--conflict-exit-code") {
            i += 2;
            continue;
        }
        if t.starts_with('-') && t.len() >= 2 {
            i += 1;
            continue;
        }
        if !saw_target {
            saw_target = true;
            i += 1;
            if i < tokens.len() && tokens[i].trim_matches(['"', '\'']) == "-c" {
                i += 1;
            }
            continue;
        }
        break;
    }
    i
}

fn skip_chrt_options(tokens: &[String]) -> usize {
    let mut i = 1usize;
    let mut saw_priority = false;
    while i < tokens.len() {
        let t = tokens[i].trim_matches(['"', '\'']);
        if t == "--" {
            i += 1;
            break;
        }
        if matches!(t, "-p" | "--pid") {
            i += 2;
            continue;
        }
        if t.starts_with('-') && t.len() >= 2 {
            i += 1;
            continue;
        }
        if !saw_priority && !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
            saw_priority = true;
            i += 1;
            continue;
        }
        break;
    }
    i
}

pub(crate) fn unwrap_launch_wrappers<'a>(tokens: &'a [String]) -> (Cow<'a, [String]>, bool) {
    let Some(first) = tokens.first() else {
        return (Cow::Borrowed(&[]), false);
    };
    if !starts_with_wrapper_or_env(first) {
        return (Cow::Borrowed(tokens), false);
    }
    let mut owned: Option<Vec<String>> = None;
    let mut stripped_wrapper = false;
    let mut offset = 0usize;
    let mut env_split_steps = 0usize;
    let max_steps = tokens
        .iter()
        .map(|t| t.len())
        .sum::<usize>()
        .saturating_add(tokens.len())
        .saturating_add(MAX_ENV_UNWRAP_STEPS + 8);
    let mut steps = 0usize;
    while steps < max_steps {
        steps += 1;
        let cur: &[String] = owned.as_deref().unwrap_or(tokens);
        while offset < cur.len() && is_env_assignment_token(&cur[offset]) {
            offset += 1;
        }
        if offset > 0 {
            stripped_wrapper = true;
        }
        if offset >= cur.len() {
            break;
        }
        let first = &cur[offset];
        if is_env_bin(first) {
            stripped_wrapper = true;
            let vec = owned.get_or_insert_with(|| tokens.to_vec());
            unwrap_env_in_place(vec, &mut offset, &mut env_split_steps);
            continue;
        }
        let base = normalize_bin_slice(first);
        let slice = &cur[offset..];
        let skip = if let Some(spec) = WRAPPER_SPECS
            .iter()
            .find(|s| s.names.iter().any(|n| base.eq_ignore_ascii_case(n)))
        {
            skip_wrapper_options(slice, spec)
        } else if base.eq_ignore_ascii_case("timeout") {
            skip_timeout_options(slice)
        } else if base.eq_ignore_ascii_case("command") {
            skip_command_options(slice)
        } else if base.eq_ignore_ascii_case("taskset") {
            skip_taskset_options(slice)
        } else if base.eq_ignore_ascii_case("flock") {
            skip_flock_options(slice)
        } else if base.eq_ignore_ascii_case("chrt") {
            skip_chrt_options(slice)
        } else {
            break;
        };
        stripped_wrapper = true;
        if skip == 0 {
            break;
        }
        if offset + skip >= cur.len() {
            offset = cur.len();
            break;
        }
        offset += skip;
    }
    match owned {
        None => {
            if offset >= tokens.len() {
                (Cow::Borrowed(&[]), stripped_wrapper)
            } else {
                (Cow::Borrowed(&tokens[offset..]), stripped_wrapper)
            }
        }
        Some(mut cur) => {
            if offset >= cur.len() {
                cur.clear();
            } else if offset > 0 {
                cur.drain(..offset);
            }
            (Cow::Owned(cur), stripped_wrapper)
        }
    }
}

pub(crate) fn extract_attached_cmd_payload(tok: &str) -> Option<&str> {
    let bytes = tok.as_bytes();
    if bytes.len() <= 2 || bytes[0] != b'/' {
        return None;
    }
    if matches!(bytes[1], b'c' | b'C' | b'k' | b'K') {
        let rest = tok[2..].trim();
        if !rest.is_empty() {
            return Some(rest);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::unwrap_env_prefix;

    #[test]
    fn unwrap_env_prefix_handles_flags_and_split_string() {
        let tokens: Vec<String> = ["env", "FOO=1", "-u", "BAR", "bash", "-c", "echo hi"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            unwrap_env_prefix(&tokens),
            vec!["bash", "-c", "echo hi"]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
        );
        let split: Vec<String> = ["env", "-S", "$'bash\\t-c\\techo\\thi'"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            unwrap_env_prefix(&split),
            vec!["bash", "-c", "echo", "hi"]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
        );
    }
}
