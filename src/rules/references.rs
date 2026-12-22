use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::fs_safe;
use crate::model::{
    ArtifactKind, Category, ContextIr, Finding, FrontmatterState, IncludeIssue, IncludeIssueKind,
    Layer, LoadedFile, Range, Runtime, SavingsScope, Severity,
};
use crate::parse::markdown::MarkdownScan;
use crate::rules::cache::RuleParseCache;
use crate::rules::make_fingerprint;

const BUILTIN_SLASH_ANTIGRAVITY: &[&str] = &[
    "goal",
    "compact",
    "schedule",
    "browser",
    "plan",
    "grill-me",
    "teamwork",
    "learn",
    "boost",
    "swarm",
    "plugin",
    "automation",
    "help",
    "clear",
];

const BUILTIN_SLASH_CLAUDE: &[&str] = &[
    "help",
    "clear",
    "compact",
    "context",
    "cost",
    "doctor",
    "init",
    "login",
    "logout",
    "memory",
    "model",
    "permissions",
    "pr_comments",
    "review",
    "status",
    "vim",
    "config",
    "mcp",
];

const BUILTIN_SLASH_OPENCODE: &[&str] = &[
    "help", "clear", "compact", "init", "models", "sessions", "share", "undo", "redo", "status",
];

/// R05: Root-escaping `..` links (`error`, P1-3), missing `references/` targets (`error`), missing `/slash` (`warn`).
pub(crate) fn run_r05(ir: &ContextIr, cache: &mut RuleParseCache<'_>, findings: &mut Vec<Finding>) {
    let mut known_commands: BTreeSet<String> = builtin_slashes(ir.runtime)
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for cmd in &ir.claude_commands {
        known_commands.insert(cmd.clone());
    }
    for s in &ir.skills {
        known_commands.insert(s.folder_name.clone());
        if let FrontmatterState::Parsed(fm) = &s.frontmatter {
            if let Some(n) = fm.scalars.get("name") {
                known_commands.insert(n.clone());
            }
        }
    }

    // Pre-index all safely loaded files to avoid redundant exists()/canonicalize() syscalls
    let mut known_loaded: BTreeSet<Vec<OsString>> = BTreeSet::new();
    for r in &ir.rules {
        known_loaded.insert(fs_safe::normalize_for_containment(&r.file.abs_path));
    }
    for s in &ir.skills {
        known_loaded.insert(fs_safe::normalize_for_containment(&s.file.abs_path));
    }
    for o in &ir.other_files {
        known_loaded.insert(fs_safe::normalize_for_containment(&o.abs_path));
    }

    for rule in &ir.rules {
        check_file_refs(
            &rule.file,
            &rule.file.boundary_root,
            &known_commands,
            &known_loaded,
            cache,
            findings,
        );
    }
    for skill in &ir.skills {
        check_file_refs(
            &skill.file,
            &skill.file.boundary_root,
            &known_commands,
            &known_loaded,
            cache,
            findings,
        );
    }
    // Scan references/, agents/, and markdown command files for R05 too.
    for other in &ir.other_files {
        let is_md_ref_agent_cmd =
            matches!(other.kind, ArtifactKind::Reference | ArtifactKind::Agent)
                || (other.rel_path.to_ascii_lowercase().ends_with(".md")
                    && (other.rel_path.contains("/commands/")
                        || other.rel_path.starts_with("commands/")));
        if !is_md_ref_agent_cmd {
            continue;
        }
        check_file_refs(
            other,
            &other.boundary_root,
            &known_commands,
            &known_loaded,
            cache,
            findings,
        );
    }
}

fn resolve_markdown_link_checked(
    from_file: &Path,
    target: &str,
    boundary_root: &Path,
) -> (PathBuf, bool) {
    // Root-relative Markdown links (`/docs/a.md`) resolve against `boundary_root`, not filesystem root.
    if let Some(stripped) = target.strip_prefix('/') {
        let abs_root = if boundary_root.is_absolute() {
            boundary_root.to_path_buf()
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.join(boundary_root)
        } else {
            boundary_root.to_path_buf()
        };
        let joined = abs_root.join(stripped);
        let lex_resolved = fs_safe::lexical_normalize(&joined);
        let lex_root = fs_safe::lexical_normalize(&abs_root);
        if !fs_safe::is_path_within(&lex_resolved, &lex_root) {
            return (lex_resolved, false);
        }
        if lex_resolved.exists() {
            if let (Ok(c_target), Ok(c_root)) =
                (fs::canonicalize(&lex_resolved), fs::canonicalize(&lex_root))
            {
                return (lex_resolved, fs_safe::is_path_within(&c_target, &c_root));
            }
        }
        return (lex_resolved, true);
    }
    fs_safe::resolve_relative_checked(from_file, target, boundary_root)
}

fn check_file_refs(
    file: &LoadedFile,
    boundary_root: &Path,
    known_commands: &BTreeSet<String>,
    known_loaded: &BTreeSet<Vec<OsString>>,
    cache: &mut RuleParseCache<'_>,
    findings: &mut Vec<Finding>,
) {
    let md = cache.markdown(file);

    let mut anchor_ords: BTreeMap<String, usize> = BTreeMap::new();
    for link in &md.markdown_links {
        // Fast path: strictly relative non-traversing link targeting an already-loaded verified file.
        if !link.target.contains("..")
            && !link.target.starts_with('/')
            && !Path::new(&link.target).is_absolute()
        {
            let base_dir = file.abs_path.parent().unwrap_or(boundary_root);
            let candidate = fs_safe::lexical_normalize(&base_dir.join(&link.target));
            let key = fs_safe::normalize_for_containment(&candidate);
            if known_loaded.contains(&key) {
                continue;
            }
        }

        let (resolved, inside) =
            resolve_markdown_link_checked(&file.abs_path, &link.target, boundary_root);
        if !inside {
            let anchor = format!("root_escape:{}", crate::rules::hash_anchor(&link.target));
            let ord = *anchor_ords.get(&anchor).unwrap_or(&0);
            anchor_ords.insert(anchor.clone(), ord + 1);
            findings.push(Finding {
                rule_id: "R05".to_string(),
                fingerprint: make_fingerprint(
                    "R05",
                    file.layer,
                    Some(&file.rel_path),
                    &anchor,
                    ord,
                ),
                severity: Severity::Error,
                category: Category::Reference,
                layer: file.layer,
                file: Some(file.rel_path.clone()),
                range: Some(Range {
                    start_line: link.line,
                    end_line: link.line,
                    start_col: link.col,
                    end_col: link.col + link.raw_char_len.max(1),
                }),
                related_locations: Vec::new(),
                matched_bytes: link.target.len() as u64,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: "Relative path link escapes the project/config root boundary.".to_string(),
                suggestion:
                    "Replace escaping '..' links with in-project paths inside the repository root."
                        .to_string(),
                suppressed: false,
                byte_span: Some(link.byte_span),
            });
            continue;
        }

        let is_ref_link = link.target.starts_with("references/")
            || link.target.starts_with("./references/")
            || link.target.contains("/references/");
        if is_ref_link && !resolved.exists() {
            let anchor = format!("missing_ref:{}", crate::rules::hash_anchor(&link.target));
            let ord = *anchor_ords.get(&anchor).unwrap_or(&0);
            anchor_ords.insert(anchor.clone(), ord + 1);
            findings.push(Finding {
                rule_id: "R05".to_string(),
                fingerprint: make_fingerprint(
                    "R05",
                    file.layer,
                    Some(&file.rel_path),
                    &anchor,
                    ord,
                ),
                severity: Severity::Error,
                category: Category::Reference,
                layer: file.layer,
                file: Some(file.rel_path.clone()),
                range: Some(Range {
                    start_line: link.line,
                    end_line: link.line,
                    start_col: link.col,
                    end_col: link.col + link.raw_char_len.max(1),
                }),
                related_locations: Vec::new(),
                matched_bytes: link.target.len() as u64,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: format!("Referenced local file '{}' does not exist.", link.target),
                suggestion: "Create the missing references/ document or remove the stale link."
                    .to_string(),
                suppressed: false,
                byte_span: Some(link.byte_span),
            });
        }
    }

    for slash in &md.slash_invocations {
        if !known_commands.contains(&slash.name) {
            let anchor = format!("missing_slash:{}", slash.name);
            let ord = *anchor_ords.get(&anchor).unwrap_or(&0);
            anchor_ords.insert(anchor.clone(), ord + 1);
            findings.push(Finding {
                rule_id: "R05".to_string(),
                fingerprint: make_fingerprint(
                    "R05",
                    file.layer,
                    Some(&file.rel_path),
                    &anchor,
                    ord,
                ),
                severity: Severity::Warn,
                category: Category::Reference,
                layer: file.layer,
                file: Some(file.rel_path.clone()),
                range: Some(Range {
                    start_line: slash.line,
                    end_line: slash.line,
                    start_col: slash.col,
                    end_col: slash.col + slash.name.chars().count() + 1,
                }),
                related_locations: Vec::new(),
                matched_bytes: (slash.name.len() + 1) as u64,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: format!(
                    "Referenced slash command '/{}' does not match a discovered skill or built-in command.",
                    slash.name
                ),
                suggestion:
                    "Verify the command name or add the missing skill/command definition."
                        .to_string(),
                suppressed: false,
                byte_span: Some(slash.byte_span),
            });
        }
    }
}

fn builtin_slashes(rt: Runtime) -> &'static [&'static str] {
    match rt {
        Runtime::Antigravity => BUILTIN_SLASH_ANTIGRAVITY,
        Runtime::Claude => BUILTIN_SLASH_CLAUDE,
        Runtime::OpenCode => BUILTIN_SLASH_OPENCODE,
        Runtime::Cursor | Runtime::Copilot => &[],
    }
}

/// R11: Unreferenced `references/**/*.md` (`info`) + Claude dead skills
/// (`disable-model-invocation: true && user-invocable: false` -> `warn`).
pub(crate) fn run_r11(ir: &ContextIr, cache: &mut RuleParseCache<'_>, findings: &mut Vec<Finding>) {
    if ir.runtime == Runtime::Claude {
        for skill in &ir.skills {
            if skill.disable_model_invocation && !skill.user_invocable {
                findings.push(Finding {
                    rule_id: "R11".to_string(),
                    fingerprint: make_fingerprint(
                        "R11",
                        skill.file.layer,
                        Some(&skill.file.rel_path),
                        "claude_dead_skill",
                        0,
                    ),
                    severity: Severity::Warn,
                    category: Category::DeadCode,
                    layer: skill.file.layer,
                    file: Some(skill.file.rel_path.clone()),
                    range: Some(Range {
                        start_line: 1,
                        end_line: match &skill.frontmatter {
                            FrontmatterState::Parsed(fm) => fm.end_line,
                            _ => 1,
                        },
                        start_col: 1,
                        end_col: 2,
                    }),
                    related_locations: Vec::new(),
                    matched_bytes: skill.file.content.len() as u64,
                    est_save_bytes: 0,
                    savings_scope: SavingsScope::None,
                    message: "Claude skill sets both disable-model-invocation: true and user-invocable: false, making it completely unreachable.".to_string(),
                    suggestion: "Enable either model invocation or user slash invocation, or delete the dead skill.".to_string(),
                    suppressed: false,
                    byte_span: None,
                });
            }
        }
    }
    run_r11_orphan_refs(ir, cache, findings);
}

fn run_r11_orphan_refs(
    ir: &ContextIr,
    cache: &mut RuleParseCache<'_>,
    findings: &mut Vec<Finding>,
) {
    let mut ref_by_key: BTreeMap<Vec<OsString>, &LoadedFile> = BTreeMap::new();
    for f in &ir.other_files {
        if f.kind == ArtifactKind::Reference {
            let k = fs_safe::normalize_for_containment(&f.abs_path);
            ref_by_key.insert(k, f);
        }
    }
    if ref_by_key.is_empty() {
        return;
    }

    let mut reachable: BTreeSet<Vec<OsString>> = BTreeSet::new();
    let mut queue: VecDeque<Vec<OsString>> = VecDeque::new();

    // Seed from all SKILL.md, rules, agents, and markdown commands
    for skill in &ir.skills {
        enqueue_file_ref_targets(&skill.file, &ref_by_key, cache, &mut reachable, &mut queue);
    }
    for rule in &ir.rules {
        enqueue_file_ref_targets(&rule.file, &ref_by_key, cache, &mut reachable, &mut queue);
    }
    for other in &ir.other_files {
        if other.kind == ArtifactKind::Agent
            || (other.rel_path.to_ascii_lowercase().ends_with(".md")
                && (other.rel_path.contains("/commands/")
                    || other.rel_path.starts_with("commands/")))
        {
            enqueue_file_ref_targets(other, &ref_by_key, cache, &mut reachable, &mut queue);
        }
    }

    // BFS reference-to-reference links/includes/backticks
    while let Some(cur_key) = queue.pop_front() {
        if let Some(ref_file) = ref_by_key.get(&cur_key) {
            enqueue_file_ref_targets(ref_file, &ref_by_key, cache, &mut reachable, &mut queue);
        }
    }

    for (key, ref_file) in ref_by_key {
        if !reachable.contains(&key) {
            findings.push(Finding {
                rule_id: "R11".to_string(),
                fingerprint: make_fingerprint(
                    "R11",
                    ref_file.layer,
                    Some(&ref_file.rel_path),
                    "unreferenced_reference_doc",
                    0,
                ),
                severity: Severity::Info,
                category: Category::DeadCode,
                layer: ref_file.layer,
                file: Some(ref_file.rel_path.clone()),
                range: Some(Range {
                    start_line: 1,
                    end_line: 1,
                    start_col: 1,
                    end_col: 2,
                }),
                related_locations: Vec::new(),
                matched_bytes: ref_file.content.len() as u64,
                est_save_bytes: ref_file.content.len() as u64,
                savings_scope: SavingsScope::OnDemand,
                message: format!(
                    "Reference document '{}' is not linked from any SKILL.md, rule, agent, or reachable reference file.",
                    ref_file.rel_path
                ),
                suggestion:
                    "Link this file from its parent SKILL.md or remove the unused reference."
                        .to_string(),
                suppressed: false,
                byte_span: None,
            });
        }
    }
}

/// Collects candidate reference targets from markdown links, Antigravity/Claude includes,
/// backticked `references/...` spans, and bare `references/...` mentions outside fences.
fn enqueue_file_ref_targets(
    file: &LoadedFile,
    ref_by_key: &BTreeMap<Vec<OsString>, &LoadedFile>,
    cache: &mut RuleParseCache<'_>,
    reachable: &mut BTreeSet<Vec<OsString>>,
    queue: &mut VecDeque<Vec<OsString>>,
) {
    let md = cache.markdown(file);
    let targets = collect_reference_targets(file, md);
    let base_dir = file.abs_path.parent().unwrap_or(&file.boundary_root);
    for target in targets {
        let candidate = if let Some(stripped) = target.strip_prefix('/') {
            fs_safe::lexical_normalize(&file.boundary_root.join(stripped))
        } else {
            fs_safe::lexical_normalize(&base_dir.join(&target))
        };
        let key = fs_safe::normalize_for_containment(&candidate);
        if ref_by_key.contains_key(&key) && reachable.insert(key.clone()) {
            queue.push_back(key);
        }
    }
}

fn collect_reference_targets(file: &LoadedFile, md: &MarkdownScan) -> Vec<String> {
    let mut out = Vec::new();
    for link in &md.markdown_links {
        out.push(link.target.clone());
    }
    for inc in &md.antigravity_includes {
        out.push(inc.target.clone());
    }
    for imp in &md.claude_imports {
        out.push(imp.target.clone());
    }
    // Backticked `references/...` tokens
    for sp in &md.inline_code_spans {
        if let Some(raw) = file.content.get(sp.start..sp.end) {
            let inner = raw.trim_matches('`').trim();
            for tok in inner.split_whitespace() {
                let cleaned = tok.trim_matches(|c: char| {
                    matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ';' | ':')
                });
                let no_frag = cleaned
                    .split('#')
                    .next()
                    .unwrap_or(cleaned)
                    .split('?')
                    .next()
                    .unwrap_or(cleaned);
                if no_frag.contains("references/") {
                    out.push(no_frag.to_string());
                }
            }
        }
    }
    // Bare `references/...` paths in visible non-fenced text
    if file.content.contains("references/") {
        for (idx, line) in file.content.split('\n').enumerate() {
            let line_no = idx + 1;
            if md.is_in_any_fence_line(line_no) || !line.contains("references/") {
                continue;
            }
            extract_bare_reference_paths(line, &mut out);
        }
    }
    out
}

fn extract_bare_reference_paths(line: &str, out: &mut Vec<String>) {
    let bytes = line.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = line[search..].find("references/") {
        let hit = search + rel;
        let mut start = hit;
        while start > 0 && is_ref_path_byte(bytes[start - 1]) {
            start -= 1;
        }
        let mut end = hit + "references/".len();
        while end < bytes.len() && is_ref_path_byte(bytes[end]) {
            end += 1;
        }
        let raw = line[start..end].trim_end_matches(['.', ',', ';', ':']);
        let no_frag = raw
            .split('#')
            .next()
            .unwrap_or(raw)
            .split('?')
            .next()
            .unwrap_or(raw);
        if no_frag.to_ascii_lowercase().ends_with(".md") {
            out.push(no_frag.to_string());
        }
        search = end.max(hit + "references/".len());
    }
}

#[inline]
fn is_ref_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-')
}

pub fn run_r10_local(ir: &ContextIr, findings: &mut Vec<Finding>) {
    for rule in &ir.rules {
        emit_include_issues(rule.file.layer, &rule.include_issues, findings);
    }
    for skill in &ir.skills {
        emit_include_issues(skill.file.layer, &skill.include_issues, findings);
    }
    for (idx, (layer, issue)) in ir.config_include_issues.iter().enumerate() {
        emit_single_include_issue(*layer, issue, idx, findings);
    }
}

fn emit_include_issues(layer: Layer, issues: &[IncludeIssue], findings: &mut Vec<Finding>) {
    for (idx, issue) in issues.iter().enumerate() {
        emit_single_include_issue(layer, issue, idx, findings);
    }
}

fn emit_single_include_issue(
    layer: Layer,
    issue: &IncludeIssue,
    idx: usize,
    findings: &mut Vec<Finding>,
) {
    match issue.kind {
        // SkipCode::ExternalImportDisallowed is emitted directly in src/include.rs independent of R10.
        IncludeIssueKind::ExternalDisallowed => {}
        IncludeIssueKind::MissingLocal | IncludeIssueKind::Cycle | IncludeIssueKind::CapReached => {
            let anchor = match issue.kind {
                IncludeIssueKind::MissingLocal => "missing_local_include",
                IncludeIssueKind::Cycle => "include_cycle",
                IncludeIssueKind::CapReached => "include_cap_reached",
                IncludeIssueKind::ExternalDisallowed => unreachable!(),
            };
            findings.push(Finding {
                rule_id: "R10".to_string(),
                fingerprint: make_fingerprint("R10", layer, Some(&issue.source_file), anchor, idx),
                severity: Severity::Error,
                category: Category::Import,
                layer,
                file: Some(issue.source_file.clone()),
                range: Some(Range {
                    start_line: issue.line,
                    end_line: issue.line,
                    start_col: issue.col,
                    end_col: issue.col + issue.target.chars().count().max(1),
                }),
                related_locations: Vec::new(),
                matched_bytes: issue.target.len() as u64,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: format!("Local include error: {}", issue.detail),
                suggestion:
                    "Fix the include path, break the cycle, or keep includes within project caps."
                        .to_string(),
                suppressed: false,
                byte_span: None,
            });
        }
    }
}
