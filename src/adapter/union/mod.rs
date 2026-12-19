mod expand;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::AcgConfig;
use crate::fs_safe::{self, ReadBudget, WalkCache};
use crate::model::{ArtifactKind, ContextIr, Layer, LoadedFile, Runtime, Scope, SkipEntry};

use super::{default_user_config_root, display_rel_path, AdapterRequest};
use expand::ExpandSyntax;

struct UnionCandidate {
    path: PathBuf,
    base: PathBuf,
    layer: Layer,
    kind: ArtifactKind,
    user_root_label: Option<&'static str>,
}

/// Discovers in-scope config & Markdown artifacts across Antigravity, Claude Code, and OpenCode,
/// expands cross-runtime includes/@imports/instructions, and fail-closed validates all JSON/JSONC
/// union files so `--runtime auto` spoofing or `--scope user` can NEVER hide secrets from `R09`.
pub(super) fn populate_three_runtime_security_union(
    ir: &mut ContextIr,
    req: &AdapterRequest,
    cfg: &AcgConfig,
    budget: &mut ReadBudget,
    walk_cache: &mut WalkCache,
) {
    // P1-15: Disable cached subtree reuse during the security-union pass so files created mid-scan
    // are never missed by R09.
    walk_cache.disable_subtree_reuse();

    let mut seen_exact: BTreeSet<Vec<OsString>> = BTreeSet::new();
    let mut seen_canon: BTreeSet<Vec<OsString>> = BTreeSet::new();
    let mut initial_depths: BTreeMap<Vec<OsString>, usize> = BTreeMap::new();
    let mut primary_expanded: BTreeSet<(Vec<OsString>, ExpandSyntax)> = BTreeSet::new();

    let primary_files = ir
        .rules
        .iter()
        .map(|r| &r.file)
        .chain(ir.skills.iter().map(|s| &s.file));
    for file in primary_files {
        seen_exact.insert(fs_safe::normalize_for_containment(&file.abs_path));
        let key = walk_cache.dedupe_key(&file.abs_path);
        initial_depths.insert(key.clone(), 0);
        match ir.runtime {
            Runtime::Antigravity => {
                primary_expanded.insert((key.clone(), ExpandSyntax::AntigravityInclude));
            }
            Runtime::Claude => {
                primary_expanded.insert((key.clone(), ExpandSyntax::ClaudeImport));
            }
            Runtime::OpenCode => {}
        }
        if seen_canon.insert(key) {
            ir.security_union_files.push(file.clone());
        }
    }
    for o in &ir.other_files {
        seen_exact.insert(fs_safe::normalize_for_containment(&o.abs_path));
        let key = walk_cache.dedupe_key(&o.abs_path);
        initial_depths.insert(key.clone(), 0);
        let fname = o
            .abs_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ir.runtime == Runtime::Antigravity && o.kind == ArtifactKind::Manifest {
            primary_expanded.insert((key.clone(), ExpandSyntax::AntigravityManifest));
        }
        if ir.runtime == Runtime::OpenCode
            && (fname == "opencode.json" || fname == "opencode.jsonc")
        {
            primary_expanded.insert((key.clone(), ExpandSyntax::OpenCodeConfig));
        }
        if seen_canon.insert(key) {
            ir.security_union_files.push(o.clone());
        }
    }
    for (idx, inc) in ir.included_files.iter().enumerate() {
        seen_exact.insert(fs_safe::normalize_for_containment(&inc.abs_path));
        let key = walk_cache.dedupe_key(&inc.abs_path);
        let depth = ir
            .primary_included_depths
            .get(idx)
            .copied()
            .unwrap_or(1)
            .max(1);
        initial_depths
            .entry(key.clone())
            .and_modify(|d| *d = (*d).min(depth))
            .or_insert(depth);
        match ir.runtime {
            Runtime::Antigravity => {
                primary_expanded.insert((key.clone(), ExpandSyntax::AntigravityInclude));
            }
            Runtime::Claude => {
                primary_expanded.insert((key.clone(), ExpandSyntax::ClaudeImport));
            }
            Runtime::OpenCode => {}
        }
        if seen_canon.insert(key) {
            ir.security_union_files.push(inc.clone());
        }
    }

    let mut candidates: Vec<UnionCandidate> = Vec::new();

    if matches!(req.scope, Scope::User | Scope::Effective) {
        if let Some(ref override_root) = req.user_root_override {
            collect_user_root_candidates(
                override_root,
                override_root,
                None,
                walk_cache,
                &mut candidates,
                &mut ir.skips,
            );
        } else {
            collect_default_user_roots(ir.runtime, walk_cache, &mut candidates, &mut ir.skips);
        }
    }

    if matches!(req.scope, Scope::Project | Scope::Effective) {
        collect_project_union_candidates(
            &req.project_root,
            req.scope,
            req.user_root_override.is_some(),
            req.ancestor_stop_root.as_deref(),
            walk_cache,
            &mut candidates,
            &mut ir.skips,
        );
    }

    for cand in candidates {
        if !is_scannable_artifact_ext(&cand.path) {
            continue;
        }
        let exact_key = fs_safe::normalize_for_containment(&cand.path);
        if seen_exact.contains(&exact_key) {
            continue;
        }
        let canon = walk_cache.dedupe_key(&cand.path);
        if !seen_canon.insert(canon) {
            continue;
        }
        seen_exact.insert(exact_key);
        ir.total_discovered_candidates += 1;

        let rel = format_union_rel_path(
            &cand.path,
            &cand.base,
            cand.layer,
            req.scope,
            cand.user_root_label,
        );
        match fs_safe::safe_read_utf8(&cand.path, &rel, budget) {
            Ok(read) => {
                ir.security_union_files.push(LoadedFile {
                    abs_path: cand.path,
                    rel_path: rel,
                    boundary_root: cand.base,
                    layer: cand.layer,
                    kind: cand.kind,
                    raw_bytes_len: read.raw_bytes_len,
                    content: read.content,
                    line_count: read.line_count,
                });
            }
            Err(skip) => ir.skips.push(skip),
        }
    }

    // Expand cross-runtime Antigravity includes/manifests, Claude @imports, and
    // OpenCode instructions[]/skills via a bounded work queue preserving real include depths.
    expand::expand_cross_runtime_union_references(
        ir,
        req,
        cfg,
        budget,
        walk_cache,
        &initial_depths,
        &mut primary_expanded,
        &mut seen_exact,
        &mut seen_canon,
    );

    // P1-6: Validate EVERY deduplicated .json / .jsonc / config file in security_union_files once.
    expand::validate_all_union_json_files(ir);
}

fn collect_default_user_roots(
    primary_rt: Runtime,
    walk_cache: &mut WalkCache,
    candidates: &mut Vec<UnionCandidate>,
    skips: &mut Vec<SkipEntry>,
) {
    for rt in [Runtime::Antigravity, Runtime::Claude, Runtime::OpenCode] {
        let label = if rt == primary_rt {
            None
        } else {
            Some(match rt {
                Runtime::Antigravity => "antigravity-user",
                Runtime::Claude => "claude-user",
                Runtime::OpenCode => "opencode-user",
            })
        };
        let Some(uroot) = default_user_config_root(rt) else {
            continue;
        };
        collect_user_root_candidates(&uroot, &uroot, label, walk_cache, candidates, skips);
        let Some(parent) = uroot.parent() else {
            continue;
        };
        match rt {
            Runtime::Antigravity => {
                let display_base = parent.parent().unwrap_or(parent);
                for name in ["GEMINI.md", "AGENTS.md"] {
                    let p = parent.join(name);
                    if p.exists() || fs::symlink_metadata(&p).is_ok() {
                        candidates.push(UnionCandidate {
                            path: p,
                            base: display_base.to_path_buf(),
                            layer: Layer::User,
                            kind: ArtifactKind::RuleRoot,
                            user_root_label: None,
                        });
                    }
                }
            }
            Runtime::Claude => {
                let cj = parent.join(".claude.json");
                if cj.exists() || fs::symlink_metadata(&cj).is_ok() {
                    candidates.push(UnionCandidate {
                        path: cj,
                        base: parent.to_path_buf(),
                        layer: Layer::User,
                        kind: ArtifactKind::McpConfig,
                        user_root_label: label,
                    });
                }
            }
            Runtime::OpenCode => {}
        }
    }
}

fn format_union_rel_path(
    path: &Path,
    base: &Path,
    layer: Layer,
    scope: Scope,
    user_root_label: Option<&str>,
) -> String {
    let rel = display_rel_path(path, base, layer, scope);
    if layer == Layer::User {
        if let Some(lbl) = user_root_label {
            if let Some(stripped) = rel.strip_prefix("user/") {
                return format!("user/{lbl}/{stripped}");
            }
            return format!("{lbl}/{rel}");
        }
    }
    rel
}

fn collect_user_root_candidates(
    uroot: &Path,
    base: &Path,
    user_root_label: Option<&'static str>,
    walk_cache: &mut WalkCache,
    candidates: &mut Vec<UnionCandidate>,
    skips: &mut Vec<SkipEntry>,
) {
    if !super::user_root_available(uroot, user_root_label, skips) {
        return;
    }
    let direct_files = [
        ("GEMINI.md", ArtifactKind::RuleRoot),
        ("AGENTS.md", ArtifactKind::RuleRoot),
        ("CLAUDE.md", ArtifactKind::RuleRoot),
        ("CLAUDE.local.md", ArtifactKind::RuleRoot),
        ("mcp_config.json", ArtifactKind::McpConfig),
        (".mcp.json", ArtifactKind::McpConfig),
        ("opencode.json", ArtifactKind::McpConfig),
        ("opencode.jsonc", ArtifactKind::McpConfig),
        ("hooks.json", ArtifactKind::HooksConfig),
        ("settings.json", ArtifactKind::Settings),
        ("settings.local.json", ArtifactKind::Settings),
        ("rules.json", ArtifactKind::Manifest),
        ("skills.json", ArtifactKind::Manifest),
        ("plugins.json", ArtifactKind::Manifest),
    ];
    for (name, kind) in direct_files {
        let p = uroot.join(name);
        if p.exists() || fs::symlink_metadata(&p).is_ok() {
            candidates.push(UnionCandidate {
                path: p,
                base: base.to_path_buf(),
                layer: Layer::User,
                kind,
                user_root_label,
            });
        }
    }

    let subdirs = [
        "rules",
        "skills",
        "agents",
        "commands",
        "memory",
        "projects",
        ".agents",
        ".agent",
        "_agents",
        "_agent",
        ".claude",
        ".opencode",
    ];
    for dname in subdirs {
        let dpath = uroot.join(dname);
        if fs::symlink_metadata(&dpath).is_ok() {
            let mut walked = Vec::new();
            fs_safe::walk_dir_sorted_cached(
                &dpath,
                base,
                fs_safe::MAX_DEPTH,
                walk_cache,
                &mut walked,
                skips,
            );
            for f in walked {
                candidates.push(UnionCandidate {
                    kind: classify_security_union_file(&f),
                    path: f,
                    base: base.to_path_buf(),
                    layer: Layer::User,
                    user_root_label,
                });
            }
        }
    }
}

fn collect_project_union_candidates(
    project: &Path,
    scope: Scope,
    hermetic_root: bool,
    ancestor_stop_root: Option<&Path>,
    walk_cache: &mut WalkCache,
    candidates: &mut Vec<UnionCandidate>,
    skips: &mut Vec<SkipEntry>,
) {
    let mut dirs_to_scan: Vec<PathBuf> = vec![project.to_path_buf()];

    // P1-3: In Effective scope (unless bounded by hermetic --root without explicit ancestor_stop_root),
    // walk ancestor directories up to git root (or ancestor_stop_root) so 3-runtime union coverage matches adapters.
    let allow_ancestors =
        scope == Scope::Effective && (!hermetic_root || ancestor_stop_root.is_some());
    if allow_ancestors {
        let stop_target = match (fs_safe::find_git_root(project), ancestor_stop_root) {
            (Some(gr), Some(anc)) if fs_safe::is_path_within(&gr, anc) => Some(gr),
            (_, Some(anc)) => Some(anc.to_path_buf()),
            (Some(gr), None) => Some(gr),
            (None, None) => None,
        };
        if let Some(stop_root) = stop_target {
            let mut cur = project.to_path_buf();
            let mut steps = 0usize;
            while cur != stop_root && steps < fs_safe::MAX_DEPTH {
                let Some(parent) = cur.parent() else {
                    break;
                };
                if parent == cur {
                    break;
                }
                cur = parent.to_path_buf();
                dirs_to_scan.push(cur.clone());
                steps += 1;
            }
        }
    }

    let root_files = [
        ("GEMINI.md", ArtifactKind::RuleRoot),
        ("AGENTS.md", ArtifactKind::RuleRoot),
        ("CLAUDE.md", ArtifactKind::RuleRoot),
        ("CLAUDE.local.md", ArtifactKind::RuleRoot),
        (".mcp.json", ArtifactKind::McpConfig),
        ("opencode.json", ArtifactKind::McpConfig),
        ("opencode.jsonc", ArtifactKind::McpConfig),
    ];
    let dot_dirs = [
        ".agents",
        ".agent",
        "_agents",
        "_agent",
        ".claude",
        ".opencode",
    ];

    for dir in &dirs_to_scan {
        for (name, kind) in root_files {
            let p = dir.join(name);
            if p.exists() || fs::symlink_metadata(&p).is_ok() {
                candidates.push(UnionCandidate {
                    path: p,
                    base: project.to_path_buf(),
                    layer: Layer::Project,
                    kind,
                    user_root_label: None,
                });
            }
        }
        for dname in dot_dirs {
            let dpath = dir.join(dname);
            if fs::symlink_metadata(&dpath).is_ok() {
                let mut walked = Vec::new();
                fs_safe::walk_dir_sorted_cached(
                    &dpath,
                    project,
                    fs_safe::MAX_DEPTH,
                    walk_cache,
                    &mut walked,
                    skips,
                );
                for f in walked {
                    candidates.push(UnionCandidate {
                        kind: classify_security_union_file(&f),
                        path: f,
                        base: project.to_path_buf(),
                        layer: Layer::Project,
                        user_root_label: None,
                    });
                }
            }
        }
    }

    let agents_dir = project.join("agents");
    if fs::symlink_metadata(&agents_dir).is_ok() {
        let mut walked = Vec::new();
        fs_safe::walk_dir_sorted_cached(
            &agents_dir,
            project,
            fs_safe::MAX_DEPTH,
            walk_cache,
            &mut walked,
            skips,
        );
        for f in walked {
            candidates.push(UnionCandidate {
                kind: classify_security_union_file(&f),
                path: f,
                base: project.to_path_buf(),
                layer: Layer::Project,
                user_root_label: None,
            });
        }
    }

    let nested = fs_safe::discover_nested_agent_configs(project, true, skips);
    for f in nested.files {
        candidates.push(UnionCandidate {
            kind: classify_security_union_file(&f),
            path: f,
            base: project.to_path_buf(),
            layer: Layer::Project,
            user_root_label: None,
        });
    }
    for cfg_dir in nested.config_dirs {
        let mut walked = Vec::new();
        fs_safe::walk_dir_sorted_cached(
            &cfg_dir,
            project,
            fs_safe::MAX_DEPTH,
            walk_cache,
            &mut walked,
            skips,
        );
        for f in walked {
            candidates.push(UnionCandidate {
                kind: classify_security_union_file(&f),
                path: f,
                base: project.to_path_buf(),
                layer: Layer::Project,
                user_root_label: None,
            });
        }
    }
}

pub(super) fn classify_security_union_file(path: &Path) -> ArtifactKind {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        fname.as_str(),
        "agents.md" | "gemini.md" | "claude.md" | "claude.local.md"
    ) {
        ArtifactKind::RuleRoot
    } else if fname == "skill.md" {
        ArtifactKind::Skill
    } else if fname == "mcp_config.json"
        || fname == ".mcp.json"
        || fname == "opencode.json"
        || fname == "opencode.jsonc"
    {
        ArtifactKind::McpConfig
    } else if fname == "hooks.json" {
        ArtifactKind::HooksConfig
    } else if fname == "settings.json" || fname == "settings.local.json" {
        ArtifactKind::Settings
    } else if fname == "skills.json" || fname == "plugins.json" || fname == "rules.json" {
        ArtifactKind::Manifest
    } else if fname.ends_with(".md")
        && path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("agents"))
            .unwrap_or(false)
    {
        ArtifactKind::Agent
    } else {
        ArtifactKind::OtherSecurity
    }
}

fn is_scannable_artifact_ext(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(ext.as_str(), "md" | "json" | "jsonc" | "txt")
}
