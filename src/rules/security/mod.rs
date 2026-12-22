mod cross_runtime;
mod env_and_md;
mod providers;
mod r09a;
mod r09b;
mod r09c;
mod r09d;
mod r09e;
mod r09f;

pub(crate) use cross_runtime::{run_r07, run_r14};
pub use providers::redact_secrets_in_text;

use crate::model::{ArtifactKind, ContextIr, Finding, FrontmatterState, LoadedFile, SkipEntry};
use crate::parse::json::parse_json;
use crate::rules::cache::RuleParseCache;
use crate::rules::RuleRunOptions;

pub(crate) fn run_r09(
    ir: &ContextIr,
    opts: &RuleRunOptions,
    cache: &mut RuleParseCache<'_>,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
    detected_r09b_literals: &mut Vec<String>,
) {
    let ac_r09a = providers::r09a_automaton();
    let ac_r09d = r09d::r09d_automaton();
    let claude_home_state = ir.user_home.as_ref().map(|home| home.join(".claude.json"));

    for file in &ir.security_union_files {
        let low_rel = file.rel_path.to_ascii_lowercase();
        let is_md = low_rel.ends_with(".md") || low_rel.ends_with(".mdc");
        let is_json = is_json_security_file(file, &low_rel);

        cache.prepare_for_r09(file, is_md);
        let (line_index, fm_state, md_scan) = cache.get_r09_bundle(file, is_md);

        let (raw_r09a_hits, mut ord_by_kind) =
            r09a::scan_r09a_file(file, ac_r09a, line_index, md_scan, opts, findings, skips);
        let (raw_r09c_hits, mut r09c_ord) = r09c::scan_r09c_file(file, line_index, findings);

        if is_md {
            env_and_md::scan_markdown_url_creds_r09b(
                file,
                line_index,
                md_scan,
                opts,
                findings,
                detected_r09b_literals,
            );
        } else if env_and_md::is_live_dotenv_file(&file.rel_path) {
            env_and_md::scan_live_dotenv_r09b(file, line_index, findings, detected_r09b_literals);
        }

        if is_json {
            let mode = crate::adapter::json_mode_for_path(&file.rel_path);
            match parse_json(&file.content, mode) {
                Ok(root) => {
                    let claude_home_state_file =
                        claude_home_state.as_deref() == Some(file.abs_path.as_path());
                    r09b::scan_r09b_node(
                        &root,
                        file,
                        claude_home_state_file,
                        findings,
                        detected_r09b_literals,
                    );
                    r09a::scan_r09a_decoded_json(
                        &root,
                        file,
                        ac_r09a,
                        &raw_r09a_hits,
                        &mut ord_by_kind,
                        findings,
                        skips,
                    );
                    r09c::scan_r09c_decoded_json(
                        &root,
                        file,
                        &raw_r09c_hits,
                        &mut r09c_ord,
                        findings,
                    );
                    r09e::scan_r09e_decoded_json(&root, file, findings);
                    r09f::scan_r09f_decoded_json(&root, file, findings);
                }
                Err(_) => {
                    r09e::scan_r09e_raw_fallback(file, line_index, findings);
                }
            }
        }

        if matches!(file.kind, ArtifactKind::Skill | ArtifactKind::Agent) {
            run_r09d_for_file(file, fm_state, line_index, ac_r09d, findings, skips);
        }
    }
}

pub(crate) fn run_r09d_on_extra_files(
    ir: &ContextIr,
    already_covered: &std::collections::BTreeSet<std::path::PathBuf>,
    cache: &mut RuleParseCache<'_>,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    let ac_r09d = r09d::r09d_automaton();
    for s in &ir.skills {
        if !already_covered.contains(&s.file.abs_path) {
            cache.prepare_for_r09(&s.file, true);
            let (li, fm_state, _) = cache.get_r09_bundle(&s.file, true);
            run_r09d_for_file(&s.file, fm_state, li, ac_r09d, findings, skips);
        }
    }
    for o in &ir.other_files {
        if o.kind == ArtifactKind::Agent && !already_covered.contains(&o.abs_path) {
            cache.prepare_for_r09(o, true);
            let (li, fm_state, _) = cache.get_r09_bundle(o, true);
            run_r09d_for_file(o, fm_state, li, ac_r09d, findings, skips);
        }
    }
}

fn run_r09d_for_file(
    file: &LoadedFile,
    fm_state: Option<&FrontmatterState>,
    line_index: &crate::parse::ac::LineIndex,
    ac_r09d: &crate::parse::ac::AhoCorasick,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    match fm_state {
        Some(FrontmatterState::Parsed(fm)) => {
            r09d::scan_r09d_skill(file, fm, line_index, ac_r09d, findings, skips);
        }
        Some(FrontmatterState::UnsupportedSubset { .. } | FrontmatterState::Malformed { .. }) => {
            r09d::scan_r09d_raw_frontmatter(file, line_index, ac_r09d, findings, skips);
        }
        _ => {}
    }
}

pub(super) fn escape_ptr(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}

fn is_json_security_file(file: &LoadedFile, low_rel: &str) -> bool {
    low_rel.ends_with(".json")
        || low_rel.ends_with(".jsonc")
        || matches!(
            file.kind,
            ArtifactKind::McpConfig
                | ArtifactKind::HooksConfig
                | ArtifactKind::Settings
                | ArtifactKind::Manifest
        )
}
