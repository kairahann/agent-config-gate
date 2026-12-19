use std::collections::HashMap;
use std::path::PathBuf;

use crate::model::{ContextIr, FrontmatterState, LoadedFile};
use crate::parse::ac::LineIndex;
use crate::parse::frontmatter::parse_frontmatter;
use crate::parse::markdown::{scan_markdown, MarkdownScan};

/// Per-run lookup cache sharing `FrontmatterState`, `MarkdownScan`, and `LineIndex`
/// across all rules so each file is parsed at most once.
/// Internal `HashMap`s are never iterated for output order, preserving determinism.
pub(crate) struct RuleParseCache<'a> {
    known_fm: HashMap<PathBuf, &'a FrontmatterState>,
    extra_fm: HashMap<PathBuf, FrontmatterState>,
    md_scans: HashMap<PathBuf, MarkdownScan>,
    line_indices: HashMap<PathBuf, LineIndex>,
}

impl<'a> RuleParseCache<'a> {
    pub(crate) fn new(ir: &'a ContextIr) -> Self {
        let mut known_fm = HashMap::with_capacity(ir.rules.len() + ir.skills.len());
        for r in &ir.rules {
            known_fm.insert(r.file.abs_path.clone(), &r.frontmatter);
        }
        for s in &ir.skills {
            known_fm.insert(s.file.abs_path.clone(), &s.frontmatter);
        }
        Self {
            known_fm,
            extra_fm: HashMap::new(),
            md_scans: HashMap::with_capacity(ir.rules.len() + ir.skills.len()),
            line_indices: HashMap::with_capacity(ir.rules.len() + ir.skills.len()),
        }
    }

    pub(crate) fn frontmatter(&mut self, file: &LoadedFile) -> &FrontmatterState {
        if let Some(fm) = self.known_fm.get(&file.abs_path) {
            return fm;
        }
        if !self.extra_fm.contains_key(&file.abs_path) {
            let parsed = parse_frontmatter(&file.content);
            self.extra_fm.insert(file.abs_path.clone(), parsed);
        }
        &self.extra_fm[&file.abs_path]
    }

    pub(crate) fn fm_end_line(&mut self, file: &LoadedFile) -> usize {
        match self.frontmatter(file) {
            FrontmatterState::Parsed(d) => d.end_line,
            _ => 0,
        }
    }

    pub(crate) fn markdown(&mut self, file: &LoadedFile) -> &MarkdownScan {
        if !self.md_scans.contains_key(&file.abs_path) {
            let fm_end = self.fm_end_line(file);
            let scan = scan_markdown(&file.content, fm_end);
            self.md_scans.insert(file.abs_path.clone(), scan);
        }
        &self.md_scans[&file.abs_path]
    }

    pub(crate) fn line_index(&mut self, file: &LoadedFile) -> &LineIndex {
        if !self.line_indices.contains_key(&file.abs_path) {
            let li = LineIndex::build(&file.content);
            self.line_indices.insert(file.abs_path.clone(), li);
        }
        &self.line_indices[&file.abs_path]
    }

    pub(crate) fn prepare_for_r07(&mut self, file: &LoadedFile) {
        let _ = self.markdown(file);
        let _ = self.line_index(file);
    }

    pub(crate) fn get_r07_bundle(&self, file: &LoadedFile) -> (&MarkdownScan, &LineIndex) {
        (
            &self.md_scans[&file.abs_path],
            &self.line_indices[&file.abs_path],
        )
    }

    pub(crate) fn prepare_for_r09(&mut self, file: &LoadedFile, is_md: bool) {
        let _ = self.line_index(file);
        if is_md {
            let _ = self.markdown(file);
        }
    }

    pub(crate) fn get_r09_bundle(
        &self,
        file: &LoadedFile,
        is_md: bool,
    ) -> (&LineIndex, Option<&FrontmatterState>, Option<&MarkdownScan>) {
        let li = &self.line_indices[&file.abs_path];
        if !is_md {
            return (li, None, None);
        }
        let fm = self
            .known_fm
            .get(&file.abs_path)
            .copied()
            .or_else(|| self.extra_fm.get(&file.abs_path));
        let md = self.md_scans.get(&file.abs_path);
        (li, fm, md)
    }
}
