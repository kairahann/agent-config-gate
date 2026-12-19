use std::collections::VecDeque;

use crate::model::Range;

pub const MAX_PATTERNS: usize = 1_000;
pub const MAX_PATTERN_BYTES: usize = 65_536;
pub const MAX_STATES: usize = 65_536;
pub const MAX_MATCHES_PER_FILE: usize = 10_000;

const CHECKPOINT_SHIFT: usize = 8; // 256-byte blocks for O(1) UTF-8 column lookup

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcMatch {
    pub pattern_id: usize,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcScanResult {
    pub matches: Vec<AcMatch>,
    pub cap_reached: bool,
}

#[derive(Debug, Clone)]
struct State {
    next: Vec<(u8, usize)>,
    fail: usize,
    dict_link: usize,
    output: Option<(usize, usize)>, // (lowest pattern_id after folding, pattern_len)
}

impl State {
    fn new() -> Self {
        Self {
            next: Vec::new(),
            fail: 0,
            dict_link: 0,
            output: None,
        }
    }

    #[inline]
    fn get_next(&self, b: u8) -> Option<usize> {
        for &(k, s) in &self.next {
            if k == b {
                return Some(s);
            }
        }
        None
    }

    fn insert_next(&mut self, b: u8, s: usize) {
        for &mut (k, ref mut existing) in &mut self.next {
            if k == b {
                *existing = s;
                return;
            }
        }
        self.next.push((b, s));
    }
}

#[derive(Debug, Clone)]
pub struct AhoCorasick {
    states: Vec<State>,
    root_next: [usize; 256],
    ascii_case_insensitive: bool,
}

#[derive(Debug, Clone)]
pub struct LineIndex {
    line_starts: Vec<usize>,
    is_ascii: bool,
    /// Only populated for non-ASCII texts: cumulative Unicode scalar counts every 256 bytes.
    char_checkpoints: Vec<u32>,
    /// Only populated for non-ASCII texts: cumulative Unicode scalar count at each line start.
    line_char_starts: Vec<u32>,
}

impl LineIndex {
    pub fn build(text: &str) -> Self {
        let is_ascii = text.is_ascii();
        let bytes = text.as_bytes();
        let mut line_starts = vec![0usize];

        if is_ascii {
            for (idx, &b) in bytes.iter().enumerate() {
                if b == b'\n' {
                    line_starts.push(idx + 1);
                }
            }
            return Self {
                line_starts,
                is_ascii: true,
                char_checkpoints: Vec::new(),
                line_char_starts: Vec::new(),
            };
        }

        let mut char_checkpoints = Vec::with_capacity((bytes.len() >> CHECKPOINT_SHIFT) + 2);
        let mut line_char_starts = vec![0u32];
        let mut chars_so_far: u32 = 0;

        for (idx, &b) in bytes.iter().enumerate() {
            if (idx & ((1 << CHECKPOINT_SHIFT) - 1)) == 0 {
                char_checkpoints.push(chars_so_far);
            }
            if (b & 0xC0) != 0x80 {
                chars_so_far = chars_so_far.saturating_add(1);
            }
            if b == b'\n' {
                line_starts.push(idx + 1);
                line_char_starts.push(chars_so_far);
            }
        }
        if (bytes.len() & ((1 << CHECKPOINT_SHIFT) - 1)) == 0 {
            char_checkpoints.push(chars_so_far);
        }

        Self {
            line_starts,
            is_ascii: false,
            char_checkpoints,
            line_char_starts,
        }
    }

    /// Map a UTF-8 byte span `[start..end)` to 1-based inclusive line and 1-based unicodeCodePoints columns (`end_col` exclusive).
    pub fn span_to_range(&self, text: &str, start: usize, end: usize) -> Range {
        let clamped_start = start.min(text.len());
        let clamped_end = end.max(clamped_start).min(text.len());
        let (start_line, start_col) = self.offset_to_line_col(text, clamped_start);
        let (end_line, end_col) = self.offset_to_line_col(text, clamped_end);
        Range {
            start_line,
            end_line,
            start_col,
            end_col,
        }
    }

    pub fn offset_to_line_col(&self, text: &str, byte_offset: usize) -> (usize, usize) {
        let clamped = byte_offset.min(text.len());
        let line_idx = match self.line_starts.binary_search(&clamped) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line_start = self.line_starts[line_idx];
        if self.is_ascii {
            let col = clamped.saturating_sub(line_start) + 1;
            return (line_idx + 1, col);
        }
        let safe_end = floor_char_boundary(text, clamped);
        let col = if safe_end >= line_start {
            let total_chars = self.chars_before(text.as_bytes(), safe_end);
            let line_chars = self.line_char_starts[line_idx] as usize;
            total_chars.saturating_sub(line_chars) + 1
        } else {
            1
        };
        (line_idx + 1, col)
    }

    #[inline]
    fn chars_before(&self, bytes: &[u8], byte_offset: usize) -> usize {
        let block = byte_offset >> CHECKPOINT_SHIFT;
        let base_byte = block << CHECKPOINT_SHIFT;
        let mut count = self.char_checkpoints[block] as usize;
        for &b in &bytes[base_byte..byte_offset] {
            if (b & 0xC0) != 0x80 {
                count += 1;
            }
        }
        count
    }
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

#[inline]
fn fold_byte(b: u8, ascii_ci: bool) -> u8 {
    if ascii_ci && b.is_ascii_uppercase() {
        b + 32
    } else {
        b
    }
}

impl AhoCorasick {
    pub fn build<S: AsRef<str>>(
        patterns: &[S],
        ascii_case_insensitive: bool,
    ) -> Result<Self, &'static str> {
        if patterns.len() > MAX_PATTERNS {
            return Err("Aho-Corasick pattern count exceeds cap (1000).");
        }
        let mut total_bytes = 0usize;
        let mut states = vec![State::new()];

        for (pat_id, pat_ref) in patterns.iter().enumerate() {
            let pat = pat_ref.as_ref().as_bytes();
            if pat.is_empty() {
                continue;
            }
            total_bytes = total_bytes.saturating_add(pat.len());
            if total_bytes > MAX_PATTERN_BYTES {
                return Err("Aho-Corasick total pattern bytes exceeds cap (65536).");
            }
            let mut cur = 0usize;
            for &raw_b in pat {
                let b = fold_byte(raw_b, ascii_case_insensitive);
                if let Some(next_state) = states[cur].get_next(b) {
                    cur = next_state;
                } else {
                    if states.len() >= MAX_STATES {
                        return Err("Aho-Corasick state count exceeds cap (65536).");
                    }
                    let new_id = states.len();
                    states.push(State::new());
                    states[cur].insert_next(b, new_id);
                    cur = new_id;
                }
            }
            // Post-fold pattern deduplication: keep lowest pattern_id on identical folded sequences.
            if states[cur].output.is_none() {
                states[cur].output = Some((pat_id, pat.len()));
            }
        }

        // Direct O(1) root dispatch table (most scanned bytes stay at state 0)
        let mut root_next = [0usize; 256];
        for &(b, child) in &states[0].next {
            root_next[b as usize] = child;
        }

        // BFS failure & dictionary output links (O(1) per state; zero output-vector cloning)
        let mut queue = VecDeque::new();
        let root_children: Vec<(u8, usize)> = states[0].next.clone();
        for (_, child) in root_children {
            states[child].fail = 0;
            states[child].dict_link = 0;
            queue.push_back(child);
        }

        while let Some(u) = queue.pop_front() {
            let edges: Vec<(u8, usize)> = states[u].next.clone();
            for (b, v) in edges {
                let mut f = states[u].fail;
                while f != 0 && states[f].get_next(b).is_none() {
                    f = states[f].fail;
                }
                let target_fail = if f == 0 {
                    root_next[b as usize]
                } else {
                    states[f].get_next(b).unwrap_or(0)
                };
                states[v].fail = target_fail;
                states[v].dict_link = if states[target_fail].output.is_some() {
                    target_fail
                } else {
                    states[target_fail].dict_link
                };
                queue.push_back(v);
            }
        }

        Ok(Self {
            states,
            root_next,
            ascii_case_insensitive,
        })
    }

    /// Scans raw UTF-8 bytes without modifying the original slice (safe on Turkish `İ`).
    pub fn find_all(&self, text: &str) -> AcScanResult {
        self.find_all_filtered(text, |_| true)
    }

    /// Scans raw UTF-8 bytes and applies `predicate` to candidate matches BEFORE longest-first
    /// overlap deduplication so an invalid longer match cannot mask a valid shorter match.
    pub fn find_all_filtered<F>(&self, text: &str, mut predicate: F) -> AcScanResult
    where
        F: FnMut(&AcMatch) -> bool,
    {
        let mut raw_matches = Vec::new();
        let mut cap_reached = false;
        let mut state = 0usize;

        for (i, &raw_b) in text.as_bytes().iter().enumerate() {
            let b = fold_byte(raw_b, self.ascii_case_insensitive);
            if state == 0 {
                state = self.root_next[b as usize];
            } else {
                while state != 0 && self.states[state].get_next(b).is_none() {
                    state = self.states[state].fail;
                }
                if state == 0 {
                    state = self.root_next[b as usize];
                } else if let Some(next) = self.states[state].get_next(b) {
                    state = next;
                }
            }
            let st = &self.states[state];
            if st.output.is_some() || st.dict_link != 0 {
                let mut out_s = if st.output.is_some() {
                    state
                } else {
                    st.dict_link
                };
                while out_s != 0 {
                    if let Some((pat_id, pat_len)) = self.states[out_s].output {
                        if raw_matches.len() >= MAX_MATCHES_PER_FILE {
                            cap_reached = true;
                            break;
                        }
                        let end = i + 1;
                        let start = end.saturating_sub(pat_len);
                        let cand = AcMatch {
                            pattern_id: pat_id,
                            start,
                            end,
                        };
                        if predicate(&cand) {
                            raw_matches.push(cand);
                        }
                    }
                    out_s = self.states[out_s].dict_link;
                }
                if cap_reached {
                    break;
                }
            }
        }

        let matches = dedup_longest_first(raw_matches);
        AcScanResult {
            matches,
            cap_reached,
        }
    }
}

/// Deterministic overlap dedup: earliest start, then longest match, then lowest pattern ID.
fn dedup_longest_first(mut raw: Vec<AcMatch>) -> Vec<AcMatch> {
    raw.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| b.end.cmp(&a.end))
            .then_with(|| a.pattern_id.cmp(&b.pattern_id))
    });
    let mut out: Vec<AcMatch> = Vec::with_capacity(raw.len());
    let mut last_end = 0usize;
    for m in raw {
        if m.start >= last_end {
            last_end = m.end;
            out.push(m);
        }
    }
    out
}

/// Std scalar word boundary check (`!(c.is_alphanumeric() || c == '_')`).
pub fn has_word_boundaries(text: &str, start: usize, end: usize) -> bool {
    let left_ok = if start == 0 {
        true
    } else if text.is_char_boundary(start) {
        text[..start]
            .chars()
            .next_back()
            .map(|c| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(true)
    } else {
        false
    };
    let right_ok = if end >= text.len() {
        true
    } else if text.is_char_boundary(end) {
        text[end..]
            .chars()
            .next()
            .map(|c| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(true)
    } else {
        false
    };
    left_ok && right_ok
}
