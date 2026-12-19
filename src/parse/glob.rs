pub const MAX_GLOB_LEN: usize = 256;
pub const MAX_GLOB_SEGMENTS: usize = 32;
pub const MAX_BRACE_ALTERNATIVES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobMode {
    /// Path glob mode (Claude `paths:`, `claudeMdExcludes`, OpenCode `instructions`):
    /// `*` does NOT match `/`; supports `?`, `**`, `[abc]`/`[!a-z]`, and simple non-nested `{a,b}`.
    Path,
    /// Permission glob mode (OpenCode `permissions[]` / `permission.skill`):
    /// `*` DOES match `/`; supports `?` and `[abc]`.
    Permission,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobPattern {
    mode: GlobMode,
    alternatives: Vec<Alternative>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Alternative {
    // Equality distinguishes spellings even when consecutive stars collapse.
    source: String,
    parts: Vec<Segment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Recursive,
    Pattern(Vec<Tok>),
}

impl GlobPattern {
    pub fn compile(raw: &str, mode: GlobMode) -> Result<Self, &'static str> {
        let normalized = raw.replace('\\', "/");
        if normalized.len() > MAX_GLOB_LEN {
            return Err("Glob pattern exceeds max length (256).");
        }
        if normalized.split('/').count() > MAX_GLOB_SEGMENTS {
            return Err("Glob pattern exceeds max segment count (32).");
        }

        let sources = match mode {
            GlobMode::Path => expand_braces(&normalized)?,
            GlobMode::Permission => vec![normalized],
        };

        let alternatives = sources
            .into_iter()
            .map(|source| {
                let parts = match mode {
                    GlobMode::Permission => vec![Segment::Pattern(tokenize_glob(&source))],
                    GlobMode::Path => source
                        .split('/')
                        .map(|part| match part {
                            "**" => Segment::Recursive,
                            _ => Segment::Pattern(tokenize_glob(part)),
                        })
                        .collect(),
                };
                Alternative { source, parts }
            })
            .collect();
        Ok(Self { mode, alternatives })
    }

    pub fn is_match(&self, text: &str) -> bool {
        self.matches(text, false)
    }

    /// A directory prefix must leave at least one segment for a file.
    pub(crate) fn matches_descendants(&self, dir: &str) -> bool {
        debug_assert_eq!(self.mode, GlobMode::Path);
        self.matches(dir, true)
    }

    fn matches(&self, text: &str, directory: bool) -> bool {
        let normalized = text.contains('\\').then(|| text.replace('\\', "/"));
        let text = normalized.as_deref().unwrap_or(text);
        self.alternatives.iter().any(|alt| {
            // Permission patterns see the whole string, including slashes.
            if self.mode == GlobMode::Permission {
                return alt.parts[0].matches(text);
            }
            match_sequence::<MAX_GLOB_SEGMENTS, _, _>(
                &alt.parts,
                text.split('/'),
                directory,
                |p| matches!(p, Segment::Recursive),
                Segment::matches,
            )
        })
    }
}

/// Expands simple non-nested `{a,b}` brace groups up to `MAX_BRACE_ALTERNATIVES` (16).
fn expand_braces(pat: &str) -> Result<Vec<String>, &'static str> {
    let mut results = vec![pat.to_string()];
    loop {
        let mut next = Vec::new();
        let mut expanded_any = false;

        for item in results {
            let Some((open, close)) = find_brace_group_outside_brackets(&item)? else {
                next.push(item);
                continue;
            };
            let inside = &item[open + 1..close];
            expanded_any = true;
            let prefix = &item[..open];
            let suffix = &item[close + 1..];
            for alt in inside.split(',') {
                if next.len() >= MAX_BRACE_ALTERNATIVES {
                    return Err("Glob brace expansion exceeds max alternatives (16).");
                }
                let candidate = format!("{prefix}{alt}{suffix}");
                if candidate.len() > MAX_GLOB_LEN {
                    return Err("Expanded glob exceeds max length (256).");
                }
                next.push(candidate);
            }
        }

        results = next;
        if !expanded_any {
            break;
        }
    }
    Ok(results)
}

fn find_brace_group_outside_brackets(pat: &str) -> Result<Option<(usize, usize)>, &'static str> {
    let bytes = pat.as_bytes();
    let mut i = 0usize;
    let mut in_bracket = false;
    let mut bracket_first = false;
    let mut open_pos: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_bracket {
            if b == b']' && !bracket_first {
                in_bracket = false;
            } else {
                bracket_first = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => {
                in_bracket = true;
                bracket_first = true;
                if matches!(bytes.get(i + 1), Some(b'!' | b'^')) {
                    i += 1;
                }
            }
            b'{' => {
                if open_pos.is_some() {
                    return Err("Nested brace alternation in glob is unsupported.");
                }
                open_pos = Some(i);
            }
            b'}' => {
                if let Some(open) = open_pos {
                    return Ok(Some((open, i)));
                }
            }
            _ => {}
        }
        i += 1;
    }
    Ok(None)
}

/// One DP row bounded by the compiled pattern, independent of input length.
/// A star consumes zero items (left) or another item (previous row).
fn match_sequence<const N: usize, P, T: Copy>(
    pattern: &[P],
    text: impl Iterator<Item = T>,
    directory: bool,
    star: impl Fn(&P) -> bool,
    matches: impl Fn(&P, T) -> bool,
) -> bool {
    let mut row = [false; N];
    let row = &mut row[..pattern.len()];
    let mut empty = true;
    for (cell, p) in row.iter_mut().zip(pattern) {
        empty &= star(p);
        *cell = empty;
    }
    let mut start = true;
    for item in text {
        let mut diagonal = start;
        start = false;
        let mut left = false;
        for (cell, p) in row.iter_mut().zip(pattern) {
            left = if star(p) {
                left || *cell
            } else {
                diagonal && matches(p, item)
            };
            diagonal = *cell;
            *cell = left;
        }
    }
    let Some((&full, prefixes)) = row.split_last() else {
        return start;
    };
    if directory {
        prefixes.contains(&true) || (full && pattern.last().is_some_and(star))
    } else {
        full
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Star,
    AnyChar,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl Segment {
    fn matches(&self, text: &str) -> bool {
        let Self::Pattern(tokens) = self else {
            return true;
        };
        match_sequence::<MAX_GLOB_LEN, _, _>(
            tokens,
            text.chars(),
            false,
            |t| matches!(t, Tok::Star),
            |t, ch| match t {
                Tok::Star | Tok::AnyChar => true,
                Tok::Literal(c) => ch == *c,
                Tok::Class { negated, ranges } => {
                    ranges.iter().any(|&(lo, hi)| ch >= lo && ch <= hi) != *negated
                }
            },
        )
    }
}

fn tokenize_glob(pat: &str) -> Vec<Tok> {
    let chars: Vec<char> = pat.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                // Collapse consecutive `*` into one
                while i + 1 < chars.len() && chars[i + 1] == '*' {
                    i += 1;
                }
                out.push(Tok::Star);
            }
            '?' => out.push(Tok::AnyChar),
            '[' => {
                if let Some((tok, next_i)) = parse_char_class(&chars, i) {
                    out.push(tok);
                    i = next_i;
                    continue;
                }
                out.push(Tok::Literal('['));
            }
            c => out.push(Tok::Literal(c)),
        }
        i += 1;
    }
    out
}

fn parse_char_class(chars: &[char], start: usize) -> Option<(Tok, usize)> {
    let mut i = start + 1;
    if i >= chars.len() {
        return None;
    }
    let negated = if chars[i] == '!' || chars[i] == '^' {
        i += 1;
        true
    } else {
        false
    };
    let mut ranges = Vec::new();
    let mut first = true;
    while i < chars.len() {
        if chars[i] == ']' && !first {
            return Some((Tok::Class { negated, ranges }, i + 1));
        }
        first = false;
        let lo = chars[i];
        if i + 2 < chars.len() && chars[i + 1] == '-' && chars[i + 2] != ']' {
            let hi = chars[i + 2];
            // Reversed range (lo > hi) matches nothing per POSIX/glob semantics.
            ranges.push((lo, hi));
            i += 3;
        } else {
            ranges.push((lo, lo));
            i += 1;
        }
    }
    None
}
