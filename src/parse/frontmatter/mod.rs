mod block;
mod scalar;

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{FrontmatterData, FrontmatterState};

use block::{parse_block_scalar, parse_block_scalar_header, parse_empty_value_block};
use scalar::{parse_flow_list, parse_scalar_value, split_mapping_key, strip_inline_comment};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YamlMode {
    Frontmatter,
    StrictSubset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YamlSubsetError {
    Malformed { line: usize, reason: String },
    UnsupportedSubset { line: usize, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlSubsetDoc {
    pub scalars: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
    pub metadata: BTreeMap<String, String>,
}

/// Anchored `\A---` frontmatter extractor on LF-normalized text.
pub fn parse_frontmatter(normalized_md: &str) -> FrontmatterState {
    let Some(first_line) = normalized_md.split('\n').next() else {
        return FrontmatterState::Absent;
    };
    if first_line.trim_end_matches([' ', '\t']) != "---" {
        return FrontmatterState::Absent;
    }
    let lines: Vec<&str> = normalized_md.split('\n').collect();

    let mut close_idx: Option<usize> = None;
    let mut in_block_scalar_indent: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate().skip(1) {
        if let Some(min_ind) = in_block_scalar_indent {
            if line.bytes().all(|b| b == b' ' || b == b'\t') {
                continue;
            }
            let ind = count_leading_spaces(line);
            if ind >= min_ind && min_ind > 0 {
                continue;
            }
            if min_ind == 0 && ind > 0 {
                in_block_scalar_indent = Some(ind);
                continue;
            }
            in_block_scalar_indent = None;
        }

        if is_column0_doc_delimiter(line) {
            close_idx = Some(idx);
            break;
        }

        if !line.starts_with(' ') && !line.starts_with('\t') {
            if let Some((_, rest)) = split_mapping_key(line, false) {
                let val = strip_inline_comment(rest.trim_start_matches(' '));
                if matches!(val.as_bytes().first(), Some(b'|' | b'>')) {
                    in_block_scalar_indent = Some(0);
                }
            }
        }
    }

    let Some(end_idx) = close_idx else {
        return FrontmatterState::Malformed {
            line: 1,
            reason: "Frontmatter opening '---' has no closing delimiter.".to_string(),
        };
    };

    let body_lines = &lines[1..end_idx];
    let inner = body_lines.join("\n");
    let raw_normalized_bytes = inner.len() as u64;
    let end_line = end_idx + 1;
    let mut body_byte_offset = 0usize;
    for ln in &lines[..=end_idx] {
        body_byte_offset = body_byte_offset.saturating_add(ln.len());
        if body_byte_offset < normalized_md.len()
            && normalized_md.as_bytes()[body_byte_offset] == b'\n'
        {
            body_byte_offset += 1;
        }
    }

    match parse_yaml_mapping(&inner, 2, YamlMode::Frontmatter) {
        Ok(doc) => FrontmatterState::Parsed(FrontmatterData {
            raw_normalized_bytes,
            end_line,
            body_byte_offset,
            scalars: doc.scalars,
            lists: doc.lists,
            metadata: doc.metadata,
        }),
        Err(YamlSubsetError::Malformed { line, reason }) => {
            FrontmatterState::Malformed { line, reason }
        }
        Err(YamlSubsetError::UnsupportedSubset { line, reason }) => {
            FrontmatterState::UnsupportedSubset { line, reason }
        }
    }
}

fn is_column0_doc_delimiter(line: &str) -> bool {
    if let Some(rest) = line
        .strip_prefix("---")
        .or_else(|| line.strip_prefix("..."))
    {
        rest.bytes().all(|b| b == b' ' || b == b'\t')
    } else {
        false
    }
}

/// Parses a top-level YAML mapping in our explicitly enumerated subset.
pub fn parse_yaml_mapping(
    yaml: &str,
    start_line: usize,
    mode: YamlMode,
) -> Result<YamlSubsetDoc, YamlSubsetError> {
    if yaml.starts_with('\u{FEFF}') {
        return Err(YamlSubsetError::UnsupportedSubset {
            line: start_line,
            reason: "UTF-8 BOM stream marker inside YAML input is outside the subset.".to_string(),
        });
    }
    let normalized = yaml.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed_eof = normalized.strip_suffix('\n').unwrap_or(&normalized);
    let lines: Vec<&str> = if trimmed_eof.is_empty() {
        Vec::new()
    } else {
        trimmed_eof.split('\n').collect()
    };
    let mut scalars = BTreeMap::new();
    let mut lists = BTreeMap::new();
    let mut metadata = BTreeMap::new();
    let mut seen_keys = BTreeSet::new();
    let mut i = 0usize;

    while i < lines.len() {
        let line_no = start_line + i;
        let line = lines[i];

        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            i += 1;
            continue;
        }
        if line.starts_with('\t') {
            if mode == YamlMode::StrictSubset {
                return Err(YamlSubsetError::UnsupportedSubset {
                    line: line_no,
                    reason: "Leading tab in general YAML document is outside the subset."
                        .to_string(),
                });
            }
            return Err(YamlSubsetError::Malformed {
                line: line_no,
                reason: "Tab indentation is invalid in YAML.".to_string(),
            });
        }
        if line.starts_with(' ') {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Unexpected top-level indentation outside a block construct.".to_string(),
            });
        }
        let trimmed = line.trim_end();
        if trimmed.starts_with('%')
            || is_column0_doc_delimiter(line)
            || trimmed.starts_with("--- ")
            || trimmed.starts_with("... ")
        {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "YAML directives or multi-document markers are outside the subset."
                    .to_string(),
            });
        }
        if trimmed.starts_with("- ")
            || trimmed == "-"
            || trimmed.starts_with("? ")
            || trimmed == "?"
        {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Top-level sequences or explicit keys are outside the subset.".to_string(),
            });
        }

        let Some((key, rest)) = split_mapping_key(line, false) else {
            return Err(classify_non_mapping_line(line, line_no, mode));
        };

        if key == "<<" {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "YAML merge keys are outside the subset.".to_string(),
            });
        }

        // Central duplicate-key check across ALL value branches (scalar, block, list, empty, metadata).
        if !seen_keys.insert(key.to_string()) {
            return Err(YamlSubsetError::Malformed {
                line: line_no,
                reason: format!("Duplicate YAML key '{key}' in mapping."),
            });
        }

        let rest_trimmed = rest.trim_start_matches(' ');
        if rest_trimmed.starts_with('\t') {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Tab after mapping colon is outside the subset.".to_string(),
            });
        }
        let val_part = strip_inline_comment(rest_trimmed);

        if val_part.is_empty() {
            i += 1;
            i = parse_empty_value_block(
                &lines,
                i,
                start_line,
                key,
                mode,
                &mut scalars,
                &mut lists,
                &mut metadata,
            )?;
            continue;
        }

        if let Some(style) = parse_block_scalar_header(val_part, line_no)? {
            let (text, next_i) = parse_block_scalar(&lines, i + 1, start_line, style, mode)?;
            scalars.insert(key.to_string(), text);
            i = next_i;
            continue;
        }

        if val_part.starts_with('[') {
            let items = parse_flow_list(val_part, &lines[i + 1..], line_no, mode)?;
            lists.insert(key.to_string(), items);
            i += 1;
            continue;
        }

        if val_part.starts_with('{') {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Flow mappings are outside the YAML subset.".to_string(),
            });
        }

        let scalar = parse_scalar_value(val_part, &lines[i + 1..], line_no, mode)?;
        if i + 1 < lines.len() {
            let next_line = lines[i + 1];
            if !next_line.trim().is_empty()
                && !next_line.trim_start().starts_with('#')
                && next_line.starts_with(' ')
            {
                return Err(YamlSubsetError::UnsupportedSubset {
                    line: line_no + 1,
                    reason: "Multi-line plain scalars are outside the YAML subset.".to_string(),
                });
            }
        }
        scalars.insert(key.to_string(), scalar);
        i += 1;
    }

    Ok(YamlSubsetDoc {
        scalars,
        lists,
        metadata,
    })
}

pub(super) fn classify_non_mapping_line(
    line: &str,
    line_no: usize,
    mode: YamlMode,
) -> YamlSubsetError {
    if mode == YamlMode::StrictSubset {
        return YamlSubsetError::UnsupportedSubset {
            line: line_no,
            reason: "Top-level non-simple-mapping YAML construct is outside the subset."
                .to_string(),
        };
    }
    let trimmed = line.trim();
    if trimmed.starts_with('&')
        || trimmed.starts_with('*')
        || trimmed.starts_with('!')
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.starts_with('"')
        || trimmed.starts_with('\'')
        || trimmed.starts_with('|')
        || trimmed.starts_with('>')
        || trimmed.starts_with(':')
        || trimmed.contains(": ")
        || trimmed.ends_with(':')
    {
        return YamlSubsetError::UnsupportedSubset {
            line: line_no,
            reason: "Complex YAML syntax outside the supported frontmatter subset.".to_string(),
        };
    }
    YamlSubsetError::Malformed {
        line: line_no,
        reason: "Expected 'key: value' mapping entry in YAML frontmatter.".to_string(),
    }
}

pub(super) fn count_leading_spaces(s: &str) -> usize {
    s.bytes().take_while(|&b| b == b' ').count()
}
