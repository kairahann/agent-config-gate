use std::collections::BTreeMap;

use super::scalar::{parse_scalar_value, split_mapping_key, strip_inline_comment};
use super::{classify_non_mapping_line, count_leading_spaces, YamlMode, YamlSubsetError};

#[derive(Debug, Clone, Copy)]
pub(super) enum BlockFold {
    Literal,
    Folded,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum BlockChomp {
    Clip,
    Strip,
    Keep,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct BlockScalarStyle {
    pub(super) fold: BlockFold,
    pub(super) chomp: BlockChomp,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn parse_empty_value_block(
    lines: &[&str],
    start_idx: usize,
    start_line: usize,
    key: &str,
    mode: YamlMode,
    scalars: &mut BTreeMap<String, String>,
    lists: &mut BTreeMap<String, Vec<String>>,
    metadata: &mut BTreeMap<String, String>,
) -> Result<usize, YamlSubsetError> {
    let mut i = start_idx;
    while i < lines.len() && (lines[i].trim().is_empty() || lines[i].trim_start().starts_with('#'))
    {
        i += 1;
    }
    if i >= lines.len() {
        scalars.insert(key.to_string(), String::new());
        return Ok(i);
    }

    let first_line = lines[i];
    if first_line.starts_with('\t') {
        if mode == YamlMode::StrictSubset {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: start_line + i,
                reason: "Tab indentation under empty value is outside the subset.".to_string(),
            });
        }
        return Err(YamlSubsetError::Malformed {
            line: start_line + i,
            reason: "Tab indentation is invalid in YAML.".to_string(),
        });
    }
    let indent = count_leading_spaces(first_line);
    let trimmed = first_line.trim_start_matches(' ');

    if indent == 0 && (trimmed.starts_with("- ") || trimmed == "-") {
        return parse_block_list(lines, i, start_line, 0, key, mode, lists);
    }

    if indent == 0 {
        if mode == YamlMode::StrictSubset {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: start_line + start_idx.saturating_sub(1),
                reason: "Implicit null value requires explicit handling in strict YAML subset."
                    .to_string(),
            });
        }
        scalars.insert(key.to_string(), String::new());
        return Ok(i);
    }

    if trimmed.starts_with("- ") || trimmed == "-" {
        return parse_block_list(lines, i, start_line, indent, key, mode, lists);
    }

    if key == "metadata" && mode == YamlMode::Frontmatter {
        return parse_metadata_nested_map(lines, i, start_line, indent, metadata);
    }

    if mode == YamlMode::StrictSubset {
        return Err(YamlSubsetError::UnsupportedSubset {
            line: start_line + i,
            reason: "Nested mapping is outside strict YAML subset verification.".to_string(),
        });
    }

    // Frontmatter mode (P0-5): skip unknown nested maps by indentation without skipping the file.
    while i < lines.len() {
        let ln = lines[i];
        if ln.trim().is_empty() || ln.trim_start().starts_with('#') {
            i += 1;
            continue;
        }
        if count_leading_spaces(ln) >= indent {
            i += 1;
        } else {
            break;
        }
    }
    Ok(i)
}

fn parse_block_list(
    lines: &[&str],
    start_idx: usize,
    start_line: usize,
    base_indent: usize,
    key: &str,
    mode: YamlMode,
    lists: &mut BTreeMap<String, Vec<String>>,
) -> Result<usize, YamlSubsetError> {
    let mut items = Vec::new();
    let mut i = start_idx;

    while i < lines.len() {
        let ln = lines[i];
        let line_no = start_line + i;
        if ln.trim().is_empty() || ln.trim_start().starts_with('#') {
            i += 1;
            continue;
        }
        if ln.starts_with('\t') {
            if mode == YamlMode::StrictSubset {
                return Err(YamlSubsetError::UnsupportedSubset {
                    line: line_no,
                    reason: "Tab indentation inside block list is outside the subset.".to_string(),
                });
            }
            return Err(YamlSubsetError::Malformed {
                line: line_no,
                reason: "Tab indentation is invalid in YAML.".to_string(),
            });
        }
        let ind = count_leading_spaces(ln);
        if ind < base_indent {
            break;
        }
        if ind > base_indent {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Nested structure inside block list is outside the subset.".to_string(),
            });
        }
        let rest = &ln[ind..];
        let Some(after_dash) = rest.strip_prefix("- ") else {
            if rest == "-" {
                return Err(YamlSubsetError::UnsupportedSubset {
                    line: line_no,
                    reason: "Empty or multi-line sequence entry is outside the subset.".to_string(),
                });
            }
            break;
        };
        let cleaned = strip_inline_comment(after_dash.trim_start_matches(' '));
        if cleaned.is_empty()
            || cleaned.starts_with('[')
            || cleaned.starts_with('{')
            || is_block_seq_nested_or_scalar_indicator(cleaned)
        {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Complex block list item is outside the subset.".to_string(),
            });
        }
        items.push(parse_scalar_value(cleaned, &lines[i + 1..], line_no, mode)?);
        i += 1;
    }

    lists.insert(key.to_string(), items);
    Ok(i)
}

fn is_block_seq_nested_or_scalar_indicator(cleaned: &str) -> bool {
    if cleaned == "-" || cleaned.starts_with("- ") {
        return true;
    }
    if let Some(rest) = cleaned
        .strip_prefix('|')
        .or_else(|| cleaned.strip_prefix('>'))
    {
        return rest.is_empty() || rest.bytes().all(|b| matches!(b, b'-' | b'+' | b'1'..=b'9'));
    }
    false
}

fn parse_metadata_nested_map(
    lines: &[&str],
    start_idx: usize,
    start_line: usize,
    base_indent: usize,
    metadata: &mut BTreeMap<String, String>,
) -> Result<usize, YamlSubsetError> {
    let mut i = start_idx;
    while i < lines.len() {
        let ln = lines[i];
        let line_no = start_line + i;
        if ln.trim().is_empty() || ln.trim_start().starts_with('#') {
            i += 1;
            continue;
        }
        if ln.starts_with('\t') {
            return Err(YamlSubsetError::Malformed {
                line: line_no,
                reason: "Tab indentation is invalid in YAML metadata mapping.".to_string(),
            });
        }
        let ind = count_leading_spaces(ln);
        if ln[ind..].starts_with('\t') {
            return Err(YamlSubsetError::Malformed {
                line: line_no,
                reason: "Tab indentation is invalid in YAML metadata mapping.".to_string(),
            });
        }
        if ind < base_indent {
            break;
        }
        if ind > base_indent {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Metadata nesting deeper than 1 level is outside the YAML subset."
                    .to_string(),
            });
        }
        let content = &ln[ind..];
        let Some((subkey, rest)) = split_mapping_key(content, true) else {
            return Err(classify_non_mapping_line(
                content,
                line_no,
                YamlMode::Frontmatter,
            ));
        };
        if metadata.contains_key(subkey) {
            return Err(YamlSubsetError::Malformed {
                line: line_no,
                reason: format!("Duplicate YAML metadata key '{subkey}'."),
            });
        }
        let val_part = strip_inline_comment(rest.trim_start_matches(' '));
        if val_part.is_empty() {
            // Check if next non-blank line is nested deeper -> depth > 1 UnsupportedSubset
            let mut next_i = i + 1;
            while next_i < lines.len()
                && (lines[next_i].trim().is_empty() || lines[next_i].trim_start().starts_with('#'))
            {
                next_i += 1;
            }
            if next_i < lines.len() && count_leading_spaces(lines[next_i]) > base_indent {
                return Err(YamlSubsetError::UnsupportedSubset {
                    line: start_line + next_i,
                    reason: "Metadata nesting deeper than 1 level is outside the YAML subset."
                        .to_string(),
                });
            }
            metadata.insert(subkey.to_string(), String::new());
            i += 1;
            continue;
        }
        if val_part.starts_with('[')
            || val_part.starts_with('{')
            || val_part.starts_with('|')
            || val_part.starts_with('>')
        {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Complex value inside metadata mapping is outside the YAML subset."
                    .to_string(),
            });
        }
        let val = parse_scalar_value(val_part, &lines[i + 1..], line_no, YamlMode::Frontmatter)?;
        metadata.insert(subkey.to_string(), val);
        i += 1;
    }
    Ok(i)
}

pub(super) fn parse_block_scalar_header(
    val: &str,
    line_no: usize,
) -> Result<Option<BlockScalarStyle>, YamlSubsetError> {
    let first = val.as_bytes().first().copied();
    let fold = match first {
        Some(b'|') => BlockFold::Literal,
        Some(b'>') => BlockFold::Folded,
        _ => return Ok(None),
    };
    let rest = &val[1..];
    let chomp = match rest {
        "" => BlockChomp::Clip,
        "-" => BlockChomp::Strip,
        "+" => BlockChomp::Keep,
        _ => {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason:
                    "Block scalar indentation indicators or extra modifiers are outside the subset."
                        .to_string(),
            });
        }
    };
    Ok(Some(BlockScalarStyle { fold, chomp }))
}

pub(super) fn parse_block_scalar(
    lines: &[&str],
    start_idx: usize,
    start_line: usize,
    style: BlockScalarStyle,
    mode: YamlMode,
) -> Result<(String, usize), YamlSubsetError> {
    let mut i = start_idx;
    let mut block_indent: Option<usize> = None;
    let mut collected: Vec<(bool, String)> = Vec::new(); // (is_more_indented, content)

    while i < lines.len() {
        let ln = lines[i];
        let line_no = start_line + i;
        if ln.starts_with('\t') {
            if mode == YamlMode::StrictSubset {
                return Err(YamlSubsetError::UnsupportedSubset {
                    line: line_no,
                    reason: "Tab inside YAML block scalar header/content is outside the subset."
                        .to_string(),
                });
            }
            return Err(YamlSubsetError::Malformed {
                line: line_no,
                reason: "Tab indentation is invalid in YAML block scalar.".to_string(),
            });
        }
        let is_ascii_blank = ln.bytes().all(|b| b == b' ' || b == b'\t');
        if is_ascii_blank {
            if let Some(ind) = block_indent {
                let extra = ln.get(ind..).unwrap_or("");
                collected.push((false, extra.to_string()));
            } else if ln.contains('\t') {
                // Space(s) followed by tab(s): in YAML 1.2 the spaces establish block indent and the tab is content.
                let ind = count_leading_spaces(ln);
                block_indent = Some(ind);
                collected.push((false, ln[ind..].to_string()));
            } else {
                collected.push((false, String::new()));
            }
            i += 1;
            continue;
        }
        let ind = count_leading_spaces(ln);
        let base = match block_indent {
            Some(b) => b,
            None => {
                if ind == 0 {
                    break;
                }
                block_indent = Some(ind);
                ind
            }
        };
        if ind < base {
            break;
        }
        let body = &ln[base..];
        let is_more = ind > base;
        collected.push((is_more, body.to_string()));
        i += 1;
    }

    // Count and strip trailing empty lines for chomping
    let mut trailing_empty = 0usize;
    while let Some((_, s)) = collected.last() {
        if s.is_empty() {
            collected.pop();
            trailing_empty += 1;
        } else {
            break;
        }
    }

    let mut out = String::new();
    match style.fold {
        BlockFold::Literal => {
            for (idx, (_, text)) in collected.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(text);
            }
        }
        BlockFold::Folded => {
            // Exact YAML 1.2 §8.1.3 folded block scalar rules:
            // - Adjacent normal lines join with a single space ' '.
            // - A run of k empty lines between two normal lines emits k newlines (1 empty -> 1 '\n').
            // - If either adjacent line is more-indented, line breaks are NOT folded (k + 1 newlines).
            let mut idx = 0usize;
            while idx < collected.len() {
                if collected[idx].1.is_empty() {
                    let run_start = idx;
                    while idx < collected.len() && collected[idx].1.is_empty() {
                        idx += 1;
                    }
                    let empty_count = idx - run_start;
                    let prev_more = run_start > 0 && collected[run_start - 1].0;
                    let next_more = idx < collected.len() && collected[idx].0;
                    let newlines = if run_start == 0 {
                        empty_count
                    } else if prev_more || next_more {
                        empty_count + 1
                    } else {
                        empty_count
                    };
                    for _ in 0..newlines {
                        out.push('\n');
                    }
                    continue;
                }
                let (more, ref text) = collected[idx];
                if idx > 0 && !collected[idx - 1].1.is_empty() {
                    if collected[idx - 1].0 || more {
                        out.push('\n');
                    } else {
                        out.push(' ');
                    }
                }
                out.push_str(text);
                idx += 1;
            }
        }
    }

    if !collected.is_empty() {
        match style.chomp {
            BlockChomp::Strip => {}
            BlockChomp::Clip => out.push('\n'),
            BlockChomp::Keep => {
                out.push('\n');
                for _ in 0..trailing_empty {
                    out.push('\n');
                }
            }
        }
    } else if matches!(style.chomp, BlockChomp::Keep) {
        for _ in 0..trailing_empty {
            out.push('\n');
        }
    }

    Ok((out, i))
}
