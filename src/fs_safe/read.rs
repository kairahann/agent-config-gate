use std::fs;
use std::io::Read;
use std::path::Path;

use crate::model::{AppError, SkipCode, SkipEntry};

use super::path_guard::{is_cloud_placeholder, is_meta_symlink_or_junction};
use super::{MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES};

#[derive(Debug, Clone)]
pub struct ReadResult {
    pub raw_bytes_len: u64,
    pub content: String,
    pub line_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ReadBudget {
    pub files_read: usize,
    pub total_bytes_read: u64,
}

impl ReadBudget {
    pub fn new() -> Self {
        Self::default()
    }
}

pub fn normalize_text(raw: &str) -> (String, usize) {
    let without_bom = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    if !without_bom.contains('\r') {
        let line_count = count_lines_normalized(without_bom);
        return (without_bom.to_string(), line_count);
    }
    let mut out = String::with_capacity(without_bom.len());
    let bytes = without_bom.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push('\n');
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
        } else {
            let rest = &without_bom[i..];
            if let Some(ch) = rest.chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    let line_count = count_lines_normalized(&out);
    (out, line_count)
}

pub fn count_lines_normalized(normalized: &str) -> usize {
    if normalized.is_empty() {
        return 0;
    }
    let trimmed_one = normalized.strip_suffix('\n').unwrap_or(normalized);
    if trimmed_one.is_empty() {
        return 1;
    }
    trimmed_one.bytes().filter(|&b| b == b'\n').count() + 1
}

pub fn safe_read_utf8(
    path: &Path,
    rel_display: &str,
    budget: &mut ReadBudget,
) -> Result<ReadResult, SkipEntry> {
    safe_read_utf8_inner(path, rel_display, budget, false).map(|(r, _)| r)
}

pub fn safe_read_utf8_with_raw(
    path: &Path,
    rel_display: &str,
    budget: &mut ReadBudget,
) -> Result<(ReadResult, Vec<u8>), SkipEntry> {
    safe_read_utf8_inner(path, rel_display, budget, true)
}

fn safe_read_utf8_inner(
    path: &Path,
    rel_display: &str,
    budget: &mut ReadBudget,
    keep_raw: bool,
) -> Result<(ReadResult, Vec<u8>), SkipEntry> {
    if budget.files_read >= MAX_FILES {
        return Err(SkipEntry::new(
            SkipCode::MaxFilesCap,
            Some(rel_display.to_string()),
            format!("Exceeded max_files cap ({MAX_FILES})."),
        ));
    }
    let meta_before = fs::symlink_metadata(path).map_err(|_| {
        SkipEntry::new(
            SkipCode::UnreadableFile,
            Some(rel_display.to_string()),
            "Unable to inspect file metadata.",
        )
    })?;

    if is_meta_symlink_or_junction(path, &meta_before) {
        return Err(SkipEntry::new(
            SkipCode::SymlinkSkipped,
            Some(rel_display.to_string()),
            "Skipped symlink or directory junction by default.",
        ));
    }

    if is_cloud_placeholder(&meta_before) {
        return Err(SkipEntry::new(
            SkipCode::CloudPlaceholderSkipped,
            Some(rel_display.to_string()),
            "Skipped dehydrated cloud placeholder file to preserve offline execution.",
        ));
    }

    if !meta_before.file_type().is_file() {
        return Err(SkipEntry::new(
            SkipCode::NonRegularFile,
            Some(rel_display.to_string()),
            "Skipped non-regular file (FIFO, socket, device, or directory).",
        ));
    }

    let len_before = meta_before.len();
    if len_before > MAX_FILE_BYTES {
        return Err(SkipEntry::new(
            SkipCode::FileTooLarge,
            Some(rel_display.to_string()),
            format!("File exceeds max_file_bytes cap ({MAX_FILE_BYTES} bytes)."),
        ));
    }

    if budget.total_bytes_read.saturating_add(len_before) > MAX_TOTAL_BYTES {
        return Err(SkipEntry::new(
            SkipCode::MaxTotalBytesCap,
            Some(rel_display.to_string()),
            format!("Exceeded max_total_bytes cap ({MAX_TOTAL_BYTES} bytes)."),
        ));
    }

    let mtime_before = meta_before.modified().ok();
    let file = fs::File::open(path).map_err(|_| {
        SkipEntry::new(
            SkipCode::UnreadableFile,
            Some(rel_display.to_string()),
            "Failed to open file for reading.",
        )
    })?;
    let handle_meta = file.metadata().map_err(|_| {
        SkipEntry::new(
            SkipCode::InconsistentSnapshot,
            Some(rel_display.to_string()),
            "Unable to inspect opened file handle metadata.",
        )
    })?;
    if !handle_meta.file_type().is_file() || is_cloud_placeholder(&handle_meta) {
        return Err(SkipEntry::new(
            SkipCode::InconsistentSnapshot,
            Some(rel_display.to_string()),
            "File type or cloud state changed before open (TOCTOU mismatch).",
        ));
    }
    if handle_meta.len() > MAX_FILE_BYTES {
        return Err(SkipEntry::new(
            SkipCode::FileTooLarge,
            Some(rel_display.to_string()),
            format!("File exceeds max_file_bytes cap ({MAX_FILE_BYTES} bytes)."),
        ));
    }

    let mut bytes = Vec::with_capacity((len_before as usize).min(MAX_FILE_BYTES as usize));
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            SkipEntry::new(
                SkipCode::UnreadableFile,
                Some(rel_display.to_string()),
                "Failed to read file contents.",
            )
        })?;

    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(SkipEntry::new(
            SkipCode::FileTooLarge,
            Some(rel_display.to_string()),
            format!("File grew past max_file_bytes cap ({MAX_FILE_BYTES} bytes)."),
        ));
    }

    let meta_after = fs::symlink_metadata(path).map_err(|_| {
        SkipEntry::new(
            SkipCode::InconsistentSnapshot,
            Some(rel_display.to_string()),
            "File metadata unavailable after read.",
        )
    })?;
    if is_meta_symlink_or_junction(path, &meta_after)
        || is_cloud_placeholder(&meta_after)
        || !meta_after.file_type().is_file()
    {
        return Err(SkipEntry::new(
            SkipCode::InconsistentSnapshot,
            Some(rel_display.to_string()),
            "File changed to symlink, placeholder, or non-regular entry during read.",
        ));
    }
    let mtime_after = meta_after.modified().ok();
    let handle_mtime = handle_meta.modified().ok();
    if bytes.len() as u64 != len_before
        || meta_after.len() != len_before
        || handle_meta.len() != len_before
        || mtime_after != mtime_before
        || handle_mtime != mtime_before
    {
        return Err(SkipEntry::new(
            SkipCode::InconsistentSnapshot,
            Some(rel_display.to_string()),
            "File changed concurrently during read (TOCTOU snapshot mismatch).",
        ));
    }

    let raw_bytes_len = bytes.len() as u64;
    budget.files_read += 1;
    budget.total_bytes_read = budget.total_bytes_read.saturating_add(raw_bytes_len);

    let raw_copy = if keep_raw { bytes.clone() } else { Vec::new() };
    let raw_str = String::from_utf8(bytes).map_err(|_| {
        SkipEntry::new(
            SkipCode::InvalidUtf8,
            Some(rel_display.to_string()),
            "File contains invalid UTF-8 byte sequences.",
        )
    })?;

    let (content, line_count) = if raw_str.starts_with('\u{FEFF}') || raw_str.contains('\r') {
        normalize_text(&raw_str)
    } else {
        let lines = count_lines_normalized(&raw_str);
        (raw_str, lines)
    };
    Ok((
        ReadResult {
            raw_bytes_len,
            content,
            line_count,
        },
        raw_copy,
    ))
}

/// Bounded, no-symlink UTF-8 reader for auxiliary JSON inputs (`acg.config.json`, `--compare`).
pub fn read_bounded_utf8_no_symlink(
    path: &Path,
    err_code: &'static str,
    label: &str,
) -> Result<String, AppError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| AppError::new(err_code, format!("Failed to read {label}.")))?;
    if is_meta_symlink_or_junction(path, &meta) {
        return Err(AppError::new(
            err_code,
            format!("Refusing to read {label} through a symlink or junction."),
        ));
    }
    if is_cloud_placeholder(&meta) || !meta.file_type().is_file() {
        return Err(AppError::new(
            err_code,
            format!("{label} must be a regular local file."),
        ));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(AppError::new(
            err_code,
            format!("{label} exceeds maximum allowed size ({MAX_FILE_BYTES} bytes)."),
        ));
    }
    let file = fs::File::open(path)
        .map_err(|_| AppError::new(err_code, format!("Failed to read {label}.")))?;
    let handle_meta = file
        .metadata()
        .map_err(|_| AppError::new(err_code, format!("Failed to inspect {label} handle.")))?;
    if is_cloud_placeholder(&handle_meta) || !handle_meta.file_type().is_file() {
        return Err(AppError::new(
            err_code,
            format!("{label} must be a regular local file."),
        ));
    }
    if handle_meta.len() > MAX_FILE_BYTES {
        return Err(AppError::new(
            err_code,
            format!("{label} exceeds maximum allowed size ({MAX_FILE_BYTES} bytes)."),
        ));
    }
    let mtime_before = handle_meta.modified().ok();
    let len_before = handle_meta.len();

    let mut bytes = Vec::with_capacity((len_before as usize).min(MAX_FILE_BYTES as usize));
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| AppError::new(err_code, format!("Failed to read {label}.")))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(AppError::new(
            err_code,
            format!("{label} exceeds maximum allowed size ({MAX_FILE_BYTES} bytes)."),
        ));
    }
    let meta_after = fs::symlink_metadata(path)
        .map_err(|_| AppError::new(err_code, format!("Failed to verify {label} after read.")))?;
    if is_meta_symlink_or_junction(path, &meta_after)
        || is_cloud_placeholder(&meta_after)
        || !meta_after.file_type().is_file()
        || meta_after.len() != len_before
        || meta_after.len() != bytes.len() as u64
        || mtime_before != meta_after.modified().ok()
    {
        return Err(AppError::new(
            err_code,
            format!("{label} changed concurrently during read."),
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| AppError::new(err_code, format!("{label} contains invalid UTF-8.")))
}
