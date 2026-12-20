mod nested;
mod path_guard;
mod read;
mod save;
mod walk;

pub use nested::{discover_nested_agent_configs, NestedConfigDiscovery};
use path_guard::strip_verbatim_prefix;
pub use path_guard::{
    find_git_root, has_symlink_or_junction_component_within, is_cloud_placeholder,
    is_meta_symlink_or_junction, is_symlink_or_junction, normalize_rel_path, normalize_slash_str,
};
pub use read::{
    count_lines_normalized, normalize_text, read_bounded_utf8_no_symlink, safe_read_utf8,
    safe_read_utf8_with_raw, ReadBudget, ReadResult,
};
pub use save::{
    atomic_write_utf8, atomic_write_utf8_protected, is_path_within, lexical_normalize,
    normalize_for_containment, normalize_project_root, normalize_user_root,
    resolve_canonical_target, resolve_opencode_local_path, resolve_relative_checked,
    validate_save_target,
};
pub(crate) use walk::instruction_files;
pub use walk::{walk_dir_sorted_cached, WalkCache};

pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_FILES: usize = 5_000;
pub const MAX_DEPTH: usize = 16;
pub const MAX_TOTAL_BYTES: u64 = 50 * 1024 * 1024;
