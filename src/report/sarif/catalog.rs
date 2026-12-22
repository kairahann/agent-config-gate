pub(super) use crate::rules::catalog::{RuleDescriptor, RULE_CATALOG};

pub(super) struct NotificationDescriptor {
    pub(super) id: &'static str,
    pub(super) short_desc: &'static str,
    pub(super) default_level: &'static str,
    pub(super) security_relevant: bool,
}

pub(super) const NOTIFICATION_CATALOG: &[NotificationDescriptor] = &[
    NotificationDescriptor {
        id: "file_too_large",
        short_desc: "File exceeded the 2 MiB single-file safety cap and was skipped.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "symlink_skipped",
        short_desc: "Symlink or directory junction was skipped by default.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "non_regular_file",
        short_desc: "Non-regular filesystem entry (FIFO, socket, device) was skipped.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "invalid_utf8",
        short_desc: "Target file contained invalid UTF-8 byte sequences.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "malformed_target_json",
        short_desc: "Target JSON/JSONC configuration file failed syntax validation.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "duplicate_json_key",
        short_desc: "Duplicate object key detected in target JSON/JSONC file.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "lone_surrogate",
        short_desc: "Lone UTF-16 surrogate escape detected in target JSON file.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "json_depth_cap",
        short_desc: "Target JSON exceeded maximum nesting depth cap.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "json_items_cap",
        short_desc: "Target JSON exceeded maximum items cap.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "ac_match_cap_reached",
        short_desc: "Aho-Corasick pattern or match cap was reached during scanning.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "max_files_cap",
        short_desc: "Maximum scanned file cap (5,000) was reached.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "max_total_bytes_cap",
        short_desc: "Maximum cumulative scanned byte cap (50 MiB) was reached.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "max_depth_cap",
        short_desc: "Maximum directory traversal depth cap (16) was reached.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "inconsistent_snapshot",
        short_desc: "File metadata or contents changed concurrently during read (TOCTOU).",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "unreadable_file",
        short_desc: "File or directory could not be read due to OS/permission error.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "cloud_placeholder_skipped",
        short_desc: "Dehydrated cloud placeholder file was skipped to stay offline.",
        default_level: "error",
        security_relevant: true,
    },
    NotificationDescriptor {
        id: "mcp_disabled_by_flag",
        short_desc: "MCP budget modeling was disabled via --no-mcp.",
        default_level: "note",
        security_relevant: false,
    },
    NotificationDescriptor {
        id: "incomplete_remote_instructions",
        short_desc: "Remote HTTP(S) instruction or catalog URL was not fetched offline.",
        default_level: "note",
        security_relevant: false,
    },
    NotificationDescriptor {
        id: "unsupported_frontmatter_syntax",
        short_desc: "Valid YAML frontmatter construct outside the supported subset was skipped.",
        default_level: "note",
        security_relevant: false,
    },
    NotificationDescriptor {
        id: "shell_wrapper_hook",
        short_desc:
            "Hook uses a shell/runtime wrapper command and was skipped by static script checks.",
        default_level: "note",
        security_relevant: false,
    },
    NotificationDescriptor {
        id: "mixed_opencode_v1_v2_schema",
        short_desc: "OpenCode configuration mixes V1 and V2 schema fields.",
        default_level: "note",
        security_relevant: false,
    },
    NotificationDescriptor {
        id: "external_import_disallowed",
        short_desc: "External import target outside root boundary was skipped by default.",
        default_level: "note",
        security_relevant: false,
    },
    NotificationDescriptor {
        id: "unsupported_manifest_inherits",
        short_desc: "Antigravity manifest uses external 'inherits' paths skipped in offline mode.",
        default_level: "note",
        security_relevant: false,
    },
];
