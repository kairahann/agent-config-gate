#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use acg::cli::{parse_args, run_with_args, ParsedCli};
use acg::engine::CommandMode;
use acg::fs_safe;
use acg::parse::json::{parse_json, JsonMode};
use acg::report::OutputFormat;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("acg-v101-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn find_python() -> &'static str {
    ["python3", "python"]
        .into_iter()
        .find(|cand| {
            Command::new(cand)
                .args(["-c", "import sys"])
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .expect("python3 or python required")
}

fn write_clean_project(dir: &Path) {
    fs::create_dir_all(dir.join(".agents/rules")).unwrap();
    fs::write(
        dir.join(".agents/rules/clean.md"),
        "---\ntrigger: always_on\n---\nKeep functions small and pure.\n",
    )
    .unwrap();
}

#[test]
fn semver_public_parsed_cli_and_parse_args_remain_compatible() {
    let parsed: ParsedCli = parse_args(&[
        OsString::from("check"),
        OsString::from("--runtime"),
        OsString::from("antigravity"),
        OsString::from("--format"),
        OsString::from("json"),
    ])
    .unwrap();
    assert_eq!(parsed.mode, CommandMode::Check);
    assert_eq!(parsed.format, OutputFormat::Json);
    assert!(parsed.save.is_none());
    assert!(parsed.compare.is_none());
    assert!(parsed.config.is_none());
    let _ = &parsed.color;
    let _ = parsed.compact;
}

#[test]
fn single_pass_multi_output_matches_individual_formats() {
    let root = temp_dir("single-pass");
    let proj = root.join("proj");
    let out_dir = root.join("out");
    write_clean_project(&proj);

    let json_path = out_dir.join("report.json");
    let sarif_path = out_dir.join("report.sarif");
    let md_path = out_dir.join("report.md");

    let multi = run_with_args(&[
        OsString::from("check"),
        OsString::from("--project"),
        proj.as_os_str().to_os_string(),
        OsString::from("--runtime"),
        OsString::from("antigravity"),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--no-path-probe"),
        OsString::from("--format"),
        OsString::from("json"),
        OsString::from("--save"),
        json_path.as_os_str().to_os_string(),
        OsString::from("--out-sarif"),
        sarif_path.as_os_str().to_os_string(),
        OsString::from("--out-markdown"),
        md_path.as_os_str().to_os_string(),
    ]);
    assert_eq!(multi.exit_code, 0, "stderr={}", multi.stderr);

    let json_disk = fs::read_to_string(&json_path).unwrap();
    assert_eq!(
        json_disk, multi.stdout,
        "--save JSON must match --format json stdout byte-for-byte"
    );
    let parsed_json = parse_json(&json_disk, JsonMode::Strict).unwrap();
    assert_eq!(
        parsed_json.as_object().unwrap()["toolVersion"].as_str(),
        Some(env!("CARGO_PKG_VERSION"))
    );

    let sarif_only = run_with_args(&[
        OsString::from("check"),
        OsString::from("--project"),
        proj.as_os_str().to_os_string(),
        OsString::from("--runtime"),
        OsString::from("antigravity"),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--no-path-probe"),
        OsString::from("--format"),
        OsString::from("sarif"),
    ]);
    assert_eq!(sarif_only.exit_code, 0);
    assert_eq!(fs::read_to_string(&sarif_path).unwrap(), sarif_only.stdout);

    let md_only = run_with_args(&[
        OsString::from("check"),
        OsString::from("--project"),
        proj.as_os_str().to_os_string(),
        OsString::from("--runtime"),
        OsString::from("antigravity"),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--no-path-probe"),
        OsString::from("--format"),
        OsString::from("markdown"),
    ]);
    assert_eq!(md_only.exit_code, 0);
    assert_eq!(fs::read_to_string(&md_path).unwrap(), md_only.stdout);

    // Also verify scan subcommand supports --out-sarif and --out-markdown
    let scan_sarif = out_dir.join("scan.sarif");
    let scan_md = out_dir.join("scan.md");
    let scan_res = run_with_args(&[
        OsString::from("scan"),
        OsString::from("--project"),
        proj.as_os_str().to_os_string(),
        OsString::from("--runtime"),
        OsString::from("antigravity"),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--no-path-probe"),
        OsString::from("--out-sarif"),
        scan_sarif.as_os_str().to_os_string(),
        OsString::from("--out-markdown"),
        scan_md.as_os_str().to_os_string(),
    ]);
    assert_eq!(scan_res.exit_code, 0, "stderr={}", scan_res.stderr);
    assert!(scan_sarif.is_file());
    assert!(scan_md.is_file());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn output_flags_reject_empty_paths_directories_and_canonical_duplicates() {
    let root = temp_dir("guards");
    let proj = root.join("proj");
    let out_dir = root.join("out");
    let existing_dir = out_dir.join("already-a-dir");
    write_clean_project(&proj);
    fs::create_dir_all(&existing_dir).unwrap();

    for flag in ["--save", "--out-sarif", "--out-markdown"] {
        let exec = run_with_args(&[
            OsString::from("check"),
            OsString::from("--project"),
            proj.as_os_str().to_os_string(),
            OsString::from("--runtime"),
            OsString::from("antigravity"),
            OsString::from("--format"),
            OsString::from("json"),
            OsString::from(flag),
            OsString::from(""),
        ]);
        assert_eq!(exec.exit_code, 2, "{flag}: {}", exec.stdout);
        assert!(
            exec.stdout.contains("invalid_flag_value"),
            "{flag}: {}",
            exec.stdout
        );
    }

    // Empty path rejected directly in fs_safe::resolve_canonical_target
    let empty_err = fs_safe::resolve_canonical_target(Path::new("")).unwrap_err();
    assert_eq!(empty_err.code, "save_guard_invalid_path");

    // Existing directory target rejected pre-mkdir
    let dir_exec = run_with_args(&[
        OsString::from("check"),
        OsString::from("--project"),
        proj.as_os_str().to_os_string(),
        OsString::from("--runtime"),
        OsString::from("antigravity"),
        OsString::from("--no-path-probe"),
        OsString::from("--format"),
        OsString::from("json"),
        OsString::from("--out-sarif"),
        existing_dir.as_os_str().to_os_string(),
    ]);
    assert_eq!(dir_exec.exit_code, 2, "{}", dir_exec.stdout);
    assert!(
        dir_exec.stdout.contains("save_guard_non_regular"),
        "{}",
        dir_exec.stdout
    );
    assert!(existing_dir.is_dir());

    // Canonical duplicate output paths rejected (including ./sub/../file form)
    let first = out_dir.join("dup.out");
    let alias = out_dir.join("sub").join("..").join("dup.out");
    let dup_exec = run_with_args(&[
        OsString::from("check"),
        OsString::from("--project"),
        proj.as_os_str().to_os_string(),
        OsString::from("--runtime"),
        OsString::from("antigravity"),
        OsString::from("--no-path-probe"),
        OsString::from("--format"),
        OsString::from("json"),
        OsString::from("--save"),
        first.as_os_str().to_os_string(),
        OsString::from("--out-sarif"),
        alias.as_os_str().to_os_string(),
    ]);
    assert_eq!(dup_exec.exit_code, 2, "{}", dup_exec.stdout);
    assert!(
        dup_exec.stdout.contains("duplicate_output_path"),
        "{}",
        dup_exec.stdout
    );
    assert!(!first.exists());
    assert!(!out_dir.join("sub").exists());

    // All-or-nothing: when the second output is inside protected project root, the first output
    // and its missing parent directory must NOT be created.
    let valid_first = out_dir.join("never-created").join("report.json");
    let bad_second = proj.join("leak.sarif");
    let aon_exec = run_with_args(&[
        OsString::from("check"),
        OsString::from("--project"),
        proj.as_os_str().to_os_string(),
        OsString::from("--runtime"),
        OsString::from("antigravity"),
        OsString::from("--no-path-probe"),
        OsString::from("--format"),
        OsString::from("json"),
        OsString::from("--save"),
        valid_first.as_os_str().to_os_string(),
        OsString::from("--out-sarif"),
        bad_second.as_os_str().to_os_string(),
    ]);
    assert_eq!(aon_exec.exit_code, 2, "{}", aon_exec.stdout);
    assert!(
        aon_exec.stdout.contains("save_guard_protected_root"),
        "{}",
        aon_exec.stdout
    );
    assert!(!valid_first.exists());
    assert!(!out_dir.join("never-created").exists());
    assert!(!bad_second.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn save_guard_protects_active_config_while_allowing_compare_refresh() {
    let root = temp_dir("cfg-and-compare");
    let proj = root.join("proj");
    let cfg_path = root.join("trusted-acg.config.json");
    let baseline = root.join("baseline.json");
    write_clean_project(&proj);
    let original_cfg = "{\"configVersion\":\"1.0\"}\n";
    fs::write(&cfg_path, original_cfg).unwrap();

    // Refuse overwriting active --config via any output flag
    for flag in ["--save", "--out-sarif", "--out-markdown"] {
        let exec = run_with_args(&[
            OsString::from("check"),
            OsString::from("--project"),
            proj.as_os_str().to_os_string(),
            OsString::from("--config"),
            cfg_path.as_os_str().to_os_string(),
            OsString::from("--runtime"),
            OsString::from("antigravity"),
            OsString::from("--no-path-probe"),
            OsString::from("--format"),
            OsString::from("json"),
            OsString::from(flag),
            cfg_path.as_os_str().to_os_string(),
        ]);
        assert_eq!(exec.exit_code, 2, "{flag}: {}", exec.stdout);
        assert!(
            exec.stdout.contains("save_guard_protected_root"),
            "{flag}: {}",
            exec.stdout
        );
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), original_cfg);
    }

    // --compare X --save X must still succeed (refreshing baseline snapshot)
    let first_save = run_with_args(&[
        OsString::from("scan"),
        OsString::from("--project"),
        proj.as_os_str().to_os_string(),
        OsString::from("--runtime"),
        OsString::from("antigravity"),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--no-path-probe"),
        OsString::from("--save"),
        baseline.as_os_str().to_os_string(),
    ]);
    assert_eq!(first_save.exit_code, 0, "stderr={}", first_save.stderr);

    let refresh = run_with_args(&[
        OsString::from("scan"),
        OsString::from("--project"),
        proj.as_os_str().to_os_string(),
        OsString::from("--runtime"),
        OsString::from("antigravity"),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--no-path-probe"),
        OsString::from("--compare"),
        baseline.as_os_str().to_os_string(),
        OsString::from("--save"),
        baseline.as_os_str().to_os_string(),
    ]);
    assert_eq!(refresh.exit_code, 0, "stderr={}", refresh.stderr);
    let refreshed = fs::read_to_string(&baseline).unwrap();
    assert!(refreshed.contains("\"baselineSchemaVersion\": \"1.0\""));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn action_sticky_comment_matcher_and_yaml_templates_are_strict() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let action_text = fs::read_to_string(manifest.join("action.yml")).unwrap();
    assert!(!action_text.contains(".XXXXXX.json"));
    assert!(!action_text.contains(".XXXXXX.md"));
    assert!(action_text.contains("mktemp -d \"${RUNNER_TEMP:-/tmp}/acg-md.XXXXXX\""));
    assert!(action_text.contains("mktemp -d \"${RUNNER_TEMP:-/tmp}/acg-comment.XXXXXX\""));
    assert!(action_text.contains("user.get(\"login\") != \"github-actions[bot]\""));
    assert!(action_text.contains("if body.startswith(marker):"));
    assert!(action_text.contains("if [ -n \"${sarif_out}\" ]; then"));
    assert!(action_text.contains("supports_multi_out"));

    let py = find_python();
    let script = r#"
import json, pathlib, sys
action = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
start = action.index('existing_id="$("${PY}" - "${comments_file}" "${marker}" <<\'PYEOF\'')
block = action[start:].split("<<'PYEOF'\n", 1)[1].split("\n        PYEOF", 1)[0]
code = "\n".join(line[8:] if line.startswith("        ") else line for line in block.splitlines())
marker = "<!-- agent-config-gate-pr-comment -->"
tmp = pathlib.Path(sys.argv[2])
cases = [
    ("accept_exact", [[{"id": 101, "user": {"login": "github-actions[bot]", "type": "Bot"}, "body": f"{marker}\nhello"}]], "101"),
    ("reject_other_bot", [[{"id": 102, "user": {"login": "other-bot[bot]", "type": "Bot"}, "body": f"{marker}\nhello"}]], ""),
    ("reject_human", [[{"id": 103, "user": {"login": "alice", "type": "User"}, "body": f"{marker}\nhello"}]], ""),
    ("reject_mid_body", [[{"id": 104, "user": {"login": "github-actions[bot]", "type": "Bot"}, "body": f"quoted: {marker}"}]], ""),
]
import subprocess
for name, pages, want in cases:
    f = tmp / f"{name}.json"
    f.write_text(json.dumps(pages), encoding="utf-8")
    p = subprocess.run([sys.executable, "-c", code, str(f), marker], capture_output=True, text=True, check=True)
    got = p.stdout.strip()
    assert got == want, f"{name}: got {got!r}, want {want!r}"
print("MATCHER_OK")
"#;
    let tmp = temp_dir("comment-matcher");
    let out = Command::new(py)
        .args(["-c", script])
        .arg(manifest.join("action.yml"))
        .arg(&tmp)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("MATCHER_OK"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn action_bash32_portability_newlines_workspace_check_and_help_alignment() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let action_text = fs::read_to_string(manifest.join("action.yml")).unwrap();

    // MINOR 1: no Bash 4+ ${var,,} lowercase expansion
    assert!(
        !action_text.contains(",,}"),
        "action.yml must remain Bash 3.2 compatible on macOS"
    );
    assert!(action_text.contains("tr '[:upper:]' '[:lower:]'"));

    // Newline rejection for project, config, and sarif-file
    for var in ["INPUT_PROJECT", "INPUT_CONFIG", "INPUT_SARIF_FILE"] {
        let needle = format!("case \"${{{var}}}\" in");
        assert!(
            action_text.contains(&needle),
            "action.yml missing newline guard for {var}"
        );
    }

    // Extracted Python workspace-containment helper
    let py = find_python();
    let script = r#"
import os, pathlib, subprocess, sys
action = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
start = action.index('if "${PY}" - "${resolved_config}" "${ws_root}" <<\'PYEOF\'')
block = action[start:].split("<<'PYEOF'\n", 1)[1].split("\n        PYEOF", 1)[0]
code = "\n".join(line[8:] if line.startswith("        ") else line for line in block.splitlines())
cases = [
    ("exact_match", "/tmp/repo", "/tmp/repo", 0),
    ("nested_file", "/tmp/repo/acg.config.json", "/tmp/repo", 0),
    ("sibling_prefix", "/tmp/repo-evil/acg.config.json", "/tmp/repo", 1),
    ("outside_temp", "/var/tmp/base-acg.config.json", "/tmp/repo", 1),
    ("dotdot_escape", "/tmp/repo/../other/acg.config.json", "/tmp/repo", 1),
]
if os.name == "nt":
    cases.append(("msys_vs_win", "/c/work/repo/acg.config.json", "C:\\work\\repo", 0))
else:
    cases.append(("case_sensitive_nested", "/tmp/repo/dir/acg.config.json", "/tmp/repo", 0))
for name, cfg, ws, want_rc in cases:
    p = subprocess.run([sys.executable, "-c", code, cfg, ws], capture_output=True, text=True)
    assert p.returncode == want_rc, f"{name}: got rc={p.returncode}, want {want_rc} stderr={p.stderr}"
print("WS_CHECK_OK")
"#;
    let out = Command::new(py)
        .args(["-c", script])
        .arg(manifest.join("action.yml"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("WS_CHECK_OK"));

    // MINOR 2: consistent column-0 alignment matching sibling options (due to Rust `\n\` continuation)
    let help = run_with_args(&[OsString::from("--help")]);
    assert_eq!(help.exit_code, 0);
    for flag in ["--save", "--out-sarif", "--out-markdown", "--compare"] {
        let prefix = format!("{flag} ");
        assert!(
            help.stdout.lines().any(|l| l.starts_with(&prefix)),
            "missing aligned '{flag}' line in --help:\n{}",
            help.stdout
        );
    }
}
