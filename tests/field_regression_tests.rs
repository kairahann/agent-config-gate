#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::PathBuf;

use acg::cli::run_with_args;
use acg::parse::json::{parse_json, JsonMode};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus/field_regressions")
        .join(name)
}

fn check_fixture(name: &str, runtime: &str) -> (i32, String) {
    let args = vec![
        OsString::from("check"),
        OsString::from("--project"),
        fixture(name).into_os_string(),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--runtime"),
        OsString::from(runtime),
        OsString::from("--no-path-probe"),
        OsString::from("--format"),
        OsString::from("json"),
    ];
    let out = run_with_args(&args);
    (out.exit_code, out.stdout)
}

#[test]
fn field_regression_pass_rate_metric_does_not_trip_r09b() {
    let (rc, out) = check_fixture("pass_rate_clean", "opencode");
    assert_eq!(rc, 0, "{out}");
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let findings = json.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .all(|f| f.as_object().unwrap()["ruleId"].as_str() != Some("R09b")),
        "unexpected R09b FP on passRate: {out}"
    );
}

#[test]
fn field_regression_npm_lockfile_resolve_uri_does_not_trip_r09b() {
    let (rc, out) = check_fixture("package_lock_resolve_uri", "claude");
    assert_eq!(rc, 0, "{out}");
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let findings = json.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .all(|f| f.as_object().unwrap()["ruleId"].as_str() != Some("R09b")),
        "unexpected R09b FP on package-lock.json resolve-uri: {out}"
    );
}

#[test]
fn field_regression_proxy_doc_example_url_does_not_trip_r09b() {
    let (rc, out) = check_fixture("proxy_doc_example_url", "auto");
    assert_eq!(rc, 0, "{out}");
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let findings = json.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .all(|f| f.as_object().unwrap()["ruleId"].as_str() != Some("R09b")),
        "unexpected R09b FP on doc-example proxy URL: {out}"
    );
}

fn check_temp_project(files: &[(&str, String)], runtime: &str, tag: &str) -> (i32, String) {
    let dir = std::env::temp_dir().join(format!("acg-field-reg-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (rel, body) in files {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, body).unwrap();
    }
    let args = vec![
        OsString::from("check"),
        OsString::from("--project"),
        dir.clone().into_os_string(),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--runtime"),
        OsString::from(runtime),
        OsString::from("--no-path-probe"),
        OsString::from("--format"),
        OsString::from("json"),
    ];
    let out = run_with_args(&args);
    let _ = std::fs::remove_dir_all(&dir);
    (out.exit_code, out.stdout)
}

#[test]
fn claude_import_scoped_npm_package_does_not_trip_r10() {
    let (rc, out) = check_temp_project(
        &[(
            "CLAUDE.md",
            "# CLAUDE.md — @naverpay/newpkg\nRun npm install @scope/pkg.\n".to_string(),
        )],
        "claude",
        "scoped-npm",
    );
    assert_eq!(rc, 0, "{out}");
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let findings = json.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .all(|f| f.as_object().unwrap()["ruleId"].as_str() != Some("R10")),
        "unexpected R10 FP on scoped npm package name: {out}"
    );
}

#[test]
fn claude_import_existing_extensionless_file_is_still_r09_scanned() {
    let fake_token = format!("{}{}", "ghp_", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78");
    let (rc, out) = check_temp_project(
        &[
            ("CLAUDE.md", "See @docs/secretfile\n".to_string()),
            ("docs/secretfile", format!("token = {fake_token}\n")),
        ],
        "claude",
        "extless-secret",
    );
    assert_eq!(rc, 1, "{out}");
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let findings = json.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| {
            let obj = f.as_object().unwrap();
            obj["ruleId"].as_str() == Some("R09a")
                && obj["file"].as_str() == Some("docs/secretfile")
        }),
        "expected R09a on existing extensionless import: {out}"
    );
}

#[test]
fn claude_import_missing_explicit_paths_still_emit_r10() {
    let (rc, out) = check_temp_project(
        &[(
            "CLAUDE.md",
            "Read @docs/missing.md and @./missing.\n".to_string(),
        )],
        "claude",
        "explicit-missing",
    );
    assert_eq!(rc, 1, "{out}");
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let findings = json.as_object().unwrap()["findings"].as_array().unwrap();
    let r10_count = findings
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R10"))
        .count();
    assert_eq!(r10_count, 2, "expected 2 R10 errors: {out}");
}

#[test]
fn claude_import_escaped_space_path_expands_and_scans_r09() {
    let fake_token = format!("{}{}", "ghp_", "Zx98Yv76Wu54Ts32Rq10Po98Nm76Lk54Ji32");
    let (rc, out) = check_temp_project(
        &[
            (
                "CLAUDE.md",
                "See @Design\\ Docs/api.md\nAlso @Design\\ Docs/missing.md\n".to_string(),
            ),
            ("Design Docs/api.md", format!("key = {fake_token}\n")),
        ],
        "claude",
        "escaped-space",
    );
    assert_eq!(rc, 1, "{out}");
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let findings = json.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| {
            let obj = f.as_object().unwrap();
            obj["ruleId"].as_str() == Some("R09a")
                && obj["file"].as_str() == Some("Design Docs/api.md")
        }),
        "expected R09a on escaped-space import: {out}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R10")),
        "expected R10 on missing escaped-space import: {out}"
    );
}

#[test]
fn claude_import_missing_extensionless_under_existing_dir_emits_r10() {
    let (rc, out) = check_temp_project(
        &[
            ("docs/keep.txt", "placeholder\n".to_string()),
            (
                "CLAUDE.md",
                "See @docs/missing and @v1.0/missing.\n".to_string(),
            ),
        ],
        "claude",
        "extless-existing-dir",
    );
    assert_eq!(rc, 1, "{out}");
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let findings = json.as_object().unwrap()["findings"].as_array().unwrap();
    let r10_count = findings
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R10"))
        .count();
    assert_eq!(r10_count, 2, "expected 2 R10 errors: {out}");
}
