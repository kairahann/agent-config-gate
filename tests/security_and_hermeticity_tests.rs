#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use acg::cli::run_with_args;
use acg::parse::json::{parse_json, JsonMode};
use acg::rules::security::redact_secrets_in_text;

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn fresh_tmp(prefix: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("acg-v102-{prefix}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn check_json(project: &Path, extra: &[&str]) -> (i32, String) {
    let mut args: Vec<OsString> = vec![
        OsString::from("check"),
        OsString::from("--project"),
        project.as_os_str().to_os_string(),
        OsString::from("--format"),
        OsString::from("json"),
    ];
    for a in extra {
        args.push(OsString::from(*a));
    }
    let out = run_with_args(&args);
    (out.exit_code, out.stdout)
}

#[test]
fn r13b_blocks_host_file_existence_oracle_under_scope_project() {
    let dir = fresh_tmp("r13b-oracle");
    let proj = dir.join("proj");
    fs::create_dir_all(proj.join(".claude")).unwrap();
    let outside_exists = dir.join("host_secret_sentinel.txt");
    let outside_missing = dir.join("host_missing_sentinel.txt");
    fs::write(&outside_exists, "secret").unwrap();
    fs::write(proj.join("CLAUDE.md"), "# Test\n").unwrap();
    let e = outside_exists.to_string_lossy().replace('\\', "\\\\");
    let m = outside_missing.to_string_lossy().replace('\\', "\\\\");
    fs::write(
        proj.join(".claude/settings.json"),
        format!(r#"{{"hooks":{{"PreToolUse":[{{"command":"{e}"}},{{"command":"{m}"}}]}}}}"#),
    )
    .unwrap();

    // Even WITHOUT --no-path-probe, --scope project must not reveal existence of outside host paths.
    let (rc, out) = check_json(&proj, &["--scope", "project", "--runtime", "claude"]);
    assert_eq!(rc, 0, "{out}");
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let findings = json.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .all(|f| f.as_object().unwrap()["ruleId"].as_str() != Some("R13b")),
        "expected no R13b host-oracle finding: {out}"
    );
    let skips = json.as_object().unwrap()["skips"].as_array().unwrap();
    assert!(
        !skips.is_empty(),
        "expected outside-boundary skip(s) for host paths: {out}"
    );
    assert!(
        skips.iter().all(|s| {
            s.as_object().unwrap()["reason"]
                .as_str()
                .unwrap_or("")
                .contains("outside the allowed boundary")
        }),
        "expected identical outside-boundary skip reason (no oracle): {out}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn providers_detect_and_redact_new_tokens_without_mangling_aws_identifiers() {
    // NEW-7: AWS_PACIFIC / AKIA_PACIFIC / ASIA_PACIFIC identifiers must NOT be corrupted.
    let benign_path = "./scripts/AKIA_PACIFIC_CLUSTER_ENDPOINT_TOOL.sh";
    let benign_asia = "ASIA_PACIFIC_REGION_CONFIG_VALUE";
    assert_eq!(redact_secrets_in_text(benign_path), benign_path);
    assert_eq!(redact_secrets_in_text(benign_asia), benign_asia);

    // High-specificity tokens constructed dynamically so scanners never trip on synthetic literals.
    let glpat = format!("{}{}", "glpat-", "AcgSynthCanary1234567890");
    let xoxb = format!("{}{}", "xoxb-", "1234567890-1234567890-AcgSynthCanary");
    let asia = format!("{}{}", "ASIA", "9SYNTH9CANARY999");
    let pgp = format!(
        "{}\n{}\n{}",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "AcgSynthCanaryBodyLine1234567890",
        "-----END PGP PRIVATE KEY BLOCK-----"
    );
    let npm = format!("{}{}", "npm_", "AcgSynthCanary1234567890AbCdEf12345678");
    let hf = format!("{}{}", "hf_", "AcgSynthCanary1234567890AbCdEfGh");
    let sk_live = format!("{}{}", "sk_live_", "AcgSynthCanary1234567890AbCdEf");
    let sg = format!("SG.{}.{}", "a".repeat(22), "b".repeat(43));

    for tok in [&glpat, &xoxb, &asia, &npm, &hf, &sk_live, &sg] {
        let red = redact_secrets_in_text(tok);
        assert!(
            !red.contains(tok.as_str()),
            "token leaked in redaction: {red}"
        );
        assert!(red.contains("REDACTED"), "expected redaction marker: {red}");
    }
    let pgp_red = redact_secrets_in_text(&pgp);
    assert!(!pgp_red.contains("AcgSynthCanaryBodyLine"), "{pgp_red}");
    assert!(pgp_red.contains("REDACTED"), "{pgp_red}");

    let dir = fresh_tmp("providers-md");
    fs::write(
        dir.join("AGENTS.md"),
        format!("# Keys\n{glpat}\n{xoxb}\n{asia}\n{pgp}\n"),
    )
    .unwrap();
    let (rc, out) = check_json(
        &dir,
        &[
            "--scope",
            "project",
            "--runtime",
            "antigravity",
            "--no-path-probe",
        ],
    );
    assert_eq!(rc, 1, "{out}");
    assert!(!out.contains(&glpat));
    assert!(!out.contains(&xoxb));
    assert!(!out.contains(&asia));
    assert!(!out.contains("AcgSynthCanaryBodyLine"));
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let r09a_count = json.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a"))
        .count();
    assert_eq!(r09a_count, 4, "{out}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn r09b_closes_new_1_2_3_4_6_and_safe_env_var_exemption() {
    let dir = fresh_tmp("r09b-suite");
    fs::create_dir_all(dir.join(".claude")).unwrap();
    fs::write(dir.join("CLAUDE.md"), "# Test\n").unwrap();
    let cfg = r#"{
  "mcpServers": {
    "s1": {
      "command": "bash",
      "args": ["-c", "node app.js;export API_KEY=AcgSynthCanaryExport9999"],
      "env": {
        "DBPassword": "AcgSynthDbPassword123",
        "JWTToken": "AcgSynthJwtToken12345",
        "AWS_SECRET_ACCESS_KEY": "/AcgSynthCanary/99999999999999999=",
        "RELATIVE_SECRET": "./ACGSYNTHCANARYRELATIVE888888",
        "DOUBLE_SLASH_SECRET": "//AcgSynthCanary/99999999999999999=",
        "TLS_KEY": "/etc/ssl/private/server.key",
        "SSH_KEY": "~/.ssh/id_ed25519",
        "API_KEY_FILE": "./secrets/api.key",
        "K8S_TOKEN": "/var/run/secrets/kubernetes.io/serviceaccount/token",
        "bearer_token_env_var": "MY_SAFE_API_TOKEN",
        "PROD_ENV_KEY": "AcgRealProdEnvKeySecret99"
      }
    }
  },
  "mirrors": ["https://admin:AcgSynthArrayUrlPass99@example.invalid/repo"],
  "auth": {
    "type": "oauth2",
    "clientId": "my-app",
    "scopes": ["read", "write"],
    "region": "us-east",
    "issuerUrl": "https://accounts.example.invalid/oauth2",
    "password": "p@ss123"
  }
}"#;
    fs::write(dir.join(".mcp.json"), cfg).unwrap();

    let (rc, out) = check_json(
        &dir,
        &[
            "--scope",
            "project",
            "--runtime",
            "claude",
            "--no-path-probe",
        ],
    );
    assert_eq!(rc, 1, "{out}");
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let findings = json.as_object().unwrap()["findings"].as_array().unwrap();
    let msgs: Vec<&str> = findings
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09b"))
        .filter_map(|f| f.as_object().unwrap()["message"].as_str())
        .collect();
    let joined = msgs.join("\n");
    for expected in [
        "API_KEY",
        "DBPassword",
        "JWTToken",
        "AWS_SECRET_ACCESS_KEY",
        "RELATIVE_SECRET",
        "DOUBLE_SLASH_SECRET",
        "PROD_ENV_KEY",
        "password",
        "'url'",
    ] {
        assert!(
            joined.contains(expected),
            "missing {expected} in:\n{joined}"
        );
    }
    for clean in [
        "TLS_KEY",
        "SSH_KEY",
        "API_KEY_FILE",
        "K8S_TOKEN",
        "bearer_token_env_var",
        "issuerUrl",
        "clientId",
        "scopes",
        "region",
    ] {
        assert!(
            !joined.contains(clean),
            "unexpected FP on {clean} in:\n{joined}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn env_yaml_toml_in_agent_dirs_and_user_root_scanned_by_r09a_and_r09c() {
    let dir = fresh_tmp("env-yaml-toml");
    let proj = dir.join("proj");
    let uroot = dir.join("uroot");
    fs::create_dir_all(proj.join(".claude")).unwrap();
    fs::create_dir_all(proj.join(".agents")).unwrap();
    fs::create_dir_all(&uroot).unwrap();
    fs::write(proj.join("CLAUDE.md"), "# Test\n").unwrap();

    let fake_ghp = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    fs::write(proj.join(".claude/.env"), format!("TOKEN={fake_ghp}\n")).unwrap();
    fs::write(proj.join(".agents/cfg.yaml"), format!("key: {fake_ghp}\n")).unwrap();
    fs::write(
        proj.join(".claude/cfg.toml"),
        "note = \"safe\u{202E}bidi\"\n",
    )
    .unwrap();
    fs::write(uroot.join(".env"), format!("USER_TOKEN={fake_ghp}\n")).unwrap();
    fs::create_dir_all(uroot.join(".env.d")).unwrap();

    let (rc, out) = check_json(
        &proj,
        &[
            "--scope",
            "effective",
            "--root",
            uroot.to_str().unwrap(),
            "--runtime",
            "claude",
            "--no-path-probe",
        ],
    );
    assert_eq!(rc, 1, "{out}");
    assert!(!out.contains(&fake_ghp), "token leaked in output: {out}");
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let findings = json.as_object().unwrap()["findings"].as_array().unwrap();
    let files: Vec<String> = findings
        .iter()
        .filter_map(|f| f.as_object().unwrap()["file"].as_str().map(str::to_string))
        .collect();
    assert!(
        files.iter().any(|f| f.ends_with(".claude/.env")),
        "{files:?}"
    );
    assert!(
        files.iter().any(|f| f.ends_with(".agents/cfg.yaml")),
        "{files:?}"
    );
    assert!(
        files.iter().any(|f| f.ends_with(".claude/cfg.toml")),
        "{files:?}"
    );
    assert!(files.iter().any(|f| f == "user/.env"), "{files:?}");
    let skips = json.as_object().unwrap()["skips"].as_array().unwrap();
    assert!(
        skips
            .iter()
            .all(|s| { s.as_object().unwrap()["code"].as_str() != Some("non_regular_file") }),
        "user/.env.d/ directory must not emit non_regular_file skip: {out}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase1_review_regressions_no_leaks_no_bypass_no_identifier_corruption() {
    // MAJOR 3: unterminated PGP with Version: header must not leak key body.
    let pgp_unterm = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\nAcgSynthPgpLeakBody1234567890ABCD\n";
    let pgp_red = redact_secrets_in_text(pgp_unterm);
    assert!(!pgp_red.contains("AcgSynthPgpLeakBody"), "{pgp_red}");

    // MAJOR 3: benign npm_/hf_ identifiers must not be corrupted by near-redaction.
    for benign in [
        "npm_package_config_registry_url",
        "npm_config_user_agent_string",
        "hf_transformers_cache_directory",
    ] {
        assert_eq!(redact_secrets_in_text(benign), benign);
    }

    // BLOCKING 1, BLOCKING 2, MINOR 4, MINOR 5, MINOR 6
    let dir = fresh_tmp("p1-rev-regressions");
    fs::write(dir.join("CLAUDE.md"), "# Test\n").unwrap();
    let cfg = r#"{
  "mcpServers": {
    "dash_user": { "command": "curl", "args": ["-u", "-admin:AcgSynthDashPass9999", "https://example.invalid"] },
    "clean_url_flag": { "command": "curl", "args": ["-url=https://example.invalid/clean"] },
    "bash_e_c": { "command": "bash", "args": ["-e", "-c", "export API_KEY=AcgSynthBashEC123456789"] },
    "bash_ec": { "command": "bash", "args": ["-ec", "export TOKEN=AcgSynthBashCombined1234"] }
  },
  "apiKey": "secret://AcgSynthTopScheme9999",
  "token": "custom://AcgSynthTopCustom9999",
  "auth": { "token": "custom://AcgSynthBypassToken9999" },
  "bearer_token_env_var": "ASIA_REGION_TOKEN",
  "NPM_CONFIG_KEY_FILE": "/var/npm_cache/auth.json",
  "TLS_KEY": "/etc/certs/ASIA_REGION.pem",
  "MSG_KEY_PATH": "~/MSG.key"
}"#;
    fs::write(dir.join(".mcp.json"), cfg).unwrap();
    let (rc, out) = check_json(
        &dir,
        &[
            "--scope",
            "project",
            "--runtime",
            "claude",
            "--no-path-probe",
        ],
    );
    assert_eq!(rc, 1, "{out}");
    for leaked in [
        "AcgSynthDashPass9999",
        "AcgSynthBashEC123456789",
        "AcgSynthBashCombined1234",
        "AcgSynthTopScheme9999",
        "AcgSynthTopCustom9999",
        "AcgSynthBypassToken9999",
    ] {
        assert!(!out.contains(leaked), "SECRET LEAKED: {leaked}\n{out}");
    }
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let msgs: Vec<&str> = json.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09b"))
        .filter_map(|f| f.as_object().unwrap()["message"].as_str())
        .collect();
    let joined = msgs.join("\n");
    for expected in ["cli.user", "API_KEY", "TOKEN", "apiKey", "token"] {
        assert!(
            joined.contains(expected),
            "missing {expected} in:\n{joined}"
        );
    }
    for clean in [
        "clean_url_flag",
        "//example.invalid/clean",
        "bearer_token_env_var",
        "NPM_CONFIG_KEY_FILE",
        "TLS_KEY",
        "MSG_KEY_PATH",
    ] {
        assert!(
            !joined.contains(clean),
            "unexpected FP on {clean} in:\n{joined}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn enable_tool_search_ignored_under_scope_project_subprocess() {
    let dir = fresh_tmp("tool-search");
    fs::write(dir.join("CLAUDE.md"), "# Test\n").unwrap();
    let srvs: Vec<String> = (1..=10)
        .map(|i| format!(r#""s{i}":{{"command":"node","args":["s{i}.js"]}}"#))
        .collect();
    fs::write(
        dir.join(".mcp.json"),
        format!(r#"{{"mcpServers":{{{}}}}}"#, srvs.join(",")),
    )
    .unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_acg"))
        .env("ENABLE_TOOL_SEARCH", "0")
        .args([
            "check",
            "--project",
            dir.to_str().unwrap(),
            "--scope",
            "project",
            "--runtime",
            "claude",
            "--no-path-probe",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let out_proj = String::from_utf8(output.stdout).unwrap();
    let json = parse_json(&out_proj, JsonMode::Strict).unwrap();
    let budget = json.as_object().unwrap()["budget"].as_object().unwrap();
    assert_eq!(
        budget["mcpDeferredByDefault"].as_bool(),
        Some(true),
        "{out_proj}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn opencode_v1_stays_eager_and_r04_disable_preserves_mcp_budget() {
    let dir = fresh_tmp("oc-and-r04");
    let proj = dir.join("proj");
    let uroot = dir.join("uroot");
    fs::create_dir_all(proj.join(".opencode")).unwrap();
    fs::create_dir_all(&uroot).unwrap();
    fs::write(proj.join("AGENTS.md"), "# Test\n").unwrap();
    fs::write(
        proj.join("opencode.json"),
        r#"{"mcp":{"github":{"command":["node","gh.js"]}}}"#,
    )
    .unwrap();
    fs::write(
        proj.join(".opencode/opencode.json"),
        r#"{"mcp":{"codemode":true,"servers":{}}}"#,
    )
    .unwrap();
    // User config also defines "github" so we verify shadowing deduplication when R04 disabled.
    fs::write(
        uroot.join("opencode.json"),
        r#"{"mcp":{"github":{"command":["node","gh.js"]},"extra":{"command":["node","ex.js"]}}}"#,
    )
    .unwrap();
    fs::write(
        proj.join("acg.config.json"),
        r#"{"configVersion":"1.0","rules":{"disabled":["R04"]}}"#,
    )
    .unwrap();

    let (_, out) = check_json(
        &proj,
        &[
            "--scope",
            "effective",
            "--root",
            uroot.to_str().unwrap(),
            "--runtime",
            "opencode",
            "--no-path-probe",
        ],
    );
    let json = parse_json(&out, JsonMode::Strict).unwrap();
    let budget = json.as_object().unwrap()["budget"].as_object().unwrap();
    assert_eq!(
        budget["mcpConfiguredActiveCount"].as_u64(),
        Some(2),
        "{out}"
    );
    let range = budget["mcpStaticEstTokenRange"].as_array().unwrap();
    assert!(
        range[1].as_u64().unwrap() > 0,
        "expected non-zero MCP budget range: {out}"
    );
    let _ = fs::remove_dir_all(&dir);
}
