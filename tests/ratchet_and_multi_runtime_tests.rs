#![forbid(unsafe_code)]

mod common;

use acg::parse::json::{parse_json, JsonMode};
use common::{run_args, temp_dir, write_file};
use std::fs;
use std::path::PathBuf;

#[test]
fn fingerprint_remains_stable_when_unrelated_finding_is_inserted() {
    let proj = temp_dir("fp-stable");
    let root = temp_dir("fp-stable-root");
    let p = proj.to_str().unwrap();
    let r = root.to_str().unwrap();

    write_file(
        &proj,
        "CLAUDE.md",
        "See [missing b](references/missing-b.md)\n",
    );
    let (_, out1, _) = run_args(&[
        "scan",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--format",
        "json",
        "--no-path-probe",
    ]);
    let doc1 = parse_json(&out1, JsonMode::Strict).unwrap();
    let fp_b1 = doc1.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| {
            f.as_object().unwrap()["message"]
                .as_str()
                .unwrap()
                .contains("missing-b")
        })
        .unwrap()
        .as_object()
        .unwrap()["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();

    // Insert unrelated missing reference EARLIER in the same file
    write_file(
        &proj,
        "CLAUDE.md",
        "See [missing a](references/missing-a.md)\nSee [missing b](references/missing-b.md)\n",
    );
    let (_, out2, _) = run_args(&[
        "scan",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--format",
        "json",
        "--no-path-probe",
    ]);
    let doc2 = parse_json(&out2, JsonMode::Strict).unwrap();
    let fp_b2 = doc2.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| {
            f.as_object().unwrap()["message"]
                .as_str()
                .unwrap()
                .contains("missing-b")
        })
        .unwrap()
        .as_object()
        .unwrap()["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        fp_b1, fp_b2,
        "existing R05 fingerprint must stay stable when missing-a is added"
    );
    let _ = fs::remove_dir_all(&proj);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fail_on_new_escalation_prefix_delta_and_flag_validation() {
    let proj = temp_dir("ratchet");
    let root = temp_dir("ratchet-root");
    let snap_dir = temp_dir("ratchet-snap");
    let baseline = snap_dir.join("base.json");
    let p = proj.to_str().unwrap();
    let r = root.to_str().unwrap();
    let b = baseline.to_str().unwrap();

    // Missing --compare must exit 2
    let (rc_err, _, _) = run_args(&[
        "check",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--fail-on-new",
    ]);
    assert_eq!(rc_err, 2);
    let (rc_err2, _, _) = run_args(&[
        "check",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--max-prefix-delta-bytes",
        "10",
    ]);
    assert_eq!(rc_err2, 2);

    // Baseline with one R05 error
    write_file(&proj, "CLAUDE.md", "See [old](references/old.md)\n");
    let (rc_save, _, err_save) = run_args(&[
        "scan",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--format",
        "json",
        "--save",
        b,
        "--no-path-probe",
    ]);
    assert_eq!(rc_save, 0, "err={err_save}");

    // Same baseline error with --fail-on-new -> PASS (exit 0)
    let (rc_pass, out_pass, _) = run_args(&[
        "check",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--compare",
        b,
        "--fail-on-new",
        "--max-prefix-delta-bytes",
        "10",
        "--format",
        "json",
        "--no-path-probe",
    ]);
    assert_eq!(rc_pass, 0, "out={out_pass}");
    assert!(out_pass.contains("\"findingsEscalated\": 0"));

    // Grow prefix past --max-prefix-delta-bytes -> FAIL (exit 1)
    write_file(
        &proj,
        "CLAUDE.md",
        "See [old](references/old.md)\nExtra text growing startup prefix beyond 10 bytes.\n",
    );
    let (rc_grow, _, _) = run_args(&[
        "check",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--compare",
        b,
        "--fail-on-new",
        "--max-prefix-delta-bytes",
        "10",
        "--no-path-probe",
    ]);
    assert_eq!(rc_grow, 1);

    // Severity escalation: rewrite baseline copy marking existing R05 fingerprint as "warn"
    let base_text = fs::read_to_string(&baseline).unwrap();
    let esc_base = snap_dir.join("base-warn.json");
    fs::write(
        &esc_base,
        base_text.replace("\"severity\": \"error\"", "\"severity\": \"warn\""),
    )
    .unwrap();
    write_file(&proj, "CLAUDE.md", "See [old](references/old.md)\n");
    let (rc_esc, out_esc, _) = run_args(&[
        "check",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--compare",
        esc_base.to_str().unwrap(),
        "--fail-on-new",
        "--format",
        "json",
        "--no-path-probe",
    ]);
    assert_eq!(
        rc_esc, 1,
        "severity escalation warn->error must fail --fail-on-new: {out_esc}"
    );
    assert!(
        out_esc.contains("\"findingsEscalated\": 1"),
        "out={out_esc}"
    );

    // Security-relevant skip still fails closed even with --fail-on-new
    write_file(&proj, ".mcp.json", "{bad json");
    let (rc_sk, _, _) = run_args(&[
        "check",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--compare",
        b,
        "--fail-on-new",
        "--no-path-probe",
    ]);
    assert_eq!(rc_sk, 1);

    for d in [proj, root, snap_dir] {
        let _ = fs::remove_dir_all(d);
    }
}

#[test]
fn runtime_detected_emits_multi_run_sarif_with_deduped_security_run() {
    let proj = temp_dir("detected-sarif");
    let root = temp_dir("detected-sarif-root");
    let secret = "ghp_ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";
    write_file(&proj, "CLAUDE.md", &format!("Token: {secret}\n"));
    write_file(&proj, ".cursorrules", "Be concise.\n");
    write_file(&proj, ".github/copilot-instructions.md", "Follow style.\n");

    let (rc, sarif_out, err) = run_args(&[
        "scan",
        "--project",
        proj.to_str().unwrap(),
        "--root",
        root.to_str().unwrap(),
        "--scope",
        "project",
        "--runtime",
        "detected",
        "--format",
        "sarif",
        "--no-path-probe",
    ]);
    assert_eq!(rc, 0, "err={err}");
    assert!(!sarif_out.contains(secret), "secret leaked in SARIF!");
    let doc = parse_json(&sarif_out, JsonMode::Strict).unwrap();
    let runs = doc.as_object().unwrap()["runs"].as_array().unwrap();
    assert_eq!(
        runs.len(),
        4,
        "expected 3 runtime runs + 1 acg/security run: {sarif_out}"
    );
    let sec_run = runs.last().unwrap().as_object().unwrap();
    assert_eq!(
        sec_run["tool"].as_object().unwrap()["driver"]
            .as_object()
            .unwrap()["name"]
            .as_str(),
        Some("acg/security")
    );
    let sec_results = sec_run["results"].as_array().unwrap();
    assert_eq!(
        sec_results.len(),
        1,
        "expected exactly 1 deduped R09a in acg/security run"
    );
    for run in runs.iter().take(3) {
        let res = run.as_object().unwrap()["results"].as_array().unwrap();
        assert!(
            res.iter().all(|r| !r.as_object().unwrap()["ruleId"]
                .as_str()
                .unwrap()
                .starts_with("R09")),
            "R09* must NOT be duplicated in per-runtime runs"
        );
        let notifs = run.as_object().unwrap()["tool"].as_object().unwrap()["driver"]
            .as_object()
            .unwrap()["notifications"]
            .as_array()
            .unwrap();
        assert_eq!(notifs.len(), 23);
    }

    let _ = fs::remove_dir_all(&proj);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn enterprise_examples_and_action_baseline_guard_exist() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let action = fs::read_to_string(repo_root.join("action.yml")).unwrap();
    assert!(action.contains("default: 'v1.1.0'"));
    assert!(action.contains(
        "baseline file '${INPUT_BASELINE}' does not exist, is a symlink, or is not readable."
    ));
    assert!(action.contains("Cannot set both 'baseline' and 'compare-base: true'."));
    assert!(action.contains("fail-on-new"));
    assert!(action.contains("max-prefix-delta-bytes"));
    assert!(repo_root.join("examples/gitlab-ci.yml").is_file());
    assert!(repo_root.join(".pre-commit-hooks.yaml").is_file());
    let pm = fs::read_to_string(repo_root.join("examples/vscode-problem-matcher.json")).unwrap();
    assert!(parse_json(&pm, JsonMode::Strict).is_ok());
}

#[test]
fn proxy_doc_example_url_cred_is_clean_while_live_proxy_cred_flags() {
    let proj_clean = temp_dir("proxy-doc-clean");
    let proj_live = temp_dir("proxy-doc-live");
    let root = temp_dir("proxy-doc-root");
    let r = root.to_str().unwrap();

    write_file(
        &proj_clean,
        "AGENTS.md",
        "```bash\nVPN_PROXY_URL=\"http://user:pass@proxy:8080\"\n```\n",
    );
    let (rc_c, out_c, _) = run_args(&[
        "scan",
        "--project",
        proj_clean.to_str().unwrap(),
        "--root",
        r,
        "--scope",
        "project",
        "--format",
        "json",
        "--no-path-probe",
    ]);
    assert_eq!(rc_c, 0);
    assert!(
        !out_c.contains("\"ruleId\": \"R09b\""),
        "canonical doc example user:pass@proxy must not flag R09b: {out_c}"
    );

    write_file(
        &proj_live,
        "AGENTS.md",
        "```bash\nVPN_PROXY_URL=\"http://ops:s3cr3tLive99@proxy.corp.internal:8080\"\n```\n",
    );
    let (rc_l, out_l, _) = run_args(&[
        "scan",
        "--project",
        proj_live.to_str().unwrap(),
        "--root",
        r,
        "--scope",
        "project",
        "--format",
        "json",
        "--no-path-probe",
    ]);
    assert_eq!(rc_l, 0);
    assert!(
        out_l.contains("\"ruleId\": \"R09b\""),
        "non-example proxy credential must still flag R09b: {out_l}"
    );
    assert!(!out_l.contains("s3cr3tLive99"));

    for d in [proj_clean, proj_live, root] {
        let _ = fs::remove_dir_all(d);
    }
}

#[test]
fn shell_payload_r09b_gets_unique_fingerprints_and_fails_on_new() {
    let proj = temp_dir("f1-shell-fp");
    let root = temp_dir("f1-shell-root");
    let snap = temp_dir("f1-shell-snap");
    let base = snap.join("base.json");
    let p = proj.to_str().unwrap();
    let r = root.to_str().unwrap();
    let b = base.to_str().unwrap();

    write_file(
        &proj,
        ".mcp.json",
        r#"{"mcpServers":{"s":{"command":"bash -c 'API_KEY=ACG_SYNTHETIC_CANARY_ALPHA123'"}}}"#,
    );
    write_file(&proj, ".cursorrules", "Be brief.\n");
    let (rc_save, _, err_save) = run_args(&[
        "scan",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--format",
        "json",
        "--save",
        b,
        "--no-path-probe",
    ]);
    assert_eq!(rc_save, 0, "err={err_save}");

    // Add second distinct secret in the same shell payload command string
    write_file(
        &proj,
        ".mcp.json",
        r#"{"mcpServers":{"s":{"command":"bash -c 'API_KEY=ACG_SYNTHETIC_CANARY_ALPHA123; API_KEY=ACG_SYNTHETIC_CANARY_BETA987654'"}}}"#,
    );
    let (rc_chk, out_chk, _) = run_args(&[
        "check",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--compare",
        b,
        "--fail-on-new",
        "--format",
        "json",
        "--no-path-probe",
    ]);
    assert_eq!(
        rc_chk, 1,
        "second distinct R09b secret must fail --fail-on-new: {out_chk}"
    );
    let doc = parse_json(&out_chk, JsonMode::Strict).unwrap();
    let fps: Vec<&str> = doc.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09b"))
        .map(|f| f.as_object().unwrap()["fingerprint"].as_str().unwrap())
        .collect();
    assert_eq!(fps.len(), 2, "expected 2 R09b findings: {out_chk}");
    assert_ne!(fps[0], fps[1], "R09b shell payload fingerprints collided!");
    assert!(!out_chk.contains("ACG_SYNTHETIC_CANARY_BETA987654"));

    // Multi-run SARIF must keep both distinct R09b findings in acg/security
    let (rc_s, out_s, _) = run_args(&[
        "scan",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--runtime",
        "detected",
        "--format",
        "sarif",
        "--no-path-probe",
    ]);
    assert_eq!(rc_s, 0);
    let sdoc = parse_json(&out_s, JsonMode::Strict).unwrap();
    let sec_run = sdoc.as_object().unwrap()["runs"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .as_object()
        .unwrap();
    let sec_r09b = sec_run["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x.as_object().unwrap()["ruleId"].as_str() == Some("R09b"))
        .count();
    assert_eq!(sec_r09b, 2, "acg/security must retain both R09b secrets!");

    // Dual curl -H headers in one shell payload must also stay distinct
    write_file(
        &proj,
        ".mcp.json",
        r#"{"mcpServers":{"s":{"command":"bash -c 'curl -H \"Authorization: Bearer CANARY_ONE_11111\" https://a.test; curl -H \"X-Api-Key: CANARY_TWO_22222\" https://b.test'"}}}"#,
    );
    let (rc_h, out_h, _) = run_args(&[
        "scan",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--format",
        "json",
        "--no-path-probe",
    ]);
    assert_eq!(rc_h, 0);
    let hdoc = parse_json(&out_h, JsonMode::Strict).unwrap();
    let hfps: Vec<&str> = hdoc.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09b"))
        .map(|f| f.as_object().unwrap()["fingerprint"].as_str().unwrap())
        .collect();
    assert_eq!(hfps.len(), 2, "out={out_h}");
    assert_ne!(hfps[0], hfps[1], "dual curl -H fingerprints collided!");

    for d in [proj, root, snap] {
        let _ = fs::remove_dir_all(d);
    }
}

#[test]
fn baseline_severity_and_detected_roundtrip_and_profile_rejection() {
    let proj = temp_dir("f234");
    let root = temp_dir("f234-root");
    let snap = temp_dir("f234-snap");
    let p = proj.to_str().unwrap();
    let r = root.to_str().unwrap();

    // F2: missing and invalid severity must fail closed with exit 2
    write_file(&proj, "CLAUDE.md", "See [old](references/old.md)\n");
    let base_ok = snap.join("ok.json");
    let (rc_ok, _, _) = run_args(&[
        "scan",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--format",
        "json",
        "--save",
        base_ok.to_str().unwrap(),
        "--no-path-probe",
    ]);
    assert_eq!(rc_ok, 0);
    let raw_ok = fs::read_to_string(&base_ok).unwrap();

    let base_missing = snap.join("missing-sev.json");
    fs::write(
        &base_missing,
        raw_ok.replace("\"severity\": \"error\",\n", ""),
    )
    .unwrap();
    let (rc_m, out_m, err_m) = run_args(&[
        "check",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--compare",
        base_missing.to_str().unwrap(),
        "--fail-on-new",
        "--no-path-probe",
    ]);
    assert_eq!(rc_m, 2, "missing severity must exit 2: {out_m} {err_m}");

    let base_bogus = snap.join("bogus-sev.json");
    fs::write(
        &base_bogus,
        raw_ok.replace("\"severity\": \"error\"", "\"severity\": \"bogus\""),
    )
    .unwrap();
    let (rc_b, out_b, err_b) = run_args(&[
        "check",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--compare",
        base_bogus.to_str().unwrap(),
        "--fail-on-new",
        "--no-path-probe",
    ]);
    assert_eq!(rc_b, 2, "bogus severity must exit 2: {out_b} {err_b}");

    // F3: --runtime detected multi-run JSON round-trips through --compare
    write_file(&proj, ".cursorrules", "Be terse.\n");
    let multi_base = snap.join("multi.json");
    let (rc_ms, _, err_ms) = run_args(&[
        "scan",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--runtime",
        "detected",
        "--format",
        "json",
        "--save",
        multi_base.to_str().unwrap(),
        "--no-path-probe",
    ]);
    assert_eq!(rc_ms, 0, "err={err_ms}");

    let (rc_mc, out_mc, err_mc) = run_args(&[
        "check",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--runtime",
        "detected",
        "--compare",
        multi_base.to_str().unwrap(),
        "--fail-on-new",
        "--format",
        "json",
        "--no-path-probe",
    ]);
    assert_eq!(
        rc_mc, 0,
        "detected multi-run roundtrip must pass: {out_mc} {err_mc}"
    );
    assert!(out_mc.contains("\"mode\": \"detected\""));

    // Passing multi-run baseline to --runtime auto must fail closed (exit 2)
    let (rc_auto, _, _) = run_args(&[
        "check",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--runtime",
        "auto",
        "--compare",
        multi_base.to_str().unwrap(),
        "--no-path-probe",
    ]);
    assert_eq!(rc_auto, 2);

    // F4: --runtime detected combined with --runtime-profile must exit 2
    let (rc_prof, _, _) = run_args(&[
        "scan",
        "--project",
        p,
        "--root",
        r,
        "--scope",
        "project",
        "--runtime",
        "detected",
        "--runtime-profile",
        "claude-2026.12",
        "--no-path-probe",
    ]);
    assert_eq!(rc_prof, 2);

    for d in [proj, root, snap] {
        let _ = fs::remove_dir_all(d);
    }
}
