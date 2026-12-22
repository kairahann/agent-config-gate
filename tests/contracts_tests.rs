#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use acg::cli::run_with_args;
use acg::config::load_config;
use acg::parse::json::{parse_json, JsonMode, JsonNode, JsonValue};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn str_set(node: &JsonNode) -> BTreeSet<String> {
    node.as_array()
        .expect("expected JSON string array")
        .iter()
        .map(|v| v.as_str().expect("expected string item").to_string())
        .collect()
}

#[test]
fn conformance_all_10_contract_files_and_sarif_skip_codes() {
    let contracts_dir = repo_root().join("tests/contracts");
    let mut files: Vec<PathBuf> = fs::read_dir(&contracts_dir)
        .expect("tests/contracts must exist")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    files.sort();
    assert_eq!(
        files.len(),
        10,
        "Expected exact 10 files in tests/contracts/"
    );

    // 1. Validate schema-manifest.json
    let manifest_raw = fs::read_to_string(contracts_dir.join("schema-manifest.json")).unwrap();
    let manifest = parse_json(&manifest_raw, JsonMode::Strict).unwrap();
    let mm = manifest.as_object().unwrap();
    assert_eq!(mm["schemaVersion"].as_str(), Some("1.0"));
    assert_eq!(mm["configVersion"].as_str(), Some("1.0"));
    assert_eq!(mm["columnKind"].as_str(), Some("unicodeCodePoints"));
    assert_eq!(mm["endColInclusive"].as_bool(), Some(false));

    let runtimes = str_set(&mm["runtimes"]);
    let profiles = str_set(&mm["runtimeProfiles"]);
    let path_bases = str_set(&mm["pathBase"]);
    let completeness = str_set(&mm["completeness"]);
    let layers = str_set(&mm["layer"]);
    let severities = str_set(&mm["severity"]);
    let scopes = str_set(&mm["savingsScope"]);
    let categories = str_set(&mm["category"]);
    let savings_priority: Vec<String> = mm["savingsPriorityOrder"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let r09_non_suppressible = str_set(&mm["r09NonSuppressibleRuleIds"]);

    // Assert exact Rev 8 §6.3 enum sets (prevents self-referential manifest drift)
    let to_set =
        |items: &[&str]| -> BTreeSet<String> { items.iter().map(|s| (*s).to_string()).collect() };
    assert_eq!(
        runtimes,
        to_set(&["antigravity", "claude", "opencode", "cursor", "copilot"])
    );
    assert_eq!(
        profiles,
        to_set(&[
            "antigravity-2026.12",
            "antigravity-2026.12-eager",
            "claude-2026.12",
            "opencode-2026.12",
            "cursor-2026.12",
            "copilot-2026.12"
        ])
    );
    assert_eq!(path_bases, to_set(&["project", "root", "home"]));
    assert_eq!(completeness, to_set(&["complete", "incomplete"]));
    assert_eq!(layers, to_set(&["user", "project", "effective"]));
    assert_eq!(severities, to_set(&["error", "warn", "info"]));
    assert_eq!(scopes, to_set(&["prefix", "on_demand", "none"]));
    assert_eq!(
        categories,
        to_set(&[
            "budget",
            "duplication",
            "collision",
            "mcp",
            "reference",
            "gating",
            "leak",
            "frontmatter",
            "security",
            "import",
            "dead_code",
            "truncation",
            "hygiene",
            "policy"
        ])
    );
    assert_eq!(
        savings_priority,
        vec!["R09", "R08", "R05", "R02", "R06", "R03", "R01"]
    );
    assert_eq!(
        r09_non_suppressible,
        to_set(&["R09", "R09a", "R09b", "R09c", "R09d", "R09e", "R09f"])
    );

    let skip_obj = mm["skipCodes"].as_object().unwrap();
    let skip_true = str_set(&skip_obj["securityRelevantTrue"]);
    let skip_false = str_set(&skip_obj["securityRelevantFalse"]);
    assert_eq!(
        skip_true.len(),
        16,
        "Expected 16 securityRelevant=true skips"
    );
    assert_eq!(
        skip_false.len(),
        7,
        "Expected 7 securityRelevant=false skips"
    );

    // Cross-check SARIF driver.notifications against all 23 SkipCodes
    let tmp = std::env::temp_dir().join(format!("acg-contracts-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    fs::write(tmp.join("AGENTS.md"), "# Clean\n").unwrap();
    let sarif_exec = run_with_args(&[
        OsString::from("scan"),
        OsString::from("--project"),
        tmp.as_os_str().to_os_string(),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--format"),
        OsString::from("sarif"),
        OsString::from("--no-path-probe"),
    ]);
    assert_eq!(sarif_exec.exit_code, 0);
    let sarif = parse_json(&sarif_exec.stdout, JsonMode::Strict).unwrap();
    let notifs = sarif.as_object().unwrap()["runs"].as_array().unwrap()[0]
        .as_object()
        .unwrap()["tool"]
        .as_object()
        .unwrap()["driver"]
        .as_object()
        .unwrap()["notifications"]
        .as_array()
        .unwrap();
    let notif_ids: BTreeSet<String> = notifs
        .iter()
        .map(|n| n.as_object().unwrap()["id"].as_str().unwrap().to_string())
        .collect();
    let expected_skips: BTreeSet<String> = skip_true.union(&skip_false).cloned().collect();
    assert_eq!(
        notif_ids, expected_skips,
        "SARIF driver.notifications must match all 23 SkipCodes in schema-manifest.json"
    );

    // 2. Validate all 5 acg.config.*.json contract files against load_config
    let dummy_proj = tmp.clone();
    for valid_cfg in ["acg.config.default.json", "acg.config.r09-allowlist.json"] {
        let p = contracts_dir.join(valid_cfg);
        let res = load_config(Some(&p), &dummy_proj);
        assert!(
            res.is_ok(),
            "Valid config contract {valid_cfg} failed: {:?}",
            res.err()
        );
    }
    for (bad_cfg, expected_code) in [
        (
            "acg.config.invalid-r09-disable.json",
            "invalid_config_r09_disabled",
        ),
        (
            "acg.config.invalid-r09-downgrade.json",
            "invalid_config_r09_downgraded",
        ),
        ("acg.config.invalid-unknown-key.json", "unknown_config_key"),
    ] {
        let p = contracts_dir.join(bad_cfg);
        let err = load_config(Some(&p), &dummy_proj)
            .expect_err(&format!("Invalid config {bad_cfg} must error"));
        assert_eq!(err.code, expected_code, "Wrong error code on {bad_cfg}");
    }

    // 3. Validate error-v1.0.exit2.json
    let err_raw = fs::read_to_string(contracts_dir.join("error-v1.0.exit2.json")).unwrap();
    let err_doc = parse_json(&err_raw, JsonMode::Strict).unwrap();
    let err_obj = err_doc.as_object().unwrap()["error"].as_object().unwrap();
    assert!(!err_obj["code"].as_str().unwrap().is_empty());
    assert!(!err_obj["message"].as_str().unwrap().is_empty());

    // 4. Validate all 3 report-v1.0.*.json contract files AND a live engine-generated JSON report
    let live_exec = run_with_args(&[
        OsString::from("scan"),
        OsString::from("--project"),
        tmp.as_os_str().to_os_string(),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--format"),
        OsString::from("json"),
        OsString::from("--no-path-probe"),
    ]);
    assert_eq!(live_exec.exit_code, 0);

    let mut docs_to_validate: Vec<(String, String, bool)> = vec![
        (
            "report-v1.0.clean.json".to_string(),
            fs::read_to_string(contracts_dir.join("report-v1.0.clean.json")).unwrap(),
            false,
        ),
        (
            "report-v1.0.valid-r09a.json".to_string(),
            fs::read_to_string(contracts_dir.join("report-v1.0.valid-r09a.json")).unwrap(),
            false,
        ),
        (
            "report-v1.0.aggregate-compare.json".to_string(),
            fs::read_to_string(contracts_dir.join("report-v1.0.aggregate-compare.json")).unwrap(),
            true,
        ),
        (
            "<live-engine-json>".to_string(),
            live_exec.stdout.clone(),
            false,
        ),
    ];
    // Also validate parent {"R09":"warn"} rejection directly against load_config
    let parent_r09_warn = tmp.join("parent-r09-warn.json");
    fs::write(
        &parent_r09_warn,
        r#"{"configVersion":"1.0","rules":{"severityOverrides":{"R09":"warn"}}}"#,
    )
    .unwrap();
    let parent_err = load_config(Some(&parent_r09_warn), &dummy_proj)
        .expect_err("Parent R09:warn override must be rejected");
    assert_eq!(parent_err.code, "invalid_config_r09_downgraded");

    for (report_file, raw, has_compare) in docs_to_validate.drain(..) {
        let doc = parse_json(&raw, JsonMode::Strict).unwrap();
        let ro = doc.as_object().unwrap();
        assert_eq!(ro["schemaVersion"].as_str(), Some("1.0"));
        assert_eq!(
            ro["toolVersion"].as_str(),
            Some(env!("CARGO_PKG_VERSION")),
            "{report_file}: toolVersion must match Cargo.toml version"
        );
        assert!(runtimes.contains(ro["runtime"].as_str().unwrap()));
        assert!(profiles.contains(ro["runtimeProfile"].as_str().unwrap()));
        assert!(path_bases.contains(ro["pathBase"].as_str().unwrap()));
        assert!(completeness.contains(ro["completeness"].as_str().unwrap()));
        assert!(ro["unmeasuredSources"].as_array().is_some());
        assert!(ro["skips"].as_array().is_some());
        assert!(ro["suppressedCount"].as_u64().is_some());

        let budget = ro["budget"].as_object().unwrap();
        for key in [
            "modeledPrefixBytes",
            "normalizedFmBytes",
            "rawFileBytes",
            "ruleBytes",
            "importBytes",
            "activeSkillModeledBytes",
            "agentModeledBytes",
            "onDemandBodyBytes",
            "estTotalSaveBytes",
            "estOnDemandSaveBytes",
            "mcpConfiguredActiveCount",
        ] {
            assert!(
                budget[key].as_u64().is_some(),
                "{report_file}: missing budget.{key}"
            );
        }
        assert!(budget["mcpDeferredByDefault"].as_bool().is_some());
        assert_eq!(
            budget["mcpStaticEstTokenRange"].as_array().unwrap().len(),
            2
        );

        let scen = ro["scenarios"].as_object().unwrap();
        assert_eq!(scen["proxyTokenizer"].as_str(), Some("bytes/4"));
        assert!(scen["coldProxyTokensPerTurn"].as_u64().is_some());
        assert!(scen["windowTokensScenario"].as_u64().is_some());

        for f in ro["findings"].as_array().unwrap() {
            let fo = f.as_object().unwrap();
            assert!(!fo["ruleId"].as_str().unwrap().is_empty());
            let fp = fo["fingerprint"].as_str().unwrap();
            assert_eq!(fp.len(), 16);
            assert!(fp.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(severities.contains(fo["severity"].as_str().unwrap()));
            assert!(categories.contains(fo["category"].as_str().unwrap()));
            assert!(layers.contains(fo["layer"].as_str().unwrap()));
            assert!(scopes.contains(fo["savingsScope"].as_str().unwrap()));
            assert!(fo["suppressed"].as_bool().is_some());
        }

        if has_compare {
            let cmp = ro["compare"].as_object().unwrap();
            assert!(cmp["baselineFile"].as_str().is_some());
            assert!(cmp["baselineSchemaVersion"].as_str().is_some());
            assert!(cmp["modeledPrefixBytesDelta"].as_i64().is_some());
            assert!(cmp["findingsAdded"].as_u64().is_some());
        } else {
            assert!(matches!(ro["compare"].value, JsonValue::Null));
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}
