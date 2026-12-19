#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use acg::cli::run_with_args;
use acg::parse::json::{parse_json, JsonMode};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn run_json(cmd: &str, project: &Path, extra: &[&str]) -> (i32, String) {
    let mut args = vec![
        cmd,
        "--runtime",
        "antigravity",
        "--scope",
        "project",
        "--project",
        project.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ];
    args.extend_from_slice(extra);
    let exec = run_with_args(&os_args(&args));
    (exec.exit_code, exec.stdout)
}

#[test]
fn m1b_r02_r03_r04_r06_r07_r11_r12c_r13_r14_dev_fixtures() {
    let dev = repo_root().join("tests/corpus/dev");

    // R02: fenced code ignored, prose duplicate flagged once (F2-FENCE)
    let (ec, out) = run_json("check", &dev.join("v010_f2_fence_r02_ignored/project"), &[]);
    assert_eq!(ec, 0);
    let root = parse_json(&out, JsonMode::Strict).unwrap();
    let arr = root.as_object().unwrap()["findings"].as_array().unwrap();
    let r02_cnt = arr
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R02"))
        .count();
    assert_eq!(
        r02_cnt, 1,
        "Expected 1 prose R02 finding (fenced dup ignored): {out}"
    );
    let budget = root.as_object().unwrap()["budget"].as_object().unwrap();
    assert!(
        budget["estTotalSaveBytes"].as_u64().unwrap() > 0,
        "Prefix R02 duplicate must contribute to estTotalSaveBytes"
    );

    // R03: manual-gated skill excluded from Jaccard (B6)
    let (ec, out) = run_json(
        "check",
        &dev.join("v010_b6_r03_manual_excluded/project"),
        &[],
    );
    assert_eq!(ec, 0);
    let root = parse_json(&out, JsonMode::Strict).unwrap();
    let arr = root.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        !arr.iter()
            .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R03")),
        "Manual-gated skill must be excluded from R03 Jaccard: {out}"
    );

    // R04: directory '.' rejected as executable when PATH probe enabled (B4)
    let exec_b4 = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "antigravity",
        "--project",
        dev.join("v010_b4_r04_mcp_dir_not_exec/project")
            .to_str()
            .unwrap(),
        "--format",
        "json",
    ]));
    assert_eq!(exec_b4.exit_code, 0);
    let root_b4 = parse_json(&exec_b4.stdout, JsonMode::Strict).unwrap();
    let arr_b4 = root_b4.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        arr_b4.iter().any(|f| {
            let m = f.as_object().unwrap();
            m["ruleId"].as_str() == Some("R04") && m["severity"].as_str() == Some("info")
        }),
        "Directory '.' must trigger R04 info when PATH probe active: {}",
        exec_b4.stdout
    );

    // R07: recursive references/**/*.md cross-runtime leak (NESTED-REF)
    let (ec, out) = run_json(
        "check",
        &dev.join("v010_nested_references_r07/project"),
        &[],
    );
    assert_eq!(ec, 0);
    let root = parse_json(&out, JsonMode::Strict).unwrap();
    let arr = root.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        arr.iter().any(|f| {
            let m = f.as_object().unwrap();
            m["ruleId"].as_str() == Some("R07")
                && m["severity"].as_str() == Some("info")
                && m["file"].as_str() == Some(".agents/skills/ops/references/nested/notes.md")
        }),
        "R07 must catch nested references/ cross-runtime leak as info: {out}"
    );

    // R13b: Antigravity .agents/hooks.json missing local script
    let (ec, out) = run_json(
        "check",
        &dev.join("rt_antigravity_triggers_24kb_hooks_manifests/project"),
        &[],
    );
    assert_eq!(ec, 1);
    let root = parse_json(&out, JsonMode::Strict).unwrap();
    let arr = root.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        arr.iter().any(|f| {
            let m = f.as_object().unwrap();
            m["ruleId"].as_str() == Some("R13b")
                && m["severity"].as_str() == Some("warn")
                && m["file"].as_str() == Some(".agents/hooks.json")
        }),
        "R13b must flag broken local script in .agents/hooks.json: {out}"
    );

    // rules_p1_budget_dup_ignore_yaml: R01 warn, R03 cross-layer shadow info, R08b malformed error + anchor SKIP,
    // acg-ignore suppresses R02, R13a info, R14 warn
    let cfg_path = dev.join("rules_p1_budget_dup_ignore_yaml/trusted-config.json");
    let root_layer = dev.join("rules_p1_budget_dup_ignore_yaml/root");
    let exec_p1 = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "antigravity",
        "--scope",
        "effective",
        "--root",
        root_layer.to_str().unwrap(),
        "--project",
        dev.join("rules_p1_budget_dup_ignore_yaml/project")
            .to_str()
            .unwrap(),
        "--config",
        cfg_path.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(exec_p1.exit_code, 1);
    let p1_root = parse_json(&exec_p1.stdout, JsonMode::Strict).unwrap();
    let p1_obj = p1_root.as_object().unwrap();
    let p1_arr = p1_obj["findings"].as_array().unwrap();
    assert!(p1_arr.iter().any(|f| {
        let m = f.as_object().unwrap();
        m["ruleId"].as_str() == Some("R01") && m["severity"].as_str() == Some("warn")
    }));
    assert!(p1_arr.iter().any(|f| {
        let m = f.as_object().unwrap();
        m["ruleId"].as_str() == Some("R03") && m["severity"].as_str() == Some("info")
    }));
    assert!(p1_arr.iter().any(|f| {
        let m = f.as_object().unwrap();
        m["ruleId"].as_str() == Some("R08b") && m["severity"].as_str() == Some("error")
    }));
    assert!(p1_arr.iter().any(|f| {
        let m = f.as_object().unwrap();
        m["ruleId"].as_str() == Some("R13a") && m["severity"].as_str() == Some("info")
    }));
    assert!(p1_arr.iter().any(|f| {
        let m = f.as_object().unwrap();
        m["ruleId"].as_str() == Some("R14") && m["severity"].as_str() == Some("warn")
    }));
    // R02 duplicate line inside acg-ignore-start..end must be suppressed!
    assert!(p1_obj["suppressedCount"].as_u64().unwrap() >= 1);
    assert!(p1_arr.iter().any(|f| {
        let m = f.as_object().unwrap();
        m["ruleId"].as_str() == Some("R02") && m["suppressed"].as_bool() == Some(true)
    }));
    assert!(exec_p1.stdout.contains("unsupported_frontmatter_syntax"));
}

#[test]
fn m1b_r06_r11_r12c_and_on_demand_vs_prefix_savings_split() {
    let tmp = std::env::temp_dir().join(format!("acg-m1b-rules-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let proj = tmp.join("project");
    fs::create_dir_all(proj.join(".agents/skills/billing-tool/references")).unwrap();

    fs::write(
        proj.join("AGENTS.md"),
        "# Core\nKeep changes small and deterministic in every pull request.\nKeep changes small and deterministic in every pull request.\n",
    )
    .unwrap();

    // Skill matching rare keyword "billing" (R06), > 24,000 B body (R12c), duplicate on-demand line (R02),
    // and unlinked orphan reference (R11)
    let mut big_body = String::from("---\nname: billing-tool\ndescription: Manage billing invoices and Stripe exports safely.\n---\n");
    big_body.push_str("Duplicate on-demand instruction inside skill body exceeding threshold.\n");
    big_body.push_str("Duplicate on-demand instruction inside skill body exceeding threshold.\n");
    for i in 0..420 {
        big_body.push_str(&format!(
            "Step {i}: verify invoice line item checksum before export.\n"
        ));
    }
    fs::write(proj.join(".agents/skills/billing-tool/SKILL.md"), &big_body).unwrap();
    fs::write(
        proj.join(".agents/skills/billing-tool/references/orphan.md"),
        "# Unreferenced Doc\nNever linked.\n",
    )
    .unwrap();

    let (ec, out) = run_json("check", &proj, &[]);
    assert_eq!(ec, 0);
    let root = parse_json(&out, JsonMode::Strict).unwrap();
    let obj = root.as_object().unwrap();
    let arr = obj["findings"].as_array().unwrap();
    let budget = obj["budget"].as_object().unwrap();

    assert!(arr
        .iter()
        .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R06")));
    assert!(arr
        .iter()
        .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R11")));
    assert!(arr.iter().any(|f| {
        let m = f.as_object().unwrap();
        m["ruleId"].as_str() == Some("R12c")
            && m["message"]
                .as_str()
                .unwrap()
                .contains("runtime-documented")
    }));

    // Verify prefix savings and on-demand savings stay strictly separated (P0-8)
    let prefix_save = budget["estTotalSaveBytes"].as_u64().unwrap();
    let on_demand_save = budget["estOnDemandSaveBytes"].as_u64().unwrap();
    let prefix_total = budget["modeledPrefixBytes"].as_u64().unwrap();
    assert!(prefix_save > 0 && prefix_save <= prefix_total);
    assert!(on_demand_save > 0);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn m1b_save_and_compare_roundtrip_and_incompatible_version_exit2() {
    let tmp = std::env::temp_dir().join(format!("acg-m1b-cmp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let proj = tmp.join("project");
    let snaps = tmp.join("snaps");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&snaps).unwrap();

    let base_snap = snaps.join("base.json");
    let next_snap = snaps.join("next.json");

    fs::write(proj.join("AGENTS.md"), "# V1\nShort baseline rule.\n").unwrap();
    let (ec1, out1) = run_json("scan", &proj, &["--save", base_snap.to_str().unwrap()]);
    assert_eq!(ec1, 0);
    assert!(base_snap.is_file());
    assert_eq!(fs::read_to_string(&base_snap).unwrap(), out1);

    // Grow AGENTS.md and add a duplicate line; pass BOTH --compare and --save together
    fs::write(
        proj.join("AGENTS.md"),
        "# V2\nShort baseline rule.\nRepeated instruction line added in second snapshot cleanly.\nRepeated instruction line added in second snapshot cleanly.\n",
    )
    .unwrap();

    let (ec2, out2) = run_json(
        "scan",
        &proj,
        &[
            "--compare",
            base_snap.to_str().unwrap(),
            "--save",
            next_snap.to_str().unwrap(),
            "--turns-per-day",
            "80",
        ],
    );
    assert_eq!(ec2, 0);
    assert!(next_snap.is_file());

    let root2 = parse_json(&out2, JsonMode::Strict).unwrap();
    let cmp = root2.as_object().unwrap()["compare"].as_object().unwrap();
    assert_eq!(cmp["baselineSchemaVersion"].as_str(), Some("1.0"));
    assert_eq!(cmp["findingsAdded"].as_u64(), Some(1));
    assert_eq!(cmp["findingsRemoved"].as_u64(), Some(0));
    assert!(cmp["modeledPrefixBytesDelta"].as_u64().unwrap() > 0);
    assert!(cmp["dailyProxyTokensDelta"].as_u64().unwrap() > 0);

    // Incompatible major schemaVersion in --compare -> exit 2
    let bad_snap = snaps.join("v2-bad.json");
    fs::write(
        &bad_snap,
        "{\"schemaVersion\":\"2.0\",\"budget\":{\"modeledPrefixBytes\":10},\"findings\":[]}\n",
    )
    .unwrap();
    let (ec_bad, out_bad) = run_json("check", &proj, &["--compare", bad_snap.to_str().unwrap()]);
    assert_eq!(ec_bad, 2);
    assert!(out_bad.contains("compare_incompatible_schema"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn m1b_same_build_check_scan_parity_and_normalized_goldens() {
    let dev = repo_root().join("tests/corpus/dev");
    for fixture in [
        "v010_live_like_clean/project",
        "v010_f2_fence_r02_ignored/project",
        "v010_nested_references_r07/project",
    ] {
        let p = dev.join(fixture);
        let (ec_scan, j_scan) = run_json("scan", &p, &[]);
        let (ec_check, j_check) = run_json("check", &p, &[]);
        assert_eq!(ec_scan, 0);
        assert_eq!(ec_check, 0);
        assert_eq!(
            j_scan, j_check,
            "check == scan byte parity failed on {fixture}"
        );
        // Verify forward-slash paths only (zero Windows backslashes in file fields)
        let root = parse_json(&j_check, JsonMode::Strict).unwrap();
        for f in root.as_object().unwrap()["findings"].as_array().unwrap() {
            if let Some(fp) = f.as_object().unwrap()["file"].as_str() {
                assert!(!fp.contains('\\'), "Backslash leaked into file path: {fp}");
            }
        }
    }
}

fn run_fmt(subcmd: &str, project: &Path, fmt: &str, extra: &[&str]) -> (i32, String) {
    let mut args = vec![
        OsString::from(subcmd),
        OsString::from("--project"),
        project.as_os_str().to_os_string(),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--format"),
        OsString::from(fmt),
        OsString::from("--no-path-probe"),
    ];
    for e in extra {
        args.push(OsString::from(e));
    }
    let res = run_with_args(&args);
    (res.exit_code, res.stdout)
}

#[test]
fn m3_sarif_and_markdown_schema_escaping_redaction_and_lf_crlf_parity() {
    let tmp = std::env::temp_dir().join(format!("acg-m3-rep-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let proj_lf = tmp.join("proj-lf");
    let proj_crlf = tmp.join("proj-crlf");
    let snaps = tmp.join("snaps");
    fs::create_dir_all(proj_lf.join(".agents/skills/dup-a")).unwrap();
    fs::create_dir_all(proj_lf.join(".agents/skills/dup-b")).unwrap();
    fs::create_dir_all(proj_crlf.join(".agents/skills/dup-a")).unwrap();
    fs::create_dir_all(proj_crlf.join(".agents/skills/dup-b")).unwrap();
    fs::create_dir_all(&snaps).unwrap();

    let canary = concat!("sk-proj-", "CANARYM3SARIFMD9876543210ABCDEFGH");
    let agents_lf = format!(
        "# Core Rules\n\
         Keep diffs focused and verify outputs before completion.\n\
         <!-- acg-ignore R02 -->\n\
         Keep diffs focused and verify outputs before completion.\n\
         Leak line: {canary}\n\
         Remote ref: https://alice:topsecret99@example.com/hook?token=leak123#frag\n\
         Markdown inject test | <script>alert(1)</script> `code`\n"
    );
    let skill_a_lf = "---\nname: shared-skill\ndescription: Audit | <script>bad</script> workflows cleanly.\n---\nBody A.\n";
    let skill_b_lf = "---\nname: shared-skill\ndescription: Duplicate skill for relatedLocations check.\n---\nBody B.\n";
    let bad_mcp = "{ \"mcpServers\": { \"broken\": } }\n";

    fs::write(proj_lf.join("AGENTS.md"), &agents_lf).unwrap();
    fs::write(proj_lf.join(".agents/skills/dup-a/SKILL.md"), skill_a_lf).unwrap();
    fs::write(proj_lf.join(".agents/skills/dup-b/SKILL.md"), skill_b_lf).unwrap();
    fs::write(proj_lf.join(".agents/mcp_config.json"), bad_mcp).unwrap();

    // CRLF + UTF-8 BOM mirror copy
    let to_crlf_bom = |s: &str| {
        let mut out = String::from("\u{FEFF}");
        out.push_str(&s.replace('\n', "\r\n"));
        out
    };
    fs::write(proj_crlf.join("AGENTS.md"), to_crlf_bom(&agents_lf)).unwrap();
    fs::write(
        proj_crlf.join(".agents/skills/dup-a/SKILL.md"),
        to_crlf_bom(skill_a_lf),
    )
    .unwrap();
    fs::write(
        proj_crlf.join(".agents/skills/dup-b/SKILL.md"),
        to_crlf_bom(skill_b_lf),
    )
    .unwrap();
    fs::write(
        proj_crlf.join(".agents/mcp_config.json"),
        to_crlf_bom(bad_mcp),
    )
    .unwrap();

    // Save a baseline snapshot for --compare testing in Markdown
    let base_snap = snaps.join("base.json");
    let (ec_save, _) = run_fmt(
        "scan",
        &proj_lf,
        "json",
        &[
            "--max-active-bytes",
            "80",
            "--save",
            base_snap.to_str().unwrap(),
        ],
    );
    assert_eq!(ec_save, 0);

    // 1. SARIF 2.1.0 validation
    let (ec_sarif, sarif_lf) = run_fmt("scan", &proj_lf, "sarif", &["--max-active-bytes", "80"]);
    let (ec_sarif_crlf, sarif_crlf) =
        run_fmt("scan", &proj_crlf, "sarif", &["--max-active-bytes", "80"]);
    assert_eq!(ec_sarif, 0);
    assert_eq!(ec_sarif_crlf, 0);
    assert_eq!(
        sarif_lf, sarif_crlf,
        "SARIF output must be byte-identical across LF and CRLF+BOM"
    );

    // Strict RFC 8259 JSON parse of SARIF output
    let sarif_doc = parse_json(&sarif_lf, JsonMode::Strict).expect("SARIF must be valid JSON");
    let sroot = sarif_doc.as_object().unwrap();
    assert_eq!(sroot["version"].as_str(), Some("2.1.0"));
    assert_eq!(
        sroot["$schema"].as_str(),
        Some("https://json.schemastore.org/sarif-2.1.0.json")
    );
    let runs = sroot["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    let run0 = runs[0].as_object().unwrap();
    assert_eq!(run0["columnKind"].as_str(), Some("unicodeCodePoints"));

    let driver = run0["tool"].as_object().unwrap()["driver"]
        .as_object()
        .unwrap();
    assert_eq!(driver["name"].as_str(), Some("acg"));
    let rules = driver["rules"].as_array().unwrap();
    assert!(rules.len() >= 20);

    // Confirm security-severity is populated on R09a
    let r09a_rule = rules
        .iter()
        .find(|r| r.as_object().unwrap()["id"].as_str() == Some("R09a"))
        .expect("R09a descriptor must exist");
    assert!(r09a_rule.as_object().unwrap()["properties"]
        .as_object()
        .unwrap()["security-severity"]
        .as_str()
        .is_some());

    // Confirm invocations captures security-relevant malformed_target_json skip
    let inv0 = run0["invocations"].as_array().unwrap()[0]
        .as_object()
        .unwrap();
    let notifs = inv0["toolExecutionNotifications"].as_array().unwrap();
    assert!(notifs.iter().any(|n| {
        let no = n.as_object().unwrap();
        no["descriptor"].as_object().unwrap()["id"].as_str() == Some("malformed_target_json")
            && no["level"].as_str() == Some("error")
    }));

    // Verify every result's ruleIndex, partialFingerprints, exclusive endColumn, relatedLocations, suppressions
    let results = run0["results"].as_array().unwrap();
    assert!(results.len() >= 4);
    let mut saw_r01_aggregate = false;
    let mut saw_r03_related = false;
    let mut saw_r02_suppressed = false;
    for res in results {
        let ro = res.as_object().unwrap();
        let rid = ro["ruleId"].as_str().unwrap();
        let ridx = ro["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[ridx].as_object().unwrap()["id"].as_str(), Some(rid));
        let fp = ro["partialFingerprints"].as_object().unwrap()["acg/v1"]
            .as_str()
            .unwrap();
        assert_eq!(fp.len(), 16);

        let locs = ro["locations"].as_array().unwrap();
        assert!(!locs.is_empty());
        if let Some(phys) = locs[0].as_object().unwrap().get("physicalLocation") {
            if let Some(reg) = phys.as_object().unwrap().get("region") {
                let rm = reg.as_object().unwrap();
                let sc = rm["startColumn"].as_u64().unwrap();
                let ec = rm["endColumn"].as_u64().unwrap();
                assert!(ec >= sc, "SARIF endColumn must be >= startColumn");
            }
        }
        if rid == "R01" && ro.contains_key("relatedLocations") {
            saw_r01_aggregate = true;
        }
        if rid == "R03" && ro.contains_key("relatedLocations") {
            saw_r03_related = true;
        }
        if rid == "R02" && ro.contains_key("suppressions") {
            saw_r02_suppressed = true;
        }
    }
    assert!(
        saw_r01_aggregate,
        "expected R01 aggregate with relatedLocations"
    );
    assert!(
        saw_r03_related,
        "expected R03 duplicate with relatedLocations"
    );
    assert!(saw_r02_suppressed, "expected suppressed R02 in SARIF");

    // 2. Markdown validation + escaping + compare section + LF==CRLF parity
    let (ec_md, md_lf) = run_fmt(
        "scan",
        &proj_lf,
        "markdown",
        &[
            "--max-active-bytes",
            "80",
            "--compare",
            base_snap.to_str().unwrap(),
        ],
    );
    let (ec_md_crlf, md_crlf) = run_fmt(
        "scan",
        &proj_crlf,
        "markdown",
        &[
            "--max-active-bytes",
            "80",
            "--compare",
            base_snap.to_str().unwrap(),
        ],
    );
    assert_eq!(ec_md, 0);
    assert_eq!(ec_md_crlf, 0);
    assert_eq!(
        md_lf, md_crlf,
        "Markdown output must be byte-identical across LF and CRLF+BOM"
    );
    assert!(md_lf.contains("### Budget Summary"));
    assert!(md_lf.contains("### Baseline Diff"));
    assert!(md_lf.contains("### Findings"));
    assert!(md_lf.contains("### Skips"));
    assert!(
        !md_lf.contains("<script>"),
        "raw HTML tag must be escaped in Markdown"
    );

    // 3. Multi-channel canary redaction across SARIF and Markdown (P0-3)
    for (channel, content) in [("sarif", &sarif_lf), ("markdown", &md_lf)] {
        assert!(
            !content.contains("CANARYM3SARIFMD"),
            "Canary secret leaked in {channel}!"
        );
        assert!(
            !content.contains("topsecret99"),
            "URL password leaked in {channel}!"
        );
        assert!(
            !content.contains("leak123"),
            "URL query leaked in {channel}!"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}
