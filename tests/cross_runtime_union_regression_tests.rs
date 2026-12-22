#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use acg::cli::run_with_args;
use acg::parse::json::{parse_json, JsonMode, JsonNode};

static UNION_SEQ: AtomicUsize = AtomicUsize::new(1);

fn temp_case(tag: &str) -> PathBuf {
    let n = UNION_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("acg-union-reg-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn instruction_globs_count_only_relevant_files_and_keep_the_cap() {
    let project = temp_case("instruction-scope");
    let deps = project.join("node_modules");
    fs::create_dir_all(&deps).unwrap();
    fs::create_dir_all(project.join("docs/nested")).unwrap();
    fs::write(project.join("docs/nested/rule.md"), "# Coding style\n").unwrap();
    fs::write(deps.join("notice.md"), "# Package notice\n").unwrap();
    for n in 0..5100 {
        fs::write(deps.join(format!("file{n}.js")), "").unwrap();
    }
    let scan = |pattern: &str, runtime: &str| {
        fs::write(
            project.join("opencode.json"),
            format!(r#"{{"instructions":["{pattern}"]}}"#),
        )
        .unwrap();
        run_json(
            "check",
            &project,
            &["--runtime", runtime, "--scope", "project"],
        )
    };
    for pattern in [
        "docs/*/*.md",
        "d?cs/**/rule.md",
        "{docs,notes}/[na]*/rule.*",
        "**/*.md",
        "node_modules/*.md",
    ] {
        for runtime in ["opencode", "claude"] {
            let (code, _, _, report) = scan(pattern, runtime);
            assert_eq!(code, 0, "{runtime}: {pattern}");
            let obj = report.as_object().unwrap();
            assert_eq!(obj["completeness"].as_str(), Some("complete"));
            assert!(obj["skips"].as_array().unwrap().is_empty());
            if runtime == "opencode" {
                assert!(
                    obj["budget"].as_object().unwrap()["ruleBytes"]
                        .as_u64()
                        .unwrap()
                        > 0
                );
            }
        }
    }
    let (_, _, _, missing) = scan("docs/*.txt", "opencode");
    assert!(missing.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R10")));
    let (code, _, _, capped) = scan("node_modules/*.js", "opencode");
    assert_ne!(code, 0);
    assert!(capped.as_object().unwrap()["skips"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s.as_object().unwrap()["code"].as_str() == Some("max_files_cap")));
    fs::remove_dir_all(project).unwrap();
}

fn run_json(cmd: &str, proj: &Path, extra: &[&str]) -> (i32, String, String, JsonNode) {
    let mut args = vec![
        cmd,
        "--project",
        proj.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ];
    args.extend_from_slice(extra);
    let exec = run_with_args(&os_args(&args));
    let doc = parse_json(&exec.stdout, JsonMode::Strict).unwrap_or_else(|e| {
        panic!(
            "Expected JSON output ({e:?}): stdout={} stderr={}",
            exec.stdout, exec.stderr
        )
    });
    (exec.exit_code, exec.stdout, exec.stderr, doc)
}

fn assert_no_canary_in_all_channels(proj: &Path, runtime: &str, canary: &str, save_path: &Path) {
    for fmt in ["json", "sarif", "markdown", "pretty"] {
        let mut args = vec![
            "check",
            "--project",
            proj.to_str().unwrap(),
            "--scope",
            "project",
            "--runtime",
            runtime,
            "--format",
            fmt,
            "--no-path-probe",
        ];
        if fmt == "json" {
            args.push("--save");
            args.push(save_path.to_str().unwrap());
        }
        let exec = run_with_args(&os_args(&args));
        assert!(
            !exec.stdout.contains(canary),
            "Canary leaked in {fmt} stdout for runtime={runtime}"
        );
        assert!(
            !exec.stderr.contains(canary),
            "Canary leaked in {fmt} stderr for runtime={runtime}"
        );
    }
    let saved = fs::read_to_string(save_path).unwrap();
    assert!(
        !saved.contains(canary),
        "Canary leaked in --save snapshot for runtime={runtime}"
    );
}

#[test]
fn union_repro_a_b_and_primary_child_all_three_runtimes() {
    let tmp = temp_case("p0-union-ab");
    let tok_a = concat!("ghp_", "UnionReproACanarySecret0123456789abcdef");
    let tok_g = concat!("ghp_", "UnionReproGCanarySecret0123456789abcdef");
    let tok_b = concat!("ghp_", "UnionReproBCanarySecret0123456789abcdef");
    let tok_c = concat!("ghp_", "PrimaryChildCanary0123456789abcdef01234");

    // Repro A: .claude/rules/notes.md uses Antigravity @[x](../../docs/token.txt)
    let proj_a = tmp.join("repro-a");
    fs::create_dir_all(proj_a.join(".claude/rules")).unwrap();
    fs::create_dir_all(proj_a.join("docs")).unwrap();
    fs::write(proj_a.join("AGENTS.md"), "# AG root\n").unwrap();
    fs::write(
        proj_a.join(".claude/rules/notes.md"),
        "See @[x](../../docs/token.txt)\n",
    )
    .unwrap();
    fs::write(proj_a.join("docs/token.txt"), format!("{tok_a}\n")).unwrap();

    for rt in ["antigravity", "claude", "opencode"] {
        let (ec, out, _, doc) =
            run_json("check", &proj_a, &["--scope", "project", "--runtime", rt]);
        assert_eq!(ec, 1, "Repro A must fail check under {rt}: {out}");
        assert!(
            doc.as_object().unwrap()["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a")),
            "Repro A must emit R09a under {rt}: {out}"
        );
        let save_p = tmp.join(format!("save-a-{rt}.json"));
        assert_no_canary_in_all_channels(&proj_a, rt, tok_a, &save_p);
    }

    // Repro G: .agents/rules/x.md uses Claude @../../docs/token.txt
    let proj_g = tmp.join("repro-g");
    fs::create_dir_all(proj_g.join(".agents/rules")).unwrap();
    fs::create_dir_all(proj_g.join("docs")).unwrap();
    fs::write(proj_g.join("CLAUDE.md"), "# Claude root\n").unwrap();
    fs::write(
        proj_g.join(".agents/rules/x.md"),
        "---\ntrigger: always_on\n---\nSee @../../docs/token.txt\n",
    )
    .unwrap();
    fs::write(proj_g.join("docs/token.txt"), format!("{tok_g}\n")).unwrap();

    for rt in ["antigravity", "claude", "opencode"] {
        let (ec, out, _, doc) =
            run_json("check", &proj_g, &["--scope", "project", "--runtime", rt]);
        assert_eq!(ec, 1, "Repro G must fail check under {rt}: {out}");
        assert!(
            doc.as_object().unwrap()["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a")),
            "Repro G must emit R09a under {rt}: {out}"
        );
        assert!(!out.contains(tok_g));
    }

    // Repro B: opencode.json -> docs/first.md -> @[next](second.md) -> secret
    let proj_b = tmp.join("repro-b");
    fs::create_dir_all(proj_b.join("docs")).unwrap();
    fs::write(proj_b.join("CLAUDE.md"), "# Claude root\n").unwrap();
    fs::write(
        proj_b.join("opencode.json"),
        r#"{"instructions":["docs/first.md"]}"#,
    )
    .unwrap();
    fs::write(proj_b.join("docs/first.md"), "Next: @[next](second.md)\n").unwrap();
    fs::write(proj_b.join("docs/second.md"), format!("{tok_b}\n")).unwrap();

    for rt in ["antigravity", "claude", "opencode"] {
        let (ec, out, _, doc) =
            run_json("check", &proj_b, &["--scope", "project", "--runtime", rt]);
        assert_eq!(ec, 1, "Repro B must fail check under {rt}: {out}");
        assert!(
            doc.as_object().unwrap()["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a")),
            "Repro B must emit R09a under {rt}: {out}"
        );
        let save_p = tmp.join(format!("save-b-{rt}.json"));
        assert_no_canary_in_all_channels(&proj_b, rt, tok_b, &save_p);
    }

    // Primary include child referencing another runtime syntax:
    // CLAUDE.md -> @docs/mid.md -> @[leaf](leaf.txt) -> secret
    let proj_c = tmp.join("repro-primary-child");
    fs::create_dir_all(proj_c.join("docs")).unwrap();
    fs::write(proj_c.join("CLAUDE.md"), "See @docs/mid.md\n").unwrap();
    fs::write(proj_c.join("docs/mid.md"), "Leaf: @[leaf](leaf.txt)\n").unwrap();
    fs::write(proj_c.join("docs/leaf.txt"), format!("{tok_c}\n")).unwrap();

    for rt in ["antigravity", "claude", "opencode"] {
        let (ec, out, _, doc) =
            run_json("check", &proj_c, &["--scope", "project", "--runtime", rt]);
        assert_eq!(
            ec, 1,
            "Primary-child cross-syntax must fail under {rt}: {out}"
        );
        assert!(
            doc.as_object().unwrap()["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a")),
            "Primary-child cross-syntax must emit R09a under {rt}: {out}"
        );
        assert!(!out.contains(tok_c));
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn union_opencode_skills_dotdir_and_ag_manifest_all_three_runtimes() {
    let tmp = temp_case("p0-new-three");
    let tok_sk = concat!("ghp_", "OpenCodeSkillsCanary0123456789abcdef01");
    let tok_ag = concat!("ghp_", "AgManifestCanary0123456789abcdefgh0123");
    let tok_dd = concat!("ghp_", "OcDotDirCanary0123456789abcdefghij0123");

    // 1. OpenCode opencode.json `skills` array pointing outside standard dot-dirs
    let p_sk = tmp.join("oc-skills");
    fs::create_dir_all(p_sk.join("custom-skills/s1")).unwrap();
    fs::write(p_sk.join("CLAUDE.md"), "# Claude\n").unwrap();
    fs::write(
        p_sk.join("opencode.json"),
        r#"{"skills":["custom-skills"]}"#,
    )
    .unwrap();
    fs::write(
        p_sk.join("custom-skills/s1/SKILL.md"),
        format!("---\nname: s1\ndescription: Skill one\n---\n{tok_sk}\n"),
    )
    .unwrap();
    for rt in ["antigravity", "claude", "opencode"] {
        let (ec, out, _, doc) = run_json("check", &p_sk, &["--scope", "project", "--runtime", rt]);
        assert_eq!(
            ec, 1,
            "OpenCode skills[] secret must fail under {rt}: {out}"
        );
        assert!(doc.as_object().unwrap()["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a")));
        assert!(!out.contains(tok_sk));
    }

    // 2. Antigravity .agents/rules.json `entries` pointing to ../docs/secret-rule.md inside project root
    let p_ag = tmp.join("ag-manifest");
    fs::create_dir_all(p_ag.join(".agents")).unwrap();
    fs::create_dir_all(p_ag.join("docs")).unwrap();
    fs::write(p_ag.join("CLAUDE.md"), "# Claude\n").unwrap();
    fs::write(
        p_ag.join(".agents/rules.json"),
        r#"{"entries":["../docs/secret-rule.md"]}"#,
    )
    .unwrap();
    fs::write(
        p_ag.join("docs/secret-rule.md"),
        format!("---\ntrigger: always_on\n---\n{tok_ag}\n"),
    )
    .unwrap();
    for rt in ["antigravity", "claude", "opencode"] {
        let (ec, out, _, doc) = run_json("check", &p_ag, &["--scope", "project", "--runtime", rt]);
        assert_eq!(
            ec, 1,
            "AG manifest entry secret must fail under {rt}: {out}"
        );
        assert!(doc.as_object().unwrap()["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a")));
        assert!(!out.contains(tok_ag));
    }

    // 3. .opencode/opencode.json `instructions[]` resolved relative to project_root (boundary_root)
    let p_dd = tmp.join("oc-dotdir");
    fs::create_dir_all(p_dd.join(".opencode")).unwrap();
    fs::create_dir_all(p_dd.join("docs")).unwrap();
    fs::write(p_dd.join("CLAUDE.md"), "# Claude\n").unwrap();
    fs::write(
        p_dd.join(".opencode/opencode.json"),
        r#"{"instructions":["docs/secret.md"]}"#,
    )
    .unwrap();
    fs::write(p_dd.join("docs/secret.md"), format!("{tok_dd}\n")).unwrap();
    for rt in ["antigravity", "claude", "opencode"] {
        let (ec, out, _, doc) = run_json("check", &p_dd, &["--scope", "project", "--runtime", rt]);
        assert_eq!(
            ec, 1,
            ".opencode/opencode.json instructions[] must fail under {rt}: {out}"
        );
        assert!(doc.as_object().unwrap()["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09a")));
        assert!(!out.contains(tok_dd));
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn union_cross_syntax_cycles_and_non_reset_depth_caps() {
    let tmp = temp_case("p0-cycle-depth");

    // 1. Cross-syntax cycle: AGENTS.md -> @[b](b.md) and b.md -> @AGENTS.md must terminate cleanly
    let p_cyc = tmp.join("cycle");
    fs::create_dir_all(&p_cyc).unwrap();
    fs::write(p_cyc.join("AGENTS.md"), "Go @[b](b.md)\n").unwrap();
    fs::write(p_cyc.join("b.md"), "Back @AGENTS.md\n").unwrap();
    for rt in ["antigravity", "claude", "opencode"] {
        let (ec, out, _, _) = run_json("scan", &p_cyc, &["--scope", "project", "--runtime", rt]);
        assert_eq!(
            ec, 0,
            "Cross-syntax cycle must terminate cleanly under {rt}: {out}"
        );
    }

    // 2. Depth never resets across primary->union syntax switch:
    // AGENTS.md (0) -> @[n1](n1.md) (1) -> ... -> n15.md (15) -> @n16.md (16) -> @[n17](n17.md) (depth cap!)
    let p_dep = tmp.join("depth-no-reset");
    fs::create_dir_all(&p_dep).unwrap();
    fs::write(
        p_dep.join("acg.config.json"),
        r#"{"configVersion":"1.0","rules":{"disabled":["R10"]}}"#,
    )
    .unwrap();
    fs::write(p_dep.join("AGENTS.md"), "@[n1](n1.md)\n").unwrap();
    for i in 1..15 {
        fs::write(
            p_dep.join(format!("n{i}.md")),
            format!("@[n{}](n{}.md)\n", i + 1, i + 1),
        )
        .unwrap();
    }
    fs::write(p_dep.join("n15.md"), "Switch syntax @n16.md\n").unwrap();
    fs::write(p_dep.join("n16.md"), "Beyond cap @[n17](n17.md)\n").unwrap();
    fs::write(
        p_dep.join("n17.md"),
        concat!("ghp_", "DepthCapHidden0123456789abcdefghij0123\n"),
    )
    .unwrap();

    for rt in ["antigravity", "claude", "opencode"] {
        let (ec, out, _, doc) = run_json("check", &p_dep, &["--scope", "project", "--runtime", rt]);
        assert_eq!(
            ec, 1,
            "Cross-syntax depth >16 must fail closed even with R10 disabled under {rt}: {out}"
        );
        assert_eq!(
            doc.as_object().unwrap()["completeness"].as_str(),
            Some("incomplete")
        );
        let skips = doc.as_object().unwrap()["skips"].as_array().unwrap();
        assert!(
            skips.iter().any(|s| {
                let so = s.as_object().unwrap();
                so["code"].as_str() == Some("max_depth_cap")
                    && so["securityRelevant"].as_bool() == Some(true)
            }),
            "Expected securityRelevant max_depth_cap under {rt}: {out}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn union_remote_external_inherits_diagnostics_parity_and_r10_disabled() {
    let tmp = temp_case("p1-skips-parity");
    let url_pass = "SyntheticUrlPass987654";

    // Fixture with remote + external across OpenCode instructions[], OpenCode skills, AG include, Claude @import, AG inherits
    let proj = tmp.join("proj");
    fs::create_dir_all(proj.join(".agents")).unwrap();
    fs::write(
        proj.join("AGENTS.md"),
        format!("Remote AG: @[r](https://u:{url_pass}@example.test/ag.md)\nExt AG: @[e](../outside-ag.md)\n"),
    )
    .unwrap();
    fs::write(
        proj.join("CLAUDE.md"),
        format!("Remote CL: @https://u:{url_pass}@example.test/cl.md\nExt CL: @../outside-cl.md\n"),
    )
    .unwrap();
    fs::write(
        proj.join("opencode.json"),
        format!(
            r#"{{"instructions":["https://u:{url_pass}@example.test/oc.md","../outside-oc.md"],"skills":["https://u:{url_pass}@example.test/skills.json","../outside-skills"]}}"#
        ),
    )
    .unwrap();
    fs::write(
        proj.join(".agents/rules.json"),
        r#"{"inherits":["../base-rules.json"],"entries":["../outside-manifest.md"]}"#,
    )
    .unwrap();

    for rt in ["antigravity", "claude", "opencode"] {
        // v1.0.2 catches credentialed URLs inside OpenCode instructions[]/skills[] arrays (R09b)
        // while keeping the remote skip itself redacted and non-security.
        let (ec_warn, out_warn, _, doc_warn) =
            run_json("check", &proj, &["--scope", "project", "--runtime", rt]);
        assert_eq!(
            ec_warn, 1,
            "Credentialed remote URL in opencode.json array must fail R09b under {rt}: {out_warn}"
        );
        assert!(
            doc_warn.as_object().unwrap()["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09b")),
            "Expected R09b finding for credentialed array URL under {rt}: {out_warn}"
        );
        assert_eq!(
            doc_warn.as_object().unwrap()["completeness"].as_str(),
            Some("incomplete"),
            "Completeness must be incomplete under {rt}: {out_warn}"
        );
        let codes: Vec<&str> = doc_warn.as_object().unwrap()["skips"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s.as_object().unwrap()["code"].as_str())
            .collect();
        for expected in [
            "incomplete_remote_instructions",
            "external_import_disallowed",
            "unsupported_manifest_inherits",
        ] {
            assert!(
                codes.contains(&expected),
                "Missing skip '{expected}' under runtime={rt}: {codes:?}"
            );
        }

        // --skip-policy fail -> exit 1
        let (ec_fail, out_fail, _, _) = run_json(
            "check",
            &proj,
            &[
                "--scope",
                "project",
                "--runtime",
                rt,
                "--skip-policy",
                "fail",
            ],
        );
        assert_eq!(
            ec_fail, 1,
            "--skip-policy fail must exit 1 under {rt}: {out_fail}"
        );

        // Synthetic URL password must NEVER leak in any output channel or --save
        let save_p = tmp.join(format!("save-skip-{rt}.json"));
        assert_no_canary_in_all_channels(&proj, rt, url_pass, &save_p);
    }

    // Disabling R10 must NOT drop external_import_disallowed on primary Antigravity or Claude
    let p_r10 = tmp.join("r10-disabled-ext");
    fs::create_dir_all(&p_r10).unwrap();
    fs::write(p_r10.join("AGENTS.md"), "@[ext](../outside.md)\n").unwrap();
    fs::write(p_r10.join("CLAUDE.md"), "@../outside.md\n").unwrap();
    fs::write(
        p_r10.join("acg.config.json"),
        r#"{"configVersion":"1.0","rules":{"disabled":["R10"]}}"#,
    )
    .unwrap();
    for rt in ["antigravity", "claude", "opencode"] {
        let (ec, out, _, doc) = run_json(
            "check",
            &p_r10,
            &[
                "--scope",
                "project",
                "--runtime",
                rt,
                "--skip-policy",
                "fail",
            ],
        );
        assert_eq!(
            ec, 1,
            "external_import_disallowed must still fire when R10 is disabled under {rt}: {out}"
        );
        assert_eq!(
            doc.as_object().unwrap()["completeness"].as_str(),
            Some("incomplete")
        );
        assert!(
            doc.as_object().unwrap()["skips"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s.as_object().unwrap()["code"].as_str()
                    == Some("external_import_disallowed"))
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn r02_mixed_html_comments_and_redaction_label_spacing() {
    let tmp = temp_case("p2-r02-redact");

    // 1. Claude R02 mixed HTML-comment lines + fully commented line + MEMORY.md 200L/25,600B cap
    let p_r02 = tmp.join("r02-claude");
    fs::create_dir_all(&p_r02).unwrap();
    fs::write(
        p_r02.join("CLAUDE.md"),
        "Always keep diffs small and deterministic in production.\n\
         <!-- hidden --> Always keep diffs small and deterministic in production.\n\
         <!-- start multi-line comment\n\
         Always keep diffs small and deterministic in production.\n\
         still inside comment --> Always keep diffs small and deterministic in production.\n\
         <!-- wholly commented duplicate instruction line that must stay ignored -->\n\
         <!-- wholly commented duplicate instruction line that must stay ignored -->\n",
    )
    .unwrap();

    let (ec, out, _, doc) = run_json(
        "scan",
        &p_r02,
        &["--scope", "project", "--runtime", "claude"],
    );
    assert_eq!(ec, 0);
    let r02_lines: Vec<u64> = doc.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R02"))
        .map(|f| {
            f.as_object().unwrap()["range"].as_object().unwrap()["startLine"]
                .as_u64()
                .unwrap()
        })
        .collect();
    assert_eq!(
        r02_lines,
        vec![2, 5],
        "Expected R02 on mixed-comment lines 2 and 5 (ignoring fully commented lines 4,6,7): {out}"
    );
    let budget = doc.as_object().unwrap()["budget"].as_object().unwrap();
    assert!(
        budget["estTotalSaveBytes"].as_u64().unwrap()
            <= budget["modeledPrefixBytes"].as_u64().unwrap(),
        "estTotalSaveBytes must never exceed modeledPrefixBytes"
    );

    // MEMORY.md 200-line truncation still excludes line 205 duplicates
    let uroot = tmp.join("cl-user");
    fs::create_dir_all(uroot.join("memory")).unwrap();
    let mut mem = String::from("Always keep diffs small and deterministic in production.\n");
    for i in 2..=205 {
        if i == 205 {
            mem.push_str("Always keep diffs small and deterministic in production.\n");
        } else {
            mem.push_str(&format!("Unique memory entry number {i:03} for context.\n"));
        }
    }
    fs::write(uroot.join("memory/MEMORY.md"), &mem).unwrap();
    let p_mem = tmp.join("p-mem");
    fs::create_dir_all(&p_mem).unwrap();
    fs::write(p_mem.join("CLAUDE.md"), "# Clean\n").unwrap();
    let (_, out_mem, _, doc_mem) = run_json(
        "scan",
        &p_mem,
        &[
            "--scope",
            "effective",
            "--runtime",
            "claude",
            "--root",
            uroot.to_str().unwrap(),
        ],
    );
    assert!(
        !doc_mem.as_object().unwrap()["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R02")),
        "MEMORY.md line 205 beyond 200-line cap must remain excluded from R02: {out_mem}"
    );

    // 2. Exact redaction label formatting for short lowercase path-segment literal (`***[REDACTED len=6]`, NOT `REDACTEDlen=6`)
    let p_red = tmp.join("redact-label");
    fs::create_dir_all(p_red.join(".claude")).unwrap();
    fs::write(p_red.join("CLAUDE.md"), "# Clean\n").unwrap();
    fs::write(
        p_red.join(".mcp.json"),
        r#"{"mcpServers":{"s":{"command":"node","env":{"API_KEY":"secret"}}}}"#,
    )
    .unwrap();
    fs::write(
        p_red.join(".claude/settings.json"),
        r#"{"hooks":{"PreToolUse":[{"command":"./hooks/secret.sh"}]}}"#,
    )
    .unwrap();
    let (_, out_red, _, _) = run_json(
        "scan",
        &p_red,
        &["--scope", "project", "--runtime", "claude"],
    );
    assert!(
        out_red.contains("/***") && out_red.contains("***[REDACTED len=6]"),
        "Expected exact spaced redaction label '***[REDACTED len=6]' in: {out_red}"
    );
    assert!(
        !out_red.contains("REDACTEDlen="),
        "Cosmetic spacing bug 'REDACTEDlen=' must not appear: {out_red}"
    );

    let _ = fs::remove_dir_all(&tmp);
}
