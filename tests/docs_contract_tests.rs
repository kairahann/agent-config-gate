#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

fn repo_file(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

#[test]
fn demo_is_a_single_trigger_change_with_real_exit_codes() {
    let rule = |case: &str| {
        repo_file(&format!(
            "examples/demo/{case}/.agents/rules/coding-style.md"
        ))
    };
    assert_eq!(
        rule("before").replace("alwaysOn", "always_on"),
        rule("after")
    );
    for (case, exit, expected) in [
        ("before", 1, "[error] R08a"),
        (
            "after",
            0,
            "Findings: 0 error, 0 warn, 0 info | Suppressed: 0 | Skips: 0",
        ),
    ] {
        let project = format!("examples/demo/{case}");
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_acg"))
            .args([
                "check",
                "--project",
                &project,
                "--scope",
                "project",
                "--runtime",
                "antigravity",
                "--no-path-probe",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(exit), "{case}");
        let report = String::from_utf8(out.stdout).unwrap();
        assert!(report.contains(expected), "{report}");
        assert!(repo_file("examples/demo/README.md").contains(&project));
    }
}

#[test]
fn expanded_rule_demo_changes_only_the_included_line_ending() {
    let demo = repo_file("examples/demo/README.md");
    let project = std::env::temp_dir().join(format!("acg-docs-r12a-{}", std::process::id()));
    fs::create_dir(&project).unwrap();
    let rules = project.join(".agents/rules");
    fs::create_dir_all(&rules).unwrap();
    let rule = b"---\ntrigger: always_on\n---\n@[notes](../../notes.md)\n";
    fs::write(rules.join("size.md"), rule).unwrap();
    let body = "x".repeat(24_000 - rule.len() - 1);
    for (ending, exit) in [("\n", 0), ("\r\n", 1)] {
        fs::write(project.join("notes.md"), format!("{body}{ending}")).unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_acg"))
            .args(["check", "--project"])
            .arg(&project)
            .args([
                "--scope",
                "project",
                "--runtime",
                "antigravity",
                "--no-path-probe",
            ])
            .output()
            .unwrap();
        let report = String::from_utf8(out.stdout).unwrap();
        assert_eq!(out.status.code(), Some(exit), "{report}");
        assert!(
            report.contains("[warn] R01 <aggregate> - Modeled startup prefix (24000 B)"),
            "{report}"
        );
        assert!(
            report.contains(&format!(
                "Findings: {exit} error, 1 warn, 0 info | Suppressed: 0 | Skips: 0"
            )),
            "{report}"
        );
        assert_eq!(report.contains("[error] R12a"), exit == 1, "{report}");
        if exit == 1 {
            assert!(
                report.contains("24001 raw bytes after includes"),
                "{report}"
            );
        }
    }
    fs::remove_dir_all(project).unwrap();
    for marker in [
        "TemporaryDirectory",
        "@[notes](../../notes.md)",
        "R01",
        "R12a",
        "24,001",
        "24,000",
        "CRLF",
    ] {
        assert!(demo.contains(marker), "{marker}");
    }
}

#[test]
fn release_documents_define_verification_integrity_and_rollback_contracts() {
    let release = repo_file("docs/release.md");
    let integrity = release.split_once("## Release Integrity").unwrap().1;
    for marker in [
        "Artifact Verification",
        "v1.0.1",
        "five self-contained prebuilt binaries",
        "SHA256SUMS",
        "build provenance attestations",
        "gh attestation verify",
        "sha256sum -c -",
        "shasum -a 256 -c -",
        "the attestation for `SHA256SUMS`",
        "Do not tag or publish",
        "green main push CI",
        "required independent approval",
        "verify all five binaries",
        "record the release URL, SHA, date and results",
    ] {
        assert!(
            release.contains(marker) || integrity.contains(marker),
            "{marker}"
        );
    }
    assert!(integrity.contains("Make the repository public before pushing the release tag"));
    assert!(integrity.contains("available only for public repositories"));
    assert!(integrity.contains(
        "verify that a reporter can access the private form before pushing the release tag"
    ));
    let rollback = release
        .split_once("## Tag-Fail & Release Rollback Rule")
        .unwrap()
        .1;
    assert!(rollback.contains("Never delete or force-push a published tag"));
    assert!(rollback.contains("Never push a release tag before `CI`"));
    assert!(rollback.contains("Case A") && rollback.contains("Case B"));
    let policy = repo_file("SECURITY.md");
    let reporting = policy.split_once("## Reporting a Vulnerability").unwrap().1;
    assert!(reporting.contains("private vulnerability reporting"));
    assert!(reporting
        .contains("https://github.com/kairahann/agent-config-gate/security/advisories/new"));
    assert!(!reporting.contains("private channel"));
    assert!(!reporting.contains("Until the repository is public"));
    assert!(policy.contains("SHA256SUMS") && policy.contains("build provenance attestations"));
}

#[test]
fn unix_verification_selects_one_exact_asset_before_checking_its_digest() {
    for file in ["README.md", "docs/release.md"] {
        let text = repo_file(file);
        for (platform, suffix, tool) in [
            ("Linux", "unknown-linux-musl", "sha256sum -c -"),
            ("macOS", "apple-darwin", "shasum -a 256 -c -"),
        ] {
            let block = text
                .split("```bash\n")
                .skip(1)
                .map(|s| s.split("```").next().unwrap())
                .find(|s| s.starts_with(&format!("# {platform} ")))
                .unwrap_or_else(|| panic!("{file}: {platform}"));
            assert!(
                block.contains("\n(\nset -euo pipefail") && block.trim_end().ends_with(')'),
                "{file}: {platform}"
            );
            for arch in ["x86_64", "aarch64"] {
                assert!(block.contains(&format!("BIN=\"acg-{arch}-{suffix}\"")));
            }
            let mut tail = block;
            for step in [
                "gh attestation verify \"${BIN}\"",
                "-v bin=\"${BIN}\"",
                "length($1) == 64",
                "$1 ~ /^[0-9a-fA-F]+$/",
                "$0 == $1 \"  \" bin",
                "if (n != 1) exit 1",
                "SHA256SUMS)",
                tool,
            ] {
                tail = tail
                    .split_once(step)
                    .unwrap_or_else(|| panic!("{file}: {platform}: {step}"))
                    .1;
            }
        }
    }
}

#[test]
fn workflow_example_pins_actions_and_identifies_the_policy_source() {
    let readme = repo_file("README.md");
    let manual = readme
        .split_once("Manual SHA-pinned workflow YAML")
        .unwrap()
        .1;
    let workflow = manual
        .split_once("```yaml\n")
        .unwrap()
        .1
        .split("```")
        .next()
        .unwrap();
    let actions: Vec<_> = workflow
        .lines()
        .filter_map(|l| l.split_once("uses: "))
        .map(|(_, action)| action.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(actions.len(), 3);
    for action in actions {
        let (_, sha) = action.split_once('@').unwrap();
        assert!(
            sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
            "{action}"
        );
    }
    assert!(!readme.contains("Tamper-proof"));
    assert!(readme.contains("checked-out") && readme.contains("protected base branch"));
}

#[test]
fn in_tree_warning_conditions_match_the_full_example() {
    let config = repo_file("docs/config.md");
    let heading = "Full schema showing all built-in defaults:";
    let (_, section) = config.split_once(heading).unwrap();
    let (_, example) = section.split_once("```json\n").unwrap();
    let (defaults, _) = example.split_once("```").unwrap();
    let project = std::env::temp_dir().join(format!("acg-defaults-{}", std::process::id()));
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("AGENTS.md"), "# Use stable Rust.\n").unwrap();
    let list = r#""r09AllowlistedFiles": []"#;
    let imports = r#""allowExternalImports": false"#;
    for (policy, exit) in [
        (defaults.to_owned(), 0),
        (
            defaults.replace(list, r#""r09AllowlistedFiles": ["example.md"]"#),
            1,
        ),
        (
            defaults.replace(imports, r#""allowExternalImports": true"#),
            1,
        ),
    ] {
        fs::write(project.join("acg.config.json"), policy).unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_acg"))
            .current_dir(&project)
            .args(["check", "--fail-on", "warn", "--no-path-probe"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(exit));
        assert_eq!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains("[warn] R09"),
            exit == 1
        );
    }
    fs::remove_dir_all(project).unwrap();
    for text in [config, repo_file("README.md")] {
        assert!(text.contains("non-empty") && text.contains("`allowExternalImports: true`"));
        assert!(text.contains("`[]` and `false` do not trigger"));
    }
}

#[test]
fn scan_examples_help_explains_the_severity_change() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_acg"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    let line = help
        .lines()
        .find(|line| line.contains("--scan-examples"))
        .unwrap();
    for term in ["R09a", "closed", "warn", "error"] {
        assert!(line.contains(term), "{line}");
    }
    let readme = repo_file("README.md");
    assert!(readme.lines().any(|line| line.contains("--scan-examples")
        && line.contains("closed Markdown fences")
        && line.contains("`warn` to `error`")));
}

#[test]
fn labeled_metrics_count_expected_groups_separately_from_cases() {
    use acg::parse::json::{parse_json, JsonMode};
    let labeled = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/test/labeled");
    let mut counts = Vec::new();
    for entry in fs::read_dir(labeled).unwrap() {
        let path = entry.unwrap().path().join("manifest.json");
        let text = fs::read_to_string(path).unwrap();
        let doc = parse_json(&text, JsonMode::Strict).unwrap();
        counts.push(
            doc.as_object().unwrap()["expectedFindings"]
                .as_array()
                .unwrap()
                .len(),
        );
    }
    assert_eq!(counts.len(), 15);
    assert_eq!(counts.iter().sum::<usize>(), 15);
    assert_eq!(counts.iter().filter(|&&n| n == 1).count(), 13);
    let refs = repo_file("docs/references.md");
    assert!(refs.contains("15 expected finding groups") && refs.contains("`minCount`"));
    assert!(repo_file("README.md").contains("15/15` expected finding groups"));
}

#[test]
fn location_claims_describe_range_validation_not_coordinate_matching() {
    let refs = repo_file("docs/references.md");
    assert!(!refs.contains("exact file/location check"));
    assert!(refs.contains("1-based range") && refs.contains("lbl_013_oc_r03_same_layer"));
}

#[test]
fn documented_skip_policy_matches_skip_only_exit_codes() {
    for threshold in ["error", "warn"] {
        for (policy, expected) in [("ignore", 0), ("warn", 0), ("fail", 1)] {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_acg"))
                .args([
                    "check",
                    "--runtime",
                    "opencode",
                    "--project",
                    "tests/corpus/test/labeled/lbl_012_oc_remote_skip/project",
                    "--fail-on",
                    threshold,
                    "--skip-policy",
                    policy,
                    "--no-path-probe",
                ])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(expected));
            let report = String::from_utf8(output.stdout).unwrap();
            assert!(
                report.contains("incomplete_remote_instructions")
                    && report.contains("Findings: 0 error, 0 warn, 0 info")
            );
        }
    }
    let text = repo_file("README.md");
    for policy in ["ignore", "warn", "fail"] {
        let exit = i32::from(policy == "fail");
        assert!(text.contains(&format!("| `--skip-policy {policy}` | `{exit}` |")));
    }
}

#[test]
fn scope_and_cli_defaults_are_explicit() {
    let readme = repo_file("README.md");
    for marker in [
        "current working directory",
        "--turns-per-day 80",
        "--window-tokens 200000",
        "`description` and `when_to_use`",
        "`AGENTS.md` fallback",
    ] {
        assert!(readme.contains(marker), "{marker}");
    }
    let security = repo_file("SECURITY.md");
    for doc in [&readme, &security] {
        for marker in [
            "`tests/`",
            "`fixtures/`",
            "`examples/`",
            "`agents/`",
            "dot-prefixed",
            "--scan-examples",
            "closed Markdown fences",
        ] {
            assert!(doc.contains(marker), "{marker}");
        }
    }
}

#[test]
fn runtime_register_separates_previous_checks_from_live_sources() {
    let refs = repo_file("docs/references.md");
    let register = refs
        .split_once("### Runtime source register")
        .unwrap()
        .1
        .split("\n## ")
        .next()
        .unwrap();
    for (claim, evidence) in [
        ("R12a", "2026-12-14"),
        ("R10", "memory.md"),
        ("R12b", "skills.md"),
        ("opencode/autoinvoke", "opencode.ai/docs/skills/"),
        ("CLAUDE.md", "opencode.ai/docs/instructions/"),
    ] {
        assert!(
            register
                .lines()
                .any(|l| l.contains(claim) && l.contains(evidence)),
            "{claim}: {evidence}"
        );
    }
    assert!(register.contains("not recorded") && register.contains("SHA-256"));
}

#[test]
fn release_opening_shows_the_decision_before_downloads() {
    let readme = repo_file("README.md");
    let opening = readme.split_once("## Quick Start").unwrap().0;
    for marker in [
        "R12a",
        "R01",
        "25,514",
        "24,000",
        "25,883",
        "7,500",
        "synthetic",
        "v1.0.1 scope",
        "pre-merge CI gate",
    ] {
        assert!(opening.contains(marker), "{marker}");
    }
    assert!(opening.contains("`scan`") && opening.contains("`check`"));
    let download = readme.find("releases/download/").unwrap();
    for item in [
        "examples/demo/README.md",
        "## What blocks a merge?",
        "## Multi-runtime CI",
        "## What `acg` Catches",
        "## Supported Runtimes",
    ] {
        assert!(readme.find(item).unwrap() < download, "{item}");
    }
}

#[test]
fn cost_guidance_limits_claims_to_measured_units() {
    let readme = repo_file("README.md");
    let method = repo_file("docs/methodology.md");
    assert!(!readme.contains("cache static prefixes after turn 1"));
    assert!(readme.contains("bytes / 4") && readme.contains("EstSave"));
    for claim in [
        "3x context burn",
        "per-turn prompt tax",
        "low single-digit percentage",
        "causes retry turns",
    ] {
        assert!(!method.contains(claim), "{claim}");
    }
    assert!(
        method.contains("https://opencode.ai/docs/skills/")
            && method.contains("opencode/autoinvoke")
    );
}

#[test]
fn release_benchmark_identifies_the_gated_sample() {
    for path in ["README.md", "docs/references.md"] {
        let text = repo_file(path);
        let gate = text
            .lines()
            .find(|l| l.contains("ACG_BENCH_MAX_MS"))
            .unwrap();
        assert!(
            gate.contains("warm median") && gate.contains("1000 ms") && gate.contains("50 ms"),
            "{path}"
        );
    }
}

#[test]
fn verification_distinguishes_file_integrity_from_test_results() {
    let text = repo_file("README.md");
    assert!(!text.contains("`12` integration test targets"));
    let refs = repo_file("docs/references.md");
    assert!(refs.contains("FREEZE-SHA256.json") && refs.contains("Separate regression tests"));
    assert!(!refs.contains("proving file integrity and zero regressions"));
}

#[test]
fn citations_pin_the_revision_supporting_each_claim() {
    let text = repo_file("docs/references.md");
    for (claim, revision) in [
        ("14.8%", "2511.12884v2"),
        ("+16.6", "2602.12670v4"),
        ("ASE 2026", "2604.03070v2"),
    ] {
        assert!(
            text.lines()
                .any(|l| l.contains(claim) && l.contains(revision)),
            "{claim}: {revision}"
        );
    }
}

#[test]
fn report_contract_separates_raw_bytes_skips_and_completeness() {
    let readme = repo_file("README.md");
    assert!(readme.contains("`rawFileBytes`") && readme.contains("same scope"));
    assert!(readme.contains("`Skips: 0`"));
    let r08 = readme.lines().find(|l| l.starts_with("| `R08` ")).unwrap();
    assert!(r08.split('|').nth(3).unwrap().contains("`info`"));
    for text in [readme, repo_file("docs/references.md")] {
        assert!(text
            .lines()
            .any(|l| l.contains("incomplete_remote_instructions")
                && l.contains("`skips`")
                && l.contains("`unmeasuredSources`")));
    }
}

#[test]
fn skill_budget_provenance_is_profile_specific() {
    let method = repo_file("docs/methodology.md");
    assert!(!method.contains("Always loaded"));
    let tier = method.lines().find(|l| l.contains("Tier 2")).unwrap();
    for key in [
        "R12c",
        "24,000 B",
        "46,080 B",
        "800 lines",
        "Antigravity",
        "Claude Code",
        "OpenCode",
        "policy defaults",
    ] {
        assert!(tier.contains(key), "{key}");
    }
}

#[test]
fn checked_in_example_matches_the_binary_without_fixture_preparation() {
    let path = "tests/corpus/dev/sec_p02_runtime_spoof_and_security_skips/project";
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_acg"))
        .args([
            "check",
            "--project",
            path,
            "--scope",
            "project",
            "--no-path-probe",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report = String::from_utf8(output.stdout).unwrap();
    let readme = repo_file("README.md");
    let section = readme.split_once(path).unwrap().1;
    let example = section
        .split_once("```text\n")
        .unwrap()
        .1
        .split_once("```")
        .unwrap()
        .0;
    assert_eq!(example.trim(), report.trim());
    assert!(section.contains("test harness"));
}

#[test]
fn decision_table_matches_check_exit_paths() {
    let readme = repo_file("README.md");
    let table = readme
        .split_once("## What blocks a merge?")
        .unwrap()
        .1
        .split("\n## ")
        .next()
        .unwrap();
    for (case, code) in [
        ("R01", 0),
        ("R08a", 1),
        ("R12a", 1),
        ("Security-relevant skip", 1),
        ("all_inputs_skipped", 2),
        ("Invalid policy", 2),
    ] {
        assert!(
            table
                .lines()
                .any(|row| row.contains(case) && row.contains(&format!("| `{code}` |"))),
            "missing exit for {case}"
        );
    }
    for path in ["README.md", "SECURITY.md", "CHANGELOG.md"] {
        let text = repo_file(path);
        assert!(
            text.contains("all_inputs_skipped") && text.contains("--allow-empty"),
            "{path}"
        );
        assert!(!text.contains("force `acg check` to exit `1`"));
    }
}

#[test]
fn rule_matrix_distinguishes_mixed_schemas_from_missing_hooks() {
    let readme = repo_file("README.md");
    let row = readme.lines().find(|l| l.starts_with("| `R13` |")).unwrap();
    assert!(row.contains("`R13b` flags missing local hook scripts"));
    assert!(row.contains("`R13` flags mixed OpenCode V1+V2 schemas"));
}

#[test]
fn verification_lists_git_requirement_before_test_commands() {
    let readme = repo_file("README.md");
    let verification = readme.split_once("## Verification").unwrap().1;
    let before_tests = verification.split_once("cargo test --offline").unwrap().0;
    assert!(before_tests.contains("Git 2.36") && before_tests.contains("git hook run"));
}

#[test]
fn rules_distinguish_defaults_from_policy() {
    for path in ["README.md", "docs/references.md"] {
        let text = repo_file(path);
        for id in ["R09d", "R13a"] {
            let row = text
                .lines()
                .find(|l| l.starts_with('|') && l.contains(id))
                .unwrap();
            assert!(
                row.contains("default")
                    && row.contains("`error`")
                    && !row.contains("never `error`"),
                "{path} {id}"
            );
        }
    }
    let readme = repo_file("README.md");
    assert!(!readme.contains("**Non-suppressible.**"));
    assert!(readme.contains("r09AllowlistedFiles") && readme.contains("trusted `--config`"));
}

#[test]
fn fork_artifact_is_a_workflow_choice() {
    let readme = repo_file("README.md");
    let note = readme
        .lines()
        .find(|l| l.contains("**Fork pull requests:"))
        .unwrap();
    assert!(note.contains("`pull_request`") && note.contains("artifact"));
    assert!(!note.contains("returns HTTP 403"));
}

#[test]
fn quick_start_starts_with_an_offline_build() {
    let readme = repo_file("README.md");
    let quick = readme.split_once("## Quick Start").unwrap().1;
    let block = quick
        .split("```bash")
        .nth(1)
        .unwrap()
        .split("```")
        .next()
        .unwrap();
    assert_eq!(
        block.trim().lines().next(),
        Some("cargo build --offline --locked --release")
    );
    assert!(block.contains("./target/release/acg scan --project ."));
    let demo_note = quick
        .split_once("On the `agent-config-gate` source checkout")
        .unwrap()
        .1;
    assert!(demo_note.contains("all-zero report") && demo_note.contains("`examples/`"));
    assert!(readme.contains("v1.0.1"));
    assert!(!readme.contains("pre-release code push"));
    assert!(!readme.contains("badge.svg"));
    assert!(!readme.contains("If you have repository access"));
    assert!(readme.contains("git clone https://github.com/kairahann/agent-config-gate.git"));
}

#[test]
fn release_assets_and_macos_status_are_documented() {
    for file in ["README.md", "docs/release.md"] {
        let text = repo_file(file);
        assert!(!text.contains("currently unsigned"), "{file}");
        assert!(text.contains("are unsigned and not notarized"), "{file}");
        assert!(text.contains("five self-contained"), "{file}");
    }
    assert!(!repo_file("CHANGELOG.md").contains("Initial public release"));
}

#[test]
fn security_has_public_github_reporting_contract() {
    let policy = repo_file("SECURITY.md");
    let reporting = policy.split_once("## Reporting a Vulnerability").unwrap().1;
    assert!(reporting.contains("Do not open a public GitHub issue"));
    assert!(reporting.contains("Report a vulnerability"));
    assert!(reporting.contains("private vulnerability reporting"));
    assert!(reporting
        .contains("https://github.com/kairahann/agent-config-gate/security/advisories/new"));
    assert!(
        reporting.contains("Report them privately through GitHub private vulnerability reporting")
    );
    assert!(!reporting.contains("private channel"));
    assert!(!reporting.contains("Until the repository is public"));
    let limitations = policy
        .split_once("### Static-analysis limitations")
        .unwrap()
        .1;
    assert!(limitations.contains("bounded static models rather than complete upstream coverage"));
}

#[test]
fn methodology_scopes_antigravity_manual_gating_to_the_modeled_profile() {
    let method = repo_file("docs/methodology.md");
    assert!(!method.contains("Antigravity / Claude Code: set `disable-model-invocation: true`"));
    assert!(method.contains(
        "the `acg` profile models `disable-model-invocation: true` as removing a skill from the advertised list"
    ));
    assert!(method
        .contains("Verify manual and automatic invocation in your installed Antigravity version"));
    assert!(method.contains("not a versioned vendor guarantee"));
    let refs = repo_file("docs/references.md");
    assert!(refs.contains(
        "The Antigravity `disable-model-invocation` behavior described in [methodology](methodology.md#2-manual-only-gating-across-runtimes) is likewise a local profile model, not a versioned vendor claim."
    ));
    let readme = repo_file("README.md");
    assert!(readme.contains(
        "`disable-model-invocation: true` modeled as unlisted; verify installed runtime"
    ));
}

#[test]
fn release_docs_have_no_preview_or_post_release_directives() {
    for path in [
        "README.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "docs/release.md",
        "docs/pre-commit.md",
    ] {
        let text = repo_file(path);
        for phrase in [
            "Pre-release notice",
            "pre-release on `main`",
            "source-only preview",
            "Post-release",
            "post-release",
            "Unreleased (Pre-Release Preview)",
            "No v1.0.0 tag",
            "preview notices",
            "replace preview notices",
            "During the preview",
            "During preview",
            "published upon v1.0.0 release",
            "No release artifacts are available in this preview",
            "Build the preview",
        ] {
            assert!(!text.contains(phrase), "{path}: {phrase}");
        }
    }
}

#[test]
fn readme_declares_v1_release_and_verified_install_commands() {
    let readme = repo_file("README.md");
    assert!(!readme.contains("Pre-release notice"));
    assert!(!readme.contains("source-only preview"));
    assert!(!readme.contains("pre-release"));
    assert!(!readme.contains("post-release"));
    assert!(readme.contains("## Installation\n"));
    assert!(readme.contains("**`v1.0.1`:**"));
    assert!(readme.contains("releases/download/v1.0.1"));
    assert!(readme.contains("gh attestation verify \"${BIN}\" --repo kairahann/agent-config-gate"));
    assert!(readme.contains("sha256sum -c -") && readme.contains("shasum -a 256 -c -"));
    assert!(readme.contains("**Install via Cargo (`v1.0.1`):**"));
    assert!(readme.contains(
        "cargo install --git https://github.com/kairahann/agent-config-gate --tag v1.0.1 --locked"
    ));
    let build = readme
        .find("cargo build --offline --locked --release")
        .expect("README must show the offline source build");
    let download = readme
        .find("releases/download/v1.0.1")
        .expect("README must keep v1.0.1 download commands");
    assert!(build < download);
    assert!(readme.find("## Quick Start").unwrap() < readme.find("## Installation").unwrap());
}

#[test]
fn multi_runtime_guidance_matches_single_profile_cli_and_r12b_policy() {
    let readme = repo_file("README.md");
    assert!(readme.contains("`--runtime auto` selects exactly one profile"));
    assert!(readme.contains("it does not run all profiles"));
    assert!(readme.contains("for runtime in antigravity claude opencode; do"));
    assert!(readme.contains("--runtime \"${runtime}\""));
    assert!(readme.contains("|| status=$?"));
    assert!(readme.contains("exit \"${status}\""));
    assert!(readme.contains("`R12b` (Claude skill listing truncation) is a warning by default"));
    assert!(readme.contains(
        "{\"configVersion\":\"1.0\",\"rules\":{\"severityOverrides\":{\"R12b\":\"error\"}}}"
    ));
    let claude = readme
        .split_once("To make only that check blocking")
        .unwrap()
        .1;
    assert!(claude.contains("--runtime claude"));
    assert!(claude.contains("--config /path/to/base-branch/acg.config.json"));
    let security = repo_file("SECURITY.md");
    assert!(security.contains("scans any `.mcp.json` found in scope regardless of its owning tool"));
    assert!(security.contains("bearer_token_env_var"));
    assert!(security.contains("deferred until after the v1.0.x line"));
    assert!(security.contains("r09AllowlistedFiles") && security.contains("trusted `--config`"));
}

#[test]
fn documented_r12b_override_blocks_claude_listing_truncation() {
    let project = std::env::temp_dir().join(format!("acg-r12b-override-{}", std::process::id()));
    let config = std::env::temp_dir().join(format!(
        "acg-r12b-override-config-{}.json",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&project);
    let _ = fs::remove_file(&config);
    let skill = project.join(".claude/skills/style");
    fs::create_dir_all(&skill).unwrap();
    fs::write(
        skill.join("SKILL.md"),
        format!(
            "---\nname: style\ndescription: {}\n---\nUse short names.\n",
            "a".repeat(1_600)
        ),
    )
    .unwrap();
    let base_args = [
        "check",
        "--project",
        project.to_str().unwrap(),
        "--runtime",
        "claude",
        "--scope",
        "project",
        "--no-path-probe",
    ];
    let default_out = std::process::Command::new(env!("CARGO_BIN_EXE_acg"))
        .args(base_args)
        .output()
        .unwrap();
    assert_eq!(default_out.status.code(), Some(0));
    let stdout = String::from_utf8(default_out.stdout).unwrap();
    assert!(stdout.contains("[warn] R12b"), "{stdout}");
    fs::write(
        &config,
        r#"{"configVersion":"1.0","rules":{"severityOverrides":{"R12b":"error"}}}"#,
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_acg"))
        .args(base_args)
        .arg("--config")
        .arg(&config)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("[error] R12b"), "{stdout}");
    let _ = fs::remove_dir_all(&project);
    let _ = fs::remove_file(&config);
}

#[test]
fn powershell_verification_blocks_fail_closed() {
    for (name, text) in [
        ("README.md", repo_file("README.md")),
        ("docs/release.md", repo_file("docs/release.md")),
    ] {
        assert!(
            text.contains("$ErrorActionPreference = \"Stop\""),
            "{name}: PowerShell block must set $ErrorActionPreference = \"Stop\""
        );
        assert!(
            text.contains("if ($LASTEXITCODE -ne 0) { throw"),
            "{name}: PowerShell block must throw when gh attestation verify fails"
        );
        let verify = text
            .find("gh attestation verify acg.exe --repo kairahann/agent-config-gate")
            .unwrap_or_else(|| panic!("{name}: missing PowerShell gh attestation verify call"));
        let check = text
            .find("if ($LASTEXITCODE -ne 0) { throw")
            .unwrap_or_else(|| panic!("{name}: missing $LASTEXITCODE check"));
        assert!(
            verify < check,
            "{name}: $LASTEXITCODE check must follow gh attestation verify"
        );
    }
}

#[test]
fn changelog_declares_v1_release_and_matches_r01_demotion_behavior() {
    let changelog = repo_file("CHANGELOG.md");
    assert!(
        changelog.contains("## [1.0.1] - 2026-12-20"),
        "CHANGELOG must mark the dated 1.0.1 release"
    );
    assert!(
        changelog.contains("## [1.0.0] - 2026-12-19"),
        "CHANGELOG must keep the dated 1.0.0 release"
    );
    assert!(
        !changelog.contains("Unreleased") && !changelog.contains("Pre-Release Preview"),
        "CHANGELOG must not carry preview or unreleased headings"
    );
    assert!(
        changelog.contains("emitted under `R01`"),
        "CHANGELOG must match src/rules/budget.rs: demotion notice is emitted under R01"
    );
    assert!(
        !changelog.contains("decoupled from `R01`"),
        "CHANGELOG must not claim demotion is decoupled from R01 findings"
    );
}

#[test]
fn security_and_release_docs_describe_v1_release_state() {
    let security = repo_file("SECURITY.md");
    assert!(
        security.contains("| `1.0.x` | Yes (best-effort) |"),
        "SECURITY.md supported-versions table must describe the 1.0.x support row"
    );
    assert!(
        !security.contains("pre-release on `main`"),
        "SECURITY.md must not carry pre-release support wording"
    );
    assert!(
        security.contains("Official `v1.0.1` release binaries include `SHA256SUMS` and GitHub build provenance attestations"),
        "SECURITY.md must describe v1.0.1 release artifact verification"
    );
    let release = repo_file("docs/release.md");
    assert!(
        release.contains("The `v1.0.1` release publishes five self-contained prebuilt binaries"),
        "docs/release.md must describe the v1.0.1 release binaries"
    );
    assert!(release.contains("releases/download/v1.0.1"));
    assert!(
        release.contains("The macOS binaries")
            && release.contains("are unsigned and not notarized"),
        "docs/release.md must state the macOS signing status in the present tense"
    );
}

#[test]
fn config_doc_base_branch_snippet_fetches_shallow_ref() {
    let config = repo_file("docs/config.md");
    let fetch_prefix = "git fetch --depth=1 origin \"${GITHUB_BASE_REF}\" && git show";
    let fetch_pos = config
        .find(fetch_prefix)
        .expect("docs/config.md must fetch the base ref before git show in shallow checkouts");
    let show_pos = config
        .find("git show \"origin/${GITHUB_BASE_REF}:acg.config.json\"")
        .expect("docs/config.md must show base-branch acg.config.json");
    assert!(
        fetch_pos < show_pos,
        "git fetch --depth=1 must precede git show in docs/config.md"
    );
}

#[test]
fn composite_action_is_hardened_and_documented() {
    let action = repo_file("action.yml");
    let readme = repo_file("README.md");
    let guide = repo_file("docs/github-action.md");

    for marker in [
        "using: composite",
        "gh attestation verify",
        "--proto '=https'",
        "SHA256SUMS",
        "compare-base:",
        "summary:",
        "comment:",
        "binary-path:",
        "report-ready:",
        "mkdir -p",
        "require_bool \"comment\"",
        "require_bool \"upload-sarif\"",
        "<!-- agent-config-gate-pr-comment -->",
        "<!-- agent-config-gate-pr-comment:${INPUT_RUNTIME} -->",
        "user.get(\"login\") != \"github-actions[bot]\":",
        "body.startswith(marker):",
        "mktemp -d",
        "category: acg-${{ inputs.runtime }}",
        "name: acg-sarif-${{ inputs.runtime }}",
    ] {
        assert!(action.contains(marker), "action.yml missing {marker}");
    }
    assert!(
        !action.contains(".XXXXXX.json"),
        "action.yml must not use BSD-incompatible .XXXXXX.json mktemp suffixes"
    );

    // Ensure no ${{ inputs.* }} interpolation appears inside any shell run: block.
    let mut in_run = false;
    let mut run_indent = 0usize;
    for (idx, line) in action.lines().enumerate() {
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        if in_run {
            if !trimmed.is_empty() && indent <= run_indent {
                in_run = false;
            } else {
                assert!(
                    !line.contains("${{ inputs."),
                    "action.yml line {} interpolates inputs inside run:",
                    idx + 1
                );
            }
        }
        if trimmed == "run: |" {
            in_run = true;
            run_indent = indent;
        }
    }

    let pinned: Vec<_> = action
        .lines()
        .filter_map(|l| l.split_once("uses: "))
        .map(|(_, a)| a.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(pinned.len(), 2, "{pinned:?}");
    for dep in pinned {
        let (_, sha) = dep.split_once('@').unwrap();
        assert!(
            sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
            "unpinned action in action.yml: {dep}"
        );
    }

    for (name, text) in [("README.md", &readme), ("docs/github-action.md", &guide)] {
        for marker in [
            "kairahann/agent-config-gate@v1",
            "compare-base: 'true'",
            "GITHUB_STEP_SUMMARY",
            "comment: 'true'",
        ] {
            assert!(text.contains(marker), "{name} missing {marker}");
        }
    }
    for marker in [
        "category: acg-${{ inputs.runtime }}",
        "acg-sarif-${{ inputs.runtime }}",
        "<!-- agent-config-gate-pr-comment:<runtime> -->",
        "github-actions[bot]",
    ] {
        assert!(
            guide.contains(marker),
            "docs/github-action.md missing {marker}"
        );
    }
    assert!(!readme.contains("composite action planned for `v1.0.x`"));
}

#[test]
fn release_workflow_tag_trigger_and_large_reports_anchor_match_docs() {
    let workflow = repo_file(".github/workflows/release.yml");
    assert!(
        workflow.contains("\"v[0-9]*.[0-9]*.[0-9]*\""),
        "release.yml must narrow tag triggers to semver tags"
    );
    assert!(
        !workflow.contains("\"v*\""),
        "release.yml must not trigger on floating major tags like v1"
    );
    let security = repo_file("SECURITY.md");
    let readme = repo_file("README.md");
    assert!(
        security.contains("(README.md#large-reports)"),
        "SECURITY.md must link to README.md#large-reports"
    );
    assert!(
        readme.contains("<a id=\"large-reports\"></a>"),
        "README.md must define explicit <a id=\"large-reports\"></a> anchor"
    );
}

#[test]
fn homebrew_formula_renderer_validates_checksums_and_renders_targets() {
    let python = ["python3", "python"]
        .into_iter()
        .find(|cand| {
            std::process::Command::new(cand)
                .args(["-c", "import sys"])
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .expect("python3 or python required");

    let tmp = std::env::temp_dir().join(format!("acg-homebrew-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let sums = tmp.join("SHA256SUMS");
    let out_rb = tmp.join("acg.rb");
    let d_arm_mac = "1".repeat(64);
    let d_x64_mac = "2".repeat(64);
    let d_arm_lin = "3".repeat(64);
    let d_x64_lin = "4".repeat(64);
    let d_win = "5".repeat(64);
    fs::write(
        &sums,
        format!(
            "{d_arm_mac}  acg-aarch64-apple-darwin\n\
             {d_arm_lin}  acg-aarch64-unknown-linux-musl\n\
             {d_x64_mac}  acg-x86_64-apple-darwin\n\
             {d_win}  acg-x86_64-pc-windows-msvc.exe\n\
             {d_x64_lin}  acg-x86_64-unknown-linux-musl\n"
        ),
    )
    .unwrap();

    let script =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packaging/homebrew/render_formula.py");
    let ok = std::process::Command::new(python)
        .arg(&script)
        .args(["--version", "1.0.0", "--checksums"])
        .arg(&sums)
        .args(["--output"])
        .arg(&out_rb)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let rendered_bytes = fs::read(&out_rb).unwrap();
    assert!(
        !rendered_bytes.contains(&b'\r'),
        "rendered Homebrew formula must use LF-only line endings"
    );
    let rendered = String::from_utf8(rendered_bytes).unwrap();
    assert!(rendered.contains("version \"1.0.0\""));
    assert!(rendered.contains(&d_arm_mac));
    assert!(rendered.contains(&d_x64_mac));
    assert!(rendered.contains(&d_arm_lin));
    assert!(rendered.contains(&d_x64_lin));
    assert!(rendered.contains("releases/download/v1.0.0/acg-aarch64-apple-darwin"));
    assert!(rendered.contains("releases/download/v1.0.0/acg-x86_64-unknown-linux-musl"));
    assert!(!rendered.contains('@'));

    // Fail closed on missing target
    let bad_missing = tmp.join("MISSING");
    fs::write(
        &bad_missing,
        format!("{d_arm_mac}  acg-aarch64-apple-darwin\n"),
    )
    .unwrap();
    let fail_missing = std::process::Command::new(python)
        .arg(&script)
        .args(["--version", "1.0.0", "--checksums"])
        .arg(&bad_missing)
        .args(["--output"])
        .arg(tmp.join("fail1.rb"))
        .output()
        .unwrap();
    assert!(!fail_missing.status.success());

    // Fail closed on malformed digest
    let bad_digest = tmp.join("BAD");
    fs::write(&bad_digest, "not-a-sha  acg-aarch64-apple-darwin\n").unwrap();
    let fail_digest = std::process::Command::new(python)
        .arg(&script)
        .args(["--version", "1.0.0", "--checksums"])
        .arg(&bad_digest)
        .args(["--output"])
        .arg(tmp.join("fail2.rb"))
        .output()
        .unwrap();
    assert!(!fail_digest.status.success());

    // Fail closed on duplicate checksum entry
    let bad_dup = tmp.join("DUP");
    fs::write(
        &bad_dup,
        format!(
            "{d_arm_mac}  acg-aarch64-apple-darwin\n\
             {d_arm_mac}  acg-aarch64-apple-darwin\n"
        ),
    )
    .unwrap();
    let fail_dup = std::process::Command::new(python)
        .arg(&script)
        .args(["--version", "1.0.0", "--checksums"])
        .arg(&bad_dup)
        .args(["--output"])
        .arg(tmp.join("fail3.rb"))
        .output()
        .unwrap();
    assert!(!fail_dup.status.success());

    // Fail closed on invalid version
    let fail_ver = std::process::Command::new(python)
        .arg(&script)
        .args(["--version", "v1.0.0", "--checksums"])
        .arg(&sums)
        .args(["--output"])
        .arg(tmp.join("fail4.rb"))
        .output()
        .unwrap();
    assert!(!fail_ver.status.success());

    // Fail closed on unresolved template placeholder
    let bad_tmpl = tmp.join("bad.rb.tmpl");
    fs::write(&bad_tmpl, "version \"@VERSION@\"\nextra \"@LEFTOVER@\"\n").unwrap();
    let fail_tmpl = std::process::Command::new(python)
        .arg(&script)
        .args(["--version", "1.0.0", "--checksums"])
        .arg(&sums)
        .args(["--template"])
        .arg(&bad_tmpl)
        .args(["--output"])
        .arg(tmp.join("fail5.rb"))
        .output()
        .unwrap();
    assert!(!fail_tmpl.status.success());

    let _ = fs::remove_dir_all(&tmp);
}
