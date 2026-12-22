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
    }
}

#[test]
fn expanded_rule_demo_changes_only_the_included_line_ending() {
    let project = std::env::temp_dir().join(format!("acg-docs-r12a-{}", std::process::id()));
    let _ = fs::remove_dir_all(&project);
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
        assert_eq!(report.contains("[error] R12a"), exit == 1, "{report}");
    }
    let _ = fs::remove_dir_all(project);
}

#[test]
fn in_tree_config_defaults_and_untrusted_r09_warnings_work() {
    let config = repo_file("docs/config.md");
    let heading = "Full schema showing all built-in defaults:";
    let (_, section) = config.split_once(heading).unwrap();
    let (_, example) = section.split_once("```json\n").unwrap();
    let (defaults, _) = example.split_once("```").unwrap();
    let project = std::env::temp_dir().join(format!("acg-defaults-{}", std::process::id()));
    let _ = fs::remove_dir_all(&project);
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
    let _ = fs::remove_dir_all(project);
}

#[test]
fn r12b_override_blocks_claude_listing_truncation() {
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
    assert!(String::from_utf8(default_out.stdout)
        .unwrap()
        .contains("[warn] R12b"));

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
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("[error] R12b"));
    let _ = fs::remove_dir_all(&project);
    let _ = fs::remove_file(&config);
}

#[test]
fn composite_action_security_and_sha_pinning_guards() {
    let action = repo_file("action.yml");
    for marker in [
        "using: composite",
        "gh attestation verify \"${bin_name}\" --repo kairahann/agent-config-gate",
        "gh attestation verify SHA256SUMS --repo kairahann/agent-config-gate",
        "--proto '=https'",
        "SHA256SUMS",
        "require_bool \"comment\"",
        "require_bool \"upload-sarif\"",
        "user.get(\"login\") != \"github-actions[bot]\":",
        "body.startswith(marker):",
        "mktemp -d",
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
}

#[test]
fn release_workflow_pins_semver_tag_trigger() {
    let workflow = repo_file(".github/workflows/release.yml");
    assert!(
        workflow.contains("\"v[0-9]*.[0-9]*.[0-9]*\""),
        "release.yml must narrow tag triggers to semver tags"
    );
    assert!(
        !workflow.contains("\"v*\""),
        "release.yml must not trigger on floating major tags like v1"
    );
}

#[test]
fn security_policy_links_private_reporting_and_large_reports_anchor() {
    let policy = repo_file("SECURITY.md");
    assert!(
        policy.contains("https://github.com/kairahann/agent-config-gate/security/advisories/new")
    );
    assert!(policy.contains("SHA256SUMS") && policy.contains("build provenance attestations"));
    assert!(policy.contains("(README.md#large-reports)"));
    assert!(repo_file("README.md").contains("<a id=\"large-reports\"></a>"));
}

#[test]
fn unix_and_windows_verification_scripts_fail_closed() {
    for file in ["docs/release.md"] {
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
                tool,
            ] {
                let (_, rest) = tail.split_once(step).unwrap_or_else(|| panic!("{step}"));
                tail = rest;
            }
        }
        assert!(text.contains("$ErrorActionPreference = \"Stop\""));
        assert!(text.contains("if ($LASTEXITCODE -ne 0) { throw"));
    }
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
    assert!(!rendered_bytes.contains(&b'\r'));
    let rendered = String::from_utf8(rendered_bytes).unwrap();
    assert!(rendered.contains("version \"1.0.0\""));
    assert!(rendered.contains(&d_arm_mac));
    assert!(rendered.contains(&d_x64_mac));
    assert!(rendered.contains(&d_arm_lin));
    assert!(rendered.contains(&d_x64_lin));
    assert!(!rendered.contains('@'));

    // Fail closed on missing target, bad digest, duplicate entry, invalid version, leftover placeholder
    for (name, content, ver, tmpl) in [
        (
            "MISSING",
            format!("{d_arm_mac}  acg-aarch64-apple-darwin\n"),
            "1.0.0",
            None,
        ),
        (
            "BAD",
            "not-a-sha  acg-aarch64-apple-darwin\n".to_string(),
            "1.0.0",
            None,
        ),
        (
            "DUP",
            format!(
                "{d_arm_mac}  acg-aarch64-apple-darwin\n{d_arm_mac}  acg-aarch64-apple-darwin\n"
            ),
            "1.0.0",
            None,
        ),
        ("VER", fs::read_to_string(&sums).unwrap(), "v1.0.0", None),
        (
            "TMPL",
            fs::read_to_string(&sums).unwrap(),
            "1.0.0",
            Some("version \"@VERSION@\"\nextra \"@LEFTOVER@\"\n"),
        ),
    ] {
        let f = tmp.join(name);
        fs::write(&f, content).unwrap();
        let mut cmd = std::process::Command::new(python);
        cmd.arg(&script)
            .args(["--version", ver, "--checksums"])
            .arg(&f);
        if let Some(t) = tmpl {
            let tp = tmp.join(format!("{name}.tmpl"));
            fs::write(&tp, t).unwrap();
            cmd.args(["--template"]).arg(&tp);
        }
        cmd.args(["--output"]).arg(tmp.join(format!("{name}.rb")));
        assert!(
            !cmd.output().unwrap().status.success(),
            "{name} should fail"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn readme_github_action_snippet_inputs_exist_in_action_yml() {
    let action_yml = repo_file("action.yml");
    let (_, inputs_section) = action_yml
        .split_once("\ninputs:\n")
        .expect("action.yml inputs section");
    let inputs_block = inputs_section
        .split("\noutputs:\n")
        .next()
        .expect("action.yml outputs boundary");
    let mut declared = std::collections::BTreeSet::new();
    for line in inputs_block.lines() {
        if let Some(rest) = line.strip_prefix("  ") {
            if !rest.starts_with(' ') {
                if let Some((key, _)) = rest.split_once(':') {
                    let key = key.trim();
                    if !key.is_empty() && !key.starts_with('#') {
                        declared.insert(key.to_string());
                    }
                }
            }
        }
    }
    assert!(!declared.is_empty(), "no declared inputs parsed");

    let readme = repo_file("README.md");
    assert!(
        readme.contains("--runtime detected"),
        "README.md must document --runtime detected"
    );
    let (_, after_uses) = readme
        .split_once("uses: kairahann/agent-config-gate@")
        .expect("README action snippet");
    let (_, after_with) = after_uses
        .split_once("\n  with:\n")
        .expect("README action snippet with: block");
    let snippet_block = after_with.split("\n```").next().expect("end of YAML fence");
    let mut snippet_keys = Vec::new();
    for line in snippet_block.lines() {
        if let Some(rest) = line.strip_prefix("    ") {
            if !rest.starts_with(' ') {
                if let Some((key, _)) = rest.split_once(':') {
                    let key = key.trim();
                    if !key.is_empty() && !key.starts_with('#') {
                        snippet_keys.push(key.to_string());
                    }
                }
            }
        }
    }
    assert!(
        snippet_keys.len() >= 4,
        "expected >=4 README action inputs, got: {snippet_keys:?}"
    );
    for key in &snippet_keys {
        assert!(
            declared.contains(key),
            "README action snippet input '{key}' is not declared in action.yml (declared: {declared:?})"
        );
    }
    assert!(
        readme.contains(
            "acg scan --project . --scope project --runtime detected --no-path-probe --format json --save /tmp/acg-base.json"
        ),
        "README ratchet scan command must pass --scope project"
    );
    assert!(
        readme.contains(
            "acg check --project . --scope project --runtime detected --no-path-probe --compare /tmp/acg-base.json --fail-on-new --max-prefix-delta-bytes 0"
        ),
        "README ratchet check command must pass --scope project"
    );
}
