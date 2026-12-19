#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use acg::cli::run_with_args;
use acg::parse::glob::{GlobMode, GlobPattern};
use acg::parse::json::{parse_json, JsonMode, JsonNode};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w[..16].iter_mut().enumerate() {
            let j = i * 4;
            *word = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    out
}

fn collect_relative_files(root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_relative_files(root, &p, out);
        } else if p.is_file() {
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if rel != "FREEZE-SHA256.json" {
                out.insert(rel);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Dual-mode glob.rs conformance & pathological DP timing (P1-6)
// ---------------------------------------------------------------------------
#[test]
fn glob_dual_mode_and_braces_and_no_backtracking() {
    // Path mode: '*' does NOT match '/'; '**' crosses directories; '{a,b}' expands cleanly
    let p_star = GlobPattern::compile("src/*.ts", GlobMode::Path).unwrap();
    assert!(p_star.is_match("src/app.ts"));
    assert!(!p_star.is_match("src/sub/app.ts"));

    let p_dstar = GlobPattern::compile("src/**/test_*.rs", GlobMode::Path).unwrap();
    assert!(p_dstar.is_match("src/test_a.rs"));
    assert!(p_dstar.is_match("src/a/b/c/test_z.rs"));
    assert!(!p_dstar.is_match("lib/test_a.rs"));

    let p_brace = GlobPattern::compile("src/{a,b}.ts", GlobMode::Path).unwrap();
    assert!(p_brace.is_match("src/a.ts"));
    assert!(p_brace.is_match("src/b.ts"));
    assert!(!p_brace.is_match("src/c.ts"));

    let p_cls = GlobPattern::compile("file_[!0-9]?.md", GlobMode::Path).unwrap();
    assert!(p_cls.is_match("file_ax.md"));
    assert!(!p_cls.is_match("file_5x.md"));

    // Permission mode: '*' DOES match '/' (OpenCode permissions[])
    let perm = GlobPattern::compile("internal/*", GlobMode::Permission).unwrap();
    assert!(perm.is_match("internal/secret"));
    assert!(perm.is_match("internal/nested/deep/op"));
    assert!(!perm.is_match("public/op"));

    // Caps enforced
    let too_long = "a".repeat(257);
    assert!(GlobPattern::compile(&too_long, GlobMode::Path).is_err());
    let nested_brace = "{a,{b,c}}";
    assert!(GlobPattern::compile(nested_brace, GlobMode::Path).is_err());

    // Pathological backtracking resistance: O(p*t) memoized DP completes in milliseconds
    let evil = GlobPattern::compile("*a*a*a*a*a*a*a*a*a*a*b", GlobMode::Permission).unwrap();
    let input = "a".repeat(200);
    let t0 = Instant::now();
    assert!(!evil.is_match(&input));
    assert!(
        t0.elapsed().as_millis() < 200,
        "Pathological glob took too long: {:?}",
        t0.elapsed()
    );
}

// ---------------------------------------------------------------------------
// 2. Full 3-Runtime Dev Corpus Manifest Runner (all 30 dev/ fixtures)
//    Note: tests/corpus/test/ stays FROZEN until Milestone 3 release evaluation!
// ---------------------------------------------------------------------------
#[test]
fn dev_corpus_all_30_manifests_pass() {
    let dev_root = repo_root().join("tests/corpus/dev");
    let mut dirs: Vec<PathBuf> = fs::read_dir(&dev_root)
        .expect("tests/corpus/dev must exist")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    assert_eq!(dirs.len(), 30, "Expected exact 30 dev corpus fixtures");

    for dir in dirs {
        let id = dir.file_name().unwrap().to_string_lossy().into_owned();
        let manifest_raw = fs::read_to_string(dir.join("manifest.json"))
            .unwrap_or_else(|e| panic!("Missing manifest.json in {id}: {e}"));
        let manifest = parse_json(&manifest_raw, JsonMode::Strict)
            .unwrap_or_else(|e| panic!("Invalid manifest JSON in {id}: {e:?}"));
        let m = manifest.as_object().unwrap();

        let runtime = m["runtime"].as_str().unwrap();
        let scope = m["scope"].as_str().unwrap();
        let expected_exit = m["expectedCheckExit"].as_u64().unwrap() as i32;
        let expected_comp = m["expectedCompleteness"].as_str().unwrap();

        let mat_project = common::materialize_fixture_dir(&dir.join("project"), &id);
        let project_dir = mat_project.path().to_path_buf();
        let root_dir = dir.join("root");

        let mut args: Vec<OsString> = vec![
            OsString::from("check"),
            OsString::from("--runtime"),
            OsString::from(runtime),
            OsString::from("--scope"),
            OsString::from(scope),
            OsString::from("--project"),
            project_dir.as_os_str().to_os_string(),
            OsString::from("--format"),
            OsString::from("json"),
        ];

        if root_dir.is_dir() {
            args.push(OsString::from("--root"));
            args.push(root_dir.as_os_str().to_os_string());
        }

        if let Some(flags) = m.get("cliFlags").and_then(JsonNode::as_array) {
            let mut idx = 0usize;
            while idx < flags.len() {
                let flag = flags[idx].as_str().unwrap();
                if flag == "--config" && idx + 1 < flags.len() {
                    let rel_cfg = flags[idx + 1].as_str().unwrap();
                    args.push(OsString::from("--config"));
                    args.push(dir.join(rel_cfg).as_os_str().to_os_string());
                    idx += 2;
                    continue;
                }
                args.push(OsString::from(flag));
                idx += 1;
            }
        }

        let exec = run_with_args(&args);
        assert_eq!(
            exec.exit_code, expected_exit,
            "Fixture '{id}': expected exit {expected_exit}, got {} (stdout={}, stderr={})",
            exec.exit_code, exec.stdout, exec.stderr
        );

        // Canary redaction invariant on EVERY fixture with canaryStrings
        if let Some(canaries) = m.get("canaryStrings").and_then(JsonNode::as_array) {
            for c_node in canaries {
                let c = c_node.as_str().unwrap();
                assert!(
                    !exec.stdout.contains(c) && !exec.stderr.contains(c),
                    "Fixture '{id}': CANARY LEAKED '{c}'!"
                );
            }
        }

        if expected_exit == 2 {
            // Exit 2 error JSON must parse cleanly
            let err_json = parse_json(&exec.stdout, JsonMode::Strict)
                .unwrap_or_else(|e| panic!("Fixture '{id}' exit 2 JSON invalid: {e:?}"));
            assert!(err_json.as_object().unwrap().contains_key("error"));
            continue;
        }

        let report_node = parse_json(&exec.stdout, JsonMode::Strict).unwrap_or_else(|e| {
            panic!("Fixture '{id}' output JSON invalid: {e:?}\n{}", exec.stdout)
        });
        let report = report_node.as_object().unwrap();

        assert_eq!(
            report["completeness"].as_str(),
            Some(expected_comp),
            "Fixture '{id}': completeness mismatch\n{}",
            exec.stdout
        );

        let findings = report["findings"].as_array().unwrap();
        let skips = report["skips"].as_array().unwrap();

        // Check every expectedFinding and enforce exact non-suppressed multiset coverage
        let mut covered_indices: BTreeSet<usize> = BTreeSet::new();
        if let Some(exp_arr) = m.get("expectedFindings").and_then(JsonNode::as_array) {
            for exp in exp_arr {
                let em = exp.as_object().unwrap();
                let exp_rule = em["ruleId"].as_str().unwrap();
                let exp_sev = em.get("severity").and_then(JsonNode::as_str);
                let exp_file = em.get("file").and_then(JsonNode::as_str);
                let min_cnt = em.get("minCount").and_then(JsonNode::as_u64).unwrap_or(1) as usize;
                let max_cnt = em
                    .get("maxCount")
                    .and_then(JsonNode::as_u64)
                    .map(|v| v as usize);

                let mut matched = 0usize;
                for (fidx, f) in findings.iter().enumerate() {
                    if covered_indices.contains(&fidx) {
                        continue;
                    }
                    let fm = f.as_object().unwrap();
                    if fm["suppressed"].as_bool() == Some(true) {
                        continue;
                    }
                    if fm["ruleId"].as_str() != Some(exp_rule) {
                        continue;
                    }
                    if let Some(sev) = exp_sev {
                        if fm["severity"].as_str() != Some(sev) {
                            continue;
                        }
                    }
                    if let Some(file) = exp_file {
                        if fm["file"].as_str() != Some(file) {
                            continue;
                        }
                    }
                    covered_indices.insert(fidx);
                    matched += 1;
                }

                assert!(
                    matched >= min_cnt,
                    "Fixture '{id}': expected >= {min_cnt} finding(s) for rule={exp_rule} sev={exp_sev:?} file={exp_file:?}, got {matched}.\nReport:\n{}",
                    exec.stdout
                );
                if let Some(mc) = max_cnt {
                    assert!(
                        matched <= mc,
                        "Fixture '{id}': expected <= {mc} finding(s) for rule={exp_rule} sev={exp_sev:?} file={exp_file:?}, got {matched}.\nReport:\n{}",
                        exec.stdout
                    );
                }
            }
        }

        // Exact non-suppressed finding multiset gate: reject any unexpected active warn/info/error finding
        let unexpected_active: Vec<String> = findings
            .iter()
            .enumerate()
            .filter_map(|(fidx, f)| {
                let fm = f.as_object().unwrap();
                if fm["suppressed"].as_bool() == Some(true) || covered_indices.contains(&fidx) {
                    return None;
                }
                Some(format!(
                    "{} ({}) @ {:?}",
                    fm["ruleId"].as_str().unwrap_or("?"),
                    fm["severity"].as_str().unwrap_or("?"),
                    fm["file"].as_str()
                ))
            })
            .collect();
        assert!(
            unexpected_active.is_empty(),
            "Fixture '{id}': unexpected active finding(s) outside manifest expectedFindings: {:?}\nReport:\n{}",
            unexpected_active,
            exec.stdout
        );

        // Check every forbiddenFinding
        if let Some(forb_arr) = m.get("forbiddenFindings").and_then(JsonNode::as_array) {
            for forb in forb_arr {
                let fm_req = forb.as_object().unwrap();
                let f_rule = fm_req.get("ruleId").and_then(JsonNode::as_str);
                let f_file = fm_req.get("file").and_then(JsonNode::as_str);

                let bad_hit = findings.iter().any(|f| {
                    let fm = f.as_object().unwrap();
                    if fm["suppressed"].as_bool() == Some(true) {
                        return false;
                    }
                    let rule_ok = f_rule
                        .map(|r| fm["ruleId"].as_str() == Some(r))
                        .unwrap_or(true);
                    let file_ok = f_file
                        .map(|fp| fm["file"].as_str() == Some(fp))
                        .unwrap_or(true);
                    rule_ok && file_ok
                });

                assert!(
                    !bad_hit,
                    "Fixture '{id}': forbidden finding fired (rule={f_rule:?}, file={f_file:?}).\nReport:\n{}",
                    exec.stdout
                );
            }
        }

        // Check every expectedSkip
        if let Some(exp_skips) = m.get("expectedSkips").and_then(JsonNode::as_array) {
            for esk in exp_skips {
                let sm = esk.as_object().unwrap();
                let code = sm["code"].as_str().unwrap();
                let exp_file = sm.get("file").and_then(JsonNode::as_str);
                let exp_sec = sm.get("securityRelevant").and_then(JsonNode::as_bool);

                let hit = skips.iter().any(|sk| {
                    let obj = sk.as_object().unwrap();
                    if obj["code"].as_str() != Some(code) {
                        return false;
                    }
                    if let Some(fp) = exp_file {
                        if obj["file"].as_str() != Some(fp) {
                            return false;
                        }
                    }
                    if let Some(sec) = exp_sec {
                        if obj["securityRelevant"].as_bool() != Some(sec) {
                            return false;
                        }
                    }
                    true
                });

                assert!(
                    hit,
                    "Fixture '{id}': missing expected skip code={code} file={exp_file:?} sec={exp_sec:?}.\nReport:\n{}",
                    exec.stdout
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Claude Code & OpenCode behavioral deep checks (oracle-delta & matrix rules)
// ---------------------------------------------------------------------------
#[test]
fn claude_and_opencode_adapter_behavior_checks() {
    let dev = repo_root().join("tests/corpus/dev");

    // Claude: HTML comments stripped + claudeMdExcludes excludes ignored/CLAUDE.md + paths: rule is on-demand
    let cl_proj = dev.join("rt_claude_walk_excludes_memory_1536/project");
    let exec_cl = run_with_args(&[
        OsString::from("scan"),
        OsString::from("--runtime"),
        OsString::from("claude"),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--project"),
        cl_proj.as_os_str().to_os_string(),
        OsString::from("--format"),
        OsString::from("json"),
        OsString::from("--no-path-probe"),
    ]);
    assert_eq!(exec_cl.exit_code, 0);
    let cl_root = parse_json(&exec_cl.stdout, JsonMode::Strict).unwrap();
    let cl_budget = cl_root.as_object().unwrap()["budget"].as_object().unwrap();
    // Root CLAUDE.md stripped of `<!-- Block comment stripped before injection -->` is < 45 bytes!
    let rule_bytes = cl_budget["ruleBytes"].as_u64().unwrap();
    assert!(
        rule_bytes < 50,
        "Claude HTML comment stripping + claudeMdExcludes should keep ruleBytes < 50 (got {rule_bytes})"
    );
    assert_eq!(cl_budget["mcpConfiguredActiveCount"].as_u64(), Some(1));

    // Claude MEMORY.md truncation (200 lines / 25,600 B) + 4-hop @import limit
    let mem_dir = dev.join("rt_claude_memory_25600_and_4hop_import");
    let exec_mem = run_with_args(&[
        OsString::from("scan"),
        OsString::from("--runtime"),
        OsString::from("claude"),
        OsString::from("--scope"),
        OsString::from("effective"),
        OsString::from("--root"),
        mem_dir.join("root").as_os_str().to_os_string(),
        OsString::from("--project"),
        mem_dir.join("project").as_os_str().to_os_string(),
        OsString::from("--format"),
        OsString::from("json"),
        OsString::from("--no-path-probe"),
    ]);
    assert_eq!(exec_mem.exit_code, 0);
    let mem_root = parse_json(&exec_mem.stdout, JsonMode::Strict).unwrap();
    let mem_obj = mem_root.as_object().unwrap();
    assert_eq!(mem_obj["completeness"].as_str(), Some("incomplete"));
    assert!(exec_mem.stdout.contains("claude_import_4hop_cap"));
    assert!(exec_mem
        .stdout
        .contains("claude_memory_truncated_200L_25600B"));
    let mem_rule_bytes = mem_obj["budget"].as_object().unwrap()["ruleBytes"]
        .as_u64()
        .unwrap();
    assert!(
        mem_rule_bytes <= 25_700,
        "Truncated MEMORY.md + tiny CLAUDE.md must stay bounded at <= 25,700 B (got {mem_rule_bytes})"
    );

    // OpenCode OC-ask: `ask` remains advertised, `deny` hidden
    let oc_ask_proj = dev.join("v010_oc_ask_vs_deny/project");
    let exec_oc = run_with_args(&[
        OsString::from("scan"),
        OsString::from("--runtime"),
        OsString::from("opencode"),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--project"),
        oc_ask_proj.as_os_str().to_os_string(),
        OsString::from("--format"),
        OsString::from("json"),
        OsString::from("--no-path-probe"),
    ]);
    assert_eq!(exec_oc.exit_code, 0);
    let oc_root = parse_json(&exec_oc.stdout, JsonMode::Strict).unwrap();
    let oc_budget = oc_root.as_object().unwrap()["budget"].as_object().unwrap();
    let active_skill_bytes = oc_budget["activeSkillModeledBytes"].as_u64().unwrap();
    assert!(
        active_skill_bytes > 0 && active_skill_bytes < 80,
        "Only 'release' (ask) must be advertised; 'internal/secret-ops' (deny) must be hidden (got {active_skill_bytes} B)"
    );
}

// ---------------------------------------------------------------------------
// 4. Frozen Held-Out Release Evaluation (tests/corpus/test/, Rev 8 §8.1 Layer 2)
//    One-sided exact Clopper-Pearson 95% upper bound for clean-set FPR (repo & unit)
//    + two-sided Wilson 95% CI (Brown, Cai & DasGupta 2001) for labeled Precision/Recall.
// ---------------------------------------------------------------------------
fn clopper_pearson_upper_95(k: usize, n: usize) -> f64 {
    if n == 0 || k >= n {
        return 1.0;
    }
    if k == 0 {
        return 1.0 - 0.05_f64.powf(1.0 / (n as f64));
    }
    // Exact binomial CDF upper bound: find p in (0, 1) such that sum_{i=0..=k} C(n, i) p^i (1-p)^{n-i} = 0.05
    let mut lo = (k as f64) / (n as f64);
    let mut hi = 1.0_f64;
    for _ in 0..80 {
        let mid = 0.5 * (lo + hi);
        let cdf = binomial_cdf(k, n, mid);
        if cdf > 0.05 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    hi
}

fn binomial_cdf(k: usize, n: usize, p: f64) -> f64 {
    if p <= 0.0 {
        return 1.0;
    }
    if p >= 1.0 {
        return 0.0;
    }
    let mut term = (1.0 - p).powi(n as i32);
    let mut sum = term;
    for i in 1..=k {
        term *= ((n - i + 1) as f64 / (i as f64)) * (p / (1.0 - p));
        sum += term;
    }
    sum
}

fn wilson_ci_95(successes: usize, total: usize) -> (f64, f64, f64) {
    if total == 0 {
        return (0.0, 0.0, 1.0);
    }
    let z = 1.959_963_984_540_054_f64;
    let n = total as f64;
    let p = (successes as f64) / n;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denom;
    let half = (z * ((p * (1.0 - p) / n) + z2 / (4.0 * n * n)).sqrt()) / denom;
    (p, (center - half).max(0.0), (center + half).min(1.0))
}

fn count_files_under(dir: &std::path::Path) -> usize {
    let mut total = 0usize;
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            total += count_files_under(&p);
        } else if p.is_file() {
            total += 1;
        }
    }
    total
}

#[test]
fn frozen_test_corpus_freeze_sha256_exact_integrity() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let test_root = repo_root().join("tests/corpus/test");
    let freeze_raw = fs::read_to_string(test_root.join("FREEZE-SHA256.json"))
        .expect("FREEZE-SHA256.json must exist");
    let freeze_doc = parse_json(&freeze_raw, JsonMode::Strict).unwrap();
    let fm = freeze_doc.as_object().unwrap();
    let declared_count = fm["fileCount"].as_u64().unwrap() as usize;
    let sha_map = fm["sha256"].as_object().unwrap();

    let mut actual_files = BTreeSet::new();
    collect_relative_files(&test_root, &test_root, &mut actual_files);
    let expected_keys: BTreeSet<String> = sha_map.keys().cloned().collect();

    assert_eq!(
        actual_files, expected_keys,
        "FREEZE-SHA256.json key set must exactly match files on disk"
    );
    assert_eq!(
        declared_count,
        actual_files.len(),
        "FREEZE-SHA256.json fileCount mismatch"
    );

    let mut mismatches = Vec::new();
    for rel in &actual_files {
        let bytes = fs::read(test_root.join(rel)).unwrap();
        let actual_hex = sha256_hex(&bytes);
        let expected_hex = sha_map[rel].as_str().unwrap().to_ascii_lowercase();
        if actual_hex != expected_hex {
            mismatches.push(format!("{rel}: expected {expected_hex}, got {actual_hex}"));
        }
    }
    assert!(
        mismatches.is_empty(),
        "FREEZE-SHA256.json digest mismatches:\n{}",
        mismatches.join("\n")
    );
}

fn expected_labeled_file_matches(case_id: &str, actual_file: Option<&str>) -> bool {
    let Some(f) = actual_file else {
        return false;
    };
    match case_id {
        "lbl_001_ag_r09a_openai" => f == "AGENTS.md",
        "lbl_002_ag_r08a_trigger" => f == ".agents/rules/x.md",
        "lbl_003_ag_r05_escape" => f == "AGENTS.md",
        "lbl_004_ag_r09c_bidi" => f == "AGENTS.md",
        "lbl_005_ag_r02_dup" => f == "AGENTS.md",
        "lbl_006_cl_r09b_default" => f == ".mcp.json",
        "lbl_007_cl_r11_dead" => f == ".claude/skills/x/SKILL.md",
        "lbl_008_cl_r12b_desc" => f == ".claude/skills/y/SKILL.md",
        "lbl_009_cl_r13b_hook" => f == ".claude/settings.json",
        "lbl_010_cl_r09a_fenced" => f == "CLAUDE.md",
        "lbl_011_oc_r09b_oauth" => f == ".opencode/opencode.json",
        "lbl_013_oc_r03_same_layer" => {
            f == ".opencode/skills/dup/SKILL.md" || f == ".opencode/skills/dup.md"
        }
        "lbl_014_oc_r09d_meta" => f == ".opencode/skills/p.md",
        "lbl_015_oc_r09a_ghs_jwt" => f == "AGENTS.md",
        _ => false,
    }
}

#[test]
fn frozen_test_corpus_release_evaluation_and_statistics() {
    let test_root = repo_root().join("tests/corpus/test");
    let clean_dir = test_root.join("clean");
    let labeled_dir = test_root.join("labeled");

    // 1. Clean held-out repos (N >= 60 independent repos)
    let mut clean_repos: Vec<PathBuf> = fs::read_dir(&clean_dir)
        .expect("tests/corpus/test/clean must exist")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    clean_repos.sort();
    assert!(
        clean_repos.len() >= 60,
        "Rev 8 requires N >= 60 frozen clean repos (got {})",
        clean_repos.len()
    );

    let mut clean_fp_repos = 0usize;
    let mut clean_fp_units = 0usize;
    let mut clean_total_units = 0usize;
    let mut prefix_bytes_samples: Vec<u64> = Vec::with_capacity(clean_repos.len());
    let mut clean_failures: Vec<String> = Vec::new();

    for dir in &clean_repos {
        let id = dir.file_name().unwrap().to_string_lossy().into_owned();
        let manifest_raw = fs::read_to_string(dir.join("manifest.json")).unwrap();
        let manifest = parse_json(&manifest_raw, JsonMode::Strict).unwrap();
        let m = manifest.as_object().unwrap();
        let runtime = m["runtime"].as_str().unwrap();
        let scope = m["scope"].as_str().unwrap();
        let project_dir = dir.join("project");
        let file_count = count_files_under(&project_dir).max(1);
        clean_total_units += file_count * 14;

        let mut args: Vec<OsString> = vec![
            OsString::from("check"),
            OsString::from("--runtime"),
            OsString::from(runtime),
            OsString::from("--scope"),
            OsString::from(scope),
            OsString::from("--project"),
            project_dir.as_os_str().to_os_string(),
            OsString::from("--format"),
            OsString::from("json"),
        ];
        if let Some(flags) = m.get("cliFlags").and_then(JsonNode::as_array) {
            for fl in flags {
                args.push(OsString::from(fl.as_str().unwrap()));
            }
        }

        let exec = run_with_args(&args);
        let root = parse_json(&exec.stdout, JsonMode::Strict)
            .unwrap_or_else(|e| panic!("[test/clean/{id}] invalid JSON: {e:?}"));
        let obj = root.as_object().unwrap();
        let findings = obj["findings"].as_array().unwrap();
        let skips = obj["skips"].as_array().unwrap();
        let prefix_b = obj["budget"].as_object().unwrap()["modeledPrefixBytes"]
            .as_u64()
            .unwrap();
        prefix_bytes_samples.push(prefix_b);

        let active_findings: Vec<&JsonNode> = findings
            .iter()
            .filter(|f| f.as_object().unwrap()["suppressed"].as_bool() != Some(true))
            .collect();

        if exec.exit_code != 0 || !active_findings.is_empty() || !skips.is_empty() {
            clean_fp_repos += 1;
            clean_fp_units += active_findings.len().max(1);
            clean_failures.push(format!(
                "{id}: exit={} active_findings={} skips={} stdout={}",
                exec.exit_code,
                active_findings.len(),
                skips.len(),
                exec.stdout
            ));
        }
    }

    let n_clean = clean_repos.len();
    let repo_fpr = (clean_fp_repos as f64) / (n_clean as f64);
    let repo_cp_upper = clopper_pearson_upper_95(clean_fp_repos, n_clean);
    let unit_fpr = (clean_fp_units as f64) / (clean_total_units.max(1) as f64);
    let unit_cp_upper = clopper_pearson_upper_95(clean_fp_units, clean_total_units.max(1));

    prefix_bytes_samples.sort();
    let pct = |p: usize| -> u64 {
        let idx = ((prefix_bytes_samples.len() - 1) * p) / 100;
        prefix_bytes_samples[idx]
    };

    eprintln!(
        "[frozen_test/clean] primary repo-level gate: N_repos={n_clean} | repo_FP={clean_fp_repos} | repo_FPR={:.4} | Clopper-Pearson_95%_upper={:.6} (gate<=0.05)",
        repo_fpr, repo_cp_upper
    );
    eprintln!(
        "[frozen_test/clean] non-independent unit indicator (files*14): N_units={clean_total_units} | unit_FP={clean_fp_units} | unit_FPR={:.6} | Clopper-Pearson_95%_upper={:.6}",
        unit_fpr, unit_cp_upper
    );
    eprintln!(
        "[frozen_test/r01_calibration] modeledPrefixBytes across {n_clean} clean repos: min={} B | p50={} B | p75={} B | p90={} B | p95={} B | max={} B",
        prefix_bytes_samples[0],
        pct(50),
        pct(75),
        pct(90),
        pct(95),
        prefix_bytes_samples[prefix_bytes_samples.len() - 1]
    );

    // 2. Labeled held-out cases (Precision & Recall + Wilson 95% CI)
    let mut labeled_repos: Vec<PathBuf> = fs::read_dir(&labeled_dir)
        .expect("tests/corpus/test/labeled must exist")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    labeled_repos.sort();
    assert_eq!(labeled_repos.len(), 15);

    let mut per_rule_tp: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_rule_fp: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_rule_fn: BTreeMap<String, usize> = BTreeMap::new();
    let mut labeled_failures: Vec<String> = Vec::new();
    let mut total_tp = 0usize;
    let mut total_fp = 0usize;
    let mut total_fn = 0usize;

    for dir in &labeled_repos {
        let id = dir.file_name().unwrap().to_string_lossy().into_owned();
        let manifest_raw = fs::read_to_string(dir.join("manifest.json")).unwrap();
        let manifest = parse_json(&manifest_raw, JsonMode::Strict).unwrap();
        let m = manifest.as_object().unwrap();

        let runtime = m["runtime"].as_str().unwrap();
        let scope = m["scope"].as_str().unwrap();
        let expected_exit = m["expectedCheckExit"].as_u64().unwrap() as i32;
        let expected_comp = m["expectedCompleteness"].as_str().unwrap();
        let mat_project = common::materialize_fixture_dir(&dir.join("project"), &id);
        let project_dir = mat_project.path().to_path_buf();

        let mut args: Vec<OsString> = vec![
            OsString::from("check"),
            OsString::from("--runtime"),
            OsString::from(runtime),
            OsString::from("--scope"),
            OsString::from(scope),
            OsString::from("--project"),
            project_dir.as_os_str().to_os_string(),
            OsString::from("--format"),
            OsString::from("json"),
        ];
        if let Some(flags) = m.get("cliFlags").and_then(JsonNode::as_array) {
            for fl in flags {
                args.push(OsString::from(fl.as_str().unwrap()));
            }
        }

        let exec = run_with_args(&args);
        let root = parse_json(&exec.stdout, JsonMode::Strict)
            .unwrap_or_else(|e| panic!("[test/labeled/{id}] invalid JSON: {e:?}"));
        let obj = root.as_object().unwrap();
        let actual_comp = obj["completeness"].as_str().unwrap();
        let findings = obj["findings"].as_array().unwrap();
        let skips = obj["skips"].as_array().unwrap();

        let mut case_ok = true;
        if exec.exit_code != expected_exit {
            case_ok = false;
            labeled_failures.push(format!(
                "{id}: exit mismatch expected={expected_exit} got={}",
                exec.exit_code
            ));
        }
        if actual_comp != expected_comp {
            case_ok = false;
            labeled_failures.push(format!(
                "{id}: completeness mismatch expected={expected_comp} got={actual_comp}"
            ));
        }

        let mut covered_indices: BTreeSet<usize> = BTreeSet::new();
        if let Some(exp_list) = m.get("expectedFindings").and_then(JsonNode::as_array) {
            for exp in exp_list {
                let eo = exp.as_object().unwrap();
                let rid = eo["ruleId"].as_str().unwrap().to_string();
                let sev = eo["severity"].as_str().unwrap();
                let min_cnt = eo["minCount"].as_u64().unwrap_or(1) as usize;
                let exp_file_opt = eo.get("file").and_then(JsonNode::as_str);

                let mut matched = 0usize;
                for (fidx, f) in findings.iter().enumerate() {
                    let fo = f.as_object().unwrap();
                    if fo["suppressed"].as_bool() == Some(true) {
                        continue;
                    }
                    if fo["ruleId"].as_str() != Some(rid.as_str())
                        || fo["severity"].as_str() != Some(sev)
                    {
                        continue;
                    }
                    let actual_file = fo["file"].as_str();
                    let file_ok = match exp_file_opt {
                        Some(ef) => actual_file == Some(ef),
                        None => expected_labeled_file_matches(&id, actual_file),
                    };
                    if !file_ok {
                        continue;
                    }
                    // Verify file exists in fixture and range location is valid 1-based span
                    if let Some(af) = actual_file {
                        if !project_dir.join(af).is_file() {
                            case_ok = false;
                            labeled_failures.push(format!(
                                "{id}: finding file '{af}' does not exist under project/"
                            ));
                            continue;
                        }
                    }
                    let Some(reg) = fo["range"].as_object() else {
                        case_ok = false;
                        labeled_failures
                            .push(format!("{id}: expected non-null range on {rid} finding"));
                        continue;
                    };
                    let sl = reg["startLine"].as_u64().unwrap_or(0);
                    let el = reg["endLine"].as_u64().unwrap_or(0);
                    let sc = reg["startCol"].as_u64().unwrap_or(0);
                    let ec = reg["endCol"].as_u64().unwrap_or(0);
                    if sl == 0 || el < sl || sc == 0 || ec < sc {
                        case_ok = false;
                        labeled_failures.push(format!(
                            "{id}: invalid range on {rid} ({sl}:{sc}..{el}:{ec})"
                        ));
                        continue;
                    }
                    covered_indices.insert(fidx);
                    matched += 1;
                }

                if matched >= min_cnt {
                    *per_rule_tp.entry(rid).or_insert(0) += 1;
                    total_tp += 1;
                } else {
                    *per_rule_fn.entry(rid.clone()).or_insert(0) += 1;
                    total_fn += 1;
                    case_ok = false;
                    labeled_failures.push(format!(
                        "{id}: missing expected finding {rid} ({sev}) min={min_cnt} got={matched}"
                    ));
                }
            }
        }

        // Count EVERY unexpected active finding (no deduplication masking) and fail case
        for (fidx, f) in findings.iter().enumerate() {
            let fo = f.as_object().unwrap();
            if fo["suppressed"].as_bool() == Some(true) || covered_indices.contains(&fidx) {
                continue;
            }
            let rid = fo["ruleId"].as_str().unwrap().to_string();
            let fsev = fo["severity"].as_str().unwrap_or("?");
            let ffile = fo["file"].as_str();
            *per_rule_fp.entry(rid.clone()).or_insert(0) += 1;
            total_fp += 1;
            case_ok = false;
            labeled_failures.push(format!(
                "{id}: unexpected finding {rid} ({fsev}) at {ffile:?}"
            ));
        }

        if let Some(exp_skips) = m.get("expectedSkips").and_then(JsonNode::as_array) {
            for es in exp_skips {
                let so = es.as_object().unwrap();
                let code = so["code"].as_str().unwrap();
                let sec = so["securityRelevant"].as_bool().unwrap();
                let matched = skips.iter().any(|s| {
                    let actual = s.as_object().unwrap();
                    actual["code"].as_str() == Some(code)
                        && actual["securityRelevant"].as_bool() == Some(sec)
                });
                if !matched {
                    case_ok = false;
                    labeled_failures.push(format!(
                        "{id}: missing expected skip {code} (securityRelevant={sec})"
                    ));
                }
            }
        }

        if let Some(canaries) = m.get("canaryStrings").and_then(JsonNode::as_array) {
            for c in canaries {
                let tok = c.as_str().unwrap();
                if exec.stdout.contains(tok) || exec.stderr.contains(tok) {
                    case_ok = false;
                    labeled_failures.push(format!("{id}: CANARY LEAKED ({tok})"));
                }
            }
        }

        if !case_ok {
            eprintln!("[frozen_test/labeled FAIL] {id}: {}", exec.stdout);
        }
    }

    let (prec, p_lo, p_hi) = wilson_ci_95(total_tp, total_tp + total_fp);
    let (rec, r_lo, r_hi) = wilson_ci_95(total_tp, total_tp + total_fn);
    eprintln!(
        "[frozen_test/labeled] cases={} | TP={total_tp} FP={total_fp} FN={total_fn} | Precision={:.4} (Wilson95=[{:.4}, {:.4}]) | Recall={:.4} (Wilson95=[{:.4}, {:.4}])",
        labeled_repos.len(),
        prec,
        p_lo,
        p_hi,
        rec,
        r_lo,
        r_hi
    );

    let mut all_rules: BTreeSet<String> = BTreeSet::new();
    all_rules.extend(per_rule_tp.keys().cloned());
    all_rules.extend(per_rule_fp.keys().cloned());
    all_rules.extend(per_rule_fn.keys().cloned());
    for r in all_rules {
        let tp = per_rule_tp.get(&r).copied().unwrap_or(0);
        let fp = per_rule_fp.get(&r).copied().unwrap_or(0);
        let fn_c = per_rule_fn.get(&r).copied().unwrap_or(0);
        let (rp, rplo, rphi) = wilson_ci_95(tp, tp + fp);
        let (rr, rrlo, rrhi) = wilson_ci_95(tp, tp + fn_c);
        eprintln!(
            "  [rule {r}] TP={tp} FP={fp} FN={fn_c} | Prec={:.3} [{:.3},{:.3}] | Rec={:.3} [{:.3},{:.3}]",
            rp, rplo, rphi, rr, rrlo, rrhi
        );
    }

    assert!(
        clean_failures.is_empty(),
        "Frozen clean corpus had {} FP repos:\n{}",
        clean_failures.len(),
        clean_failures.join("\n")
    );
    assert!(
        repo_cp_upper <= 0.05,
        "Clean-set Clopper-Pearson 95% upper bound exceeded 5%: {repo_cp_upper:.6}"
    );
    assert!(
        labeled_failures.is_empty(),
        "Frozen labeled corpus had {} failures:\n{}",
        labeled_failures.len(),
        labeled_failures.join("\n")
    );
    assert_eq!(total_fp, 0, "Expected 0 FP in labeled corpus");
    assert_eq!(total_fn, 0, "Expected 0 FN in labeled corpus");
}
