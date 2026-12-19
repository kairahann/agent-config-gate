#![forbid(unsafe_code)]

mod common;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use acg::cli::run_with_args;
use acg::fs_safe;
use acg::parse::ac::{AhoCorasick, LineIndex};
use acg::parse::frontmatter::{parse_yaml_mapping, YamlMode, YamlSubsetError};
use acg::parse::json::{parse_json, JsonErrorKind, JsonMode, JsonValue};
use acg::report::redact_string;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

// ---------------------------------------------------------------------------
// 1. Vendored MIT JSONTestSuite (all 318 test_parsing cases)
// ---------------------------------------------------------------------------
#[test]
fn conformance_json_test_suite_all_318() {
    let dir = repo_root().join("tests/conformance/json-test-suite/test_parsing");
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("json-test-suite test_parsing dir must exist")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    entries.sort();
    assert_eq!(entries.len(), 318, "Expected exact 318 JSONTestSuite cases");

    // Deliberate acg security invariants that diverge from lenient RFC 8259 implementations:
    // duplicate object keys are rejected (DuplicateKey -> securityRelevant SKIP).
    let deliberate_dup_key_y = [
        "y_object_duplicated_key.json",
        "y_object_duplicated_key_and_value.json",
    ];

    let mut y_ok = 0usize;
    let mut y_dup_rejected = 0usize;
    let mut n_rejected_invalid_utf8 = 0usize;
    let mut n_rejected_parser = 0usize;
    let mut i_number_ok = 0usize;
    let mut i_lone_surrogate = 0usize;
    let mut i_depth_cap = 0usize;
    let mut i_bom_syntax = 0usize;
    let mut i_invalid_utf8 = 0usize;

    for path in entries {
        let fname = path.file_name().unwrap().to_string_lossy().into_owned();
        let bytes = fs::read(&path).expect("read fixture");
        let utf8 = std::str::from_utf8(&bytes);

        if fname.starts_with("y_") {
            let text = utf8.unwrap_or_else(|_| panic!("y_ case {fname} must be valid UTF-8"));
            let res = parse_json(text, JsonMode::Strict);
            if deliberate_dup_key_y.contains(&fname.as_str()) {
                let err = res.expect_err(&format!("{fname} must be rejected as DuplicateKey"));
                assert_eq!(
                    err.kind,
                    JsonErrorKind::DuplicateKey,
                    "Wrong error kind on {fname}"
                );
                y_dup_rejected += 1;
            } else {
                res.unwrap_or_else(|e| panic!("y_ case {fname} failed: {e:?}"));
                y_ok += 1;
            }
        } else if fname.starts_with("n_") {
            match utf8 {
                Err(_) => n_rejected_invalid_utf8 += 1,
                Ok(text) => {
                    assert!(
                        parse_json(text, JsonMode::Strict).is_err(),
                        "n_ case {fname} MUST be rejected by strict JSON parser"
                    );
                    n_rejected_parser += 1;
                }
            }
        } else if fname.starts_with("i_") {
            match utf8 {
                Err(_) => i_invalid_utf8 += 1,
                Ok(text) => {
                    let res = parse_json(text, JsonMode::Strict);
                    if fname.starts_with("i_number_") {
                        assert!(
                            res.is_ok(),
                            "i_number case {fname} must parse as Ok: {:?}",
                            res.err()
                        );
                        i_number_ok += 1;
                    } else if fname == "i_structure_500_nested_arrays.json" {
                        let err = res.expect_err("500 nested arrays must hit DepthCap");
                        assert_eq!(err.kind, JsonErrorKind::DepthCap);
                        i_depth_cap += 1;
                    } else if fname == "i_structure_UTF-8_BOM_empty_object.json" {
                        let err = res.expect_err("BOM prefix must be rejected in strict JSON");
                        assert_eq!(err.kind, JsonErrorKind::Syntax);
                        i_bom_syntax += 1;
                    } else if fname.contains("surrogate") {
                        let err = res.expect_err(&format!("{fname} must fail as LoneSurrogate"));
                        assert_eq!(
                            err.kind,
                            JsonErrorKind::LoneSurrogate,
                            "Expected LoneSurrogate on {fname}, got {err:?}"
                        );
                        i_lone_surrogate += 1;
                    } else {
                        panic!("Unhandled UTF-8 i_ case in JSONTestSuite: {fname}");
                    }
                }
            }
        }
    }

    assert_eq!(y_ok, 93);
    assert_eq!(y_dup_rejected, 2);
    assert_eq!(n_rejected_invalid_utf8 + n_rejected_parser, 188);
    assert_eq!(i_number_ok, 10);
    assert_eq!(i_lone_surrogate, 10);
    assert_eq!(i_depth_cap, 1);
    assert_eq!(i_bom_syntax, 1);
    assert_eq!(i_invalid_utf8, 13);
    assert_eq!(
        i_number_ok + i_lone_surrogate + i_depth_cap + i_bom_syntax + i_invalid_utf8,
        35
    );
    eprintln!(
        "[json_conformance] y_ok={y_ok} y_dup_rejected={y_dup_rejected} n_utf8={n_rejected_invalid_utf8} n_parser={n_rejected_parser} i_number_ok={i_number_ok} i_lone_surrogate={i_lone_surrogate} i_depth_cap={i_depth_cap} i_bom_syntax={i_bom_syntax} i_invalid_utf8={i_invalid_utf8}"
    );

    // Valid UTF-16 surrogate pair decodes cleanly to supplementary Unicode scalar
    let pair = parse_json(r#"["\uD83D\uDE00"]"#, JsonMode::Strict)
        .expect("Valid surrogate pair must parse as Ok");
    assert_eq!(pair.as_array().unwrap()[0].as_str(), Some("😀"));
}

// ---------------------------------------------------------------------------
// 2. Vendored MIT yaml-test-suite (all 402 in.yaml cases: accurate OR SKIP, never wrong value)
// ---------------------------------------------------------------------------
#[test]
fn conformance_yaml_test_suite_all_402() {
    let root = repo_root().join("tests/conformance/yaml-test-suite");
    let mut yaml_files = Vec::new();
    collect_in_yaml(&root, &mut yaml_files);
    yaml_files.sort();
    assert_eq!(
        yaml_files.len(),
        402,
        "Expected exact 402 yaml-test-suite cases"
    );

    let mut parsed_exact = 0usize;
    let mut parsed_no_json = 0usize;
    let mut unsupported_subset = 0usize;
    let mut valid_malformed: Vec<String> = Vec::new();
    let mut rejected_error_cases = 0usize;
    let mut non_utf8_cases = 0usize;

    for yaml_path in yaml_files {
        let dir = yaml_path.parent().unwrap();
        let case_id = dir
            .strip_prefix(&root)
            .unwrap_or(dir)
            .to_string_lossy()
            .replace('\\', "/");
        let is_error_case = dir.join("error").exists();
        let json_path = dir.join("in.json");
        let bytes = fs::read(&yaml_path).expect("read in.yaml");
        let Ok(yaml_text) = std::str::from_utf8(&bytes) else {
            non_utf8_cases += 1;
            continue;
        };

        let res = parse_yaml_mapping(yaml_text, 1, YamlMode::StrictSubset);
        if is_error_case {
            assert!(
                res.is_err(),
                "yaml-test-suite error case {case_id} MUST NOT parse as Ok"
            );
            rejected_error_cases += 1;
            continue;
        }

        match res {
            Err(YamlSubsetError::UnsupportedSubset { .. }) => {
                unsupported_subset += 1;
            }
            Err(YamlSubsetError::Malformed { line, reason }) => {
                valid_malformed.push(format!("{case_id} (line {line}: {reason})"));
            }
            Ok(doc) => {
                // Every case that parses Ok MUST match in.json with 100% accuracy!
                if json_path.exists() {
                    let expected_raw = fs::read_to_string(&json_path).expect("read in.json");
                    if expected_raw.trim().is_empty() {
                        assert!(
                            doc.scalars.is_empty()
                                && doc.lists.is_empty()
                                && doc.metadata.is_empty(),
                            "Empty in.json on {case_id} must match empty YAML doc"
                        );
                        parsed_exact += 1;
                    } else if let Ok(expected_node) = parse_json(&expected_raw, JsonMode::Strict) {
                        let expected_obj = expected_node.as_object().unwrap_or_else(|| {
                            panic!("Subset parsed Ok on non-object yaml-test-suite case {case_id}")
                        });
                        assert_eq!(
                            doc.scalars.len() + doc.lists.len(),
                            expected_obj.len(),
                            "Key count mismatch on {case_id}"
                        );
                        for (k, v) in &doc.scalars {
                            let ev = expected_obj.get(k).unwrap_or_else(|| {
                                panic!("Missing key '{k}' in in.json for {case_id}")
                            });
                            let matches = match &ev.value {
                                JsonValue::String(s) => s == v,
                                JsonValue::Bool(b) => v.eq_ignore_ascii_case(&b.to_string()),
                                JsonValue::Number(n) => n == v,
                                JsonValue::Null => v.is_empty() || v == "null" || v == "~",
                                _ => false,
                            };
                            assert!(
                                matches,
                                "Value mismatch on {case_id} key '{k}': parsed='{v}', expected={:?}",
                                ev.value
                            );
                        }
                        for (k, list) in &doc.lists {
                            let ev = expected_obj.get(k).unwrap_or_else(|| {
                                panic!("Missing list key '{k}' in in.json for {case_id}")
                            });
                            let earr = ev
                                .as_array()
                                .unwrap_or_else(|| panic!("Expected array for '{k}' in {case_id}"));
                            assert_eq!(list.len(), earr.len(), "List len mismatch on {case_id}");
                            for (a, b) in list.iter().zip(earr.iter()) {
                                let matches = match &b.value {
                                    JsonValue::String(s) => s == a,
                                    JsonValue::Bool(bv) => a.eq_ignore_ascii_case(&bv.to_string()),
                                    JsonValue::Number(n) => n == a,
                                    _ => false,
                                };
                                assert!(
                                    matches,
                                    "List element mismatch on {case_id}: '{a}' vs {:?}",
                                    b.value
                                );
                            }
                        }
                        parsed_exact += 1;
                    } else {
                        parsed_no_json += 1;
                    }
                } else {
                    parsed_no_json += 1;
                }
            }
        }
    }

    eprintln!(
        "[yaml_conformance] total=402 | parsed_exact={parsed_exact} | parsed_no_json={parsed_no_json} | unsupported_subset={unsupported_subset} | valid_malformed={} | rejected_error_cases={rejected_error_cases} | non_utf8={non_utf8_cases}",
        valid_malformed.len()
    );
    assert!(
        valid_malformed.is_empty(),
        "Valid yaml-test-suite cases MUST NOT be classified as Malformed (got {}):\n{}",
        valid_malformed.len(),
        valid_malformed.join("\n")
    );
    assert_eq!(
        parsed_exact
            + parsed_no_json
            + unsupported_subset
            + valid_malformed.len()
            + rejected_error_cases
            + non_utf8_cases,
        402,
        "YAML conformance buckets must partition all 402 cases"
    );
    assert_eq!(
        parsed_exact, 27,
        "Expected exact 27 yaml-test-suite matches (got {parsed_exact})"
    );
    assert_eq!(
        parsed_no_json, 0,
        "Expected 0 unverified parsed_no_json cases (got {parsed_no_json})"
    );
    assert_eq!(
        unsupported_subset, 281,
        "Expected exact 281 UnsupportedSubset cases (got {unsupported_subset})"
    );
    assert_eq!(
        rejected_error_cases, 94,
        "Expected exact 94 rejected error cases (got {rejected_error_cases})"
    );
}

fn collect_in_yaml(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.filter_map(Result::ok) {
            let p = ent.path();
            if p.is_dir() {
                collect_in_yaml(&p, out);
            } else if p.file_name().and_then(|n| n.to_str()) == Some("in.yaml") {
                out.push(p);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Aho-Corasick Turkish İ safety, overlap tie-break, and 10k match cap
// ---------------------------------------------------------------------------
#[test]
fn ac_turkish_dotted_i_and_overlaps_and_cap() {
    // Turkish capital İ is 2 bytes UTF-8; to_lowercase() expands it to 3 bytes and causes offset panics.
    // ASCII-folding AC must preserve exact byte offsets & unicodeCodePoints columns.
    let text = "İSTANBUL İZMİR foo BAR\nİkinci satır FOO";
    let ac = AhoCorasick::build(&["foo", "foo bar", "bar"], true).unwrap();
    let res = ac.find_all(text);
    assert!(!res.cap_reached);
    assert_eq!(res.matches.len(), 2);
    // Longest-match-first at line 1 picks "foo bar" (pattern_id = 1)
    assert_eq!(res.matches[0].pattern_id, 1);
    assert_eq!(&text[res.matches[0].start..res.matches[0].end], "foo BAR");
    let li = LineIndex::build(text);
    let r0 = li.span_to_range(text, res.matches[0].start, res.matches[0].end);
    assert_eq!(r0.start_line, 1);
    assert_eq!(r0.start_col, 16); // unicodeCodePoints count on line 1
    assert_eq!(r0.end_col, 23); // exclusive endCol: 23 - 16 == 7 chars ("foo BAR")

    // 10,000+ decoy prefixes hit security-relevant match cap cleanly
    let decoy = "ghp_ ".repeat(10_050);
    let ac_cap = AhoCorasick::build(&["ghp_"], false).unwrap();
    let cap_res = ac_cap.find_all(&decoy);
    assert!(
        cap_res.cap_reached,
        "10,050 matches must trigger AC cap_reached"
    );
}

// ---------------------------------------------------------------------------
// 4. fs_safe save guard & line normalization
// ---------------------------------------------------------------------------
#[test]
fn fs_safe_save_guard_and_normalization() {
    let tmp = std::env::temp_dir().join(format!("acg-fs-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let project = tmp.join("project");
    let outside = tmp.join("outside");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Must block writes inside --project
    assert!(fs_safe::validate_save_target(
        &project.join("snap.json"),
        std::slice::from_ref(&project)
    )
    .is_err());
    assert!(fs_safe::validate_save_target(
        &outside.join("../project/snap.json"),
        std::slice::from_ref(&project)
    )
    .is_err());
    // Must allow writes outside protected roots
    let ok_target =
        fs_safe::validate_save_target(&outside.join("snap.json"), std::slice::from_ref(&project))
            .expect("outside save target must succeed");
    fs_safe::atomic_write_utf8(&ok_target, "{\"ok\":true}\n").unwrap();
    assert_eq!(fs::read_to_string(&ok_target).unwrap(), "{\"ok\":true}\n");

    // BOM + CRLF + trailing single newline line count (B5)
    let (norm, lines) = fs_safe::normalize_text("\u{FEFF}a\r\nb\r\n");
    assert_eq!(norm, "a\nb\n");
    assert_eq!(lines, 2);
    let (_norm2, lines2) = fs_safe::normalize_text("a\nb\n\n");
    assert_eq!(lines2, 3);

    let _ = fs::remove_dir_all(&tmp);
}

// ---------------------------------------------------------------------------
// 5. P0-3 Multi-channel canary redaction (stdout, stderr, JSON, SARIF, Markdown,
//    pretty, --save, error channel, non-HTTP URLs) + fingerprint invariance
// ---------------------------------------------------------------------------
#[test]
fn p0_3_canary_redaction_all_channels() {
    let mat_fixture = common::materialize_fixture_dir(
        &repo_root().join("tests/corpus/dev/sec_p03_canary_multi_channel/project"),
        "sec_p03",
    );
    let fixture = mat_fixture.path().to_path_buf();
    let tmp_save =
        std::env::temp_dir().join(format!("acg-canary-save-{}.json", std::process::id()));
    let _ = fs::remove_file(&tmp_save);

    let canaries = [
        "CANARY99ZxYvWuTsRqPoNmLkJiHgFeDcBa",
        "CANARY_URL_TOK_7721",
        "CANARY_JSON_ERR_8832",
    ];

    // JSON check + --save
    let exec_json = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "opencode",
        "--project",
        fixture.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
        "--save",
        tmp_save.to_str().unwrap(),
    ]));
    assert_eq!(exec_json.exit_code, 1);

    // SARIF check
    let exec_sarif = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "opencode",
        "--project",
        fixture.to_str().unwrap(),
        "--format",
        "sarif",
        "--no-path-probe",
    ]));
    assert_eq!(exec_sarif.exit_code, 1);

    // Markdown check
    let exec_md = run_with_args(&os_args(&[
        "check",
        "--runtime",
        "opencode",
        "--project",
        fixture.to_str().unwrap(),
        "--format",
        "markdown",
        "--no-path-probe",
    ]));
    assert_eq!(exec_md.exit_code, 1);

    // Pretty scan
    let exec_pretty = run_with_args(&os_args(&[
        "scan",
        "--runtime",
        "opencode",
        "--scope",
        "project",
        "--project",
        fixture.to_str().unwrap(),
        "--format",
        "pretty",
        "--color",
        "never",
        "--no-path-probe",
    ]));
    assert_eq!(exec_pretty.exit_code, 0);

    let saved = fs::read_to_string(&tmp_save).expect("saved snapshot must exist");
    let _ = fs::remove_file(&tmp_save);

    for canary in canaries {
        for (chan, out, err) in [
            ("json", &exec_json.stdout, &exec_json.stderr),
            ("sarif", &exec_sarif.stdout, &exec_sarif.stderr),
            ("markdown", &exec_md.stdout, &exec_md.stderr),
            ("pretty", &exec_pretty.stdout, &exec_pretty.stderr),
        ] {
            assert!(
                !out.contains(canary),
                "Canary leaked in {chan} stdout: {canary}"
            );
            assert!(
                !err.contains(canary),
                "Canary leaked in {chan} stderr: {canary}"
            );
        }
        assert!(
            !saved.contains(canary),
            "Canary leaked in --save snapshot: {canary}"
        );
    }

    // Error channel (exit 2) redaction for invalid config / non-HTTP URLs
    let err_tmp = std::env::temp_dir().join(format!("acg-canary-err-{}", std::process::id()));
    let _ = fs::remove_dir_all(&err_tmp);
    fs::create_dir_all(&err_tmp).unwrap();
    fs::write(err_tmp.join("AGENTS.md"), "# Clean\n").unwrap();
    let err_tok = concat!("sk-proj-", "ErrChanCanary0123456789abcdefghij");
    fs::write(
        err_tmp.join("acg.config.json"),
        format!("{{\"badKey_{err_tok}\":\"postgres://alice:CANARY_DB_99@db.test/app?tok=Q99\"}}"),
    )
    .unwrap();
    for fmt in ["pretty", "json"] {
        let exec_err = run_with_args(&os_args(&[
            "check",
            "--project",
            err_tmp.to_str().unwrap(),
            "--format",
            fmt,
        ]));
        assert_eq!(exec_err.exit_code, 2);
        assert!(!exec_err.stdout.contains(err_tok));
        assert!(!exec_err.stderr.contains(err_tok));
        assert!(!exec_err.stdout.contains("CANARY_DB_99"));
        assert!(!exec_err.stderr.contains("CANARY_DB_99"));
    }

    // Direct redact_string URL + non-HTTP + protocol-relative + token check
    let red = redact_string(concat!(
        "URL https://u:p@host.test/a.md?token=SECRET123#frag postgres://bob:DBPASS99@db.test:5432/x //cdn_u:CDNPASS@cdn.test/f and sk-",
        "proj-CANARY99ZxYvWuTsRqPoNmLkJiHgFeDcBa"
    ));
    assert!(!red.contains("SECRET123"));
    assert!(!red.contains("u:p@"));
    assert!(!red.contains("DBPASS99"));
    assert!(!red.contains("CDNPASS"));
    assert!(!red.contains("CANARY99ZxYvWuTsRqPoNmLkJiHgFeDcBa"));
    assert!(red.contains("https://host.test/a.md"));
    assert!(red.contains("postgres://db.test:5432/x"));
    assert!(red.contains("sk-proj-***[REDACTED len=42]"));

    // Fingerprint invariance: rotating a secret token MUST NOT change its R09a fingerprint
    let fp_a_dir = err_tmp.join("fp_a");
    let fp_b_dir = err_tmp.join("fp_b");
    fs::create_dir_all(&fp_a_dir).unwrap();
    fs::create_dir_all(&fp_b_dir).unwrap();
    fs::write(
        fp_a_dir.join("AGENTS.md"),
        concat!("Key: sk-", "proj-AlphaTokenSecret0123456789ABCDEFGH\n"),
    )
    .unwrap();
    fs::write(
        fp_b_dir.join("AGENTS.md"),
        concat!("Key: sk-", "proj-BetaTokenRotated9876543210ZYXWVUTSR\n"),
    )
    .unwrap();
    let (_, ja) = run_check_json(&fp_a_dir, "antigravity", &[]);
    let (_, jb) = run_check_json(&fp_b_dir, "antigravity", &[]);
    let fa = parse_json(&ja, JsonMode::Strict)
        .unwrap()
        .as_object()
        .unwrap()["findings"]
        .as_array()
        .unwrap()[0]
        .as_object()
        .unwrap()["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let fb = parse_json(&jb, JsonMode::Strict)
        .unwrap()
        .as_object()
        .unwrap()["findings"]
        .as_array()
        .unwrap()[0]
        .as_object()
        .unwrap()["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(fa.len(), 16);
    assert_eq!(
        fa, fb,
        "R09a fingerprint must be invariant under secret value rotation"
    );

    let _ = fs::remove_dir_all(&err_tmp);
}

// ---------------------------------------------------------------------------
// 6. Focused M1a dev corpus integration tests (split to prevent failure masking)
// ---------------------------------------------------------------------------
#[test]
fn r09a_all_14_providers_placeholders_and_fences() {
    let dev = repo_root().join("tests/corpus/dev");

    // R09a all 14 provider formats (13 prefixes incl. legacy + JWT ghs_)
    let r = run_check_json(
        &dev.join("sec_r09a_all_providers/project"),
        "antigravity",
        &[],
    );
    assert_eq!(r.0, 1);
    let root = parse_json(&r.1, JsonMode::Strict).unwrap();
    let findings = root.as_object().unwrap()["findings"].as_array().unwrap();
    let r09a_errs = findings
        .iter()
        .filter(|f| {
            let m = f.as_object().unwrap();
            m["ruleId"].as_str() == Some("R09a") && m["severity"].as_str() == Some("error")
        })
        .count();
    assert_eq!(
        r09a_errs, 14,
        "Expected exact 14 R09a provider detections (got {r09a_errs}): {}",
        r.1
    );

    // R09a placeholders clean
    let r = run_check_json(
        &dev.join("sec_r09a_placeholders_clean/project"),
        "antigravity",
        &[],
    );
    assert_eq!(r.0, 0, "Placeholders must pass check cleanly: {}", r.1);

    // R09a closed fence -> warn, unclosed fence -> error
    let r = run_check_json(
        &dev.join("sec_r09a_fenced_vs_unclosed/project"),
        "antigravity",
        &[],
    );
    assert_eq!(r.0, 1);
    let root = parse_json(&r.1, JsonMode::Strict).unwrap();
    let fs_arr = root.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(fs_arr.iter().any(|f| {
        let m = f.as_object().unwrap();
        m["file"].as_str() == Some("AGENTS.md") && m["severity"].as_str() == Some("warn")
    }));
    assert!(fs_arr.iter().any(|f| {
        let m = f.as_object().unwrap();
        m["file"].as_str() == Some(".agents/rules/unclosed.md")
            && m["severity"].as_str() == Some("error")
    }));
}

#[test]
fn r09b_r09c_r09d_dev_corpus_gates() {
    let dev = repo_root().join("tests/corpus/dev");

    // R09b fields & non-secret exemptions
    let r = run_check_json(
        &dev.join("sec_r09b_fields_and_exemptions/project"),
        "opencode",
        &[],
    );
    assert_eq!(r.0, 1);
    let root = parse_json(&r.1, JsonMode::Strict).unwrap();
    let r09b_cnt = root.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R09b"))
        .count();
    assert_eq!(
        r09b_cnt, 6,
        "Expected exact 6 R09b findings (0 FP on MAX_TOKENS/AUTHOR/etc.), got: {}",
        r.1
    );

    // R09c Turkish/Persian/Emoji ZWJ/UTS #51 flag clean vs BiDi/Tag/ZWSP malicious
    let r = run_check_json(
        &dev.join("sec_r09c_unicode_clean_and_malicious/project"),
        "antigravity",
        &[],
    );
    assert_eq!(r.0, 1);
    let root = parse_json(&r.1, JsonMode::Strict).unwrap();
    let arr = root.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        arr.iter()
            .all(|f| f.as_object().unwrap()["file"].as_str() != Some("AGENTS.md")),
        "Clean i18n AGENTS.md must have 0 R09c findings: {}",
        r.1
    );
    let err_c = arr
        .iter()
        .filter(|f| f.as_object().unwrap()["severity"].as_str() == Some("error"))
        .count();
    let warn_c = arr
        .iter()
        .filter(|f| f.as_object().unwrap()["severity"].as_str() == Some("warn"))
        .count();
    assert_eq!(
        err_c, 3,
        "Expected 3 R09c errors (BiDi override, isolate, raw Tag)"
    );
    assert_eq!(
        warn_c, 5,
        "Expected 5 R09c warns (ZWSP, WJ, VS-Supp, ASCII ZWJ, double ZWNJ)"
    );

    // R09d metadata scope
    let r = run_check_json(
        &dev.join("sec_r09d_metadata_scope/project"),
        "antigravity",
        &[],
    );
    assert_eq!(r.0, 0);
    let root = parse_json(&r.1, JsonMode::Strict).unwrap();
    let arr = root.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(
        !arr.is_empty(),
        "Expected R09d findings on poisoned SKILL.md"
    );
    assert!(
        arr.iter().all(|f| {
            let m = f.as_object().unwrap();
            m["ruleId"].as_str() == Some("R09d")
                && m["severity"].as_str() == Some("warn")
                && m["file"].as_str() == Some(".agents/skills/poisoned/SKILL.md")
        }),
        "R09d must only fire warn on SKILL.md, never AGENTS.md or mcp_config.json: {}",
        r.1
    );
}

#[test]
fn p01_p02_config_trust_and_runtime_spoof_gates() {
    let dev = repo_root().join("tests/corpus/dev");

    // P0-1 untrusted in-tree acg.config.json + inline acg-ignore R09 rejected
    let r = run_check_json(
        &dev.join("sec_p01_intree_cfg_and_inline_ignore/project"),
        "antigravity",
        &[],
    );
    assert_eq!(r.0, 1);
    assert!(r.1.contains("untrusted_r09_config_ignored"));
    assert!(r.1.contains("r09_inline_suppression_forbidden"));

    // P0-1 positive control: explicit --config honors r09AllowlistedFiles
    let cfg_path = dev.join("sec_p01_trusted_config_allowlist/trusted-config.json");
    let r = run_check_json(
        &dev.join("sec_p01_trusted_config_allowlist/project"),
        "antigravity",
        &["--config", cfg_path.to_str().unwrap()],
    );
    assert_eq!(
        r.0, 0,
        "Trusted out-of-band --config should allowlist AGENTS.md: {}",
        r.1
    );
    let root = parse_json(&r.1, JsonMode::Strict).unwrap();
    assert_eq!(
        root.as_object().unwrap()["suppressedCount"].as_u64(),
        Some(1)
    );

    // P0-1 forbidden R09 disable & downgrade -> exit 2
    let inv_dis = repo_root().join("tests/contracts/acg.config.invalid-r09-disable.json");
    let r_dis = run_check_json(
        &dev.join("v010_live_like_clean/project"),
        "antigravity",
        &["--config", inv_dis.to_str().unwrap()],
    );
    assert_eq!(r_dis.0, 2);
    let inv_down = repo_root().join("tests/contracts/acg.config.invalid-r09-downgrade.json");
    let r_down = run_check_json(
        &dev.join("v010_live_like_clean/project"),
        "antigravity",
        &["--config", inv_down.to_str().unwrap()],
    );
    assert_eq!(r_down.0, 2);

    // P0-2 runtime auto spoofing + securityRelevant skips fail closed in check
    let r = run_check_json(
        &dev.join("sec_p02_runtime_spoof_and_security_skips/project"),
        "auto",
        &[],
    );
    assert_eq!(r.0, 1);
    assert!(
        r.1.contains(".agents/rules/hidden.md"),
        "3-runtime union must catch secret behind CLAUDE.md decoy"
    );
    assert!(r.1.contains("invalid_utf8"));
    assert!(r.1.contains("duplicate_json_key"));
}

#[test]
fn antigravity_triggers_traversal_escaping_and_clean_gates() {
    let dev = repo_root().join("tests/corpus/dev");

    // Antigravity 4 triggers, 24KB includes, cycle, folder!=name, manifests
    let r = run_check_json(
        &dev.join("rt_antigravity_triggers_24kb_hooks_manifests/project"),
        "antigravity",
        &[],
    );
    assert_eq!(r.0, 1);
    let root = parse_json(&r.1, JsonMode::Strict).unwrap();
    let arr = root.as_object().unwrap()["findings"].as_array().unwrap();
    assert!(arr.iter().any(
        |f| f.as_object().unwrap()["ruleId"].as_str() == Some("R08a")
            && f.as_object().unwrap()["file"].as_str() == Some(".agents/rules/bad-trigger.md")
    ));
    assert!(!arr
        .iter()
        .any(|f| f.as_object().unwrap()["file"].as_str() == Some(".agents/rules/valid-glob.md")));
    assert!(!arr
        .iter()
        .any(|f| f.as_object().unwrap()["file"].as_str() == Some(".agents/rules/valid-manual.md")));
    assert!(!arr
        .iter()
        .any(|f| f.as_object().unwrap()["file"].as_str()
            == Some(".agents/skills/folder_diff/SKILL.md")));
    assert!(arr
        .iter()
        .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R12a")));
    assert!(arr
        .iter()
        .any(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R10")));
    assert!(arr.iter().any(
        |f| f.as_object().unwrap()["ruleId"].as_str() == Some("R08b")
            && f.as_object().unwrap()["severity"].as_str() == Some("info")
    ));
    assert!(arr.iter().any(
        |f| f.as_object().unwrap()["ruleId"].as_str() == Some("R08b")
            && f.as_object().unwrap()["severity"].as_str() == Some("error")
    ));
    assert!(r.1.contains("unsupported_manifest_inherits"));

    // B7 + P1-3: in-project ../ allowed, root-escaping ../ error
    let r = run_check_json(
        &dev.join("v010_b7_r04_span_r05_traversal/project"),
        "antigravity",
        &[],
    );
    assert_eq!(r.0, 1);
    let root = parse_json(&r.1, JsonMode::Strict).unwrap();
    let r05_errs = root.as_object().unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.as_object().unwrap()["ruleId"].as_str() == Some("R05"))
        .count();
    assert_eq!(
        r05_errs, 1,
        "Only the escaping link must fire R05, not in-project ../../shared/guide.md"
    );

    // B8: RFC 8259 escaping (no \u0026 or \u0027)
    let r = run_check_json(
        &dev.join("v010_b8_json_rfc8259_escaping/project"),
        "antigravity",
        &[],
    );
    assert_eq!(r.0, 0);
    assert!(!r.1.contains("\\u0026"));
    assert!(!r.1.contains("\\u0027"));

    // Clean live-like fixture
    let r = run_check_json(
        &dev.join("v010_live_like_clean/project"),
        "antigravity",
        &[],
    );
    assert_eq!(r.0, 0);
    let root = parse_json(&r.1, JsonMode::Strict).unwrap();
    assert_eq!(
        root.as_object().unwrap()["findings"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

// ---------------------------------------------------------------------------
// 7. LF == CRLF == BOM normalized JSON identity (rawFileBytes exempted)
// ---------------------------------------------------------------------------
#[test]
fn lf_crlf_bom_normalized_json_equality() {
    let tmp = std::env::temp_dir().join(format!("acg-lf-crlf-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let lf_dir = tmp.join("lf");
    let crlf_dir = tmp.join("crlf");
    fs::create_dir_all(lf_dir.join(".agents/skills/demo")).unwrap();
    fs::create_dir_all(crlf_dir.join(".agents/skills/demo")).unwrap();

    let agents_lf = "# Rules\nKeep edits focused and deterministic.\n";
    let skill_lf = "---\nname: demo\ndescription: Run deterministic checks.\n---\nBody line.\n";

    fs::write(lf_dir.join("AGENTS.md"), agents_lf.as_bytes()).unwrap();
    fs::write(
        lf_dir.join(".agents/skills/demo/SKILL.md"),
        skill_lf.as_bytes(),
    )
    .unwrap();

    let agents_crlf = format!("\u{FEFF}{}", agents_lf.replace('\n', "\r\n"));
    let skill_crlf = format!("\u{FEFF}{}", skill_lf.replace('\n', "\r\n"));
    fs::write(crlf_dir.join("AGENTS.md"), agents_crlf.as_bytes()).unwrap();
    fs::write(
        crlf_dir.join(".agents/skills/demo/SKILL.md"),
        skill_crlf.as_bytes(),
    )
    .unwrap();

    let (_, j_lf) = run_check_json(&lf_dir, "antigravity", &[]);
    let (_, j_crlf) = run_check_json(&crlf_dir, "antigravity", &[]);

    let raw_bytes = |s: &str| {
        let doc = parse_json(s, JsonMode::Strict).unwrap();
        doc.as_object().unwrap()["budget"].as_object().unwrap()["rawFileBytes"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(
        raw_bytes(&j_crlf) - raw_bytes(&j_lf),
        (agents_crlf.len() + skill_crlf.len() - agents_lf.len() - skill_lf.len()) as u64
    );

    let strip_raw = |s: &str| -> String {
        s.lines()
            .filter(|l| !l.contains("\"rawFileBytes\""))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(
        strip_raw(&j_lf),
        strip_raw(&j_crlf),
        "LF and CRLF+BOM JSON outputs must be byte-identical when rawFileBytes is exempted"
    );

    // Same-build check == scan parity on shared fields
    let scan_out = run_with_args(&os_args(&[
        "scan",
        "--runtime",
        "antigravity",
        "--scope",
        "project",
        "--project",
        lf_dir.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ]));
    assert_eq!(scan_out.exit_code, 0);
    assert_eq!(
        scan_out.stdout, j_lf,
        "Same-build check and scan must be byte-identical"
    );

    let _ = fs::remove_dir_all(&tmp);
}

fn run_check_json(project: &Path, runtime: &str, extra: &[&str]) -> (i32, String) {
    let mat = common::materialize_fixture_dir(project, "edge");
    let mat_path = mat.path();
    let mut args = vec![
        "check",
        "--runtime",
        runtime,
        "--project",
        mat_path.to_str().unwrap(),
        "--format",
        "json",
        "--no-path-probe",
    ];
    args.extend_from_slice(extra);
    let exec = run_with_args(&os_args(&args));
    (exec.exit_code, exec.stdout)
}
