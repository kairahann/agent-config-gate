#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::time::Instant;

use acg::cli::run_with_args;
use acg::parse::ac::AhoCorasick;
use acg::parse::frontmatter::parse_frontmatter;
use acg::parse::glob::{GlobMode, GlobPattern};
use acg::parse::json::{parse_json, JsonMode};
use acg::parse::markdown::scan_markdown;
use acg::report::redact_string;

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn gen_string(&mut self, alphabet: &[&str], max_tokens: usize) -> String {
        let len = self.gen_range(max_tokens.saturating_add(1));
        let mut out = String::with_capacity(len * 3);
        for _ in 0..len {
            let tok = alphabet[self.gen_range(alphabet.len())];
            out.push_str(tok);
        }
        out
    }
}

fn active_seed() -> u64 {
    if let Ok(val) = std::env::var("ACG_PROP_SEED") {
        if let Ok(parsed) = val.parse::<u64>() {
            return parsed;
        }
        if let Some(hex) = val.strip_prefix("0x") {
            if let Ok(parsed) = u64::from_str_radix(hex, 16) {
                return parsed;
            }
        }
    }
    0xAC05_EED2_0261_2130
}

#[test]
fn prop_json_and_jsonc_never_panic_on_fuzzed_inputs() {
    let seed = active_seed();
    let mut rng = SplitMix64::new(seed ^ 0x1111_2222_3333_4444);
    let alphabet = [
        "{", "}", "[", "]", ":", ",", "\"", "\\", "\\n", "\\uD800", "\\uDC00", "\\u0041", "true",
        "false", "null", "0", "-1.5e+2", "1e9999", " ", "\n", "\t", "//cmt\n", "/*c*/", "key", "İ",
        "🔥", "\u{202E}", "/", "*",
    ];

    for _ in 0..600 {
        let s = rng.gen_string(&alphabet, 64);
        let _ = parse_json(&s, JsonMode::Strict);
        let _ = parse_json(&s, JsonMode::Jsonc);
    }

    // Deep nesting guard must reject without stack overflow
    let deep_arr = format!("{}{}", "[".repeat(512), "]".repeat(512));
    assert!(parse_json(&deep_arr, JsonMode::Strict).is_err());
    let deep_obj = format!(
        "{}{}",
        "{\"a\":".repeat(512),
        "1".to_string() + &"}".repeat(512)
    );
    assert!(parse_json(&deep_obj, JsonMode::Strict).is_err());
}

#[test]
fn prop_frontmatter_and_markdown_never_panic_on_fuzzed_inputs() {
    let seed = active_seed();
    let mut rng = SplitMix64::new(seed ^ 0x5555_6666_7777_8888);
    let alphabet = [
        "---",
        "\n",
        "\r\n",
        "  ",
        "\t",
        "name: ",
        "description: ",
        "paths: ",
        "metadata:\n",
        "  opencode/autoinvoke: false",
        "|",
        "|+",
        "|-",
        ">",
        ">-",
        "\"quoted\"",
        "'single'",
        "# comment",
        "[a, b]",
        "[é]",
        "[\"café\", 😀]",
        "{x: 1}",
        "&anc",
        "*anc",
        "!tag",
        "```",
        "~~~",
        "`code`",
        "<!-- acg-ignore R02 -->",
        "<!-- acg-ignore-start R09 -->",
        "<!-- acg-ignore-end -->",
        "@[lbl](rules/a.md)",
        "@./sub.md",
        "@éééé",
        "@😀😀",
        "@http:/xé",
        "/skill-name",
        "https://u:p@ex.com/a?k=v#h",
        "- bullet item",
        "1. numbered",
        "İ",
        "ğ",
        "\u{1F3F4}\u{E0067}\u{E007F}",
        "\u{200D}",
    ];

    let canary = concat!("ghp_", "PropRedactionCanary0123456789abcdefghi");
    for _ in 0..600 {
        let s = rng.gen_string(&alphabet, 60);
        let _ = parse_frontmatter(&s);
        let fm_end = rng.gen_range(5);
        let _ = scan_markdown(&s, fm_end);
        let _ = redact_string(&s);
        let with_canary = format!("{s} {canary}");
        let redacted = redact_string(&with_canary);
        assert!(
            !redacted.contains(canary),
            "Canary leaked through redact_string on seed={seed:#x}: {redacted}"
        );
    }
}

#[test]
fn glob_matching_preserves_segment_and_unicode_boundaries() {
    use GlobMode::{Path, Permission};
    for (mode, pattern, yes, no) in [
        (Path, "", "", "a"),
        (Path, "*", "", "a/b"),
        (Path, "**/a", "a", "aba"),
        (Path, "a/**", "a", "ab"),
        (Path, "a/**/b", "a/b", "a/b/c"),
        (Path, "a/**/**/b", "a/x/y/b", "a/x/y/c"),
        (Path, "a/***/b", "a/x/b", "a/x/y/b"),
        (Path, "{a,b}/?.md", "b/界.md", "b/xy.md"),
        (Path, "[!a-c]??", "dé東", "bé東"),
        (Path, "x/[a-c]*", "x/beta", "x/delta"),
        (Path, "[", "[", "a"),
        (Path, "a//b", "a//b", "a/b"),
        (Path, "d\\*.txt", "d/a.txt", "d/x/a.txt"),
        (Path, "a*b*c", "abc", "acb"),
        (Path, "?", "😀", "e\u{301}"),
        (Permission, "a*b", "a/x/b", "a/x/c"),
        (Permission, "a?b", "a/b", "a//b"),
        (Permission, "a[!x]b", "a/b", "axb"),
        (Permission, "{a,b}", "{a,b}", "b"),
        (Permission, "*end", "nested/dir/end", "ending"),
    ] {
        let compiled = GlobPattern::compile(pattern, mode).unwrap();
        assert!(compiled.is_match(yes), "{mode:?} {pattern} {yes}");
        assert!(!compiled.is_match(no), "{mode:?} {pattern} {no}");
    }
    let limit = "?".repeat(acg::parse::glob::MAX_GLOB_LEN);
    assert!(GlobPattern::compile(&limit, Path)
        .unwrap()
        .is_match(&"é".repeat(limit.len())));
}

#[test]
fn prop_aho_corasick_and_glob_bounds_and_no_backtracking() {
    let seed = active_seed();
    let mut rng = SplitMix64::new(seed ^ 0x9999_AAAA_BBBB_CCCC);
    let ac_alpha = [
        "a", "A", "b", "İ", "ı", "sk-proj-", ".claude", "/", "_", "🔥", "\n",
    ];

    for _ in 0..200 {
        let pat_cnt = 1 + rng.gen_range(12);
        let mut pats = Vec::with_capacity(pat_cnt);
        for _ in 0..pat_cnt {
            let p = rng.gen_string(&ac_alpha, 6);
            if !p.is_empty() {
                pats.push(p);
            }
        }
        if pats.is_empty() {
            pats.push("abc".to_string());
        }
        let fold = (rng.next_u64() & 1) == 0;
        let ac = AhoCorasick::build(&pats, fold).expect("valid small AC");
        let hay = rng.gen_string(&ac_alpha, 80);
        let scan_res = ac.find_all(&hay);
        for m in scan_res.matches {
            assert!(m.start <= m.end && m.end <= hay.len());
            assert!(hay.is_char_boundary(m.start));
            assert!(hay.is_char_boundary(m.end));
        }
    }

    // Dual-mode glob fuzzing + adversarial backtracking resistance
    let glob_alpha = [
        "*", "**", "?", "/", "a", "b", "[a-z]", "[!a]", "{a,b}", "{x,y,z}", ".",
    ];
    let t0 = Instant::now();
    for _ in 0..400 {
        let pat = rng.gen_string(&glob_alpha, 16);
        let txt = rng.gen_string(&["a", "b", "/", ".", "x", "z"], 40);
        for mode in [GlobMode::Path, GlobMode::Permission] {
            if let Ok(m) = GlobPattern::compile(&pat, mode) {
                let _ = m.is_match(&txt);
            }
        }
    }
    // Pathological repeated wildcard pattern must remain fast (memoized DP)
    let evil_pat = "a*a*a*a*a*a*a*a*a*a*a*a*b";
    let evil_txt = format!("{}c", "a".repeat(200));
    for mode in [GlobMode::Path, GlobMode::Permission] {
        let m = GlobPattern::compile(evil_pat, mode).unwrap();
        assert!(!m.is_match(&evil_txt));
    }
    assert!(
        t0.elapsed().as_millis() < 2_000,
        "glob fuzz + adversarial DP took too long: {:?}",
        t0.elapsed()
    );
}

#[test]
fn prop_end_to_end_workspace_handles_random_and_invalid_utf8_without_panic() {
    let seed = active_seed();
    let mut rng = SplitMix64::new(seed ^ 0xDEAD_BEEF_CAFE_BABE);
    let tmp = std::env::temp_dir().join(format!("acg-prop-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);

    for case in 0..20 {
        let proj = tmp.join(format!("case-{case}"));
        fs::create_dir_all(proj.join(".agents/rules")).unwrap();
        fs::create_dir_all(proj.join(".agents/skills/s1")).unwrap();

        if case % 4 == 0 {
            // Invalid UTF-8 bytes -> must trigger securityRelevant invalid_utf8 skip, exit 1 on check
            fs::write(proj.join("AGENTS.md"), [0xFFu8, 0xFE, 0x80, 0x20, b'x']).unwrap();
        } else {
            let mut raw = Vec::new();
            let len = 10 + rng.gen_range(120);
            for _ in 0..len {
                let b = (rng.next_u64() % 95) as u8 + 32;
                raw.push(b);
            }
            fs::write(proj.join("AGENTS.md"), &raw).unwrap();
        }

        fs::write(
            proj.join(".agents/mcp_config.json"),
            if case % 3 == 0 {
                "{ broken json"
            } else {
                "{\"mcpServers\":{}}"
            },
        )
        .unwrap();

        let args = vec![
            OsString::from("check"),
            OsString::from("--project"),
            proj.as_os_str().to_os_string(),
            OsString::from("--scope"),
            OsString::from("project"),
            OsString::from("--format"),
            OsString::from("json"),
            OsString::from("--no-path-probe"),
        ];
        let exec = run_with_args(&args);
        if case % 4 == 0 || case % 3 == 0 {
            assert_eq!(
                exec.exit_code, 1,
                "invalid UTF-8 or broken JSON must fail closed with exit 1 for seed={seed:#x} case={case}: {}",
                exec.stdout
            );
        } else {
            assert!(
                matches!(exec.exit_code, 0 | 1),
                "unexpected exit code {} for seed={:#x} case={case}",
                exec.exit_code,
                seed
            );
        }
        assert!(
            parse_json(&exec.stdout, JsonMode::Strict).is_ok(),
            "stdout must always be valid JSON for seed={:#x} case={case}",
            seed
        );
    }

    eprintln!("[prop_tests] PASSED with ACG_PROP_SEED={seed:#018x}");
    let _ = fs::remove_dir_all(&tmp);
}
