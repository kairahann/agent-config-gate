#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::time::Instant;

use acg::cli::run_with_args;
use acg::parse::json::{parse_json, JsonMode};

#[test]
fn layer5_scale_bench_repetitive_instruction_reports() {
    let tmp = std::env::temp_dir().join(format!("acg-report-bench-{}", std::process::id()));
    fs::create_dir(&tmp).unwrap();
    let args = [
        "check",
        "--project",
        tmp.to_str().unwrap(),
        "--scope",
        "project",
        "--format",
        "json",
        "--no-path-probe",
    ]
    .map(OsString::from);
    for line in [
        "Keep the code consistent.\n",
        "Keep the code consistent.\nReview the docs carefully.\n",
    ] {
        let input = line.repeat(1_900_002 / line.len());
        fs::write(tmp.join("AGENTS.md"), &input).unwrap();
        let start = Instant::now();
        let result = run_with_args(&args);
        let elapsed = start.elapsed();
        eprintln!(
            "[report_bench] input={} output={} elapsed_ms={} exit={}",
            input.len(),
            result.stdout.len(),
            elapsed.as_millis(),
            result.exit_code
        );
        assert_eq!(result.exit_code, 1);
        assert!(elapsed.as_secs_f64() < 10.0);
        assert!(result.stdout.len() <= 2_000_000);
        let json = parse_json(&result.stdout, JsonMode::Strict).unwrap();
        let obj = json.as_object().unwrap();
        assert!(
            obj["reportTruncated"].as_object().unwrap()["omittedFindings"]
                .as_u64()
                .unwrap()
                > 60_000
        );
        // The default aggregate overage is larger than the duplicates excluding newlines.
        assert_eq!(
            obj["budget"].as_object().unwrap()["estTotalSaveBytes"].as_u64(),
            Some(input.len() as u64 - 7_500)
        );
        let mut tighter = args.to_vec();
        tighter.extend([OsString::from("--max-active-bytes"), OsString::from("4000")]);
        let tighter_report = run_with_args(&tighter);
        let tighter_json = parse_json(&tighter_report.stdout, JsonMode::Strict).unwrap();
        let tighter_budget = tighter_json.as_object().unwrap()["budget"]
            .as_object()
            .unwrap();
        assert!(tighter_budget["estTotalSaveBytes"].as_u64().unwrap() > 1_895_000);
        assert_eq!(
            tighter_budget["estTotalSaveBytes"].as_u64(),
            Some(input.len() as u64 - 4_000)
        );
    }
    fs::remove_dir_all(tmp).unwrap();
}

#[cfg(target_os = "linux")]
fn read_peak_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn read_peak_rss_kib() -> Option<u64> {
    None
}

#[test]
fn layer5_scale_bench_200_skills_50kb_includes_and_ac_stress() {
    let tmp = std::env::temp_dir().join(format!("acg-scale-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let proj = tmp.join("project");
    fs::create_dir_all(proj.join(".agents/rules/includes")).unwrap();
    fs::create_dir_all(proj.join(".agents/skills")).unwrap();

    // 1. Deep local include chain (depth 8) + shared leaf
    for depth in 0..8 {
        let next = if depth + 1 < 8 {
            format!("@[inc-{}](includes/inc-{}.md)\n", depth + 1, depth + 1)
        } else {
            "Terminal shared include guidance line for deterministic verification.\n".to_string()
        };
        let content = format!(
            "# Include Depth {depth}\nAlways validate boundary inputs at depth {depth}.\n{next}"
        );
        fs::write(
            proj.join(format!(".agents/rules/includes/inc-{depth}.md")),
            content,
        )
        .unwrap();
    }

    // 2. ~50 KB always-on AGENTS.md with code fences, near-match AC tokens, and include root
    let mut agents = String::with_capacity(55_000);
    agents.push_str("# Scale Benchmark Policy\n");
    agents.push_str("Include root: @[chain](.agents/rules/includes/inc-0.md)\n\n");
    for i in 0..520 {
        agents.push_str(&format!(
            concat!(
                "Rule {i:03}: Ensure module-{i:03} validates schemas, avoids placeholders like sk-",
                "proj-example00000000000000000000 and AKIA",
                "EXAMPLE000000000, and tracks deterministic state.\n"
            ),
            i = i
        ));
    }
    agents.push_str(concat!(
        "```rust\nfn demo_block() { let x = \"sk-",
        "proj-example12345678901234567890\"; }\n```\n"
    ));
    assert!(agents.len() >= 50_000, "AGENTS.md must be >= 50 KB");
    fs::write(proj.join("AGENTS.md"), &agents).unwrap();

    // 3. 200 skills (120 advertised + 80 manual-gated), each with distinct description + reference file
    let verbs = [
        "audit", "build", "check", "debug", "deploy", "format", "index", "lint", "parse",
        "profile", "query", "render", "route", "score", "trace", "verify",
    ];
    let areas = [
        "auth", "cache", "cli", "crypto", "db", "dns", "fs", "grpc", "http", "json", "log",
        "metrics", "net", "queue", "search", "sql", "tls", "ui", "wasm", "yaml",
    ];
    for i in 0..200 {
        let dir = proj.join(format!(".agents/skills/skill-{i:03}"));
        let ref_dir = dir.join("references");
        fs::create_dir_all(&ref_dir).unwrap();
        let gated = if i >= 120 {
            "disable-model-invocation: true\n"
        } else {
            ""
        };
        let v = verbs[i % verbs.len()];
        let a = areas[(i / verbs.len()) % areas.len()];
        let skill_md = format!(
            "---\nname: skill-{i:03}\ndescription: {v} {a} mod{i:03} ctx{i:03} spec{i:03} ops{i:03}.\n{gated}---\n\
             # Skill {i:03}\nSee [details](references/guide.md) for mod{i:03} steps.\n"
        );
        fs::write(dir.join("SKILL.md"), skill_md).unwrap();
        fs::write(
            ref_dir.join("guide.md"),
            format!("# Guide {i:03}\nReference documentation for skill-{i:03}.\n"),
        )
        .unwrap();
    }

    // 4. 8 MCP servers in mcp_config.json
    let mut mcp = String::from("{\n  \"mcpServers\": {\n");
    for i in 0..8 {
        let comma = if i + 1 < 8 { "," } else { "" };
        mcp.push_str(&format!(
            "    \"srv-{i}\": {{ \"command\": \"tool-{i}\", \"args\": [\"--mode\", \"safe\"] }}{comma}\n"
        ));
    }
    mcp.push_str("  }\n}\n");
    fs::write(proj.join(".agents/mcp_config.json"), mcp).unwrap();

    let args = vec![
        OsString::from("scan"),
        OsString::from("--project"),
        proj.as_os_str().to_os_string(),
        OsString::from("--scope"),
        OsString::from("project"),
        OsString::from("--format"),
        OsString::from("json"),
        OsString::from("--no-path-probe"),
    ];

    // Cold run
    let cold_t0 = Instant::now();
    let cold_exec = run_with_args(&args);
    let cold_ms = cold_t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(cold_exec.exit_code, 0);
    let parsed = parse_json(&cold_exec.stdout, JsonMode::Strict).unwrap();
    let budget = parsed.as_object().unwrap()["budget"].as_object().unwrap();
    assert!(budget["modeledPrefixBytes"].as_u64().unwrap() >= 50_000);
    assert_eq!(budget["mcpConfiguredActiveCount"].as_u64(), Some(8));

    // 10 warm runs + phase breakdown
    let mut warm_ms: Vec<f64> = Vec::with_capacity(10);
    for _ in 0..10 {
        let t0 = Instant::now();
        let exec = run_with_args(&args);
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(exec.exit_code, 0);
        warm_ms.push(dt);
    }
    // Direct same-run phase timing inside one engine invocation (no cross-scan subtraction).
    let cfg = acg::config::AcgConfig::default();
    let req = acg::adapter::AdapterRequest {
        runtime_select: acg::model::RuntimeSelect::Auto,
        runtime_profile_override: None,
        project_root: proj.clone(),
        user_root_override: None,
        ancestor_stop_root: None,
        scope: acg::model::Scope::Project,
        no_mcp: false,
    };
    let (out, phases) = acg::engine::run_engine_timed(
        &acg::engine::EngineOptions {
            mode: acg::engine::CommandMode::Scan,
            adapter: req,
            fail_on: acg::engine::FailOn::Error,
            skip_policy: acg::engine::SkipPolicy::Warn,
            allow_empty: false,
            scan_examples: false,
            no_path_probe: true,
            strict_path: false,
            turns_per_day: 80,
            window_tokens: 200_000,
            compare_path: None,
        },
        &cfg,
        &[],
    )
    .unwrap();
    let tp2 = Instant::now();
    let _j = acg::report::json::render_json_v1(&out.report);
    let t_json = tp2.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[scale_bench_phases] ir={:.2} ms | rules+budget+redact={:.2} ms | engine_total={:.2} ms | json={t_json:.2} ms | findings={} | skips={}",
        phases.ir_load_ms,
        phases.rules_budget_redact_ms,
        phases.total_ms,
        out.report.findings.len(),
        out.report.skips.len()
    );
    warm_ms.sort_by(|a, b| a.total_cmp(b));
    let median_ms = (warm_ms[4] + warm_ms[5]) / 2.0;
    let min_ms = warm_ms[0];
    let max_ms = warm_ms[9];
    let rss_str = match read_peak_rss_kib() {
        Some(kib) => format!("{kib} KiB"),
        None => "n/a (non-Linux / zero-unsafe)".to_string(),
    };

    eprintln!(
        "[scale_bench] profile={} | skills=200 | agents_bytes={} | cold={:.2} ms | warm_median={:.2} ms | min={:.2} ms | max={:.2} ms | peak_rss={}",
        if cfg!(debug_assertions) { "debug" } else { "release" },
        agents.len(),
        cold_ms,
        median_ms,
        min_ms,
        max_ms,
        rss_str
    );

    let in_memory_ms = phases.rules_budget_redact_ms + t_json;
    let wall_limit_ms = std::env::var("ACG_BENCH_MAX_MS")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(1_000.0);

    // Performance regression guard:
    // - Split deterministic in-memory analysis (< 50 ms release) from shared-runner disk I/O
    //   wall-clock ceiling (default < 1000 ms release, override via ACG_BENCH_MAX_MS).
    if cfg!(debug_assertions) {
        assert!(
            in_memory_ms < 500.0,
            "debug in-memory analysis unexpectedly slow: {in_memory_ms:.2} ms"
        );
        assert!(
            median_ms < 2_500.0,
            "debug warm median unexpectedly slow: {median_ms:.2} ms"
        );
    } else {
        assert!(
            in_memory_ms < 50.0,
            "release in-memory analysis unexpectedly slow: {in_memory_ms:.2} ms"
        );
        assert!(
            median_ms < wall_limit_ms,
            "release warm median unexpectedly slow: {median_ms:.2} ms (limit={wall_limit_ms:.2} ms)"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}
