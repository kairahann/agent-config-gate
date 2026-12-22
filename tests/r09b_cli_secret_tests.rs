#![forbid(unsafe_code)]

mod common;

use common::{check_hook_command, check_mcp_content, run_args, run_check, temp_dir, write_file};
use std::fs;

#[test]
fn r09b_cookie_flag_gating_closes_false_positives() {
    let root = temp_dir("s2-r09b-cookie-root");
    let r = root.to_str().unwrap();
    for (name, content) in [
        (
            "branch",
            r#"{"mcpServers":{"s":{"command":"tool","args":["-branch=main","https://api.example.com"]}}}"#,
        ),
        (
            "bench",
            r#"{"mcpServers":{"s":{"command":"go-test","args":["-bench=BenchmarkFoo","-benchmem"]}}}"#,
        ),
    ] {
        let p_dir = temp_dir(&format!("s2-r09b-ok-{name}"));
        write_file(&p_dir, ".mcp.json", content);
        let (rc, out, _) = run_args(&[
            "check",
            "--project",
            p_dir.to_str().unwrap(),
            "--root",
            r,
            "--scope",
            "project",
            "--format",
            "json",
            "--no-path-probe",
        ]);
        assert_eq!(rc, 0, "R09b benign {name}: {out}");
        assert!(!out.contains("\"ruleId\": \"R09b\""), "case {name}: {out}");
        let _ = fs::remove_dir_all(&p_dir);
    }
    for (name, content, expect_label) in [
        (
            "bearer",
            r#"{"mcpServers":{"s":{"command":"tool","args":["-bearer=ACG_SYNTHETIC_CANARY_BEARER_1234"]}}}"#,
            "-bearer",
        ),
        (
            "curl-attached",
            r#"{"mcpServers":{"s":{"command":"curl","args":["-bsession=ACG_SYNTHETIC_CANARY_COOKIE_9999","https://api.example.com"]}}}"#,
            "cookie",
        ),
        (
            "curl-space",
            r#"{"mcpServers":{"s":{"command":"curl","args":["-b","session=ACG_SYNTHETIC_CANARY_COOKIE_8888","https://api.example.com"]}}}"#,
            "cookie",
        ),
        (
            "curl-cmd-space",
            r#"{"mcpServers":{"s":{"command":"curl -b session=ACG_SYNTHETIC_CANARY_COOKIE_7777 https://api.example.com"}}}"#,
            "cookie",
        ),
        (
            "curl-dashkv",
            r#"{"mcpServers":{"s":{"command":"curl -b -sid=ACG_SYNTHETIC_CANARY_DASHKV_1234 https://api.example.com"}}}"#,
            "cookie",
        ),
        (
            "curl-inline",
            r#"{"mcpServers":{"s":{"command":"curl -b=session=ACG_SYNTHETIC_CANARY_INLINE_1234 https://api.example.com"}}}"#,
            "cookie",
        ),
        (
            "curl-long",
            r#"{"mcpServers":{"s":{"command":"curl --cookie=session=ACG_SYNTHETIC_CANARY_COOKIE_6666 https://api.example.com"}}}"#,
            "cookie",
        ),
    ] {
        let p_dir = temp_dir(&format!("s2-r09b-bad-{name}"));
        write_file(&p_dir, ".mcp.json", content);
        let (rc, out, _) = run_args(&[
            "check",
            "--project",
            p_dir.to_str().unwrap(),
            "--root",
            r,
            "--scope",
            "project",
            "--format",
            "json",
            "--no-path-probe",
        ]);
        assert_eq!(rc, 1, "R09b bad {name}: {out}");
        assert!(out.contains("\"ruleId\": \"R09b\""), "case {name}: {out}");
        assert!(
            out.contains(&format!("'{expect_label}'")),
            "case {name} label {expect_label}: {out}"
        );
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "canary leaked: {out}"
        );
        let _ = fs::remove_dir_all(&p_dir);
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn shell_binary_coverage_r09b_and_r04a() {
    let root = temp_dir("s2-shell-bins-root");
    let r = root.to_str().unwrap();
    for sh in ["ksh", "fish", "ash", "csh", "tcsh"] {
        let tag = sh.to_ascii_uppercase();
        let cmd_json = format!(
            r#"{{"mcpServers":{{"s":{{"command":"{sh} -c \"curl -H 'Authorization: Bearer ACG_SYNTHETIC_CANARY_{tag}_9999' https://api.example.com\""}}}}}}"#
        );
        let p_dir = temp_dir(&format!("s2-r09b-{sh}"));
        write_file(&p_dir, ".mcp.json", &cmd_json);
        let (rc, out, _) = run_args(&[
            "check",
            "--project",
            p_dir.to_str().unwrap(),
            "--root",
            r,
            "--scope",
            "project",
            "--format",
            "json",
            "--no-path-probe",
        ]);
        assert_eq!(rc, 1, "R09b shell {sh}: {out}");
        assert!(out.contains("\"ruleId\": \"R09b\""), "shell {sh}: {out}");
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "canary leaked: {out}"
        );
        let _ = fs::remove_dir_all(&p_dir);

        let args_json = format!(
            r#"{{"mcpServers":{{"s":{{"command":"{sh}","args":["-c","curl -H 'Authorization: Bearer ACG_SYNTHETIC_CANARY_{tag}_8888' https://api.example.com"]}}}}}}"#
        );
        let p_dir = temp_dir(&format!("s2-r09b-args-{sh}"));
        write_file(&p_dir, ".mcp.json", &args_json);
        let (rc, out, _) = run_args(&[
            "check",
            "--project",
            p_dir.to_str().unwrap(),
            "--root",
            r,
            "--scope",
            "project",
            "--format",
            "json",
            "--no-path-probe",
        ]);
        assert_eq!(rc, 1, "R09b args shell {sh}: {out}");
        assert!(out.contains("\"ruleId\": \"R09b\""), "args {sh}: {out}");
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "canary leaked: {out}"
        );
        let _ = fs::remove_dir_all(&p_dir);

        let r04a_json = format!(
            r#"{{"mcpServers":{{"s":{{"command":"{sh}","args":["-c","npx -y @org/pkg@latest"]}}}}}}"#
        );
        let p_dir = temp_dir(&format!("s2-r04a-{sh}"));
        write_file(&p_dir, ".mcp.json", &r04a_json);
        let (rc, out, _) = run_args(&[
            "scan",
            "--project",
            p_dir.to_str().unwrap(),
            "--root",
            r,
            "--scope",
            "project",
            "--format",
            "json",
            "--no-path-probe",
        ]);
        assert_eq!(rc, 0, "R04a shell {sh}: {out}");
        assert!(
            out.contains("\"ruleId\": \"R04a\"") && out.contains("\"severity\": \"warn\""),
            "shell {sh}: {out}"
        );
        let _ = fs::remove_dir_all(&p_dir);
    }
    let p_dir = temp_dir("s2-r04a-bash-ic");
    write_file(
        &p_dir,
        ".mcp.json",
        r#"{"mcpServers":{"s":{"command":"bash","args":["-ic","npx -y @org/pkg@latest"]}}}"#,
    );
    let (rc, out, _) = run_args(&[
        "scan",
        "--project",
        p_dir.to_str().unwrap(),
        "--root",
        r,
        "--scope",
        "project",
        "--format",
        "json",
        "--no-path-probe",
    ]);
    assert_eq!(rc, 0, "R04a bash -ic: {out}");
    assert!(
        out.contains("\"ruleId\": \"R04a\"") && out.contains("\"severity\": \"warn\""),
        "bash -ic: {out}"
    );
    let _ = fs::remove_dir_all(&p_dir);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn r09b_wrapped_curl_clustered_flags_and_false_positives() {
    let root = temp_dir("s3-r09b-root");
    let bad = [
        (
            "timeout-args",
            r#"{"mcpServers":{"s":{"command":"timeout","args":["5","curl","-b","session=ACG_SYNTHETIC_CANARY_TIMEOUT_1234","https://api.example.com"]}}}"#,
        ),
        (
            "timeout-cmd",
            r#"{"mcpServers":{"s":{"command":"timeout 5 curl -b session=ACG_SYNTHETIC_CANARY_TIMEOUT_CMD_1234 https://api.example.com"}}}"#,
        ),
        (
            "sudo-args",
            r#"{"mcpServers":{"s":{"command":"sudo","args":["curl","-b","session=ACG_SYNTHETIC_CANARY_SUDO_1234","https://api.example.com"]}}}"#,
        ),
        (
            "sudo-cmd",
            r#"{"mcpServers":{"s":{"command":"sudo curl -b session=ACG_SYNTHETIC_CANARY_SUDO_CMD_1234 https://api.example.com"}}}"#,
        ),
        (
            "env-s-curl",
            r#"{"mcpServers":{"s":{"command":"env -S 'curl -b session=ACG_SYNTHETIC_CANARY_ENVS_1234 https://api.example.com'"}}}"#,
        ),
        (
            "env-s-i-bash",
            r#"{"mcpServers":{"s":{"command":"env -S'-i bash -c'","args":["curl --oauth2-bearer ACG_SYNTHETIC_CANARY_ENVSI_1234 https://api.example.com"]}}}"#,
        ),
        (
            "cluster-sH-attached",
            r#"{"mcpServers":{"s":{"command":"curl -sH\"Authorization: Bearer ACG_SYNTHETIC_CANARY_CLSH_1234\" https://api.example.com"}}}"#,
        ),
        (
            "cluster-sH-sep",
            r#"{"mcpServers":{"s":{"command":"curl -sH \"Authorization: Bearer ACG_SYNTHETIC_CANARY_CLSHSEP_1234\" https://api.example.com"}}}"#,
        ),
        (
            "cluster-sb-sep",
            r#"{"mcpServers":{"s":{"command":"curl -sb session=ACG_SYNTHETIC_CANARY_CLSB_1234 https://api.example.com"}}}"#,
        ),
        (
            "cluster-sb-attached",
            r#"{"mcpServers":{"s":{"command":"curl -sb=session=ACG_SYNTHETIC_CANARY_CLSBEQ_1234 https://api.example.com"}}}"#,
        ),
        (
            "cluster-su",
            r#"{"mcpServers":{"s":{"command":"curl -su user:ACG_SYNTHETIC_CANARY_CLSU_1234 https://api.example.com"}}}"#,
        ),
        (
            "cluster-fsSLH",
            r#"{"mcpServers":{"s":{"command":"curl -fsSLH \"Authorization: Bearer ACG_SYNTHETIC_CANARY_CLFSL_1234\" https://api.example.com"}}}"#,
        ),
    ];
    for (idx, (label, content)) in bad.iter().enumerate() {
        let p_dir = temp_dir(&format!("s3-r09b-bad-{idx}"));
        write_file(&p_dir, ".mcp.json", content);
        let (rc, out) = run_check(&p_dir, &root);
        assert_eq!(rc, 1, "R09b bad {label}: {out}");
        assert!(
            out.contains("\"ruleId\": \"R09b\""),
            "R09b bad {label}: {out}"
        );
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "R09b bad {label} leaked canary: {out}"
        );
        let _ = fs::remove_dir_all(&p_dir);
    }
    let benign = [
        (
            "branch-main",
            r#"{"mcpServers":{"s":{"command":"tool","args":["-branch=main","https://api.example.com"]}}}"#,
        ),
        (
            "go-bench",
            r#"{"mcpServers":{"s":{"command":"go-test","args":["-bench=BenchmarkFoo","-benchmem"]}}}"#,
        ),
    ];
    for (idx, (label, content)) in benign.iter().enumerate() {
        let p_dir = temp_dir(&format!("s3-r09b-good-{idx}"));
        write_file(&p_dir, ".mcp.json", content);
        let (rc, out) = run_check(&p_dir, &root);
        assert_eq!(rc, 0, "R09b benign {label}: {out}");
        assert!(
            !out.contains("\"ruleId\": \"R09b\""),
            "R09b benign {label}: {out}"
        );
        let _ = fs::remove_dir_all(&p_dir);
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn r09b_wrapper_compound_cmd_sub_and_benign_cookie() {
    let root = temp_dir("s4-r09b-root");
    let hook_bad = [
        (
            "ionice-t",
            "ionice -t curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_IONICE https://api.example.com",
        ),
        (
            "sudo-a",
            "sudo -a passwd curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_SUDOA https://api.example.com",
        ),
        (
            "echo-pipe",
            "echo hi | curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_PIPE https://api.example.com",
        ),
        (
            "true-and",
            "true && curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_AND https://api.example.com",
        ),
        (
            "true-semi",
            "true; curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_SEMI https://api.example.com",
        ),
        (
            "time-o",
            "time -o /tmp/x curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_TIMEO https://api.example.com",
        ),
        (
            "cmd-sub",
            "echo $(curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_CMDSUB https://api.example.com)",
        ),
        (
            "sudo-env-S",
            "sudo env -S 'curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_SUDOENVS https://api.example.com'",
        ),
        (
            "foo-env-S",
            "FOO=1 env -S 'curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_FOOENVS https://api.example.com'",
        ),
        (
            "env-iS",
            "env -iS 'curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_ENVIS https://api.example.com'",
        ),
        (
            "cmd-attached",
            r#"cmd /c"curl -H 'Authorization: Bearer ACG_SYNTHETIC_CANARY_STAGE4_CMDATT' https://api.example.com""#,
        ),
    ];
    for (label, command) in hook_bad {
        let (rc, out) = check_hook_command(&root, label, command);
        assert_eq!(rc, 1, "R09b hook bad {label}: {out}");
        assert!(
            out.contains("\"ruleId\": \"R09b\""),
            "R09b hook bad {label}: {out}"
        );
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "R09b hook bad {label} leaked canary: {out}"
        );
    }
    let mcp_bad = [
        (
            "mcp-cmd-pipe",
            r#"{"mcpServers":{"s":{"command":"echo hi | curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_MCPPIPE https://api.example.com"}}}"#,
        ),
        (
            "mcp-cmd-and",
            r#"{"mcpServers":{"s":{"command":"true && curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_MCPAND https://api.example.com"}}}"#,
        ),
        (
            "mcp-args-pipe",
            r#"{"mcpServers":{"s":{"command":"echo","args":["hi","|","curl","-b","session=ACG_SYNTHETIC_CANARY_STAGE4_ARGSPIPE","https://api.example.com"]}}}"#,
        ),
        (
            "mcp-args-and",
            r#"{"mcpServers":{"s":{"command":"true","args":["&&","curl","-b","session=ACG_SYNTHETIC_CANARY_STAGE4_ARGSAND","https://api.example.com"]}}}"#,
        ),
        (
            "mcp-cmd-attached",
            r#"{"mcpServers":{"s":{"command":"cmd /c\"curl -H 'Authorization: Bearer ACG_SYNTHETIC_CANARY_STAGE4_MCPCMDATT' https://api.example.com\""}}}"#,
        ),
        (
            "mcp-cmd-sub",
            r#"{"mcpServers":{"s":{"command":"echo $(curl -b session=ACG_SYNTHETIC_CANARY_STAGE4_MCPCMDSUB https://api.example.com)"}}}"#,
        ),
    ];
    for (label, content) in mcp_bad {
        let (rc, out) = check_mcp_content(&root, label, content);
        assert_eq!(rc, 1, "R09b mcp bad {label}: {out}");
        assert!(
            out.contains("\"ruleId\": \"R09b\""),
            "R09b mcp bad {label}: {out}"
        );
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "R09b mcp bad {label} leaked canary: {out}"
        );
    }
    let benign = [
        (
            "branch-main",
            r#"{"mcpServers":{"s":{"command":"tool","args":["-branch=main","https://api.example.com"]}}}"#,
        ),
        (
            "go-bench",
            r#"{"mcpServers":{"s":{"command":"go-test","args":["-bench=BenchmarkFoo","-benchmem"]}}}"#,
        ),
    ];
    for (label, content) in benign {
        let (rc, out) = check_mcp_content(&root, label, content);
        assert_eq!(rc, 0, "R09b benign {label}: {out}");
        assert!(
            !out.contains("\"ruleId\": \"R09b\""),
            "R09b benign {label}: {out}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn r09b_single_amp_pipe_amp_time_output_env_split_and_benign() {
    let root = temp_dir("s5-r09b-root");
    let hook_bad = [
        (
            "amp",
            "echo hi & curl -b session=ACG_SYNTHETIC_CANARY_STAGE5_AMP https://api.example.com",
        ),
        (
            "pipe-amp",
            "echo hi |& curl -b session=ACG_SYNTHETIC_CANARY_STAGE5_PIPEAMP https://api.example.com",
        ),
        (
            "time-o-attached",
            "time -o/tmp/x.log curl -b session=ACG_SYNTHETIC_CANARY_STAGE5_TIMEO https://api.example.com",
        ),
        (
            "env-S-escaped",
            r#"env -S 'curl\_-b\_session=ACG_SYNTHETIC_CANARY_STAGE5_ENVS\_https://api.example.com'"#,
        ),
    ];
    for (label, command) in hook_bad {
        let (rc, out) = check_hook_command(&root, label, command);
        assert_eq!(rc, 1, "R09b hook bad {label}: {out}");
        assert!(
            out.contains("\"ruleId\": \"R09b\""),
            "R09b hook bad {label}: {out}"
        );
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "R09b hook bad {label} leaked canary: {out}"
        );
    }
    let mcp_bad = [
        (
            "mcp-cmd-amp",
            r#"{"mcpServers":{"s":{"command":"echo hi & curl -b session=ACG_SYNTHETIC_CANARY_STAGE5_MCPAMP https://api.example.com"}}}"#,
        ),
        (
            "mcp-args-amp",
            r#"{"mcpServers":{"s":{"command":"echo","args":["hi","&","curl","-b","session=ACG_SYNTHETIC_CANARY_STAGE5_ARGSAMP","https://api.example.com"]}}}"#,
        ),
        (
            "mcp-cmd-pipe-amp",
            r#"{"mcpServers":{"s":{"command":"echo hi |& curl -b session=ACG_SYNTHETIC_CANARY_STAGE5_MCPPIPEAMP https://api.example.com"}}}"#,
        ),
        (
            "mcp-args-pipe-amp",
            r#"{"mcpServers":{"s":{"command":"echo","args":["hi","|&","curl","-b","session=ACG_SYNTHETIC_CANARY_STAGE5_ARGSPIPEAMP","https://api.example.com"]}}}"#,
        ),
        (
            "mcp-cmd-time-attached",
            r#"{"mcpServers":{"s":{"command":"time -o/tmp/x.log curl -b session=ACG_SYNTHETIC_CANARY_STAGE5_MCPTIME https://api.example.com"}}}"#,
        ),
        (
            "mcp-args-time-attached",
            r#"{"mcpServers":{"s":{"command":"time","args":["-o/tmp/x.log","curl","-b","session=ACG_SYNTHETIC_CANARY_STAGE5_ARGSTIME","https://api.example.com"]}}}"#,
        ),
        (
            "mcp-cmd-env-S-escaped",
            r#"{"mcpServers":{"s":{"command":"env -S 'curl\\_-b\\_session=ACG_SYNTHETIC_CANARY_STAGE5_MCPENVS\\_https://api.example.com'"}}}"#,
        ),
        (
            "mcp-args-env-S-escaped",
            r#"{"mcpServers":{"s":{"command":"env","args":["-S","curl\\_-b\\_session=ACG_SYNTHETIC_CANARY_STAGE5_ARGSENVS\\_https://api.example.com"]}}}"#,
        ),
    ];
    for (label, content) in mcp_bad {
        let (rc, out) = check_mcp_content(&root, label, content);
        assert_eq!(rc, 1, "R09b mcp bad {label}: {out}");
        assert!(
            out.contains("\"ruleId\": \"R09b\""),
            "R09b mcp bad {label}: {out}"
        );
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "R09b mcp bad {label} leaked canary: {out}"
        );
    }
    let benign_hooks = [
        ("fd-redir", "echo hi 2>&1"),
        ("amp-redir", "echo hi &> /tmp/out.txt"),
    ];
    for (label, command) in benign_hooks {
        let (rc, out) = check_hook_command(&root, label, command);
        assert_eq!(rc, 0, "R09b benign hook {label}: {out}");
        assert!(
            !out.contains("\"ruleId\": \"R09b\""),
            "R09b benign hook {label}: {out}"
        );
    }
    let benign_mcp = [
        (
            "mcp-fd-redir",
            r#"{"mcpServers":{"s":{"command":"echo","args":["hi","2>&1"]}}}"#,
        ),
        (
            "mcp-branch-main",
            r#"{"mcpServers":{"s":{"command":"tool","args":["-branch=main","https://api.example.com"]}}}"#,
        ),
    ];
    for (label, content) in benign_mcp {
        let (rc, out) = check_mcp_content(&root, label, content);
        assert_eq!(rc, 0, "R09b benign mcp {label}: {out}");
        assert!(
            !out.contains("\"ruleId\": \"R09b\""),
            "R09b benign mcp {label}: {out}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn r09b_cmd_c_curl_b_obfuscated_and_subshell() {
    let root = temp_dir("s6-r09b-root");
    let hook_bad = [
        (
            "cmd-c-curl-b",
            r#"cmd /c curl -b session=ACG_SYNTHETIC_CANARY_STAGE6_CMDC https://api.example.com"#,
        ),
        (
            "cmd-k-curl-exe-b",
            r#"cmd /k curl.exe -b session=ACG_SYNTHETIC_CANARY_STAGE6_CMDK https://api.example.com"#,
        ),
        (
            "backslash-curl-sH",
            "cu\\rl -sH \"Authorization: Bearer ACG_SYNTHETIC_CANARY_STAGE6_BS\" https://api.example.com",
        ),
        (
            "subshell-curl-sb",
            r#"(curl -sb session=ACG_SYNTHETIC_CANARY_STAGE6_SUB https://api.example.com)"#,
        ),
        (
            "if-then-curl-sb",
            r#"if true; then curl -sb session=ACG_SYNTHETIC_CANARY_STAGE6_IF https://api.example.com; fi"#,
        ),
    ];
    for (label, command) in hook_bad {
        let (rc, out) = check_hook_command(&root, label, command);
        assert_eq!(rc, 1, "R09b hook bad {label}: {out}");
        assert!(
            out.contains("\"ruleId\": \"R09b\""),
            "R09b hook bad {label}: {out}"
        );
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "R09b hook bad {label} leaked canary: {out}"
        );
    }
    let mcp_bad = [
        (
            "mcp-cmd-c-args",
            r#"{"mcpServers":{"s":{"command":"cmd","args":["/c","curl","-b","session=ACG_SYNTHETIC_CANARY_STAGE6_MCPARGS","https://api.example.com"]}}}"#,
        ),
        (
            "mcp-cmd-c-array",
            r#"{"mcpServers":{"s":{"command":["cmd","/c","curl","-b","session=ACG_SYNTHETIC_CANARY_STAGE6_MCPARR","https://api.example.com"]}}}"#,
        ),
        (
            "mcp-cmd-c-string",
            r#"{"mcpServers":{"s":{"command":"cmd /c curl -b session=ACG_SYNTHETIC_CANARY_STAGE6_MCPSTR https://api.example.com"}}}"#,
        ),
    ];
    for (label, content) in mcp_bad {
        let (rc, out) = check_mcp_content(&root, label, content);
        assert_eq!(rc, 1, "R09b mcp bad {label}: {out}");
        assert!(
            out.contains("\"ruleId\": \"R09b\""),
            "R09b mcp bad {label}: {out}"
        );
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "R09b mcp bad {label} leaked canary: {out}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn r09b_attached_cmd_wrappers_and_ansi_c_hooks() {
    let root = temp_dir("s7-r09b-root");
    let hook_bad = [
        (
            "cmd-c-attached",
            r#"cmd /ccurl -b session=ACG_SYNTHETIC_CANARY_STAGE7_ATTACHED https://api.example.com"#,
        ),
        (
            "cmd-k-attached-exe",
            r#"cmd /kcurl.exe -b session=ACG_SYNTHETIC_CANARY_STAGE7_KATTACHED https://api.example.com"#,
        ),
        (
            "strace-curl-b",
            r#"strace -f curl -b session=ACG_SYNTHETIC_CANARY_STAGE7_STRACE https://api.example.com"#,
        ),
        (
            "doas-curl-b",
            r#"doas curl -b session=ACG_SYNTHETIC_CANARY_STAGE7_DOAS https://api.example.com"#,
        ),
        (
            "bash-ansi-c",
            r#"bash -c $'curl -b session=ACG_SYNTHETIC_CANARY_STAGE7_BASHANSI https://api.example.com'"#,
        ),
        (
            "env-s-ansi-c-tab",
            r#"env -S $'curl\t-b\tsession=ACG_SYNTHETIC_CANARY_STAGE7_ENVANSI\thttps://api.example.com'"#,
        ),
    ];
    for (label, command) in hook_bad {
        let (rc, out) = check_hook_command(&root, label, command);
        assert_eq!(rc, 1, "R09b hook bad {label}: {out}");
        assert!(
            out.contains("\"ruleId\": \"R09b\""),
            "R09b hook bad {label}: {out}"
        );
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "R09b hook bad {label} leaked canary: {out}"
        );
    }
    let mcp_bad = [
        (
            "mcp-cmd-args-attached",
            r#"{"mcpServers":{"s":{"command":"cmd","args":["/ccurl","-b","session=ACG_SYNTHETIC_CANARY_STAGE7_MCPARGS","https://api.example.com"]}}}"#,
        ),
        (
            "mcp-cmd-array-attached",
            r#"{"mcpServers":{"s":{"command":["cmd","/ccurl","-b","session=ACG_SYNTHETIC_CANARY_STAGE7_MCPARR","https://api.example.com"]}}}"#,
        ),
    ];
    for (label, content) in mcp_bad {
        let (rc, out) = check_mcp_content(&root, label, content);
        assert_eq!(rc, 1, "R09b mcp bad {label}: {out}");
        assert!(
            out.contains("\"ruleId\": \"R09b\""),
            "R09b mcp bad {label}: {out}"
        );
        assert!(
            !out.contains("ACG_SYNTHETIC_CANARY"),
            "R09b mcp bad {label} leaked canary: {out}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}
