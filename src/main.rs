#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::panic;
use std::process;

fn main() {
    // P0-3: Install custom panic hook BEFORE any file or argument I/O so default hook
    // NEVER prints panic payloads (which could contain repo bytes/secrets) to stderr.
    panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "unknown".to_string());
        let _ = writeln!(
            io::stderr(),
            "INTERNAL ERROR [internal_panic]: unexpected failure at {loc}"
        );
    }));

    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let wants_json = acg::cli::args_want_json(&raw_args);

    let exit_code = match panic::catch_unwind(|| acg::cli::run_with_args(&raw_args)) {
        Ok(exec) => {
            if !exec.stdout.is_empty() {
                let _ = io::stdout().write_all(exec.stdout.as_bytes());
            }
            if !exec.stderr.is_empty() {
                let _ = io::stderr().write_all(exec.stderr.as_bytes());
            }
            exec.exit_code
        }
        Err(_) => {
            if wants_json {
                let env_json = acg::report::json::render_error_json(&acg::model::AppError::new(
                    "internal_panic",
                    "Unexpected internal failure.",
                ));
                let _ = io::stdout().write_all(env_json.as_bytes());
            }
            2
        }
    };

    process::exit(exit_code);
}
