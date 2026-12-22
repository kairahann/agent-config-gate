#![no_main]

use acg::parse::frontmatter::parse_frontmatter;
use acg::parse::json::{parse_json, JsonMode};
use acg::report::redact_string;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_json(text, JsonMode::Strict);
        let _ = parse_json(text, JsonMode::Jsonc);
        let _ = parse_frontmatter(text);
        let _ = redact_string(text);
    }
});
