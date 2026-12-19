use std::collections::BTreeMap;

use crate::model::{ByteSpan, Range, SkipCode};

pub const MAX_JSON_DEPTH: usize = 128;
pub const MAX_JSON_ITEMS: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonMode {
    Strict,
    Jsonc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonErrorKind {
    Syntax,
    DuplicateKey,
    LoneSurrogate,
    DepthCap,
    ItemsCap,
}

impl JsonErrorKind {
    pub fn to_skip_code(self) -> SkipCode {
        match self {
            JsonErrorKind::Syntax => SkipCode::MalformedTargetJson,
            JsonErrorKind::DuplicateKey => SkipCode::DuplicateJsonKey,
            JsonErrorKind::LoneSurrogate => SkipCode::LoneSurrogate,
            JsonErrorKind::DepthCap => SkipCode::JsonDepthCap,
            JsonErrorKind::ItemsCap => SkipCode::JsonItemsCap,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub kind: JsonErrorKind,
    pub line: usize,
    pub col: usize,
    /// Strictly static message; NEVER includes raw user/repo lexemes (P0-3).
    pub message: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonNode {
    pub value: JsonValue,
    pub range: Range,
    pub byte_span: ByteSpan,
    pub key_span: Option<(Range, ByteSpan)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonNode>),
    Object(BTreeMap<String, JsonNode>),
}

impl JsonNode {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonNode>> {
        match &self.value {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonNode]> {
        match &self.value {
            JsonValue::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match &self.value {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self.value {
            JsonValue::Bool(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match &self.value {
            JsonValue::Number(s) => s.parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match &self.value {
            JsonValue::Number(s) => s.parse::<i64>().ok(),
            _ => None,
        }
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
    mode: JsonMode,
    depth: usize,
    items: usize,
}

pub fn parse_json(input: &str, mode: JsonMode) -> Result<JsonNode, JsonError> {
    let mut parser = Parser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
        line: 1,
        col: 1,
        mode,
        depth: 0,
        items: 0,
    };
    parser.skip_ws_and_comments()?;
    let node = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos < parser.bytes.len() {
        return Err(parser.err(
            JsonErrorKind::Syntax,
            "Unexpected trailing content after JSON root.",
        ));
    }
    Ok(node)
}

/// Parses a JSON/JSONC configuration document strictly. This 2-argument
/// signature is kept for library callers.
pub fn parse_json_config(input: &str, mode: JsonMode) -> Result<JsonNode, JsonError> {
    parse_json(input, mode)
}

/// Internal layered config parser. When `allow_empty_as_object` is true, a
/// whitespace-only document is treated as an empty object so zero-byte
/// user-layer config files (for example an empty user settings.json or
/// mcp_config.json) do not fail closed as malformed JSON. Callers must pass true
/// only for optional user-layer files; project-layer and union validation stay
/// strict so an empty project config remains a fail-closed malformed_target_json
/// skip. Non-empty malformed documents always return the usual error.
pub(crate) fn parse_json_config_with_empty_object(
    input: &str,
    mode: JsonMode,
    allow_empty_as_object: bool,
) -> Result<JsonNode, JsonError> {
    if allow_empty_as_object && input.trim().is_empty() {
        return parse_json("{}", mode);
    }
    parse_json(input, mode)
}

impl<'a> Parser<'a> {
    fn err(&self, kind: JsonErrorKind, message: &'static str) -> JsonError {
        JsonError {
            kind,
            line: self.line,
            col: self.col,
            message,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump_ascii(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.src[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), JsonError> {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                    self.bump_ascii();
                } else {
                    break;
                }
            }
            if self.mode == JsonMode::Jsonc && self.peek() == Some(b'/') {
                if self.bytes.get(self.pos + 1) == Some(&b'/') {
                    self.bump_ascii();
                    self.bump_ascii();
                    while let Some(ch) = self.bump_char() {
                        if ch == '\n' {
                            break;
                        }
                    }
                    continue;
                }
                if self.bytes.get(self.pos + 1) == Some(&b'*') {
                    self.bump_ascii();
                    self.bump_ascii();
                    let mut closed = false;
                    while let Some(ch) = self.bump_char() {
                        if ch == '*' && self.peek() == Some(b'/') {
                            self.bump_ascii();
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err(self.err(
                            JsonErrorKind::Syntax,
                            "Unterminated block comment in JSONC.",
                        ));
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<JsonNode, JsonError> {
        let start_byte = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        let Some(b) = self.peek() else {
            return Err(self.err(JsonErrorKind::Syntax, "Unexpected end of JSON input."));
        };

        let value = match b {
            b'{' => self.parse_object()?,
            b'[' => self.parse_array()?,
            b'"' => JsonValue::String(self.parse_string()?),
            b't' => self.parse_keyword(b"true", JsonValue::Bool(true))?,
            b'f' => self.parse_keyword(b"false", JsonValue::Bool(false))?,
            b'n' => self.parse_keyword(b"null", JsonValue::Null)?,
            b'-' | b'0'..=b'9' => JsonValue::Number(self.parse_number()?),
            _ => {
                return Err(self.err(
                    JsonErrorKind::Syntax,
                    "Unexpected token while parsing JSON value.",
                ))
            }
        };

        Ok(JsonNode {
            value,
            range: Range {
                start_line,
                end_line: self.line,
                start_col,
                end_col: self.col,
            },
            byte_span: ByteSpan {
                start: start_byte,
                end: self.pos,
            },
            key_span: None,
        })
    }

    fn parse_keyword(&mut self, expected: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            for _ in 0..expected.len() {
                self.bump_ascii();
            }
            Ok(val)
        } else {
            Err(self.err(JsonErrorKind::Syntax, "Invalid JSON literal token."))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.err(
                JsonErrorKind::DepthCap,
                "JSON nesting exceeds maximum depth (128).",
            ));
        }
        self.bump_ascii(); // '{'
        self.skip_ws_and_comments()?;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.bump_ascii();
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }

        loop {
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b'"') {
                return Err(self.err(JsonErrorKind::Syntax, "Expected string key in JSON object."));
            }
            let key_start = self.pos;
            let key_line = self.line;
            let key_col = self.col;
            let key = self.parse_string()?;
            let key_end = self.pos;
            let key_end_line = self.line;
            let key_end_col = self.col;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(self.err(JsonErrorKind::Syntax, "Expected ':' after JSON object key."));
            }
            self.bump_ascii();
            self.skip_ws_and_comments()?;
            self.items += 1;
            if self.items > MAX_JSON_ITEMS {
                return Err(self.err(
                    JsonErrorKind::ItemsCap,
                    "JSON container item count exceeds cap (100000).",
                ));
            }
            let mut val = self.parse_value()?;
            val.key_span = Some((
                Range {
                    start_line: key_line,
                    end_line: key_end_line,
                    start_col: key_col,
                    end_col: key_end_col,
                },
                ByteSpan {
                    start: key_start,
                    end: key_end,
                },
            ));
            if map.contains_key(&key) {
                return Err(JsonError {
                    kind: JsonErrorKind::DuplicateKey,
                    line: key_line,
                    col: key_col,
                    message: "Duplicate key detected in JSON object.",
                });
            }
            map.insert(key, val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.bump_ascii();
                    self.skip_ws_and_comments()?;
                    if self.mode == JsonMode::Jsonc && self.peek() == Some(b'}') {
                        self.bump_ascii();
                        break;
                    }
                }
                Some(b'}') => {
                    self.bump_ascii();
                    break;
                }
                _ => {
                    return Err(
                        self.err(JsonErrorKind::Syntax, "Expected ',' or '}' in JSON object.")
                    );
                }
            }
        }

        self.depth -= 1;
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self) -> Result<JsonValue, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.err(
                JsonErrorKind::DepthCap,
                "JSON nesting exceeds maximum depth (128).",
            ));
        }
        self.bump_ascii(); // '['
        self.skip_ws_and_comments()?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump_ascii();
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }

        loop {
            self.skip_ws_and_comments()?;
            self.items += 1;
            if self.items > MAX_JSON_ITEMS {
                return Err(self.err(
                    JsonErrorKind::ItemsCap,
                    "JSON container item count exceeds cap (100000).",
                ));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.bump_ascii();
                    self.skip_ws_and_comments()?;
                    if self.mode == JsonMode::Jsonc && self.peek() == Some(b']') {
                        self.bump_ascii();
                        break;
                    }
                }
                Some(b']') => {
                    self.bump_ascii();
                    break;
                }
                _ => {
                    return Err(
                        self.err(JsonErrorKind::Syntax, "Expected ',' or ']' in JSON array.")
                    );
                }
            }
        }

        self.depth -= 1;
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.bump_ascii(); // '"'
        let mut out = String::new();
        while let Some(ch) = self.bump_char() {
            match ch {
                '"' => return Ok(out),
                '\\' => self.parse_escape(&mut out)?,
                c if (c as u32) < 0x20 => {
                    return Err(self.err(
                        JsonErrorKind::Syntax,
                        "Unescaped control character in JSON string.",
                    ));
                }
                c => out.push(c),
            }
        }
        Err(self.err(JsonErrorKind::Syntax, "Unterminated JSON string literal."))
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), JsonError> {
        let Some(esc) = self.bump_ascii() else {
            return Err(self.err(
                JsonErrorKind::Syntax,
                "Unterminated escape sequence in JSON string.",
            ));
        };
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000C}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let code = self.parse_hex4()?;
                if (0xD800..=0xDBFF).contains(&code) {
                    if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                        return Err(self.err(
                            JsonErrorKind::LoneSurrogate,
                            "Lone high UTF-16 surrogate in JSON string.",
                        ));
                    }
                    self.bump_ascii();
                    self.bump_ascii();
                    let low = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(self.err(
                            JsonErrorKind::LoneSurrogate,
                            "High surrogate not followed by valid low surrogate.",
                        ));
                    }
                    let combined =
                        0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                    let ch = char::from_u32(combined).ok_or_else(|| {
                        self.err(
                            JsonErrorKind::LoneSurrogate,
                            "Invalid combined UTF-16 surrogate scalar.",
                        )
                    })?;
                    out.push(ch);
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    return Err(self.err(
                        JsonErrorKind::LoneSurrogate,
                        "Lone low UTF-16 surrogate in JSON string.",
                    ));
                } else {
                    let ch = char::from_u32(code as u32).ok_or_else(|| {
                        self.err(
                            JsonErrorKind::Syntax,
                            "Invalid Unicode escape in JSON string.",
                        )
                    })?;
                    out.push(ch);
                }
            }
            _ => {
                return Err(self.err(
                    JsonErrorKind::Syntax,
                    "Invalid escape character in JSON string.",
                ))
            }
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let Some(b) = self.bump_ascii() else {
                return Err(self.err(JsonErrorKind::Syntax, "Incomplete \\uXXXX escape sequence."));
            };
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return Err(self.err(
                        JsonErrorKind::Syntax,
                        "Non-hexadecimal digit in \\uXXXX escape.",
                    ))
                }
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<String, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump_ascii();
        }
        match self.peek() {
            Some(b'0') => {
                self.bump_ascii();
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err(
                        JsonErrorKind::Syntax,
                        "Leading zero not allowed in JSON number.",
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.bump_ascii();
                }
            }
            _ => return Err(self.err(JsonErrorKind::Syntax, "Expected digit in JSON number.")),
        }
        if self.peek() == Some(b'.') {
            self.bump_ascii();
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err(
                    JsonErrorKind::Syntax,
                    "Expected fractional digit after decimal point.",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump_ascii();
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.bump_ascii();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump_ascii();
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err(
                    JsonErrorKind::Syntax,
                    "Expected exponent digit in JSON number.",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump_ascii();
            }
        }
        Ok(self.src[start..self.pos].to_string())
    }
}

/// Deterministic RFC 8259 JSON string escaping (never escapes `&` or `'`).
pub fn escape_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
