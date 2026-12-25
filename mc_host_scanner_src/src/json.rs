use std::collections::BTreeMap;

pub const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Number(n) if n.is_finite() => {
                if *n >= (i64::MIN as f64) && *n <= (i64::MAX as f64) {
                    Some(*n as i64)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.as_i64().and_then(|v| if v >= 0 { Some(v as u64) } else { None })
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(o) => o.get(key),
            _ => None,
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut p = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let val = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing bytes at offset {}", p.pos));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> Result<(), String> {
        let end = self.pos.checked_add(lit.len()).ok_or("overflow")?;
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(format!("expected {:?} at offset {}", lit, self.pos))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek().ok_or("unexpected EOF")? {
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected byte 0x{other:02x} at offset {}", self.pos)),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let end = self.pos.checked_add(4).ok_or("overflow")?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or("truncated \\u escape")?;
        let s = std::str::from_utf8(slice).map_err(|_| "invalid hex escape")?;
        let v = u16::from_str_radix(s, 16).map_err(|_| "invalid hex digits")?;
        self.pos = end;
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next() != Some(b'"') {
            return Err("expected '\"'".to_string());
        }
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next().ok_or("truncated escape")?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&hi) {
                                if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                    return Err("missing low surrogate".to_string());
                                }
                                let lo = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err("invalid low surrogate".to_string());
                                }
                                let code = 0x10000
                                    + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                                let ch = char::from_u32(code).ok_or("invalid surrogate scalar")?;
                                out.push(ch);
                            } else if let Some(ch) = char::from_u32(hi as u32) {
                                out.push(ch);
                            } else {
                                return Err("unpaired surrogate".to_string());
                            }
                        }
                        _ => return Err(format!("invalid escape \\{}", esc as char)),
                    }
                }
                0x00..=0x1F => return Err("unescaped control character in string".to_string()),
                0x20..=0x7F => out.push(b as char),
                _ => {
                    // Decode UTF-8 sequence starting at self.pos - 1
                    let start = self.pos - 1;
                    let tail = &self.bytes[start..];
                    let len = utf8_char_len(b)?;
                    let end = start.checked_add(len).ok_or("overflow")?;
                    if end > self.bytes.len() {
                        return Err("truncated UTF-8 sequence".to_string());
                    }
                    let ch = std::str::from_utf8(&tail[..len])
                        .map_err(|_| "invalid UTF-8 in JSON string")?
                        .chars()
                        .next()
                        .ok_or("empty UTF-8 char")?;
                    out.push(ch);
                    self.pos = end;
                }
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.next(); // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.next();
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.next().ok_or("unterminated array")? {
                b',' => continue,
                b']' => return Ok(JsonValue::Array(items)),
                other => return Err(format!("expected ',' or ']', got 0x{other:02x}")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.next(); // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.next();
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err("expected ':' after object key".to_string());
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.next().ok_or("unterminated object")? {
                b',' => continue,
                b'}' => return Ok(JsonValue::Object(map)),
                other => return Err(format!("expected ',' or '}}', got 0x{other:02x}")),
            }
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.next();
        }
        match self.peek() {
            Some(b'0') => {
                self.next();
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.next();
                }
            }
            _ => return Err("invalid number".to_string()),
        }
        if self.peek() == Some(b'.') {
            self.next();
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.next();
            }
            if self.pos == frac_start {
                return Err("invalid fraction in number".to_string());
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.next();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.next();
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.next();
            }
            if self.pos == exp_start {
                return Err("invalid exponent in number".to_string());
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number")?;
        let n = s.parse::<f64>().map_err(|_| "number parse failed")?;
        if !n.is_finite() {
            return Err("non-finite JSON number".to_string());
        }
        Ok(JsonValue::Number(n))
    }
}

fn utf8_char_len(first: u8) -> Result<usize, String> {
    if first & 0b1110_0000 == 0b1100_0000 {
        Ok(2)
    } else if first & 0b1111_0000 == 0b1110_0000 {
        Ok(3)
    } else if first & 0b1111_1000 == 0b1111_0000 {
        Ok(4)
    } else {
        Err(format!("invalid UTF-8 lead byte 0x{first:02x}"))
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn json_opt_str(s: Option<&str>) -> String {
    match s {
        Some(v) => json_escape(v),
        None => "null".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_utf8_and_surrogates() {
        let raw = r#"{"text":"Привет \uD83D\uDE80","num":42,"arr":[true,false,null,-1.5]}"#;
        let v = parse_json(raw).expect("valid json");
        assert_eq!(v.get("text").and_then(JsonValue::as_str), Some("Привет 🚀"));
        assert_eq!(v.get("num").and_then(JsonValue::as_u64), Some(42));
        let arr = v.get("arr").and_then(JsonValue::as_array).expect("array");
        assert_eq!(arr.len(), 4);
    }

    #[test]
    fn rejects_excessive_depth() {
        let deep = "[".repeat(40) + &"]".repeat(40);
        assert!(parse_json(&deep).is_err());
    }
}
