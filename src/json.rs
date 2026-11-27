//! The one strict JSON reader every Cashu Card library uses in front of anything it parses from another phone
//! (PAYLOAD-SPEC.md section 3, rule 0): RFC 8259 and nothing more. Valid UTF-8, no byte-order mark, no
//! lone surrogate, no comment, no text after the value, a bounded depth, and no key twice in one object.
//! Numbers are kept as the text they were written in, so no floating point decides anything.

/// A value as it was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    /// The number's own text, checked against the grammar.
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    /// Keys in the order written; never one twice.
    Obj(Vec<(String, Value)>),
}

impl Value {
    /// The value under `key` of an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(o) => o.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    /// A whole number written as digits alone (no sign, fraction or exponent) that fits in 64 bits.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Num(n) if n.bytes().all(|c| c.is_ascii_digit()) => n.parse().ok(),
            _ => None,
        }
    }
}

/// Read `bytes` as one JSON value, at most `depth` levels of objects and arrays deep (the outer one is
/// level 1). None for anything RFC 8259 does not allow, and for a key written twice.
pub fn read(bytes: &[u8], depth: usize) -> Option<Value> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.starts_with('\u{feff}') {
        return None;
    }
    let mut r = Reader { b: text.as_bytes(), at: 0, depth };
    r.ws();
    let v = r.value(0)?;
    r.ws();
    if r.at != r.b.len() {
        return None;
    }
    Some(v)
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
    depth: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.at).copied()
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }
    fn eat(&mut self, c: u8) -> Option<()> {
        if self.peek() == Some(c) {
            self.at += 1;
            Some(())
        } else {
            None
        }
    }
    fn word(&mut self, w: &[u8]) -> Option<()> {
        if self.b[self.at..].starts_with(w) {
            self.at += w.len();
            Some(())
        } else {
            None
        }
    }
    fn value(&mut self, level: usize) -> Option<Value> {
        match self.peek()? {
            b'{' => {
                if level + 1 > self.depth {
                    return None;
                }
                self.at += 1;
                let mut out: Vec<(String, Value)> = Vec::new();
                self.ws();
                if self.eat(b'}').is_some() {
                    return Some(Value::Obj(out));
                }
                loop {
                    self.ws();
                    let k = self.string()?;
                    if out.iter().any(|(x, _)| *x == k) {
                        return None;
                    }
                    self.ws();
                    self.eat(b':')?;
                    self.ws();
                    let v = self.value(level + 1)?;
                    out.push((k, v));
                    self.ws();
                    if self.eat(b',').is_some() {
                        continue;
                    }
                    self.eat(b'}')?;
                    return Some(Value::Obj(out));
                }
            }
            b'[' => {
                if level + 1 > self.depth {
                    return None;
                }
                self.at += 1;
                let mut out = Vec::new();
                self.ws();
                if self.eat(b']').is_some() {
                    return Some(Value::Arr(out));
                }
                loop {
                    self.ws();
                    out.push(self.value(level + 1)?);
                    self.ws();
                    if self.eat(b',').is_some() {
                        continue;
                    }
                    self.eat(b']')?;
                    return Some(Value::Arr(out));
                }
            }
            b'"' => self.string().map(Value::Str),
            b't' => self.word(b"true").map(|_| Value::Bool(true)),
            b'f' => self.word(b"false").map(|_| Value::Bool(false)),
            b'n' => self.word(b"null").map(|_| Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }
    fn digits(&mut self) -> usize {
        let from = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - from
    }
    fn number(&mut self) -> Option<Value> {
        let from = self.at;
        let _ = self.eat(b'-');
        match self.peek()? {
            b'0' => self.at += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        if self.eat(b'.').is_some() && self.digits() == 0 {
            return None;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        Some(Value::Num(std::str::from_utf8(&self.b[from..self.at]).ok()?.to_string()))
    }
    fn hex4(&mut self) -> Option<u32> {
        let s = std::str::from_utf8(self.b.get(self.at..self.at + 4)?).ok()?;
        if !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        self.at += 4;
        u32::from_str_radix(s, 16).ok()
    }
    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            match c {
                b'"' => {
                    self.at += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.at += 1;
                    let e = self.peek()?;
                    self.at += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = if (0xd800..0xdc00).contains(&hi) {
                                // a high surrogate must be followed at once by an escaped low one
                                self.word(b"\\u")?;
                                let lo = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return None;
                                }
                                0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
                            } else if (0xdc00..0xe000).contains(&hi) {
                                return None;
                            } else {
                                hi
                            };
                            out.push(char::from_u32(code)?);
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                _ => {
                    // one whole UTF-8 character (the text is valid UTF-8 already)
                    let rest = std::str::from_utf8(&self.b[self.at..]).ok()?;
                    let ch = rest.chars().next()?;
                    out.push(ch);
                    self.at += ch.len_utf8();
                }
            }
        }
    }
}

/// `s` as a JSON string, quotes included: `"` and `\` escaped, control characters as `\u00XX`.
pub fn quote(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            // as JavaScript's JSON.stringify writes them, so both libraries send the same bytes
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{8}' => o.push_str("\\b"),
            '\u{c}' => o.push_str("\\f"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict() {
        assert!(read(br#"{"a":[1,2,{"b":null}]}"#, 4).is_some());
        assert!(read(br#"{"a":[1,2,{"b":[]}]}"#, 3).is_none());
        assert!(read(br#"{"a":1,"a":1}"#, 4).is_none());
        assert!(read(br#"{"a":1} "#, 4).is_some());
        assert!(read(br#"{"a":1} x"#, 4).is_none());
        assert!(read(b"{\"a\":\"\\ud83e\\udd8a\"}", 4).is_some());
        assert!(read(br#"{"a":"\udd8a"}"#, 4).is_none());
        assert!(read(br#"{"a":-0.5e-3}"#, 4).is_some());
        assert!(read(br#"{"a":.5}"#, 4).is_none());
        assert_eq!(read(br#"{"v":2}"#, 4).unwrap().get("v").unwrap().as_u64(), Some(2));
        assert_eq!(read(br#"{"v":2.0}"#, 4).unwrap().get("v").unwrap().as_u64(), None);
        assert_eq!(quote("a\"b\\c\u{1}"), "\"a\\\"b\\\\c\\u0001\"");
    }
}
