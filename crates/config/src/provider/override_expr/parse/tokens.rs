use super::{Kind, ParseError, Parsed, Token};

pub(super) fn lex(source: &str) -> Parsed<Vec<Token>> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let byte = bytes[pos];
        if byte.is_ascii_whitespace() {
            pos += 1;
            continue;
        }
        if byte == b'#' {
            break;
        }
        let start = pos;
        let (kind, len) = match byte {
            b'.' => (Kind::Dot, 1),
            b'(' => (Kind::LParen, 1),
            b')' => (Kind::RParen, 1),
            b'[' => (Kind::LBracket, 1),
            b']' => (Kind::RBracket, 1),
            b'{' => (Kind::LBrace, 1),
            b'}' => (Kind::RBrace, 1),
            b',' => (Kind::Comma, 1),
            b';' => (Kind::Semicolon, 1),
            b':' => (Kind::Colon, 1),
            b'%' => (Kind::Modulo, 1),
            b'|' => {
                if next_byte(bytes, pos, b'=') {
                    (Kind::UpdateAssign, 2)
                } else {
                    (Kind::Pipe, 1)
                }
            }
            b'+' => assignment_or(bytes, pos, Kind::AddAssign, Kind::Plus),
            b'-' => assignment_or(bytes, pos, Kind::SubAssign, Kind::Minus),
            b'*' => assignment_or(bytes, pos, Kind::MulAssign, Kind::Star),
            b'/' => {
                if next_byte(bytes, pos, b'/') {
                    (Kind::Alt, 2)
                } else {
                    (Kind::Slash, 1)
                }
            }
            b'=' => {
                if next_byte(bytes, pos, b'=') {
                    (Kind::Equal, 2)
                } else {
                    (Kind::Assign, 1)
                }
            }
            b'!' if next_byte(bytes, pos, b'=') => (Kind::NotEqual, 2),
            b'<' if next_byte(bytes, pos, b'=') => (Kind::LessEqual, 2),
            b'<' => (Kind::Less, 1),
            b'>' if next_byte(bytes, pos, b'=') => (Kind::GreaterEqual, 2),
            b'>' => (Kind::Greater, 1),
            b'~' => (Kind::Ident, 1),
            b'"' => {
                let end = scan_string(source, pos)?;
                pos = end;
                tokens.push(Token {
                    kind: Kind::String,
                    text: source[start..end].to_owned(),
                });
                continue;
            }
            b'0'..=b'9' => {
                let end = scan_number(source, pos);
                pos = end;
                tokens.push(Token {
                    kind: Kind::Number,
                    text: source[start..end].to_owned(),
                });
                continue;
            }
            _ => {
                if !identifier_start(source, pos) {
                    return Err(ParseError::invalid(format!(
                        "unexpected {:?} at column {}",
                        source[pos..].chars().next().unwrap_or_default(),
                        pos + 1
                    )));
                }
                let end = scan_identifier(source, pos);
                pos = end;
                tokens.push(Token {
                    kind: Kind::Ident,
                    text: source[start..end].to_owned(),
                });
                continue;
            }
        };
        tokens.push(Token {
            kind,
            text: source[start..start + len].to_owned(),
        });
        pos += len;
    }
    tokens.push(Token {
        kind: Kind::Eof,
        text: String::new(),
    });
    Ok(tokens)
}

fn next_byte(bytes: &[u8], pos: usize, wanted: u8) -> bool {
    bytes.get(pos + 1) == Some(&wanted)
}

fn assignment_or(bytes: &[u8], pos: usize, assign: Kind, plain: Kind) -> (Kind, usize) {
    if next_byte(bytes, pos, b'=') {
        (assign, 2)
    } else {
        (plain, 1)
    }
}

fn identifier_start(source: &str, pos: usize) -> bool {
    source
        .get(pos..)
        .and_then(|rest| rest.chars().next())
        .is_some_and(|ch| ch == '_' || ch.is_alphabetic())
}

fn scan_identifier(source: &str, start: usize) -> usize {
    source[start..]
        .find(|ch: char| ch != '_' && ch != '-' && !ch.is_alphanumeric())
        .map_or(source.len(), |end| start + end)
}

fn scan_number(source: &str, start: usize) -> usize {
    let bytes = source.as_bytes();
    let mut end = start;
    if bytes.get(end) == Some(&b'0') && matches!(bytes.get(end + 1), Some(b'x' | b'X')) {
        end += 2;
        while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
            end += 1;
        }
        return end;
    }
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if bytes.get(end) == Some(&b'.') && bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
        end += 1;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
    }
    if matches!(bytes.get(end), Some(b'e' | b'E')) {
        let mut next = end + 1;
        if matches!(bytes.get(next), Some(b'+' | b'-')) {
            next += 1;
        }
        if bytes.get(next).is_some_and(u8::is_ascii_digit) {
            end = next;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
        }
    }
    end
}

fn scan_string(source: &str, start: usize) -> Parsed<usize> {
    let bytes = source.as_bytes();
    let mut pos = start + 1;
    while pos < bytes.len() {
        match bytes[pos] {
            b'\\' => pos += 2,
            b'"' => return Ok(pos + 1),
            _ => pos += 1,
        }
    }
    Err(ParseError::invalid("incomplete expression string"))
}

pub(super) fn interpolation_end(raw: &str, start: usize) -> Parsed<usize> {
    let bytes = raw.as_bytes();
    let mut pos = start;
    let mut depth = 0usize;
    while pos < bytes.len() {
        match bytes[pos] {
            b'\\' => pos += 2,
            b'"' => {
                pos += 1;
                while pos < bytes.len() {
                    if bytes[pos] == b'\\' {
                        pos += 2;
                        continue;
                    }
                    if bytes[pos] == b'"' {
                        break;
                    }
                    pos += 1;
                }
                pos += 1;
            }
            b'(' => {
                depth += 1;
                pos += 1;
            }
            b')' => {
                if depth == 0 {
                    return Ok(pos);
                }
                depth -= 1;
                pos += 1;
            }
            _ => pos += 1,
        }
    }
    Err(ParseError::invalid("unterminated interpolation"))
}

pub(super) fn string_body(raw: &str) -> Parsed<&str> {
    raw.strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .ok_or_else(|| ParseError::invalid("incomplete expression string"))
}

pub(super) fn decode_string(raw: &str) -> Parsed<String> {
    decode_body(string_body(raw)?)
}

pub(super) fn decode_body(body: &str) -> Parsed<String> {
    let mut value = String::new();
    let mut escaped = false;
    for ch in body.chars() {
        if escaped {
            escaped = false;
            match ch {
                '"' => value.push('"'),
                'n' => value.push('\n'),
                '\\' => value.push('\\'),
                other => {
                    value.push('\\');
                    value.push(other);
                }
            }
        } else if ch == '\\' {
            escaped = true;
        } else {
            value.push(ch);
        }
    }
    if escaped {
        return Err(ParseError::invalid("invalid string escape"));
    }
    Ok(value)
}
