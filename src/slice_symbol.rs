struct Token<'a> {
    text: &'a str,
    offset: usize,
}

fn ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 128
}

fn ident_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && (ident_start(bytes[i]) || bytes[i].is_ascii_digit()) {
        i += 1;
    }
    i
}

fn raw_string_end(bytes: &[u8], start: usize) -> Result<Option<usize>, String> {
    let mut i = start;
    if matches!(bytes.get(i), Some(b'b' | b'c')) {
        i += 1;
    }
    if bytes.get(i) != Some(&b'r') {
        return Ok(None);
    }
    i += 1;
    let hashes = i;
    while bytes.get(i) == Some(&b'#') {
        i += 1;
    }
    let count = i - hashes;
    if bytes.get(i) != Some(&b'"') {
        return Ok(None);
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"'
            && bytes
                .get(i + 1..)
                .is_some_and(|tail| tail.len() >= count && tail[..count].iter().all(|&b| b == b'#'))
        {
            return Ok(Some(i + 1 + count));
        }
        i += 1;
    }
    Err("unterminated raw string".to_string())
}

fn quoted_end(bytes: &[u8], start: usize, quote: u8) -> Result<usize, String> {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b if b == quote => return Ok(i + 1),
            b'\n' if quote == b'\'' => break,
            _ => i += 1,
        }
    }
    Err("unterminated quoted literal".to_string())
}

fn tokens(text: &str) -> Result<Vec<Token<'_>>, String> {
    let bytes = text.as_bytes();
    let mut result = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if bytes[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return Err("unterminated block comment".to_string());
            }
            continue;
        }
        if let Some(end) = raw_string_end(bytes, i)? {
            i = end;
        } else if bytes[i] == b'"' {
            i = quoted_end(bytes, i, b'"')?;
        } else if bytes[i] == b'\'' {
            let next = i + 1;
            if bytes.get(next) == Some(&b'\\') {
                i = quoted_end(bytes, i, b'\'')?;
            } else if let Some(ch) = text[next..].chars().next() {
                let end = next + ch.len_utf8();
                if bytes.get(end) == Some(&b'\'') {
                    i = end + 1;
                } else if ident_start(bytes[next]) {
                    i = ident_end(bytes, next);
                } else {
                    return Err("invalid character literal or lifetime".to_string());
                }
            } else {
                return Err("unterminated character literal or lifetime".to_string());
            }
        } else if bytes[i..].starts_with(b"r#") && bytes.get(i + 2).is_some_and(|&b| ident_start(b))
        {
            i = ident_end(bytes, i + 2);
        } else if ident_start(bytes[i]) {
            i = ident_end(bytes, i);
        } else if bytes[i..].starts_with(b"->") || bytes[i..].starts_with(b"=>") {
            i += 2;
        } else {
            i += 1;
        }
        result.push(Token {
            text: &text[start..i],
            offset: start,
        });
        if result.len() > 1_000_000 {
            return Err("too many tokens to resolve symbol".to_string());
        }
    }
    Ok(result)
}

fn function_end(tokens: &[Token<'_>], mut i: usize) -> Result<usize, String> {
    let mut delimiters = Vec::new();
    let start = i;
    let mut parameters_started = false;
    while let Some(token) = tokens.get(i) {
        if !parameters_started && delimiters.is_empty() {
            match token.text {
                "(" => parameters_started = true,
                "<" if i == start => {}
                _ => return Err("invalid function signature".to_string()),
            }
        }
        match token.text {
            "{" if delimiters.is_empty() => {
                let mut depth = 1usize;
                for (j, token) in tokens.iter().enumerate().skip(i + 1) {
                    match token.text {
                        "{" => depth += 1,
                        "}" => {
                            depth -= 1;
                            if depth == 0 {
                                return Ok(j);
                            }
                        }
                        _ => {}
                    }
                }
                return Err("unterminated function body".to_string());
            }
            ";" if delimiters.is_empty() => return Ok(i),
            "(" => delimiters.push(")"),
            "[" => delimiters.push("]"),
            "{" => delimiters.push("}"),
            "<" if delimiters.is_empty() || delimiters.last() == Some(&">") => delimiters.push(">"),
            ")" | "]" | "}" | ">" if delimiters.last() == Some(&token.text) => {
                delimiters.pop();
            }
            ")" | "]" | "}" => return Err("unbalanced function signature".to_string()),
            _ => {}
        }
        i += 1;
    }
    Err("unterminated function signature".to_string())
}

fn line_at(text: &str, offset: usize) -> usize {
    text[..offset].bytes().filter(|&b| b == b'\n').count() + 1
}

pub(crate) fn resolve(text: &str, name: &str) -> Result<(usize, usize), String> {
    let name = name.strip_prefix("r#").unwrap_or(name);
    if name.is_empty()
        || !name.as_bytes()[0].is_ascii_alphabetic() && name.as_bytes()[0] != b'_'
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("invalid symbol name (expected an ASCII Rust identifier)".to_string());
    }
    let tokens = tokens(text)?;
    let mut matches = tokens.windows(2).enumerate().filter(|(_, pair)| {
        pair[0].text == "fn" && pair[1].text.strip_prefix("r#").unwrap_or(pair[1].text) == name
    });
    let Some((index, _)) = matches.next() else {
        return Err(format!("symbol '{name}' not found"));
    };
    if matches.next().is_some() {
        return Err(format!("ambiguous symbol '{name}' (multiple functions)"));
    }
    let end = function_end(&tokens, index + 2)?;
    Ok((
        line_at(text, tokens[index].offset),
        line_at(text, tokens[end].offset),
    ))
}

#[cfg(test)]
mod tests {
    use super::resolve;

    #[test]
    fn resolves_rust_functions_without_counting_literals_or_comments() {
        let text = r####"// fn target() {}
/* nested /* fn target() {} */ comment */
const S: &str = r###"fn target() { }"###;
fn target<'a>(s: &'a str) -> &'a str {
    let c = '}'; // }
    let s = r#"{ }"#;
    s
}
fn next() {}"####;
        assert_eq!(resolve(text, "target"), Ok((4, 8)));
    }

    #[test]
    fn rejects_missing_ambiguous_and_malformed_functions() {
        assert!(resolve("fn other() {}", "target")
            .unwrap_err()
            .contains("not found"));
        assert!(resolve("fn target() {}\nfn target() {}", "target")
            .unwrap_err()
            .contains("ambiguous"));
        assert!(resolve("fn target() {", "target")
            .unwrap_err()
            .contains("unterminated"));
        assert!(resolve("fn target() {}", "bad::name")
            .unwrap_err()
            .contains("invalid"));
        assert!(resolve("fn target() { /*", "target").is_err());
    }

    #[test]
    fn handles_signatures_and_declarations() {
        let text = "trait T {\n    fn call<'a, const N: usize>(x: &'a [u8; N]) -> &'a str;\n}\nfn other() -> A<{ 2 }> {\n    value\n}";
        assert_eq!(resolve(text, "call"), Ok((2, 2)));
        assert_eq!(resolve(text, "other"), Ok((4, 6)));
        assert_eq!(resolve("fn r#type() {}", "type"), Ok((1, 1)));
    }
}
