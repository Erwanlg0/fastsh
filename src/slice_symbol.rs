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
    let mut result = Vec::with_capacity((text.len() / 5).min(65_536));
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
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
        let raw_end = if matches!(bytes[i], b'r' | b'b' | b'c') {
            raw_string_end(bytes, i)?
        } else {
            None
        };
        if let Some(end) = raw_end {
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

fn closing_delimiter(token: &str) -> Option<&'static str> {
    match token {
        "(" => Some(")"),
        "[" => Some("]"),
        "{" => Some("}"),
        _ => None,
    }
}

fn group_end(tokens: &[Token<'_>], start: usize) -> Result<usize, String> {
    let mut expected = vec![closing_delimiter(tokens[start].text).ok_or("invalid delimiter")?];
    for (i, token) in tokens.iter().enumerate().skip(start + 1) {
        if let Some(close) = closing_delimiter(token.text) {
            expected.push(close);
        } else if matches!(token.text, ")" | "]" | "}") {
            if expected.pop() != Some(token.text) {
                return Err("unbalanced delimiters".to_string());
            }
            if expected.is_empty() {
                return Ok(i);
            }
        }
    }
    Err("unterminated delimiter group".to_string())
}

fn macro_name(token: &str) -> bool {
    let name = token.strip_prefix("r#").unwrap_or(token);
    name.as_bytes().first().is_some_and(|&b| ident_start(b))
        && !matches!(
            token,
            "return"
                | "break"
                | "continue"
                | "yield"
                | "if"
                | "else"
                | "while"
                | "for"
                | "in"
                | "match"
                | "let"
                | "const"
                | "unsafe"
                | "async"
                | "loop"
                | "move"
                | "mut"
                | "ref"
                | "as"
                | "dyn"
        )
}

fn macro_group(tokens: &[Token<'_>], bang: usize) -> Option<usize> {
    if tokens[bang].text != "!" {
        return None;
    }
    let previous = bang.checked_sub(1).and_then(|i| tokens.get(i))?;
    if !macro_name(previous.text) {
        return None;
    }
    let start = if previous.text == "macro_rules" {
        bang + 2
    } else {
        bang + 1
    };
    tokens
        .get(start)
        .and_then(|t| closing_delimiter(t.text))
        .map(|_| start)
}

fn declaration_start(tokens: &[Token<'_>], mut i: usize) -> usize {
    while i > 0 {
        match tokens[i - 1].text {
            "pub" | "async" | "unsafe" | "const" | "extern" | "default" | "safe" => i -= 1,
            abi if abi.starts_with('"') && i >= 2 && tokens[i - 2].text == "extern" => i -= 2,
            ")" => {
                let mut depth = 1usize;
                let mut j = i - 1;
                while j > 0 && depth > 0 {
                    j -= 1;
                    match tokens[j].text {
                        ")" => depth += 1,
                        "(" => depth -= 1,
                        _ => {}
                    }
                }
                if depth != 0 || j == 0 || tokens[j - 1].text != "pub" {
                    break;
                }
                let scope: Vec<_> = tokens[j + 1..i - 1].iter().map(|t| t.text).collect();
                if !matches!(scope.as_slice(), ["crate" | "super" | "self"] | ["in", ..]) {
                    break;
                }
                i = j - 1;
            }
            _ => break,
        }
    }
    i
}

fn function_end(tokens: &[Token<'_>], mut i: usize) -> Result<usize, String> {
    let mut delimiters = Vec::new();
    let start = i;
    let mut parameters_started = false;
    let mut parameters_complete = false;
    let mut suffix_checked = false;
    while let Some(token) = tokens.get(i) {
        if delimiters.is_empty()
            && token.text == "fn"
            && tokens.get(i + 1).is_some_and(|t| t.text != "(")
        {
            return Err("unterminated function signature".to_string());
        }
        if macro_group(tokens, i).is_some() {
            return Err("macro in function signature is unsupported".to_string());
        }
        if parameters_complete && !suffix_checked {
            if !matches!(token.text, "->" | "where" | "{" | ";") {
                return Err("invalid function signature".to_string());
            }
            suffix_checked = true;
        }
        if matches!(token.text, "{" | ";")
            && i > start
            && matches!(tokens[i - 1].text, "->" | "where")
        {
            return Err("incomplete function signature".to_string());
        }
        if !parameters_started && delimiters.is_empty() {
            match token.text {
                "(" => parameters_started = true,
                "<" if i == start => {}
                _ => return Err("invalid function signature".to_string()),
            }
        }
        match token.text {
            "{" if delimiters.is_empty() => {
                return group_end(tokens, i);
            }
            ";" if delimiters.is_empty() => return Ok(i),
            "(" => delimiters.push(")"),
            "[" => delimiters.push("]"),
            "{" => delimiters.push("}"),
            "<" if delimiters.is_empty() || delimiters.last() == Some(&">") => delimiters.push(">"),
            ")" | "]" | "}" | ">" if delimiters.last() == Some(&token.text) => {
                delimiters.pop();
                if parameters_started && !parameters_complete && delimiters.is_empty() {
                    parameters_complete = true;
                }
            }
            ")" | "]" | "}" | ">" if delimiters.is_empty() => {
                return Err("unbalanced function signature".to_string());
            }
            ")" | "]" | "}" => return Err("unbalanced function signature".to_string()),
            _ => {}
        }
        i += 1;
    }
    Err("unterminated function signature".to_string())
}

fn line_at(text: &str, offset: usize) -> usize {
    memchr::memchr_iter(b'\n', &text.as_bytes()[..offset]).count() + 1
}

pub(crate) fn resolve(text: &str, name: &str) -> Result<(usize, usize), String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let name = name.strip_prefix("r#").unwrap_or(name);
    if name.is_empty()
        || !name.as_bytes()[0].is_ascii_alphabetic() && name.as_bytes()[0] != b'_'
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("invalid symbol name (expected an ASCII Rust identifier)".to_string());
    }
    let tokens = tokens(text)?;
    let mut found = None;
    let mut i = 0;
    while i < tokens.len() {
        if let Some(start) = macro_group(&tokens, i) {
            i = group_end(&tokens, start)? + 1;
            continue;
        }
        if tokens[i].text == "#" {
            let start = i + 1 + usize::from(tokens.get(i + 1).is_some_and(|t| t.text == "!"));
            if tokens.get(start).is_some_and(|t| t.text == "[") {
                i = group_end(&tokens, start)? + 1;
                continue;
            }
        }
        if tokens[i].text == "fn"
            && tokens
                .get(i + 1)
                .is_some_and(|t| t.text.strip_prefix("r#").unwrap_or(t.text) == name)
            && found.replace(i).is_some()
        {
            return Err(format!("ambiguous symbol '{name}' (multiple functions)"));
        }
        i += 1;
    }
    let index = found.ok_or_else(|| format!("symbol '{name}' not found"))?;
    let end = function_end(&tokens, index + 2)?;
    Ok((
        line_at(text, tokens[declaration_start(&tokens, index)].offset),
        line_at(text, tokens[end].offset),
    ))
}

#[cfg(test)]
mod tests {
    use super::resolve;

    #[test]
    fn skips_macro_and_attribute_token_trees() {
        let text = r####"macro_rules! example {
    () => { fn target() {} };
}
stringify!(fn target() {});
quote! { nested!([fn target() {}]) }
#[some_attribute(fn target() {})]
fn target() {
    real_work();
}"####;
        assert_eq!(resolve(text, "target"), Ok((7, 9)));
        assert!(resolve("quote! { fn target() {} }", "target")
            .unwrap_err()
            .contains("not found"));
        assert!(resolve("quote! { [) } fn target() {}", "target")
            .unwrap_err()
            .contains("unbalanced"));
    }

    #[test]
    fn includes_default_specialization_modifier() {
        let text = "impl Trait for Type {\n    default\n    fn target() {}\n}";
        assert_eq!(resolve(text, "target"), Ok((2, 3)));
    }

    #[test]
    fn includes_safe_foreign_function_modifier() {
        let text = "unsafe extern \"C\" {\n    safe\n    fn target();\n}";
        assert_eq!(resolve(text, "target"), Ok((2, 3)));
    }

    #[test]
    fn includes_multiline_modifiers_but_excludes_preceding_attributes_and_docs() {
        let text =
            "/// docs\n#[inline]\npub(\ncrate\n)\nconst\nunsafe\nextern \"C\"\nfn target() {}\n";
        assert_eq!(resolve(text, "target"), Ok((3, 9)));
        assert_eq!(resolve("pub\nasync\nfn target() {}", "target"), Ok((1, 3)));
        assert_eq!(
            resolve("pub(in crate::module)\nfn target() {}", "target"),
            Ok((1, 2))
        );
    }

    #[test]
    fn handles_labels_unicode_escapes_bytes_and_raw_strings() {
        let text = r####"fn target<'a>(s: &'a str) -> &'a str {
    'outer: loop {
        let _ = ('é', '\'', '\\', '\u{1f600}', b'\xff');
        let _ = (b"}", br###"{ fn target() {} }"###, r#"}"#);
        break 'outer;
    }
    s
}"####;
        assert_eq!(resolve(text, "target"), Ok((1, 8)));
        assert!(resolve("fn target() -> make_type!{ T } {}", "target").is_err());
        assert!(resolve("fn target() { (] }", "target").is_err());
        assert!(resolve("fn target<T() {}", "target").is_err());
    }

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
        assert!(resolve("fn target() -> u8\nfn other() -> u8 { 42 }", "target").is_err());
        let text = "trait T {\n    fn call<'a, const N: usize>(x: &'a [u8; N]) -> &'a str;\n}\nfn other() -> A<{ 2 }> {\n    value\n}";
        assert_eq!(resolve(text, "call"), Ok((2, 2)));
        assert_eq!(resolve(text, "other"), Ok((4, 6)));
        assert_eq!(resolve("fn r#type() {}", "type"), Ok((1, 1)));
    }
}
