#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgType {
    /// Boolean / countable switch (`-a`, `--raw`).
    Flag,
    /// Required string value (`--opt=val`, `--opt val`, `-oval`, `-o val`, or trailing in cluster `-sf1`).
    Str,
    /// Two-argument option (`--arg <name> <val>`, `--argjson <name> <val>`). Consumes the next two argv tokens verbatim.
    Pair,
    /// Optional attached string value (`-i`, `-i.bak`, `--in-place`, `--in-place=.bak`).
    /// Does NOT consume the following argv token (empty string `""` when bare).
    OptStr,
    /// Bounded `usize` (`min..=max`). Accepts ASCII digits ONLY (`!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())`);
    /// rejects leading `+`/`-`, non-digits, overflow, and out-of-range values.
    Usize { min: usize, max: usize },
    /// Bounded `u64` (`min..=max`). Accepts ASCII digits ONLY (`!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())`);
    /// rejects leading `+`/`-`, non-digits, overflow, and out-of-range values.
    U64 { min: u64, max: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagSpec {
    pub id: &'static str,
    pub short: Option<char>,
    pub long: Option<&'static str>,
    pub long_aliases: &'static [&'static str],
    pub arg_type: ArgType,
}

impl FlagSpec {
    pub const fn flag(id: &'static str, short: Option<char>, long: Option<&'static str>) -> Self {
        Self {
            id,
            short,
            long,
            long_aliases: &[],
            arg_type: ArgType::Flag,
        }
    }

    pub const fn str(id: &'static str, short: Option<char>, long: Option<&'static str>) -> Self {
        Self {
            id,
            short,
            long,
            long_aliases: &[],
            arg_type: ArgType::Str,
        }
    }

    pub const fn opt_str(
        id: &'static str,
        short: Option<char>,
        long: Option<&'static str>,
    ) -> Self {
        Self {
            id,
            short,
            long,
            long_aliases: &[],
            arg_type: ArgType::OptStr,
        }
    }

    pub const fn usize_range(
        id: &'static str,
        short: Option<char>,
        long: Option<&'static str>,
        min: usize,
        max: usize,
    ) -> Self {
        Self {
            id,
            short,
            long,
            long_aliases: &[],
            arg_type: ArgType::Usize { min, max },
        }
    }

    pub const fn u64_range(
        id: &'static str,
        short: Option<char>,
        long: Option<&'static str>,
        min: u64,
        max: u64,
    ) -> Self {
        Self {
            id,
            short,
            long,
            long_aliases: &[],
            arg_type: ArgType::U64 { min, max },
        }
    }

    pub const fn with_aliases(self, long_aliases: &'static [&'static str]) -> Self {
        Self {
            long_aliases,
            ..self
        }
    }

    pub const fn pair(id: &'static str, short: Option<char>, long: Option<&'static str>) -> Self {
        Self {
            id,
            short,
            long,
            long_aliases: &[],
            arg_type: ArgType::Pair,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParseOptions {
    /// Stop flag parsing at the first positional token (needed for `xargs -0r rm -rf` and `env -i FOO=1 rg -i pat`).
    pub stop_at_first_positional: bool,
    /// Accept `-NUM` shorthand (all ASCII digits after `-`, e.g., `head -20`, `tail -5`) and record it in `dash_number()`.
    pub allow_dash_number: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedValue {
    Flag,
    Str(String),
    Pair(String, String),
    Usize(usize),
    U64(u64),
}

#[derive(Debug, Clone)]
pub struct ParsedArgs {
    occurrences: Vec<(&'static str, ParsedValue)>,
    positionals: Vec<String>,
    dash_number: Option<String>,
}

impl ParsedArgs {
    pub fn has(&self, id: &str) -> bool {
        self.occurrences.iter().any(|(occ_id, _)| *occ_id == id)
    }

    pub fn last_str(&self, id: &str) -> Option<&str> {
        self.occurrences.iter().rev().find_map(|(occ_id, val)| {
            if *occ_id == id {
                if let ParsedValue::Str(s) = val {
                    return Some(s.as_str());
                }
            }
            None
        })
    }

    pub fn strs(&self, id: &str) -> Vec<&str> {
        self.occurrences
            .iter()
            .filter_map(|(occ_id, val)| {
                if *occ_id == id {
                    if let ParsedValue::Str(s) = val {
                        return Some(s.as_str());
                    }
                }
                None
            })
            .collect()
    }

    pub fn last_usize(&self, id: &str) -> Option<usize> {
        self.occurrences.iter().rev().find_map(|(occ_id, val)| {
            if *occ_id == id {
                if let ParsedValue::Usize(n) = val {
                    return Some(*n);
                }
            }
            None
        })
    }

    pub fn last_u64(&self, id: &str) -> Option<u64> {
        self.occurrences.iter().rev().find_map(|(occ_id, val)| {
            if *occ_id == id {
                if let ParsedValue::U64(n) = val {
                    return Some(*n);
                }
            }
            None
        })
    }

    /// Returns whichever `id` in `ids` appeared last in argv (handles `rg -i -s` vs `rg -s -i`, `rg -n -N`, `nl -ba -bt`).
    pub fn last_of<'a>(&self, ids: &[&'a str]) -> Option<&'a str> {
        self.occurrences
            .iter()
            .rev()
            .find_map(|(occ_id, _)| ids.iter().copied().find(|candidate| candidate == occ_id))
    }

    /// Iterate all matched `(id, &ParsedValue)` in exact argv order.
    pub fn occurrences(&self) -> impl Iterator<Item = (&str, &ParsedValue)> {
        self.occurrences.iter().map(|(id, val)| (*id, val))
    }

    pub fn positionals(&self) -> &[String] {
        &self.positionals
    }

    pub fn into_positionals(self) -> Vec<String> {
        self.positionals
    }

    /// Value of `-NUM` shorthand when `ParseOptions::allow_dash_number` is true (e.g., `"20"` for `head -20`).
    pub fn dash_number(&self) -> Option<&str> {
        self.dash_number.as_deref()
    }
}

pub struct PosixArgParser;

fn parse_ascii_usize(
    cmd_name: &str,
    flag_label: &str,
    val: &str,
    min: usize,
    max: usize,
) -> Result<usize, String> {
    if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = val.parse::<usize>() {
            if n >= min && n <= max {
                return Ok(n);
            }
        }
    }
    Err(format!(
        "{cmd_name}: invalid {flag_label} '{val}' (expected {min}..={max})"
    ))
}

fn parse_ascii_u64(
    cmd_name: &str,
    flag_label: &str,
    val: &str,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = val.parse::<u64>() {
            if n >= min && n <= max {
                return Ok(n);
            }
        }
    }
    Err(format!(
        "{cmd_name}: invalid {flag_label} '{val}' (expected {min}..={max})"
    ))
}

fn parse_value(
    cmd_name: &str,
    flag_label: &str,
    arg_type: ArgType,
    val: &str,
) -> Result<ParsedValue, String> {
    match arg_type {
        ArgType::Flag => Ok(ParsedValue::Flag),
        ArgType::Str | ArgType::OptStr => Ok(ParsedValue::Str(val.to_string())),
        ArgType::Usize { min, max } => {
            parse_ascii_usize(cmd_name, flag_label, val, min, max).map(ParsedValue::Usize)
        }
        ArgType::U64 { min, max } => {
            parse_ascii_u64(cmd_name, flag_label, val, min, max).map(ParsedValue::U64)
        }
        ArgType::Pair => unreachable!("Pair options are consumed directly in PosixArgParser::parse"),
    }
}

fn find_long_spec<'a>(specs: &'a [FlagSpec], name: &str) -> Option<&'a FlagSpec> {
    specs
        .iter()
        .find(|s| s.long == Some(name) || s.long_aliases.contains(&name))
}

fn find_short_spec(specs: &[FlagSpec], ch: char) -> Option<&FlagSpec> {
    specs.iter().find(|s| s.short == Some(ch))
}

/// Whether `text` refers to a regex group: `$1`, `$name` or `${name}`. `$$` is a plain dollar.
fn names_a_group(text: &str) -> bool {
    let text = text.replace("$$", "");
    let mut parts = text.split('$').skip(1);
    parts.any(|p| {
        let name = p.strip_prefix('{').map_or(p, |b| b.split_once('}').map_or("", |b| b.0));
        name.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
    })
}

impl PosixArgParser {
    pub fn parse(
        cmd_name: &str,
        specs: &[FlagSpec],
        args: &[String],
        opts: ParseOptions,
    ) -> Result<ParsedArgs, String> {
        let mut occurrences = Vec::new();
        let mut positionals = Vec::new();
        let mut dash_number = None;

        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                positionals.extend(args[i + 1..].iter().cloned());
                break;
            }
            if arg == "-" || !arg.starts_with('-') {
                if opts.stop_at_first_positional {
                    positionals.extend(args[i..].iter().cloned());
                    break;
                }
                positionals.push(arg.clone());
                i += 1;
                continue;
            }

            if opts.allow_dash_number
                && arg.len() > 1
                && arg[1..].bytes().all(|b| b.is_ascii_digit())
            {
                let num_str = &arg[1..];
                let _ = parse_ascii_usize(cmd_name, arg, num_str, 0, usize::MAX)?;
                dash_number = Some(num_str.to_string());
                i += 1;
                continue;
            }

            if let Some(body) = arg.strip_prefix("--") {
                let (name, eq_val) = match body.split_once('=') {
                    Some((n, v)) => (n, Some(v)),
                    None => (body, None),
                };
                if name.is_empty() {
                    return Err(format!("{cmd_name}: unsupported flag '{arg}'"));
                }
                let Some(spec) = find_long_spec(specs, name) else {
                    return Err(format!("{cmd_name}: unsupported flag '{arg}'"));
                };
                let flag_label = format!("--{name}");
                match spec.arg_type {
                    ArgType::Flag => {
                        if eq_val.is_some() {
                            return Err(format!(
                                "{cmd_name}: option '--{name}' doesn't allow an argument"
                            ));
                        }
                        occurrences.push((spec.id, ParsedValue::Flag));
                    }
                    ArgType::OptStr => {
                        let val = eq_val.unwrap_or("");
                        occurrences.push((spec.id, ParsedValue::Str(val.to_string())));
                    }
                    ArgType::Str | ArgType::Usize { .. } | ArgType::U64 { .. } => {
                        let val = match eq_val {
                            Some(v) => v,
                            None => {
                                i += 1;
                                args.get(i).map(|s| s.as_str()).ok_or_else(|| {
                                    format!("{cmd_name}: '--{name}' requires a value")
                                })?
                            }
                        };
                        let parsed = parse_value(cmd_name, &flag_label, spec.arg_type, val)?;
                        occurrences.push((spec.id, parsed));
                    }
                    ArgType::Pair => {
                        if eq_val.is_some() {
                            return Err(format!(
                                "{cmd_name}: option '--{name}' takes 2 separate arguments (<name> <value>)"
                            ));
                        }
                        let k = args.get(i + 1).ok_or_else(|| {
                            format!("{cmd_name}: '--{name}' requires 2 arguments")
                        })?;
                        let v = args.get(i + 2).ok_or_else(|| {
                            format!("{cmd_name}: '--{name}' requires 2 arguments")
                        })?;
                        occurrences.push((spec.id, ParsedValue::Pair(k.clone(), v.clone())));
                        i += 2;
                    }
                }
                i += 1;
                continue;
            }

            // Short options / clusters (`-abc`, `-0r`, `-sf1`, `-i.bak`, `-vOFS=\t`)
            let rest = &arg[1..];
            let is_cluster = rest.chars().count() > 1;
            for (byte_idx, ch) in rest.char_indices() {
                let Some(spec) = find_short_spec(specs, ch) else {
                    if is_cluster {
                        return Err(format!(
                            "{cmd_name}: unsupported flag '-{ch}' in '-{rest}'"
                        ));
                    }
                    return Err(format!("{cmd_name}: unsupported flag '-{ch}'"));
                };
                let next_byte_offset = byte_idx + ch.len_utf8();
                let flag_label = format!("-{ch}");
                match spec.arg_type {
                    // `rg -r` replaces matches, `grep -r` walks folders, and callers mix the two
                    // up. A value such as `$1` can only be a replacement.
                    ArgType::Flag
                        if cmd_name == "rg"
                            && ch == 'r'
                            && next_byte_offset == rest.len()
                            && args.get(i + 1).is_some_and(|v| names_a_group(v)) =>
                    {
                        i += 1;
                        occurrences.push(("replace", ParsedValue::Str(args[i].clone())));
                        break;
                    }
                    ArgType::Flag => {
                        occurrences.push((spec.id, ParsedValue::Flag));
                    }
                    ArgType::OptStr => {
                        if next_byte_offset < rest.len() {
                            let val = &rest[next_byte_offset..];
                            occurrences.push((spec.id, ParsedValue::Str(val.to_string())));
                            break;
                        } else {
                            occurrences.push((spec.id, ParsedValue::Str(String::new())));
                        }
                    }
                    ArgType::Str | ArgType::Usize { .. } | ArgType::U64 { .. } => {
                        let val = if next_byte_offset < rest.len() {
                            &rest[next_byte_offset..]
                        } else {
                            i += 1;
                            args.get(i).map(|s| s.as_str()).ok_or_else(|| {
                                format!("{cmd_name}: '-{ch}' requires a value")
                            })?
                        };
                        let parsed = parse_value(cmd_name, &flag_label, spec.arg_type, val)?;
                        occurrences.push((spec.id, parsed));
                        break;
                    }
                    ArgType::Pair => {
                        let (k, v, advance) = if next_byte_offset < rest.len() {
                            let v = args.get(i + 1).ok_or_else(|| {
                                format!("{cmd_name}: '-{ch}' requires 2 arguments")
                            })?;
                            (rest[next_byte_offset..].to_string(), v.clone(), 1usize)
                        } else {
                            let k = args.get(i + 1).ok_or_else(|| {
                                format!("{cmd_name}: '-{ch}' requires 2 arguments")
                            })?;
                            let v = args.get(i + 2).ok_or_else(|| {
                                format!("{cmd_name}: '-{ch}' requires 2 arguments")
                            })?;
                            (k.clone(), v.clone(), 2usize)
                        };
                        occurrences.push((spec.id, ParsedValue::Pair(k, v)));
                        i += advance;
                        break;
                    }
                }
            }
            i += 1;
        }

        Ok(ParsedArgs {
            occurrences,
            positionals,
            dash_number,
        })
    }

    /// Formats concise POSIX/GNU-style usage help from declarative `FlagSpec` entries.
    pub fn format_usage(
        cmd_name: &str,
        synopsis: &str,
        description: &str,
        specs: &[FlagSpec],
    ) -> String {
        let mut out = format!("usage: {cmd_name}");
        if !synopsis.is_empty() {
            out.push(' ');
            out.push_str(synopsis);
        }
        out.push('\n');
        if !description.is_empty() {
            out.push_str(description);
            out.push('\n');
        }
        if !specs.is_empty() {
            out.push_str("options:\n");
            for spec in specs {
                let mut lhs = String::from("  ");
                match (spec.short, spec.long) {
                    (Some(s), Some(l)) => {
                        lhs.push('-');
                        lhs.push(s);
                        lhs.push_str(", --");
                        lhs.push_str(l);
                    }
                    (Some(s), None) => {
                        lhs.push('-');
                        lhs.push(s);
                    }
                    (None, Some(l)) => {
                        lhs.push_str("    --");
                        lhs.push_str(l);
                    }
                    (None, None) => continue,
                }
                match spec.arg_type {
                    ArgType::Flag => {}
                    ArgType::Str => lhs.push_str(" <val>"),
                    ArgType::Pair => lhs.push_str(" <name> <val>"),
                    ArgType::OptStr => lhs.push_str("[=<val>]"),
                    ArgType::Usize { .. } | ArgType::U64 { .. } => lhs.push_str(" <n>"),
                }
                if !spec.long_aliases.is_empty() {
                    lhs.push_str(" (aliases: ");
                    for (idx, a) in spec.long_aliases.iter().enumerate() {
                        if idx > 0 {
                            lhs.push_str(", ");
                        }
                        lhs.push_str("--");
                        lhs.push_str(a);
                    }
                    lhs.push(')');
                }
                out.push_str(&lhs);
                out.push('\n');
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn short_clusters_and_attached_values() {
        let specs = [
            FlagSpec::flag("a", Some('a'), None),
            FlagSpec::flag("b", Some('b'), None),
            FlagSpec::flag("c", Some('c'), None),
            FlagSpec::flag("zero", Some('0'), None),
            FlagSpec::flag("r", Some('r'), None),
            FlagSpec::flag("i", Some('i'), None),
            FlagSpec::flag("s", Some('s'), None),
            FlagSpec::str("f", Some('f'), None),
        ];

        let p = PosixArgParser::parse("test", &specs, &s(&["-abc", "file"]), ParseOptions::default())
            .unwrap();
        assert!(p.has("a") && p.has("b") && p.has("c"));
        assert_eq!(p.positionals(), &["file"]);

        let p = PosixArgParser::parse("xargs", &specs, &s(&["-0r"]), ParseOptions::default()).unwrap();
        assert!(p.has("zero") && p.has("r"));

        let p = PosixArgParser::parse("cp", &specs, &s(&["-ai", "src", "dst"]), ParseOptions::default())
            .unwrap();
        assert!(p.has("a") && p.has("i"));
        assert_eq!(p.positionals(), &["src", "dst"]);

        let p = PosixArgParser::parse("cut", &specs, &s(&["-sf1", "data.txt"]), ParseOptions::default())
            .unwrap();
        assert!(p.has("s"));
        assert_eq!(p.last_str("f"), Some("1"));
        assert_eq!(p.positionals(), &["data.txt"]);
    }

    #[test]
    fn attached_and_spaced_short_values() {
        let specs = [
            FlagSpec::usize_range("n", Some('n'), Some("lines"), 0, usize::MAX),
            FlagSpec::str("b", Some('b'), Some("bytes")),
            FlagSpec::usize_range("C", Some('C'), Some("context"), 0, usize::MAX),
            FlagSpec::str("v", Some('v'), None),
        ];

        let p = PosixArgParser::parse("head", &specs, &s(&["-n5"]), ParseOptions::default()).unwrap();
        assert_eq!(p.last_usize("n"), Some(5));

        let p = PosixArgParser::parse("head", &specs, &s(&["-n", "5"]), ParseOptions::default()).unwrap();
        assert_eq!(p.last_usize("n"), Some(5));

        let p = PosixArgParser::parse("cut", &specs, &s(&["-b1-5"]), ParseOptions::default()).unwrap();
        assert_eq!(p.last_str("b"), Some("1-5"));

        let p = PosixArgParser::parse("slice", &specs, &s(&["-C5"]), ParseOptions::default()).unwrap();
        assert_eq!(p.last_usize("C"), Some(5));

        let p = PosixArgParser::parse("nl", &specs, &s(&["-ba"]), ParseOptions::default()).unwrap();
        assert_eq!(p.last_str("b"), Some("a"));

        let p = PosixArgParser::parse("awk", &specs, &s(&["-v", "OFS=\t"]), ParseOptions::default()).unwrap();
        assert_eq!(p.last_str("v"), Some("OFS=\t"));

        let p = PosixArgParser::parse("awk", &specs, &s(&["-vOFS=\t", "-vX=1"]), ParseOptions::default())
            .unwrap();
        assert_eq!(p.strs("v"), vec!["OFS=\t", "X=1"]);
    }

    #[test]
    fn optional_values_do_not_consume_next_token() {
        let specs = [
            FlagSpec::opt_str("in_place", Some('i'), Some("in-place")),
            FlagSpec::flag("extended", Some('E'), None),
            FlagSpec::opt_str("color", None, Some("color")),
        ];

        let p = PosixArgParser::parse("sed", &specs, &s(&["-i", "s/a/b/", "file.txt"]), ParseOptions::default())
            .unwrap();
        assert_eq!(p.last_str("in_place"), Some(""));
        assert_eq!(p.positionals(), &["s/a/b/", "file.txt"]);

        let p = PosixArgParser::parse(
            "sed",
            &specs,
            &s(&["-i.bak", "s/a/b/", "file.txt"]),
            ParseOptions::default(),
        )
        .unwrap();
        assert_eq!(p.last_str("in_place"), Some(".bak"));
        assert_eq!(p.positionals(), &["s/a/b/", "file.txt"]);

        let p = PosixArgParser::parse(
            "sed",
            &specs,
            &s(&["-Ei", "s/a/b/", "file.txt"]),
            ParseOptions::default(),
        )
        .unwrap();
        assert!(p.has("extended"));
        assert_eq!(p.last_str("in_place"), Some(""));
        assert_eq!(p.positionals(), &["s/a/b/", "file.txt"]);

        let p = PosixArgParser::parse(
            "sed",
            &specs,
            &s(&["--in-place", "s/a/b/", "file.txt"]),
            ParseOptions::default(),
        )
        .unwrap();
        assert_eq!(p.last_str("in_place"), Some(""));
        assert_eq!(p.positionals(), &["s/a/b/", "file.txt"]);

        let p = PosixArgParser::parse(
            "sed",
            &specs,
            &s(&["--in-place=.bak", "s/a/b/", "file.txt"]),
            ParseOptions::default(),
        )
        .unwrap();
        assert_eq!(p.last_str("in_place"), Some(".bak"));
        assert_eq!(p.positionals(), &["s/a/b/", "file.txt"]);

        let p = PosixArgParser::parse("rg", &specs, &s(&["--color", "pat"]), ParseOptions::default())
            .unwrap();
        assert_eq!(p.last_str("color"), Some(""));
        assert_eq!(p.positionals(), &["pat"]);

        let p = PosixArgParser::parse("rg", &specs, &s(&["--color=never", "pat"]), ParseOptions::default())
            .unwrap();
        assert_eq!(p.last_str("color"), Some("never"));
        assert_eq!(p.positionals(), &["pat"]);
    }

    #[test]
    fn long_options_aliases_and_flag_eq_error() {
        let specs = [
            FlagSpec::flag("raw", Some('r'), Some("raw")),
            FlagSpec::str("encoding", Some('E'), Some("encoding")).with_aliases(&["enc"]),
            FlagSpec::u64_range("timeout", None, Some("timeout"), 1, 60_000),
        ];

        let p = PosixArgParser::parse(
            "rg",
            &specs,
            &s(&["--enc=cp932", "--timeout", "2500", "needle"]),
            ParseOptions::default(),
        )
        .unwrap();
        assert_eq!(p.last_str("encoding"), Some("cp932"));
        assert_eq!(p.last_u64("timeout"), Some(2500));
        assert_eq!(p.positionals(), &["needle"]);

        let err = PosixArgParser::parse("rg", &specs, &s(&["--raw=true"]), ParseOptions::default())
            .unwrap_err();
        assert_eq!(err, "rg: option '--raw' doesn't allow an argument");
    }

    #[test]
    fn double_dash_and_bare_dash() {
        let specs = [FlagSpec::flag("recursive", Some('r'), Some("recursive"))];

        let p = PosixArgParser::parse(
            "rm",
            &specs,
            &s(&["-r", "--", "-rf", "--", "-"]),
            ParseOptions::default(),
        )
        .unwrap();
        assert!(p.has("recursive"));
        assert_eq!(p.positionals(), &["-rf", "--", "-"]);

        let p = PosixArgParser::parse("cat", &specs, &s(&["-", "a.txt"]), ParseOptions::default())
            .unwrap();
        assert_eq!(p.positionals(), &["-", "a.txt"]);
    }

    #[test]
    fn dash_number_shorthand() {
        let specs = [
            FlagSpec::str("lines", Some('n'), Some("lines")),
            FlagSpec::flag("two", Some('2'), None),
        ];

        let p = PosixArgParser::parse(
            "head",
            &specs,
            &s(&["-20", "a.txt"]),
            ParseOptions {
                allow_dash_number: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p.dash_number(), Some("20"));
        assert!(!p.has("two"));
        assert_eq!(p.positionals(), &["a.txt"]);

        let p = PosixArgParser::parse(
            "cmd",
            &specs,
            &s(&["-2", "a.txt"]),
            ParseOptions {
                allow_dash_number: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p.dash_number(), None);
        assert!(p.has("two"));

        let err = PosixArgParser::parse(
            "cmd",
            &[FlagSpec::flag("x", Some('x'), None)],
            &s(&["-2"]),
            ParseOptions {
                allow_dash_number: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err, "cmd: unsupported flag '-2'");

        // Overflow must fail closed even with allow_dash_number: true
        let err = PosixArgParser::parse(
            "head",
            &specs,
            &s(&["-999999999999999999999999999999"]),
            ParseOptions {
                allow_dash_number: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(err.starts_with("head: invalid"));
    }

    #[test]
    fn stop_at_first_positional_preserves_subcommand_flags() {
        let specs = [
            FlagSpec::flag("null", Some('0'), Some("null")),
            FlagSpec::flag("no_run_if_empty", Some('r'), Some("no-run-if-empty")),
            FlagSpec::flag("ignore_env", Some('i'), Some("ignore-environment")),
        ];

        let p = PosixArgParser::parse(
            "xargs",
            &specs,
            &s(&["-0r", "rm", "-rf", "dir"]),
            ParseOptions {
                stop_at_first_positional: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(p.has("null") && p.has("no_run_if_empty"));
        assert_eq!(p.positionals(), &["rm", "-rf", "dir"]);

        let p = PosixArgParser::parse(
            "env",
            &specs,
            &s(&["-i", "FOO=1", "rg", "-i", "pat"]),
            ParseOptions {
                stop_at_first_positional: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            p.occurrences()
                .filter(|(id, _)| *id == "ignore_env")
                .count(),
            1
        );
        assert_eq!(p.positionals(), &["FOO=1", "rg", "-i", "pat"]);

        // Bare "-" stops parsing when stop_at_first_positional is true
        let p = PosixArgParser::parse(
            "env",
            &specs,
            &s(&["-", "-i"]),
            ParseOptions {
                stop_at_first_positional: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!p.has("ignore_env"));
        assert_eq!(p.positionals(), &["-", "-i"]);
    }

    #[test]
    fn last_of_and_occurrences_order() {
        let specs = [
            FlagSpec::flag("ignore_case", Some('i'), Some("ignore-case")),
            FlagSpec::flag("case_sensitive", Some('s'), Some("case-sensitive")),
            FlagSpec::flag("smart_case", Some('S'), Some("smart-case")),
        ];

        let p1 = PosixArgParser::parse("rg", &specs, &s(&["-i", "-s"]), ParseOptions::default()).unwrap();
        assert_eq!(
            p1.last_of(&["ignore_case", "case_sensitive", "smart_case"]),
            Some("case_sensitive")
        );

        let p2 = PosixArgParser::parse("rg", &specs, &s(&["-s", "-i"]), ParseOptions::default()).unwrap();
        assert_eq!(
            p2.last_of(&["ignore_case", "case_sensitive", "smart_case"]),
            Some("ignore_case")
        );

        let occs: Vec<(&str, &ParsedValue)> = p2.occurrences().collect();
        assert_eq!(
            occs,
            vec![
                ("case_sensitive", &ParsedValue::Flag),
                ("ignore_case", &ParsedValue::Flag),
            ]
        );
    }

    #[test]
    fn unknown_flag_and_missing_value_errors() {
        let specs = [FlagSpec::str("file", Some('f'), Some("file"))];

        assert_eq!(
            PosixArgParser::parse("cmd", &specs, &s(&["-x"]), ParseOptions::default()).unwrap_err(),
            "cmd: unsupported flag '-x'"
        );
        assert_eq!(
            PosixArgParser::parse("cmd", &specs, &s(&["--nope"]), ParseOptions::default()).unwrap_err(),
            "cmd: unsupported flag '--nope'"
        );
        assert_eq!(
            PosixArgParser::parse("cmd", &specs, &s(&["--nope=1"]), ParseOptions::default())
                .unwrap_err(),
            "cmd: unsupported flag '--nope=1'"
        );
        assert_eq!(
            PosixArgParser::parse("cmd", &specs, &s(&["-f"]), ParseOptions::default()).unwrap_err(),
            "cmd: '-f' requires a value"
        );
        assert_eq!(
            PosixArgParser::parse("cmd", &specs, &s(&["--file"]), ParseOptions::default()).unwrap_err(),
            "cmd: '--file' requires a value"
        );
    }

    #[test]
    fn bounded_integer_rejection_ascii_digits_only() {
        let specs = [
            FlagSpec::usize_range("width", Some('w'), Some("width"), 1, 100),
            FlagSpec::u64_range("timeout", None, Some("timeout"), 10, 5000),
        ];

        for bad in ["+5", "-1", "abc", " 5", "5 ", "", "0", "101", "99999999999999999999999"] {
            let err = PosixArgParser::parse("fold", &specs, &s(&["-w", bad]), ParseOptions::default())
                .unwrap_err();
            assert_eq!(err, format!("fold: invalid -w '{bad}' (expected 1..=100)"));
        }

        for bad in ["+10", "-5", "xyz", "9", "5001", "18446744073709551616"] {
            let err = PosixArgParser::parse(
                "fetch",
                &specs,
                &s(&["--timeout", bad]),
                ParseOptions::default(),
            )
            .unwrap_err();
            assert_eq!(
                err,
                format!("fetch: invalid --timeout '{bad}' (expected 10..=5000)")
            );
        }

        let ok = PosixArgParser::parse(
            "fold",
            &specs,
            &s(&["-w1", "--timeout=5000"]),
            ParseOptions::default(),
        )
        .unwrap();
        assert_eq!(ok.last_usize("width"), Some(1));
        assert_eq!(ok.last_u64("timeout"), Some(5000));
    }

    #[test]
    fn utf8_short_cluster_does_not_panic() {
        let specs = [
            FlagSpec::flag("a", Some('a'), None),
            FlagSpec::str("s", Some('s'), None),
        ];
        // Non-ASCII unknown flag inside cluster includes the full token without byte-slice panic
        let err = PosixArgParser::parse("cmd", &specs, &s(&["-aé"]), ParseOptions::default())
            .unwrap_err();
        assert_eq!(err, "cmd: unsupported flag '-é' in '-aé'");

        // Single non-ASCII unknown flag does not repeat itself as a cluster
        let err_single = PosixArgParser::parse("cmd", &specs, &s(&["-é"]), ParseOptions::default())
            .unwrap_err();
        assert_eq!(err_single, "cmd: unsupported flag '-é'");

        // Non-ASCII attached value after short Str flag is preserved verbatim
        let ok = PosixArgParser::parse("cmd", &specs, &s(&["-s日本語"]), ParseOptions::default())
            .unwrap();
        assert_eq!(ok.last_str("s"), Some("日本語"));
    }

    #[test]
    fn format_usage_lists_short_long_aliases_and_value_kinds() {
        let specs = [
            FlagSpec::flag("raw", Some('r'), Some("raw")),
            FlagSpec::str("file", Some('f'), Some("file")).with_aliases(&["prog-file"]),
            FlagSpec::opt_str("in_place", Some('i'), Some("in-place")),
            FlagSpec::usize_range("max_lines", Some('n'), Some("max-lines"), 0, usize::MAX),
            FlagSpec::flag("help", None, Some("help")),
        ];
        let usage = PosixArgParser::format_usage(
            "demo",
            "[OPTIONS] [FILE...]",
            "Demo command summary.",
            &specs,
        );
        assert!(usage.starts_with("usage: demo [OPTIONS] [FILE...]\nDemo command summary.\noptions:\n"));
        assert!(usage.contains("  -r, --raw\n"));
        assert!(usage.contains("  -f, --file <val> (aliases: --prog-file)\n"));
        assert!(usage.contains("  -i, --in-place[=<val>]\n"));
        assert!(usage.contains("  -n, --max-lines <n>\n"));
        assert!(usage.contains("      --help\n"));
    }

    #[test]
    fn pair_options_consume_two_tokens_and_render_usage() {
        let specs = [
            FlagSpec::flag("null", Some('n'), Some("null-input")),
            FlagSpec::pair("arg", None, Some("arg")),
            FlagSpec::pair("argjson", None, Some("argjson")),
        ];
        // Multiple pairs, dash-prefixed values (`-5`, `-flag`), plus positional filter and `--`
        let parsed = PosixArgParser::parse(
            "jq",
            &specs,
            &s(&[
                "-n",
                "--arg",
                "flag",
                "-flag",
                "--argjson",
                "num",
                "-5",
                "$num",
                "--",
                "--arg",
            ]),
            ParseOptions::default(),
        )
        .unwrap();
        let occs: Vec<(&str, &ParsedValue)> = parsed.occurrences().collect();
        assert_eq!(
            occs,
            vec![
                ("null", &ParsedValue::Flag),
                ("arg", &ParsedValue::Pair("flag".into(), "-flag".into())),
                ("argjson", &ParsedValue::Pair("num".into(), "-5".into())),
            ]
        );
        assert_eq!(parsed.positionals(), &["$num", "--arg"]);

        // Missing 1st or 2nd argument errors cleanly
        let err0 = PosixArgParser::parse("jq", &specs, &s(&["--arg"]), ParseOptions::default())
            .unwrap_err();
        assert_eq!(err0, "jq: '--arg' requires 2 arguments");
        let err1 = PosixArgParser::parse("jq", &specs, &s(&["--arg", "k"]), ParseOptions::default())
            .unwrap_err();
        assert_eq!(err1, "jq: '--arg' requires 2 arguments");

        // `--opt=val` is rejected for Pair options
        let err_eq = PosixArgParser::parse("jq", &specs, &s(&["--arg=x"]), ParseOptions::default())
            .unwrap_err();
        assert_eq!(
            err_eq,
            "jq: option '--arg' takes 2 separate arguments (<name> <value>)"
        );

        let usage = PosixArgParser::format_usage("jq", "[OPTIONS]", "", &specs);
        assert!(usage.contains("      --arg <name> <val>\n"));
        assert!(usage.contains("      --argjson <name> <val>\n"));
    }
}
