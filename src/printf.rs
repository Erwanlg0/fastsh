//! The shell's `printf`: writes bytes, reads numbers as C does and reports what Bash reports.
//! `awk` has its own formatter, because its numbers and escapes follow other rules.

/// Longest width or precision that is filled in. Longer ones are an error, never cut short.
const MAX_FIELD: usize = 1 << 20;

const USAGE: &str = "printf: usage: printf [-v var] format [arguments]\n";

pub(crate) struct Printed {
    pub code: i32,
    pub out: Vec<u8>,
    pub err: String,
}

/// A conversion that only the real Bash can do, for scripts that are checked before they start.
pub(crate) fn unsupported_conversion(format: &str) -> Option<String> {
    let mut rest = format.as_bytes();
    while let Some(at) = rest.iter().position(|b| *b == b'%') {
        rest = &rest[at + 1..];
        let spec = rest
            .iter()
            .position(|b| !b"#'-+ 0123456789.*hjlLtz".contains(b))?;
        let kind = rest[spec];
        if b"(aAnCS".contains(&kind) {
            return Some(format!("%{}", kind as char));
        }
        rest = &rest[spec + 1..];
    }
    None
}

/// The variable of `-v NAME` or `-vNAME`, which is printed into, and the arguments behind it.
pub(crate) fn variable(args: &[String]) -> Option<(&str, &[String])> {
    match args {
        [flag, name, rest @ ..] if flag == "-v" => Some((name, rest)),
        [flag, rest @ ..] => match flag.strip_prefix("-v")? {
            // Bash asks for the missing name.
            "" => Some(("", rest)),
            name => Some((name, rest)),
        },
        [] => None,
    }
}

/// `name` or `name[subscript]`.
pub(crate) fn is_variable(text: &str) -> bool {
    let name = match text.split_once('[') {
        Some((name, subscript)) if subscript.len() > 1 && subscript.ends_with(']') => name,
        _ => text,
    };
    name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && name.bytes().next().is_some_and(|b| !b.is_ascii_digit())
}

/// The command `printf` on its own. A variable it fills is gone when it ends.
pub(crate) fn run_command(args: &[String]) -> Printed {
    match variable(args) {
        Some((name, rest)) if is_variable(name) => Printed {
            out: Vec::new(),
            ..run(rest)
        },
        Some((name, _)) => Printed {
            code: 2,
            out: Vec::new(),
            err: format!("printf: `{name}': not a valid identifier\n"),
        },
        None => run(args),
    }
}

pub(crate) fn run(args: &[String]) -> Printed {
    let args = match args.first() {
        Some(first) if first == "--" => &args[1..],
        _ => args,
    };
    let Some((format, args)) = args.split_first() else {
        return Printed {
            code: 2,
            out: Vec::new(),
            err: USAGE.to_string(),
        };
    };
    let mut p = Printer {
        args,
        next: 0,
        out: Vec::new(),
        err: String::new(),
        code: 0,
    };
    loop {
        let before = p.next;
        if !p.one_pass(format) || p.next >= args.len() || p.next == before {
            break;
        }
    }
    Printed {
        code: p.code,
        out: p.out,
        err: p.err,
    }
}

#[derive(Default)]
struct Spec {
    left: bool,
    zero: bool,
    plus: bool,
    space: bool,
    alt: bool,
    width: usize,
    precision: Option<usize>,
}

impl Spec {
    fn pad(&self, out: &mut Vec<u8>, sign: &str, body: &[u8], zeros: bool) {
        let fill = self.width.saturating_sub(sign.len() + body.len());
        if self.left {
            out.extend(sign.bytes().chain(body.iter().copied()));
            out.extend(std::iter::repeat_n(b' ', fill));
        } else if self.zero && zeros {
            out.extend(sign.bytes());
            out.extend(std::iter::repeat_n(b'0', fill));
            out.extend(body);
        } else {
            out.extend(std::iter::repeat_n(b' ', fill));
            out.extend(sign.bytes().chain(body.iter().copied()));
        }
    }

    fn sign(&self, negative: bool) -> &'static str {
        match negative {
            true => "-",
            false if self.plus => "+",
            false if self.space => " ",
            false => "",
        }
    }

    fn integer(&self, out: &mut Vec<u8>, prefix: &str, digits: String) {
        let digits = match self.precision {
            Some(0) if digits == "0" => String::new(),
            Some(p) if digits.len() < p => format!("{}{digits}", "0".repeat(p - digits.len())),
            _ => digits,
        };
        self.pad(out, prefix, digits.as_bytes(), self.precision.is_none());
    }
}

struct Printer<'a> {
    args: &'a [String],
    next: usize,
    out: Vec<u8>,
    err: String,
    code: i32,
}

impl Printer<'_> {
    fn fail(&mut self, text: &str) {
        self.err.push_str("printf: ");
        self.err.push_str(text);
        self.err.push('\n');
        self.code = 1;
    }

    fn arg(&mut self) -> Option<String> {
        let arg = self.args.get(self.next).cloned();
        self.next += 1;
        arg
    }

    /// Writes the format once. `false` ends the whole command.
    fn one_pass(&mut self, format: &str) -> bool {
        let bytes = format.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    let mut out = std::mem::take(&mut self.out);
                    i += 1 + self.escape(&bytes[i + 1..], false, &mut out).0;
                    self.out = out;
                }
                b'%' if bytes.get(i + 1) == Some(&b'%') => {
                    self.out.push(b'%');
                    i += 2;
                }
                b'%' => match self.conversion(format, i) {
                    Some(end) => i = end,
                    None => return false,
                },
                b => {
                    self.out.push(b);
                    i += 1;
                }
            }
        }
        true
    }

    /// Writes the escape after a backslash: how many bytes it took, and whether it was `\c`.
    fn escape(&mut self, text: &[u8], in_b: bool, out: &mut Vec<u8>) -> (usize, bool) {
        let digits = |from: usize, max: usize, radix: u32| {
            let mut value = 0u32;
            let mut n = 0;
            while n < max {
                match text.get(from + n).and_then(|b| (*b as char).to_digit(radix)) {
                    Some(d) => value = value.wrapping_mul(radix).wrapping_add(d),
                    None => break,
                }
                n += 1;
            }
            (value, n)
        };
        let Some(&first) = text.first() else {
            out.push(b'\\');
            return (0, false);
        };
        let plain = match first {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'a' => 7,
            b'b' => 8,
            b'e' | b'E' => 27,
            b'f' => 12,
            b'v' => 11,
            b'\\' => b'\\',
            b'"' | b'\'' | b'?' if !in_b => first,
            b'c' if in_b => return (1, true),
            b'0'..=b'7' => {
                let max = if in_b && first == b'0' { 4 } else { 3 };
                let (value, n) = digits(0, max, 8);
                out.push(value as u8);
                return (n, false);
            }
            b'x' => {
                let (value, n) = digits(1, 2, 16);
                if n == 0 {
                    self.err.push_str("printf: missing hex digit for \\x\n");
                    out.extend(b"\\x");
                } else {
                    out.push(value as u8);
                }
                return (1 + n, false);
            }
            b'u' | b'U' => {
                let (value, n) = digits(1, if first == b'u' { 4 } else { 8 }, 16);
                if n == 0 {
                    let text = format!("printf: missing unicode digit for \\{}\n", first as char);
                    self.err.push_str(&text);
                    out.extend([b'\\', first]);
                } else {
                    push_code_point(out, value);
                }
                return (1 + n, false);
            }
            _ => {
                out.push(b'\\');
                return (0, false);
            }
        };
        out.push(plain);
        (1, false)
    }

    /// A width or precision taken from the text or, for `*`, from the arguments.
    fn field(&mut self, bytes: &[u8], i: &mut usize) -> Option<i64> {
        let value = if bytes.get(*i) == Some(&b'*') {
            *i += 1;
            match self.arg() {
                Some(arg) => self.signed(&arg),
                None => 0,
            }
        } else {
            let mut value = 0i64;
            while let Some(d) = bytes.get(*i).filter(|b| b.is_ascii_digit()) {
                value = value.saturating_mul(10).saturating_add((d - b'0') as i64);
                *i += 1;
            }
            value
        };
        if value.unsigned_abs() > MAX_FIELD as u64 {
            self.fail(&format!(
                "width or precision {value} is over fastsh's limit of {MAX_FIELD}"
            ));
            return None;
        }
        Some(value)
    }

    /// Writes the conversion at `start` and returns where the text goes on.
    fn conversion(&mut self, format: &str, start: usize) -> Option<usize> {
        let bytes = format.as_bytes();
        let mut spec = Spec::default();
        let mut i = start + 1;
        while let Some(&b) = bytes.get(i) {
            match b {
                b'-' => spec.left = true,
                b'0' => spec.zero = true,
                b'+' => spec.plus = true,
                b' ' => spec.space = true,
                b'#' => spec.alt = true,
                b'\'' => {}
                _ => break,
            }
            i += 1;
        }
        let width = self.field(bytes, &mut i)?;
        spec.left |= width < 0;
        spec.width = width.unsigned_abs() as usize;
        if bytes.get(i) == Some(&b'.') {
            i += 1;
            spec.precision = usize::try_from(self.field(bytes, &mut i)?).ok();
        }
        while bytes.get(i).is_some_and(|b| b"hjlLtz".contains(b)) {
            i += 1;
        }
        let Some(kind) = format.get(i..).and_then(|rest| rest.chars().next()) else {
            self.fail(&format!("`{}': missing format character", &format[start..]));
            return None;
        };
        match kind {
            'd' | 'i' => {
                let arg = self.arg();
                let n = arg.map_or(0, |a| self.signed(&a));
                let digits = n.unsigned_abs().to_string();
                spec.integer(&mut self.out, spec.sign(n < 0), digits);
            }
            'u' | 'x' | 'X' | 'o' => {
                let arg = self.arg();
                let n = arg.map_or(0, |a| self.unsigned(&a));
                let (prefix, digits) = match kind {
                    'u' => ("", n.to_string()),
                    'x' => ("0x", format!("{n:x}")),
                    'X' => ("0X", format!("{n:X}")),
                    _ => ("0", format!("{n:o}")),
                };
                if kind == 'o' && spec.alt {
                    // `#` raises the precision just enough for a leading zero.
                    let least = digits.len() + usize::from(n != 0);
                    spec.precision = spec.precision.map(|p| p.max(least));
                    let digits = if n == 0 { digits } else { format!("0{digits}") };
                    spec.integer(&mut self.out, "", digits);
                } else {
                    let prefix = if spec.alt && n != 0 && kind != 'u' { prefix } else { "" };
                    spec.integer(&mut self.out, prefix, digits);
                }
            }
            'f' | 'F' | 'e' | 'E' | 'g' | 'G' => {
                let arg = self.arg();
                let number = arg.map_or(Extended::ZERO, |a| self.float(&a));
                let mut body = number.render(kind.to_ascii_lowercase(), spec.precision, spec.alt);
                if kind.is_ascii_uppercase() {
                    body.make_ascii_uppercase();
                }
                let sign = spec.sign(number.negative);
                spec.pad(&mut self.out, sign, body.as_bytes(), number.is_finite());
            }
            'c' => {
                let arg = self.arg().unwrap_or_default();
                let byte = arg.bytes().next().unwrap_or(0);
                spec.pad(&mut self.out, "", &[byte], true);
            }
            's' | 'q' | 'b' => {
                let arg = self.arg().unwrap_or_default();
                let mut stop = false;
                let text = match kind {
                    's' => arg.into_bytes(),
                    'q' if spec.alt && !arg.chars().any(char::is_control) => {
                        format!("'{}'", arg.replace('\'', r"'\''")).into_bytes()
                    }
                    'q' => crate::builtins_text::quote_for_shell(&arg).into_bytes(),
                    _ => {
                        let mut decoded = Vec::with_capacity(arg.len());
                        let mut rest = arg.as_bytes();
                        while let Some((&b, after)) = rest.split_first() {
                            rest = after;
                            if b != b'\\' {
                                decoded.push(b);
                                continue;
                            }
                            let (used, end) = self.escape(rest, true, &mut decoded);
                            rest = &rest[used..];
                            if end {
                                stop = true;
                                break;
                            }
                        }
                        decoded
                    }
                };
                let shown = spec.precision.map_or(text.len(), |p| p.min(text.len()));
                spec.pad(&mut self.out, "", &text[..shown], kind == 's');
                if stop {
                    return None;
                }
            }
            '(' | 'a' | 'A' | 'n' | 'C' | 'S' => {
                self.fail(&format!("`%{kind}' is not supported by fastsh's printf"));
                return None;
            }
            _ => {
                self.fail(&format!("`{kind}': invalid format character"));
                return None;
            }
        }
        Some(i + kind.len_utf8())
    }

    fn invalid_number(&mut self, arg: &str) {
        let bytes = arg.as_bytes();
        let what = match (bytes.first(), bytes.get(1)) {
            (Some(b'0'), Some(b'0'..=b'9')) => "invalid octal number",
            (Some(b'0'), Some(b'x' | b'X')) => "invalid hex number",
            _ => "invalid number",
        };
        self.fail(&format!("{arg}: {what}"));
    }

    fn out_of_range(&mut self, arg: &str) {
        self.fail(&format!("{arg}: Numerical result out of range"));
    }

    /// C's `strtol` with base 0: the sign and the size of the leading number.
    fn magnitude(&mut self, arg: &str) -> (bool, u128) {
        if let Some(code) = character_code(arg) {
            return (false, code as u128);
        }
        let text = arg.trim_start_matches(is_c_space);
        let (negative, digits) = match text.as_bytes().first() {
            Some(b'-') => (true, &text[1..]),
            Some(b'+') => (false, &text[1..]),
            _ => (false, text),
        };
        let hex = digits.strip_prefix("0x").or(digits.strip_prefix("0X"));
        let hex = hex.filter(|h| h.starts_with(|c: char| c.is_ascii_hexdigit()));
        let (radix, body) = match hex {
            Some(body) => (16, body),
            None if digits.starts_with('0') => (8, digits),
            None => (10, digits),
        };
        let end = body.find(|c: char| !c.is_digit(radix)).unwrap_or(body.len());
        let value = body[..end].chars().fold(0u128, |v, c| {
            let digit = c.to_digit(radix).unwrap_or(0) as u128;
            v.saturating_mul(radix as u128).saturating_add(digit)
        });
        if end == 0 || end < body.len() {
            self.invalid_number(arg);
        }
        (negative, value)
    }

    fn signed(&mut self, arg: &str) -> i64 {
        let (negative, value) = self.magnitude(arg);
        let limit = i64::MAX as u128 + u128::from(negative);
        if value > limit {
            self.out_of_range(arg);
        }
        let value = value.min(limit) as i128;
        (if negative { -value } else { value }) as i64
    }

    fn unsigned(&mut self, arg: &str) -> u64 {
        let (negative, value) = self.magnitude(arg);
        if value > u64::MAX as u128 {
            self.out_of_range(arg);
            return u64::MAX;
        }
        let value = value as u64;
        if negative {
            value.wrapping_neg()
        } else {
            value
        }
    }

    fn float(&mut self, arg: &str) -> Extended {
        if let Some(code) = character_code(arg) {
            return Extended::from_decimal(false, &code.to_string(), 0);
        }
        let text = arg.trim_start_matches(is_c_space);
        let (number, used) = Extended::parse(text);
        if used == 0 || used < text.len() {
            self.invalid_number(arg);
        } else if number.out_of_range {
            self.out_of_range(arg);
        }
        number
    }
}

/// Writes any number the way UTF-8 writes a character, as Bash does in a UTF-8 locale. That
/// includes numbers which are no character, such as `\ud800`.
fn push_code_point(out: &mut Vec<u8>, value: u32) {
    let more = match value {
        0..=0x7F => return out.push(value as u8),
        0x80..=0x7FF => 1,
        0x800..=0xFFFF => 2,
        0x1_0000..=0x1F_FFFF => 3,
        0x20_0000..=0x3FF_FFFF => 4,
        0x400_0000..=0x7FFF_FFFF => 5,
        _ => return,
    };
    out.push((0xFF80_u32 >> more) as u8 | (value >> (6 * more)) as u8);
    out.extend((0..more).rev().map(|i| 0x80 | (value >> (6 * i)) as u8 & 0x3F));
}

fn is_c_space(c: char) -> bool {
    matches!(c, ' ' | '\t'..='\r')
}

/// `'a` and `"a` stand for the code of the character.
fn character_code(arg: &str) -> Option<u32> {
    let rest = arg.strip_prefix(['\'', '"'])?;
    Some(rest.chars().next().map_or(0, u32::from))
}

/// A number as the 80-bit `long double` that Bash prints from. With 64-bit floats
/// `printf '%.1f' 0.35` would round the other way.
struct Extended {
    negative: bool,
    size: Size,
    out_of_range: bool,
}

enum Size {
    /// `mantissa * 2^exponent`
    Finite(u64, i32),
    Infinite,
    NotANumber,
}

impl Extended {
    const ZERO: Extended = Extended::finite(false, 0, 0);
    /// Beyond these decimal exponents a `long double` is infinite or zero.
    const MAX_EXPONENT: i64 = 4932;
    const MIN_EXPONENT: i64 = -4951;
    /// Its highest bit stands for at most 2^16383. Below 2^-16382 it has fewer bits.
    const MAX_NORMAL: i64 = 16383;
    const MIN_NORMAL: i64 = -16382;

    const fn finite(negative: bool, mantissa: u64, exponent: i32) -> Self {
        Extended {
            negative,
            size: Size::Finite(mantissa, exponent),
            out_of_range: false,
        }
    }

    fn is_finite(&self) -> bool {
        matches!(self.size, Size::Finite(..))
    }

    /// C's `strtold`: the number and how many bytes it took (0: there is none).
    fn parse(text: &str) -> (Extended, usize) {
        let bytes = text.as_bytes();
        let signed = usize::from(matches!(bytes.first(), Some(b'-' | b'+')));
        let negative = bytes.first() == Some(&b'-');
        let body = &text[signed..];
        let starts = |word: &str| {
            body.get(..word.len()).is_some_and(|b| b.eq_ignore_ascii_case(word))
        };
        for (word, size) in [
            ("infinity", Size::Infinite),
            ("inf", Size::Infinite),
            ("nan", Size::NotANumber),
        ] {
            if starts(word) {
                let number = Extended {
                    negative,
                    size,
                    out_of_range: false,
                };
                return (number, signed + word.len());
            }
        }
        if starts("0x") {
            if let Some((mantissa, exponent, below, used)) = hex_float(&body[2..]) {
                let number = Extended::round(negative, mantissa, exponent, below);
                return (number, signed + 2 + used);
            }
        }
        let body = body.as_bytes();
        let run = |from: usize| body[from..].iter().take_while(|b| b.is_ascii_digit()).count();
        let whole = run(0);
        let mut end = whole;
        let mut fraction = 0;
        if body.get(end) == Some(&b'.') {
            fraction = run(end + 1);
            if whole + fraction > 0 {
                end += 1 + fraction;
            }
        }
        if whole + fraction == 0 {
            return (Extended::finite(negative, 0, 0), 0);
        }
        let mut digits = String::from_utf8_lossy(&body[..whole]).into_owned();
        if fraction > 0 {
            digits.push_str(&String::from_utf8_lossy(&body[whole + 1..whole + 1 + fraction]));
        }
        let mut exponent = -(fraction as i64);
        if matches!(body.get(end), Some(b'e' | b'E')) {
            let sign = usize::from(matches!(body.get(end + 1), Some(b'-' | b'+')));
            let from = end + 1 + sign;
            let len = if from <= body.len() { run(from) } else { 0 };
            if len > 0 {
                let size = body[from..from + len].iter().fold(0i64, |v, b| {
                    v.saturating_mul(10).saturating_add((b - b'0') as i64)
                });
                let size = size.min(1 << 40);
                exponent += if body[end + 1] == b'-' { -size } else { size };
                end = from + len;
            }
        }
        let number = Extended::from_decimal(negative, &digits, exponent);
        (number, signed + end)
    }

    /// `digits * 10^exponent`, rounded to 64 significant bits.
    fn from_decimal(negative: bool, digits: &str, exponent: i64) -> Extended {
        let digits = digits.trim_start_matches('0');
        let kept = digits.trim_end_matches('0');
        let exponent = exponent + (digits.len() - kept.len()) as i64;
        let magnitude = exponent + kept.len() as i64;
        if kept.is_empty() || magnitude < Self::MIN_EXPONENT {
            return Extended {
                out_of_range: !kept.is_empty(),
                ..Extended::finite(negative, 0, 0)
            };
        }
        if magnitude > Self::MAX_EXPONENT + 1 {
            return Extended {
                negative,
                size: Size::Infinite,
                out_of_range: true,
            };
        }
        let mut n = Big::from_digits(kept);
        let mut scale = 0i64;
        let mut inexact = false;
        if exponent >= 0 {
            n.times_power(10, exponent as usize);
        } else {
            // Enough bits stay above the division for 64 of them to be exact.
            let tens = exponent.unsigned_abs() as usize;
            let shift = 70 + tens * 10 / 3 + 1;
            n.shift_left(shift);
            scale = -(shift as i64);
            inexact = n.divide_power_of_ten(tens);
        }
        let drop = n.bit_length().saturating_sub(128);
        let below = inexact || (0..drop).any(|b| n.bit(b));
        let mut number = Self::round(negative, n.low_u128(drop), scale + drop as i64, below);
        number.out_of_range = match number.size {
            Size::Finite(mantissa, exponent) => {
                mantissa == 0
                    || Self::top_bit(mantissa.into(), exponent.into()) < Self::MIN_NORMAL
            }
            _ => true,
        };
        number
    }

    /// The power of two that the highest bit stands for.
    fn top_bit(mantissa: u128, exponent: i64) -> i64 {
        exponent + 127 - i64::from(mantissa.leading_zeros())
    }

    /// `mantissa * 2^exponent`, and a little more if `below`, as the nearest number with 64
    /// significant bits, or fewer near zero. Halfway goes to the even one.
    fn round(negative: bool, mantissa: u128, exponent: i64, below: bool) -> Extended {
        let unit = (Self::top_bit(mantissa, exponent) - 63).max(Self::MIN_NORMAL - 63);
        let (mut kept, mut unit_of_kept) = (mantissa, exponent);
        if mantissa != 0 && unit > exponent {
            let drop = (unit - exponent).min(129) as u32;
            let half = mantissa.checked_shr(drop - 1).unwrap_or(0) & 1 == 1;
            let below = below || mantissa & (1u128 << (drop - 1).min(127)).wrapping_sub(1) != 0;
            kept = mantissa.checked_shr(drop).unwrap_or(0);
            unit_of_kept = unit;
            if half && (below || kept & 1 == 1) {
                kept += 1;
            }
            if kept >> 64 != 0 {
                kept >>= 1;
                unit_of_kept += 1;
            }
        }
        if kept != 0 && Self::top_bit(kept, unit_of_kept) > Self::MAX_NORMAL {
            return Extended {
                negative,
                size: Size::Infinite,
                out_of_range: false,
            };
        }
        if kept == 0 {
            unit_of_kept = 0;
        }
        Extended::finite(negative, kept as u64, unit_of_kept as i32)
    }

    /// The exact decimal digits, and how many of them stand after the point.
    fn decimal(mantissa: u64, exponent: i32) -> (Vec<u8>, usize) {
        if mantissa == 0 {
            return (vec![b'0'], 0);
        }
        let zeros = mantissa.trailing_zeros();
        let (mantissa, exponent) = (mantissa >> zeros, exponent + zeros as i32);
        let mut n = Big(vec![mantissa as u32, (mantissa >> 32) as u32]);
        let mut fraction = 0;
        if exponent >= 0 {
            n.shift_left(exponent as usize);
        } else {
            fraction = exponent.unsigned_abs() as usize;
            n.times_power(5, fraction);
        }
        (n.into_digits(), fraction)
    }

    fn render(&self, kind: char, precision: Option<usize>, alt: bool) -> String {
        let (mantissa, exponent) = match self.size {
            Size::Finite(mantissa, exponent) => (mantissa, exponent),
            Size::Infinite => return "inf".to_string(),
            Size::NotANumber => return "nan".to_string(),
        };
        let precision = precision.unwrap_or(6);
        let (digits, fraction) = Self::decimal(mantissa, exponent);
        if kind == 'f' {
            return fixed(digits, fraction, precision, alt);
        }
        let power = if mantissa == 0 {
            0
        } else {
            digits.len() as i64 - 1 - fraction as i64
        };
        if kind == 'e' {
            let (digits, carried) = round_to(digits, precision + 1);
            return scientific(&digits, power + i64::from(carried), alt);
        }
        // `%g`: the shorter of both forms, without the zeros at the end.
        let wanted = precision.max(1);
        let (mut rounded, carried) = round_to(digits.clone(), wanted);
        let power = power + i64::from(carried);
        if power < -4 || power >= wanted as i64 {
            if !alt {
                while rounded.len() > 1 && rounded.last() == Some(&b'0') {
                    rounded.pop();
                }
            }
            return scientific(&rounded, power, alt);
        }
        let text = fixed(digits, fraction, (wanted as i64 - 1 - power) as usize, alt);
        if alt || !text.contains('.') {
            return text;
        }
        text.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Rounds to `keep` digits, half to even. The flag tells that 9.9 became 10.
fn round_to(mut digits: Vec<u8>, keep: usize) -> (Vec<u8>, bool) {
    if digits.len() <= keep {
        digits.resize(keep, b'0');
        return (digits, false);
    }
    let up = match digits[keep] {
        b'5' if digits[keep + 1..].iter().all(|d| *d == b'0') => {
            keep > 0 && (digits[keep - 1] - b'0') % 2 == 1
        }
        d => d >= b'5',
    };
    digits.truncate(keep);
    if up {
        for d in digits.iter_mut().rev() {
            if *d < b'9' {
                *d += 1;
                return (digits, false);
            }
            *d = b'0';
        }
        digits.insert(0, b'1');
        digits.truncate(keep.max(1));
        return (digits, true);
    }
    (digits, false)
}

fn fixed(mut digits: Vec<u8>, fraction: usize, precision: usize, alt: bool) -> String {
    // One digit before the point at least.
    if digits.len() <= fraction {
        let missing = fraction + 1 - digits.len();
        digits.splice(0..0, std::iter::repeat_n(b'0', missing));
    }
    let whole = digits.len() - fraction;
    let (mut digits, carried) = round_to(digits, whole + precision);
    if carried {
        digits.push(b'0');
    }
    let whole = whole + usize::from(carried);
    let mut text = String::from_utf8_lossy(&digits).into_owned();
    if precision > 0 || alt {
        text.insert(whole, '.');
    }
    text
}

fn scientific(digits: &[u8], power: i64, alt: bool) -> String {
    let mut text = String::from_utf8_lossy(digits).into_owned();
    if digits.len() > 1 || alt {
        text.insert(1, '.');
    }
    text.push_str(&format!("e{power:+03}"));
    text
}

/// The part of a hexadecimal float after `0x`: mantissa, binary exponent, whether more digits
/// follow the mantissa, and the length.
fn hex_float(text: &str) -> Option<(u128, i64, bool, usize)> {
    let bytes = text.as_bytes();
    let (mut mantissa, mut exponent, mut i, mut any) = (0u128, 0i64, 0, false);
    let (mut after_point, mut below) = (false, false);
    while let Some(&b) = bytes.get(i) {
        if b == b'.' && !after_point {
            after_point = true;
        } else if let Some(d) = (b as char).to_digit(16) {
            any = true;
            if mantissa >> 124 == 0 {
                mantissa = mantissa << 4 | u128::from(d);
                exponent -= if after_point { 4 } else { 0 };
            } else {
                below |= d != 0;
                exponent += if after_point { 0 } else { 4 };
            }
        } else {
            break;
        }
        i += 1;
    }
    if !any {
        return None;
    }
    if matches!(bytes.get(i), Some(b'p' | b'P')) {
        let rest = &text[i + 1..];
        let unsigned = rest.trim_start_matches(['-', '+']);
        let digits = unsigned.bytes().take_while(u8::is_ascii_digit).count();
        let sign = rest.len() - unsigned.len();
        if digits > 0 && sign <= 1 {
            let size = unsigned[..digits].parse::<i64>().unwrap_or(1 << 40).min(1 << 40);
            exponent += if rest.starts_with('-') { -size } else { size };
            i += 1 + sign + digits;
        }
    }
    Some((mantissa, exponent, below, i))
}

/// A whole number of any size, lowest 32 bits first.
struct Big(Vec<u32>);

impl Big {
    fn from_digits(digits: &str) -> Big {
        let mut n = Big(Vec::new());
        for chunk in digits.as_bytes().chunks(9) {
            let value = chunk.iter().fold(0, |v, d| v * 10 + (d - b'0') as u32);
            n.times_plus(10u32.pow(chunk.len() as u32), value);
        }
        n
    }

    fn times_plus(&mut self, factor: u32, add: u32) {
        let mut carry = add as u64;
        for limb in &mut self.0 {
            carry += *limb as u64 * factor as u64;
            *limb = carry as u32;
            carry >>= 32;
        }
        if carry > 0 {
            self.0.push(carry as u32);
        }
    }

    /// Multiplies by `base` to the power of `times`; `base` is 5 or 10.
    fn times_power(&mut self, base: u32, times: usize) {
        for _ in 0..times / 9 {
            self.times_plus(base.pow(9), 0);
        }
        self.times_plus(base.pow((times % 9) as u32), 0);
    }

    fn shift_left(&mut self, bits: usize) {
        if !bits.is_multiple_of(32) {
            self.times_plus(1 << (bits % 32), 0);
        }
        self.0.splice(0..0, std::iter::repeat_n(0, bits / 32));
    }

    fn divide(&mut self, by: u32) -> u32 {
        let mut rest = 0u64;
        for limb in self.0.iter_mut().rev() {
            rest = rest << 32 | *limb as u64;
            *limb = (rest / by as u64) as u32;
            rest %= by as u64;
        }
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
        rest as u32
    }

    /// Whether anything was cut off.
    fn divide_power_of_ten(&mut self, tens: usize) -> bool {
        let mut inexact = false;
        for _ in 0..tens / 9 {
            inexact |= self.divide(1_000_000_000) != 0;
        }
        inexact | (self.divide(10u32.pow((tens % 9) as u32)) != 0)
    }

    fn bit_length(&self) -> usize {
        let top = self.0.iter().rposition(|l| *l != 0);
        top.map_or(0, |i| i * 32 + 32 - self.0[i].leading_zeros() as usize)
    }

    fn bit(&self, at: usize) -> bool {
        self.0.get(at / 32).is_some_and(|l| l >> (at % 32) & 1 == 1)
    }

    /// The 128 bits that start at bit `from`.
    fn low_u128(&self, from: usize) -> u128 {
        (0..128).fold(0, |v, b| v | u128::from(self.bit(from + b)) << b)
    }

    fn into_digits(mut self) -> Vec<u8> {
        let mut chunks = Vec::new();
        while self.bit_length() > 0 {
            chunks.push(self.divide(1_000_000_000));
        }
        let mut text = String::new();
        for (i, chunk) in chunks.iter().rev().enumerate() {
            if i == 0 {
                text.push_str(&chunk.to_string());
            } else {
                text.push_str(&format!("{chunk:09}"));
            }
        }
        text.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn printf(args: &[&str]) -> Printed {
        run(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
    }

    /// Recorded from Bash: `printf %.20g` near the ends of the 80-bit range and at halfway points.
    /// Its C library on Windows rounds `0x123456789abcdef018` down although up is nearer; that one
    /// is left out.
    #[test]
    fn extreme_floats_round_as_in_bash() {
        for (number, code, want) in [
            ("3.3621031431120935063e-4932", 0, "3.3621031431120935063e-4932"),
            ("3.3621031431120935062e-4932", 0, "3.3621031431120935063e-4932"),
            ("3.3e-4932", 1, "3.3e-4932"),
            ("1e-4940", 1, "9.99999999996053252e-4941"),
            ("1e-4950", 1, "1.0935598595647423808e-4950"),
            ("3.6451995318824746025e-4951", 1, "3.6451995318824746025e-4951"),
            ("5e-4951", 1, "3.6451995318824746025e-4951"),
            ("7.2903990637649492050e-4951", 1, "7.2903990637649492051e-4951"),
            ("1.9e-4951", 1, "3.6451995318824746025e-4951"),
            ("1.8225997659412373013e-4951", 1, "3.6451995318824746025e-4951"),
            ("1.8225997659412373012e-4951", 1, "0"),
            ("1.8e-4951", 1, "0"),
            ("1e-4951", 1, "0"),
            ("1e-4952", 1, "0"),
            ("1e-5000", 1, "0"),
            ("1e-99999999999999999999", 1, "0"),
            ("0e-99999", 0, "0"),
            ("0e99999", 0, "0"),
            ("1.18973149535723176502e4932", 0, "1.189731495357231765e+4932"),
            ("1.18973149535723176505e4932", 0, "1.189731495357231765e+4932"),
            ("1.18973149535723176508e4932", 1, "inf"),
            ("1.18973149535723176509e4932", 1, "inf"),
            ("1.2e4932", 1, "inf"),
            ("1e4933", 1, "inf"),
            ("-1e4933", 1, "-inf"),
            ("1e99999999999999999999", 1, "inf"),
            ("0x1p-16382", 0, "3.3621031431120935063e-4932"),
            ("0x1p-16383", 0, "1.6810515715560467531e-4932"),
            ("0x1p-16445", 0, "3.6451995318824746025e-4951"),
            ("0x1p-16446", 0, "0"),
            ("0x1.8p-16446", 0, "3.6451995318824746025e-4951"),
            ("0x1.00001p-16446", 0, "3.6451995318824746025e-4951"),
            ("0x1p-16400", 0, "1.2825405666778921151e-4937"),
            ("0x1.fffffffffffffffep+16383", 0, "1.189731495357231765e+4932"),
            ("0x1.ffffffffffffffffp+16383", 0, "inf"),
            ("0x1.fffffffffffffffeffp+16383", 0, "1.189731495357231765e+4932"),
            ("0x1p+16384", 0, "inf"),
            ("0x1p99999999999999999999", 0, "inf"),
            ("0x1p-99999999999999999999", 0, "0"),
            ("0x0p99999", 0, "0"),
            ("0x1.ffffffffffffffffp0", 0, "2"),
            ("0x123456789abcdef08p0", 0, "20988295479420645128"),
            ("0x1ffffffffffffffff", 0, "36893488147419103232"),
            ("0x10000000000000001", 0, "18446744073709551616"),
            ("0x10000000000000003", 0, "18446744073709551620"),
            ("0x10000000000000002", 0, "18446744073709551618"),
            ("0x18000000000000001", 0, "27670116110564327424"),
            ("0x18000000000000003", 0, "27670116110564327428"),
            ("0x80000000000000010", 0, "1.4757395258967641294e+20"),
            ("0x80000000000000008", 0, "1.4757395258967641293e+20"),
            ("0x80000000000000018", 0, "1.4757395258967641296e+20"),
            ("0x800000000000000081", 0, "2.3611832414348226071e+21"),
            ("0x.8", 0, "0.5"),
            ("0x.08p4", 0, "0.5"),
            ("0x1.p1", 0, "2"),
            ("0x.p1", 1, "0"),
            ("0x1.123456789abcdef0123p-16390", 0, "1.4067132942534974383e-4934"),
            ("0x0.0000000000000000000000001p100", 0, "1"),
            ("-0x1p-16446", 0, "-0"),
            ("-1e-5000", 1, "-0"),
            ("0x1p", 1, "1"),
            ("0x1p+", 1, "1"),
            ("0x1pz", 1, "1"),
        ] {
            let got = printf(&["%.20g", number]);
            assert_eq!(
                (got.code, String::from_utf8_lossy(&got.out).as_ref()),
                (code, want),
                "{number}"
            );
            assert_eq!(got.err.is_empty(), code == 0, "{number}: {}", got.err);
        }
    }

    #[test]
    fn numbers_that_are_no_character_are_written_as_utf8_would() {
        for (escape, want) in [
            (r"\ud800", &b"\xed\xa0\x80"[..]),
            (r"\U00110000", b"\xf4\x90\x80\x80"),
            (r"\U7fffffff", b"\xfd\xbf\xbf\xbf\xbf\xbf"),
            (r"\Uffffffff", b""),
            (r"\u80", b"\xc2\x80"),
            (r"\U0001F600", "\u{1F600}".as_bytes()),
        ] {
            assert_eq!(printf(&[escape]).out, want, "{escape}");
            assert_eq!(printf(&["%b", escape]).out, want, "{escape}");
        }
    }

    /// Exit code, arguments and output of Bash 5.2 (Git for Windows).
    #[test]
    fn prints_what_bash_prints() {
        #[rustfmt::skip]
        let recorded: &[(i32, &[&str], &[u8])] = &[
            (1, &["%d", "xx"], b"0"),
            (1, &["%d", ""], b"0"),
            (1, &["%d", "12abc"], b"12"),
            (1, &["%d", "3.7"], b"3"),
            (0, &["%d", "010"], b"8"),
            (1, &["%d", "08"], b"0"),
            (0, &["%d", "0x1F"], b"31"),
            (0, &["%d", " 5"], b"5"),
            (1, &["%d", "5 "], b"5"),
            (0, &["%d", "+7"], b"7"),
            (1, &["%d", "99999999999999999999"], b"9223372036854775807"),
            (1, &["%d", "-9223372036854775809"], b"-9223372036854775808"),
            (1, &["%d", "18446744073709551615"], b"9223372036854775807"),
            (0, &["%u", "18446744073709551615"], b"18446744073709551615"),
            (0, &["%u", "-5"], b"18446744073709551611"),
            (0, &["%x", "-1"], b"ffffffffffffffff"),
            (1, &["%x", "255abc"], b"ff"),
            (1, &["%d", "0x"], b"0"),
            (1, &["%d", "0x1G"], b"1"),
            (1, &["%d", "0b11"], b"0"),
            (0, &["%d", "-0x10"], b"-16"),
            (1, &["%d", "1e3"], b"1"),
            (0, &["%d", "'a"], b"97"),
            (0, &["%d", "\""], b"0"),
            (0, &["%i", "007"], b"7"),
            (0, &["%.3d", "7"], b"007"),
            (0, &["%+d", "5"], b"+5"),
            (0, &["% d", "5"], b" 5"),
            (0, &["%05d", "-3"], b"-0003"),
            (0, &["%+05d", "3"], b"+0003"),
            (0, &["%-5dX", "3"], b"3    X"),
            (0, &["%5.3dX", "7"], b"  007X"),
            (0, &["%.0d", "0"], b""),
            (0, &["%#x", "255"], b"0xff"),
            (0, &["%#010x", "255"], b"0x000000ff"),
            (0, &["%-#8xX", "255"], b"0xff    X"),
            (0, &["%#.3x", "10"], b"0x00a"),
            (0, &["%#o", "8"], b"010"),
            (0, &["%#o", "0"], b"0"),
            (0, &["%o", "-1"], b"1777777777777777777777"),
            (0, &["%X", "0xabc"], b"ABC"),
            (0, &["%hhd", "300"], b"300"),
            (0, &["%'d", "1234567"], b"1234567"),
            (0, &["%5s", "é"], b"   \xc3\xa9"),
            (0, &["%-5sX", "é"], b"\xc3\xa9   X"),
            (0, &["%.1s", "é"], b"\xc3"),
            (0, &["%c", "é"], b"\xc3"),
            (0, &["%c", ""], b"\0"),
            (0, &["%3c.", "ab"], b"  a."),
            (0, &["%05s", "ab"], b"000ab"),
            (0, &["%05b", "ab"], b"   ab"),
            (0, &["%#q", "a b"], b"'a b'"),
            (0, &["%#q", "it's"], b"'it'\\''s'"),
            (0, &["%.3s", "abcdef"], b"abc"),
            (0, &["%.s.", "abc"], b"."),
            (0, &["%*d", "5", "3"], b"    3"),
            (0, &["%*dX", "-4", "5"], b"5   X"),
            (1, &["%*d", "x", "3"], b"3"),
            (0, &["%.*f", "2", "3.14159"], b"3.14"),
            (0, &["%.*d", "-1", "5"], b"5"),
            (0, &["%s %s\\n", "a"], b"a \n"),
            (0, &["%s,", "a", "b", "c"], b"a,b,c,"),
            (0, &["x", "a", "b"], b"x"),
            (1, &["%d %d\\n", "1", "x", "3"], b"1 0\n3 0\n"),
            (0, &["%s\\n%d\\n", "a", "1", "b"], b"a\n1\nb\n0\n"),
            (0, &["%b", "a\\xffb"], b"a\xffb"),
            (0, &["%b", "a\\cb"], b"a"),
            (0, &["%b", "\\0101"], b"A"),
            (0, &["%b", "\\101"], b"A"),
            (0, &["%b", "\\q\\\"\\'\\?"], b"\\q\\\"\\'\\?"),
            (0, &["%.2b.", "abc"], b"ab."),
            (0, &["%b-%s", "hi\\cignored", "never"], b"hi"),
            (0, &["\\101\\0101\\xe9\\777\\q\\\"\\'\\?"], b"A\x081\xe9\xff\\q\"'?"),
            (0, &["a\\cb"], b"a\\cb"),
            (0, &["\\x"], b"\\x"),
            (0, &["\\xg"], b"\\xg"),
            (0, &["\\e[0m\\E"], b"\x1b[0m\x1b"),
            (0, &["a\\0b"], b"a\0b"),
            (0, &["\\%d", "5"], b"\\5"),
            (0, &["\\303\\251", "\\xc3\\xa9"], b"\xc3\xa9"),
            (0, &["%q", "a b"], b"a\\ b"),
            (0, &["%q", ""], b"''"),
            (0, &["%q", "a'b"], b"a\\'b"),
            (0, &["%10qX", "a b"], b"      a\\ bX"),
            (1, &["%z", "1"], b""),
            (1, &["%"], b""),
            (1, &["abc%"], b"abc"),
            (1, &["%5"], b""),
            (1, &["%y", "1"], b""),
            (1, &["%5%"], b""),
            (0, &["100%%"], b"100%"),
            (1, &["%f", "abc"], b"0.000000"),
            (1, &["%f", "1.5x"], b"1.500000"),
            (1, &["%f", ""], b"0.000000"),
            (0, &["%f", "1.5"], b"1.500000"),
            (0, &["%f", "0x10"], b"16.000000"),
            (0, &["%f", "0x1p3"], b"8.000000"),
            (0, &["%f", "0x.8"], b"0.500000"),
            (0, &["%f", "0x1p-3"], b"0.125000"),
            (1, &["%f", "1e"], b"1.000000"),
            (0, &["%f", "1e-5"], b"0.000010"),
            (0, &["%f", ".5"], b"0.500000"),
            (0, &["%f", "5."], b"5.000000"),
            (1, &["%f", "."], b"0.000000"),
            (1, &["%g", "-n"], b"-0"),
            (0, &["%f", "'a"], b"97.000000"),
            (0, &["%f", " 1"], b"1.000000"),
            (1, &["%f", "1 "], b"1.000000"),
            (0, &["%f", "-0"], b"-0.000000"),
            (0, &["%f", "inf"], b"inf"),
            (0, &["%F", "nan"], b"NAN"),
            (0, &["%E", "inf"], b"INF"),
            (0, &["%05f", "inf"], b"  inf"),
            (0, &["%f", "-infinity"], b"-inf"),
            (0, &["%.0f", "0.5"], b"0"),
            (0, &["%.0f", "1.5"], b"2"),
            (0, &["%.0f", "2.5"], b"2"),
            (0, &["%#.0f", "3"], b"3."),
            (0, &["%.1f", "0.25"], b"0.2"),
            (0, &["%.1f", "0.35"], b"0.3"),
            (0, &["%.1f", "0.45"], b"0.4"),
            (0, &["%.2f", "1.005"], b"1.00"),
            (0, &["%.2f", "1.115"], b"1.12"),
            (0, &["%.2f", "2.675"], b"2.67"),
            (0, &["%.2f", "0.125"], b"0.12"),
            (0, &["%.3f", "1.0005"], b"1.001"),
            (0, &["%.20f", "0.1"], b"0.10000000000000000000"),
            (0, &["%.25g", "0.1"], b"0.1000000000000000000013553"),
            (0, &["%.2f", "9.999"], b"10.00"),
            (0, &["%.1f", "-0.04"], b"-0.0"),
            (0, &["%.2f", "123456789012345678901234567890"], b"123456789012345678899921813504.00"),
            (0, &["%.3f", "1e-300"], b"0.000"),
            (0, &["%.0f", "99999999999999999999.5"], b"100000000000000000000"),
            (0, &["%.1f", "18446744073709551615.55"], b"18446744073709551616.0"),
            (0, &["%05.1f", "-2.25"], b"-02.2"),
            (0, &["%+.1f", "2.25"], b"+2.2"),
            (0, &["%e", "12345.678"], b"1.234568e+04"),
            (0, &["%.0e", "15"], b"2e+01"),
            (0, &["%.0e", "25"], b"2e+01"),
            (0, &["%#.0e", "15"], b"2.e+01"),
            (0, &["%e", "0"], b"0.000000e+00"),
            (0, &["%.2e", "9.999"], b"1.00e+01"),
            (0, &["%.3e", "1e300"], b"1.000e+300"),
            (0, &["%g", "0.0001"], b"0.0001"),
            (0, &["%g", "0.00001234"], b"1.234e-05"),
            (0, &["%g", "123456789"], b"1.23457e+08"),
            (0, &["%g", "100000"], b"100000"),
            (0, &["%g", "1000000"], b"1e+06"),
            (0, &["%g", "999999.5"], b"1e+06"),
            (0, &["%g", "0.5"], b"0.5"),
            (0, &["%g", "0"], b"0"),
            (0, &["%g", "1e300"], b"1e+300"),
            (0, &["%.0g", "5.5"], b"6"),
            (0, &["%.3g", "1234.5"], b"1.23e+03"),
            (0, &["%#g", "1"], b"1.00000"),
            (0, &["%G", "1e20"], b"1E+20"),
            (0, &["%+g", "2"], b"+2"),
            (0, &["%08g", "2.5"], b"000002.5"),
            (0, &["%.15g", "0.1"], b"0.1"),
            (0, &["%.17g", "0.1"], b"0.1"),
            (0, &["%.21g", "3.3"], b"3.29999999999999999996"),
            (0, &["%g", "1e4932"], b"1e+4932"),
            (1, &["%g", "1e5000"], b"inf"),
        ];
        let mut wrong = Vec::new();
        for (code, args, out) in recorded {
            let got = printf(args);
            if got.code != *code || got.out != *out || got.err.is_empty() && *code != 0 {
                let text = String::from_utf8_lossy(&got.out).into_owned();
                wrong.push(format!("{args:?}: {} {text:?} {:?}", got.code, got.err));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn long_fields_are_filled_or_refused_but_never_cut() {
        assert_eq!(printf(&["%10000s", "x"]).out.len(), 10_000);
        assert_eq!(printf(&["%.10000d", "1"]).out.len(), 10_000);
        let refused: [&[&str]; 3] = [
            &["%999999999s", "x"],
            &["%*s", "-999999999", "x"],
            &["%.99999999999999999999f", "1"],
        ];
        for args in refused {
            let got = printf(args);
            assert_eq!((got.code, got.out.len()), (1, 0), "{args:?}");
            assert!(got.err.contains("limit"), "{}", got.err);
        }
        let many: Vec<String> = std::iter::once(r"%s\n".to_string())
            .chain((1..=1500).map(|i| i.to_string()))
            .collect();
        assert!(run(&many).out.ends_with(b"\n1499\n1500\n"));
    }

    #[test]
    fn errors_name_the_bad_value() {
        let errors: [(&[&str], &str); 9] = [
            (&["%d", "xx"], "xx: invalid number"),
            (&["%d", "08"], "08: invalid octal number"),
            (&["%d", "0x1G"], "0x1G: invalid hex number"),
            (
                &["%d", "99999999999999999999"],
                "99999999999999999999: Numerical result out of range",
            ),
            (&["%f", "1.5x"], "1.5x: invalid number"),
            (&["%l"], "`%l': missing format character"),
            (&["%y"], "`y': invalid format character"),
            (&["%é"], "`é': invalid format character"),
            (&["%a", "1"], "`%a' is not supported by fastsh's printf"),
        ];
        for (args, err) in errors {
            assert_eq!(printf(args).err, format!("printf: {err}\n"));
        }
        assert_eq!(printf(&[]).code, 2);
        assert_eq!(printf(&["--"]).code, 2);
        // Bash takes this for an option. The text is what the caller wants to see.
        assert_eq!(printf(&["---\\n"]).out, b"---\n");
        assert_eq!(printf(&["--", "-%s", "x"]).out, b"-x");
    }

    #[test]
    fn conversions_only_bash_has_are_found_before_the_script_starts() {
        for (format, kind) in [("%(%F)T", "%("), ("a%%%5.2a", "%a"), ("%s %n", "%n")] {
            assert_eq!(unsupported_conversion(format).as_deref(), Some(kind));
        }
        for format in ["%s", "%%(x)", "100%", "%-5.3f%%a", "%"] {
            assert_eq!(unsupported_conversion(format), None, "{format}");
        }
    }
}
