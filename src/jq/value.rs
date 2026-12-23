//! JSON values for the built-in `jq`: insertion-ordered objects, cheap clones,
//! jq 1.7 number formatting, ordering and equality.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::rc::Rc;

/// Deepest document the built-in reads, prints or compares.
pub(crate) const MAX_DATA_DEPTH: usize = 2000;
const MAX_PARSE_DEPTH: usize = 500;
const INDEX_THRESHOLD: usize = 16;

/// `Int` is an exact 64-bit integer. `Lit` keeps the input spelling of a number
/// that a double would print differently (`1.0`, `1E+3`, very long integers), as
/// jq 1.7 does until arithmetic produces a new value.
#[derive(Clone, Debug)]
pub(crate) enum Num {
    Int(i64),
    Float(f64),
    Lit(f64, Rc<str>),
}

impl Num {
    pub(crate) fn f(&self) -> f64 {
        match self {
            Num::Int(i) => *i as f64,
            Num::Float(f) | Num::Lit(f, _) => *f,
        }
    }

    /// A computed double: integral values inside the exact range stay integers.
    pub(crate) fn from_f64(f: f64) -> Num {
        if f.fract() == 0.0
            && f.abs() < 9_007_199_254_740_992.0
            && !(f == 0.0 && f.is_sign_negative())
        {
            Num::Int(f as i64)
        } else {
            Num::Float(f)
        }
    }

    pub(crate) fn as_int(&self) -> Option<i64> {
        match self {
            Num::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// Parses a JSON / jq number literal.
    pub(crate) fn parse(text: &str) -> Option<Num> {
        let plain = !text.bytes().any(|b| matches!(b, b'.' | b'e' | b'E'));
        if plain && text != "-0" {
            if let Ok(i) = text.parse::<i64>() {
                return Some(Num::Int(i));
            }
        }
        let f: f64 = text.parse().ok()?;
        let norm = decimal_literal(text);
        let mut shortest = String::new();
        fmt_f64(f, &mut shortest);
        Some(if norm == shortest {
            Num::Float(f)
        } else {
            Num::Lit(f, norm.into())
        })
    }

    pub(crate) fn write(&self, out: &mut String) {
        match self {
            Num::Int(i) => {
                let _ = write!(out, "{i}");
            }
            Num::Float(f) => fmt_f64(*f, out),
            Num::Lit(_, s) => out.push_str(s),
        }
    }

    pub(crate) fn cmp(&self, other: &Num) -> Ordering {
        match (self, other) {
            (Num::Int(a), Num::Int(b)) => a.cmp(b),
            _ => {
                let (a, b) = (self.f(), other.f());
                match a.partial_cmp(&b) {
                    // Distinct long literals that round to the same double
                    // differ; a computed number compares as a double.
                    Some(Ordering::Equal)
                        if !matches!(self, Num::Float(_)) && !matches!(other, Num::Float(_)) =>
                    {
                        let (mut x, mut y) = (String::new(), String::new());
                        self.write(&mut x);
                        other.write(&mut y);
                        cmp_decimal_text(&x, &y).unwrap_or(Ordering::Equal)
                    }
                    Some(o) => o,
                    None => {
                        if a.is_nan() {
                            Ordering::Less
                        } else {
                            Ordering::Greater
                        }
                    }
                }
            }
        }
    }
}

/// Exact order of two decimal literals (`-12`, `9007199254740993.0`, `1.5E+20`), or `None` when
/// either is not one.
fn cmp_decimal_text(a: &str, b: &str) -> Option<Ordering> {
    // (sign, power of ten of the first significant digit, significant digits)
    let split = |s: &str| {
        let (neg, s) = match s.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        let (mantissa, exp) = match s.split_once(['e', 'E']) {
            Some((m, e)) => (m, e.parse::<i64>().ok()?),
            None => (s, 0),
        };
        let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let all = || int.bytes().chain(frac.bytes());
        if !all().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let zeros = all().take_while(|&c| c == b'0').count();
        let mut digits: Vec<u8> = all().skip(zeros).collect();
        while digits.last() == Some(&b'0') {
            digits.pop();
        }
        let sign: i8 = match (digits.is_empty(), neg) {
            (true, _) => 0,
            (false, true) => -1,
            (false, false) => 1,
        };
        let power = if digits.is_empty() {
            0
        } else {
            exp.saturating_add(int.len() as i64 - zeros as i64)
        };
        Some((sign, power, digits))
    };
    let (sa, pa, da) = split(a)?;
    let (sb, pb, db) = split(b)?;
    Some(sa.cmp(&sb).then_with(|| {
        let magnitude = pa.cmp(&pb).then_with(|| da.cmp(&db));
        if sa < 0 {
            magnitude.reverse()
        } else {
            magnitude
        }
    }))
}

/// decNumber's to-string form of a literal (what jq 1.7 echoes back).
fn decimal_literal(text: &str) -> String {
    let (neg, body) = match text.strip_prefix('-') {
        Some(b) => (true, b),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let (mantissa, exp) = match body.split_once(['e', 'E']) {
        Some((m, e)) => (
            m,
            e.parse::<i64>()
                .unwrap_or(0)
                .clamp(-999_999_999, 999_999_999),
        ),
        None => (body, 0),
    };
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let mut digits: String = format!("{int}{frac}").trim_start_matches('0').to_string();
    if digits.is_empty() {
        digits.push('0');
    }
    let exp = exp - frac.len() as i64;
    let adjusted = exp + digits.len() as i64 - 1;
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    if exp <= 0 && adjusted >= -6 {
        let point = digits.len() as i64 + exp;
        if exp == 0 {
            out.push_str(&digits);
        } else if point > 0 {
            out.push_str(&digits[..point as usize]);
            out.push('.');
            out.push_str(&digits[point as usize..]);
        } else {
            out.push_str("0.");
            for _ in 0..-point {
                out.push('0');
            }
            out.push_str(&digits);
        }
    } else {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let _ = write!(out, "E{adjusted:+}");
    }
    out
}

/// jq's shortest-round-trip rendering of a double.
pub(crate) fn fmt_f64(f: f64, out: &mut String) {
    if f.is_nan() {
        out.push_str("null");
        return;
    }
    let f = if f.is_infinite() {
        f64::MAX.copysign(f)
    } else {
        f
    };
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let mantissa = match mantissa.strip_prefix('-') {
        Some(m) => {
            out.push('-');
            m
        }
        None => mantissa,
    };
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let n = digits.len() as i32;
    let point = exp + 1;
    if point <= -4 || point > n + 15 {
        out.push_str(mantissa);
        let _ = write!(out, "e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs());
    } else if point <= 0 {
        out.push_str("0.");
        for _ in 0..-point {
            out.push('0');
        }
        out.push_str(&digits);
    } else if point < n {
        out.push_str(&digits[..point as usize]);
        out.push('.');
        out.push_str(&digits[point as usize..]);
    } else {
        out.push_str(&digits);
        for _ in 0..point - n {
            out.push('0');
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Items(pub(crate) Vec<Value>);

#[derive(Clone, Debug, Default)]
pub(crate) struct Object {
    entries: Vec<(Rc<str>, Value)>,
    // Built only for large objects.
    #[allow(clippy::box_collection)]
    index: Option<Box<HashMap<Rc<str>, usize>>>,
}

/// Frees a deep value without recursing (filters can build very deep ones).
fn drop_iteratively(mut stack: Vec<Value>) {
    while let Some(v) = stack.pop() {
        match v {
            Value::Arr(rc) => {
                if let Some(mut items) = Rc::into_inner(rc) {
                    stack.append(&mut items.0);
                }
            }
            Value::Obj(rc) => {
                if let Some(mut o) = Rc::into_inner(rc) {
                    stack.extend(o.entries.drain(..).map(|(_, v)| v));
                }
            }
            _ => {}
        }
    }
}

impl Drop for Items {
    fn drop(&mut self) {
        if self.0.iter().any(Value::is_container) {
            drop_iteratively(std::mem::take(&mut self.0));
        }
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        if self.entries.iter().any(|(_, v)| v.is_container()) {
            drop_iteratively(self.entries.drain(..).map(|(_, v)| v).collect());
        }
    }
}

impl Object {
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn iter(&self) -> std::slice::Iter<'_, (Rc<str>, Value)> {
        self.entries.iter()
    }

    pub(crate) fn position(&self, key: &str) -> Option<usize> {
        match &self.index {
            Some(idx) => idx.get(key).copied(),
            None => self.entries.iter().position(|(k, _)| &**k == key),
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        self.position(key).map(|p| &self.entries[p].1)
    }

    pub(crate) fn insert(&mut self, key: Rc<str>, val: Value) {
        if let Some(p) = self.position(&key) {
            self.entries[p].1 = val;
            return;
        }
        if let Some(idx) = self.index.as_mut() {
            idx.insert(key.clone(), self.entries.len());
        }
        self.entries.push((key, val));
        if self.index.is_none() && self.entries.len() >= INDEX_THRESHOLD {
            self.reindex();
        }
    }

    fn reindex(&mut self) {
        self.index = (self.entries.len() >= INDEX_THRESHOLD).then(|| {
            Box::new(
                self.entries
                    .iter()
                    .enumerate()
                    .map(|(i, (k, _))| (k.clone(), i))
                    .collect(),
            )
        });
    }

    pub(crate) fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        let p = self.position(key)?;
        Some(&mut self.entries[p].1)
    }

    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.entries.retain(|(k, _)| keep(k));
        self.reindex();
    }

    pub(crate) fn sort_by_key(&mut self) {
        self.entries.sort_by(|a, b| a.0.cmp(&b.0));
        self.reindex();
    }

    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut Value> {
        self.entries.iter_mut().map(|(_, v)| v)
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Num(Num),
    Str(Rc<str>),
    Arr(Rc<Items>),
    Obj(Rc<Object>),
}

impl Value {
    pub(crate) fn str(s: impl Into<Rc<str>>) -> Value {
        Value::Str(s.into())
    }

    pub(crate) fn arr(v: Vec<Value>) -> Value {
        Value::Arr(Rc::new(Items(v)))
    }

    pub(crate) fn obj(o: Object) -> Value {
        Value::Obj(Rc::new(o))
    }

    /// The bytes a copy of this value takes; what its items point to is shared, not copied.
    pub(crate) fn shallow_size(&self) -> usize {
        match self {
            Value::Str(s) => s.len(),
            Value::Arr(a) => size_of_val(a.0.as_slice()),
            Value::Obj(o) => size_of_val(o.entries.as_slice()),
            _ => 0,
        }
    }

    pub(crate) fn int(i: i64) -> Value {
        Value::Num(Num::Int(i))
    }

    pub(crate) fn num(f: f64) -> Value {
        Value::Num(Num::from_f64(f))
    }

    fn is_container(&self) -> bool {
        matches!(self, Value::Arr(_) | Value::Obj(_))
    }

    pub(crate) fn truthy(&self) -> bool {
        !matches!(self, Value::Null | Value::Bool(false))
    }

    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Num(_) => "number",
            Value::Str(_) => "string",
            Value::Arr(_) => "array",
            Value::Obj(_) => "object",
        }
    }

    /// `number (5)`, as jq names a value in its error messages.
    pub(crate) fn describe(&self) -> String {
        let mut s = String::new();
        self.write_short(&mut s);
        if s.len() > 14 {
            let mut cut = 11;
            while !s.is_char_boundary(cut) {
                cut -= 1;
            }
            s.truncate(cut);
            s.push_str("...");
        }
        format!("{} ({s})", self.type_name())
    }

    fn write_short(&self, out: &mut String) {
        // Only the first few characters are shown, so stop early.
        if out.len() > 14 {
            return;
        }
        match self {
            Value::Arr(a) => {
                out.push('[');
                for (i, v) in a.0.iter().enumerate() {
                    if out.len() > 14 {
                        return;
                    }
                    if i > 0 {
                        out.push(',');
                    }
                    v.write_short(out);
                }
                out.push(']');
            }
            Value::Obj(o) => {
                out.push('{');
                for (i, (k, v)) in o.iter().enumerate() {
                    if out.len() > 14 {
                        return;
                    }
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(k, out);
                    out.push(':');
                    v.write_short(out);
                }
                out.push('}');
            }
            Value::Str(s) => {
                let head: String = s.chars().take(16).collect();
                write_json_string(&head, out);
            }
            other => other.write_compact(out),
        }
    }

    pub(crate) fn write_compact(&self, out: &mut String) {
        let _ = write_value(self, out, Indent::None, 0);
    }

    pub(crate) fn to_json(&self) -> String {
        let mut s = String::new();
        self.write_compact(&mut s);
        s
    }

    /// `to_json` for text a filter can observe: a value too deep or large to render in full is an
    /// error, never a cut-off string.
    pub(crate) fn try_to_json(&self) -> Result<String, &'static str> {
        let mut s = String::new();
        write_value(self, &mut s, Indent::None, 0)?;
        Ok(s)
    }

    /// `tostring`: strings verbatim, everything else as JSON.
    pub(crate) fn try_to_text(&self) -> Result<Rc<str>, &'static str> {
        match self {
            Value::Str(s) => Ok(s.clone()),
            other => other.try_to_json().map(Into::into),
        }
    }

    pub(crate) fn sort_keys(&mut self, depth: usize) {
        if depth > MAX_DATA_DEPTH {
            return;
        }
        match self {
            Value::Arr(a) => {
                for v in &mut Rc::make_mut(a).0 {
                    v.sort_keys(depth + 1);
                }
            }
            Value::Obj(o) => {
                let o = Rc::make_mut(o);
                o.sort_by_key();
                for v in o.values_mut() {
                    v.sort_keys(depth + 1);
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Indent {
    None,
    Spaces(usize),
    Tab,
}

pub(crate) fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    let mut last = 0;
    for (i, b) in s.bytes().enumerate() {
        let esc: &str = match b {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            8 => "\\b",
            12 => "\\f",
            0..=0x1f | 0x7f => "",
            _ => continue,
        };
        out.push_str(&s[last..i]);
        if esc.is_empty() {
            let _ = write!(out, "\\u{b:04x}");
        } else {
            out.push_str(esc);
        }
        last = i + 1;
    }
    out.push_str(&s[last..]);
    out.push('"');
}

/// Largest single rendering; a filter cannot make the printer exhaust memory.
pub(crate) const MAX_RENDERED_BYTES: usize = 256 * 1024 * 1024;

pub(crate) fn write_value(
    v: &Value,
    out: &mut String,
    indent: Indent,
    level: usize,
) -> Result<(), &'static str> {
    if level > MAX_DATA_DEPTH {
        return Err("value is too deeply nested to print");
    }
    if out.len() > MAX_RENDERED_BYTES {
        return Err("output is too large");
    }
    let newline = |out: &mut String, level: usize| match indent {
        Indent::None => {}
        Indent::Spaces(n) => {
            out.push('\n');
            for _ in 0..n * level {
                out.push(' ');
            }
        }
        Indent::Tab => {
            out.push('\n');
            for _ in 0..level {
                out.push('\t');
            }
        }
    };
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Num(n) => n.write(out),
        Value::Str(s) => write_json_string(s, out),
        Value::Arr(a) => {
            out.push('[');
            for (i, item) in a.0.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, level + 1);
                write_value(item, out, indent, level + 1)?;
            }
            if !a.0.is_empty() {
                newline(out, level);
            }
            out.push(']');
        }
        Value::Obj(o) => {
            out.push('{');
            for (i, (k, item)) in o.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, level + 1);
                write_json_string(k, out);
                out.push(':');
                if !matches!(indent, Indent::None) {
                    out.push(' ');
                }
                write_value(item, out, indent, level + 1)?;
            }
            if o.len() > 0 {
                newline(out, level);
            }
            out.push('}');
        }
    }
    Ok(())
}

fn type_rank(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(false) => 1,
        Value::Bool(true) => 2,
        Value::Num(_) => 3,
        Value::Str(_) => 4,
        Value::Arr(_) => 5,
        Value::Obj(_) => 6,
    }
}

/// jq's total order over all values.
pub(crate) fn compare(a: &Value, b: &Value) -> Ordering {
    compare_depth(a, b, 0)
}

fn compare_depth(a: &Value, b: &Value, depth: usize) -> Ordering {
    let rank = type_rank(a).cmp(&type_rank(b));
    if rank != Ordering::Equal || depth > MAX_DATA_DEPTH {
        return rank;
    }
    match (a, b) {
        (Value::Num(x), Value::Num(y)) => x.cmp(y),
        (Value::Str(x), Value::Str(y)) => x.cmp(y),
        (Value::Arr(x), Value::Arr(y)) => {
            for (i, j) in x.0.iter().zip(y.0.iter()) {
                let o = compare_depth(i, j, depth + 1);
                if o != Ordering::Equal {
                    return o;
                }
            }
            x.0.len().cmp(&y.0.len())
        }
        (Value::Obj(x), Value::Obj(y)) => {
            let mut kx: Vec<&str> = x.iter().map(|(k, _)| &**k).collect();
            let mut ky: Vec<&str> = y.iter().map(|(k, _)| &**k).collect();
            kx.sort_unstable();
            ky.sort_unstable();
            let o = kx.cmp(&ky);
            if o != Ordering::Equal {
                return o;
            }
            for k in kx {
                if let (Some(i), Some(j)) = (x.get(k), y.get(k)) {
                    let o = compare_depth(i, j, depth + 1);
                    if o != Ordering::Equal {
                        return o;
                    }
                }
            }
            Ordering::Equal
        }
        _ => Ordering::Equal,
    }
}

pub(crate) fn equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Num(x), Value::Num(y)) => {
            !x.f().is_nan() && !y.f().is_nan() && x.cmp(y) == Ordering::Equal
        }
        _ => compare(a, b) == Ordering::Equal,
    }
}

// ---------------------------------------------------------------------------
// JSON reader
// ---------------------------------------------------------------------------

/// Reads a stream of whitespace-separated JSON values.
pub(crate) struct JsonReader<'a> {
    text: &'a str,
    pub(crate) pos: usize,
}

impl<'a> JsonReader<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Self { text, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn fail<T>(&self, what: &str) -> Result<T, String> {
        let before = &self.text.as_bytes()[..self.pos.min(self.text.len())];
        let line = 1 + before.iter().filter(|b| **b == b'\n').count();
        let col = 1 + before.iter().rev().take_while(|b| **b != b'\n').count();
        Err(format!("{what} at line {line}, column {col}"))
    }

    pub(crate) fn next_value(&mut self) -> Result<Option<Value>, String> {
        self.skip_ws();
        if self.pos >= self.text.len() {
            return Ok(None);
        }
        self.value(0).map(Some)
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_PARSE_DEPTH {
            return self.fail("Exceeds depth limit for parsing");
        }
        self.skip_ws();
        match self.peek() {
            None => self.fail("Unfinished JSON term at EOF"),
            Some(b'{') => {
                self.pos += 1;
                let mut o = Object::default();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Value::obj(o));
                }
                loop {
                    self.skip_ws();
                    if self.peek() != Some(b'"') {
                        return self.fail("Expected string key");
                    }
                    let key = self.string()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return self.fail("Expected ':' after object key");
                    }
                    self.pos += 1;
                    let v = self.value(depth + 1)?;
                    o.insert(key.into(), v);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Value::obj(o));
                        }
                        None => return self.fail("Unfinished JSON term at EOF"),
                        _ => return self.fail("Expected ',' or '}'"),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut a = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Value::arr(a));
                }
                loop {
                    a.push(self.value(depth + 1)?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Value::arr(a));
                        }
                        None => return self.fail("Unfinished JSON term at EOF"),
                        _ => return self.fail("Expected ',' or ']'"),
                    }
                }
            }
            Some(b'"') => Ok(Value::str(self.string()?)),
            Some(_) => {
                let start = self.pos;
                while matches!(
                    self.peek(),
                    Some(b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'+' | b'-' | b'.')
                ) {
                    self.pos += 1;
                }
                let word = &self.text[start..self.pos];
                Ok(match word {
                    "null" => Value::Null,
                    "true" => Value::Bool(true),
                    "false" => Value::Bool(false),
                    "NaN" | "nan" => Value::Num(Num::Float(f64::NAN)),
                    "Infinity" => Value::Num(Num::Float(f64::INFINITY)),
                    "-Infinity" => Value::Num(Num::Float(f64::NEG_INFINITY)),
                    _ => {
                        let first = word.bytes().next().unwrap_or(0);
                        let numeric = (first.is_ascii_digit() || first == b'-')
                            && !word.contains("inf")
                            && !word.contains("nan");
                        match numeric.then(|| Num::parse(word)).flatten() {
                            Some(n) => Value::Num(n),
                            None => {
                                self.pos = start;
                                return self.fail("Invalid numeric literal");
                            }
                        }
                    }
                })
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let h = self
            .text
            .get(self.pos..self.pos + 4)
            .and_then(|h| u32::from_str_radix(h, 16).ok());
        match h {
            Some(h) => {
                self.pos += 4;
                Ok(h)
            }
            None => self.fail("Invalid \\uXXXX escape"),
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            let start = self.pos;
            while !matches!(self.peek(), None | Some(b'"' | b'\\')) {
                self.pos += 1;
            }
            out.push_str(&self.text[start..self.pos]);
            match self.peek() {
                None => return self.fail("Unfinished string"),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                _ => {
                    self.pos += 1;
                    let e = self.peek();
                    self.pos += 1;
                    match e {
                        Some(b'n') => out.push('\n'),
                        Some(b't') => out.push('\t'),
                        Some(b'r') => out.push('\r'),
                        Some(b'b') => out.push('\u{8}'),
                        Some(b'f') => out.push('\u{c}'),
                        Some(c @ (b'"' | b'\\' | b'/')) => out.push(c as char),
                        Some(b'u') => {
                            let mut code = self.hex4()?;
                            if (0xd800..0xdc00).contains(&code)
                                && self.text[self.pos..].starts_with("\\u")
                            {
                                self.pos += 2;
                                let low = self.hex4()?;
                                if (0xdc00..0xe000).contains(&low) {
                                    code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                }
                            }
                            out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        }
                        _ => return self.fail("Invalid escape"),
                    }
                }
            }
        }
    }
}

/// One complete JSON document (`--argjson`, `fromjson`).
pub(crate) fn parse_one(text: &str) -> Result<Value, String> {
    let mut r = JsonReader::new(text);
    let v = r
        .next_value()?
        .ok_or_else(|| "Expected JSON value".to_string())?;
    r.skip_ws();
    if r.pos < text.len() {
        return r.fail("Unexpected extra JSON values");
    }
    Ok(v)
}
