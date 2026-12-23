//! Builtins: the native ones, plus jq's own definitions for those written in jq.

use std::cmp::Ordering;
use std::rc::Rc;

use grep_matcher::{Captures, Matcher};
use grep_regex::{RegexMatcher, RegexMatcherBuilder};

use super::dates;
use super::eval::{error, Env, Interp, Out, Stop, R};
use super::parse::{Format, Node, Op};
use super::value::{self, compare, equal, Num, Object, Value};

const MAX_REGEXES: usize = 64;
const MAX_STRING: usize = 64 * 1024 * 1024;
const MAX_INDEX: i64 = 10_000_000;

macro_rules! natives {
    ($($variant:ident = $name:literal / $arity:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq)]
        pub(crate) enum Native { $($variant),+ }

        impl Native {
            pub(crate) fn lookup(name: &str, arity: usize) -> Option<Native> {
                match (name, arity) {
                    $(($name, $arity) => Some(Native::$variant),)+
                    _ => None,
                }
            }

            pub(crate) fn known(name: &str) -> bool {
                matches!(name, $($name)|+)
            }
        }
    };
}

natives!(
    Empty = "empty" / 0,
    Not = "not" / 0,
    Length = "length" / 0,
    Utf8ByteLength = "utf8bytelength" / 0,
    Type = "type" / 0,
    Keys = "keys" / 0,
    KeysUnsorted = "keys_unsorted" / 0,
    Has = "has" / 1,
    Contains = "contains" / 1,
    Add = "add" / 0,
    Error0 = "error" / 0,
    ToString = "tostring" / 0,
    ToNumber = "tonumber" / 0,
    ToJson = "tojson" / 0,
    FromJson = "fromjson" / 0,
    Explode = "explode" / 0,
    Implode = "implode" / 0,
    AsciiDowncase = "ascii_downcase" / 0,
    AsciiUpcase = "ascii_upcase" / 0,
    LTrimStr = "ltrimstr" / 1,
    RTrimStr = "rtrimstr" / 1,
    StartsWith = "startswith" / 1,
    EndsWith = "endswith" / 1,
    Split = "split" / 1,
    StrIndices = "_strindices" / 1,
    MatchImpl = "_match_impl" / 3,
    Sort = "sort" / 0,
    SortByImpl = "_sort_by_impl" / 1,
    GroupByImpl = "_group_by_impl" / 1,
    MinByImpl = "_min_by_impl" / 1,
    MaxByImpl = "_max_by_impl" / 1,
    Min = "min" / 0,
    Max = "max" / 0,
    Reverse = "reverse" / 0,
    GetPath = "getpath" / 1,
    SetPath = "setpath" / 2,
    DelPaths = "delpaths" / 1,
    Path = "path" / 1,
    Range2 = "range" / 2,
    Limit = "limit" / 2,
    First = "first" / 1,
    While = "while" / 2,
    Until = "until" / 2,
    Repeat = "repeat" / 1,
    Input = "input" / 0,
    Inputs = "inputs" / 0,
    Debug0 = "debug" / 0,
    Stderr = "stderr" / 0,
    Env = "env" / 0,
    Halt = "halt" / 0,
    HaltError = "halt_error" / 1,
    Format = "format" / 1,
    Now = "now" / 0,
    Gmtime = "gmtime" / 0,
    Mktime = "mktime" / 0,
    Strftime = "strftime" / 1,
    Strptime = "strptime" / 1,
    Infinite = "infinite" / 0,
    Nan = "nan" / 0,
    IsInfinite = "isinfinite" / 0,
    IsNan = "isnan" / 0,
    IsNormal = "isnormal" / 0,
    Floor = "floor" / 0,
    Ceil = "ceil" / 0,
    Round = "round" / 0,
    Trunc = "trunc" / 0,
    Fabs = "fabs" / 0,
    Sqrt = "sqrt" / 0,
    Cbrt = "cbrt" / 0,
    Log = "log" / 0,
    Log2 = "log2" / 0,
    Log10 = "log10" / 0,
    Exp = "exp" / 0,
    Exp2 = "exp2" / 0,
    Exp10 = "exp10" / 0,
    Sin = "sin" / 0,
    Cos = "cos" / 0,
    Tan = "tan" / 0,
    Asin = "asin" / 0,
    Acos = "acos" / 0,
    Atan = "atan" / 0,
    Pow = "pow" / 2,
    Atan2 = "atan2" / 2,
    Fmod = "fmod" / 2,
    Fmin = "fmin" / 2,
    Fmax = "fmax" / 2,
);

/// Builtins that can appear inside a path expression.
pub(crate) fn is_path_native(f: Native) -> bool {
    matches!(
        f,
        Native::Empty
            | Native::GetPath
            | Native::First
            | Native::Limit
            | Native::Error0
            | Native::Debug0
    )
}

/// Definitions from jq 1.7.1's `builtin.jq` (MIT licence, jq authors).
const PRELUDE: &[&str] = &[
    r#"def halt_error: halt_error(5);"#,
    r#"def error(msg): msg|error;"#,
    r#"def map(f): [.[] | f];"#,
    r#"def select(f): if f then . else empty end;"#,
    r#"def sort_by(f): _sort_by_impl(map([f]));"#,
    r#"def group_by(f): _group_by_impl(map([f]));"#,
    r#"def unique: group_by(.) | map(.[0]);"#,
    r#"def unique_by(f): group_by(f) | map(.[0]);"#,
    r#"def max_by(f): _max_by_impl(map([f]));"#,
    r#"def min_by(f): _min_by_impl(map([f]));"#,
    r#"def del(f): delpaths([path(f)]);"#,
    r#"def abs: if . < 0 then - . else . end;"#,
    r#"def map_values(f): .[] |= f;"#,
    r#"def recurse(f): def r: ., (f | r); r;"#,
    r#"def recurse(f; cond): def r: ., (f | select(cond) | r); r;"#,
    r#"def recurse: recurse(.[]?);"#,
    r#"def to_entries: [keys_unsorted[] as $k | {key: $k, value: .[$k]}];"#,
    r#"def from_entries: map({(.key // .Key // .name // .Name): (if has("value") then .value else .Value end)}) | add | .//={};"#,
    r#"def with_entries(f): to_entries | map(f) | from_entries;"#,
    r#"def indices($i): if type == "array" and ($i|type) == "array" then .[$i]
        elif type == "array" then .[[$i]]
        elif type == "string" and ($i|type) == "string" then _strindices($i)
        else .[$i] end;"#,
    r#"def index($i): indices($i) | .[0];"#,
    r#"def rindex($i): indices($i) | .[-1:][0];"#,
    r#"def paths: path(recurse)|select(length > 0);"#,
    r#"def paths(node_filter): path(recurse|select(node_filter))|select(length > 0);"#,
    r#"def isfinite: type == "number" and (isinfinite | not);"#,
    r#"def arrays: select(type == "array");"#,
    r#"def objects: select(type == "object");"#,
    r#"def iterables: select(type|. == "array" or . == "object");"#,
    r#"def booleans: select(type == "boolean");"#,
    r#"def numbers: select(type == "number");"#,
    r#"def normals: select(isnormal);"#,
    r#"def finites: select(isfinite);"#,
    r#"def strings: select(type == "string");"#,
    r#"def nulls: select(. == null);"#,
    r#"def values: select(. != null);"#,
    r#"def scalars: select(type|. != "array" and . != "object");"#,
    r#"def join($x): reduce .[] as $i (null;
        (if .==null then "" else .+$x end) +
        ($i | if type=="boolean" or type=="number" then tostring else .//"" end)
      ) // "";"#,
    r#"def flatten($x): def _flatten($x): reduce .[] as $i ([]; if $i | type == "array" and $x != 0 then . + ($i | _flatten($x-1)) else . + [$i] end);
        if $x < 0 then error("flatten depth must not be negative") else _flatten($x) end;"#,
    r#"def flatten: flatten(1000000000);"#,
    r#"def range($x): range(0;$x);"#,
    r#"def fromdateiso8601: strptime("%Y-%m-%dT%H:%M:%SZ")|mktime;"#,
    r#"def todateiso8601: strftime("%Y-%m-%dT%H:%M:%SZ");"#,
    r#"def fromdate: fromdateiso8601;"#,
    r#"def todate: todateiso8601;"#,
    r#"def match(re; mode): _match_impl(re; mode; false)|.[];"#,
    r#"def match($val): ($val|type) as $vt | if $vt == "string" then match($val; null)
        elif $vt == "array" and ($val | length) > 1 then match($val[0]; $val[1])
        elif $vt == "array" and ($val | length) > 0 then match($val[0]; null)
        else error( $vt + " not a string or array") end;"#,
    r#"def test(re; mode): _match_impl(re; mode; true);"#,
    r#"def test($val): ($val|type) as $vt | if $vt == "string" then test($val; null)
        elif $vt == "array" and ($val | length) > 1 then test($val[0]; $val[1])
        elif $vt == "array" and ($val | length) > 0 then test($val[0]; null)
        else error( $vt + " not a string or array") end;"#,
    r#"def capture(re; mods): match(re; mods) | reduce ( .captures | .[] | select(.name != null) | { (.name) : .string } ) as $pair ({}; . + $pair);"#,
    r#"def capture($val): ($val|type) as $vt | if $vt == "string" then capture($val; null)
        elif $vt == "array" and ($val | length) > 1 then capture($val[0]; $val[1])
        elif $vt == "array" and ($val | length) > 0 then capture($val[0]; null)
        else error( $vt + " not a string or array") end;"#,
    r#"def scan($re; $flags): match($re; "g" + $flags)
        | if (.captures|length > 0) then [ .captures | .[] | .string ] else .string end;"#,
    r#"def scan($re): scan($re; null);"#,
    r#"def splits($re; flags): . as $s
        | [ match($re; "g" + flags) | (.offset, .offset + .length) ]
        | [0] + . +[$s|length]
        | . as $b | range(0; $b|length; 2) as $i
        | $s[$b[$i]:$b[$i+1]];"#,
    r#"def splits($re): splits($re; null);"#,
    r#"def split($re; flags): [ splits($re; flags) ];"#,
    r#"def sub($re; s; $flags):
       . as $in
       | (reduce match($re; $flags) as $edit
            ({result: [], previous: 0};
                $in[ .previous: ($edit | .offset) ] as $gap
                | [reduce ( $edit | .captures | .[] | select(.name != null) | { (.name) : .string } ) as $pair
                     ({}; . + $pair) | s ] as $inserts
                | reduce range(0; $inserts|length) as $ix (.; .result[$ix] += $gap + $inserts[$ix])
                | .previous = ($edit | .offset + .length ) )
              | .result[] + $in[.previous:] )
          // $in;"#,
    r#"def sub($re; s): sub($re; s; "");"#,
    r#"def gsub($re; s; flags): sub($re; s; flags + "g");"#,
    r#"def gsub($re; s): sub($re; s; "g");"#,
    r#"def range($init; $upto; $by):
        if $by > 0 then $init|while(. < $upto; . + $by)
        elif $by < 0 then $init|while(. > $upto; . + $by)
        else empty end;"#,
    r#"def isempty(g): first((g|false), true);"#,
    r#"def all(generator; condition): isempty(generator|condition and empty);"#,
    r#"def any(generator; condition): isempty(generator|condition or empty)|not;"#,
    r#"def all(condition): all(.[]; condition);"#,
    r#"def any(condition): any(.[]; condition);"#,
    r#"def all: all(.[]; .);"#,
    r#"def any: any(.[]; .);"#,
    r#"def last(g): reduce g as $item (null; $item);"#,
    r#"def nth($n; g):
        if $n < 0 then error("nth doesn't support negative indices")
        else label $out | foreach g as $item ($n + 1; . - 1; if . <= 0 then $item, break $out else empty end) end;"#,
    r#"def first: .[0];"#,
    r#"def last: .[-1];"#,
    r#"def nth($n): .[$n];"#,
    r#"def combinations: if length == 0 then [] else
        .[0][] as $x | (.[1:] | combinations) as $y | [$x] + $y end;"#,
    r#"def combinations(n): . as $dot | [range(n) | $dot] | combinations;"#,
    r#"def transpose: [range(0; map(length)|max // 0) as $i | [.[][$i]]];"#,
    r#"def in(xs): . as $x | xs | has($x);"#,
    r#"def inside(xs): . as $x | xs | contains($x);"#,
    r#"def truncate_stream(stream):
        . as $n | null | stream | . as $input | if (.[0]|length) > $n then setpath([0];$input[0][$n:]) else empty end;"#,
    r#"def fromstream(i): {x: null, e: false} as $init |
        foreach i as $i ($init
        ; if .e then $init else . end
        | if $i|length == 2
          then setpath(["e"]; $i[0]|length==0) | setpath(["x"]+$i[0]; $i[1])
          else setpath(["e"]; $i[0]|length==1) end
        ; if .e then .x else empty end);"#,
    r#"def tostream: path(def r: (.[]?|r), .; r) as $p |
        getpath($p) |
        reduce path(.[]?) as $q ([$p, .]; [$p+$q]);"#,
    r#"def bsearch($target):
        if length == 0 then -1
        elif length == 1 then
           if $target == .[0] then 0 elif $target < .[0] then -1 else -2 end
        else . as $in
          | [0, length-1, null]
          | until( .[0] > .[1] ;
                   if .[2] != null then (.[1] = -1)
                   else
                     ( ( (.[1] + .[0]) / 2 ) | floor ) as $mid
                     | $in[$mid] as $monkey
                     | if $monkey == $target then (.[2] = $mid)
                       elif .[0] == .[1] then (.[1] = -1)
                       elif $monkey < $target then (.[0] = ($mid + 1))
                       else (.[1] = ($mid - 1))
                       end
                   end )
          | if .[2] == null then
               if $in[ .[0] ] < $target then (-2 -.[0]) else (-1 -.[0]) end
            else .[2] end
        end;"#,
    r#"def walk(f):
        def w:
          if type == "object" then map_values(w)
          elif type == "array" then map(w)
          else . end
          | f;
        w;"#,
    r#"def pick(pathexps): . as $in
        | reduce path(pathexps) as $a (null; setpath($a; $in|getpath($a)) );"#,
    r#"def debug(msgs): (msgs | debug | empty), .;"#,
    r#"def INDEX(stream; idx_expr): reduce stream as $row ({}; .[$row|idx_expr|tostring] = $row);"#,
    r#"def INDEX(idx_expr): INDEX(.[]; idx_expr);"#,
    r#"def JOIN($idx; idx_expr): [.[] | [., $idx[idx_expr]]];"#,
    r#"def JOIN($idx; stream; idx_expr): stream | [., $idx[idx_expr]];"#,
    r#"def JOIN($idx; stream; idx_expr; join_expr): stream | [., $idx[idx_expr]] | join_expr;"#,
    r#"def IN(s): any(s == .; .);"#,
    r#"def IN(src; s): any(src == s; .);"#,
];

fn header(src: &str) -> (&str, usize) {
    let rest = &src["def ".len()..];
    let end = rest.find(['(', ':']).unwrap_or(rest.len());
    let arity = if rest[end..].starts_with('(') {
        let params = &rest[end + 1..];
        1 + params[..params.find(')').unwrap_or(0)].matches(';').count()
    } else {
        0
    };
    (&rest[..end], arity)
}

pub(crate) fn prelude_source(name: &str, arity: usize) -> Option<&'static str> {
    PRELUDE.iter().copied().find(|s| header(s) == (name, arity))
}

pub(crate) fn prelude_known(name: &str) -> bool {
    PRELUDE.iter().any(|s| header(s).0 == name)
}

// ---------------------------------------------------------------------------
// Operators
// ---------------------------------------------------------------------------

/// Integers stay exact only while a double could hold them, as in jq.
fn exact(n: Option<i64>) -> Option<Num> {
    const LIMIT: u64 = 1 << 53;
    n.filter(|n| n.unsigned_abs() <= LIMIT).map(Num::Int)
}

fn small(a: &Num, b: &Num) -> Option<(i64, i64)> {
    const LIMIT: u64 = 1 << 53;
    a.as_int()
        .zip(b.as_int())
        .filter(|(x, y)| x.unsigned_abs() <= LIMIT && y.unsigned_abs() <= LIMIT)
}

fn pair_error<T>(l: &Value, r: &Value, what: &str) -> Result<T, Stop> {
    error(format!("{} and {} {what}", l.describe(), r.describe()))
}

fn deep_merge(a: &mut Object, b: &Object, depth: usize) {
    for (k, v) in b.iter() {
        match (a.get_mut(k), v) {
            (Some(Value::Obj(x)), Value::Obj(y)) if depth < value::MAX_DATA_DEPTH => {
                deep_merge(Rc::make_mut(x), y, depth + 1);
            }
            _ => a.insert(k.clone(), v.clone()),
        }
    }
}

pub(crate) fn add(l: Value, r: Value) -> Result<Value, Stop> {
    Ok(match (l, r) {
        (Value::Null, x) | (x, Value::Null) => x,
        (Value::Num(a), Value::Num(b)) => Value::Num(
            exact(small(&a, &b).and_then(|(x, y)| x.checked_add(y)))
                .unwrap_or_else(|| Num::from_f64(a.f() + b.f())),
        ),
        (Value::Str(a), Value::Str(b)) => {
            if a.len() + b.len() > MAX_STRING {
                return Err(Stop::Fatal("string is too long".into()));
            }
            let mut s = String::with_capacity(a.len() + b.len());
            s.push_str(&a);
            s.push_str(&b);
            Value::str(s)
        }
        (Value::Arr(mut a), Value::Arr(b)) => {
            Rc::make_mut(&mut a).0.extend(b.0.iter().cloned());
            Value::Arr(a)
        }
        (Value::Obj(mut a), Value::Obj(b)) => {
            let m = Rc::make_mut(&mut a);
            for (k, v) in b.iter() {
                m.insert(k.clone(), v.clone());
            }
            Value::Obj(a)
        }
        (a, b) => return pair_error(&a, &b, "cannot be added"),
    })
}

pub(crate) fn binary(op: Op, l: Value, r: Value) -> Result<Value, Stop> {
    Ok(match op {
        Op::Eq => Value::Bool(equal(&l, &r)),
        Op::Ne => Value::Bool(!equal(&l, &r)),
        Op::Lt => Value::Bool(compare(&l, &r) == Ordering::Less),
        Op::Le => Value::Bool(compare(&l, &r) != Ordering::Greater),
        Op::Gt => Value::Bool(compare(&l, &r) == Ordering::Greater),
        Op::Ge => Value::Bool(compare(&l, &r) != Ordering::Less),
        Op::Add => add(l, r)?,
        Op::Sub => match (&l, &r) {
            (Value::Num(a), Value::Num(b)) => Value::Num(
                exact(small(a, b).and_then(|(x, y)| x.checked_sub(y)))
                    .unwrap_or_else(|| Num::from_f64(a.f() - b.f())),
            ),
            (Value::Arr(a), Value::Arr(b)) => Value::arr(
                a.0.iter()
                    .filter(|x| !b.0.iter().any(|y| equal(x, y)))
                    .cloned()
                    .collect(),
            ),
            _ => return pair_error(&l, &r, "cannot be subtracted"),
        },
        Op::Mul => match (&l, &r) {
            (Value::Num(a), Value::Num(b)) => Value::Num(
                exact(small(a, b).and_then(|(x, y)| x.checked_mul(y)))
                    .unwrap_or_else(|| Num::from_f64(a.f() * b.f())),
            ),
            (Value::Str(s), Value::Num(n)) | (Value::Num(n), Value::Str(s)) => {
                let n = n.f();
                if n.is_nan() || n < 0.0 {
                    Value::Null
                } else {
                    let count = n as usize;
                    if count.saturating_mul(s.len()) > MAX_STRING {
                        return Err(Stop::Fatal("string is too long".into()));
                    }
                    Value::str(if s.is_empty() {
                        String::new()
                    } else {
                        s.repeat(count)
                    })
                }
            }
            (Value::Obj(a), Value::Obj(b)) => {
                let mut m = (**a).clone();
                deep_merge(&mut m, b, 0);
                Value::obj(m)
            }
            _ => return pair_error(&l, &r, "cannot be multiplied"),
        },
        Op::Div => match (&l, &r) {
            (Value::Num(a), Value::Num(b)) => {
                if b.f() == 0.0 {
                    return pair_error(&l, &r, "cannot be divided because the divisor is zero");
                }
                let quotient = small(a, b).and_then(|(x, y)| {
                    (x.checked_rem(y) == Some(0))
                        .then(|| x.checked_div(y))
                        .flatten()
                });
                Value::Num(exact(quotient).unwrap_or_else(|| Num::from_f64(a.f() / b.f())))
            }
            (Value::Str(a), Value::Str(b)) => split(a, b),
            _ => return pair_error(&l, &r, "cannot be divided"),
        },
        Op::Mod => match (&l, &r) {
            (Value::Num(a), Value::Num(b)) => {
                if a.f().is_nan() || b.f().is_nan() {
                    return Ok(Value::Num(Num::Float(f64::NAN)));
                }
                let x = a.as_int().unwrap_or(a.f() as i64);
                let y = b.as_int().unwrap_or(b.f() as i64);
                if y == 0 {
                    return pair_error(
                        &l,
                        &r,
                        "cannot be divided (remainder) because the divisor is zero",
                    );
                }
                Value::int(x.checked_rem(y).unwrap_or(0))
            }
            _ => return pair_error(&l, &r, "cannot be divided (remainder)"),
        },
    })
}

fn split(s: &str, sep: &str) -> Value {
    Value::arr(if s.is_empty() {
        Vec::new()
    } else if sep.is_empty() {
        s.chars().map(|c| Value::str(c.to_string())).collect()
    } else {
        s.split(sep).map(Value::str).collect()
    })
}

pub(crate) fn number(v: &Value) -> Result<f64, Stop> {
    match v {
        Value::Num(n) => Ok(n.f()),
        other => error(format!("{} number required", other.describe())),
    }
}

fn string(v: &Value) -> Result<Rc<str>, Stop> {
    match v {
        Value::Str(s) => Ok(s.clone()),
        other => error(format!("{} string required", other.describe())),
    }
}

// ---------------------------------------------------------------------------
// Indexing, slicing and paths
// ---------------------------------------------------------------------------

/// Position of index `n` in an array of `len`, counting from the end if negative.
fn position(len: usize, n: f64) -> Option<usize> {
    if n.is_nan() {
        return None;
    }
    let i = n.trunc() as i64;
    let p = if i < 0 {
        (len as i64).saturating_add(i)
    } else {
        i
    };
    usize::try_from(p).ok().filter(|p| *p < len)
}

fn slice_range(len: usize, from: &Value, to: &Value) -> Result<(usize, usize), Stop> {
    let bound = |v: &Value, default: f64, up: bool| -> Result<usize, Stop> {
        let mut x = match v {
            Value::Null => default,
            Value::Num(n) => n.f(),
            _ => return error("Array/string slice indices must be integers"),
        };
        if x.is_nan() {
            x = default;
        }
        if x < 0.0 {
            x += len as f64;
        }
        let x = if up { x.ceil() } else { x.floor() };
        Ok(x.clamp(0.0, len as f64) as usize)
    };
    let a = bound(from, 0.0, false)?;
    let b = bound(to, len as f64, true)?;
    Ok((a, b.max(a)))
}

pub(crate) fn slice(v: &Value, from: &Value, to: &Value) -> Result<Value, Stop> {
    Ok(match v {
        Value::Null => Value::Null,
        Value::Arr(a) => {
            let (i, j) = slice_range(a.0.len(), from, to)?;
            Value::arr(a.0[i..j].to_vec())
        }
        Value::Str(s) => {
            if s.is_ascii() {
                let (i, j) = slice_range(s.len(), from, to)?;
                Value::str(&s[i..j])
            } else {
                let (i, j) = slice_range(s.chars().count(), from, to)?;
                Value::str(s.chars().skip(i).take(j - i).collect::<String>())
            }
        }
        other => return error(format!("Cannot index {} with object", other.type_name())),
    })
}

fn index_error(target: &Value, key: &Value) -> Stop {
    let key_name = match key {
        Value::Str(s) if s.len() < 30 => format!("string \"{s}\""),
        other => other.type_name().to_string(),
    };
    Stop::Error(Value::str(format!(
        "Cannot index {} with {key_name}",
        target.type_name()
    )))
}

/// `target[key]`.
pub(crate) fn index(target: &Value, key: &Value) -> Result<Value, Stop> {
    Ok(match (target, key) {
        (Value::Obj(o), Value::Str(k)) => o.get(k).cloned().unwrap_or(Value::Null),
        (Value::Arr(a), Value::Num(n)) => position(a.0.len(), n.f())
            .map(|p| a.0[p].clone())
            .unwrap_or(Value::Null),
        (Value::Null, Value::Str(_) | Value::Num(_) | Value::Obj(_)) => Value::Null,
        (Value::Arr(_) | Value::Str(_), Value::Obj(o)) => {
            let part = |k: &str| o.get(k).cloned().unwrap_or(Value::Null);
            slice(target, &part("start"), &part("end"))?
        }
        (Value::Arr(a), Value::Arr(sub)) => {
            let mut hits = Vec::new();
            if !sub.0.is_empty() {
                for i in 0..a.0.len() {
                    if i + sub.0.len() <= a.0.len()
                        && sub.0.iter().zip(&a.0[i..]).all(|(x, y)| equal(x, y))
                    {
                        hits.push(Value::int(i as i64));
                    }
                }
            }
            Value::arr(hits)
        }
        _ => return Err(index_error(target, key)),
    })
}

pub(crate) fn get_path(v: &Value, path: &[Value]) -> Result<Value, Stop> {
    let mut cur = v.clone();
    for k in path {
        cur = index(&cur, k)?;
    }
    Ok(cur)
}

/// Removes and returns the value at `path` (leaving `null`), so an update can
/// modify it in place.
pub(crate) fn take_path(root: &mut Value, path: &[Value]) -> Result<Value, Stop> {
    let mut cur = root;
    for (i, key) in path.iter().enumerate() {
        let found = match (&*cur, key) {
            (Value::Obj(o), Value::Str(k)) => o.get(k).is_some(),
            (Value::Arr(a), Value::Num(n)) => position(a.0.len(), n.f()).is_some(),
            _ => {
                return get_path(cur, &path[i..]);
            }
        };
        if !found {
            return Ok(Value::Null);
        }
        cur = match (cur, key) {
            (Value::Obj(o), Value::Str(k)) => match Rc::make_mut(o).get_mut(k) {
                Some(v) => v,
                None => return Ok(Value::Null),
            },
            (Value::Arr(a), Value::Num(n)) => {
                let a = Rc::make_mut(a);
                match position(a.0.len(), n.f()) {
                    Some(p) => &mut a.0[p],
                    None => return Ok(Value::Null),
                }
            }
            _ => return Ok(Value::Null),
        };
    }
    Ok(std::mem::replace(cur, Value::Null))
}

pub(crate) fn set_path(root: &mut Value, path: &[Value], new: Value) -> Result<(), Stop> {
    let Some((key, rest)) = path.split_first() else {
        *root = new;
        return Ok(());
    };
    if path.len() > 1000 {
        return Err(Stop::Fatal("path is too deep".into()));
    }
    match key {
        Value::Str(k) => {
            if matches!(root, Value::Null) {
                *root = Value::obj(Object::default());
            }
            let Value::Obj(o) = root else {
                return Err(index_error(root, key));
            };
            let o = Rc::make_mut(o);
            match o.get_mut(k) {
                Some(slot) => set_path(slot, rest, new),
                None => {
                    let mut child = Value::Null;
                    set_path(&mut child, rest, new)?;
                    o.insert(k.clone(), child);
                    Ok(())
                }
            }
        }
        Value::Num(n) => {
            if matches!(root, Value::Null) {
                *root = Value::arr(Vec::new());
            }
            let Value::Arr(a) = root else {
                return Err(index_error(root, key));
            };
            let a = Rc::make_mut(a);
            if n.f().is_nan() {
                return error("Cannot set array element at NaN index");
            }
            let mut i = n.f().trunc() as i64;
            if i < 0 {
                i += a.0.len() as i64;
                if i < 0 {
                    return error("Out of bounds negative array index");
                }
            }
            if i >= MAX_INDEX {
                return error("Array index too large");
            }
            let i = i as usize;
            if i >= a.0.len() {
                a.0.resize(i + 1, Value::Null);
            }
            set_path(&mut a.0[i], rest, new)
        }
        Value::Obj(range) => {
            if matches!(root, Value::Null) {
                *root = Value::arr(Vec::new());
            }
            let Value::Arr(a) = root else {
                return error(match root {
                    Value::Str(_) => "Cannot update string slices".to_string(),
                    other => format!(
                        "Cannot update field at object index of {}",
                        other.type_name()
                    ),
                });
            };
            let part = |k: &str| range.get(k).cloned().unwrap_or(Value::Null);
            let (i, j) = slice_range(a.0.len(), &part("start"), &part("end"))?;
            let mut sub = Value::arr(a.0[i..j].to_vec());
            set_path(&mut sub, rest, new)?;
            let Value::Arr(sub) = sub else {
                return error("A slice of an array can only be assigned another array");
            };
            Rc::make_mut(a).0.splice(i..j, sub.0.iter().cloned());
            Ok(())
        }
        other => error(format!(
            "Cannot index {} with {}",
            root.type_name(),
            other.type_name()
        )),
    }
}

/// Deletes all `paths` at once, so array positions refer to the original value.
pub(crate) fn delete_paths(root: &mut Value, paths: Vec<Vec<Value>>) -> Result<(), Stop> {
    if paths.iter().any(Vec::is_empty) {
        *root = Value::Null;
        return Ok(());
    }
    if paths.iter().any(|p| p.len() > 1000) {
        return Err(Stop::Fatal("path is too deep".into()));
    }
    let slices: Vec<&[Value]> = paths.iter().map(Vec::as_slice).collect();
    delete_level(root, &slices)
}

fn delete_level(v: &mut Value, paths: &[&[Value]]) -> Result<(), Stop> {
    match v {
        Value::Null => Ok(()),
        Value::Obj(o) => {
            let mut whole = std::collections::HashSet::new();
            let mut below: Vec<(Rc<str>, Vec<&[Value]>)> = Vec::new();
            let mut at: std::collections::HashMap<Rc<str>, usize> = Default::default();
            for p in paths {
                let Value::Str(k) = &p[0] else {
                    return error(format!(
                        "Cannot delete {} field of object",
                        p[0].type_name()
                    ));
                };
                if p.len() == 1 {
                    whole.insert(k.clone());
                } else {
                    let i = *at.entry(k.clone()).or_insert_with(|| {
                        below.push((k.clone(), Vec::new()));
                        below.len() - 1
                    });
                    below[i].1.push(&p[1..]);
                }
            }
            let o = Rc::make_mut(o);
            for (k, rest) in below {
                if !whole.contains(&k) {
                    if let Some(child) = o.get_mut(&k) {
                        delete_level(child, &rest)?;
                    }
                }
            }
            if !whole.is_empty() {
                o.retain(|k| !whole.contains(k));
            }
            Ok(())
        }
        Value::Arr(a) => {
            let len = a.0.len();
            let mut whole = vec![false; len];
            let mut below: std::collections::BTreeMap<usize, Vec<&[Value]>> = Default::default();
            for p in paths {
                match &p[0] {
                    Value::Num(n) => {
                        if let Some(i) = position(len, n.f()) {
                            if p.len() == 1 {
                                whole[i] = true;
                            } else {
                                below.entry(i).or_default().push(&p[1..]);
                            }
                        }
                    }
                    Value::Obj(range) => {
                        let part = |k: &str| range.get(k).cloned().unwrap_or(Value::Null);
                        let (i, j) = slice_range(len, &part("start"), &part("end"))?;
                        whole[i..j].iter_mut().for_each(|w| *w = true);
                    }
                    other => {
                        return error(format!(
                            "Cannot delete {} element of array",
                            other.type_name()
                        ))
                    }
                }
            }
            let a = Rc::make_mut(a);
            for (i, rest) in below {
                if !whole[i] {
                    delete_level(&mut a.0[i], &rest)?;
                }
            }
            let mut i = 0;
            a.0.retain(|_| {
                i += 1;
                !whole[i - 1]
            });
            Ok(())
        }
        other => error(format!("Cannot delete fields from {}", other.type_name())),
    }
}

// ---------------------------------------------------------------------------
// Formats
// ---------------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn base64d(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (bits < 6).then_some(out)
}

fn row(v: &Value, format: Format) -> Result<String, Stop> {
    let name = if format == Format::Csv { "csv" } else { "tsv" };
    let Value::Arr(a) = v else {
        return error(format!(
            "{} cannot be {name}-formatted, only an array can be",
            v.describe()
        ));
    };
    let mut out = String::new();
    for (i, field) in a.0.iter().enumerate() {
        if i > 0 {
            out.push(if format == Format::Csv { ',' } else { '\t' });
        }
        match field {
            Value::Null => {}
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Num(n) => {
                if !n.f().is_nan() {
                    n.write(&mut out);
                }
            }
            Value::Str(s) if format == Format::Csv => {
                out.push('"');
                out.push_str(&s.replace('"', "\"\""));
                out.push('"');
            }
            Value::Str(s) => {
                for c in s.chars() {
                    match c {
                        '\t' => out.push_str("\\t"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\\' => out.push_str("\\\\"),
                        '\0' => out.push_str("\\0"),
                        _ => out.push(c),
                    }
                }
            }
            other => return error(format!("{} is not valid in a {name} row", other.describe())),
        }
    }
    Ok(out)
}

fn shell_word(v: &Value, out: &mut String) -> Result<(), Stop> {
    match v {
        Value::Str(s) => {
            out.push('\'');
            out.push_str(&s.replace('\'', "'\\''"));
            out.push('\'');
        }
        Value::Arr(_) | Value::Obj(_) => {
            return error(format!("{} can not be escaped for shell", v.describe()))
        }
        other => other.write_compact(out),
    }
    Ok(())
}

/// `tostring`, failing when the value cannot be rendered in full.
pub(crate) fn text_of(v: &Value) -> Result<Rc<str>, Stop> {
    v.try_to_text().or_else(error)
}

pub(crate) fn format(f: Format, v: &Value) -> Result<String, Stop> {
    Ok(match f {
        Format::Text => text_of(v)?.to_string(),
        Format::Json => v.try_to_json().or_else(error)?,
        Format::Csv | Format::Tsv => row(v, f)?,
        Format::Html => {
            let s = text_of(v)?;
            let mut out = String::with_capacity(s.len());
            for c in s.chars() {
                match c {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    '\'' => out.push_str("&apos;"),
                    '"' => out.push_str("&quot;"),
                    _ => out.push(c),
                }
            }
            out
        }
        Format::Uri => {
            let mut out = String::new();
            for b in text_of(v)?.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            out
        }
        Format::Sh => {
            let mut out = String::new();
            match v {
                Value::Arr(a) => {
                    for (i, item) in a.0.iter().enumerate() {
                        if i > 0 {
                            out.push(' ');
                        }
                        shell_word(item, &mut out)?;
                    }
                }
                other => shell_word(other, &mut out)?,
            }
            out
        }
        Format::Base64 => base64(text_of(v)?.as_bytes()),
        Format::Base64d => {
            let s = text_of(v)?;
            match base64d(&s) {
                Some(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                None => return error(format!("{} is not valid base64 data", v.describe())),
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Regular expressions
// ---------------------------------------------------------------------------

pub(crate) struct Pattern {
    matcher: RegexMatcher,
    names: Vec<Option<Rc<str>>>,
    global: bool,
    skip_empty: bool,
}

/// Capture-group names in group order.
fn group_names(re: &str) -> Vec<Option<Rc<str>>> {
    let b = re.as_bytes();
    let mut names = Vec::new();
    let (mut i, mut class) = (0, 0usize);
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' => class += 1,
            b']' => class = class.saturating_sub(1),
            b'(' if class == 0 => {
                if b.get(i + 1) == Some(&b'?') {
                    let after = &re[i + 2..];
                    let named = after.strip_prefix('<').or_else(|| after.strip_prefix("P<"));
                    if let Some(rest) = named {
                        if let Some(end) = rest.find('>') {
                            names.push(Some(rest[..end].into()));
                        }
                    }
                } else {
                    names.push(None);
                }
            }
            _ => {}
        }
        i += 1;
    }
    names
}

fn compile_regex(it: &Interp, re: &Rc<str>, flags: &Rc<str>) -> Result<Rc<Pattern>, Stop> {
    let key = (re.clone(), flags.clone());
    if let Some(p) = it.regexes.borrow().get(&key) {
        return Ok(p.clone());
    }
    let mut builder = RegexMatcherBuilder::new();
    builder.size_limit(10 * 1024 * 1024);
    let (mut global, mut skip_empty, mut extended) = (false, false, false);
    for f in flags.chars() {
        match f {
            'g' => global = true,
            'i' => {
                builder.case_insensitive(true);
            }
            'x' => extended = true,
            'n' => skip_empty = true,
            'm' | 'p' => {
                builder.dot_matches_new_line(true);
            }
            's' => {}
            'l' => {
                return Err(Stop::Unsupported(
                    "the `l` (longest match) regex flag".into(),
                ))
            }
            _ => return error(format!("{flags} is not a valid modifier string")),
        }
    }
    // The builder's `ignore_whitespace` does not reach the compiled matcher; the inline flag does.
    let source = if extended {
        format!("(?x){re}")
    } else {
        re.to_string()
    };
    let matcher = builder.build(&source).map_err(|e| {
        let text = e.to_string();
        if text.contains("look-around") || text.contains("backreference") {
            Stop::Unsupported(format!("regex look-around or backreference in `{re}`"))
        } else {
            let last = text
                .lines()
                .last()
                .unwrap_or("")
                .trim_start_matches("error: ");
            Stop::Error(Value::str(format!("Regex failure: {last}")))
        }
    })?;
    let pattern = Rc::new(Pattern {
        matcher,
        names: group_names(re),
        global,
        skip_empty,
    });
    let mut cache = it.regexes.borrow_mut();
    if cache.len() >= MAX_REGEXES {
        cache.clear();
    }
    cache.insert(key, pattern.clone());
    Ok(pattern)
}

/// `_match_impl`: all matches as jq's match objects, or a boolean in test mode.
fn regex_match(it: &Interp, input: &Value, p: &Pattern, test: bool) -> Result<Value, Stop> {
    let Value::Str(s) = input else {
        return error(format!(
            "{} cannot be matched, as it is not a string",
            input.describe()
        ));
    };
    let hay = s.as_bytes();
    let internal = || Stop::Error(Value::str("Regex failure"));
    let mut caps = p.matcher.new_captures().map_err(|_| internal())?;
    let ascii = s.is_ascii();
    // Byte offset -> character offset, advancing from the last lookup.
    let mut seen = (0usize, 0i64);
    let mut chars = |byte: usize| -> i64 {
        if ascii {
            return byte as i64;
        }
        if byte < seen.0 {
            seen = (0, 0);
        }
        seen.1 += s[seen.0..byte].chars().count() as i64;
        seen.0 = byte;
        seen.1
    };
    let mut found = Vec::new();
    let mut at = 0;
    let mut last_end = None;
    while at <= hay.len() {
        it.tick()?;
        let hit = p
            .matcher
            .captures_at(hay, at, &mut caps)
            .map_err(|_| internal())?;
        if !hit {
            break;
        }
        let Some(m) = caps.get(0) else { break };
        let next_char = |i: usize| {
            let mut j = i + 1;
            while j < hay.len() && !s.is_char_boundary(j) {
                j += 1;
            }
            j
        };
        let empty = m.start() == m.end();
        // An empty match right after the previous one is not a new match.
        if empty && (p.skip_empty || last_end == Some(m.end())) {
            at = next_char(m.end());
            continue;
        }
        if test {
            return Ok(Value::Bool(true));
        }
        let mut captures = Vec::new();
        for g in 1..p.matcher.capture_count() {
            let name = p
                .names
                .get(g - 1)
                .and_then(|n| n.clone())
                .map_or(Value::Null, Value::Str);
            let mut c = Object::default();
            match caps.get(g) {
                Some(cm) => {
                    let start = chars(cm.start());
                    c.insert("offset".into(), Value::int(start));
                    let end = chars(cm.end());
                    c.insert("length".into(), Value::int(end - start));
                    c.insert("string".into(), Value::str(&s[cm.start()..cm.end()]));
                }
                None => {
                    c.insert("offset".into(), Value::int(-1));
                    c.insert("string".into(), Value::Null);
                    c.insert("length".into(), Value::int(0));
                }
            }
            c.insert("name".into(), name);
            captures.push(Value::obj(c));
        }
        let start = chars(m.start());
        let end = chars(m.end());
        let mut o = Object::default();
        o.insert("offset".into(), Value::int(start));
        o.insert("length".into(), Value::int(end - start));
        o.insert("string".into(), Value::str(&s[m.start()..m.end()]));
        o.insert("captures".into(), Value::arr(captures));
        it.charge(256 + (m.end() - m.start()))?;
        found.push(Value::obj(o));
        if !p.global {
            break;
        }
        last_end = Some(m.end());
        at = if empty { next_char(m.end()) } else { m.end() };
    }
    Ok(if test {
        Value::Bool(false)
    } else {
        Value::arr(found)
    })
}

// ---------------------------------------------------------------------------
// Native calls
// ---------------------------------------------------------------------------

fn array(v: &Value, what: &str) -> Result<Vec<Value>, Stop> {
    match v {
        Value::Arr(a) => Ok(a.0.clone()),
        other => error(format!("{} {what}", other.describe())),
    }
}

fn contains(a: &Value, b: &Value, depth: usize) -> Result<bool, Stop> {
    if depth > value::MAX_DATA_DEPTH {
        return Err(Stop::Fatal("value is too deeply nested".into()));
    }
    Ok(match (a, b) {
        (Value::Str(x), Value::Str(y)) => x.contains(&**y),
        (Value::Arr(x), Value::Arr(y)) => {
            for needle in &y.0 {
                let mut hit = false;
                for item in &x.0 {
                    if std::mem::discriminant(item) == std::mem::discriminant(needle)
                        && contains(item, needle, depth + 1)?
                    {
                        hit = true;
                        break;
                    }
                }
                if !hit {
                    return Ok(false);
                }
            }
            true
        }
        (Value::Obj(x), Value::Obj(y)) => {
            for (k, needle) in y.iter() {
                let Some(item) = x.get(k) else {
                    return Ok(false);
                };
                if std::mem::discriminant(item) != std::mem::discriminant(needle)
                    || !contains(item, needle, depth + 1)?
                {
                    return Ok(false);
                }
            }
            true
        }
        _ if a.type_name() == b.type_name() => equal(a, b),
        _ => return pair_error(a, b, "cannot have their containment checked"),
    })
}

fn has(v: &Value, key: &Value) -> Result<bool, Stop> {
    Ok(match (v, key) {
        (Value::Obj(o), Value::Str(k)) => o.get(k).is_some(),
        (Value::Arr(a), Value::Num(n)) => n.f() >= 0.0 && (n.f() as usize) < a.0.len(),
        (Value::Null, _) => false,
        _ => {
            return error(format!(
                "Cannot check whether {} has a {} key",
                v.type_name(),
                key.type_name()
            ))
        }
    })
}

/// `_sort_by_impl` and friends: items paired with their `[f]` key, stably sorted.
fn keyed(input: &Value, keys: &Value) -> Result<Vec<(Value, Value)>, Stop> {
    let items = array(input, "cannot be sorted, as it is not an array")?;
    let keys = array(keys, "cannot be sorted, as it is not an array")?;
    let mut both: Vec<(Value, Value)> = keys.into_iter().zip(items).collect();
    both.sort_by(|a, b| compare(&a.0, &b.0));
    Ok(both)
}

fn extreme(both: Vec<(Value, Value)>, max: bool) -> Value {
    let mut best: Option<(Value, Value)> = None;
    for (k, v) in both {
        let better = match &best {
            None => true,
            Some((b, _)) => {
                let o = compare(&k, b);
                if max {
                    o != Ordering::Less
                } else {
                    o == Ordering::Less
                }
            }
        };
        if better {
            best = Some((k, v));
        }
    }
    best.map_or(Value::Null, |(_, v)| v)
}

fn math(f: Native, x: f64) -> f64 {
    match f {
        Native::Floor => x.floor(),
        Native::Ceil => x.ceil(),
        Native::Round => x.round(),
        Native::Trunc => x.trunc(),
        Native::Fabs => x.abs(),
        Native::Sqrt => x.sqrt(),
        Native::Cbrt => x.cbrt(),
        Native::Log => x.ln(),
        Native::Log2 => x.log2(),
        Native::Log10 => x.log10(),
        Native::Exp => x.exp(),
        Native::Exp2 => x.exp2(),
        Native::Exp10 => 10f64.powf(x),
        Native::Sin => x.sin(),
        Native::Cos => x.cos(),
        Native::Tan => x.tan(),
        Native::Asin => x.asin(),
        Native::Acos => x.acos(),
        _ => x.atan(),
    }
}

/// Every output of each argument, last argument varying slowest.
fn each_arg(
    it: &Interp,
    args: &[Node],
    input: &Value,
    env: &Env,
    got: &mut Vec<Value>,
    then: &mut dyn FnMut(&[Value]) -> R,
) -> R {
    let n = args.len() - got.len();
    if n == 0 {
        let mut ordered = got.clone();
        ordered.reverse();
        return then(&ordered);
    }
    it.eval(&args[n - 1], input.clone(), env, &mut |v| {
        got.push(v);
        let r = each_arg(it, args, input, env, got, then);
        got.pop();
        r
    })
}

/// Loops `while`/`until` without stack growth for the usual one-output step.
fn repeat_step(
    it: &Interp,
    args: &[Node],
    mut state: Value,
    env: &Env,
    until: bool,
    depth: usize,
    out: Out,
) -> R {
    if depth > 500 {
        return Err(Stop::Fatal("recursion limit exceeded".into()));
    }
    loop {
        it.tick()?;
        let conds = it.collect(&args[0], state.clone(), env)?;
        let [cond] = conds.as_slice() else {
            return error("`while`/`until` condition must have one output");
        };
        if until {
            if cond.truthy() {
                return out(state);
            }
        } else {
            if !cond.truthy() {
                return Ok(());
            }
            out(state.clone())?;
        }
        let mut next = it.collect(&args[1], state, env)?;
        if next.len() == 1 {
            state = next.pop().unwrap_or(Value::Null);
            continue;
        }
        for n in next {
            repeat_step(it, args, n, env, until, depth + 1, out)?;
        }
        return Ok(());
    }
}

pub(crate) fn call(it: &Interp, f: Native, args: &[Node], input: Value, env: &Env, out: Out) -> R {
    use Native as N;
    match f {
        N::Empty => Ok(()),
        N::Not => out(Value::Bool(!input.truthy())),
        N::Length => out(match &input {
            Value::Null => Value::int(0),
            Value::Num(n) => match n.as_int().and_then(i64::checked_abs) {
                Some(i) => Value::int(i),
                None => Value::num(n.f().abs()),
            },
            Value::Str(s) => Value::int(s.chars().count() as i64),
            Value::Arr(a) => Value::int(a.0.len() as i64),
            Value::Obj(o) => Value::int(o.len() as i64),
            Value::Bool(_) => return error(format!("{} has no length", input.describe())),
        }),
        N::Utf8ByteLength => match &input {
            Value::Str(s) => out(Value::int(s.len() as i64)),
            other => error(format!(
                "{} only strings have UTF-8 byte length",
                other.describe()
            )),
        },
        N::Type => out(Value::str(input.type_name())),
        N::Keys | N::KeysUnsorted => match &input {
            Value::Obj(o) => {
                let mut keys: Vec<Rc<str>> = o.iter().map(|(k, _)| k.clone()).collect();
                if f == N::Keys {
                    keys.sort_unstable();
                }
                it.charge(keys.len() * 32)?;
                out(Value::arr(keys.into_iter().map(Value::Str).collect()))
            }
            Value::Arr(a) => out(Value::arr((0..a.0.len() as i64).map(Value::int).collect())),
            other => error(format!("{} has no keys", other.describe())),
        },
        N::Add => {
            let items: Vec<Value> = match &input {
                Value::Arr(a) => a.0.clone(),
                Value::Obj(o) => o.iter().map(|(_, v)| v.clone()).collect(),
                Value::Null => Vec::new(),
                other => return error(format!("Cannot iterate over {}", other.describe())),
            };
            let mut acc = Value::Null;
            let mut text = String::new();
            let mut all_text = !items.is_empty();
            for item in items {
                it.tick()?;
                match &item {
                    // Strings are joined once instead of copied per item.
                    Value::Str(s) if all_text => {
                        it.charge(s.len())?;
                        text.push_str(s);
                    }
                    _ => {
                        if all_text && !text.is_empty() {
                            acc = Value::str(std::mem::take(&mut text));
                        }
                        all_text = false;
                        it.room_for(acc.shallow_size().saturating_add(item.shallow_size()))?;
                        acc = add(acc, item)?;
                    }
                }
            }
            out(if all_text { Value::str(text) } else { acc })
        }
        N::Error0 => Err(Stop::Error(input)),
        N::ToString => out(Value::Str(text_of(&input)?)),
        N::ToJson => {
            let s = input.try_to_json().or_else(error)?;
            it.charge(s.len())?;
            out(Value::str(s))
        }
        N::ToNumber => match &input {
            Value::Num(_) => out(input),
            Value::Str(s) => match value::parse_one(s) {
                Ok(v @ Value::Num(_)) => out(v),
                _ => error(format!("{} cannot be parsed as a number", input.describe())),
            },
            other => error(format!("{} cannot be parsed as a number", other.describe())),
        },
        N::FromJson => {
            let s = string(&input)?;
            it.charge(s.len())?;
            match value::parse_one(&s) {
                Ok(v) => out(v),
                Err(e) => error(format!("{e} (while parsing '{s}')")),
            }
        }
        N::Explode => {
            let s = string(&input)?;
            it.charge(s.len() * 32)?;
            out(Value::arr(
                s.chars()
                    .map(|c| Value::int(i64::from(u32::from(c))))
                    .collect(),
            ))
        }
        N::Implode => {
            let Value::Arr(items) = &input else {
                return error("implode input must be an array");
            };
            let mut s = String::new();
            for v in &items.0 {
                let n = match v {
                    Value::Num(n) if !n.f().is_nan() => n.f(),
                    other => {
                        return error(format!(
                            "{} can't be imploded, unicode codepoint needs to be numeric",
                            other.describe()
                        ))
                    }
                };
                let c = if n >= 0.0 {
                    char::from_u32(n as u32)
                } else {
                    None
                };
                s.push(c.unwrap_or('\u{fffd}'));
            }
            it.charge(s.len())?;
            out(Value::str(s))
        }
        N::AsciiDowncase | N::AsciiUpcase => {
            let s = string(&input)?;
            it.charge(s.len())?;
            out(Value::str(if f == N::AsciiDowncase {
                s.to_ascii_lowercase()
            } else {
                s.to_ascii_uppercase()
            }))
        }
        N::Sort => {
            let mut a = array(&input, "cannot be sorted, as it is not an array")?;
            a.sort_by(compare);
            out(Value::arr(a))
        }
        N::Min | N::Max => {
            let a = array(&input, "and array required")?;
            let pairs = a.into_iter().map(|v| (v.clone(), v)).collect();
            out(extreme(pairs, f == N::Max))
        }
        N::Reverse => match &input {
            Value::Arr(a) => out(Value::arr(a.0.iter().rev().cloned().collect())),
            Value::Null => out(Value::arr(Vec::new())),
            other => error(format!("Cannot reverse {}", other.describe())),
        },
        N::Path => it.path_values(&args[0], input, env, out),
        N::First => {
            let id = it.fresh_label();
            let r = it.eval(&args[0], input, env, &mut |v| {
                out(v)?;
                Err(Stop::Break(id))
            });
            it.until_break(id, r)
        }
        N::Limit => it.eval(&args[0], input.clone(), env, &mut |n| {
            let mut left = number(&n)?;
            if left == 0.0 {
                return Ok(());
            }
            let id = it.fresh_label();
            let r = it.eval(&args[1], input.clone(), env, &mut |v| {
                out(v)?;
                left -= 1.0;
                if left == 0.0 || (left < 0.0 && left > -1.0) {
                    Err(Stop::Break(id))
                } else {
                    Ok(())
                }
            });
            it.until_break(id, r)
        }),
        N::Range2 => it.eval(&args[0], input.clone(), env, &mut |from| {
            it.eval(&args[1], input.clone(), env, &mut |to| {
                let (Value::Num(a), Value::Num(b)) = (&from, &to) else {
                    return error("Range bounds must be numeric");
                };
                let (mut x, end) = (a.f(), b.f());
                while x < end {
                    it.tick()?;
                    out(Value::num(x))?;
                    x += 1.0;
                }
                Ok(())
            })
        }),
        N::While | N::Until => repeat_step(it, args, input, env, f == N::Until, 0, out),
        N::Repeat => loop {
            it.tick()?;
            it.eval(&args[0], input.clone(), env, out)?;
        },
        N::Input => match it.inputs.borrow_mut().next_input() {
            Some(Ok(v)) => out(v),
            Some(Err(e)) => error(e),
            None => error("break"),
        },
        N::Inputs => loop {
            it.tick()?;
            let next = it.inputs.borrow_mut().next_input();
            match next {
                Some(Ok(v)) => out(v)?,
                Some(Err(e)) => return error(e),
                None => return Ok(()),
            }
        },
        N::Debug0 => {
            let mut line = String::from("[\"DEBUG:\",");
            line.push_str(&input.try_to_json().or_else(error)?);
            line.push_str("]\n");
            it.charge(line.len())?;
            it.stderr.borrow_mut().push_str(&line);
            out(input)
        }
        N::Stderr => {
            let text = text_of(&input)?;
            it.charge(text.len())?;
            it.stderr.borrow_mut().push_str(&text);
            out(input)
        }
        N::Env => out(it.env_vars.clone()),
        N::Halt => Err(Stop::Halt(0, String::new())),
        N::HaltError => it.eval(&args[0], input.clone(), env, &mut |code| {
            let code = number(&code)? as i32;
            let text = match &input {
                Value::Null => String::new(),
                other => text_of(other)?.to_string(),
            };
            Err(Stop::Halt(code, text))
        }),
        N::Format => it.eval(&args[0], input.clone(), env, &mut |name| {
            let name = string(&name)?;
            let Some(fmt) = Format::from_name(&name) else {
                return error(format!("{name} is not a valid format"));
            };
            out(Value::str(format(fmt, &input)?))
        }),
        N::GetPath | N::SetPath | N::DelPaths => {
            each_arg(it, args, &input, env, &mut Vec::new(), &mut |a| {
                let path = |v: &Value| array(v, "Path must be specified as an array");
                match f {
                    N::GetPath => out(get_path(&input, &path(&a[0])?)?),
                    N::SetPath => {
                        let p = path(&a[0])?;
                        let mut v = input.clone();
                        set_path(&mut v, &p, a[1].clone())?;
                        out(v)
                    }
                    _ => {
                        let mut paths = Vec::new();
                        let Value::Arr(list) = &a[0] else {
                            return error("Paths must be specified as an array");
                        };
                        for p in &list.0 {
                            paths.push(path(p)?);
                        }
                        let mut v = input.clone();
                        delete_paths(&mut v, paths)?;
                        out(v)
                    }
                }
            })
        }
        N::MatchImpl => each_arg(it, args, &input, env, &mut Vec::new(), &mut |a| {
            let (re, flags, test) = (&a[0], &a[1], &a[2]);
            let Value::Str(re) = re else {
                return error(format!("{} is not a string", re.describe()));
            };
            let flags: Rc<str> = match flags {
                Value::Null => "".into(),
                Value::Str(s) => s.clone(),
                other => return error(format!("{} is not a string", other.describe())),
            };
            let pattern = compile_regex(it, re, &flags)?;
            out(regex_match(it, &input, &pattern, test.truthy())?)
        }),
        N::SortByImpl | N::GroupByImpl | N::MinByImpl | N::MaxByImpl => {
            it.eval(&args[0], input.clone(), env, &mut |keys| {
                let both = keyed(&input, &keys)?;
                it.charge(both.len() * 64)?;
                out(match f {
                    N::SortByImpl => Value::arr(both.into_iter().map(|(_, v)| v).collect()),
                    N::GroupByImpl => {
                        let mut groups: Vec<Value> = Vec::new();
                        let mut current: Vec<Value> = Vec::new();
                        let mut key: Option<Value> = None;
                        for (k, v) in both {
                            if key.as_ref().is_some_and(|p| !equal(p, &k)) {
                                groups.push(Value::arr(std::mem::take(&mut current)));
                            }
                            key = Some(k);
                            current.push(v);
                        }
                        if !current.is_empty() {
                            groups.push(Value::arr(current));
                        }
                        Value::arr(groups)
                    }
                    // Unsorted order decides ties, so look at the original order.
                    _ => {
                        let items = array(&input, "and array required")?;
                        let keys = array(&keys, "and array required")?;
                        extreme(keys.into_iter().zip(items).collect(), f == N::MaxByImpl)
                    }
                })
            })
        }
        N::Has
        | N::Contains
        | N::LTrimStr
        | N::RTrimStr
        | N::StartsWith
        | N::EndsWith
        | N::Split
        | N::StrIndices => it.eval(&args[0], input.clone(), env, &mut |a| {
            out(match f {
                N::Has => Value::Bool(has(&input, &a)?),
                N::Contains => Value::Bool(contains(&input, &a, 0)?),
                N::LTrimStr | N::RTrimStr => match (&input, &a) {
                    (Value::Str(s), Value::Str(t)) => {
                        let cut = if f == N::LTrimStr {
                            s.strip_prefix(&**t)
                        } else {
                            s.strip_suffix(&**t)
                        };
                        cut.map_or_else(|| input.clone(), Value::str)
                    }
                    _ => input.clone(),
                },
                N::StartsWith | N::EndsWith => match (&input, &a) {
                    (Value::Str(s), Value::Str(t)) => Value::Bool(if f == N::StartsWith {
                        s.starts_with(&**t)
                    } else {
                        s.ends_with(&**t)
                    }),
                    _ => {
                        return error(if f == N::StartsWith {
                            "startswith() requires string inputs"
                        } else {
                            "endswith() requires string inputs"
                        })
                    }
                },
                N::Split => match (&input, &a) {
                    (Value::Str(s), Value::Str(t)) => {
                        it.charge(s.len() * 8)?;
                        split(s, t)
                    }
                    _ => return error("split input and separator must be strings"),
                },
                _ => {
                    let (s, t) = (string(&input)?, string(&a)?);
                    let mut hits = Vec::new();
                    if !t.is_empty() {
                        for (chars, (byte, _)) in s.char_indices().enumerate() {
                            if s.as_bytes()[byte..].starts_with(t.as_bytes()) {
                                it.tick()?;
                                hits.push(Value::int(chars as i64));
                            }
                        }
                    }
                    Value::arr(hits)
                }
            })
        }),
        N::Now => {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            out(Value::Num(Num::Float(t)))
        }
        N::Gmtime => out(dates::gmtime(number(&input)?)?),
        N::Mktime => out(Value::num(dates::mktime(&input)?)),
        N::Strftime => it.eval(&args[0], input.clone(), env, &mut |fmt| {
            out(Value::str(dates::strftime(&input, &string(&fmt)?)?))
        }),
        N::Strptime => it.eval(&args[0], input.clone(), env, &mut |fmt| {
            out(dates::strptime(&string(&input)?, &string(&fmt)?)?)
        }),
        N::Infinite => out(Value::Num(Num::Float(f64::INFINITY))),
        N::Nan => out(Value::Num(Num::Float(f64::NAN))),
        N::IsInfinite => out(Value::Bool(
            matches!(&input, Value::Num(n) if n.f().is_infinite()),
        )),
        N::IsNan => out(Value::Bool(
            matches!(&input, Value::Num(n) if n.f().is_nan()),
        )),
        N::IsNormal => out(Value::Bool(
            matches!(&input, Value::Num(n) if n.f().is_normal()),
        )),
        N::Floor
        | N::Ceil
        | N::Round
        | N::Trunc
        | N::Fabs
        | N::Sqrt
        | N::Cbrt
        | N::Log
        | N::Log2
        | N::Log10
        | N::Exp
        | N::Exp2
        | N::Exp10
        | N::Sin
        | N::Cos
        | N::Tan
        | N::Asin
        | N::Acos
        | N::Atan => out(Value::num(math(f, number(&input)?))),
        N::Pow | N::Atan2 | N::Fmod | N::Fmin | N::Fmax => {
            each_arg(it, args, &input, env, &mut Vec::new(), &mut |a| {
                let (x, y) = (number(&a[0])?, number(&a[1])?);
                out(Value::num(match f {
                    N::Pow => x.powf(y),
                    N::Atan2 => x.atan2(y),
                    N::Fmod => x % y,
                    N::Fmin => x.min(y),
                    _ => x.max(y),
                }))
            })
        }
    }
}
