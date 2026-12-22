//! Lexer and parser for jq filters. Names are resolved while parsing, so an
//! undefined variable or function fails before any input is read.

use std::rc::Rc;

use super::builtins::{self, Native};
use super::value::{Num, Value};

/// Deepest nesting, and longest operator / suffix chain, the parser accepts.
pub(crate) const MAX_JQ_DEPTH: usize = 64;
/// Most stages of one `|` or `,` list.
const MAX_JQ_STAGES: usize = 512;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ErrorKind {
    Syntax(String),
    /// Valid jq that this built-in does not implement.
    Unsupported(String),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ParseError(pub(crate) Box<ErrorKind>);

impl ParseError {
    pub(crate) fn syntax(m: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::Syntax(m.into())))
    }
    pub(crate) fn unsupported(m: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::Unsupported(m.into())))
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &*self.0 {
            ErrorKind::Syntax(m) => write!(f, "jq: {m}"),
            ErrorKind::Unsupported(m) => write!(f, "jq: unsupported in built-in jq: {m}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    P(&'static str),
    Ident(String),
    Field(String),
    Var(String),
    Num(String),
    Str(Vec<StrTok>),
    Format(String),
}

#[derive(Clone, Debug, PartialEq)]
enum StrTok {
    Lit(String),
    Interp(Vec<Tok>),
}

const PUNCT: &[&str] = &[
    "?//", "//=", "==", "!=", "<=", ">=", "|=", "+=", "-=", "*=", "/=", "%=", "//", "..", "|", ",",
    "=", "<", ">", "+", "-", "*", "/", "%", "(", ")", "[", "]", "{", "}", ":", ";", "?", ".",
];

struct Lexer<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn peek_at(&self, n: usize) -> Option<u8> {
        self.src.as_bytes().get(self.pos + n).copied()
    }

    fn word(&mut self) -> String {
        let start = self.pos;
        while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == b'_') {
            self.pos += 1;
        }
        self.src[start..self.pos].to_string()
    }

    /// Tokens up to the end, or up to the `)` closing an interpolation.
    fn tokens(&mut self, depth: usize) -> Result<Vec<Tok>, ParseError> {
        if depth > MAX_JQ_DEPTH {
            return Err(ParseError::syntax("filter exceeds maximum depth"));
        }
        let mut out = Vec::new();
        let mut open = 0usize;
        loop {
            while let Some(c) = self.peek() {
                if c.is_ascii_whitespace() {
                    self.pos += 1;
                } else if c == b'#' {
                    while !matches!(self.peek(), None | Some(b'\n')) {
                        self.pos += 1;
                    }
                } else {
                    break;
                }
            }
            let Some(c) = self.peek() else {
                if depth > 0 {
                    return Err(ParseError::syntax(
                        "syntax error: unterminated interpolation",
                    ));
                }
                return Ok(out);
            };
            let digit_after_dot = c == b'.' && self.peek_at(1).is_some_and(|d| d.is_ascii_digit());
            if c.is_ascii_digit() || digit_after_dot {
                out.push(Tok::Num(self.number()));
            } else if c.is_ascii_alphabetic() || c == b'_' {
                out.push(Tok::Ident(self.word()));
            } else if c == b'.'
                && self
                    .peek_at(1)
                    .is_some_and(|d| d.is_ascii_alphabetic() || d == b'_')
            {
                self.pos += 1;
                out.push(Tok::Field(self.word()));
            } else if c == b'$' {
                self.pos += 1;
                let name = self.word();
                if name.bytes().next().is_none_or(|b| b.is_ascii_digit()) {
                    return Err(ParseError::syntax(
                        "syntax error: expected variable name after `$`",
                    ));
                }
                out.push(Tok::Var(name));
            } else if c == b'@' {
                self.pos += 1;
                let name = self.word();
                out.push(Tok::Format(name));
            } else if c == b'"' {
                out.push(Tok::Str(self.string(depth)?));
            } else {
                let rest = &self.src[self.pos..];
                let Some(p) = PUNCT.iter().find(|p| rest.starts_with(**p)) else {
                    let ch = rest.chars().next().unwrap_or(' ');
                    return Err(ParseError::syntax(format!(
                        "syntax error: unexpected character `{ch}`"
                    )));
                };
                self.pos += p.len();
                match *p {
                    "(" => open += 1,
                    ")" => {
                        if open == 0 {
                            if depth > 0 {
                                return Ok(out);
                            }
                        } else {
                            open -= 1;
                        }
                    }
                    _ => {}
                }
                out.push(Tok::P(p));
            }
        }
    }

    fn number(&mut self) -> String {
        let start = self.pos;
        let digits = |l: &mut Self| {
            while l.peek().is_some_and(|c| c.is_ascii_digit()) {
                l.pos += 1;
            }
        };
        digits(self);
        if self.peek() == Some(b'.') {
            self.pos += 1;
            digits(self);
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let sign = matches!(self.peek_at(1), Some(b'+' | b'-')) as usize;
            if self.peek_at(1 + sign).is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1 + sign;
                digits(self);
            }
        }
        self.src[start..self.pos].to_string()
    }

    fn string(&mut self, depth: usize) -> Result<Vec<StrTok>, ParseError> {
        let bad = || ParseError::syntax("syntax error: unterminated string literal");
        self.pos += 1;
        let mut parts = Vec::new();
        let mut lit = String::new();
        loop {
            let start = self.pos;
            while !matches!(self.peek(), None | Some(b'"' | b'\\')) {
                self.pos += 1;
            }
            lit.push_str(&self.src[start..self.pos]);
            match self.peek() {
                None => return Err(bad()),
                Some(b'"') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    if self.peek_at(1) == Some(b'(') {
                        self.pos += 2;
                        if !lit.is_empty() {
                            parts.push(StrTok::Lit(std::mem::take(&mut lit)));
                        }
                        parts.push(StrTok::Interp(self.tokens(depth + 1)?));
                        continue;
                    }
                    // Decode the escape with the JSON reader's rules.
                    let len = match self.peek_at(1) {
                        Some(b'u') => {
                            if self.src.get(self.pos + 6..self.pos + 8) == Some("\\u") {
                                12
                            } else {
                                6
                            }
                        }
                        Some(_) => 2,
                        None => return Err(bad()),
                    };
                    let chunk = self.src.get(self.pos..self.pos + len).ok_or_else(|| {
                        ParseError::syntax("syntax error: invalid escape in string literal")
                    })?;
                    match super::value::parse_one(&format!("\"{chunk}\"")) {
                        Ok(Value::Str(s)) => lit.push_str(&s),
                        _ => {
                            return Err(ParseError::syntax(
                                "syntax error: invalid escape in string literal",
                            ))
                        }
                    }
                    self.pos += len;
                }
            }
        }
        if !lit.is_empty() || parts.is_empty() {
            parts.push(StrTok::Lit(lit));
        }
        Ok(parts)
    }
}

// ---------------------------------------------------------------------------
// Syntax tree
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Op {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum UpdateOp {
    Assign,
    Modify,
    Arith(Op),
    Alt,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Format {
    Text,
    Json,
    Html,
    Uri,
    Csv,
    Tsv,
    Sh,
    Base64,
    Base64d,
}

impl Format {
    pub(crate) fn from_name(n: &str) -> Option<Format> {
        Some(match n {
            "text" => Format::Text,
            "json" => Format::Json,
            "html" => Format::Html,
            "uri" => Format::Uri,
            "csv" => Format::Csv,
            "tsv" => Format::Tsv,
            "sh" => Format::Sh,
            "base64" => Format::Base64,
            "base64d" => Format::Base64d,
            _ => return None,
        })
    }
}

#[derive(Debug)]
pub(crate) enum Part {
    Lit(Rc<str>),
    Expr(Node),
}

pub(crate) type PatternEntry = (Node, Option<Rc<str>>, Option<Pattern>);

#[derive(Debug)]
pub(crate) enum Pattern {
    Var(Rc<str>),
    Array(Vec<Pattern>),
    /// (key filter, `$name` to bind the member to, sub-pattern)
    Object(Vec<PatternEntry>),
}

impl Pattern {
    pub(crate) fn names(&self, out: &mut Vec<Rc<str>>) {
        match self {
            Pattern::Var(n) => out.push(n.clone()),
            Pattern::Array(ps) => ps.iter().for_each(|p| p.names(out)),
            Pattern::Object(es) => {
                for (_, bind, sub) in es {
                    out.extend(bind.iter().cloned());
                    if let Some(s) = sub {
                        s.names(out);
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct FuncDef {
    pub(crate) name: Rc<str>,
    pub(crate) params: Vec<Rc<str>>,
    pub(crate) body: Node,
}

#[derive(Debug)]
pub(crate) struct Loop {
    pub(crate) source: Node,
    pub(crate) pattern: Pattern,
    pub(crate) init: Node,
    pub(crate) update: Node,
    pub(crate) extract: Option<Node>,
}

#[derive(Debug)]
pub(crate) enum Node {
    Identity,
    Literal(Value),
    Str(Vec<Part>, Option<Format>),
    Format(Format),
    Var(Rc<str>),
    Env,
    Index(Box<Node>, Box<Node>, bool),
    Slice(Box<Node>, Option<Box<Node>>, Option<Box<Node>>, bool),
    Iter(Box<Node>, bool),
    Pipe(Vec<Node>),
    Comma(Vec<Node>),
    Neg(Box<Node>),
    Binary(Op, Box<Node>, Box<Node>),
    And(Box<Node>, Box<Node>),
    Or(Box<Node>, Box<Node>),
    Alt(Box<Node>, Box<Node>),
    Update(UpdateOp, Box<Node>, Box<Node>),
    Array(Option<Box<Node>>),
    Object(Vec<(Node, Node)>),
    If(Box<Node>, Box<Node>, Box<Node>),
    Try(Box<Node>, Option<Box<Node>>),
    Reduce(Box<Loop>),
    Foreach(Box<Loop>),
    /// `source as p1 ?// p2 | body`
    Bind(Box<Node>, Vec<Pattern>, Box<Node>),
    Label(Rc<str>, Box<Node>),
    Break(Rc<str>),
    Def(Rc<FuncDef>, Box<Node>),
    /// A `def` or a filter parameter in scope.
    Call(Rc<str>, Vec<Rc<Node>>),
    /// A builtin written in jq.
    Prelude(Rc<str>, Vec<Rc<Node>>),
    Native(Native, Vec<Node>),
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq)]
enum Sym {
    Var(Rc<str>),
    Func(Rc<str>, usize),
    Label(Rc<str>),
}

/// What compiling a whole program learned.
pub(crate) struct Program {
    pub(crate) node: Node,
    /// May recurse without bound, so it needs a deep stack.
    pub(crate) deep: bool,
    /// Reads further inputs itself (`input`, `inputs`).
    pub(crate) reads_input: bool,
}

type Parsed = Result<(Node, usize), ParseError>;

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    scope: Vec<Sym>,
    depth: usize,
    deep: bool,
    reads_input: bool,
}

// Binding powers, loosest first.
const BP_PIPE: u8 = 1;
const BP_COMMA: u8 = 3;
const BP_ALT: u8 = 5;
const BP_ASSIGN: u8 = 7;
const BP_OR: u8 = 9;
const BP_AND: u8 = 11;
const BP_CMP: u8 = 13;
const BP_ADD: u8 = 15;
const BP_MUL: u8 = 17;

fn infix_bp(t: &Tok) -> Option<u8> {
    Some(match t {
        Tok::P(p) => match *p {
            "|" => BP_PIPE,
            "," => BP_COMMA,
            "//" => BP_ALT,
            "=" | "|=" | "+=" | "-=" | "*=" | "/=" | "%=" | "//=" => BP_ASSIGN,
            "==" | "!=" | "<" | ">" | "<=" | ">=" => BP_CMP,
            "+" | "-" => BP_ADD,
            "*" | "/" | "%" => BP_MUL,
            _ => return None,
        },
        Tok::Ident(w) if w == "or" => BP_OR,
        Tok::Ident(w) if w == "and" => BP_AND,
        _ => return None,
    })
}

fn arith(p: &str) -> Op {
    match p.as_bytes()[0] {
        b'+' => Op::Add,
        b'-' => Op::Sub,
        b'*' => Op::Mul,
        b'/' => Op::Div,
        _ => Op::Mod,
    }
}

fn is_keyword(w: &str) -> bool {
    matches!(
        w,
        "if" | "then"
            | "elif"
            | "else"
            | "end"
            | "as"
            | "def"
            | "reduce"
            | "foreach"
            | "try"
            | "catch"
            | "and"
            | "or"
            | "label"
            | "import"
            | "include"
            | "__loc__"
    )
}

fn literal(v: Value) -> Node {
    Node::Literal(v)
}

fn text(s: &str) -> Node {
    Node::Literal(Value::str(s))
}

fn check_height(h: usize) -> Result<usize, ParseError> {
    if h > MAX_JQ_DEPTH {
        return Err(ParseError::syntax("filter exceeds maximum depth"));
    }
    Ok(h)
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn at(&self, p: &str) -> bool {
        matches!(self.peek(), Some(Tok::P(q)) if *q == p)
    }

    fn at_word(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(q)) if q == w)
    }

    fn eat(&mut self, p: &str) -> bool {
        let hit = self.at(p);
        if hit {
            self.pos += 1;
        }
        hit
    }

    fn eat_word(&mut self, w: &str) -> bool {
        let hit = self.at_word(w);
        if hit {
            self.pos += 1;
        }
        hit
    }

    fn found(&self) -> String {
        match self.peek() {
            None => "end of filter".into(),
            Some(Tok::P(p)) => format!("`{p}`"),
            Some(Tok::Ident(w)) => format!("`{w}`"),
            Some(Tok::Field(w)) => format!("`.{w}`"),
            Some(Tok::Var(w)) => format!("`${w}`"),
            Some(Tok::Num(w)) => format!("`{w}`"),
            Some(Tok::Str(_)) => "a string".into(),
            Some(Tok::Format(w)) => format!("`@{w}`"),
        }
    }

    fn expected(&self, what: &str) -> ParseError {
        ParseError::syntax(format!(
            "syntax error: expected {what}, found {}",
            self.found()
        ))
    }

    fn expect(&mut self, p: &str) -> Result<(), ParseError> {
        if self.eat(p) {
            Ok(())
        } else {
            Err(self.expected(&format!("`{p}`")))
        }
    }

    fn expect_word(&mut self, w: &str) -> Result<(), ParseError> {
        if self.eat_word(w) {
            Ok(())
        } else {
            Err(self.expected(&format!("`{w}`")))
        }
    }

    fn var_name(&mut self) -> Result<Rc<str>, ParseError> {
        match self.peek() {
            Some(Tok::Var(n)) => {
                let n: Rc<str> = n.as_str().into();
                self.pos += 1;
                Ok(n)
            }
            _ => Err(self.expected("`$name`")),
        }
    }

    /// A full query: the loosest precedence.
    fn query(&mut self) -> Parsed {
        self.expr(0)
    }

    fn expr(&mut self, min_bp: u8) -> Parsed {
        self.depth += 1;
        if self.depth > MAX_JQ_DEPTH {
            return Err(ParseError::syntax("filter exceeds maximum depth"));
        }
        let r = self.expr_inner(min_bp);
        self.depth -= 1;
        r
    }

    fn expr_inner(&mut self, min_bp: u8) -> Parsed {
        let (mut lhs, mut height) = self.term(false)?;
        while let Some(t) = self.peek() {
            let Some(bp) = infix_bp(t) else { break };
            if bp < min_bp {
                break;
            }
            if bp == BP_PIPE || bp == BP_COMMA {
                let sep = if bp == BP_PIPE { "|" } else { "," };
                let mut list = vec![lhs];
                while self.eat(sep) {
                    let (n, h) = self.expr(bp + 1)?;
                    height = height.max(h);
                    list.push(n);
                    if list.len() > MAX_JQ_STAGES {
                        return Err(ParseError::syntax("filter exceeds maximum depth"));
                    }
                }
                lhs = if bp == BP_PIPE {
                    Node::Pipe(list)
                } else {
                    Node::Comma(list)
                };
                height = check_height(height + 1)?;
                continue;
            }
            let op = match self.peek() {
                Some(Tok::P(p)) => *p,
                Some(Tok::Ident(w)) if w == "or" => "or",
                _ => "and",
            };
            self.pos += 1;
            // `//` groups to the right, everything else to the left.
            let (rhs, h) = self.expr(if bp == BP_ALT { bp } else { bp + 1 })?;
            height = check_height(height.max(h) + 1)?;
            let (a, b) = (Box::new(lhs), Box::new(rhs));
            lhs = match bp {
                BP_ALT => Node::Alt(a, b),
                BP_ASSIGN => {
                    let u = match op {
                        "=" => UpdateOp::Assign,
                        "|=" => UpdateOp::Modify,
                        "//=" => UpdateOp::Alt,
                        other => UpdateOp::Arith(arith(other)),
                    };
                    Node::Update(u, a, b)
                }
                BP_OR => Node::Or(a, b),
                BP_AND => Node::And(a, b),
                BP_CMP => {
                    let o = match op {
                        "==" => Op::Eq,
                        "!=" => Op::Ne,
                        "<" => Op::Lt,
                        "<=" => Op::Le,
                        ">" => Op::Gt,
                        _ => Op::Ge,
                    };
                    Node::Binary(o, a, b)
                }
                _ => Node::Binary(arith(op), a, b),
            };
            if bp == BP_ASSIGN || bp == BP_CMP {
                // Non-associative: `a == b == c` is a syntax error in jq.
                if self.peek().and_then(infix_bp) == Some(bp) {
                    return Err(self.expected("`|`"));
                }
            }
        }
        Ok((lhs, height))
    }

    /// A primary with its suffixes, plus `as` bindings unless `no_as`.
    fn term(&mut self, no_as: bool) -> Parsed {
        let (mut node, mut height) = self.primary()?;
        loop {
            match self.peek() {
                Some(Tok::Field(name)) => {
                    let key = text(name);
                    self.pos += 1;
                    let opt = self.eat("?");
                    node = Node::Index(Box::new(node), Box::new(key), opt);
                }
                Some(Tok::P("."))
                    if matches!(self.toks.get(self.pos + 1), Some(Tok::Str(_) | Tok::P("["))) =>
                {
                    self.pos += 1;
                    if self.at("[") {
                        continue;
                    }
                    let (key, _) = self.string(None)?;
                    let opt = self.eat("?");
                    node = Node::Index(Box::new(node), Box::new(key), opt);
                }
                Some(Tok::P("[")) => {
                    node = self.bracket(node)?;
                }
                Some(Tok::P("?")) => {
                    self.pos += 1;
                    node = Node::Try(Box::new(node), None);
                }
                // `.a?//1` lexes as one token.
                Some(Tok::P("?//")) if !no_as => {
                    self.toks[self.pos] = Tok::P("//");
                    node = Node::Try(Box::new(node), None);
                }
                _ => break,
            }
            height = check_height(height + 1)?;
        }
        if !no_as && self.at_word("as") {
            self.pos += 1;
            let mark = self.scope.len();
            let mut patterns = vec![self.pattern()?];
            while self.eat("?//") {
                patterns.push(self.pattern()?);
            }
            let mut names = Vec::new();
            patterns.iter().for_each(|p| p.names(&mut names));
            self.expect("|")?;
            self.scope.extend(names.into_iter().map(Sym::Var));
            let (body, h) = self.query()?;
            self.scope.truncate(mark);
            height = check_height(height.max(h) + 1)?;
            node = Node::Bind(Box::new(node), patterns, Box::new(body));
        }
        Ok((node, height))
    }

    fn bracket(&mut self, target: Node) -> Result<Node, ParseError> {
        self.expect("[")?;
        let target = Box::new(target);
        if self.eat("]") {
            let opt = self.eat("?");
            return Ok(Node::Iter(target, opt));
        }
        let from = if self.at(":") {
            None
        } else {
            Some(Box::new(self.query()?.0))
        };
        if self.eat(":") {
            let to = if self.at("]") {
                None
            } else {
                Some(Box::new(self.query()?.0))
            };
            if from.is_none() && to.is_none() {
                return Err(self.expected("a slice bound"));
            }
            self.expect("]")?;
            let opt = self.eat("?");
            return Ok(Node::Slice(target, from, to, opt));
        }
        self.expect("]")?;
        let opt = self.eat("?");
        let key = from.ok_or_else(|| self.expected("an index"))?;
        Ok(Node::Index(target, key, opt))
    }

    fn string(&mut self, format: Option<Format>) -> Parsed {
        let Some(Tok::Str(parts)) = self.peek().cloned() else {
            return Err(self.expected("a string"));
        };
        self.pos += 1;
        if let [StrTok::Lit(s)] = parts.as_slice() {
            return Ok((text(s), 1));
        }
        let mut out = Vec::new();
        let mut height = 0;
        for p in parts {
            match p {
                StrTok::Lit(s) => out.push(Part::Lit(s.into())),
                StrTok::Interp(toks) => {
                    let saved = std::mem::replace(&mut self.toks, toks);
                    let at = std::mem::replace(&mut self.pos, 0);
                    let r = self.query();
                    let trailing = self.pos < self.toks.len();
                    self.toks = saved;
                    self.pos = at;
                    let (n, h) = r?;
                    if trailing {
                        return Err(ParseError::syntax(
                            "syntax error: unexpected tokens in interpolation",
                        ));
                    }
                    height = height.max(h);
                    out.push(Part::Expr(n));
                }
            }
        }
        Ok((Node::Str(out, format), check_height(height + 1)?))
    }

    fn primary(&mut self) -> Parsed {
        let Some(tok) = self.peek().cloned() else {
            return Err(ParseError::syntax("syntax error: unexpected end of filter"));
        };
        match tok {
            Tok::P(".") => {
                self.pos += 1;
                if matches!(self.peek(), Some(Tok::Str(_))) {
                    let (key, h) = self.string(None)?;
                    let opt = self.eat("?");
                    return Ok((Node::Index(Box::new(Node::Identity), Box::new(key), opt), h));
                }
                Ok((Node::Identity, 1))
            }
            Tok::Field(name) => {
                self.pos += 1;
                let opt = self.eat("?");
                Ok((
                    Node::Index(Box::new(Node::Identity), Box::new(text(&name)), opt),
                    1,
                ))
            }
            Tok::P("..") => {
                self.pos += 1;
                self.deep = true;
                Ok((Node::Prelude("recurse".into(), Vec::new()), 1))
            }
            Tok::Num(n) => {
                self.pos += 1;
                let n = Num::parse(&n)
                    .ok_or_else(|| ParseError::syntax(format!("syntax error: bad number {n}")))?;
                Ok((literal(Value::Num(n)), 1))
            }
            Tok::Str(_) => self.string(None),
            Tok::Format(name) => {
                let Some(f) = Format::from_name(&name) else {
                    return Err(ParseError::unsupported(format!(
                        "@{name} is not a format the built-in jq has"
                    )));
                };
                self.pos += 1;
                if matches!(self.peek(), Some(Tok::Str(_))) {
                    self.string(Some(f))
                } else {
                    Ok((Node::Format(f), 1))
                }
            }
            Tok::Var(name) => {
                self.pos += 1;
                let bound = self
                    .scope
                    .iter()
                    .any(|s| matches!(s, Sym::Var(n) if **n == *name));
                if bound {
                    return Ok((Node::Var(name.into()), 1));
                }
                match name.as_str() {
                    "ENV" => Ok((Node::Env, 1)),
                    "__loc__" => {
                        let mut o = super::value::Object::default();
                        o.insert("file".into(), Value::str("<top-level>"));
                        o.insert("line".into(), Value::int(1));
                        Ok((literal(Value::obj(o)), 1))
                    }
                    "__prog_args" => Err(ParseError::unsupported("$__prog_args")),
                    _ => Err(ParseError::syntax(format!("${name} is not defined"))),
                }
            }
            Tok::P("(") => {
                self.pos += 1;
                let (n, h) = self.query()?;
                self.expect(")")?;
                Ok((n, check_height(h + 1)?))
            }
            Tok::P("[") => {
                self.pos += 1;
                if self.eat("]") {
                    return Ok((Node::Array(None), 1));
                }
                let (n, h) = self.query()?;
                self.expect("]")?;
                Ok((Node::Array(Some(Box::new(n))), check_height(h + 1)?))
            }
            Tok::P("{") => self.object(),
            Tok::P("-") => {
                self.pos += 1;
                self.depth += 1;
                if self.depth > MAX_JQ_DEPTH {
                    return Err(ParseError::syntax("filter exceeds maximum depth"));
                }
                let (n, h) = self.term(false)?;
                self.depth -= 1;
                let n = match n {
                    Node::Literal(Value::Num(Num::Int(i))) if i > 0 => literal(Value::int(-i)),
                    other => Node::Neg(Box::new(other)),
                };
                Ok((n, check_height(h + 1)?))
            }
            Tok::Ident(word) => self.ident(&word),
            _ => Err(self.expected("a filter")),
        }
    }

    fn ident(&mut self, word: &str) -> Parsed {
        match word {
            "if" => {
                self.pos += 1;
                self.if_tail()
            }
            "try" => {
                self.pos += 1;
                self.depth += 1;
                if self.depth > MAX_JQ_DEPTH {
                    return Err(ParseError::syntax("filter exceeds maximum depth"));
                }
                let (body, mut h) = self.term(false)?;
                let mut handler = None;
                if self.eat_word("catch") {
                    let (c, ch) = self.term(false)?;
                    h = h.max(ch);
                    handler = Some(Box::new(c));
                }
                self.depth -= 1;
                Ok((Node::Try(Box::new(body), handler), check_height(h + 1)?))
            }
            "reduce" | "foreach" => {
                self.pos += 1;
                self.looping(word == "foreach")
            }
            "label" => {
                self.pos += 1;
                let name = self.var_name()?;
                self.expect("|")?;
                let mark = self.scope.len();
                self.scope.push(Sym::Label(name.clone()));
                let (body, h) = self.query()?;
                self.scope.truncate(mark);
                Ok((Node::Label(name, Box::new(body)), check_height(h + 1)?))
            }
            "break" if matches!(self.toks.get(self.pos + 1), Some(Tok::Var(_))) => {
                self.pos += 1;
                let name = self.var_name()?;
                if !self.scope.contains(&Sym::Label(name.clone())) {
                    return Err(ParseError::syntax(format!("$*label-{name} is not defined")));
                }
                Ok((Node::Break(name), 1))
            }
            "def" => {
                self.pos += 1;
                self.deep = true;
                let def = self.func_def()?;
                let mark = self.scope.len();
                self.scope
                    .push(Sym::Func(def.name.clone(), def.params.len()));
                let (rest, h) = self.query()?;
                self.scope.truncate(mark);
                Ok((
                    Node::Def(Rc::new(def), Box::new(rest)),
                    check_height(h + 1)?,
                ))
            }
            "import" | "include" | "module" => {
                Err(ParseError::unsupported(format!("`{word}` (jq modules)")))
            }
            w if is_keyword(w) => Err(self.expected("a filter")),
            "true" => {
                self.pos += 1;
                Ok((literal(Value::Bool(true)), 1))
            }
            "false" => {
                self.pos += 1;
                Ok((literal(Value::Bool(false)), 1))
            }
            "null" => {
                self.pos += 1;
                Ok((literal(Value::Null), 1))
            }
            name => {
                self.pos += 1;
                self.call(name)
            }
        }
    }

    fn call(&mut self, name: &str) -> Parsed {
        let mut args = Vec::new();
        let mut height = 0;
        if self.eat("(") {
            loop {
                let (a, h) = self.query()?;
                height = height.max(h);
                args.push(a);
                if !self.eat(";") {
                    break;
                }
            }
            self.expect(")")?;
        }
        let height = check_height(height + 1)?;
        let arity = args.len();
        let shared = |args: Vec<Node>| args.into_iter().map(Rc::new).collect::<Vec<_>>();
        let user = self
            .scope
            .iter()
            .any(|s| matches!(s, Sym::Func(n, a) if **n == *name && *a == arity));
        if user {
            return Ok((Node::Call(name.into(), shared(args)), height));
        }
        if let Some(native) = Native::lookup(name, arity) {
            if matches!(native, Native::Input | Native::Inputs) {
                self.reads_input = true;
            }
            return Ok((Node::Native(native, args), height));
        }
        if builtins::prelude_source(name, arity).is_some() {
            // Data-recursive definitions need stack; `recurse` backs `..` too.
            if matches!(
                name,
                "recurse" | "walk" | "paths" | "tostream" | "combinations"
            ) {
                self.deep = true;
            }
            return Ok((Node::Prelude(name.into(), shared(args)), height));
        }
        if Native::known(name) || builtins::prelude_known(name) {
            return Err(ParseError::syntax(format!("{name}/{arity} is not defined")));
        }
        Err(ParseError::unsupported(format!(
            "{name}/{arity} is not defined (not a built-in jq function here)"
        )))
    }

    fn if_tail(&mut self) -> Parsed {
        self.depth += 1;
        if self.depth > MAX_JQ_DEPTH {
            return Err(ParseError::syntax("filter exceeds maximum depth"));
        }
        let (cond, h1) = self.query()?;
        self.expect_word("then")?;
        let (then, h2) = self.query()?;
        let (other, h3) = if self.eat_word("elif") {
            self.if_tail()?
        } else if self.eat_word("else") {
            let r = self.query()?;
            self.expect_word("end")?;
            r
        } else {
            self.expect_word("end")?;
            (Node::Identity, 1)
        };
        self.depth -= 1;
        Ok((
            Node::If(Box::new(cond), Box::new(then), Box::new(other)),
            check_height(h1.max(h2).max(h3) + 1)?,
        ))
    }

    fn looping(&mut self, foreach: bool) -> Parsed {
        // The source is an expression without `|`, `,` or `as`.
        let (mut source, mut h) = self.term(true)?;
        while let Some(t) = self.peek() {
            let Some(bp) = infix_bp(t).filter(|bp| *bp >= BP_ADD) else {
                break;
            };
            let op = match t {
                Tok::P(p) => arith(p),
                _ => break,
            };
            self.pos += 1;
            let (rhs, rh) = self.expr(bp + 1)?;
            h = h.max(rh) + 1;
            source = Node::Binary(op, Box::new(source), Box::new(rhs));
        }
        self.expect_word("as")?;
        let pattern = self.pattern()?;
        self.expect("(")?;
        let (init, h1) = self.query()?;
        self.expect(";")?;
        let mark = self.scope.len();
        let mut names = Vec::new();
        pattern.names(&mut names);
        self.scope.extend(names.into_iter().map(Sym::Var));
        let (update, h2) = self.query()?;
        let mut extract = None;
        let mut h3 = 0;
        if foreach && self.eat(";") {
            let (e, eh) = self.query()?;
            h3 = eh;
            extract = Some(e);
        }
        self.scope.truncate(mark);
        self.expect(")")?;
        let data = Box::new(Loop {
            source,
            pattern,
            init,
            update,
            extract,
        });
        let node = if foreach {
            Node::Foreach(data)
        } else {
            Node::Reduce(data)
        };
        Ok((node, check_height(h.max(h1).max(h2).max(h3) + 1)?))
    }

    fn pattern(&mut self) -> Result<Pattern, ParseError> {
        self.depth += 1;
        if self.depth > MAX_JQ_DEPTH {
            return Err(ParseError::syntax("filter exceeds maximum depth"));
        }
        let p = if self.eat("[") {
            let mut items = vec![self.pattern()?];
            while self.eat(",") {
                items.push(self.pattern()?);
            }
            self.expect("]")?;
            Pattern::Array(items)
        } else if self.eat("{") {
            let mut entries = Vec::new();
            loop {
                let entry = match self.peek().cloned() {
                    Some(Tok::Var(v)) => {
                        self.pos += 1;
                        let sub = if self.eat(":") {
                            Some(self.pattern()?)
                        } else {
                            None
                        };
                        (text(&v), Some(v.into()), sub)
                    }
                    other => {
                        let key = match other {
                            Some(Tok::Ident(w)) => {
                                self.pos += 1;
                                text(&w)
                            }
                            Some(Tok::Str(_)) => self.string(None)?.0,
                            Some(Tok::P("(")) => {
                                self.pos += 1;
                                let k = self.query()?.0;
                                self.expect(")")?;
                                k
                            }
                            _ => return Err(self.expected("a pattern key")),
                        };
                        self.expect(":")?;
                        (key, None, Some(self.pattern()?))
                    }
                };
                entries.push(entry);
                if !self.eat(",") {
                    break;
                }
            }
            self.expect("}")?;
            Pattern::Object(entries)
        } else {
            Pattern::Var(self.var_name()?)
        };
        self.depth -= 1;
        Ok(p)
    }

    /// A member value: any expression up to the next `,`, pipes included.
    fn member(&mut self) -> Parsed {
        let (first, mut h) = self.expr(BP_COMMA + 1)?;
        if !self.at("|") {
            return Ok((first, h));
        }
        let mut list = vec![first];
        while self.eat("|") {
            let (n, nh) = self.expr(BP_COMMA + 1)?;
            h = h.max(nh);
            list.push(n);
            if list.len() > MAX_JQ_STAGES {
                return Err(ParseError::syntax("filter exceeds maximum depth"));
            }
        }
        Ok((Node::Pipe(list), check_height(h + 1)?))
    }

    fn object(&mut self) -> Parsed {
        self.expect("{")?;
        let mut entries = Vec::new();
        let mut height = 0;
        while !self.eat("}") {
            let Some(tok) = self.peek().cloned() else {
                return Err(self.expected("`}`"));
            };
            let field = |k: &str| Node::Index(Box::new(Node::Identity), Box::new(text(k)), false);
            let (key, short): (Node, Option<Node>) = match tok {
                Tok::Ident(w) => {
                    self.pos += 1;
                    (text(&w), Some(field(&w)))
                }
                Tok::Var(v) => {
                    let (value, _) = self.primary()?;
                    if self.at(":") {
                        (value, None)
                    } else {
                        (text(&v), Some(value))
                    }
                }
                Tok::Str(_) | Tok::Format(_) => {
                    let start = self.pos;
                    let (k, h) = if let Tok::Format(_) = tok {
                        self.primary()?
                    } else {
                        self.string(None)?
                    };
                    height = height.max(h);
                    // `{"a\(1)"}` is `{(k): .[k]}`; the key is parsed twice.
                    let short = match &k {
                        Node::Literal(Value::Str(s)) => Some(field(s)),
                        Node::Str(..) if !self.at(":") => {
                            let back = self.pos;
                            self.pos = start;
                            let again = self.primary()?.0;
                            self.pos = back;
                            Some(Node::Index(
                                Box::new(Node::Identity),
                                Box::new(again),
                                false,
                            ))
                        }
                        _ => None,
                    };
                    (k, short)
                }
                Tok::P("(") => {
                    self.pos += 1;
                    let (k, h) = self.query()?;
                    height = height.max(h);
                    self.expect(")")?;
                    (k, None)
                }
                _ => return Err(self.expected("an object key")),
            };
            let value = if self.eat(":") {
                let (v, h) = self.member()?;
                height = height.max(h);
                v
            } else {
                short.ok_or_else(|| self.expected("`:`"))?
            };
            entries.push((key, value));
            if !self.eat(",") {
                self.expect("}")?;
                break;
            }
        }
        Ok((Node::Object(entries), check_height(height + 1)?))
    }

    /// `name(params): body;` after the `def` keyword.
    fn func_def(&mut self) -> Result<FuncDef, ParseError> {
        let Some(Tok::Ident(name)) = self.peek().cloned() else {
            return Err(self.expected("a function name"));
        };
        if is_keyword(&name) {
            return Err(self.expected("a function name"));
        }
        self.pos += 1;
        let name: Rc<str> = name.into();
        let mut params: Vec<Rc<str>> = Vec::new();
        let mut valued: Vec<Rc<str>> = Vec::new();
        if self.eat("(") {
            loop {
                match self.peek().cloned() {
                    Some(Tok::Ident(p)) => params.push(p.into()),
                    Some(Tok::Var(p)) => {
                        let p: Rc<str> = p.into();
                        valued.push(p.clone());
                        params.push(p);
                    }
                    _ => return Err(self.expected("a parameter name")),
                }
                self.pos += 1;
                if !self.eat(";") {
                    break;
                }
            }
            self.expect(")")?;
        }
        self.expect(":")?;
        let mark = self.scope.len();
        self.scope.push(Sym::Func(name.clone(), params.len()));
        self.scope
            .extend(params.iter().map(|p| Sym::Func(p.clone(), 0)));
        self.scope.extend(valued.iter().cloned().map(Sym::Var));
        let (mut body, _) = self.query()?;
        self.scope.truncate(mark);
        self.expect(";")?;
        // `$a` parameters: `a as $a | body`.
        for p in valued.into_iter().rev() {
            body = Node::Bind(
                Box::new(Node::Call(p.clone(), Vec::new())),
                vec![Pattern::Var(p)],
                Box::new(body),
            );
        }
        Ok(FuncDef { name, params, body })
    }
}

/// How deeply the filter nests, counted without recursing over it, so that a
/// hostile filter is refused before the recursive parser sees it.
fn nesting(toks: &[Tok], outer: usize) -> usize {
    let (mut open, mut run, mut max) = (outer, 0usize, outer);
    for t in toks {
        let mut prefix = false;
        match t {
            Tok::P("(" | "[" | "{") => open += 1,
            Tok::P(")" | "]" | "}") => open = open.saturating_sub(1),
            Tok::Ident(w) if w == "if" || w == "elif" => open += 1,
            Tok::Ident(w) if w == "end" => open = open.saturating_sub(1),
            // Prefix operators recurse once each.
            Tok::P("-") => prefix = true,
            Tok::Ident(w) if w == "try" => prefix = true,
            Tok::Str(parts) => {
                for p in parts {
                    if let StrTok::Interp(inner) = p {
                        max = max.max(nesting(inner, open + 1));
                    }
                }
            }
            _ => {}
        }
        run = if prefix { run + 1 } else { 0 };
        max = max.max(open + run);
    }
    max
}

fn parser(src: &str, vars: &[Rc<str>]) -> Result<Parser, ParseError> {
    let toks = Lexer { src, pos: 0 }.tokens(0)?;
    if nesting(&toks, 0) > MAX_JQ_DEPTH {
        return Err(ParseError::syntax("filter exceeds maximum depth"));
    }
    Ok(Parser {
        toks,
        pos: 0,
        scope: vars.iter().cloned().map(Sym::Var).collect(),
        depth: 0,
        deep: false,
        reads_input: false,
    })
}

/// Compiles a filter; `vars` are the names bound on the command line.
pub(crate) fn compile(src: &str, vars: &[Rc<str>]) -> Result<Program, ParseError> {
    let mut p = parser(src.trim(), vars)?;
    if p.toks.is_empty() {
        return Err(ParseError::syntax("syntax error: empty filter"));
    }
    let (node, _) = p.query()?;
    if p.pos < p.toks.len() {
        return Err(p.expected("end of filter"));
    }
    Ok(Program {
        node,
        deep: p.deep,
        reads_input: p.reads_input,
    })
}

/// Compiles one `def name: body;` of the prelude.
pub(crate) fn compile_def(src: &str) -> Result<FuncDef, ParseError> {
    let mut p = parser(src, &[])?;
    p.expect_word("def")?;
    p.func_def()
}
