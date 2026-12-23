//! Generator evaluator. Every filter pushes each of its outputs into a
//! continuation, so early exit (`first`, `limit`, `break`) is just an error that
//! unwinds, and path expressions are a second mode of the same walk.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::builtins;
use super::parse::{FuncDef, Loop, Node, Op, Part, Pattern, PatternEntry, UpdateOp};
use super::value::{Num, Object, Value};

/// Evaluation steps before a runaway filter is stopped.
const MAX_STEPS: u64 = 200_000_000;
/// Bytes of new data one program may build.
const MAX_BUILT: usize = 512 * 1024 * 1024;
/// Function call depth on the deep stack / on an ordinary one.
pub(crate) const MAX_CALLS: usize = 10_000;
const MAX_CALLS_SHALLOW: usize = 64;
const MAX_PATH_LEN: usize = 1000;

#[derive(Debug)]
pub(crate) enum Stop {
    /// A jq error, catchable by `try`.
    Error(Value),
    Break(u64),
    Halt(i32, String),
    Abort,
    /// A resource limit or a missing feature: never catchable.
    Fatal(String),
    Unsupported(String),
}

pub(crate) type R = Result<(), Stop>;
pub(crate) type RegexCache = HashMap<(Rc<str>, Rc<str>), Rc<builtins::Pattern>>;
type DefCache = HashMap<(Rc<str>, usize), Rc<FuncDef>>;
/// The filter a call runs, its environment, and the definition if it is one.
type Target = (Rc<Node>, Env, Option<Rc<FuncDef>>);
/// Runs under new bindings; errors sent through the second argument are not caught.
type Body<'a> = dyn FnMut(&Env, &mut dyn FnMut(R) -> R) -> R + 'a;
pub(crate) type Out<'a> = &'a mut dyn FnMut(Value) -> R;
type Path = Vec<Value>;
type PathOut<'a> = &'a mut dyn FnMut(Value, Path) -> R;

pub(crate) fn error<T>(msg: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Error(Value::str(msg.into())))
}

enum Binding {
    Var(Rc<str>, Value),
    Def(Rc<FuncDef>),
    Closure(Rc<str>, Rc<Node>, Env),
    Label(Rc<str>, u64),
}

pub(crate) struct Scope {
    binding: Binding,
    parent: Env,
}

pub(crate) type Env = Option<Rc<Scope>>;

fn push(env: &Env, binding: Binding) -> Env {
    Some(Rc::new(Scope {
        binding,
        parent: env.clone(),
    }))
}

pub(crate) fn bind_var(env: &Env, name: Rc<str>, v: Value) -> Env {
    push(env, Binding::Var(name, v))
}

fn lookup_var(env: &Env, name: &str) -> Value {
    let mut cur = env;
    while let Some(s) = cur {
        if let Binding::Var(n, v) = &s.binding {
            if &**n == name {
                return v.clone();
            }
        }
        cur = &s.parent;
    }
    Value::Null
}

fn emit_index(target: &Value, key: &Value, optional: bool, out: Out) -> R {
    match builtins::index(target, key) {
        Ok(v) => out(v),
        Err(Stop::Error(_)) if optional => Ok(()),
        Err(e) => Err(e),
    }
}

/// The keys of `.a.b[0]`, outermost last, when the whole chain is literal.
fn literal_chain(mut node: &Node) -> Option<Vec<(&Value, bool)>> {
    let mut keys = Vec::new();
    while let Node::Index(target, key, optional) = node {
        let Node::Literal(k) = &**key else {
            return None;
        };
        keys.push((k, *optional));
        node = target;
    }
    matches!(node, Node::Identity).then(|| {
        keys.reverse();
        keys
    })
}

/// Where `input` and the main loop take the next document from.
pub(crate) trait Inputs {
    fn next_input(&mut self) -> Option<Result<Value, String>>;
}

pub(crate) struct Interp<'a> {
    pub(crate) abort: &'a AtomicBool,
    pub(crate) inputs: RefCell<&'a mut dyn Inputs>,
    pub(crate) env_vars: Value,
    pub(crate) stderr: RefCell<String>,
    pub(crate) regexes: RefCell<RegexCache>,
    steps: Cell<u64>,
    built: Cell<usize>,
    memory: crate::memory::MemoryWatch,
    calls: Cell<usize>,
    pub(crate) max_calls: usize,
    labels: Cell<u64>,
    prelude: RefCell<DefCache>,
}

impl<'a> Interp<'a> {
    pub(crate) fn new(
        abort: &'a AtomicBool,
        inputs: &'a mut dyn Inputs,
        env_vars: Value,
        deep: bool,
    ) -> Self {
        Self {
            abort,
            inputs: RefCell::new(inputs),
            env_vars,
            stderr: RefCell::new(String::new()),
            regexes: RefCell::new(HashMap::new()),
            steps: Cell::new(0),
            built: Cell::new(0),
            memory: Default::default(),
            calls: Cell::new(0),
            max_calls: if deep { MAX_CALLS } else { MAX_CALLS_SHALLOW },
            labels: Cell::new(0),
            prelude: RefCell::new(HashMap::new()),
        }
    }

    pub(crate) fn tick(&self) -> R {
        let n = self.steps.get() + 1;
        self.steps.set(n);
        if n & 255 == 1 {
            if self.abort.load(Ordering::Relaxed) {
                return Err(Stop::Abort);
            }
            if n > MAX_STEPS {
                return Err(Stop::Fatal("evaluation step limit exceeded".into()));
            }
            // About what 256 steps can leave behind in small values.
            self.room_for(16 * 1024)?;
        }
        Ok(())
    }

    /// Accounts for newly built data so a filter cannot exhaust memory.
    pub(crate) fn charge(&self, bytes: usize) -> R {
        let total = self.built.get().saturating_add(bytes);
        self.built.set(total);
        if total > MAX_BUILT {
            return Err(Stop::Fatal("memory limit exceeded".into()));
        }
        Ok(())
    }

    /// Whether memory is left for `bytes` more. `charge` counts what was ever built; this looks at
    /// what is in use, so it also covers copies that are usually short-lived.
    pub(crate) fn room_for(&self, bytes: usize) -> R {
        if self.memory.allows(bytes) {
            Ok(())
        } else {
            Err(Stop::Fatal("memory limit exceeded".into()))
        }
    }

    pub(crate) fn fresh_label(&self) -> u64 {
        let n = self.labels.get() + 1;
        self.labels.set(n);
        n
    }

    /// Runs `f`, turning its own early-exit marker `id` into success.
    pub(crate) fn until_break(&self, id: u64, r: R) -> R {
        match r {
            Err(Stop::Break(b)) if b == id => Ok(()),
            other => other,
        }
    }

    pub(crate) fn collect(&self, node: &Node, input: Value, env: &Env) -> Result<Vec<Value>, Stop> {
        let mut out = Vec::new();
        self.eval(node, input, env, &mut |v| {
            self.charge(32)?;
            out.push(v);
            Ok(())
        })?;
        Ok(out)
    }

    fn call_depth(&self, r: impl FnOnce() -> R) -> R {
        let d = self.calls.get() + 1;
        if d > self.max_calls {
            return Err(Stop::Fatal("recursion limit exceeded".into()));
        }
        self.calls.set(d);
        let out = r();
        self.calls.set(d - 1);
        out
    }

    /// The function a `Call` / `Prelude` node runs, with its argument environment.
    fn resolve(
        &self,
        name: &str,
        args: &[Rc<Node>],
        env: &Env,
        prelude: bool,
    ) -> Result<Target, Stop> {
        let bind_args = |def: &FuncDef, mut base: Env| {
            for (p, a) in def.params.iter().zip(args) {
                base = push(&base, Binding::Closure(p.clone(), a.clone(), env.clone()));
            }
            base
        };
        if prelude {
            let key: (Rc<str>, usize) = (name.into(), args.len());
            let cached = self.prelude.borrow().get(&key).cloned();
            let def = match cached {
                Some(d) => d,
                None => {
                    let src = builtins::prelude_source(name, args.len())
                        .ok_or_else(|| Stop::Fatal(format!("{name} is not defined")))?;
                    let d = Rc::new(
                        super::parse::compile_def(src).map_err(|e| Stop::Fatal(e.to_string()))?,
                    );
                    self.prelude.borrow_mut().insert(key, d.clone());
                    d
                }
            };
            let own = push(&None, Binding::Def(def.clone()));
            let inner = bind_args(&def, own);
            return Ok((Rc::new(Node::Identity), inner, Some(def)));
        }
        let mut cur = env;
        while let Some(s) = cur {
            match &s.binding {
                Binding::Closure(n, node, captured) if args.is_empty() && &**n == name => {
                    return Ok((node.clone(), captured.clone(), None));
                }
                Binding::Def(d) if &*d.name == name && d.params.len() == args.len() => {
                    // The defining scope contains the function itself.
                    let inner = bind_args(d, cur.clone());
                    return Ok((Rc::new(Node::Identity), inner, Some(d.clone())));
                }
                _ => {}
            }
            cur = &s.parent;
        }
        Err(Stop::Fatal(format!("{name} is not defined")))
    }

    fn invoke(
        &self,
        name: &str,
        args: &[Rc<Node>],
        env: &Env,
        prelude: bool,
        run: impl FnOnce(&Node, &Env) -> R,
    ) -> R {
        let (node, inner, def) = self.resolve(name, args, env, prelude)?;
        self.call_depth(|| match &def {
            Some(d) => run(&d.body, &inner),
            None => run(&node, &inner),
        })
    }

    /// `try`: errors raised by the body are caught, errors raised downstream of
    /// it are not.
    fn attempt(&self, run: impl FnOnce(&mut dyn FnMut(R) -> R) -> R) -> Result<R, Value> {
        let mut downstream = None;
        let r = run(&mut |sent| match sent {
            Ok(()) => Ok(()),
            Err(e) => {
                downstream = Some(e);
                Err(Stop::Abort)
            }
        });
        if let Some(e) = downstream {
            return Ok(Err(e));
        }
        match r {
            Err(Stop::Error(v)) => Err(v),
            other => Ok(other),
        }
    }

    pub(crate) fn eval(&self, node: &Node, input: Value, env: &Env, out: Out) -> R {
        self.tick()?;
        match node {
            Node::Identity => out(input),
            Node::Literal(v) => out(v.clone()),
            Node::Var(name) => out(lookup_var(env, name)),
            Node::Env => out(self.env_vars.clone()),
            Node::Pipe(stages) => self.pipe(stages, input, env, out),
            Node::Comma(list) => {
                let Some((last, rest)) = list.split_last() else {
                    return Ok(());
                };
                for n in rest {
                    self.eval(n, input.clone(), env, out)?;
                }
                self.eval(last, input, env, out)
            }
            Node::Index(target, key, opt) => {
                if let Some(keys) = literal_chain(node) {
                    let mut cur = input;
                    for (k, optional) in keys {
                        match builtins::index(&cur, k) {
                            Ok(v) => cur = v,
                            Err(Stop::Error(_)) if optional => return Ok(()),
                            Err(e) => return Err(e),
                        }
                    }
                    return out(cur);
                }
                self.eval(key, input.clone(), env, &mut |k| {
                    self.eval(target, input.clone(), env, &mut |t| {
                        emit_index(&t, &k, *opt, out)
                    })
                })
            }
            Node::Slice(target, from, to, opt) => {
                self.slice_bounds(from, to, &input, env, &mut |a, b| {
                    self.eval(
                        target,
                        input.clone(),
                        env,
                        &mut |t| match builtins::slice(&t, &a, &b) {
                            Ok(v) => {
                                self.room_for(v.shallow_size())?;
                                out(v)
                            }
                            Err(Stop::Error(_)) if *opt => Ok(()),
                            Err(e) => Err(e),
                        },
                    )
                })
            }
            Node::Iter(target, opt) => self.eval(target, input, env, &mut |t| match &t {
                Value::Arr(a) => {
                    for v in &a.0 {
                        self.tick()?;
                        out(v.clone())?;
                    }
                    Ok(())
                }
                Value::Obj(o) => {
                    for (_, v) in o.iter() {
                        self.tick()?;
                        out(v.clone())?;
                    }
                    Ok(())
                }
                _ if *opt => Ok(()),
                other => error(format!("Cannot iterate over {}", other.describe())),
            }),
            Node::Neg(a) => self.eval(a, input, env, &mut |v| match v {
                Value::Num(n) => out(Value::Num(match n.as_int().and_then(i64::checked_neg) {
                    Some(i) if i != 0 => Num::Int(i),
                    _ => Num::Float(-n.f()),
                })),
                other => error(format!("{} cannot be negated", other.describe())),
            }),
            Node::Binary(op, a, b) => {
                if matches!(**a, Node::Identity) {
                    // `. + x`: hand `.` over instead of copying it, so that
                    // building an array or object in `reduce` stays linear.
                    let mut rights = self.collect(b, input.clone(), env)?;
                    if rights.len() == 1 {
                        let r = rights.pop().unwrap_or(Value::Null);
                        let v = self.binary(*op, input, r)?;
                        return out(v);
                    }
                    for r in rights {
                        out(self.binary(*op, input.clone(), r)?)?;
                    }
                    return Ok(());
                }
                self.eval(b, input.clone(), env, &mut |r| {
                    self.eval(a, input.clone(), env, &mut |l| {
                        out(self.binary(*op, l, r.clone())?)
                    })
                })
            }
            Node::And(a, b) => self.eval(a, input.clone(), env, &mut |l| {
                if !l.truthy() {
                    return out(Value::Bool(false));
                }
                self.eval(b, input.clone(), env, &mut |r| out(Value::Bool(r.truthy())))
            }),
            Node::Or(a, b) => self.eval(a, input.clone(), env, &mut |l| {
                if l.truthy() {
                    return out(Value::Bool(true));
                }
                self.eval(b, input.clone(), env, &mut |r| out(Value::Bool(r.truthy())))
            }),
            Node::Alt(a, b) => {
                let mut any = false;
                self.eval(a, input.clone(), env, &mut |v| {
                    if v.truthy() {
                        any = true;
                        out(v)
                    } else {
                        Ok(())
                    }
                })?;
                if any {
                    Ok(())
                } else {
                    self.eval(b, input, env, out)
                }
            }
            Node::Update(op, lhs, rhs) => self.update(*op, lhs, rhs, input, env, out),
            Node::Array(inner) => {
                let items = match inner {
                    Some(n) => self.collect(n, input, env)?,
                    None => Vec::new(),
                };
                out(Value::arr(items))
            }
            Node::Object(entries) => self.object(entries, Object::default(), &input, env, out),
            Node::If(cond, then, other) => self.eval(cond, input.clone(), env, &mut |c| {
                let branch = if c.truthy() { then } else { other };
                self.eval(branch, input.clone(), env, out)
            }),
            Node::Try(body, handler) => {
                let caught =
                    self.attempt(|sent| self.eval(body, input.clone(), env, &mut |v| sent(out(v))));
                match caught {
                    Ok(r) => r,
                    Err(msg) => match handler {
                        Some(h) => self.eval(h, msg, env, out),
                        None => Ok(()),
                    },
                }
            }
            Node::Str(parts, format) => {
                self.interpolate(parts, *format, String::new(), &input, env, out)
            }
            Node::Format(f) => out(Value::str(builtins::format(*f, &input)?)),
            Node::Reduce(l) => self.reduce(l, input, env, out),
            Node::Foreach(l) => self.foreach(l, input, env, out),
            Node::Bind(source, patterns, body) => self.eval(source, input.clone(), env, &mut |v| {
                self.bind(patterns, v, env, &mut |inner, sent| {
                    self.eval(body, input.clone(), inner, &mut |x| sent(out(x)))
                })
            }),
            Node::Label(name, body) => {
                let id = self.fresh_label();
                let inner = push(env, Binding::Label(name.clone(), id));
                let r = self.eval(body, input, &inner, out);
                self.until_break(id, r)
            }
            Node::Break(name) => {
                let mut cur = env;
                while let Some(s) = cur {
                    if let Binding::Label(n, id) = &s.binding {
                        if n == name {
                            return Err(Stop::Break(*id));
                        }
                    }
                    cur = &s.parent;
                }
                error("break outside its label")
            }
            Node::Def(def, rest) => {
                let inner = push(env, Binding::Def(def.clone()));
                self.eval(rest, input, &inner, out)
            }
            Node::Call(name, args) => {
                self.invoke(name, args, env, false, |n, e| self.eval(n, input, e, out))
            }
            Node::Prelude(name, args) => {
                self.invoke(name, args, env, true, |n, e| self.eval(n, input, e, out))
            }
            Node::Native(f, args) => builtins::call(self, *f, args, input, env, &mut |v| {
                self.room_for(v.shallow_size())?;
                out(v)
            }),
        }
    }

    fn pipe(&self, stages: &[Node], input: Value, env: &Env, out: Out) -> R {
        match stages {
            [] => out(input),
            [only] => self.eval(only, input, env, out),
            [first, rest @ ..] => {
                self.eval(first, input, env, &mut |v| self.pipe(rest, v, env, out))
            }
        }
    }

    fn binary(&self, op: Op, l: Value, r: Value) -> Result<Value, Stop> {
        if matches!(op, Op::Add | Op::Mul) {
            self.room_for(l.shallow_size().saturating_add(r.shallow_size()))?;
        }
        let v = builtins::binary(op, l, r)?;
        match &v {
            Value::Str(s) => self.charge(s.len())?,
            Value::Arr(_) | Value::Obj(_) => self.charge(48)?,
            _ => {}
        }
        Ok(v)
    }

    fn object(
        &self,
        entries: &[(Node, Node)],
        built: Object,
        input: &Value,
        env: &Env,
        out: Out,
    ) -> R {
        let Some(((key, value), rest)) = entries.split_first() else {
            self.charge(64 + built.len() * 48)?;
            return out(Value::obj(built));
        };
        self.eval(key, input.clone(), env, &mut |k| {
            let Value::Str(k) = k else {
                return error(format!("Cannot use {} as object key", k.describe()));
            };
            self.eval(value, input.clone(), env, &mut |v| {
                let mut next = built.clone();
                next.insert(k.clone(), v);
                self.object(rest, next, input, env, out)
            })
        })
    }

    /// Later interpolations vary slowest, as in jq.
    fn interpolate(
        &self,
        parts: &[Part],
        format: Option<super::parse::Format>,
        suffix: String,
        input: &Value,
        env: &Env,
        out: Out,
    ) -> R {
        match parts.split_last() {
            None => {
                self.charge(suffix.len())?;
                out(Value::str(suffix))
            }
            Some((Part::Lit(s), rest)) => {
                let mut joined = s.to_string();
                joined.push_str(&suffix);
                self.interpolate(rest, format, joined, input, env, out)
            }
            Some((Part::Expr(e), rest)) => self.eval(e, input.clone(), env, &mut |v| {
                let mut joined = match format {
                    Some(f) => builtins::format(f, &v)?,
                    None => builtins::text_of(&v)?.to_string(),
                };
                self.charge(joined.len())?;
                joined.push_str(&suffix);
                self.interpolate(rest, format, joined, input, env, out)
            }),
        }
    }

    fn slice_bounds(
        &self,
        from: &Option<Box<Node>>,
        to: &Option<Box<Node>>,
        input: &Value,
        env: &Env,
        then: &mut dyn FnMut(Value, Value) -> R,
    ) -> R {
        let bound = |node: &Option<Box<Node>>, f: Out| match node {
            Some(n) => self.eval(n, input.clone(), env, f),
            None => f(Value::Null),
        };
        bound(to, &mut |b| bound(from, &mut |a| then(a, b.clone())))
    }

    /// Destructures `v`; `?//` falls through to the next pattern on error.
    fn bind(&self, patterns: &[Pattern], v: Value, env: &Env, body: &mut Body) -> R {
        let mut base = env.clone();
        if patterns.len() > 1 {
            let mut names = Vec::new();
            patterns.iter().for_each(|p| p.names(&mut names));
            for n in names {
                base = bind_var(&base, n, Value::Null);
            }
        }
        for (i, pattern) in patterns.iter().enumerate() {
            if i + 1 == patterns.len() {
                return self.destructure(pattern, &v, base.clone(), &mut |inner| {
                    body(&inner, &mut |r| r)
                });
            }
            let caught = self.attempt(|sent| {
                self.destructure(pattern, &v, base.clone(), &mut |inner| body(&inner, sent))
            });
            if let Ok(r) = caught {
                return r;
            }
        }
        Ok(())
    }

    fn destructure(
        &self,
        pattern: &Pattern,
        v: &Value,
        env: Env,
        then: &mut dyn FnMut(Env) -> R,
    ) -> R {
        match pattern {
            Pattern::Var(name) => then(bind_var(&env, name.clone(), v.clone())),
            Pattern::Array(items) => self.destructure_array(items, 0, v, env, then),
            Pattern::Object(entries) => self.destructure_object(entries, v, env, then),
        }
    }

    fn destructure_array(
        &self,
        items: &[Pattern],
        at: usize,
        v: &Value,
        env: Env,
        then: &mut dyn FnMut(Env) -> R,
    ) -> R {
        let Some((first, rest)) = items.split_first() else {
            return then(env);
        };
        let item = builtins::index(v, &Value::int(at as i64))?;
        self.destructure(first, &item, env, &mut |inner| {
            self.destructure_array(rest, at + 1, v, inner, then)
        })
    }

    fn destructure_object(
        &self,
        entries: &[PatternEntry],
        v: &Value,
        env: Env,
        then: &mut dyn FnMut(Env) -> R,
    ) -> R {
        let Some(((key, name, sub), rest)) = entries.split_first() else {
            return then(env);
        };
        self.eval(key, v.clone(), &env, &mut |k| {
            let item = builtins::index(v, &k)?;
            let env = match name {
                Some(n) => bind_var(&env, n.clone(), item.clone()),
                None => env.clone(),
            };
            match sub {
                Some(p) => self.destructure(p, &item, env, &mut |inner| {
                    self.destructure_object(rest, v, inner, then)
                }),
                None => self.destructure_object(rest, v, env, then),
            }
        })
    }

    fn reduce(&self, l: &Loop, input: Value, env: &Env, out: Out) -> R {
        self.eval(&l.init, input.clone(), env, &mut |init| {
            let mut acc = init;
            self.eval(&l.source, input.clone(), env, &mut |item| {
                self.destructure(&l.pattern, &item, env.clone(), &mut |inner| {
                    let state = std::mem::replace(&mut acc, Value::Null);
                    self.eval(&l.update, state, &inner, &mut |v| {
                        acc = v;
                        Ok(())
                    })
                })
            })?;
            out(acc)
        })
    }

    fn foreach(&self, l: &Loop, input: Value, env: &Env, out: Out) -> R {
        self.eval(&l.init, input.clone(), env, &mut |init| {
            let mut state = init;
            self.eval(&l.source, input.clone(), env, &mut |item| {
                self.destructure(&l.pattern, &item, env.clone(), &mut |inner| {
                    let current = state.clone();
                    self.eval(&l.update, current, &inner, &mut |v| {
                        state = v.clone();
                        match &l.extract {
                            Some(e) => self.eval(e, v, &inner, out),
                            None => out(v),
                        }
                    })
                })
            })
        })
    }

    fn update(&self, op: UpdateOp, lhs: &Node, rhs: &Node, input: Value, env: &Env, out: Out) -> R {
        match op {
            UpdateOp::Modify => {
                let result = self.modify(lhs, input, env, &mut |v| {
                    let mut first = None;
                    let id = self.fresh_label();
                    let r = self.eval(rhs, v, env, &mut |x| {
                        first = Some(x);
                        Err(Stop::Break(id))
                    });
                    self.until_break(id, r)?;
                    Ok(first)
                })?;
                out(result)
            }
            UpdateOp::Assign => self.eval(rhs, input.clone(), env, &mut |v| {
                let paths = self.paths_of(lhs, input.clone(), env)?;
                let mut acc = input.clone();
                for p in &paths {
                    self.tick()?;
                    builtins::set_path(&mut acc, p, v.clone())?;
                }
                out(acc)
            }),
            UpdateOp::Arith(_) | UpdateOp::Alt => {
                let values = self.collect(rhs, input.clone(), env)?;
                let apply = |input: Value, x: &Value| {
                    self.modify(lhs, input, env, &mut |v| {
                        Ok(Some(match op {
                            UpdateOp::Arith(o) => self.binary(o, v, x.clone())?,
                            _ if v.truthy() => v,
                            _ => x.clone(),
                        }))
                    })
                };
                if let [only] = values.as_slice() {
                    return out(apply(input, only)?);
                }
                for x in &values {
                    out(apply(input.clone(), x)?)?;
                }
                Ok(())
            }
        }
    }

    /// `lhs |= f`: each path gets the first output of `f`; paths for which `f`
    /// is empty are deleted afterwards.
    fn modify(
        &self,
        lhs: &Node,
        input: Value,
        env: &Env,
        f: &mut dyn FnMut(Value) -> Result<Option<Value>, Stop>,
    ) -> Result<Value, Stop> {
        let paths = self.paths_of(lhs, input.clone(), env)?;
        let mut acc = input;
        let mut deleted = Vec::new();
        for p in paths {
            self.tick()?;
            let current = builtins::take_path(&mut acc, &p)?;
            match f(current)? {
                Some(v) => builtins::set_path(&mut acc, &p, v)?,
                None => deleted.push(p),
            }
        }
        if !deleted.is_empty() {
            builtins::delete_paths(&mut acc, deleted)?;
        }
        Ok(acc)
    }

    pub(crate) fn paths_of(&self, node: &Node, input: Value, env: &Env) -> Result<Vec<Path>, Stop> {
        let mut paths = Vec::new();
        self.path(node, input, Vec::new(), env, &mut |_, p| {
            self.charge(48 + p.len() * 32)?;
            paths.push(p);
            Ok(())
        })?;
        Ok(paths)
    }

    /// Path mode: emits (value, path) for filters that only navigate.
    fn path(&self, node: &Node, input: Value, at: Path, env: &Env, out: PathOut) -> R {
        self.tick()?;
        if at.len() > MAX_PATH_LEN {
            return Err(Stop::Fatal("path is too deep".into()));
        }
        match node {
            Node::Identity => out(input, at),
            Node::Pipe(stages) => self.path_pipe(stages, input, at, env, out),
            Node::Comma(list) => {
                for n in list {
                    self.path(n, input.clone(), at.clone(), env, out)?;
                }
                Ok(())
            }
            Node::Index(..) if literal_chain(node).is_some() => {
                let (mut cur, mut at) = (input, at);
                for (k, optional) in literal_chain(node).unwrap_or_default() {
                    match builtins::index(&cur, k) {
                        Ok(v) => cur = v,
                        Err(Stop::Error(_)) if optional => return Ok(()),
                        Err(e) => return Err(e),
                    }
                    at.push(k.clone());
                }
                out(cur, at)
            }
            Node::Index(target, key, opt) => self.eval(key, input.clone(), env, &mut |k| {
                self.path(target, input.clone(), at.clone(), env, &mut |t, mut p| {
                    match builtins::index(&t, &k) {
                        Ok(v) => {
                            p.push(k.clone());
                            out(v, p)
                        }
                        Err(Stop::Error(_)) if *opt => Ok(()),
                        Err(e) => Err(e),
                    }
                })
            }),
            Node::Slice(target, from, to, opt) => {
                self.slice_bounds(from, to, &input, env, &mut |a, b| {
                    let mut o = Object::default();
                    o.insert("start".into(), a.clone());
                    o.insert("end".into(), b.clone());
                    let key = Value::obj(o);
                    self.path(target, input.clone(), at.clone(), env, &mut |t, mut p| {
                        match builtins::slice(&t, &a, &b) {
                            Ok(v) => {
                                p.push(key.clone());
                                out(v, p)
                            }
                            Err(Stop::Error(_)) if *opt => Ok(()),
                            Err(e) => Err(e),
                        }
                    })
                })
            }
            Node::Iter(target, opt) => self.path(target, input, at, env, &mut |t, p| {
                let child = |k: Value, v: Value, out: PathOut| {
                    self.tick()?;
                    let mut q = p.clone();
                    q.push(k);
                    out(v, q)
                };
                match &t {
                    Value::Arr(a) => {
                        for (i, v) in a.0.iter().enumerate() {
                            child(Value::int(i as i64), v.clone(), out)?;
                        }
                        Ok(())
                    }
                    Value::Obj(o) => {
                        for (k, v) in o.iter() {
                            child(Value::Str(k.clone()), v.clone(), out)?;
                        }
                        Ok(())
                    }
                    _ if *opt => Ok(()),
                    other => error(format!("Cannot iterate over {}", other.describe())),
                }
            }),
            Node::If(cond, then, other) => self.eval(cond, input.clone(), env, &mut |c| {
                let branch = if c.truthy() { then } else { other };
                self.path(branch, input.clone(), at.clone(), env, out)
            }),
            Node::Try(body, handler) => {
                let caught = self.attempt(|sent| {
                    self.path(body, input.clone(), at.clone(), env, &mut |v, p| {
                        sent(out(v, p))
                    })
                });
                match caught {
                    Ok(r) => r,
                    Err(msg) => match handler {
                        Some(h) => self.path(h, msg, at, env, out),
                        None => Ok(()),
                    },
                }
            }
            Node::Alt(a, b) => {
                let mut any = false;
                self.path(a, input.clone(), at.clone(), env, &mut |v, p| {
                    if v.truthy() {
                        any = true;
                        out(v, p)
                    } else {
                        Ok(())
                    }
                })?;
                if any {
                    Ok(())
                } else {
                    self.path(b, input, at, env, out)
                }
            }
            Node::Bind(source, patterns, body) => self.eval(source, input.clone(), env, &mut |v| {
                self.bind(patterns, v, env, &mut |inner, sent| {
                    self.path(body, input.clone(), at.clone(), inner, &mut |x, p| {
                        sent(out(x, p))
                    })
                })
            }),
            Node::Label(name, body) => {
                let id = self.fresh_label();
                let inner = push(env, Binding::Label(name.clone(), id));
                let r = self.path(body, input, at, &inner, out);
                self.until_break(id, r)
            }
            Node::Def(def, rest) => {
                let inner = push(env, Binding::Def(def.clone()));
                self.path(rest, input, at, &inner, out)
            }
            Node::Call(name, args) => self.invoke(name, args, env, false, |n, e| {
                self.path(n, input, at, e, out)
            }),
            Node::Prelude(name, args) => self.invoke(name, args, env, true, |n, e| {
                self.path(n, input, at, e, out)
            }),
            Node::Native(f, args) if builtins::is_path_native(*f) => {
                use builtins::Native;
                match f {
                    Native::Empty => Ok(()),
                    Native::GetPath => self.eval(&args[0], input.clone(), env, &mut |p| {
                        let Value::Arr(keys) = &p else {
                            return error("Path must be specified as an array");
                        };
                        let v = builtins::get_path(&input, &keys.0)?;
                        let mut q = at.clone();
                        q.extend(keys.0.iter().cloned());
                        out(v, q)
                    }),
                    Native::First => {
                        let id = self.fresh_label();
                        let r = self.path(&args[0], input, at, env, &mut |v, p| {
                            out(v, p)?;
                            Err(Stop::Break(id))
                        });
                        self.until_break(id, r)
                    }
                    Native::Limit => self.eval(&args[0], input.clone(), env, &mut |n| {
                        let mut left = builtins::number(&n)?;
                        if left == 0.0 {
                            return Ok(());
                        }
                        let id = self.fresh_label();
                        let r = self.path(&args[1], input.clone(), at.clone(), env, &mut |v, p| {
                            out(v, p)?;
                            left -= 1.0;
                            if left == 0.0 || (left < 0.0 && left > -1.0) {
                                Err(Stop::Break(id))
                            } else {
                                Ok(())
                            }
                        });
                        self.until_break(id, r)
                    }),
                    _ => builtins::call(self, *f, args, input, env, &mut |_| Ok(())),
                }
            }
            other => self.eval(other, input, env, &mut |v| {
                let mut s = v.to_json();
                s.truncate(
                    (0..=s.len().min(30))
                        .rev()
                        .find(|i| s.is_char_boundary(*i))
                        .unwrap_or(0),
                );
                error(format!("Invalid path expression with result {s}"))
            }),
        }
    }

    fn path_pipe(&self, stages: &[Node], input: Value, at: Path, env: &Env, out: PathOut) -> R {
        match stages {
            [] => out(input, at),
            [only] => self.path(only, input, at, env, out),
            [first, rest @ ..] => self.path(first, input, at, env, &mut |v, p| {
                self.path_pipe(rest, v, p, env, out)
            }),
        }
    }

    /// `path(f)`.
    pub(crate) fn path_values(&self, node: &Node, input: Value, env: &Env, out: Out) -> R {
        self.path(node, input, Vec::new(), env, &mut |_, p| out(Value::arr(p)))
    }
}
