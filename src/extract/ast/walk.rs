//! Value walker over the parsed program (see the module docs).
//!
//! Three passes over the AST, each an iterative post-order walk ([`run`]):
//!
//! 1. [`bindings`]: count every bound name and mark the names that are
//!    assigned to. A constant is followed only when its name is bound once
//!    in the whole file and never assigned.
//! 2. Resolve: the initialiser of every such `const` is evaluated with the
//!    constants found so far; repeated until nothing new is known.
//! 3. [`Eval`] with emission on: references are reported where the
//!    heuristics look for them (module specifiers, calls, object keys, JSX
//!    attributes, property assignments), with the values the heuristics
//!    cannot see as one string: `a + b`, template literals, `[..].join()`,
//!    constants and constant object properties.
//!
//! Anything else is left to the heuristics; both report into the same set.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use oxc_ast::ast::*;
use oxc_ast::AstKind;
use oxc_syntax::operator::{AssignmentOperator, BinaryOperator, LogicalOperator};

use super::children::{self, push_children};
use crate::extract::heuristics::{self, Hint};

/// A value read from the program.
#[derive(Debug, Clone)]
enum Val<'a> {
    Unknown,
    Str(Cow<'a, str>),
    /// The elements of an array literal.
    List(Rc<Vec<Val<'a>>>),
    /// Entries of an object literal: one object per property, merged by the
    /// object literal.
    Object(Rc<Vec<(Cow<'a, str>, Val<'a>)>>),
    /// The branches of a conditional expression.
    Choice(Rc<Vec<Val<'a>>>),
}

impl<'a> Val<'a> {
    fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The string itself when it is borrowed from the arena.
    fn borrow_str<'x>(v: &Val<'x>) -> Option<&'x str> {
        match v {
            Val::Str(Cow::Borrowed(s)) => Some(s),
            _ => None,
        }
    }

    /// The strings the value may hold: itself or the branches of a choice.
    fn strings(&self) -> Vec<&str> {
        match self {
            Val::Str(s) => vec![s],
            Val::Choice(list) => list.iter().filter_map(Val::as_str).collect(),
            _ => Vec::new(),
        }
    }

    fn entry(&self, key: &str) -> Option<&Val<'a>> {
        match self {
            Val::Object(entries) => entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// `vals[i]`, or `Unknown` when there is no such child.
fn one<'a>(vals: &[Val<'a>], i: usize) -> Val<'a> {
    vals.get(i).cloned().unwrap_or(Val::Unknown)
}

/// `http://host`, `https://host` or protocol-relative `//host`.
fn absolute(s: &str) -> bool {
    if s.starts_with("//") {
        return s.len() > 2;
    }
    let scheme = s
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .or_else(|| s.get(..8).filter(|p| p.eq_ignore_ascii_case("https://")));
    scheme.is_some_and(|p| s.len() > p.len())
}

/// The same with a scheme (`//host` excluded).
fn has_scheme(s: &str) -> bool {
    absolute(s) && !s.starts_with("//")
}

enum Task<'a> {
    Enter(AstKind<'a>),
    Exit(AstKind<'a>, usize),
}

/// Walk `root` in post order. `on_exit` receives a node, its parent and the
/// values of its children in field order, and returns the node's value.
fn run<'a>(
    root: AstKind<'a>,
    on_exit: &mut impl FnMut(AstKind<'a>, Option<AstKind<'a>>, Vec<Val<'a>>) -> Val<'a>,
) {
    let mut tasks = vec![Task::Enter(root)];
    let mut parents: Vec<AstKind<'a>> = Vec::new();
    let mut values: Vec<Val<'a>> = Vec::new();
    let mut kids: Vec<AstKind<'a>> = Vec::new();
    while let Some(task) = tasks.pop() {
        match task {
            Task::Enter(kind) => {
                parents.push(kind);
                tasks.push(Task::Exit(kind, values.len()));
                kids.clear();
                push_children(kind, &mut kids);
                // Types are not entered, so that wrappers hold their
                // expression alone (`<string>url` is `[url]`).
                kids.retain(|&k| !children::is_ts_type(k));
                tasks.extend(kids.iter().rev().map(|&k| Task::Enter(k)));
            }
            Task::Exit(kind, mark) => {
                parents.pop();
                let vals = values.split_off(mark);
                values.push(on_exit(kind, parents.last().copied(), vals));
            }
        }
    }
}

/// Bound names of a program: how often each is bound, and which are assigned
/// to after their declaration.
#[derive(Default)]
struct Bindings<'a> {
    bound: HashMap<&'a str, u32>,
    assigned: HashSet<&'a str>,
}

impl<'a> Bindings<'a> {
    fn assigned_under_opt(&mut self, left: &'a ForStatementLeft<'a>) {
        if let Some(k) = left_kind(left) {
            self.assigned_under(k);
        }
    }

    /// Mark every name referenced at or below `kind` as assigned. A
    /// computed property (`x[key] = 1`) assigns `x`, not `key`.
    fn assigned_under(&mut self, kind: AstKind<'a>) {
        let mut stack = vec![kind];
        let mut kids = Vec::new();
        while let Some(k) = stack.pop() {
            if let AstKind::IdentifierReference(id) = k {
                self.assigned.insert(id.name.as_str());
                continue;
            }
            kids.clear();
            push_children(k, &mut kids);
            if matches!(k, AstKind::ComputedMemberExpression(_)) {
                kids.truncate(1);
            }
            stack.append(&mut kids);
        }
    }
}

fn bindings<'a>(root: AstKind<'a>) -> Bindings<'a> {
    let mut b = Bindings::default();
    run(root, &mut |kind, _, _| {
        match kind {
            AstKind::BindingIdentifier(id) => *b.bound.entry(id.name.as_str()).or_default() += 1,
            AstKind::AssignmentExpression(e) => {
                b.assigned_under(AstKind::AssignmentTarget(&e.left));
            }
            AstKind::UpdateExpression(e) => {
                b.assigned_under(AstKind::SimpleAssignmentTarget(&e.argument));
            }
            AstKind::ForInStatement(s) => b.assigned_under_opt(&s.left),
            AstKind::ForOfStatement(s) => b.assigned_under_opt(&s.left),
            _ => {}
        }
        Val::Unknown
    });
    b
}

/// The left-hand side of a `for` loop head as a node; `None` for a
/// declaration.
fn left_kind<'a>(left: &'a ForStatementLeft<'a>) -> Option<AstKind<'a>> {
    use ForStatementLeft as L;
    Some(match left {
        L::VariableDeclaration(_) => return None,
        L::AssignmentTargetIdentifier(x) => AstKind::IdentifierReference(x),
        L::TSAsExpression(x) => AstKind::TSAsExpression(x),
        L::TSSatisfiesExpression(x) => AstKind::TSSatisfiesExpression(x),
        L::TSNonNullExpression(x) => AstKind::TSNonNullExpression(x),
        L::TSTypeAssertion(x) => AstKind::TSTypeAssertion(x),
        L::ComputedMemberExpression(x) => AstKind::ComputedMemberExpression(x),
        L::StaticMemberExpression(x) => AstKind::StaticMemberExpression(x),
        L::PrivateFieldExpression(x) => AstKind::PrivateFieldExpression(x),
        L::ArrayAssignmentTarget(x) => AstKind::ArrayAssignmentTarget(x),
        L::ObjectAssignmentTarget(x) => AstKind::ObjectAssignmentTarget(x),
    })
}

/// The references readable from the program `root`.
pub(super) fn hints<'a>(root: AstKind<'a>) -> Vec<Hint> {
    let bindings = bindings(root);
    let names: HashSet<&str> = bindings
        .bound
        .iter()
        .filter(|(k, n)| **n == 1 && !bindings.assigned.contains(*k))
        .map(|(k, _)| *k)
        .collect();
    let mut consts = HashMap::new();
    let mut previous = 0;
    for _ in 0..4 {
        let mut e = Eval::new(std::mem::take(&mut consts), &names, false);
        run(root, &mut |k, p, v| e.exit(k, p, v));
        let stable = e.consts.len() == previous;
        previous = e.consts.len();
        consts = e.consts;
        if stable {
            break;
        }
    }
    let mut e = Eval::new(consts, &names, true);
    run(root, &mut |k, p, v| e.exit(k, p, v));
    e.out
}

/// What a call argument must be to count as a reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Want {
    /// Any reference, relative or not.
    Any,
    /// Root-relative or absolute.
    Root,
    /// A module specifier: relative ones are scripts.
    Module,
}

/// Client objects: `axios.get("/x")`, `this.http.post("/x")`.
const CLIENTS: &[&str] = &[
    "axios", "http", "request", "api", "client", "service", "rest", "server", "resource",
];
/// Router objects: `app.get("/x")`, `router.post("/x")`.
const ROUTERS: &[&str] = &[
    "app",
    "router",
    "server",
    "api",
    "routes",
    "route",
    "application",
    "express",
    "koa",
    "fastify",
    "endpoints",
    "resources",
    "controller",
    "ctrl",
];
const ROUTES: &[&str] = &[
    "get", "post", "put", "patch", "delete", "all", "use", "route", "any", "resource", "on",
];
/// Methods whose root-relative first argument is a reference.
const METHODS: &[&str] = &[
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
    "request",
    "fetch",
    "download",
    "upload",
    "load",
    "loadUrl",
    "submit",
    "navigate",
    "navigateTo",
    "redirectTo",
    "reLaunch",
    "switchTab",
    "redirect",
    "open",
    "push",
    "replace",
    "href",
    "go",
    "route",
    "json",
    "jsonp",
    "ajax",
    "connect",
    "send",
    "invoke",
];
/// Constructors whose first argument is an endpoint.
const CONSTRUCTORS: &[&str] = &[
    "WebSocket",
    "EventSource",
    "Worker",
    "SharedWorker",
    "Worklet",
];

fn is_method(s: &str) -> bool {
    ["get", "post", "put", "delete", "patch", "head", "options"]
        .iter()
        .any(|m| s.eq_ignore_ascii_case(m))
}

/// `a.b.c` -> `["a", "b", "c"]`: static members from the outside in, then
/// the base identifier. Other bases (`this`, calls) stop the path.
fn callee_path<'a>(e: &'a Expression<'a>) -> Vec<&'a str> {
    let mut path = Vec::new();
    let mut cur = e;
    loop {
        let (next, name) = match cur {
            Expression::StaticMemberExpression(m) => (&m.object, Some(m.property.name.as_str())),
            Expression::ComputedMemberExpression(m) => match &m.expression {
                Expression::StringLiteral(s) => (&m.object, Some(s.value.as_str())),
                _ => break,
            },
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::StaticMemberExpression(m) => {
                    (&m.object, Some(m.property.name.as_str()))
                }
                ChainElement::ComputedMemberExpression(m) => match &m.expression {
                    Expression::StringLiteral(s) => (&m.object, Some(s.value.as_str())),
                    _ => break,
                },
                ChainElement::TSNonNullExpression(x) => (&x.expression, None),
                _ => break,
            },
            Expression::Identifier(id) => {
                path.push(id.name.as_str());
                break;
            }
            _ => break,
        };
        if let Some(n) = name {
            path.push(n);
        }
        cur = next;
    }
    path.reverse();
    path
}

/// The name of a non-computed property key.
fn static_key<'a>(key: &PropertyKey<'a>) -> Option<&'a str> {
    match key {
        PropertyKey::StaticIdentifier(n) => Some(n.name.as_str()),
        PropertyKey::StringLiteral(s) => Some(s.value.as_str()),
        _ => None,
    }
}

/// Push the strings of `v` and of the lists nested in it; `false` when
/// anything else is in the way.
fn flat_strings<'a>(v: &'a Val<'a>, out: &mut Vec<&'a str>) -> bool {
    let mut stack = vec![v];
    while let Some(v) = stack.pop() {
        match v {
            Val::Str(s) => out.push(s),
            Val::List(items) => stack.extend(items.iter().rev()),
            _ => return false,
        }
    }
    true
}

/// Evaluates values and, with `emit` on, reports the references it reads.
struct Eval<'a, 'n> {
    consts: HashMap<&'a str, Val<'a>>,
    /// Names that may be followed as constants.
    names: &'n HashSet<&'a str>,
    emit: bool,
    out: Vec<Hint>,
    seen: HashSet<String>,
}

impl<'a, 'n> Eval<'a, 'n> {
    fn new(consts: HashMap<&'a str, Val<'a>>, names: &'n HashSet<&'a str>, emit: bool) -> Self {
        Eval {
            consts,
            names,
            emit,
            out: Vec::new(),
            seen: HashSet::new(),
        }
    }

    /// A value the program built as a whole: an absolute URL in it is a
    /// reference. The operands of a `+` are not whole (`"https://" + host`
    /// is joined first).
    fn built(&mut self, v: Val<'a>, parent: Option<AstKind<'a>>) -> Val<'a> {
        if matches!(
            parent,
            Some(AstKind::BinaryExpression(p)) if p.operator == BinaryOperator::Addition
        ) {
            return v;
        }
        self.fold(v)
    }

    /// A value the program holds: an absolute URL in it is a reference.
    fn fold(&mut self, v: Val<'a>) -> Val<'a> {
        if self.emit {
            for s in v.strings() {
                if absolute(s) {
                    self.report(s, false);
                }
            }
        }
        v
    }

    fn report(&mut self, value: &str, force_js: bool) {
        if let Some(h) = heuristics::hint(value, force_js) {
            if self.seen.insert(h.value.clone()) {
                self.out.push(h);
            }
        }
    }

    /// A module specifier: relative ones are scripts without `.js`.
    fn module(&mut self, s: &str) {
        if s.starts_with("./") || s.starts_with("../") || s.starts_with('/') {
            self.report(s, true);
        } else if has_scheme(s) {
            self.report(s, false);
        }
    }

    /// A string under an object key.
    fn keyed(&mut self, key: &str, value: &Val<'a>) {
        for s in value.strings() {
            if let Some(h) = heuristics::key_value(key, s) {
                if self.seen.insert(h.value.clone()) {
                    self.out.push(h);
                }
            }
        }
    }

    fn member(&mut self, object: &Val<'a>, key: &str) -> Val<'a> {
        let v = object.entry(key).cloned().unwrap_or(Val::Unknown);
        self.fold(v)
    }

    /// The name of a property key; a computed key needs its value.
    fn key_name(
        &self,
        key: &PropertyKey<'a>,
        computed: bool,
        vals: &[Val<'a>],
    ) -> Option<Cow<'a, str>> {
        if computed {
            return vals
                .first()
                .and_then(|v| Val::borrow_str(v))
                .map(Cow::Borrowed);
        }
        static_key(key).map(Cow::Borrowed)
    }

    fn template(
        &mut self,
        t: &TemplateLiteral<'a>,
        vals: &[Val<'a>],
        parent: Option<AstKind<'a>>,
    ) -> Val<'a> {
        let n = t.expressions.len();
        let Some(from) = vals.len().checked_sub(n) else {
            return Val::Unknown;
        };
        let exprs = &vals[from..];
        if !exprs.iter().all(|v| v.as_str().is_some()) {
            return Val::Unknown;
        }
        let mut s = String::new();
        for (i, q) in t.quasis.iter().enumerate() {
            s.push_str(q.value.cooked.as_deref().unwrap_or(&q.value.raw));
            if let Some(x) = exprs.get(i).and_then(Val::as_str) {
                s.push_str(x);
            }
        }
        self.built(Val::Str(Cow::Owned(s)), parent)
    }

    fn exit(
        &mut self,
        kind: AstKind<'a>,
        parent: Option<AstKind<'a>>,
        vals: Vec<Val<'a>>,
    ) -> Val<'a> {
        use AstKind as K;
        match kind {
            // Leaves
            K::StringLiteral(l) => return self.fold(Val::Str(Cow::Borrowed(l.value.as_str()))),
            K::IdentifierReference(id) => {
                let v = self
                    .consts
                    .get(id.name.as_str())
                    .cloned()
                    .unwrap_or(Val::Unknown);
                return self.fold(v);
            }
            K::IdentifierName(id) => return Val::Str(Cow::Borrowed(id.name.as_str())),
            K::BindingIdentifier(id) => return Val::Str(Cow::Borrowed(id.name.as_str())),
            K::JSXIdentifier(id) => return Val::Str(Cow::Borrowed(id.name.as_str())),
            // `"h:" + 8080`: a decimal integer reads like `String()` prints it.
            K::NumericLiteral(n) => {
                return match &n.raw {
                    Some(raw) if raw.bytes().all(|c| c.is_ascii_digit()) => {
                        Val::Str(Cow::Borrowed(raw.as_str()))
                    }
                    _ => Val::Unknown,
                };
            }

            // Values
            K::TemplateLiteral(t) => return self.template(t, &vals, parent),
            K::BinaryExpression(e) if e.operator == BinaryOperator::Addition => {
                return match (vals[0].as_str(), vals[1].as_str()) {
                    (Some(a), Some(b)) => {
                        let mut s = String::with_capacity(a.len() + b.len());
                        s.push_str(a);
                        s.push_str(b);
                        self.built(Val::Str(Cow::Owned(s)), parent)
                    }
                    _ => Val::Unknown,
                };
            }
            K::LogicalExpression(e) => {
                // `base || "/default"`: the default when `base` is unknown.
                let v = match e.operator {
                    LogicalOperator::And => one(&vals, 1),
                    _ if vals[0].as_str().is_some() => one(&vals, 0),
                    _ => one(&vals, 1),
                };
                return self.built(v, parent);
            }
            K::ConditionalExpression(_) => {
                let mut branches: Vec<Val<'a>> = Vec::new();
                for v in &vals[1..] {
                    match v {
                        Val::Choice(list) => branches.extend(list.iter().cloned()),
                        Val::Str(_) => branches.push(v.clone()),
                        _ => {}
                    }
                }
                let mut it = branches.into_iter();
                return match it.len() {
                    0 => Val::Unknown,
                    1 => self.built(it.next().unwrap(), parent),
                    _ => self.built(Val::Choice(Rc::new(it.collect())), parent),
                };
            }
            K::ArrayExpression(_) => return Val::List(Rc::new(vals)),
            K::ObjectExpression(_) => {
                let mut entries = Vec::new();
                for v in &vals {
                    if let Val::Object(e) = v {
                        entries.extend(e.iter().cloned());
                    }
                }
                return Val::Object(Rc::new(entries));
            }
            K::ObjectProperty(p) => {
                let value = one(&vals, 1);
                let key = self.key_name(&p.key, p.computed, &vals);
                if self.emit {
                    if let Some(k) = &key {
                        self.keyed(k, &value);
                    }
                }
                return match key {
                    Some(k) => Val::Object(Rc::new(vec![(k, value)])),
                    None => Val::Unknown,
                };
            }
            K::StaticMemberExpression(m) => {
                // `arr.join(..)` is handled by the call, which needs `arr`.
                if m.property.name.as_str() == "join" {
                    return one(&vals, 0);
                }
                return self.member(&vals[0], m.property.name.as_str());
            }
            K::ComputedMemberExpression(_) => {
                return match vals[1].as_str() {
                    Some(k) => self.member(&vals[0], k),
                    None => Val::Unknown,
                };
            }

            // Calls
            K::CallExpression(c) => {
                let decorator = matches!(parent, Some(K::Decorator(_)));
                let whole = !matches!(parent, Some(K::BinaryExpression(p)) if p.operator == BinaryOperator::Addition);
                return self.call(&c.callee, c.arguments.len(), &vals, decorator, whole);
            }
            K::NewExpression(n) => {
                self.construct(&n.callee, n.arguments.len(), &vals);
            }
            K::ImportExpression(_) => {
                if self.emit {
                    for s in one(&vals, 0).strings() {
                        self.module(s);
                    }
                }
            }

            // Module specifiers
            K::ImportDeclaration(d) => {
                if self.emit {
                    self.module(d.source.value.as_str());
                }
            }
            K::ExportNamedDeclaration(d) => {
                if self.emit {
                    if let Some(s) = &d.source {
                        self.module(s.value.as_str());
                    }
                }
            }
            K::ExportAllDeclaration(d) => {
                if self.emit {
                    self.module(d.source.value.as_str());
                }
            }

            // Keys
            K::AssignmentExpression(a) => {
                if self.emit && a.operator == AssignmentOperator::Assign {
                    let key = match &a.left {
                        AssignmentTarget::AssignmentTargetIdentifier(id) => {
                            Some(Cow::Borrowed(id.name.as_str()))
                        }
                        AssignmentTarget::StaticMemberExpression(m) => {
                            Some(Cow::Borrowed(m.property.name.as_str()))
                        }
                        AssignmentTarget::ComputedMemberExpression(m) => match &m.expression {
                            Expression::StringLiteral(s) => Some(Cow::Borrowed(s.value.as_str())),
                            Expression::Identifier(id) => self
                                .consts
                                .get(id.name.as_str())
                                .and_then(Val::borrow_str)
                                .map(Cow::Borrowed),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(k) = key {
                        self.keyed(&k, &vals[1]);
                    }
                }
                return if a.operator == AssignmentOperator::Assign {
                    one(&vals, 1)
                } else {
                    Val::Unknown
                };
            }
            K::JSXAttribute(a) => {
                let name = match &a.name {
                    JSXAttributeName::Identifier(i) => i.name.as_str(),
                    JSXAttributeName::NamespacedName(n) => n.name.name.as_str(),
                };
                let value = one(&vals, 1);
                if self.emit {
                    self.keyed(name, &value);
                }
                return value;
            }
            K::PropertyDefinition(d) => {
                if self.emit && d.value.is_some() {
                    if let Some(k) = static_key(&d.key) {
                        if let Some(v) = vals.last() {
                            self.keyed(k, v);
                        }
                    }
                }
            }

            // Constants
            K::VariableDeclarator(d) => {
                if d.kind == VariableDeclarationKind::Const {
                    if let (BindingPatternKind::BindingIdentifier(id), Some(v)) =
                        (&d.id.kind, vals.get(1))
                    {
                        let name = id.name.as_str();
                        if self.names.contains(name) && !matches!(v, Val::Unknown) {
                            self.consts.entry(name).or_insert_with(|| v.clone());
                        }
                    }
                }
            }

            // Wrappers: the value of their expression.
            K::Argument(_)
            | K::ChainExpression(_)
            | K::JSXExpressionContainer(_)
            | K::ParenthesizedExpression(_)
            | K::PropertyKey(_)
            | K::SpreadElement(_)
            | K::TSAsExpression(_)
            | K::TSInstantiationExpression(_)
            | K::TSNonNullExpression(_)
            | K::TSSatisfiesExpression(_)
            | K::TSTypeAssertion(_) => return one(&vals, 0),

            _ => {}
        }
        Val::Unknown
    }

    /// A call: `join` builds a string, the rest reports its arguments.
    fn call(
        &mut self,
        callee: &Expression<'a>,
        nargs: usize,
        vals: &[Val<'a>],
        decorator: bool,
        whole: bool,
    ) -> Val<'a> {
        let args = &vals[vals.len() - nargs..];
        if let Expression::StaticMemberExpression(m) = callee {
            if m.property.name.as_str() == "join" {
                let sep = match args.first() {
                    None => ",",
                    Some(Val::Str(s)) => s.as_ref(),
                    _ => return Val::Unknown,
                };
                let mut parts = Vec::new();
                if !flat_strings(&vals[0], &mut parts) {
                    return Val::Unknown;
                }
                let v = Val::Str(Cow::Owned(parts.join(sep)));
                return if whole { self.fold(v) } else { v };
            }
        }
        if !self.emit {
            return Val::Unknown;
        }
        let path = callee_path(callee);
        let method = matches!(args.first(), Some(Val::Str(s)) if is_method(s));
        let want = match path.as_slice() {
            ["fetch"] | ["open"] | ["window", "open"] => Some((0, Want::Any)),
            ["require"] | ["require", "resolve"] | ["importScripts"] => Some((0, Want::Module)),
            // `xhr.open("GET", url)`
            [.., "open"] if method => Some((1, Want::Any)),
            // `location.assign(url)`, `window.location.replace(url)`
            [.., l] if path.len() >= 2 && path[path.len() - 2] == "location" => {
                matches!(*l, "assign" | "replace").then_some((0, Want::Root))
            }
            ["history", "pushState" | "replaceState"] => Some((2, Want::Root)),
            // jQuery
            [b, "get" | "post" | "ajax" | "getJSON" | "getScript"]
                if *b == "$" || *b == "jQuery" =>
            {
                Some((0, Want::Any))
            }
            [b, ..] if CLIENTS.contains(b) && path.len() >= 2 && path.len() <= 4 => {
                Some((0, Want::Any))
            }
            [b, .., l] if ROUTERS.contains(b) && path.len() <= 3 && ROUTES.contains(l) => {
                Some((0, Want::Root))
            }
            // Any other method call.
            [_, .., l] if METHODS.contains(l) => Some((0, Want::Root)),
            // `@Get("/x")`
            _ if decorator => Some((0, Want::Root)),
            _ => None,
        };
        if let Some((i, want)) = want {
            for s in one(args, i).strings() {
                match want {
                    Want::Any => self.report(s, false),
                    Want::Root => {
                        if s.starts_with('/') {
                            self.report(s, false);
                        }
                    }
                    Want::Module => self.module(s),
                }
            }
        }
        Val::Unknown
    }

    /// `new Worker(url)`: a `ws://` endpoint is reported as `http://`.
    fn construct(&mut self, callee: &Expression<'a>, nargs: usize, vals: &[Val<'a>]) {
        if !self.emit {
            return;
        }
        let Expression::Identifier(id) = callee else {
            return;
        };
        if !CONSTRUCTORS.contains(&id.name.as_str()) {
            return;
        }
        let args = &vals[vals.len() - nargs..];
        for s in one(args, 0).strings() {
            let v = s
                .replacen("wss://", "https://", 1)
                .replacen("ws://", "http://", 1);
            self.report(&v, false);
        }
    }
}
