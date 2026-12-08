//! Stack guard: decides, before `oxc_parser` sees a script, whether parsing
//! it stays within the parser thread's stack.
//!
//! `oxc_parser` is a recursive-descent parser and a stack overflow aborts
//! the process, so deeply nested input must be refused *before* parsing.
//! The guard re-lexes the text iteratively and keeps a worst-case estimate of
//! the parser's stack: every bracket, template, JSX element or function body
//! opened adds what its parse functions need (a *frame*), and every construct
//! that recurses without a bracket of its own (`?:`, `=>`, `=`, `new`, `else`,
//! labels, prefix operators ...) adds a smaller amount to the innermost open
//! frame (a *chain token*). An estimate over [`BUDGET`] skips the AST pass;
//! the heuristics still run.
//!
//! The unit costs are the stack oxc 0.75.1 needs per level, measured by
//! bisecting the smallest thread stack that parses N-deep inputs for
//! N = 1000 / 4000 / 16000 (the cost is linear in N), rounded up:
//!
//! | construct                          | bytes/level | | construct          | bytes/level |
//!|------------------------------------|------------:| |--------------------|------------:|
//!| `(1)`                              | 1 400       | | `a[a[1]]`          | 1 210       |
//!| `f(1)` / `new f(1)`                | 1 040 / 1 550 | | `` `${1}` ``     | 1 715       |
//!| `[1]`                              | 1 460       | | `<a>x</a>`         | 546         |
//!| `{a:1}`                            | 1 840       | | `<a b={1}/>`       | 1 016       |
//!| `{x;}` / `if(a){x;}`               | 510 / 880   | | `<a>x</a>` (ts)    | 240         |
//!| `function f(){x;}`                 | 1 395       | | `{a:number}` (ts)  | 1 650       |
//!| `function f(a=1){}`                | 2 310       | | `[a]` / `(a)` (ts) | 1 550 / 915 |
//!| `class{a(){x;}}` / `({get a(){}})` | 2 205 / 4 745 | | `A<A<b>>` (ts)   | 1 420       |
//!| `a?b:c` / `a=1` / `else if`        | 333 / 333 / 366 | | `()=>A` (ts)  | 340         |
//!| `a=>a`                             | 620         | | `keyof a` (ts)     | 437         |
//!| `new` / `!`,`typeof`,`await`       | 505 / 240   | | `namespace A{}` (ts) | 1 440     |
//!| `if(a)x;` / `switch(a){case 1:x;}` | 365 / 368   | |                    |             |
//!| `,` `&&` `.b` `?.b` `.g()` `as b` `a!` | 0      | |                    |             |
//!
//! # Lexing like the parser
//!
//! Brackets inside text the real lexer skips (strings, comments, regular
//! expressions, template quasis, JSX text and attribute strings) are not
//! parsed, so the guard skips the same bytes by the same rules. Where the
//! lexing depends on parser context the guard cannot know, the scan *forks*
//! and follows both readings until they agree again (same position, state
//! and frame stack), so the estimate covers every way the parser could read
//! the text:
//!
//! - `/` after a line break following a complete expression is a division or
//!   a regular expression (`x = y \n /re/.test(b)`).
//! - `<` after a line break starts a JSX element or a comparison.
//! - an identifier that is also a contextual keyword (`of`, `from`, `async`,
//!   `get`, `as` ...) may be followed by an operand or by an operator.
//! - a `}` may end a block (a statement follows) or a function body / class
//!   body in an expression (an operator follows).
//!
//! Anything the real parser rejects outright (an unterminated string or
//! regular expression, a stray `}` in JSX children ...) makes it return an
//! empty program, so the reading is dropped; when no reading is left there is
//! nothing to parse. [`Dialect`] decides whether `<` opens a JSX element or a
//! TypeScript type assertion, exactly as `oxc_parser` does.

/// Estimated stack above which a text is not parsed. The parser thread
/// reserves four times that, so the estimate may be off by that factor.
const BUDGET: u64 = 8 << 20;
/// Readings kept alive at once; more means the text is too ambiguous.
const MAX_STATES: usize = 64;

// Frame costs: stack per opened bracket of each kind.
const F_PAREN: u32 = 1792;
const F_BRACKET: u32 = 1792;
const F_OBJECT: u32 = 2304;
const F_BLOCK: u32 = 1024;
const F_TEMPLATE: u32 = 2048;
const F_JSX: u32 = 448;
const F_JSX_CHILDREN: u32 = 256;
const F_JSX_EXPR: u32 = 640;
/// A function body on top of its block (`) {`, `=> {`).
const F_FUNCTION: u32 = 1792;
// Chain tokens: constructs that recurse per occurrence.
const T_ASSIGN: u32 = 512;
const T_ARROW: u32 = 896;
const T_NEW: u32 = 768;
const T_UNARY: u32 = 384;
/// A brace-less statement body (`if (a) x;`, `label: x;`).
const T_STMT: u32 = 512;
/// `<` in TypeScript: one level of type arguments or a type assertion.
const T_GENERIC: u32 = 1792;
/// TypeScript's `keyof`, `infer`, `readonly` ...: one level each.
const T_TS: u32 = 768;
/// `namespace` / `module`: a module block costs more than a plain block.
const T_NAMESPACE: u32 = 768;

/// What the text is, as `oxc_parser` is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Dialect {
    pub(crate) ts: bool,
    pub(crate) jsx: bool,
}

/// The guard's verdict on a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Parse it: the parser's stack stays within [`BUDGET`].
    Ok,
    /// Nested too deeply for the estimate to be trusted.
    TooDeep,
    /// The text does not parse, or is too ambiguous to lex like the parser.
    Reject,
}

/// Where in a statement the parser is, deciding what the next token can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// A statement starts: `{` is a block, `/` and `<` open literals.
    Stmt,
    /// An operand is expected: `{` is an object literal, `/` and `<` open
    /// literals.
    Operand,
    /// An expression just ended: `/` divides, `<` compares, `{` opens a block.
    ExprEnd,
    /// Inside a JSX tag or its children: the JSX lexer applies.
    Jsx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Root,
    Paren,
    Bracket,
    Object,
    /// Also a function body: see `close`.
    Block,
    /// The `${` of a template literal, until the closing backtick.
    Template,
    /// A JSX element or fragment, from `<` to `/>` or the closing tag.
    Jsx,
    /// `{ expression }` inside JSX.
    JsxExpr,
}

/// What follows a block's `}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Close {
    Stmt,
    ExprEnd,
    /// Not decided: follow both readings.
    Fork,
}

/// The condition of `if (`/`while (`/`for (`/`with (` is followed by a
/// statement, which may have no braces; `switch (` is followed by a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cond {
    Body,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// After `<`: the element name, or `>` for a fragment.
    Name,
    /// After the element name: the attributes, then `>` or `/>`.
    Attrs,
    /// After `>`: children until the closing tag.
    Children,
}

#[derive(Debug, Clone)]
struct Frame {
    kind: FrameKind,
    cost: u32,
    /// Chain tokens opened inside this frame and not yet closed by `,` or `;`.
    chain: u32,
    /// Statements opened inside this frame without braces.
    stmts: u32,
    /// `FrameKind::Block`: what follows the `}`.
    close: Close,
    /// `FrameKind::Paren`: the condition of a statement head.
    cond: Option<Cond>,
    /// `FrameKind::Jsx`.
    phase: Phase,
    /// The function body that was pending when the frame opened; a nested
    /// `function` may replace it meanwhile.
    saved: Option<Close>,
}

impl Frame {
    const fn new(kind: FrameKind, cost: u32) -> Frame {
        Frame {
            kind,
            cost,
            chain: 0,
            stmts: 0,
            close: Close::ExprEnd,
            cond: None,
            phase: Phase::Name,
            saved: None,
        }
    }

    fn block(close: Close, cost: u32, saved: Option<Close>) -> Frame {
        let mut f = Frame::new(FrameKind::Block, cost);
        f.close = close;
        f.saved = saved;
        f
    }

    fn paren(cond: Option<Cond>, saved: Option<Close>) -> Frame {
        let mut f = Frame::new(FrameKind::Paren, F_PAREN);
        f.cond = cond;
        f.saved = saved;
        f
    }

    fn with_saved(mut f: Frame, saved: Option<Close>) -> Frame {
        f.saved = saved;
        f
    }

    fn total(&self) -> u64 {
        self.cost as u64 + self.chain as u64 + self.stmts as u64 * T_STMT as u64
    }

    /// Everything but the costs: readings with the same shape agree again.
    fn shape(&self) -> (FrameKind, Close, Option<Cond>, Phase, Option<Close>) {
        (self.kind, self.close, self.cond, self.phase, self.saved)
    }
}

/// One reading of the text.
#[derive(Debug, Clone)]
struct State {
    pos: usize,
    class: Class,
    /// `frames[0]` is the root: chain tokens outside every bracket.
    frames: Vec<Frame>,
    cost: u64,
    /// The largest `cost` seen so far.
    peak: u64,
    /// The previous token was `)`: a `{` is a function body.
    paren_end: bool,
    /// The previous token was `=>`: a `{` is the arrow's body.
    arrow: bool,
    /// The previous token was an identifier at statement start: a `:` labels
    /// the statement.
    word: bool,
    /// `function` / `class` was read: the next `{` is its body and closes
    /// with this. Passes through intervening brackets unchanged.
    body: Option<Close>,
    /// A statement head was read: the next `(` holds its condition.
    cond: Option<Cond>,
    /// The next token is the body of a brace-less statement unless it is `{`.
    body_pending: bool,
    /// A statement just ended: an `else` may still continue the `if`, any
    /// other token closes every brace-less statement still open.
    awaiting: bool,
    /// `return` / `yield` was read: a line break ends the statement there.
    bare: bool,
    /// The previous token was `.` or `?.`: a keyword that follows is a
    /// property name.
    dot: bool,
}

enum Step {
    /// The text ended with every bracket closed.
    Done,
    /// The parser returns an empty program for this reading.
    Dead,
    TooDeep,
    Live(State, Option<State>),
}

impl State {
    fn start() -> State {
        State {
            pos: 0,
            class: Class::Stmt,
            frames: vec![Frame::new(FrameKind::Root, 0)],
            cost: 0,
            peak: 0,
            paren_end: false,
            arrow: false,
            word: false,
            body: None,
            cond: None,
            body_pending: false,
            awaiting: false,
            bare: false,
            dot: false,
        }
    }

    fn top(&mut self) -> &mut Frame {
        self.frames.last_mut().expect("root frame")
    }

    fn add(&mut self, by: u32) -> bool {
        self.cost += by as u64;
        self.peak = self.peak.max(self.cost);
        self.cost <= BUDGET
    }

    /// Add to the innermost frame's own cost, so that popping it gives the
    /// amount back.
    fn grow(&mut self, by: u32) -> bool {
        self.top().cost += by;
        self.add(by)
    }

    /// The class to continue with after the innermost frame closed: inside a
    /// parent JSX element's children, the JSX lexer applies again.
    fn resume(&self, class: Class) -> Class {
        let top = self.frames.last().expect("root frame");
        if top.kind == FrameKind::Jsx && top.phase == Phase::Children {
            Class::Jsx
        } else {
            class
        }
    }

    /// Every brace-less statement open in the innermost frame has ended.
    fn close_stmts(&mut self) {
        let top = self.top();
        let n = std::mem::take(&mut top.stmts);
        self.cost -= n as u64 * T_STMT as u64;
    }

    /// A construct that recurses within the innermost open frame.
    fn token(&mut self, cost: u32) -> bool {
        self.top().chain += cost;
        self.add(cost)
    }

    /// A statement nested without braces.
    fn open_stmt(&mut self) -> bool {
        self.top().stmts += 1;
        self.add(T_STMT)
    }

    /// `,` and `;` close the expressions of the innermost frame.
    fn reset_chain(&mut self) {
        let chain = std::mem::take(&mut self.top().chain);
        self.cost -= chain as u64;
    }

    fn push(&mut self, frame: Frame) -> bool {
        self.cost += frame.total();
        self.peak = self.peak.max(self.cost);
        self.frames.push(frame);
        self.cost <= BUDGET
    }

    fn pop(&mut self) -> Frame {
        let f = self.frames.pop().expect("non-root frame");
        self.cost -= f.total();
        f
    }

    /// Open a literal or JSX frame; a function body pending outside it stays
    /// pending after it closes.
    fn push_new(&mut self, kind: FrameKind, cost: u32) -> bool {
        let saved = self.body.take();
        self.push(Frame::with_saved(Frame::new(kind, cost), saved))
    }

    fn kind(&self) -> FrameKind {
        self.frames.last().expect("root frame").kind
    }
}

/// Whether a text can be parsed within the budget (see the module docs).
pub(crate) fn check(text: &str, dialect: Dialect) -> Verdict {
    measure(text, dialect).0
}

/// The verdict and the largest stack the parser is estimated to need.
pub(crate) fn measure(text: &str, dialect: Dialect) -> (Verdict, u64) {
    let b = text.as_bytes();
    let mut states = vec![State::start()];
    let mut finished = false;
    let mut peak = 0;
    while let Some(i) = states
        .iter()
        .enumerate()
        .min_by_key(|&(i, s)| (s.pos, i))
        .map(|(i, _)| i)
    {
        let state = states.swap_remove(i);
        peak = peak.max(state.peak);
        match step(state, b, dialect) {
            Step::Done => finished = true,
            Step::Dead => {}
            Step::TooDeep => return (Verdict::TooDeep, peak),
            Step::Live(a, None) => states.push(a),
            Step::Live(a, Some(c)) => {
                states.push(a);
                states.push(c);
            }
        }
        merge(&mut states);
        if states.len() > MAX_STATES {
            return (Verdict::Reject, peak);
        }
    }
    if finished {
        (Verdict::Ok, peak)
    } else {
        (Verdict::Reject, peak)
    }
}

/// Unite readings that reached the same position in the same state with the
/// same frames open: whichever way the parser got there, the deeper reading
/// bounds both.
fn merge(states: &mut Vec<State>) {
    let mut i = 0;
    while i < states.len() {
        let mut j = i + 1;
        while j < states.len() {
            let same = {
                let (a, b) = (&states[i], &states[j]);
                a.pos == b.pos
                    && a.class == b.class
                    && a.arrow == b.arrow
                    && a.paren_end == b.paren_end
                    && a.body == b.body
                    && a.cond == b.cond
                    && a.body_pending == b.body_pending
                    && a.awaiting == b.awaiting
                    && a.bare == b.bare
                    && a.dot == b.dot
                    && a.frames.len() == b.frames.len()
                    && a.frames
                        .iter()
                        .zip(&b.frames)
                        .all(|(x, y)| x.shape() == y.shape())
            };
            if !same {
                j += 1;
                continue;
            }
            let (head, tail) = states.split_at_mut(j);
            let b = tail[0].clone();
            let a = &mut head[i];
            a.word |= b.word;
            a.peak = a.peak.max(b.peak);
            let mut cost = 0;
            for (x, y) in a.frames.iter_mut().zip(&b.frames) {
                x.chain = x.chain.max(y.chain);
                x.stmts = x.stmts.max(y.stmts);
                cost += x.total();
            }
            a.cost = cost;
            states.remove(j);
        }
        i += 1;
    }
}

/// Continue after a token: the parser now expects `class`.
fn plain(mut st: State, class: Class) -> State {
    st.class = class;
    st.paren_end = false;
    st.arrow = false;
    st.word = false;
    st.bare = false;
    st.dot = false;
    st.body = None;
    st.cond = None;
    st
}

fn go(st: State, class: Class) -> Step {
    Step::Live(plain(st, class), None)
}

/// `.` or `?.` was read: the word that follows is a property name.
fn after_dot(st: State) -> Step {
    let mut s = plain(st, Class::Operand);
    s.dot = true;
    Step::Live(s, None)
}

/// The previous token was an identifier at statement start.
fn word(st: State) -> State {
    let mut st = plain(st, Class::ExprEnd);
    st.word = true;
    st
}

/// The innermost JSX frame now holds the children of the element.
fn children(mut st: State) -> Step {
    if !st.grow(F_JSX_CHILDREN) {
        return Step::TooDeep;
    }
    st.top().phase = Phase::Children;
    go(st, Class::Jsx)
}

/// Pop `st`'s innermost frame and continue as `class`, or as JSX children
/// when the frame sat inside a parent element's children.
fn after_pop(mut st: State, class: Class) -> Step {
    let f = st.pop();
    let class = st.resume(class);
    let mut s = plain(st, class);
    s.body = f.saved;
    Step::Live(s, None)
}

/// Lex one token like `oxc_parser` would and update the reading.
fn step(mut st: State, b: &[u8], d: Dialect) -> Step {
    let raw =
        st.class == Class::Jsx && st.frames.last().expect("root frame").phase == Phase::Children;
    let (i, nl) = if raw {
        if st.pos >= b.len() {
            return Step::Dead;
        }
        (st.pos, false)
    } else {
        let Some(j) = skip_space(b, st.pos) else {
            return Step::Dead;
        };
        let nl = line_break_in(b, st.pos, j);
        if j >= b.len() {
            return if st.frames.len() == 1 {
                Step::Done
            } else {
                Step::Dead
            };
        }
        (j, nl)
    };
    st.pos = i;
    let c = b[i];
    if st.bare && nl {
        // `return` and `yield` end their statement at a line break.
        st.bare = false;
        st.class = Class::Stmt;
        st.awaiting = true;
    }
    // `else` continues the `if`, so the brace-less statements stay open.
    if st.awaiting && !at_word(b, i, b"else") {
        st.close_stmts();
        st.awaiting = false;
    }
    if st.body_pending {
        if c != b'{' && !st.open_stmt() {
            return Step::TooDeep;
        }
        st.body_pending = false;
    }
    if st.class == Class::Jsx {
        return jsx_step(st, b, d);
    }
    match c {
        b'/' => {
            let literal = matches!(st.class, Class::Stmt | Class::Operand);
            let ambiguous = !literal && nl;
            if literal || ambiguous {
                match regex_end(b, i) {
                    Some(end) if literal => {
                        st.pos = end;
                        return go(st, Class::ExprEnd);
                    }
                    Some(end) => {
                        // A regular expression starting a statement, or a division.
                        let mut regex = plain(st.clone(), Class::ExprEnd);
                        regex.pos = end;
                        let assign = b.get(i + 1) == Some(&b'=');
                        st.pos = i + 1 + usize::from(assign);
                        if assign && !st.token(T_ASSIGN) {
                            return Step::TooDeep;
                        }
                        return Step::Live(plain(st, Class::Operand), Some(regex));
                    }
                    None if literal => return Step::Dead,
                    None => {}
                }
            }
            let assign = b.get(i + 1) == Some(&b'=');
            st.pos = i + 1 + usize::from(assign);
            if assign && !st.token(T_ASSIGN) {
                return Step::TooDeep;
            }
            go(st, Class::Operand)
        }
        b'\'' | b'"' => {
            let Some(end) = string_end(b, i) else {
                return Step::Dead;
            };
            st.pos = end;
            go(st, Class::ExprEnd)
        }
        b'`' => match quasi(b, i) {
            Quasi::Unterminated => Step::Dead,
            Quasi::End(end) => {
                st.pos = end;
                go(st, Class::ExprEnd)
            }
            Quasi::Subst(end) => {
                st.pos = end;
                let f =
                    Frame::with_saved(Frame::new(FrameKind::Template, F_TEMPLATE), st.body.take());
                if !st.push(f) {
                    return Step::TooDeep;
                }
                go(st, Class::Operand)
            }
        },
        b'(' => {
            st.pos = i + 1;
            let f = Frame::paren(st.cond.take(), st.body.take());
            if !st.push(f) {
                return Step::TooDeep;
            }
            go(st, Class::Operand)
        }
        b'[' => {
            st.pos = i + 1;
            let f = Frame::with_saved(Frame::new(FrameKind::Bracket, F_BRACKET), st.body.take());
            if !st.push(f) {
                return Step::TooDeep;
            }
            go(st, Class::Operand)
        }
        b')' | b']' => {
            let want = if c == b')' {
                FrameKind::Paren
            } else {
                FrameKind::Bracket
            };
            if st.kind() != want {
                return Step::Dead;
            }
            st.pos = i + 1;
            let f = st.pop();
            let class = st.resume(Class::ExprEnd);
            let mut s = plain(st, class);
            s.body = f.saved;
            if c == b')' {
                match f.cond {
                    // The body of `if (...) x;` follows.
                    Some(Cond::Body) => {
                        s.class = Class::Stmt;
                        s.body_pending = true;
                    }
                    // The block of `switch (...) {` follows.
                    Some(Cond::Block) => s.class = Class::Stmt,
                    None => s.paren_end = true,
                }
            }
            Step::Live(s, None)
        }
        b'{' => {
            st.pos = i + 1;
            let frame = if let Some(close) = st.body.take() {
                Frame::block(close, F_BLOCK + F_FUNCTION, None)
            } else {
                match st.class {
                    Class::Stmt => Frame::block(Close::Stmt, F_BLOCK, None),
                    // The body of an arrow function: `=> {`.
                    Class::ExprEnd | Class::Operand if st.arrow => {
                        Frame::block(Close::ExprEnd, F_BLOCK + F_FUNCTION, None)
                    }
                    Class::ExprEnd => {
                        // A class body (`class A {`) right after an expression;
                        // after a line break a block statement starts instead.
                        let function = st.paren_end || !nl;
                        Frame::block(
                            Close::Fork,
                            F_BLOCK + if function { F_FUNCTION } else { 0 },
                            None,
                        )
                    }
                    _ => Frame::with_saved(Frame::new(FrameKind::Object, F_OBJECT), None),
                }
            };
            let object = frame.kind == FrameKind::Object;
            if !st.push(frame) {
                return Step::TooDeep;
            }
            go(st, if object { Class::Operand } else { Class::Stmt })
        }
        b'}' => {
            let kind = st.kind();
            if kind == FrameKind::Object {
                st.pos = i + 1;
                return after_pop(st, Class::ExprEnd);
            }
            if kind == FrameKind::JsxExpr {
                st.pos = i + 1;
                return after_pop(st, Class::Jsx);
            }
            if kind == FrameKind::Block {
                st.pos = i + 1;
                let close = st.frames.last().expect("non-root frame").close;
                let expr = after_pop(st.clone(), Class::ExprEnd).into_state();
                let mut stmt = after_pop(st, Class::Stmt).into_state();
                stmt.awaiting = true;
                return match close {
                    Close::Stmt => Step::Live(stmt, None),
                    Close::ExprEnd => Step::Live(expr, None),
                    Close::Fork => Step::Live(stmt, Some(expr)),
                };
            }
            if kind == FrameKind::Template {
                // The rest of the literal follows the `}`.
                return match quasi(b, i) {
                    Quasi::Unterminated => Step::Dead,
                    Quasi::End(end) => {
                        st.pos = end;
                        after_pop(st, Class::ExprEnd)
                    }
                    Quasi::Subst(end) => {
                        st.pos = end;
                        st.reset_chain();
                        go(st, Class::Operand)
                    }
                };
            }
            Step::Dead
        }
        b'<' => {
            st.pos = i + 1;
            if d.jsx && matches!(st.class, Class::Stmt | Class::Operand) {
                // TypeScript with JSX: `<T,>(a) => b` opens type parameters
                // instead of an element.
                let generic = if d.ts {
                    match type_args_end(b, i).and_then(|end| skip_space(b, end)) {
                        Some(j) if b.get(j) == Some(&b'(') => {
                            let mut g = st.clone();
                            if !g.token(T_GENERIC) {
                                return Step::TooDeep;
                            }
                            Some(plain(g, Class::Operand))
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                let f = Frame::with_saved(Frame::new(FrameKind::Jsx, F_JSX), st.body.take());
                if !st.push(f) {
                    return Step::TooDeep;
                }
                return Step::Live(plain(st, Class::Jsx), generic);
            }
            if !d.jsx && matches!(st.class, Class::Stmt | Class::Operand) {
                // A type assertion `<T>expr`.
                if !st.token(T_GENERIC) {
                    return Step::TooDeep;
                }
                return go(st, Class::Operand);
            }
            // `<`, `<=`, `<<`, `<<=`: compare, shift or assign; in TypeScript
            // each `<` may open type arguments.
            let mut j = i + 1;
            while b.get(j) == Some(&b'<') {
                j += 1;
            }
            let assign = b.get(j) == Some(&b'=');
            st.pos = j + usize::from(assign);
            if d.ts && !st.token(T_GENERIC * (j - i) as u32) {
                return Step::TooDeep;
            }
            if assign && !st.token(T_ASSIGN) {
                return Step::TooDeep;
            }
            // In JavaScript `<<` is the shift operator and opens nothing.
            if j - i > 1 && !d.ts {
                return go(st, Class::ExprEnd);
            }
            if d.jsx && nl {
                // A JSX element starting the next statement.
                let mut element = st.clone();
                element.pos = i;
                element.class = Class::Stmt;
                return Step::Live(plain(st, Class::Operand), Some(element));
            }
            go(st, Class::Operand)
        }
        b'>' => {
            let mut j = i + 1;
            while b.get(j) == Some(&b'>') {
                j += 1;
            }
            let assign = b.get(j) == Some(&b'=');
            st.pos = j + usize::from(assign);
            if assign && !st.token(T_ASSIGN) {
                return Step::TooDeep;
            }
            go(st, Class::Operand)
        }
        b'=' => {
            if b.get(i + 1) == Some(&b'>') {
                st.pos = i + 2;
                if !st.token(T_ARROW) {
                    return Step::TooDeep;
                }
                let mut s = plain(st, Class::Operand);
                s.arrow = true;
                return Step::Live(s, None);
            }
            let cmp = usize::from(b.get(i + 1) == Some(&b'='));
            let len = 1 + cmp + usize::from(cmp == 1 && b.get(i + 2) == Some(&b'='));
            st.pos = i + len;
            if cmp == 0 && !st.token(T_ASSIGN) {
                return Step::TooDeep;
            }
            go(st, Class::Operand)
        }
        b'?' => {
            let (len, cost) = match b.get(i + 1) {
                Some(b'?') => (
                    2 + usize::from(b.get(i + 2) == Some(&b'=')),
                    if b.get(i + 2) == Some(&b'=') {
                        T_ASSIGN
                    } else {
                        0
                    },
                ),
                Some(b'.') if !b.get(i + 2).is_some_and(|c| c.is_ascii_digit()) => (2, 0),
                _ => (1, T_ASSIGN),
            };
            st.pos = i + len;
            if cost > 0 && !st.token(cost) {
                return Step::TooDeep;
            }
            if len == 2 {
                after_dot(st)
            } else {
                go(st, Class::Operand)
            }
        }
        b':' => {
            st.pos = i + 1;
            if st.word {
                // `label:` recurses into the labelled statement.
                if !st.open_stmt() {
                    return Step::TooDeep;
                }
                let mut s = plain(st, Class::Stmt);
                s.body_pending = true;
                return Step::Live(s, None);
            }
            go(st, Class::Operand)
        }
        b',' => {
            st.pos = i + 1;
            st.reset_chain();
            go(st, Class::Operand)
        }
        b';' => {
            st.pos = i + 1;
            st.reset_chain();
            let mut s = plain(st, Class::Stmt);
            s.awaiting = true;
            Step::Live(s, None)
        }
        b'.' => {
            if b.get(i + 1).is_some_and(|c| c.is_ascii_digit()) {
                st.pos = number_end(b, i);
                return go(st, Class::ExprEnd);
            }
            let spread = b.get(i + 1) == Some(&b'.');
            st.pos = i + if spread { 3 } else { 1 };
            if spread {
                go(st, Class::Operand)
            } else {
                after_dot(st)
            }
        }
        b'!' => {
            if b.get(i + 1) == Some(&b'=') {
                st.pos = i + 2 + usize::from(b.get(i + 2) == Some(&b'='));
                return go(st, Class::Operand);
            }
            st.pos = i + 1;
            match st.class {
                // TypeScript non-null assertion: no recursion.
                Class::ExprEnd => go(st, Class::ExprEnd),
                _ => unary(st, T_UNARY),
            }
        }
        b'~' => {
            st.pos = i + 1;
            unary(st, T_UNARY)
        }
        b'+' | b'-' => {
            let double = b.get(i + 1) == Some(&c);
            st.pos = i + 1 + usize::from(double);
            if st.class == Class::ExprEnd {
                return go(
                    st,
                    if double {
                        Class::ExprEnd
                    } else {
                        Class::Operand
                    },
                );
            }
            unary(st, T_UNARY)
        }
        b'*' => {
            let power = b.get(i + 1) == Some(&b'*');
            let after = i + 1 + usize::from(power);
            let assign = b.get(after) == Some(&b'=');
            st.pos = after + usize::from(assign);
            let cost = if assign {
                T_ASSIGN
            } else if power {
                T_UNARY
            } else {
                0
            };
            if cost > 0 && !st.token(cost) {
                return Step::TooDeep;
            }
            go(st, Class::Operand)
        }
        b'%' | b'&' | b'|' | b'^' => {
            let double = matches!(c, b'&' | b'|') && b.get(i + 1) == Some(&c);
            let assign = b.get(i + 1 + usize::from(double)) == Some(&b'=');
            st.pos = i + 1 + usize::from(double) + usize::from(assign);
            if assign && !st.token(T_ASSIGN) {
                return Step::TooDeep;
            }
            go(st, Class::Operand)
        }
        b'0'..=b'9' => {
            st.pos = number_end(b, i);
            go(st, Class::ExprEnd)
        }
        b'#' => {
            let bom = usize::from(text_starts_with_bom(b)) * 3;
            if i == bom && b.get(i + 1) == Some(&b'!') {
                // A hashbang: a comment to the end of the line.
                st.pos = line_comment_end(b, i);
                return Step::Live(st, None);
            }
            let end = ident_end(b, i + 1);
            if end == i + 1 {
                return Step::Dead;
            }
            st.pos = end;
            go(st, Class::ExprEnd)
        }
        b'@' => {
            st.pos = i + 1;
            go(st, Class::Operand)
        }
        b'\\' => {
            // An identifier written with a Unicode escape.
            let Some(end) = escaped_ident_end(b, i) else {
                return Step::Dead;
            };
            st.pos = end;
            go(st, Class::ExprEnd)
        }
        _ if is_ident_start(c) => {
            let end = ident_end(b, i);
            let word = &b[i..end];
            st.pos = end;
            word_step(st, b, word, d, nl)
        }
        _ => Step::Dead,
    }
}

fn unary(mut st: State, cost: u32) -> Step {
    if !st.token(cost) {
        return Step::TooDeep;
    }
    go(st, Class::Operand)
}

impl Step {
    fn into_state(self) -> State {
        match self {
            Step::Live(s, _) => s,
            _ => unreachable!("a live reading"),
        }
    }
}

/// What a word means to the parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Word {
    Ident,
    /// `this`, `super`, `true`, `false`, `null`.
    Literal,
    /// `function`, `class`: the next `{` is the body.
    Fn,
    /// `new`.
    New,
    /// `typeof`, `void`, `delete`, `await`, `yield`.
    Unary,
    /// `if`, `while`, `for`, `with` / `switch`.
    Head(Cond),
    Else,
    Do,
    /// `catch`: a block follows, with an optional condition.
    Catch,
    /// `break`, `continue`, `debugger`, `try`, `finally`.
    Stmt,
    /// An expression follows, parsed iteratively: `in`, `return`, `var` ...
    Operand,
    /// Also a keyword: the parser may expect an operand or an operator.
    Ambiguous,
    /// TypeScript's `keyof`, `infer`, `readonly` ...: one level each.
    TsLight,
    /// TypeScript's `namespace`, `module`.
    Namespace,
}

fn word_kind(w: &[u8], d: Dialect) -> Word {
    match w {
        b"this" | b"super" | b"true" | b"false" | b"null" => Word::Literal,
        b"function" | b"class" => Word::Fn,
        b"new" => Word::New,
        b"typeof" | b"void" | b"delete" | b"await" | b"yield" => Word::Unary,
        b"if" | b"while" | b"for" | b"with" => Word::Head(Cond::Body),
        b"switch" => Word::Head(Cond::Block),
        b"else" => Word::Else,
        b"do" => Word::Do,
        b"catch" => Word::Catch,
        b"break" | b"continue" | b"debugger" | b"try" | b"finally" => Word::Stmt,
        b"of" | b"from" | b"as" | b"async" | b"get" | b"set" | b"static" | b"using" => {
            Word::Ambiguous
        }
        b"in" | b"instanceof" | b"return" | b"throw" | b"case" | b"default" | b"import"
        | b"export" | b"extends" | b"var" | b"let" | b"const" => Word::Operand,
        b"namespace" | b"module" if d.ts => Word::Namespace,
        b"keyof" | b"infer" | b"readonly" | b"unique" | b"out" | b"abstract" | b"asserts"
        | b"is" | b"declare" | b"global"
            if d.ts =>
        {
            Word::TsLight
        }
        b"satisfies" | b"type" | b"interface" | b"private" | b"protected" | b"public"
        | b"override" | b"accessor" | b"assert" | b"package" | b"implements" | b"enum"
            if d.ts =>
        {
            Word::Ambiguous
        }
        _ => Word::Ident,
    }
}

/// A word was read: classify it for the position the parser is in.
fn word_step(mut st: State, b: &[u8], w: &[u8], d: Dialect, nl: bool) -> Step {
    if st.dot {
        // `obj.class`, `a.new`: an identifier whatever the word is.
        st.dot = false;
        return go(st, Class::ExprEnd);
    }
    match word_kind(w, d) {
        Word::Literal => go(st, Class::ExprEnd),
        Word::Fn => {
            let close = match st.class {
                Class::Stmt => Close::Stmt,
                Class::Operand => Close::ExprEnd,
                _ => Close::Fork,
            };
            let mut s = plain(st, Class::Operand);
            s.body = Some(close);
            Step::Live(s, None)
        }
        Word::New => token(st, T_NEW),
        Word::Unary => {
            let mut step = token(st, T_UNARY);
            if w == b"yield" {
                if let Step::Live(a, _) = &mut step {
                    a.bare = true;
                }
            }
            step
        }
        Word::Head(cond) => {
            if st.class == Class::Operand {
                return go(st, Class::ExprEnd);
            }
            if !st.open_stmt() {
                return Step::TooDeep;
            }
            let mut s = plain(st, Class::Operand);
            s.cond = Some(cond);
            Step::Live(s, None)
        }
        Word::Else => {
            // A property name (`{ else: 1 }`), or only after a statement:
            // `if (a) x; else`, `if (a) x\nelse`.
            if st.class == Class::Operand {
                return go(st, Class::ExprEnd);
            }
            if st.class == Class::Stmt && !st.awaiting {
                return Step::Dead;
            }
            if !st.open_stmt() {
                return Step::TooDeep;
            }
            let mut s = plain(st, Class::Stmt);
            s.awaiting = false;
            s.body_pending = true;
            Step::Live(s, None)
        }
        Word::Do => {
            if st.class == Class::Operand {
                return go(st, Class::ExprEnd);
            }
            if !st.open_stmt() {
                return Step::TooDeep;
            }
            let mut s = plain(st, Class::Stmt);
            s.body_pending = true;
            Step::Live(s, None)
        }
        Word::Catch => {
            if st.class == Class::Operand {
                return go(st, Class::ExprEnd);
            }
            let mut s = plain(st, Class::Stmt);
            s.cond = Some(Cond::Block);
            Step::Live(s, None)
        }
        Word::Stmt if st.class == Class::Operand => go(st, Class::ExprEnd),
        // `break` and its kind end their statement at a line break.
        Word::Stmt => {
            let mut s = plain(st, Class::Stmt);
            s.bare = true;
            Step::Live(s, None)
        }
        Word::Namespace => token(st, T_NAMESPACE),
        Word::TsLight => token(st, T_TS),
        Word::Operand => {
            if w == b"return" {
                let mut s = plain(st, Class::Operand);
                s.bare = true;
                return Step::Live(s, None);
            }
            go(st, Class::Operand)
        }
        Word::Ident => match st.class {
            Class::Stmt => Step::Live(word(st), None),
            // After a complete expression a line break ends the statement.
            Class::ExprEnd if nl => {
                let mut st = st;
                st.reset_chain();
                Step::Live(word(st), None)
            }
            _ => go(st, Class::ExprEnd),
        },
        Word::Ambiguous => {
            if w == b"async" && peek_word(b, st.pos) == Some(b"function") {
                // `async function`: the declaration or expression follows.
                let class = st.class;
                return go(st, class);
            }
            match st.class {
                Class::Stmt => {
                    // A label (`async: x;`) or a keyword.
                    if peek_byte(b, st.pos) == Some(b':') {
                        return Step::Live(word(st), None);
                    }
                    Step::Live(word(st.clone()), Some(plain(st, Class::Operand)))
                }
                Class::Operand => go(st, Class::ExprEnd),
                _ => {
                    let operand = plain(st.clone(), Class::Operand);
                    let expr = if nl {
                        let mut e = st;
                        e.reset_chain();
                        word(e)
                    } else {
                        plain(st, Class::ExprEnd)
                    };
                    Step::Live(expr, Some(operand))
                }
            }
        }
    }
}

fn token(mut st: State, cost: u32) -> Step {
    if !st.token(cost) {
        return Step::TooDeep;
    }
    go(st, Class::Operand)
}

/// Lex inside a JSX element: the innermost frame is `FrameKind::Jsx` or, for
/// `FrameKind::JsxExpr`, regular tokens apply again.
fn jsx_step(mut st: State, b: &[u8], d: Dialect) -> Step {
    let i = st.pos;
    let phase = st.frames.last().expect("root frame").phase;
    match phase {
        Phase::Children => match b[i] {
            b'<' => {
                st.pos = i + 1;
                let Some(j) = skip_space(b, st.pos) else {
                    return Step::Dead;
                };
                match b.get(j) {
                    Some(b'>') => {
                        // A nested fragment `<>`.
                        st.pos = j + 1;
                        if !st.push_new(FrameKind::Jsx, F_JSX) {
                            return Step::TooDeep;
                        }
                        children(st)
                    }
                    Some(b'/') => {
                        // The closing tag.
                        let Some(k) = skip_space(b, j + 1) else {
                            return Step::Dead;
                        };
                        st.pos = k;
                        if b.get(k) != Some(&b'>') {
                            let Some(end) = jsx_name_end(b, k) else {
                                return Step::Dead;
                            };
                            st.pos = end;
                        }
                        let Some(k) = skip_space(b, st.pos) else {
                            return Step::Dead;
                        };
                        if b.get(k) != Some(&b'>') {
                            return Step::Dead;
                        }
                        st.pos = k + 1;
                        after_pop(st, Class::ExprEnd)
                    }
                    Some(&c) if is_ident_start(c) => {
                        // A nested element.
                        st.pos = j;
                        if !st.push_new(FrameKind::Jsx, F_JSX) {
                            return Step::TooDeep;
                        }
                        go(st, Class::Jsx)
                    }
                    _ => Step::Dead,
                }
            }
            b'{' => {
                st.pos = i + 1;
                if !st.push_new(FrameKind::JsxExpr, F_JSX_EXPR) {
                    return Step::TooDeep;
                }
                go(st, Class::Operand)
            }
            // A stray `}` or `>` in children: the parser gives up.
            b'}' | b'>' => Step::Dead,
            _ => {
                let end = jsx_text_end(b, i);
                if end == b.len() {
                    return Step::Dead;
                }
                st.pos = end;
                go(st, Class::Jsx)
            }
        },
        Phase::Name => match b[i] {
            // A fragment `<>`.
            b'>' => {
                st.pos = i + 1;
                children(st)
            }
            c if is_ident_start(c) => {
                let Some(end) = jsx_name_end(b, i) else {
                    return Step::Dead;
                };
                st.pos = end;
                st.top().phase = Phase::Attrs;
                go(st, Class::Jsx)
            }
            _ => Step::Dead,
        },
        Phase::Attrs => match b[i] {
            b'>' => {
                st.pos = i + 1;
                children(st)
            }
            b'/' if b.get(i + 1) == Some(&b'>') => {
                st.pos = i + 2;
                after_pop(st, Class::ExprEnd)
            }
            b'{' => {
                st.pos = i + 1;
                if !st.push_new(FrameKind::JsxExpr, F_JSX_EXPR) {
                    return Step::TooDeep;
                }
                go(st, Class::Operand)
            }
            b'<' if d.ts => {
                // Type arguments after the element name (`<Foo<Bar> />`).
                let Some(end) = type_args_end(b, i) else {
                    return Step::Dead;
                };
                if !st.token(T_GENERIC) {
                    return Step::TooDeep;
                }
                st.pos = end;
                go(st, Class::Jsx)
            }
            c if is_ident_start(c) => {
                st.pos = jsx_ident_end(b, i);
                let Some(j) = skip_space(b, st.pos) else {
                    return Step::Dead;
                };
                let j = if b.get(j) == Some(&b':') {
                    if !is_ident_start(b[j + 1]) {
                        return Step::Dead;
                    }
                    let end = jsx_ident_end(b, j + 1);
                    let Some(j) = skip_space(b, end) else {
                        return Step::Dead;
                    };
                    j
                } else {
                    j
                };
                if b.get(j) == Some(&b'=') {
                    // The value: a raw string, an expression or an element.
                    let Some(k) = skip_space(b, j + 1) else {
                        return Step::Dead;
                    };
                    match b.get(k) {
                        Some(b'"' | b'\'') => {
                            let Some(end) = jsx_string_end(b, k) else {
                                return Step::Dead;
                            };
                            st.pos = end;
                            go(st, Class::Jsx)
                        }
                        Some(b'{') => {
                            st.pos = k + 1;
                            if !st.push_new(FrameKind::JsxExpr, F_JSX_EXPR) {
                                return Step::TooDeep;
                            }
                            go(st, Class::Operand)
                        }
                        Some(b'<') => {
                            st.pos = k + 1;
                            if !st.push_new(FrameKind::Jsx, F_JSX) {
                                return Step::TooDeep;
                            }
                            go(st, Class::Jsx)
                        }
                        _ => Step::Dead,
                    }
                } else {
                    st.pos = j;
                    go(st, Class::Jsx)
                }
            }
            _ => Step::Dead,
        },
    }
}

fn at_line_terminator(b: &[u8], i: usize) -> bool {
    matches!(b.get(i), Some(b'\n' | b'\r'))
        || (b.get(i) == Some(&0xe2)
            && matches!(
                (b.get(i + 1), b.get(i + 2)),
                (Some(0x80), Some(0xa8 | 0xa9))
            ))
}

/// Whether the skipped bytes `b[from..to]` hold a line terminator.
fn line_break_in(b: &[u8], from: usize, to: usize) -> bool {
    b[from..to].iter().any(|&c| c == b'\n' || c == b'\r')
        || b[from..to]
            .windows(3)
            .any(|w| w == [0xe2, 0x80, 0xa8] || w == [0xe2, 0x80, 0xa9])
}

/// Whitespace at `i` and whether it is a line terminator.
fn whitespace(b: &[u8], i: usize) -> Option<(usize, bool)> {
    let line = at_line_terminator(b, i);
    match b.get(i) {
        Some(b'\n' | b'\r') => Some((1, true)),
        Some(b' ' | b'\t' | 0x0b | 0x0c) => Some((1, line)),
        Some(0x00..=0x08 | 0x0e..=0x1f | 0x7f) => Some((1, line)),
        // U+00A0, U+1680, U+2000-U+200A, U+202F, U+205F, U+3000 and U+FEFF
        // are whitespace to the lexer.
        Some(0xc2) if b.get(i + 1) == Some(&0xa0) => Some((2, line)),
        Some(0xe1) if b.get(i + 1) == Some(&0x9a) && b.get(i + 2) == Some(&0x80) => Some((3, line)),
        Some(0xe2)
            if matches!(b.get(i + 1), Some(0x80))
                && matches!(b.get(i + 2), Some(0x80..=0x8a | 0xaf)) =>
        {
            Some((3, line))
        }
        Some(0xe2) if b.get(i + 1) == Some(&0x81) && b.get(i + 2) == Some(&0x9f) => Some((3, line)),
        Some(0xe3) if b.get(i + 1) == Some(&0x80) && b.get(i + 2) == Some(&0x80) => Some((3, line)),
        Some(0xef) if b.get(i + 1) == Some(&0xbb) && b.get(i + 2) == Some(&0xbf) => Some((3, line)),
        _ => None,
    }
}

/// Whether `w` starts at `i` as a whole word.
fn at_word(b: &[u8], i: usize, w: &[u8]) -> bool {
    b[i..].starts_with(w) && !b.get(i + w.len()).is_some_and(|&c| is_ident_part(c))
}

/// The next byte after whitespace and comments.
fn peek_byte(b: &[u8], i: usize) -> Option<u8> {
    skip_space(b, i).and_then(|j| b.get(j).copied())
}

/// The next word after whitespace and comments.
fn peek_word(b: &[u8], i: usize) -> Option<&[u8]> {
    let j = skip_space(b, i)?;
    let end = ident_end(b, j);
    (end > j).then(|| &b[j..end])
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$' || c >= 0x80
}

fn is_ident_part(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80
}

fn ident_end(b: &[u8], i: usize) -> usize {
    let mut j = i;
    while j < b.len() && is_ident_part(b[j]) {
        j += 1;
    }
    j
}

/// `\u0041bc` or `\u{41}bc`: an identifier starting with an escape. Keywords
/// cannot be escaped, so it is a plain identifier.
fn escaped_ident_end(b: &[u8], i: usize) -> Option<usize> {
    let hex = |c: u8| c.is_ascii_hexdigit();
    let mut j = i + 2;
    match b.get(i + 1) {
        Some(b'u') if b.get(j) == Some(&b'{') => {
            j += 1;
            while b.get(j).is_some_and(|&c| c != b'}') {
                j += 1;
            }
            if b.get(j) != Some(&b'}') || j == i + 3 {
                return None;
            }
            Some(ident_end(b, j + 1))
        }
        Some(b'u') if (j..j + 4).all(|k| b.get(k).is_some_and(|&c| hex(c))) => {
            Some(ident_end(b, j + 4))
        }
        _ => None,
    }
}

fn text_starts_with_bom(b: &[u8]) -> bool {
    b.starts_with(&[0xef, 0xbb, 0xbf])
}

/// End of a `//` comment (the newline itself is left to the whitespace skip).
fn line_comment_end(b: &[u8], i: usize) -> usize {
    let mut j = i;
    while j < b.len() && !matches!(b[j], b'\n' | b'\r') {
        j += 1;
    }
    j
}

/// End of a `/* */` comment, `None` when unterminated.
fn block_comment_end(b: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 2;
    while j + 1 < b.len() {
        if b[j] == b'*' && b[j + 1] == b'/' {
            return Some(j + 2);
        }
        j += 1;
    }
    None
}

/// End of a string literal starting at the quote, `None` when unterminated.
fn string_end(b: &[u8], i: usize) -> Option<usize> {
    let quote = b[i];
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => {
                // `\<newline>` continues the string on the next line.
                j += if b.get(j + 1) == Some(&b'\r') && b.get(j + 2) == Some(&b'\n') {
                    3
                } else {
                    2
                }
            }
            c if c == quote => return Some(j + 1),
            b'\n' | b'\r' => return None,
            _ => j += 1,
        }
    }
    None
}

/// End of a regular expression (after its flags) starting at `/`, `None`
/// when unterminated.
fn regex_end(b: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    let mut class = false;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'/' if !class => {
                j += 1;
                while j < b.len() && is_ident_part(b[j]) {
                    j += 1;
                }
                return Some(j);
            }
            b'[' => {
                class = true;
                j += 1;
            }
            b']' => {
                class = false;
                j += 1;
            }
            b'\n' | b'\r' => return None,
            0xe2 if matches!(
                (b.get(j + 1), b.get(j + 2)),
                (Some(0x80), Some(0xa8 | 0xa9))
            ) =>
            {
                return None
            }
            _ => j += 1,
        }
    }
    None
}

enum Quasi {
    /// The template ended: the index after the closing backtick.
    End(usize),
    /// `${`: the index after it.
    Subst(usize),
    Unterminated,
}

fn quasi(b: &[u8], i: usize) -> Quasi {
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'`' => return Quasi::End(j + 1),
            b'$' if b.get(j + 1) == Some(&b'{') => return Quasi::Subst(j + 2),
            _ => j += 1,
        }
    }
    Quasi::Unterminated
}

/// End of a JSX string (attribute value): up to the next same quote, with
/// no escapes; `None` when unterminated.
fn jsx_string_end(b: &[u8], i: usize) -> Option<usize> {
    b[i + 1..]
        .iter()
        .position(|&c| c == b[i])
        .map(|n| i + 2 + n)
}

/// Index of the first byte that ends JSX text, `b.len()` at the end.
fn jsx_text_end(b: &[u8], i: usize) -> usize {
    b[i..]
        .iter()
        .position(|&c| matches!(c, b'{' | b'}' | b'>' | b'<'))
        .map_or(b.len(), |n| i + n)
}

/// A JSX identifier: identifier characters plus `-`.
fn jsx_ident_end(b: &[u8], i: usize) -> usize {
    let mut j = i;
    while j < b.len() && (is_ident_part(b[j]) || b[j] == b'-') {
        j += 1;
    }
    j
}

/// A JSX element name (`a`, `a:b-c`, `a.b.c`) starting at `i`.
fn jsx_name_end(b: &[u8], i: usize) -> Option<usize> {
    if !is_ident_start(b[i]) {
        return None;
    }
    let mut j = jsx_ident_end(b, i);
    loop {
        let k = skip_space(b, j)?;
        match b.get(k) {
            Some(b':') => {
                let end = jsx_ident_end(b, k + 1);
                return if end == k + 1 { Some(j) } else { Some(end) };
            }
            Some(b'.') => {
                let end = jsx_ident_end(b, k + 1);
                if end == k + 1 {
                    return Some(j);
                }
                j = end;
            }
            _ => return Some(j),
        }
    }
}

/// The `>` closing the type arguments that start at `<`; `None` when
/// unbalanced.
fn type_args_end(b: &[u8], i: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut j = i;
    while j < b.len() {
        match b[j] {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(j + 1);
                }
            }
            b'\'' | b'"' => j = string_end(b, j)?,
            b'`' => match quasi(b, j) {
                Quasi::End(end) => j = end - 1,
                Quasi::Subst(_) => return None,
                Quasi::Unterminated => return None,
            },
            _ => {}
        }
        j += 1;
    }
    None
}

/// Skip whitespace and comments in regular lexer context.
fn skip_space(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        if let Some((n, _)) = whitespace(b, i) {
            i += n;
        } else if b.get(i) == Some(&b'/') && b.get(i + 1) == Some(&b'/') {
            i = line_comment_end(b, i);
        } else if b.get(i) == Some(&b'/') && b.get(i + 1) == Some(&b'*') {
            i = block_comment_end(b, i)?;
        } else {
            return Some(i);
        }
    }
}

/// Digits, letters, `_` and `.` of a numeric literal.
fn number_end(b: &[u8], i: usize) -> usize {
    let mut j = i;
    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'.') {
        j += 1;
    }
    j
}

#[cfg(test)]
mod tests {
    use super::*;

    const JS: Dialect = Dialect {
        ts: false,
        jsx: true,
    };
    const TS: Dialect = Dialect {
        ts: true,
        jsx: false,
    };
    const TSX: Dialect = Dialect {
        ts: true,
        jsx: true,
    };

    /// Parses, and the largest stack the guard estimates for it.
    fn peak(text: &str) -> u64 {
        peak_in(text, JS)
    }

    fn peak_in(text: &str, d: Dialect) -> u64 {
        let (verdict, peak) = measure(text, d);
        assert_eq!(verdict, Verdict::Ok, "{text:?}");
        peak
    }

    fn rejects(text: &str) {
        rejected_in(text, JS);
    }

    fn rejected_in(text: &str, d: Dialect) {
        assert_eq!(check(text, d), Verdict::Reject, "{text:?}");
    }

    fn parses(text: &str) {
        assert_eq!(check(text, JS), Verdict::Ok, "{text:?}");
    }

    fn parses_in(text: &str, d: Dialect) {
        assert_eq!(check(text, d), Verdict::Ok, "{text:?}");
    }

    #[test]
    fn statement_ends_at_a_line_break() {
        // `return` and `break` without a value end their statement, so an
        // `else` may follow.
        assert_eq!(peak("if (a) return\nelse throw b"), 512 + 1792);
        assert_eq!(peak("if (a) break\nelse continue"), 512 + 1792);
        parses("if (a)\n  break\n  else continue");
        parses("function f() {\n  return\n}");
        parses("function* g() {\n  yield\n}");
        parses("label: for (;;) {\n  break label\n}\nfoo: x;");
        // A value on the same line belongs to the `return`.
        assert_eq!(peak("if (a) return b; else c"), 512 + 1792);
    }

    #[test]
    fn property_names() {
        // Reserved words as property names, in an object literal and after `.`.
        parses(
            "({ if: 1, else: 2, do: 3, catch: 4, break: 5, try: 6, for: 7, while: 8, \
             switch: 9, class: 10, new: 11, return: 12 });",
        );
        parses("f({ else: 1 }, { do: 2 });");
        parses("x.if(a); x.else; a.class < 6; obj.new; p?.default; o.let = 1;");
        parses("const { else: otherwise, if: when } = table;");
        assert_eq!(peak("a.class << 6"), 0);
        assert_eq!(peak("obj.class < 6"), 0);
    }

    #[test]
    fn shift_and_line_continuation() {
        assert_eq!(peak("a << 3"), 0);
        assert_eq!(peak("x = a << 3"), 512);
        // TypeScript may nest type arguments: `<` keeps its cost there.
        assert_eq!(peak_in("a << 3", TS), 2 * 1792);
        // A string continued on the next line with a backslash.
        assert_eq!(peak("var s = 'a\\\r\nb' + 'c\\\nd';"), 512);
        rejects("var s = 'a\nb';");
    }

    #[test]
    fn tsx_type_parameters() {
        // `<T,>(a) => b` and an element start alike.
        // A `,` between the parameters ends the chain of tokens.
        assert_eq!(
            peak_in("const f = <\n  T extends object,\n>(x: T) => x", TSX),
            512 + 1792
        );
        assert_eq!(peak_in("const f = <T, U>(x: T) => x", TSX), 512 + 1792);
        // The parameters are read while the type parameters' cost is charged.
        assert_eq!(peak_in("const f = <T>(x: T) => x", TSX), 512 + 1792 + 1792);
        // An element whose children start with a parenthesis: the reading as
        // type parameters stays until the `</T>`.
        assert_eq!(peak_in("const x = <T>(a)</T>", TSX), 512 + 1792 + 1792);
        parses_in("<T>(a)</T>;", TSX);
        // Without JSX `<` is a type assertion.
        assert_eq!(peak_in("const x = <T>a", TS), 512 + 1792);
    }

    #[test]
    fn frames_and_chain_tokens() {
        assert_eq!(peak("f(a, b)"), 1792);
        assert_eq!(peak("(((1)))"), 3 * 1792);
        assert_eq!(peak("[{a: [1]}]"), 1792 + 2304 + 1792);
        assert_eq!(peak("var a = 1;"), 512);
        assert_eq!(peak("a = b = c = 1;"), 3 * 512);
        // `,` closes the expressions before it.
        assert_eq!(peak("a = b, c = d;"), 512);
        assert_eq!(peak("a ? b : c ? d : e"), 2 * 512);
        assert_eq!(peak("a => b => c"), 2 * 896);
        assert_eq!(peak("`${a + `${b}`}`"), 2 * 2048);
        assert_eq!(peak("x = function () { a = 1 }"), 512 + 1024 + 1792 + 512);
        assert_eq!(peak("var x = () => { a }"), 512 + 896 + 1024 + 1792);
        assert_eq!(peak("new new a"), 2 * 768);
        assert_eq!(peak("!!a"), 2 * 384);
    }

    #[test]
    fn statements_without_braces() {
        // The condition's parentheses outweigh the statement nesting.
        assert_eq!(peak("while (a) x; y;"), 512 + 1792);
        assert_eq!(peak("if (a) x; else y; z;"), 512 + 1792);
        assert_eq!(peak("if (a) x; else if (b) y;"), 5 * 512 + 1792);
        assert_eq!(peak("a: x;"), 2 * 512);
        assert_eq!(peak("a\nfoo: x;"), 2 * 512);
        assert_eq!(peak("if (a) x\nelse y"), 512 + 1792);
        assert_eq!(peak("if (a) { x } else { y }"), 512 + 1792);
        assert_eq!(peak("for (;;) { x }"), 512 + 1792);
        assert_eq!(peak("do x; while (a);"), 512 + 1792);
        // Nothing for `else` to continue.
        rejects("else x;");
    }

    #[test]
    fn skipped_text() {
        assert_eq!(peak("/* { [ ( */ var a = 1; // ]\n"), 512);
        assert_eq!(peak("var re = /a[/\\]]x/g;"), 512);
        assert_eq!(peak("var s = \"'[{(\";"), 512);
        assert_eq!(peak("var s = 'x\u{2028}y';"), 512);
        assert_eq!(peak("#!/usr/bin/env node\nvar x = 1;"), 512);
        assert_eq!(peak("var \\u0041 = 1;"), 512);
        assert_eq!(peak("var a = { '\\u0041': 1 };"), 512 + 2304);
    }

    #[test]
    fn jsx() {
        assert_eq!(peak("<a>x</a>"), 448 + 256);
        assert_eq!(peak("<a b='({[</>'>x</a>"), 448 + 256);
        assert_eq!(peak("<a>{f(1)}</a>"), 448 + 256 + 640 + 1792);
        assert_eq!(peak("<a.b c:d=\"e\" {...p} />"), 448 + 640);
        assert_eq!(peak("<a b={<c/>} />"), 448 + 640 + 448);
        // A self-closing child has no children of its own.
        assert_eq!(peak("<><a/></>"), 448 + 256 + 448);
        assert_eq!(peak("<a><b>y</b></a>"), 2 * (448 + 256));
        assert_eq!(peak("<a>\n<b/></a>"), 448 + 256 + 448);
        // Type arguments after the element name.
        assert_eq!(
            peak_in("const x = <Foo<Bar> a=\"b\" />", TSX),
            512 + 448 + 1792
        );
        // `<b>` starts a statement or compares: both readings stay.
        assert_eq!(peak("<a>x</a>\n<b>y</b>"), 448 + 256);
        rejects("<a>x}>a>");
        rejects("<a x=>y</a>");
        rejects("<T>x");
    }

    #[test]
    fn typescript() {
        assert_eq!(peak_in("const x = <T>a", TS), 512 + 1792);
        assert_eq!(peak_in("const x = <A<B<T>>>a", TS), 512 + 3 * 1792);
        assert_eq!(peak_in("a < b", TS), 1792);
        assert_eq!(peak_in("a < b", JS), 0);
        assert_eq!(peak_in("f<A<B<x>>>(y)", TS), 4 * 1792);
        // A `{` right after an expression is a class or namespace body: the
        // cost of a block and a function.
        assert_eq!(
            peak_in("namespace A { export const x = 1 }", TS),
            768 + 1024 + 1792 + 512
        );
        assert_eq!(peak_in("type A = { a: { b: number } }", TS), 512 + 2 * 2304);
        assert_eq!(peak_in("type F = () => () => A", TS), 512 + 1792 + 896);
        assert_eq!(peak_in("type K = keyof keyof A", TS), 512 + 2 * 768);
        assert_eq!(peak_in("x as const", TS), 0);
        // `module` is a keyword in TypeScript only.
        assert_eq!(peak_in("module.exports = 1", TS), 768 + 512);
        assert_eq!(peak("module.exports = 1"), 512);
    }

    #[test]
    fn forks() {
        // A regular expression starting the `if` body, or a division.
        assert_eq!(peak("if (a) /re/.test(b)"), 2 * 512 + 1792);
        assert_eq!(peak("x = y\n/re/.test(b)"), 512 + 1792);
        assert_eq!(peak("x++\n/re/.test(y)"), 1792);
        assert_eq!(
            peak("x = function () { return 1 }\n/re/.test(y)"),
            512 + 1024 + 1792
        );
        // Division needs no regular expression: no fork.
        assert_eq!(peak("f(a)/2/3;"), 1792);
        assert_eq!(peak("({})/2"), 1792 + 2304);
        assert_eq!(
            peak("var of = 1, from = 2, async = 3, get = 4, as = 5;"),
            512
        );
        assert_eq!(peak("for (const x of y) z;"), 512 + 1792);
        assert_eq!(peak("import x from './y.js'"), 0);
        assert_eq!(peak("import { a as b } from './y.js'"), 2304);
        // A class body and a method body each cost a block and a function;
        // the method's parameters are not inside its body.
        assert_eq!(
            peak("class A { get x() { return 1 } static m() {} }"),
            2 * (1024 + 1792)
        );
        // Property names that are keywords.
        assert_eq!(
            peak("obj.if(x); obj.class(); obj.catch(e => e);"),
            1792 + 896
        );
        // The label, the `for` as its body and the `for`'s own body.
        assert_eq!(peak("label: for (;;) { break label }"), 3 * 512 + 1792);
        assert_eq!(peak("async function f(a = 1) { g() }"), 1024 + 1792 + 1792);
        assert_eq!(peak("async\nfunction f() {}"), 1024 + 1792);
        assert_eq!(peak("(a, b) => ({ of: 1 })"), 896 + 1792 + 2304);
        assert_eq!(peak("async: x;"), 2 * 512);
        assert_eq!(peak("try { a } catch { b } finally { c }"), 1024);
    }

    #[test]
    fn too_deep() {
        let parens = format!("{}1{}", "(".repeat(5000), ")".repeat(5000));
        assert_eq!(check(&parens, JS), Verdict::TooDeep);
        let ternaries = format!("{}1", "a?b:".repeat(17000));
        assert_eq!(check(&ternaries, JS), Verdict::TooDeep);
        let chain = format!("{}x;", "if(a)x;else ".repeat(17000));
        assert_eq!(check(&chain, JS), Verdict::TooDeep);
        let labels = format!("{}x;", "a:".repeat(17000));
        assert_eq!(check(&labels, JS), Verdict::TooDeep);
        let balanced = "(".repeat(4000) + "1" + &")".repeat(4000);
        assert_eq!(peak(&balanced), 4000 * 1792);
    }

    #[test]
    fn rejected() {
        rejects("var a = 'unterminated");
        rejects("var a = /unclosed");
        rejects("var a = `unclosed");
        rejects("{}}");
        rejects("x = {");
        rejects("x = (]");
        rejects("var a = 1; /* open");
        rejects("var a = \\q;");
        // An empty program parses.
        assert_eq!(peak(""), 0);
        assert_eq!(peak("   \n\t"), 0);
    }

    /// `GUARD_TEXT`: trace the guard on one text; `GUARD_DIALECT` is `js`
    /// (default), `ts` or `tsx`.
    #[test]
    fn debug_text() {
        let Ok(text) = std::env::var("GUARD_TEXT") else {
            return;
        };
        let d = match std::env::var("GUARD_DIALECT").as_deref() {
            Ok("ts") => TS,
            Ok("tsx") => TSX,
            _ => JS,
        };
        eprintln!("final {:?}", measure(&text, d));
        debug::trace(&text, d, 400);
    }
}

// DEBUG-BEGIN
#[cfg(test)]
pub(super) mod debug {
    use super::*;

    fn show(s: &State) -> String {
        let frames: Vec<String> = s
            .frames
            .iter()
            .map(|f| {
                format!(
                    "{:?}{}{:?}@{}+{}{}",
                    f.kind,
                    if f.phase == Phase::Children { "*" } else { "" },
                    f.close,
                    f.cost,
                    f.chain,
                    if f.stmts > 0 {
                        format!("s{}", f.stmts)
                    } else {
                        String::new()
                    }
                )
            })
            .collect();
        format!(
            "pos={} cls={:?} cost={} pk={} body={:?} cond={:?} pend={} aw={} arrow={} pare={} word={} [{}]",
            s.pos,
            s.class,
            s.cost,
            s.peak,
            s.body,
            s.cond,
            s.body_pending,
            s.awaiting,
            s.arrow,
            s.paren_end,
            s.word,
            frames.join(" ")
        )
    }

    /// The state that got furthest, and how many states were alive there.
    pub(crate) fn furthest(text: &str, dialect: Dialect) -> (usize, usize, String) {
        let b = text.as_bytes();
        let mut states = vec![State::start()];
        let (mut best, mut alive) = (State::start(), 1);
        while let Some(i) = states
            .iter()
            .enumerate()
            .min_by_key(|&(i, s)| (s.pos, i))
            .map(|(i, _)| i)
        {
            let state = states.swap_remove(i);
            if state.pos >= best.pos {
                best = state.clone();
                alive = states.iter().filter(|s| s.pos == state.pos).count() + 1;
            }
            match step(state, b, dialect) {
                Step::Done | Step::Dead | Step::TooDeep => {}
                Step::Live(a, None) => states.push(a),
                Step::Live(a, Some(c)) => {
                    states.push(a);
                    states.push(c);
                }
            }
            merge(&mut states);
            if states.len() > MAX_STATES {
                break;
            }
        }
        (best.pos, alive, show(&best))
    }

    /// Trace every step from `text[..pos]` by re-running the guard with a
    /// callback: prints the last `n` steps before the guard gives up.
    pub(in crate::extract::ast) fn trace(text: &str, dialect: Dialect, n: usize) {
        let b = text.as_bytes();
        let mut states = vec![State::start()];
        let mut log: Vec<String> = Vec::new();
        let mut k = 0;
        while let Some(i) = states
            .iter()
            .enumerate()
            .min_by_key(|&(i, s)| (s.pos, i))
            .map(|(i, _)| i)
        {
            let state = states.swap_remove(i);
            log.push(format!("--- step {k}: {}", show(&state)));
            k += 1;
            let live = match step(state, b, dialect) {
                Step::Done => {
                    log.push("    Done".into());
                    None
                }
                Step::Dead => {
                    log.push("    Dead".into());
                    None
                }
                Step::TooDeep => {
                    log.push("    TooDeep".into());
                    None
                }
                Step::Live(a, None) => Some(vec![a]),
                Step::Live(a, Some(c)) => Some(vec![a, c]),
            };
            if let Some(l) = live {
                for s in &l {
                    log.push(format!("    -> {}", show(s)));
                }
                states.extend(l);
            }
            merge(&mut states);
            if states.len() > MAX_STATES {
                log.push("    too many states".into());
                break;
            }
        }
        for line in log.iter().skip(log.len().saturating_sub(n)) {
            eprintln!("{line}");
        }
    }
}
// DEBUG-END
