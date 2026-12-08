//! AST pass (`ast` feature): parse JavaScript and TypeScript with `oxc_parser`
//! and read the references the heuristics cannot see as one value: string
//! concatenation, template literals, array `join`, constants and constant
//! object properties.
//!
//! The parser recurses with the nesting of the text and a stack overflow
//! aborts the process, so two safeguards apply before any reference is read:
//!
//! 1. [`guard`] re-lexes the text iteratively and estimates the parser's
//!    stack; a text that is nested too deeply is not parsed.
//! 2. The parser runs on a thread of its own with a large stack
//!    ([`PARSER_STACK`]), four times the estimate the guard lets through.
//!
//! If the parser still panics, the panic is not printed and the text is
//! left to the other passes.

pub(crate) mod children;
pub(crate) mod guard;
mod walk;

use std::cell::Cell;
use std::sync::Once;

use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_parser::{Parser, ParserReturn};
use oxc_span::SourceType;

use crate::extract::heuristics::Hint;

/// Stack reserved for the thread that parses: four times the largest
/// estimate [`guard`] lets through.
#[cfg(not(debug_assertions))]
const PARSER_STACK: usize = 32 << 20;
/// Debug builds need far more stack per parser frame.
#[cfg(debug_assertions)]
const PARSER_STACK: usize = 128 << 20;

thread_local! {
    /// Set on the parser thread: a panic there is not reported.
    static QUIET: Cell<bool> = const { Cell::new(false) };
}

/// Report panics everywhere except on the parser thread.
fn quiet_panics() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !QUIET.with(Cell::get) {
                previous(info);
            }
        }));
    });
}

/// The dialect for a file name or URL path, from its extension: `.ts`,
/// `.mts` and `.cts` are TypeScript without JSX, `.tsx` TypeScript with JSX,
/// everything else JavaScript with JSX.
pub(crate) fn dialect_for(path: &str) -> guard::Dialect {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let name = name.split(['?', '#']).next().unwrap_or(name);
    let extension = name
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match extension.as_str() {
        "ts" | "mts" | "cts" => guard::Dialect {
            ts: true,
            jsx: false,
        },
        "tsx" => guard::Dialect {
            ts: true,
            jsx: true,
        },
        _ => guard::Dialect {
            ts: false,
            jsx: true,
        },
    }
}

/// Whether the pass reads a document of `kind` at `url`: scripts, and the
/// TypeScript sources the kind detection leaves as text.
pub(crate) fn reads(kind: super::DocKind, url: &str) -> bool {
    match kind {
        super::DocKind::Js => true,
        super::DocKind::Text => matches!(
            super::url_extension(url).as_deref(),
            Some("ts" | "mts" | "cts" | "tsx" | "jsx")
        ),
        _ => false,
    }
}

/// Inline `<script>` bodies of an HTML page: plain JavaScript, never JSX.
pub(crate) const INLINE: guard::Dialect = guard::Dialect {
    ts: false,
    jsx: false,
};

/// Parse `text` and run `visit` on the result, on a thread with `stack`
/// bytes of stack. `None` when the thread could not be started or the parser
/// panicked.
fn parse_with<R: Send>(
    text: &str,
    dialect: guard::Dialect,
    stack: usize,
    visit: impl FnOnce(&ParserReturn<'_>) -> R + Send,
) -> Option<R> {
    quiet_panics();
    let source_type = if dialect.ts {
        SourceType::ts()
    } else {
        SourceType::unambiguous()
    }
    .with_jsx(dialect.jsx);
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new()
            .stack_size(stack)
            .spawn_scoped(scope, move || {
                QUIET.with(|quiet| quiet.set(true));
                let allocator = Allocator::default();
                visit(&Parser::new(&allocator, text, source_type).parse())
            });
        match thread {
            Ok(handle) => handle.join().ok(),
            Err(_) => None,
        }
    })
}

/// The references the AST pass reads from `text`: none when the guard does
/// not let the text through or the parser gave up on it.
pub(crate) fn find(text: &str, dialect: guard::Dialect) -> Vec<Hint> {
    if guard::check(text, dialect) != guard::Verdict::Ok {
        return Vec::new();
    }
    parse_with(text, dialect, PARSER_STACK, |ret| {
        if ret.panicked {
            return Vec::new();
        }
        walk::hints(AstKind::Program(&ret.program))
    })
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    #[test]
    fn dialect_by_extension() {
        let js = guard::Dialect {
            ts: false,
            jsx: true,
        };
        let ts = guard::Dialect {
            ts: true,
            jsx: false,
        };
        let tsx = guard::Dialect {
            ts: true,
            jsx: true,
        };
        assert_eq!(dialect_for("https://a.b/c/app.min.js?x=1#f"), js);
        assert_eq!(dialect_for("/x/y.JS"), js);
        assert_eq!(dialect_for("bundle"), js);
        assert_eq!(dialect_for("C:\\w\\index.mjs"), js);
        assert_eq!(dialect_for("a.jsx"), js);
        assert_eq!(dialect_for("a.ts"), ts);
        assert_eq!(dialect_for("a.d.ts"), ts);
        assert_eq!(dialect_for("a.mts"), ts);
        assert_eq!(dialect_for("a.cts"), ts);
        assert_eq!(dialect_for("a.tsx"), tsx);
    }

    #[test]
    fn parses_on_its_own_thread() {
        let (fatal, errors) = parse_with("var a = 1", dialect_for("a.js"), PARSER_STACK, |ret| {
            (!ret.program.body.is_empty(), ret.errors.is_empty())
        })
        .expect("parses");
        assert!(fatal, "the program is kept");
        assert!(errors, "no parse error");
        // A panic on the parser thread is not an error here.
        let hit = parse_with("x", dialect_for("a.js"), PARSER_STACK, |_| -> bool {
            panic!("suppressed");
        });
        assert_eq!(hit, None);
    }

    /// Texts nested as deeply as the budget allows must parse on the stack
    /// the guard estimates. Debug builds need far more stack per frame, so
    /// this runs in release builds only.
    #[cfg(not(debug_assertions))]
    #[test]
    fn deep_texts_parse_on_the_estimated_stack() {
        let nested =
            |open: &str, close: &str, n: usize| format!("{}1{}", open.repeat(n), close.repeat(n));
        let js = dialect_for("a.js");
        let ts = dialect_for("a.ts");
        let cases: Vec<(&str, String, guard::Dialect)> = vec![
            ("parens", nested("(", ")", 4000), js),
            ("arrays", nested("[", "]", 4000), js),
            ("objects", format!("x = {};", nested("{a:", "}", 3000)), js),
            ("blocks", nested("{", "}", 7000), js),
            ("calls", nested("f(", ")", 4000), js),
            ("functions", nested("function f(){", "}", 2800), js),
            ("arrows", "a=>".repeat(9300) + "1", js),
            ("assignments", "a=".repeat(16000) + "1", js),
            ("ternaries", "a?b:".repeat(16000) + "1", js),
            ("chain", "if(a)x;else ".repeat(4000) + "y;", js),
            ("new", "new ".repeat(10000) + "a", js),
            (
                "templates",
                format!("x = {};", nested("`${", "}`", 2000)),
                js,
            ),
            ("jsx", "<a>".repeat(11000) + "x" + &"</a>".repeat(11000), js),
            (
                "generics",
                format!("f<{}B{}()", "A<".repeat(4000), ">".repeat(4001)),
                ts,
            ),
            (
                "types",
                format!("type A = {};", nested("{a:", "}", 1700)),
                ts,
            ),
            (
                "mixed",
                format!(
                    "x = {}0{};",
                    "[f(a=(b=>(c?d:(c?{e:`${".repeat(450),
                    "}`}:0))))]".repeat(450)
                ),
                js,
            ),
        ];
        for (name, text, dialect) in cases {
            eprintln!("deep_texts: {name}");
            let (verdict, estimate) = guard::measure(&text, dialect);
            assert_eq!(verdict, guard::Verdict::Ok, "{name}: {estimate}");
            let parsed = parse_with(&text, dialect, estimate as usize + (64 << 10), |ret| {
                (ret.panicked, ret.errors.len(), ret.program.body.len())
            });
            // (gave up, errors, statements)
            assert_eq!(parsed, Some((false, 0, 1)), "{name}: estimate {estimate}");
        }
    }

    /// `URLFINDER_AST_DEBUG=<path>;...`: where the guard stops on each file.
    #[test]
    fn debug_files() {
        let Ok(list) = std::env::var("URLFINDER_AST_DEBUG") else {
            return;
        };
        let trace: usize = std::env::var("URLFINDER_AST_TRACE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        for path in list.split(';') {
            let text = std::fs::read_to_string(path).unwrap();
            let dialect = dialect_for(path);
            let (verdict, estimate) = guard::measure(&text, dialect);
            let (pos, alive, state) = guard::debug::furthest(&text, dialect);
            let line = text[..pos].matches('\n').count() + 1;
            eprintln!(
                "===== {path}: {verdict:?} {estimate}; furthest {pos} (line {line}), {alive} alive"
            );
            eprintln!("{state}");
            let from = text[..pos.saturating_sub(200)]
                .rfind('\n')
                .map_or(0, |i| i + 1);
            let to = text[pos..].find('\n').map_or(text.len(), |i| pos + i + 1);
            eprintln!("----- context\n{}\n-----", &text[from..to]);
            eprintln!("before: {:?}", &text[pos.saturating_sub(60)..pos]);
            eprintln!("after:  {:?}", &text[pos..(pos + 60).min(text.len())]);
            if trace > 0 {
                guard::debug::trace(&text, dialect, trace);
            }
        }
    }

    /// Sorted values of the AST pass on `text`, read as `file`.
    fn values(text: &str, file: &str) -> Vec<String> {
        let mut v: Vec<String> = find(text, dialect_for(file))
            .into_iter()
            .map(|h| h.value)
            .collect();
        v.sort();
        v
    }

    #[test]
    fn joined_strings() {
        // Concatenation, template literals and `join`, with constants.
        assert_eq!(
            values(r#"fetch("/api/" + "users" + "?id=5");"#, "a.js"),
            ["/api/users?id=5"]
        );
        assert_eq!(
            values(r#"fetch(`/api/${V}/users`);"#, "a.js"),
            Vec::<String>::new()
        );
        assert_eq!(
            values(
                "const V = \"v2\";\nconst USERS = `/api/${V}/users`;\nfetch(USERS);\nconst N = 8080;\nfetch(`https://h:${N}/x`);",
                "a.js"
            ),
            ["/api/v2/users", "https://h:8080/x"]
        );
        assert_eq!(
            values(
                r#"fetch(["/api", "users", ""].join("/")); const parts = ["/a", "b"]; fetch(parts.join("-"));"#,
                "a.js"
            ),
            ["/a-b", "/api/users/"]
        );
        // Only the joined value of a `+` counts, not its left operands.
        assert_eq!(
            values(r#"const f = "https://" + "example.org" + "/c";"#, "a.js"),
            ["https://example.org/c"]
        );
        // Unknown parts give nothing.
        assert_eq!(
            values(r#"fetch(BASE + "/x"); fetch(`/api/${version}`);"#, "a.js"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn constants() {
        // Constants in several steps, and constant object properties.
        assert_eq!(
            values(
                "const BASE = \"/api\";\nconst USERS = BASE + \"/users\";\nfetch(USERS);\nconst cfg = { api: { list: \"/list\" } };\nfetch(cfg.api.list);\nfetch(cfg[\"api\"].list);\nconst other = { base: \"/b\", ...cfg };\nfetch(other.base);\nfetch(other.api.list);",
                "a.js"
            ),
            ["/api/users", "/b", "/list"]
        );
        // A default value and a conditional.
        assert_eq!(
            values(
                r#"fetch(BASE || "/fallback"); fetch(c && "/and"); fetch(c ? "/a" : "/b"); fetch(c ? x : "/d");"#,
                "a.js"
            ),
            ["/a", "/and", "/b", "/d", "/fallback"]
        );
    }

    #[test]
    fn constants_not_followed() {
        // Assigned, re-bound, declared with `let`, or compound-assigned.
        for text in [
            r#"const U = "/a"; U = "/b"; fetch(U);"#,
            r#"const U = "/a"; U += "/b"; fetch(U);"#,
            r#"const U = "/a"; for (U of xs) f(); fetch(U);"#,
            r#"const U = "/a"; [U] = xs; fetch(U);"#,
            r#"const U = "/a"; ({ x: U } = o); fetch(U);"#,
            r#"let U = "/a"; fetch(U);"#,
            r#"const u = "/u"; function g(u) { return u; } fetch(u + "/x");"#,
            r#"const u = "/u"; { let u = "/v"; } fetch(u + "/x");"#,
        ] {
            assert_eq!(values(text, "a.js"), Vec::<String>::new(), "{text}");
        }
        // Reading a property does not assign the name.
        assert_eq!(
            values(
                r#"const BASE = "/a"; o.x = BASE; fetch(BASE + "/x");"#,
                "a.js"
            ),
            ["/a/x"]
        );
    }

    #[test]
    fn module_specifiers() {
        assert_eq!(
            values(
                "import x from \"./util\";\nimport y from \"pkg\";\nimport z from \"https://cdn/x.js\";\nexport * from \"./a\";\nexport { b } from \"../b\";\nconst m = await import(\"./c\" + \".js\");\nrequire(\"./d\");\nrequire(\"react\");\nimportScripts(\"/i.js\");",
                "a.js"
            ),
            ["../b", "./a", "./c.js", "./d", "./util", "/i.js", "https://cdn/x.js"]
        );
        let js = |t: &str| find(t, dialect_for("a.js"));
        assert!(js("import x from \"./util\";").iter().all(|h| h.force_js));
        assert!(js("import z from \"https://cdn/x.js\";")
            .iter()
            .all(|h| !h.force_js));
    }

    #[test]
    fn keys_and_attributes() {
        assert_eq!(
            values(
                "const o = { url: \"/api/x\", path: \"/app/x\", src: \"rel/a.js\", name: \"/not-a-key\" };\nconst k = \"href\"; x.href = \"/y\"; img[\"src\"] = \"/i.png\"; a[k] = \"/k\"; endpoint = \"/e\"; location.href = \"/lh\";\nclass A { action = \"/act\"; other = \"/no\" }\nconst url = \"/u\";\nconst j = <a href=\"/link\">x</a>, i = <img src={\"i.png\"} />, c = <a href={url}>z</a>, d = <a href={\"/d\" + x}>z</a>;",
                "a.js"
            ),
            [
                "/act",
                "/api/x",
                "/app/x",
                "/e",
                "/i.png",
                "/k",
                "/lh",
                "/link",
                "/u",
                "/y",
            ]
        );
    }

    #[test]
    fn calls() {
        assert_eq!(
            values(
                "axios.get(\"users/1\"); this.http.post(\"/p\", {}); app.get(\"/route\"); router.post(\"/r2\"); xhr.open(\"GET\", \"/xhr\"); xhr.open(\"POST\", \"rel/x\"); fs.open(\"/f\", \"r\"); $.get(\"/jq\"); window.open(\"/win\"); location.assign(\"/la\"); location.assign(\"rel\"); window.location.replace(\"/lr\"); history.pushState({}, \"\", \"/h\"); new WebSocket(\"wss://s/socket\"); new Worker(\"/w.js\"); new Other(\"/no\"); importScripts(\"/i.js\"); fetch(\"users/2\"); loader.load(\"/l\"); loader.load(\"rel/x\"); api.get(c ? \"/a\" : \"/b\");\nclass C { @Get(\"/dep\") list() {} }",
                "a.js"
            ),
            [
                "/a", "/b", "/dep", "/f", "/h", "/i.js", "/jq", "/l", "/la", "/lr", "/p", "/r2",
                "/route", "/w.js", "/win", "/xhr", "https://s/socket", "rel/x", "users/1", "users/2"
            ]
        );
    }

    #[test]
    fn absolute_strings_anywhere() {
        assert_eq!(
            values(
                "const s = \"https://example.com/a?b=1\", t = \"//cdn.example.com/x.js\", r = \"not a ref\", q = \"ws://no/x\";\nconst f = \"https://\" + host + \"/c\";\nconst g = `https://${HOST}/g`;",
                "a.js"
            ),
            ["//cdn.example.com/x.js", "https://example.com/a?b=1"]
        );
    }

    #[test]
    fn typescript_wrappers() {
        assert_eq!(
            values(
                "const u = \"/ts\" as string;\nfetch(u);\nfetch((\"/ts2\" as any) + \"\");\nlocation.href = <string>\"/x\";\nconst v = \"/v\"!;\nfetch(v ?? \"/no\");\nconst w = \"/w\" satisfies string;\nfetch(w);",
                "a.ts"
            ),
            ["/ts", "/ts2", "/v", "/w", "/x"]
        );
        assert_eq!(
            values(
                "const f = <T,>(x: T) => x;\nconst u = \"/tsx\";\nconst a = <a href={u}>x</a>;",
                "a.tsx"
            ),
            ["/tsx"]
        );
    }

    #[test]
    fn texts_left_to_the_heuristics() {
        // A text the guard rejects is not parsed, and neither is one the
        // parser gives up on: `// @flow` with a type annotation is Flow.
        let js = dialect_for("a.js");
        assert!(find("var a = 'unterminated", js).is_empty());
        assert!(find("// @flow\nfunction f(x: number) {} fetch('/x');", js).is_empty());
        assert!(find("", js).is_empty());
    }

    /// No input aborts the process (a stack overflow cannot be caught, so a
    /// failure here kills the test runner) or hangs: random texts of
    /// syntax pieces, in every dialect.
    #[test]
    fn random_texts_are_survived() {
        const PIECES: &[&str] = &[
            "(", ")", "[", "]", "{", "}", "<", ">", ",", ";", "=", "+", ".", "?", ":", "!", "*",
            "'", "\"", "`", "\\", "\n", " ", "a", "0", "function", "return", "if", "else", "const",
            "let", "class", "new", "async", "await", "yield", "typeof", "in", "of", "import",
            "export", "default", "extends", "super", "this", "null", "true", "x.y", "f(", ")",
            "${", "}", "</", "/>", "=>", "...", "&&", "||", "??", "?.", "@", "#", "%", "-", "/",
            "//", "/*", "*/", "\u{0}", "\u{7f}", "é", "🦀", "\\u", "\\x", "0x", "1e", "n",
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for dialect in [
            dialect_for("a.js"),
            dialect_for("a.ts"),
            dialect_for("a.tsx"),
            INLINE,
        ] {
            for _ in 0..400 {
                let mut text = String::new();
                for _ in 0..next() % 60 {
                    text.push_str(PIECES[(next() % PIECES.len() as u64) as usize]);
                }
                find(&text, dialect);
            }
        }
    }

    fn scripts(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                scripts(&path, out);
            } else if matches!(
                path.extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase)
                    .as_deref(),
                Some("js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx")
            ) {
                out.push(path);
            }
        }
    }

    /// `URLFINDER_AST_CORPUS=<dir>`: check the guard against the parser on
    /// every script below the directory.
    ///
    /// - The parser must not panic or overflow on any text the guard lets
    ///   through. With `URLFINDER_AST_TIGHT` set, the parser thread gets only
    ///   the guard's estimate (times `URLFINDER_AST_K`, default 1) plus a
    ///   little, which turns an underestimate into an abort.
    /// - A text the parser accepts without a single error should get
    ///   [`Verdict::Ok`]; the others are listed.
    #[test]
    fn corpus() {
        let Ok(dir) = std::env::var("URLFINDER_AST_CORPUS") else {
            return;
        };
        let tight = std::env::var_os("URLFINDER_AST_TIGHT").is_some();
        let factor: usize = std::env::var("URLFINDER_AST_K")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1);
        let from: usize = std::env::var("URLFINDER_AST_FROM")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut files = Vec::new();
        scripts(Path::new(&dir), &mut files);
        files.sort();

        let mut verdicts = [0usize; 3];
        let (mut fatal, mut accepted, mut rejected, mut largest) = (0, 0, 0, 0u64);
        for (i, path) in files.iter().enumerate().skip(from) {
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            let dialect = dialect_for(&path.to_string_lossy());
            let (verdict, estimate) = guard::measure(&text, dialect);
            largest = largest.max(estimate);
            verdicts[match verdict {
                guard::Verdict::Ok => 0,
                guard::Verdict::Reject => 1,
                guard::Verdict::TooDeep => 2,
            }] += 1;
            if verdict == guard::Verdict::TooDeep {
                continue;
            }
            if tight {
                eprintln!("{} {verdict:?} {estimate} {}", i, path.display());
            }
            // A rejected text may be nested any way: give it room.
            let stack = if tight {
                estimate as usize * factor + (64 << 10)
            } else if verdict == guard::Verdict::Reject {
                256 << 20
            } else {
                PARSER_STACK
            };
            let Some((panicked, clean)) = parse_with(&text, dialect, stack, |ret| {
                (ret.panicked, ret.errors.is_empty())
            }) else {
                continue;
            };
            if panicked {
                fatal += 1;
                if verdict == guard::Verdict::Ok && fatal <= 20 {
                    eprintln!("parser gave up on an accepted text: {}", path.display());
                }
            } else if clean {
                accepted += 1;
                if verdict != guard::Verdict::Ok {
                    rejected += 1;
                    if rejected <= 40 {
                        eprintln!(
                            "accepted by the parser, {verdict:?} by the guard: {}",
                            path.display()
                        );
                    }
                }
            }
        }
        eprintln!(
            "{} files: {} ok, {} reject, {} too deep; largest estimate {largest}; \
             parser gave up on {fatal}, accepted {accepted} ({} of those not let through)",
            files.len(),
            verdicts[0],
            verdicts[1],
            verdicts[2],
            rejected
        );
    }
}
