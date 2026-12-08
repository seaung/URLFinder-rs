//! Heuristics that find references the upstream regex rules miss:
//! template literals, ES imports / `require()`, `fetch` / XHR / router calls,
//! `url:`-style object keys, inline CSS `url()` and `sourceMappingURL`.
//!
//! Every candidate goes through [`plausible`], which rejects values that are
//! clearly not web references (bare words, `data:` URLs, file-system paths ...).

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::urlx;

/// One reference found by a heuristic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hint {
    /// Cleaned reference (percent-decoded, trimmed).
    pub value: String,
    /// The reference is a script even without a `.js` suffix (module specifier).
    pub force_js: bool,
}

impl Hint {
    /// Whether the reference is a script (`LinkKind::Js`): a module specifier,
    /// unless it names a style sheet (`import "/theme.css"`), or anything `.js`.
    pub fn is_script(&self) -> bool {
        let path = self.value.split(['?', '#']).next().unwrap_or(&self.value);
        let stylesheet = path.to_ascii_lowercase().ends_with(".css");
        (self.force_js && !stylesheet) || urlx::is_js_reference(&self.value)
    }
}

/// Object keys whose string value is a reference in any form (relative allowed).
const KEYS_ANY: &[&str] = &[
    "url",
    "href",
    "action",
    "endpoint",
    "api",
    "uri",
    "link",
    "baseurl",
    "redirect",
    "returnurl",
    "redirect_uri",
    "redirecturl",
    "callback",
    "callbackurl",
    "uploadurl",
    "downloadurl",
    "imageurl",
    "imgurl",
    "avatar",
    "ws",
    "wss",
    "socket",
    "backend",
    "frontend",
    "proxy",
    "script",
    "stylesheet",
    "image",
    "img",
    "icon",
    "logo",
    "poster",
    "thumbnail",
];

/// Object keys whose string value counts only when root-relative (`path: "/x"`,
/// but not `path: "src/index.js"`).
const KEYS_ROOT: &[&str] = &[
    "path",
    "src",
    "to",
    "from",
    "host",
    "base",
    "origin",
    "root",
    "prefix",
    "namespace",
    "route",
    "router",
    "target",
    "domain",
    "server",
    "address",
    "site",
    "page",
    "view",
    "template",
    "file",
    "filename",
    "dir",
    "directory",
    "folder",
];

/// Root-relative file-system paths of server bundles are not web routes.
const SYSTEM_DIRS: &[&str] = &[
    "/usr/",
    "/etc/",
    "/var/",
    "/tmp/",
    "/proc/",
    "/dev/",
    "/sys/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/opt/",
    "/root/",
    "/home/",
    "/mnt/",
    "/media/",
    "/srv/",
    "/run/",
    "/snap/",
    "/boot/",
    "/system/",
    "/library/",
    "/applications/",
    "/private/",
];

pub struct Heuristics {
    import_from: Regex,
    dynamic_import: Regex,
    fetch: Regex,
    jquery: Regex,
    client_call: Regex,
    method_call: Regex,
    xhr_open: Regex,
    route_call: Regex,
    decorator: Regex,
    navigation: Regex,
    constructor: Regex,
    key: Regex,
    string_ref: Regex,
    template: Regex,
    css_url: Regex,
    css_import: Regex,
    source_map: Regex,
    source_map_css: Regex,
}

static HEURISTICS: OnceLock<Heuristics> = OnceLock::new();

/// The shared, lazily compiled heuristic rule set.
pub fn heuristics() -> &'static Heuristics {
    HEURISTICS.get_or_init(Heuristics::new)
}

/// References longer than this (in characters, as captured) are not
/// references. The patterns below used to stop at it with `{2,250}`, until
/// that turned out to be what made them slow to compile: a bounded repetition
/// is unrolled into as many copies of the class, and the first document of a
/// run paid 65 ms for it. Unbounded, they compile in a tenth of that; the
/// bound is [`add`]'s to enforce.
const MAX_REFERENCE_CHARS: usize = 250;

impl Heuristics {
    fn new() -> Heuristics {
        let re = |p: &str| Regex::new(p).expect("heuristic regex compiles");
        Heuristics {
            // `import x from "./a"`, `import{x}from"./a"`, `export * from"./a"`.
            // The leading character is required to be neither a word character
            // nor `@`: CSS `@import` is a style sheet, not a script.
            import_from: re(
                r#"(?:^|[^\w@$.])(?:import|export)\s*(?:[A-Za-z0-9_$*,\s{}]+?\s*from\s*)?["']([^"'\s]{2,})["']"#,
            ),
            // `import("./a")`, `require("./a")`, `require.resolve("./a")`
            dynamic_import: re(
                r#"\b(?:import|require)(?:\s*\.\s*resolve)?\s*\(\s*["']([^"'\s]{2,})["']\s*\)"#,
            ),
            fetch: re(r#"\bfetch\s*\(\s*["']([^"'\s]{2,})["']"#),
            jquery: re(
                r#"\$\s*\.\s*(?:get|post|ajax|getJSON|getScript)\s*\(\s*["']([^"'\s]{2,})["']"#,
            ),
            // `axios.get("/x")`, `this.http.post("/x")`, `api.get("/x")`
            client_call: re(
                r#"\b(?:axios|http|request|api|client|service|rest|server|resource)\s*(?:\.\s*[A-Za-z0-9_$]+){1,3}\s*\(\s*["']([^"'\s]{2,})["']"#,
            ),
            // Any method call whose first argument is a root-relative string.
            method_call: re(
                r#"\.\s*(?:get|post|put|patch|delete|head|options|request|fetch|download|upload|load|loadUrl|submit|navigate|navigateTo|redirectTo|reLaunch|switchTab|redirect|open|push|replace|href|go|route|json|jsonp|ajax|connect|send|invoke)\s*\(\s*["'](/[^"'\s]+)["']"#,
            ),
            xhr_open: re(
                r#"\.\s*open\s*\(\s*["'](?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)["']\s*,\s*["']([^"'\s]{2,})["']"#,
            ),
            route_call: re(
                r#"\b(?:app|router|server|api|routes|route|application|express|koa|fastify|endpoints|resources|controller|ctrl)\s*(?:\.\s*[A-Za-z0-9_$]+)?\s*\.\s*(?:get|post|put|patch|delete|all|use|route|any|resource|on)\s*\(\s*["'](/[^"'\s]+)["']"#,
            ),
            // `@Get("/x")`, `@RequestMapping("/x")`, `@app.route({path: "/x"})`
            decorator: re(
                r#"@[A-Za-z_]\w*(?:\.\w+)*\s*\(\s*(?:["'](/[^"'\s]+)["']|\{\s*path\s*:\s*["'](/[^"'\s]+)["'])"#,
            ),
            // `location.href = "/x"`, `location.assign("/x")`, `location = "/x"`
            navigation: re(
                r#"\blocation\s*(?:\.\s*(?:href|assign|replace|pathname))?\s*(?:[+\-*/%]?=|\()\s*["'](/[^"'\s]+)["']"#,
            ),
            constructor: re(
                r#"\bnew\s+(?:WebSocket|EventSource|Worker|SharedWorker|Worklet)\s*\(\s*(?:["'][^"']*["']\s*\+\s*)?["']([^"'\s]{2,})["']"#,
            ),
            key: re(r#"["']?\b([A-Za-z_]\w*)\b["']?\s*:\s*["']([^"'\s]{2,})["']"#),
            // Quoted / backtick strings that are absolute or root-relative references.
            string_ref: re(r#"["'`]((?:https?:)?//[^"'`\s<>\\]{2,}|/[^"'`\s<>\\]+)["'`]"#),
            template: re(r#"`([^`\n]+)`"#),
            css_url: re(r#"url\(\s*["']?([^"')\s]+)["']?\s*\)"#),
            css_import: re(r#"@import\s+(?:url\(\s*)?["']([^"')\s]+)["']"#),
            source_map: re(r"(?m)^[ \t]*//[#@][ \t]*sourceMappingURL=(\S+)"),
            // `/*# sourceMappingURL=app.css.map */` of compiled style sheets.
            source_map_css: re(r"/\*[#@][ \t]*sourceMappingURL=(\S+?)[ \t]*\*/"),
        }
    }

    /// References in JavaScript (or inline scripts of an HTML page).
    pub fn find(&self, text: &str) -> Vec<Hint> {
        let mut out: Vec<Hint> = Vec::new();
        for re in [&self.import_from, &self.dynamic_import] {
            for c in re.captures_iter(text) {
                // Bare package names (`react`) are not URLs on the target site.
                if c[1].starts_with("./") || c[1].starts_with("../") || c[1].starts_with('/') {
                    add(&mut out, &c[1], true);
                }
            }
        }
        let plain = [
            &self.fetch,
            &self.jquery,
            &self.client_call,
            &self.xhr_open,
            &self.method_call,
            &self.route_call,
            &self.string_ref,
        ];
        for re in plain {
            for c in re.captures_iter(text) {
                add(&mut out, &c[1], false);
            }
        }
        for c in self.decorator.captures_iter(text) {
            if let Some(m) = c.get(1).or_else(|| c.get(2)) {
                add(&mut out, m.as_str(), false);
            }
        }
        for c in self.navigation.captures_iter(text) {
            add(&mut out, &c[1], false);
        }
        for c in self.constructor.captures_iter(text) {
            // `ws://` / `wss://` endpoints are reported as their http(s) counterpart.
            let v = c[1]
                .replacen("wss://", "https://", 1)
                .replacen("ws://", "http://", 1);
            add(&mut out, &v, false);
        }
        for c in self.key.captures_iter(text) {
            let key = c[1].to_ascii_lowercase();
            if KEYS_ROOT.contains(&key.as_str()) {
                if c[2].starts_with('/') {
                    add(&mut out, &c[2], false);
                }
            } else if KEYS_ANY.contains(&key.as_str()) {
                add(&mut out, &c[2], false);
            }
        }
        for c in self.template.captures_iter(text) {
            if c[1].chars().count() > MAX_REFERENCE_CHARS {
                continue;
            }
            let stripped = strip_template_exprs(&c[1]);
            if stripped.starts_with('/') || starts_ici(&stripped, "http") {
                add(&mut out, &stripped, false);
            }
        }
        dedupe(out)
    }

    /// `url(...)` and `@import` references of inline CSS.
    pub fn css(&self, text: &str) -> Vec<Hint> {
        let mut out = Vec::new();
        for re in [&self.css_url, &self.css_import] {
            for c in re.captures_iter(text) {
                add(&mut out, &c[1], false);
            }
        }
        dedupe(out)
    }

    /// Target of a `sourceMappingURL` comment in JavaScript
    /// (`//# sourceMappingURL=...`) or CSS (`/*# ... */`): a reference or a `data:` URL.
    pub fn source_map_url(&self, text: &str) -> Option<String> {
        self.source_map
            .captures(text)
            .or_else(|| self.source_map_css.captures(text))?
            .get(1)
            .map(|m| m.as_str().to_string())
    }
}

fn starts_ici(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn add(out: &mut Vec<Hint>, raw: &str, force_js: bool) {
    if let Some(h) = hint(raw, force_js) {
        out.push(h);
    }
}

/// The hint `add` would push for a raw reference, `None` when it is not
/// plausible.
pub fn hint(raw: &str, force_js: bool) -> Option<Hint> {
    if raw.chars().count() > MAX_REFERENCE_CHARS {
        return None;
    }
    // Trailing sentence punctuation is prose, not part of the reference.
    let raw = raw.trim_end_matches(['.', ',', ';', ':', '!', '?']);
    let value = crate::rules::clean_reference(raw);
    plausible(&value).then_some(Hint { value, force_js })
}

/// What an object key's string value means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyClass {
    /// A reference in any form.
    Any,
    /// A reference only when root-relative.
    Root,
    /// Not a reference.
    Other,
}

/// Classify an object key (any case).
pub fn key_class(key: &str) -> KeyClass {
    let key = key.to_ascii_lowercase();
    if KEYS_ANY.contains(&key.as_str()) {
        KeyClass::Any
    } else if KEYS_ROOT.contains(&key.as_str()) {
        KeyClass::Root
    } else {
        KeyClass::Other
    }
}

/// Accept a string under an object key, per its class.
pub fn key_value(key: &str, value: &str) -> Option<Hint> {
    match key_class(key) {
        KeyClass::Any => hint(value, false),
        KeyClass::Root if value.starts_with('/') => hint(value, false),
        _ => None,
    }
}

fn dedupe(hints: Vec<Hint>) -> Vec<Hint> {
    let mut seen = HashSet::new();
    hints
        .into_iter()
        .filter(|h| seen.insert(h.value.clone()))
        .collect()
}

/// Remove `${...}` expressions from a template literal: `${host}/api/y` -> `/api/y`.
fn strip_template_exprs(s: &str) -> String {
    if !s.contains("${") {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '$' if depth == 0 && chars.peek() == Some(&'{') => {
                chars.next();
                depth = 1;
            }
            '{' if depth > 0 => depth += 1,
            '}' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Is this string plausible as a web reference?
pub fn plausible(v: &str) -> bool {
    let bytes = v.as_bytes();
    if bytes.len() < 2 || bytes.len() > 250 {
        return false;
    }
    if v.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    if !bytes.iter().any(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    // Template placeholders, globs, markup fragments, escaped strings.
    if v.contains(['*', '{', '}', '<', '>', '\\', '`']) || v.contains("node_modules/") {
        return false;
    }
    if let Some(scheme) = urlx::reference_scheme(v) {
        return urlx::is_http_scheme(scheme);
    }
    if v.starts_with('/') {
        return v.starts_with("//") || !SYSTEM_DIRS.iter().any(|d| v.starts_with(d));
    }
    // Relative: needs a slash or an extension to look like a path, not a bare word.
    v.contains('/') || v.contains('.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(text: &str) -> Vec<String> {
        heuristics()
            .find(text)
            .into_iter()
            .map(|h| h.value)
            .collect()
    }

    #[test]
    fn imports_and_fetch() {
        let got = values(
            "import x from \"./a/b.js\"; import(\"./lazy\"); require('../c.js'); const r = require.resolve(\"/d.js\");\n\
             fetch(\"/api/user\"); axios.get(\"api/list\"); this.http.post(\"/login\"); $.get(\"/j/q\");",
        );
        for v in [
            "./a/b.js",
            "./lazy",
            "../c.js",
            "/d.js",
            "/api/user",
            "api/list",
            "/login",
            "/j/q",
        ] {
            assert!(got.iter().any(|g| g == v), "missing {v}: {got:?}");
        }
        // Bare module specifiers are not site URLs.
        assert!(
            !values("import x from \"react\"; require(\"lodash/get\").a()")
                .iter()
                .any(|g| g == "react")
        );
        assert!(heuristics()
            .find("import(\"./lazy\")")
            .iter()
            .any(|h| h.value == "./lazy" && h.force_js));
    }

    #[test]
    fn keys_routes_and_templates() {
        let got = values(
            "{url: \"/api/x\", path: \"src/a.js\", baseURL: \"https://api.io/v1\", endpoint: '/e', host: \"localhost\"}\n\
             app.get(\"/users\"); @Get(\"/u/:id\"); location.href = \"/logout\"; new WebSocket(\"wss://x.io/ws\");\n\
             const p = `${host}/api/y`; xhr.open('GET', \"/v1/items\", true);",
        );
        for v in [
            "/api/x",
            "https://api.io/v1",
            "/e",
            "/users",
            "/u/:id",
            "/logout",
            "https://x.io/ws",
            "/api/y",
            "/v1/items",
        ] {
            assert!(got.iter().any(|g| g == v), "missing {v}: {got:?}");
        }
        assert!(
            !got.iter().any(|g| g == "src/a.js" || g == "localhost"),
            "{got:?}"
        );
    }

    #[test]
    fn implausible_values_are_dropped() {
        for v in [
            "/etc/passwd",
            "/usr/local/bin",
            "home",
            "data:text/html,x",
            "./node_modules/x/a.js",
            "**/*.js",
            "/a b",
            "",
        ] {
            assert!(!plausible(v), "{v}");
        }
        for v in [
            "/api/v1",
            "./a.js",
            "a/b.json",
            "//cdn.io/x.js",
            "http://x.io",
            "index.html",
        ] {
            assert!(plausible(v), "{v}");
        }
        assert_eq!(strip_template_exprs("${a}/${b}${c}/d"), "//d");
        assert_eq!(strip_template_exprs("${host}/api/y"), "/api/y");
    }

    #[test]
    fn css_and_source_map() {
        let css = heuristics().css(
            "a{background:url(/img/x.png) no-repeat} @import '/theme.css'; b{background:url( \"data:image/png;base64,AA\" )}",
        );
        assert_eq!(
            css.iter().map(|h| h.value.as_str()).collect::<Vec<_>>(),
            ["/img/x.png", "/theme.css"]
        );
        assert_eq!(
            heuristics()
                .source_map_url("x=1;\n//# sourceMappingURL=app.js.map\n")
                .as_deref(),
            Some("app.js.map")
        );
        assert!(heuristics()
            .source_map_url(
                "//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ=="
            )
            .is_some());
        assert_eq!(heuristics().source_map_url("no map"), None);
        // Compiled style sheets.
        assert_eq!(
            heuristics()
                .source_map_url("a{color:red}\n/*# sourceMappingURL=style.css.map */\n.b{}")
                .as_deref(),
            Some("style.css.map")
        );
        assert_eq!(
            heuristics()
                .source_map_url("/*# sourceMappingURL=x */")
                .as_deref(),
            Some("x")
        );
    }

    #[test]
    fn references_have_a_length_cap() {
        // As long as the patterns used to allow (`{2,250}`), and no longer:
        // 301 characters are out even though they would decode to 101 bytes.
        let encoded = |n: usize| format!("/{}", "%41".repeat(n));
        assert!(!values(&format!("fetch(\"{}\")", encoded(80))).is_empty());
        assert!(values(&format!("fetch(\"{}\")", encoded(100))).is_empty());
        // A template literal is measured before its `${...}` expressions go.
        let template = |n: usize| format!("const p = `${{x}}/{}`;", "a".repeat(n));
        assert!(!values(&template(245)).is_empty());
        assert!(values(&template(246)).is_empty());
    }

    #[test]
    fn script_classification() {
        let find = |text: &str| -> Vec<(String, bool)> {
            heuristics()
                .find(text)
                .into_iter()
                .map(|h| (h.value.clone(), h.is_script()))
                .collect()
        };
        // ES module specifiers are scripts even without a suffix ...
        assert_eq!(find("import x from './a/b'"), [("./a/b".to_string(), true)]);
        assert_eq!(
            find("import '/vendor/lib'"),
            [("/vendor/lib".to_string(), true)]
        );
        // ... unless they name a style sheet. A CSS `@import` is not a module
        // import: at most the plain string heuristic reports it, never as a script.
        assert_eq!(
            find("import \"/theme.css\""),
            [("/theme.css".to_string(), false)]
        );
        assert_eq!(
            find("a{color:red} @import '/theme.css'; b{}"),
            [("/theme.css".to_string(), false)]
        );
        // `exports` / `obj.import` are not module imports either.
        assert!(
            find("module.exports = {a: \"/x\"}; obj.import = \"/y\"; @import \"/z\";")
                .iter()
                .all(|(_, js)| !js)
        );
        // Ordinary endpoint strings stay URLs.
        assert_eq!(
            find("fetch(\"/api/user\")"),
            [("/api/user".to_string(), false)]
        );
    }
}
