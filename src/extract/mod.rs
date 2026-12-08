//! Extraction: turn a fetched document into references and sensitive-info hits.
//!
//! Passes (in order; first origin wins when the same reference is found twice)
//! 1. upstream `jsFind` / `urlFind` / `infoFind` rules ([`RuleSet`]) - parity
//! 2. DOM attributes for HTML (`scraper`): unquoted attributes, entities,
//!    `iframe`/`form`/`object`/`srcset`, `meta refresh`, inline CSS
//! 3. JavaScript heuristics ([`heuristics::heuristics`]): imports, `fetch`, `url:` keys ...
//! 4. source maps ([`sourcemap`]): `sourcesContent` is scanned like a document
//! 5. JavaScript AST (`ast` feature): strings the heuristics cannot read as
//!    one value (`a + b`, templates, constants)
//!
//! Passes 2-5 are only run when `extra` is enabled ([`Extractor::upstream_only`]
//! turns them off, which gives the upstream result set).

pub mod heuristics;
pub mod sourcemap;

#[cfg(feature = "ast")]
pub(crate) mod ast;

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::OnceLock;

use scraper::{Html, Selector};

use crate::model::{InfoHit, LinkOrigin};
use crate::rules::{clean_reference, RuleSet};
use crate::urlx;

use heuristics::heuristics;
use sourcemap::SourceMap;

/// What a document is, deciding which extraction strategy is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocKind {
    Html,
    Js,
    Css,
    Json,
    Map,
    Text,
}

/// A decoded document.
#[derive(Debug, Clone, Copy)]
pub struct Document<'a> {
    /// Final URL (after redirects), normalized.
    pub url: &'a str,
    pub content_type: Option<&'a str>,
    /// Decoded text.
    pub text: &'a str,
}

impl Document<'_> {
    pub fn kind(&self) -> DocKind {
        detect_kind(self.url, self.content_type, self.text)
    }
}

/// One found reference, before resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundRef {
    pub reference: String,
    pub origin: LinkOrigin,
}

/// Everything found in one document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub js: Vec<FoundRef>,
    pub urls: Vec<FoundRef>,
    pub info: Vec<InfoHit>,
    pub title: Option<String>,
    /// `<base href>` of an HTML page.
    pub base_href: Option<String>,
    /// `sourceMappingURL` target that is not an inline `data:` map.
    pub source_map: Option<String>,
    /// `sources` of a parsed map (for `--map-sources`).
    pub map_sources: Vec<String>,
}

impl Found {
    /// Add what another read of the same page found (the DOM after its
    /// scripts ran): the references and the hits that are not there yet.
    /// The title of `other` wins when it has one: a script sets the real
    /// title, the served page often holds a placeholder.
    pub fn merge(&mut self, other: Found) {
        let Found {
            js,
            urls,
            info,
            title,
            base_href: _,
            source_map: _,
            map_sources: _,
        } = other;
        for (mine, theirs) in [(&mut self.js, js), (&mut self.urls, urls)] {
            for r in theirs {
                if !mine.iter().any(|x| x.reference == r.reference) {
                    mine.push(r);
                }
            }
        }
        for hit in info {
            let known = self
                .info
                .iter()
                .any(|h| h.category == hit.category && h.value == hit.value);
            if !known {
                self.info.push(hit);
            }
        }
        if title.is_some() {
            self.title = title;
        }
    }
}

/// Runs the extraction passes over documents.
#[derive(Debug, Clone)]
pub struct Extractor<'a> {
    rules: &'a RuleSet,
    /// DOM, heuristic and source-map passes.
    extra: bool,
}

impl<'a> Extractor<'a> {
    pub fn new(rules: &'a RuleSet) -> Self {
        Extractor { rules, extra: true }
    }

    /// Disable the extended passes (upstream parity mode). The rules are the
    /// caller's: [`RuleSet::without_extra_info`] is the information rule set
    /// upstream has.
    pub fn upstream_only(mut self) -> Self {
        self.extra = false;
        self
    }

    pub fn extra(&self) -> bool {
        self.extra
    }

    pub fn extract(&self, doc: &Document) -> Found {
        let mut kind = doc.kind();
        let mut ctx = Ctx::new(self, doc.url);
        if kind == DocKind::Map {
            if self.extra {
                // A source map is read structurally; the JSON text itself is never
                // matched against the rules (it is all quotes and escapes).
                if let Some(map) = SourceMap::parse(doc.text) {
                    ctx.scan_map(&map);
                }
                return ctx.found;
            }
            // Upstream has no notion of source maps: its rules run over the raw JSON.
            kind = DocKind::Text;
        }
        ctx.scan_text(kind, doc.text);
        if self.extra {
            ctx.drop_truncated_entities();
        }
        ctx.found
    }
}

/// State of one extraction: the results plus the sets used for de-duplication.
struct Ctx<'e, 'a> {
    ex: &'e Extractor<'a>,
    /// URL of the document, for what only its extension decides.
    #[cfg(feature = "ast")]
    url: &'a str,
    found: Found,
    js: HashSet<String>,
    urls: HashSet<String>,
    info: HashSet<(String, String)>,
    /// Inline `<script>` bodies, for the AST pass.
    #[cfg(feature = "ast")]
    inline: Vec<String>,
}

impl<'e, 'a> Ctx<'e, 'a> {
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))]
    fn new(ex: &'e Extractor<'a>, url: &'a str) -> Self {
        Ctx {
            ex,
            #[cfg(feature = "ast")]
            url,
            found: Found::default(),
            #[cfg(feature = "ast")]
            inline: Vec::new(),
            js: HashSet::new(),
            urls: HashSet::new(),
            info: HashSet::new(),
        }
    }

    /// Add a reference. Callers hand over decoded text ([`clean_reference`]);
    /// HTML entities in text found by rules are resolved in extended mode only.
    fn push(&mut self, reference: &str, is_js: bool, origin: LinkOrigin) {
        let reference = reference.trim();
        let unescaped;
        let reference = if self.ex.extra && origin != LinkOrigin::Dom && reference.contains('&') {
            unescaped = urlx::html_unescape(reference);
            unescaped.trim()
        } else {
            reference
        };
        if reference.is_empty() {
            return;
        }
        let is_new = if is_js {
            self.js.insert(reference.to_string())
        } else {
            self.urls.insert(reference.to_string())
        };
        if is_new {
            let target = if is_js {
                &mut self.found.js
            } else {
                &mut self.found.urls
            };
            target.push(FoundRef {
                reference: reference.to_string(),
                origin,
            });
        }
    }

    fn push_info(&mut self, hit: InfoHit) {
        if hit.value.is_empty() {
            return;
        }
        if self.info.insert((hit.category.clone(), hit.value.clone())) {
            self.found.info.push(hit);
        }
    }

    /// Rule pass (always) and, in extended mode, the heuristics and the
    /// `sourceMappingURL` comment.
    fn scan_text(&mut self, kind: DocKind, raw: &str) {
        // `\/` hides URLs from rules written with a plain `/` (JSON-escaped
        // strings). Upstream only repairs the captured reference; rewriting the
        // whole document is part of the extended passes.
        let unescaped = self.ex.extra.then(|| unescape_slashes(raw));
        let text = unescaped.as_deref().unwrap_or(raw);

        for r in self.ex.rules.find_js(text) {
            self.push(&r, true, LinkOrigin::Rule);
        }
        for r in self.ex.rules.find_urls(text) {
            self.push(&r, false, LinkOrigin::Rule);
        }
        for hit in self.ex.rules.find_info(raw) {
            self.push_info(hit);
        }
        if kind == DocKind::Html {
            self.found.title = urlx::html_title(raw);
            // Upstream detects `<base href>` with a regex, also in parity mode;
            // the DOM pass handles relative values as well.
            if !self.ex.extra {
                self.found.base_href = upstream_base_href(raw);
            }
        }
        if !self.ex.extra {
            return;
        }

        if kind == DocKind::Html {
            self.dom_pass(raw);
        }
        // The JavaScript heuristics are not run on style sheets, where every
        // `url('/x')` would also look like a quoted string reference.
        if kind != DocKind::Css {
            for hint in heuristics().find(text) {
                let is_js = hint.is_script();
                self.push(&hint.value, is_js, LinkOrigin::Heuristic);
            }
        }
        if kind == DocKind::Css {
            for hint in heuristics().css(text) {
                self.push(&hint.value, false, LinkOrigin::Heuristic);
            }
        }
        // The AST pass reads what the heuristics cannot see as one value.
        #[cfg(feature = "ast")]
        {
            if ast::reads(kind, self.url) {
                self.scan_ast(text, ast::dialect_for(self.url));
            }
            for script in std::mem::take(&mut self.inline) {
                self.scan_ast(&script, ast::INLINE);
            }
        }
        if matches!(kind, DocKind::Js | DocKind::Text | DocKind::Css) {
            if let Some(target) = heuristics().source_map_url(raw) {
                self.source_map(target);
            }
        }
    }

    /// `sourceMappingURL`: an inline `data:` map is scanned right away, any other
    /// target is reported for the crawler to fetch.
    fn source_map(&mut self, target: String) {
        if target.starts_with("data:") {
            // Malformed inline maps are ignored: there is nothing to fetch.
            if let Some(map) = SourceMap::parse_data_url(&target) {
                self.scan_map(&map);
            }
        } else {
            self.found.source_map = Some(target);
        }
    }

    /// The `sourcesContent` of a map, scanned like a document.
    fn scan_map(&mut self, map: &SourceMap) {
        for i in 0..map.len() {
            if let Some(r) = map.source_reference(i) {
                self.found.map_sources.push(r);
            }
            // The original source lives in a build directory that is usually not
            // served, so only root-relative and absolute references are kept.
            let Some(content) = map.content(i) else {
                continue;
            };
            let unescaped = unescape_slashes(content);
            let text: &str = &unescaped;
            for r in self.ex.rules.find_js(text) {
                if is_root_or_absolute(&r) {
                    self.push(&r, true, LinkOrigin::SourceMap);
                }
            }
            for r in self.ex.rules.find_urls(text) {
                if is_root_or_absolute(&r) {
                    self.push(&r, false, LinkOrigin::SourceMap);
                }
            }
            for hint in heuristics().find(text) {
                if is_root_or_absolute(&hint.value) {
                    self.push(&hint.value, hint.is_script(), LinkOrigin::SourceMap);
                }
            }
            for hit in self.ex.rules.find_info(content) {
                self.push_info(hit);
            }
        }
    }

    /// DOM attributes, `<base>`, `meta` tags and inline CSS of an HTML page.
    fn dom_pass(&mut self, html_text: &str) {
        let dom = dom();
        let html = Html::parse_document(html_text);
        if let Some(base) = html.select(&dom.base).find_map(|e| e.attr("href")) {
            let base = base.trim();
            if !base.is_empty() {
                self.found.base_href = Some(base.to_string());
            }
        }
        for el in html.select(&dom.refs) {
            let tag = el.value().name();
            for attr in attrs_for(tag) {
                let Some(value) = el.attr(attr) else { continue };
                let script = *attr == "src" && tag == "script";
                match *attr {
                    // `ping` is a space-separated list.
                    "ping" => {
                        for v in value.split_whitespace() {
                            self.push_dom(v, false);
                        }
                    }
                    "srcset" => {
                        for candidate in parse_srcset(value) {
                            self.push_dom(&candidate, false);
                        }
                    }
                    _ => self.push_dom(value, script),
                }
            }
        }
        for el in html.select(&dom.data) {
            for attr in DATA_ATTRS {
                if let Some(value) = el.attr(attr) {
                    self.push_dom(value, false);
                }
            }
        }
        for el in html.select(&dom.meta) {
            let Some(content) = el.attr("content") else {
                continue;
            };
            if el
                .attr("http-equiv")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("refresh"))
            {
                if let Some(target) = refresh_url(content) {
                    let target = clean_reference(&target);
                    self.push(&target, false, LinkOrigin::Dom);
                }
            } else if let Some(key) = el.attr("property").or_else(|| el.attr("name")) {
                if META_URL_KEYS.contains(&key.to_ascii_lowercase().as_str())
                    && !content.trim().is_empty()
                {
                    self.push_dom(content, false);
                }
            }
        }
        for el in html.select(&dom.style) {
            self.push_css(&el.text().collect::<String>());
        }
        for el in html.select(&dom.styled) {
            if let Some(style) = el.attr("style") {
                self.push_css(style);
            }
        }
        // Inline scripts are read by the AST pass, after the heuristics.
        #[cfg(feature = "ast")]
        for el in html.select(&dom.script) {
            let js = el.attr("type").is_none_or(is_script_type);
            if js && el.attr("src").is_none() {
                self.inline.push(el.text().collect());
            }
        }
    }

    /// The AST pass on a script text.
    #[cfg(feature = "ast")]
    fn scan_ast(&mut self, text: &str, dialect: ast::guard::Dialect) {
        for hint in ast::find(text, dialect) {
            let is_js = hint.is_script();
            self.push(&hint.value, is_js, LinkOrigin::Ast);
        }
    }

    fn push_dom(&mut self, value: &str, script: bool) {
        // Attribute values come entity-decoded from the parser.
        if urlx::is_non_fetchable(value) {
            return;
        }
        let decoded = clean_reference(value);
        let is_js = script || urlx::is_js_reference(&decoded);
        self.push(&decoded, is_js, LinkOrigin::Dom);
    }

    fn push_css(&mut self, text: &str) {
        for hint in heuristics().css(text) {
            self.push(&hint.value, false, LinkOrigin::Dom);
        }
    }

    /// Upstream's `href` / `src` rules stop at `;`, which cuts `?a=1&amp;b=2`
    /// down to `?a=1&amp`. The DOM pass knows the complete URL, so in extended
    /// mode the cut-off form is noise and is dropped.
    fn drop_truncated_entities(&mut self) {
        let all: Vec<String> = self
            .found
            .js
            .iter()
            .chain(self.found.urls.iter())
            .map(|r| r.reference.clone())
            .collect();
        for list in [&mut self.found.js, &mut self.found.urls] {
            list.retain(|r| {
                if r.origin != LinkOrigin::Rule {
                    return true;
                }
                match entity_head(&r.reference) {
                    Some((prefix, decoded)) => !all.iter().any(|o| {
                        o.as_str() != r.reference.as_str()
                            && o.starts_with(prefix)
                            && o[prefix.len()..].starts_with(decoded.as_str())
                    }),
                    None => true,
                }
            });
        }
    }
}

/// Split a reference that ends inside an HTML entity: `/a?x=1&amp` -> (`/a?x=1`, `&`).
fn entity_head(reference: &str) -> Option<(&str, String)> {
    let at = reference.rfind('&')?;
    let prefix = &reference[..at];
    let head = &reference[at..];
    if prefix.is_empty() || head.len() < 3 || head.contains(';') {
        return None;
    }
    let complete = format!("{head};");
    let decoded = urlx::html_unescape(&complete);
    // Unknown entities are returned unchanged by the decoder.
    (decoded != complete).then_some((prefix, decoded))
}

fn is_root_or_absolute(r: &str) -> bool {
    if r.starts_with('/') {
        return true;
    }
    let bytes = r.as_bytes();
    bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"http")
}

/// Upstream's `<base href>` detection: an absolute URL inside a `base ... href` tag.
fn upstream_base_href(html: &str) -> Option<String> {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r#"base.{1,5}href.{1,5}(http.+?//[^\s]+?)["'‘“]"#).expect("valid regex")
    });
    re.captures(html).map(|c| c[1].to_string())
}

/// `\/` -> `/` when present (JSON-escaped strings).
fn unescape_slashes(text: &str) -> Cow<'_, str> {
    if text.contains("\\/") {
        Cow::Owned(text.replace("\\/", "/"))
    } else {
        Cow::Borrowed(text)
    }
}

/// `0; url=/next`, `0; URL='/next'`
fn refresh_url(content: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let idx = lower.find("url=")?;
    let target = content[idx + 4..].trim().trim_matches(['"', '\'']).trim();
    (!target.is_empty()).then(|| target.to_string())
}

fn parse_srcset(value: &str) -> Vec<String> {
    value
        .split(',')
        .filter_map(|candidate| candidate.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

/// Content type without parameters, lower-case.
fn essence(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Guess the document kind from the URL extension, then the declared type, then
/// the content. The URL extension wins because servers often ship `.js` as
/// `text/html` or `application/octet-stream`.
pub fn detect_kind(url: &str, content_type: Option<&str>, text: &str) -> DocKind {
    match url_extension(url).as_deref() {
        Some("js" | "mjs" | "cjs") => return DocKind::Js,
        Some("css") => return DocKind::Css,
        Some("map") => return DocKind::Map,
        Some("html" | "htm" | "xhtml") => return DocKind::Html,
        _ => {}
    }
    let declared = content_type.map(essence);
    let e = declared.as_deref().unwrap_or("");
    let looks_like_map = || {
        text.contains("\"sources\"")
            && (text.contains("\"mappings\"") || text.contains("\"sourcesContent\""))
    };
    if e.starts_with("text/html") || e == "application/xhtml+xml" {
        return DocKind::Html;
    }
    if matches!(
        e,
        "application/javascript"
            | "text/javascript"
            | "application/x-javascript"
            | "application/ecmascript"
            | "text/ecmascript"
            | "module"
    ) {
        return DocKind::Js;
    }
    if e == "text/css" {
        return DocKind::Css;
    }
    if e == "application/json" || e.ends_with("+json") {
        return if looks_like_map() {
            DocKind::Map
        } else {
            DocKind::Json
        };
    }
    if looks_like_map() && text.trim_start().starts_with('{') {
        return DocKind::Map;
    }
    sniff(text)
}

/// The extension of a URL's last path segment, lowercased.
fn url_extension(url: &str) -> Option<String> {
    let path = url::Url::parse(url).ok()?.path().to_ascii_lowercase();
    path.rsplit('/')
        .next()?
        .rsplit_once('.')
        .map(|(_, e)| e.to_string())
}

fn sniff(text: &str) -> DocKind {
    let head: String = text
        .trim_start_matches('\u{feff}')
        .trim_start()
        .chars()
        .take(2048)
        .collect();
    let lower = head.to_ascii_lowercase();
    if head.starts_with('<')
        && [
            "<html",
            "<!doctype",
            "<body",
            "<head",
            "<script",
            "<div",
            "<meta",
            "<title",
            "<link",
        ]
        .iter()
        .any(|tag| lower.contains(tag))
    {
        return DocKind::Html;
    }
    if !head.starts_with('<')
        && [
            "function ",
            "=>",
            "import ",
            "export ",
            "var ",
            "const ",
            "let ",
            "module.exports",
            "(function(",
            "!function(",
        ]
        .iter()
        .any(|token| lower.contains(token))
    {
        return DocKind::Js;
    }
    DocKind::Text
}

// --- DOM selectors ---------------------------------------------------------

struct Dom {
    refs: Selector,
    data: Selector,
    meta: Selector,
    style: Selector,
    styled: Selector,
    base: Selector,
    /// Inline scripts, for the AST pass.
    #[cfg(feature = "ast")]
    script: Selector,
}

fn dom() -> &'static Dom {
    static DOM: OnceLock<Dom> = OnceLock::new();
    DOM.get_or_init(|| {
        let sel = |s: &str| Selector::parse(s).expect("static selector");
        Dom {
            refs: sel(
                "a[href],a[ping],area[href],link[href],iframe[src],frame[src],script[src],form[action],object[data],embed[src],portal[src],img[src],img[srcset],source[src],source[srcset],video[src],video[poster],audio[src],track[src],input[src],input[formaction],button[formaction],use[href],image[href]",
            ),
            data: sel(
                "[data-url],[data-href],[data-src],[data-api],[data-endpoint],[data-action],[data-path],[data-link],[data-route],[data-remote],[data-target-url],[data-redirect]",
            ),
            meta: sel("meta[content]"),
            style: sel("style"),
            styled: sel("[style]"),
            base: sel("base[href]"),
            #[cfg(feature = "ast")]
            script: sel("script"),
        }
    })
}

/// A `<script type>` that holds JavaScript: none, `module` or a JavaScript
/// MIME type (not `importmap`, `application/json`, `text/template` ...).
#[cfg(feature = "ast")]
fn is_script_type(t: &str) -> bool {
    matches!(
        essence(t).as_str(),
        "" | "module"
            | "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "application/ecmascript"
    )
}

const DATA_ATTRS: &[&str] = &[
    "data-url",
    "data-href",
    "data-src",
    "data-api",
    "data-endpoint",
    "data-action",
    "data-path",
    "data-link",
    "data-route",
    "data-remote",
    "data-target-url",
    "data-redirect",
];

const META_URL_KEYS: &[&str] = &[
    "og:url",
    "og:image",
    "og:image:url",
    "og:audio",
    "og:audio:url",
    "og:video",
    "og:video:url",
    "og:video:secure_url",
    "twitter:url",
    "twitter:image",
    "twitter:image:url",
    "twitter:player",
    "thumbnail",
    "thumbnail_url",
];

fn attrs_for(tag: &str) -> &'static [&'static str] {
    match tag {
        "a" => &["href", "ping"],
        "area" | "use" | "image" | "link" => &["href"],
        "form" => &["action"],
        "object" => &["data"],
        "img" | "source" => &["src", "srcset"],
        "video" => &["src", "poster"],
        "input" => &["src", "formaction"],
        "button" => &["formaction"],
        "script" | "iframe" | "frame" | "embed" | "portal" | "audio" | "track" => &["src"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    /// The built-in rules, owned by a test-local static.
    fn rules() -> &'static RuleSet {
        static RULES: OnceLock<crate::config::Config> = OnceLock::new();
        &RULES.get_or_init(crate::config::Config::builtin).rules
    }

    fn refs(list: &[FoundRef]) -> Vec<&str> {
        list.iter().map(|r| r.reference.as_str()).collect()
    }

    fn html_doc(text: &str) -> Document<'_> {
        Document {
            url: "http://h/a/page.html",
            content_type: Some("text/html; charset=utf-8"),
            text,
        }
    }

    fn js_doc(text: &str) -> Document<'_> {
        Document {
            url: "http://h/js/app.js",
            content_type: Some("application/javascript"),
            text,
        }
    }

    #[test]
    fn kind_detection() {
        assert_eq!(
            detect_kind("http://h/static/js/app.js", Some("text/html"), "x"),
            DocKind::Js
        );
        assert_eq!(detect_kind("http://h/a/b.css", None, ""), DocKind::Css);
        assert_eq!(
            detect_kind(
                "http://h/app.js.map",
                Some("application/octet-stream"),
                "{}"
            ),
            DocKind::Map
        );
        assert_eq!(
            detect_kind("http://h/", Some("text/html"), "<html></html>"),
            DocKind::Html
        );
        assert_eq!(
            detect_kind("http://h/api/user", Some("application/json"), "{}"),
            DocKind::Json
        );
        assert_eq!(
            detect_kind(
                "http://h/x",
                Some("application/json"),
                "{\"version\":3,\"sources\":[],\"mappings\":\"\"}"
            ),
            DocKind::Map
        );
        assert_eq!(
            detect_kind("http://h/x", Some("application/octet-stream"), "var a = 1;"),
            DocKind::Js
        );
        assert_eq!(
            detect_kind(
                "http://h/x",
                Some("application/octet-stream"),
                "<!doctype html><title>t</title>"
            ),
            DocKind::Html
        );
        assert_eq!(detect_kind("http://h/x", None, "just text"), DocKind::Text);
    }

    #[test]
    fn upstream_rules_alone_match_upstream() {
        let html = r#"<a href="/a/b">x</a> <script src="/static/js/app.js"></script> <a href=/unquoted/path>y</a> <iframe src="/frame.html"></iframe> <a href="/search?q=1&amp;id=2">z</a>"#;
        let found = Extractor::new(rules())
            .upstream_only()
            .extract(&html_doc(html));
        assert_eq!(refs(&found.js), ["/static/js/app.js"]);
        // The upstream `href` rule also accepts unquoted values, and its character
        // class stops at `;`, so `&amp;id=2` is cut down to `&amp`.
        assert_eq!(
            refs(&found.urls),
            ["/a/b", "/frame.html", "/unquoted/path", "/search?q=1&amp"]
        );
        assert_eq!(found.title, None);
    }

    #[test]
    fn dom_pass_adds_what_regex_misses() {
        let html = r#"<html><head><title>T &amp; U</title><base href="/app/"><meta http-equiv="refresh" content="0; url=/next">
            <meta property="og:image" content="/img/og.png"><style>a{background:url('/bg.png')}</style></head>
            <body><a href=/unquoted/path>y</a> <iframe src="/frame.html"></iframe> <a href="/search?q=1&amp;id=2">z</a>
            <div data-url="/api/toggle" style="background:url(/bg2.png)"></div>
            <img srcset="/a.png 1x, /b.png 2x" src="/c.png"><a ping="/track1 /track2">p</a></body></html>"#;
        let found = Extractor::new(rules()).extract(&html_doc(html));
        let urls = refs(&found.urls);
        for u in [
            "/unquoted/path",
            "/frame.html",
            "/search?q=1&id=2",
            "/api/toggle",
            "/next",
            "/bg.png",
            "/c.png",
            "/a.png",
            "/b.png",
            "/track1",
            "/track2",
        ] {
            assert!(urls.contains(&u), "missing {u}: {urls:?}");
        }
        // The complete URL is known, so the form cut at `;` by the rule is dropped.
        assert!(!urls.contains(&"/search?q=1&amp"), "{urls:?}");
        assert_eq!(found.title.as_deref(), Some("T & U"));
        assert_eq!(found.base_href.as_deref(), Some("/app/"));
    }

    /// The references found with `origin`.
    #[cfg(feature = "ast")]
    fn with_origin(list: &[FoundRef], origin: LinkOrigin) -> Vec<&str> {
        list.iter()
            .filter(|r| r.origin == origin)
            .map(|r| r.reference.as_str())
            .collect()
    }

    #[cfg(feature = "ast")]
    #[test]
    fn ast_pass_reads_what_the_heuristics_cannot() {
        fn ast(list: &[FoundRef]) -> Vec<&str> {
            with_origin(list, LinkOrigin::Ast)
        }
        let js = "fetch(\"/api/\" + \"users\");\nconst BASE = \"/v2\";\nfetch(`${BASE}/me`);\nfetch('/plain');\nimport x from \"./util\";\nconst cfg = { api: \"/cfg\" };\n$.get(cfg.api);\nfetch(\"/api/\" + version);\n";
        let found = Extractor::new(rules()).extract(&js_doc(js));
        // Only what the rules and the heuristics miss carries the AST origin:
        // the rules already take every quoted `"/..."` literal.
        assert_eq!(ast(&found.urls), ["/api/users", "/v2/me"]);
        assert!(ast(&found.js).is_empty());
        assert_eq!(with_origin(&found.urls, LinkOrigin::Heuristic), ["/me"]);
        assert_eq!(with_origin(&found.js, LinkOrigin::Heuristic), ["./util"]);

        // Upstream parity mode has no AST pass.
        let found = Extractor::new(rules()).upstream_only().extract(&js_doc(js));
        assert!(ast(&found.urls).is_empty() && ast(&found.js).is_empty());

        // A TypeScript source without a JavaScript keyword is text to the
        // kind detection; the pass reads it by extension, as TypeScript.
        let ts = Document {
            url: "http://h/src/a.TS",
            content_type: Some("text/plain"),
            text: "interface C { url: string }\nfetch(\"/ts\" + \"/x\");",
        };
        assert_eq!(ts.kind(), DocKind::Text);
        let found = Extractor::new(rules()).extract(&ts);
        assert_eq!(ast(&found.urls), ["/ts/x"]);
        // Other text is left alone, whatever it holds.
        let other = Document {
            url: "http://h/a/b.txt",
            content_type: None,
            text: "fetch(\"/t\" + \"/x\");",
        };
        let found = Extractor::new(rules()).extract(&other);
        assert!(ast(&found.urls).is_empty());

        // Inline scripts of an HTML page: JavaScript and modules, not JSON
        // data blocks (`importmap`, `application/json`).
        let html = r#"<html><body><script>fetch("/a" + "/b");</script>
            <script type="module">import x from "./m"; fetch(`/c/${x}`); const u = "/d"; fetch(u + "/e");</script>
            <script type="application/json">{"x": fetch("/f" + "/g")}</script>
            <script type="importmap">{"imports": {"a": fetch("/h" + "/i")}}</script>
            <script src="/s.js"></script></body></html>"#;
        let found = Extractor::new(rules()).extract(&html_doc(html));
        assert_eq!(ast(&found.urls), ["/a/b", "/d/e"]);
        assert!(ast(&found.js).is_empty());
    }

    #[test]
    fn merging_the_rendered_page_adds_what_is_new() {
        let plain = Extractor::new(rules()).extract(&html_doc(
            r#"<title>加载中</title><a href="/a">a</a><p>13800138000</p>"#,
        ));
        let rendered = Extractor::new(rules()).extract(&html_doc(
            r#"<title>控制台</title><a href="/a">a</a><a href="/b">b</a><p>13800138000</p>"#,
        ));
        let mut found = plain;
        found.merge(rendered.clone());
        // The title the script set, each reference and each hit once, the
        // ones only the rendered page has added.
        assert_eq!(found.title.as_deref(), Some("控制台"));
        let mut urls = refs(&found.urls);
        urls.sort();
        assert_eq!(urls, ["/a", "/b"]);
        assert_eq!(found.info.len(), 1);
        // Merging the rendered page again changes nothing.
        found.merge(rendered);
        assert_eq!(found.info.len(), 1);
        assert_eq!(found.urls.len(), 2);
        assert_eq!(found.title.as_deref(), Some("控制台"));
    }

    #[test]
    fn truncated_entity_forms() {
        let html = r#"<a href="/s?q=1&amp;id=2">x</a> <a href="/p?x=1&lt;2&amp;y=3">y</a>"#;
        let found = Extractor::new(rules()).extract(&html_doc(html));
        let urls = refs(&found.urls);
        for u in ["/s?q=1&id=2", "/p?x=1<2&y=3"] {
            assert!(urls.contains(&u), "missing {u}: {urls:?}");
        }
        assert!(
            !urls
                .iter()
                .any(|u| u.ends_with("&amp") || u.ends_with("&lt")),
            "{urls:?}"
        );
        // Without the extended passes the cut-off form is all there is.
        let found = Extractor::new(rules())
            .upstream_only()
            .extract(&html_doc(html));
        let plain = refs(&found.urls);
        assert!(plain.contains(&"/s?q=1&amp"), "{plain:?}");
    }

    #[test]
    fn json_escaped_slashes_and_inline_scripts_are_scanned() {
        let html = r#"<html><head><script>fetch("/api/user"); const c = {"url": "\/api\/list"};</script></head><body></body></html>"#;
        let found = Extractor::new(rules()).extract(&html_doc(html));
        let urls = refs(&found.urls);
        assert!(urls.contains(&"/api/user"), "{urls:?}");
        assert!(urls.contains(&"/api/list"), "{urls:?}");
    }

    #[test]
    fn source_map_reference_and_inline_map() {
        let sources = r#"{"version":3,"sources":["src/api/user.js"],"sourcesContent":["fetch(\"/api/user\"); const owner = \"admin@example.com\";"]}"#;
        let js = format!(
            "var a=1;\n//# sourceMappingURL=data:application/json;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(sources)
        );
        let found = Extractor::new(rules()).extract(&js_doc(&js));
        assert!(refs(&found.urls).contains(&"/api/user"), "{:?}", found.urls);
        assert!(
            found
                .info
                .iter()
                .any(|h| h.category == "Email" && h.value == "admin@example.com"),
            "{:?}",
            found.info
        );
        assert_eq!(found.map_sources, ["src/api/user.js"]);

        let found =
            Extractor::new(rules()).extract(&js_doc("var a=1;\n//# sourceMappingURL=app.js.map"));
        assert_eq!(found.source_map.as_deref(), Some("app.js.map"));
        assert!(found.map_sources.is_empty());
    }

    #[test]
    fn map_document_scans_sources_content() {
        let map = r#"{"version":3,"sources":["webpack://app/src/api/user.js","../src/App.vue"],"sourcesContent":["import x from \"./util.js\"; fetch(\"/api/user\"); axios.get(\"api/list\");","export default {}"],"mappings":"AAAA"}"#;
        let doc = Document {
            url: "http://h/static/js/app.js.map",
            content_type: Some("application/json"),
            text: map,
        };
        let found = Extractor::new(rules()).extract(&doc);
        assert_eq!(refs(&found.urls), ["/api/user"]);
        assert_eq!(found.map_sources, ["/src/api/user.js", "../src/App.vue"]);
        assert_eq!(found.source_map, None);

        // Without the extended passes a map is plain text for the rules, as upstream treats it.
        let as_text = Document {
            url: "http://h/static/js/app.js.txt",
            content_type: Some("text/plain"),
            text: map,
        };
        let plain = Extractor::new(rules()).upstream_only().extract(&doc);
        assert_eq!(
            plain,
            Extractor::new(rules()).upstream_only().extract(&as_text)
        );
        assert!(plain.map_sources.is_empty());
    }

    #[test]
    fn base_href_in_both_modes() {
        let html = r#"<html><head><base href="http://h2/app/"></head><body></body></html>"#;
        assert_eq!(
            Extractor::new(rules())
                .upstream_only()
                .extract(&html_doc(html))
                .base_href
                .as_deref(),
            Some("http://h2/app/")
        );
        assert_eq!(
            Extractor::new(rules())
                .extract(&html_doc(html))
                .base_href
                .as_deref(),
            Some("http://h2/app/")
        );
    }

    #[test]
    fn refresh_url_parsing() {
        assert_eq!(refresh_url("0; url=/next").as_deref(), Some("/next"));
        assert_eq!(refresh_url("5; URL='/a b'").as_deref(), Some("/a b"));
        assert_eq!(refresh_url("30"), None);
        assert_eq!(parse_srcset("/a.png 1x, /b.png 2x"), ["/a.png", "/b.png"]);
    }

    #[test]
    fn entity_head_splitting() {
        assert_eq!(entity_head("/s?q=1&amp"), Some(("/s?q=1", "&".to_string())));
        assert_eq!(entity_head("/a&lt"), Some(("/a", "<".to_string())));
        assert_eq!(entity_head("/a&#39"), Some(("/a", "'".to_string())));
        assert_eq!(entity_head("/a&amp;"), None);
        assert_eq!(entity_head("/a&x"), None);
        assert_eq!(entity_head("/a&unknown"), None);
        assert_eq!(entity_head("&amp"), None);
        assert_eq!(entity_head("/a?b=1&c=2"), None);
        // Slicing must not panic on multi-byte characters.
        assert!(!is_root_or_absolute("中文路径"));
        assert!(is_root_or_absolute("HTTP://x"));
        assert!(is_root_or_absolute("/中文"));
    }
}
