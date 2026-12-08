//! Random input, deterministic: a small seeded generator feeds the pure
//! parts of the library - URL resolution, rule compilation, config parsing,
//! extraction and the reports - with hostile or merely odd strings, and
//!
//! - nothing may panic;
//! - whatever URL resolution produces must parse as an absolute http(s) URL,
//!   and normalizing it again must change nothing;
//! - whatever came from the site (titles, parameters, information hits) must
//!   still be text in the HTML report: no element but the report's own script
//!   and filter box, no event handler, no link but to `http(s)`; the CSV must
//!   give every field back whole; the JSON must parse.
//!
//! Every case is one seed. `URLFINDER_FUZZ_SEED=<n>` replays the seed a
//! failure message names; `URLFINDER_FUZZ_ITERS=<n>` runs more cases than
//! the default [`ITERS`] (about a second per test).

use scraper::{Html, Selector};
use url::Url;
use urlfinder_rs::config::{Config, RawConfig};
use urlfinder_rs::extract::{Document, Extractor};
use urlfinder_rs::model::{InfoHit, InfoRecord, Link, LinkKind, LinkOrigin, TargetResult};
use urlfinder_rs::output::{self, Format, Report, ReportOptions};
use urlfinder_rs::rules::Rule;
use urlfinder_rs::urlx::{self, Base, Resolver};

/// Cases per test by default.
const ITERS: u64 = 1_000;

/// Pieces an odd or hostile URL is glued from.
const URL_BITS: &[&str] = &[
    "http://",
    "https://",
    "//",
    "/",
    "./",
    "../",
    "...",
    "?",
    "#",
    "&",
    "=",
    "%",
    "%41",
    "%e4%b8%ad",
    "%ff",
    "%00",
    "%2f",
    "@",
    ":",
    ":80",
    ":8080",
    "[::1]",
    "127.0.0.1",
    "example.com",
    "a.b.c.d",
    "-",
    "..",
    "user:pass@",
    "~",
    "*",
    "!",
    "$",
    "'",
    "(",
    ")",
    "+",
    ",",
    ";",
    "中文",
    "例え",
    "тест",
    "مثال",
    " ",
    "\t",
    "\n",
    "\r",
    "\0",
    "\u{7f}",
    "\u{feff}",
    "\\",
    "«",
    "»",
    "",
    "",
];

/// Markup a hostile page may carry.
const HTML_BITS: &[&str] = &[
    "<a href=\"",
    "\">",
    "</a>",
    "<script>",
    "</script>",
    "<img src=x onerror=",
    "javascript:",
    "data:",
    "&amp;",
    "&lt;",
    "&#x41;",
    "&#0;",
    "&notin;",
    "&",
    "<",
    ">",
    "\"",
    "'",
    "<!--",
    "-->",
    "<![CDATA[",
    "]]>",
    "<style>",
    "</style>",
    "<base href=",
    "<iframe src=",
    "<form action=",
    "<meta http-equiv=\"refresh\" content=\"0;url=",
    "srcset=",
    "<?php",
    "${",
    "}}",
    "{{",
    "<td>",
    "</td>",
    "<tr onmouseover=",
];

/// Pieces of hostile script and source-map text.
const JS_BITS: &[&str] = &[
    "fetch(",
    "axios.get(",
    "\"",
    "'",
    "`",
    "\\",
    "\\u0041",
    "\\x41",
    "import ",
    "require(",
    "export ",
    "url:",
    "\"url\":",
    "/*",
    "*/",
    "//",
    "\n",
    "\r\n",
    "#{",
    "}",
    "{",
    "[",
    "]",
    "=>",
    ";",
    ",",
    " :",
    "http://",
    "https://",
    "/api/",
    "?a=1&b=2",
    "sourceMappingURL=",
    "//# ",
    "data:application/json;base64,",
    "{\"sources\":[",
    "sourcesContent",
    "\"version\":3",
];

/// A configuration file broken every way the YAML reader might meet.
const YAML_BITS: &[&str] = &[
    "thread: ",
    "thread: '20'",
    "- ",
    "foo",
    "\"",
    "'",
    ": ",
    "|\n  ",
    "#c",
    "[",
    "]",
    "{",
    "}",
    ",",
    "null",
    "~",
    "true",
    "50",
    "-1",
    "1e3",
    "0x10",
    "jsFind:\n",
    "urlFind:\n",
    "infoFind:\n",
    "jsFiler:\n",
    "urlFiler:\n",
    "infoFiler:\n",
    "risks:\n",
    "jsFuzzPath:\n",
    "urlSteps:\n",
    "jsSteps:\n",
    "max: ",
    "timeout: ",
    "proxy: ",
    "headers:\n",
    "\t",
    "  ",
    "\n",
    "\r\n",
    "??",
    "&a",
    "*a",
    "\\x",
    "!!binary ",
    "!<tag>",
    "\u{feff}",
    "…",
    "🙂",
];

/// Regex pieces; most become invalid patterns, the rest have to behave.
const REGEX_BITS: &[&str] = &[
    "(",
    ")",
    "(?:",
    "(?<",
    "(?P<name>",
    "[",
    "]",
    "[a-z]",
    "[^",
    "{",
    "}",
    "{1,2}",
    "{,3}",
    "*",
    "+",
    "?",
    "??",
    ".",
    "^",
    "$",
    "|",
    "\\",
    "\\d",
    "\\w",
    "\\s",
    "\\b",
    "\\p{L}",
    "\\p{Han}",
    "(?i)",
    "(?-i)",
    "(?s)",
    "(?m)",
    "(?x)",
    "(?U)",
    "\\Q",
    "\\E",
    "\\k<",
    "(?=",
    "(?!",
    "(?<=",
    "(?<!",
    "a",
    "z",
    "0",
    "9",
    "-",
    "&&",
    "[[:alpha:]]",
    "(?#comment)",
    "\\1",
    "(*FAIL)",
    "(?<name",
    "[a-",
    "{1000000}",
    "x{2}",
    "(?P<n>a)(?P=n)",
    "\\p{Foo}",
    "(a+)+",
    "$",
    "b",
    "\\u0041",
    "\\x{",
];

/// Hosts and document URLs the extraction cases are run on.
const DOC_URLS: &[&str] = &[
    "http://example.com/",
    "https://sub.example.com:8443/dir/page.html?a=1#x",
    "http://127.0.0.1:8080/app/",
    "https://用户.中国/目录/",
    "http://example.com/static/js/app.js",
    "https://example.com/api/things.json",
    "http://example.com/style.css",
    "https://example.com/app.js.map",
];

const CONTENT_TYPES: &[&str] = &[
    "text/html; charset=utf-8",
    "application/javascript",
    "text/css",
    "application/json",
    "application/json; charset=utf-8",
    "text/plain",
    "",
    "application/octet-stream",
    "text/html;charset=gbk",
    "x/<script>",
];

const BASES: &[&str] = &[
    "http://a.example/dir/page?x=1",
    "https://[::1]:8443/x%20y/",
    "http://user:pass@用户.中国:80/",
    "https://a.example/",
];

/// `-b` values, empty for none.
const CLI_BASES: &[&str] = &["", "http://cli.example/base/", "https://other.example"];

/// The seeds to run: one named seed, more than the default, or the default.
fn seeds() -> Vec<u64> {
    if let Some(seed) = std::env::var("URLFINDER_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        return vec![seed];
    }
    let count = std::env::var("URLFINDER_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(ITERS);
    (0..count).collect()
}

/// splitmix64: a few lines, the same numbers on every platform.
struct Rng {
    state: u64,
    seed: u64,
}

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng { state: seed, seed }
    }

    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `n` (`n` > 0).
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap_or(0)
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    /// Up to `max` pieces of `parts`, every third one a random character.
    fn text(&mut self, parts: &[&str], max: usize) -> String {
        let mut out = String::new();
        for _ in 0..self.below(max + 1) {
            if self.chance(70) {
                // Indexed straight: the piece is a `&str` already. Through
                // `pick` it would be a `&&str` that rust-analyzer misreads.
                out.push_str(parts[self.below(parts.len())]);
            } else {
                out.push(self.any_char());
            }
        }
        out
    }

    /// A character from somewhere: ASCII, Latin-1, Hebrew, a combining mark,
    /// a CJK ideograph, an emoji, a full-width form.
    fn any_char(&mut self) -> char {
        let &(first, count) = self.pick(&[
            (0u32, 0x80u32),
            (0x80, 0x500),
            (0x590, 0x80),
            (0x300, 0x100),
            (0x4E00, 0x3000),
            (0x1F300, 0x100),
            (0xFF00, 0x100),
        ]);
        char::from_u32(first + u32::try_from(self.below(count as usize)).unwrap_or(0))
            .unwrap_or('?')
    }

    /// Fails naming the seed and the input, so the case replays.
    fn expect(&self, ok: bool, input: &str, what: &str) {
        assert!(ok, "seed {}: {what}: {input:?}", self.seed);
    }
}

/// What every resolution promises: an absolute http(s) URL in normal form,
/// or nothing.
fn normalized(rng: &Rng, url: Option<String>, input: &str) {
    if let Some(url) = url {
        let parsed = Url::parse(&url).ok();
        let ok = parsed
            .as_ref()
            .is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
            && urlx::normalize(&url).as_deref() == Some(url.as_str());
        rng.expect(
            ok,
            &format!("{input:?} -> {url}"),
            "not an absolute http(s) URL in normal form",
        );
    }
}

#[test]
fn urls_resolve_or_refuse() {
    let hostile = [URL_BITS, HTML_BITS].concat();
    for seed in seeds() {
        let mut rng = Rng::new(seed);
        let input = rng.text(&hostile, 24);
        normalized(&rng, urlx::normalize(&input), &input);
        for base in BASES {
            normalized(&rng, urlx::join(base, &input), &input);
            let Some(page) = Base::from_url(base) else {
                continue;
            };
            for cli in CLI_BASES {
                let cli = (!cli.is_empty()).then_some(*cli);
                let resolver = Resolver::for_page(&page, cli);
                for kind in [LinkKind::Url, LinkKind::Js] {
                    normalized(&rng, resolver.resolve(&input, kind), &input);
                }
            }
        }
        // The readers only read.
        urlx::display_url(&input);
        urlx::percent_decode(&input);
        urlx::endpoint_key(&input);
        urlx::registrable_host(&input);
        urlx::registrable_domain(&input);
        urlx::host_only(&input);
        urlx::host_with_port(&input);
        urlx::host_of(&input);
        urlx::belongs_to_host(&input, &input);
        urlx::path_with_query(&input);
        urlx::path_dir(&input);
        urlx::strip_fragment(&input);
        urlx::is_risk_url(&input, std::slice::from_ref(&input));
        urlx::looks_like_bare_host(&input);
        urlx::reference_scheme(&input);
        urlx::is_non_fetchable(&input);
        urlx::is_js_reference(&input);
        urlx::html_title(&input);
        urlx::html_unescape(&input);
    }
}

#[test]
fn rules_compile_or_refuse() {
    let text_bits = [URL_BITS, JS_BITS, HTML_BITS].concat();
    let rules = Config::builtin().rules;
    for seed in seeds() {
        let mut rng = Rng::new(seed);
        let pattern = rng.text(REGEX_BITS, 14);
        let text = rng.text(&text_bits, 30);
        if let Ok(rule) = Rule::new(&pattern) {
            rule.is_fancy();
            rule.as_str();
            rule.capture_count();
            rule.is_match(&text);
            rule.matches_host(&text);
            for found in rule.find_all(&text) {
                rng.expect(
                    found.groups.first() == Some(&Some(found.full)),
                    &format!("{pattern:?} on {text:?}"),
                    "group 0 is not the whole match",
                );
                found.captured();
            }
        }
        // The built-in rules over the same text.
        rules.find_js(&text);
        rules.find_urls(&text);
        rules.find_info(&text);
        rules.js_allowed(&text);
        rules.url_allowed(&text);
        rules.allowed(LinkKind::Url, &text);
    }
}

#[test]
fn config_parses_or_refuses() {
    for seed in seeds() {
        let mut rng = Rng::new(seed);
        let yaml = rng.text(YAML_BITS, 40);
        if let Ok(raw) = RawConfig::parse(&yaml) {
            let _ = Config::from_raw(raw, None);
        }
    }
    // The generated default is a valid configuration.
    let raw = RawConfig::parse(&urlfinder_rs::config::default_yaml()).unwrap();
    assert!(Config::from_raw(raw, None).is_ok());
}

#[test]
fn extraction_survives_any_document() {
    let bits = [HTML_BITS, JS_BITS, URL_BITS].concat();
    let rules = Config::builtin().rules;
    let extended = Extractor::new(&rules);
    let plain = Extractor::new(&rules).upstream_only();
    for seed in seeds() {
        let mut rng = Rng::new(seed);
        let text = rng.text(&bits, 60);
        let url = *rng.pick(DOC_URLS);
        let content_type = *rng.pick(CONTENT_TYPES);
        let doc = Document {
            url,
            content_type: Some(content_type),
            text: &text,
        };
        doc.kind();
        let page = Base::from_url(url).unwrap();
        let resolver = Resolver::for_page(&page, None);
        for extractor in [&extended, &plain] {
            let found = extractor.extract(&doc);
            for (refs, kind) in [(&found.js, LinkKind::Js), (&found.urls, LinkKind::Url)] {
                for r in refs {
                    normalized(&rng, resolver.resolve(&r.reference, kind), &r.reference);
                }
            }
            let extras = found
                .base_href
                .iter()
                .chain(&found.source_map)
                .chain(&found.map_sources);
            for extra in extras {
                normalized(
                    &rng,
                    resolver.resolve(extra, LinkKind::Url),
                    &format!("extra {extra:?} in {text:?}"),
                );
            }
        }
    }
}

/// Links, fuzz hits and information hits with hostile text in every column.
fn hostile_result(rng: &mut Rng) -> TargetResult {
    let hostile = [HTML_BITS, JS_BITS, URL_BITS].concat();
    let mut result = TargetResult::new(rng.text(&hostile, 10), rng.text(&hostile, 4));
    let kinds = [LinkKind::Url, LinkKind::Js];
    let origins = [
        LinkOrigin::Rule,
        LinkOrigin::Dom,
        LinkOrigin::Heuristic,
        LinkOrigin::SourceMap,
        LinkOrigin::Fuzz,
        LinkOrigin::Passive,
    ];
    for i in 0..rng.below(12) {
        let url = match rng.below(3) {
            0 => format!("http://h.example/{i}"),
            1 => urlx::normalize(&rng.text(URL_BITS, 10)).unwrap_or_default(),
            _ => rng.text(&hostile, 8),
        };
        let mut link = Link::new(
            url.clone(),
            url,
            kinds[rng.below(kinds.len())],
            rng.text(&hostile, 8),
        );
        link.origin = origins[rng.below(origins.len())];
        link.title = rng.text(&hostile, 8);
        link.redirect = rng.text(&hostile, 8);
        link.status = rng.text(&["200", "302", "timeout", "疑似危险路由", "<script>"], 3);
        link.size = rng.text(&["123", "", "-1", "<x>"], 2);
        link.depth = u8::try_from(rng.below(4)).unwrap_or(0);
        if rng.chance(25) {
            result.fuzz.push(link);
        } else {
            result.links.push(link);
        }
    }
    for _ in 0..rng.below(4) {
        let hits = (0..rng.below(5))
            .map(|_| InfoHit {
                category: rng.text(&hostile, 5),
                value: rng.text(&hostile, 8),
            })
            .collect();
        result.infos.push(InfoRecord {
            source: rng.text(&hostile, 8),
            hits,
        });
    }
    result.refresh_domains();
    result.unique_endpoints();
    Link::sort_by_status(&mut result.links);
    result
}

#[test]
fn reports_keep_the_site_as_text() {
    let meta = output::ReportMeta {
        target: "http://target.example/",
        tool: "URLFinder-rs test",
        generated: "1970-01-01 00:00:00 UTC",
    };
    let hostile = [HTML_BITS, JS_BITS].concat();
    for seed in seeds() {
        let mut rng = Rng::new(seed);
        let result = hostile_result(&mut rng);
        let mut options = vec![
            ReportOptions {
                verified: false,
                fuzzed: true,
                only: None,
            },
            ReportOptions {
                verified: true,
                fuzzed: true,
                only: None,
            },
        ];
        // `-d` with a hostile pattern that compiles.
        let pattern = rng.text(&hostile, 6);
        let rule = Rule::new(&pattern).ok();
        if let Some(rule) = &rule {
            options.push(ReportOptions {
                verified: true,
                fuzzed: false,
                only: Some((pattern.as_str(), rule)),
            });
        }
        for opts in options {
            let report = Report::build(&result, opts);
            report.domain_groups();
            report.link_count();
            let json = Format::Json.render(&report, &meta);
            let ok = serde_json::from_str::<serde_json::Value>(&json).is_ok();
            rng.expect(ok, &json, "the JSON report does not parse");
            let csv = Format::Csv.render(&report, &meta);
            csv_gives_fields_back(&rng, &csv, &report);
            let html = Format::Html.render(&report, &meta);
            html_is_inert(&rng, &html, &report);
            Format::Txt.render(&report, &meta);
        }
        // `-o` names: anything, anywhere.
        output::destinations(&rng.text(&hostile, 8), &rng.text(&hostile, 4));
        Format::from_path(&rng.text(&["out", ".", "json", "JSON", "html", "a.b.c", "\0"], 4));
    }
}

/// RFC 4180 rows, as Go's `encoding/csv` reads them.
fn csv_rows(csv: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = csv.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
        } else if c == '"' && field.is_empty() {
            quoted = true;
        } else if c == ',' {
            row.push(std::mem::take(&mut field));
        } else if c == '\n' {
            row.push(std::mem::take(&mut field));
            rows.push(std::mem::take(&mut row));
        } else {
            field.push(c);
        }
    }
    if !row.is_empty() || !field.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

/// Every link is a row whose columns are its fields, whole.
fn csv_gives_fields_back(rng: &Rng, csv: &str, report: &Report) {
    let rows = csv_rows(csv);
    for link in report.links().chain(&report.fuzz) {
        let width = if report.verified { 6 } else { 2 };
        let found = rows.iter().any(|row| {
            row.len() == width
                && row[0] == link.url
                && row[width - 1] == link.source
                && (!report.verified
                    || (row[1] == link.status
                        && row[2] == link.size
                        && (link.is_js() || row[3] == link.title)
                        && row[4] == link.redirect))
        });
        rng.expect(found, &link.url, "a link the CSV does not give back whole");
    }
}

/// No element nor handler but the report's own, no link but to `http(s)`,
/// and every field of every link readable somewhere on the page.
fn html_is_inert(rng: &Rng, html: &str, report: &Report) {
    let doc = Html::parse_document(html);
    let selector = |css: &str| Selector::parse(css).unwrap();
    let active = selector("iframe, object, embed, base, form, link, meta[http-equiv]");
    rng.expect(
        doc.select(&active).count() == 0,
        html,
        "markup from the site became an element",
    );
    // The page's own script is a constant and it has one filter box. A
    // report of nothing holds exactly that much, so the two must agree.
    let page = |doc: &Html| {
        let scripts: Vec<String> = doc
            .select(&selector("script"))
            .map(|s| {
                rng.expect(
                    s.value().attrs().next().is_none(),
                    html,
                    "a script with attributes is not the report's own",
                );
                s.text().collect()
            })
            .collect();
        (scripts, doc.select(&selector("input")).count())
    };
    let empty = Html::parse_document(&output::render_html(
        &Report::default(),
        &output::ReportMeta::default(),
    ));
    rng.expect(
        page(&doc) == page(&empty),
        html,
        "active elements beyond the report's own script and filter box",
    );
    for el in doc.select(&selector("*")) {
        for (name, value) in el.value().attrs() {
            let ok = !name.starts_with("on")
                && (!matches!(name, "href" | "src" | "action" | "formaction")
                    || value.starts_with("http://")
                    || value.starts_with("https://"));
            rng.expect(
                ok,
                &format!("{name}={value}"),
                "an attribute from the site became live",
            );
        }
    }
    let text: String = doc.root_element().text().collect();
    for link in report.links().chain(&report.fuzz) {
        // What the table shows: URL and Source always, Redirect and (for
        // pages) Title with `-s`. The parser drops NUL and folds `\r\n`;
        // such strings are not compared.
        let mut fields = vec![&link.url, &link.source];
        if report.verified {
            fields.push(&link.redirect);
            if !link.is_js() {
                fields.push(&link.title);
            }
        }
        for field in fields {
            if field.contains(['\0', '\r']) {
                continue;
            }
            rng.expect(
                text.contains(field.as_str()),
                field,
                "a field the HTML report does not show as text",
            );
        }
    }
}
