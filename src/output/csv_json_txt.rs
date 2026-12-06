//! The CSV and JSON files (upstream's layouts) and the plain-text file.

use std::fmt::Write;

use super::{render_console, Report, Style};
use crate::model::Link;

/// The report as CSV, row for row upstream's file:
///
/// ```text
/// url,Status,Size,Title,Redirect,Source
/// 1 JS to example.com
/// http://example.com/app.js,200,1234,,,http://example.com/
///
/// 2 URL to example.com
/// http://example.com/,200,1234,Home,,http://example.com/
/// ```
///
/// Without `-s` the columns are `url,Source`. A section starts with a blank
/// row and its heading (`2 URL to Other`); script rows leave the title
/// empty. Information hits are rows `value,,,,source` under the name of
/// their category.
pub fn render_csv(report: &Report) -> String {
    let mut csv = Csv::default();
    let full = report.verified;
    csv.row(if full {
        &["url", "Status", "Size", "Title", "Redirect", "Source"]
    } else {
        &["url", "Source"]
    });
    csv.section(
        &report.js,
        &format!("{} JS to {}", report.js.len(), report.owner),
        full,
        false,
    );
    if report.split {
        csv.blank();
        csv.section(
            &report.js_other,
            &format!("{} JS to Other", report.js_other.len()),
            full,
            false,
        );
    }
    csv.blank();
    csv.section(
        &report.url,
        &format!("{} URL to {}", report.url.len(), report.owner),
        full,
        true,
    );
    if report.split {
        csv.blank();
        csv.section(
            &report.url_other,
            &format!("{} URL to Other", report.url_other.len()),
            full,
            true,
        );
    }
    if report.fuzzed {
        csv.blank();
        csv.section(
            &report.fuzz,
            &format!("{} URL to Fuzz", report.fuzz.len()),
            full,
            true,
        );
    }
    csv.blank();
    csv.row(&[&format!("{} Domain", report.domains.len())]);
    for domain in &report.domains {
        csv.row(&[domain]);
    }
    for group in &report.infos {
        csv.blank();
        csv.row(&[&group.name]);
        for (value, source) in &group.hits {
            csv.row(&[value, "", "", "", source]);
        }
    }
    csv.0
}

/// CSV text with the quoting of Go's `encoding/csv` (upstream's): a field is
/// put in quotes when it contains a comma, a quote or a line break, is `\.`,
/// or starts with a space. Rows end with `\n`.
#[derive(Default)]
struct Csv(String);

impl Csv {
    fn row(&mut self, fields: &[&str]) {
        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                self.0.push(',');
            }
            if needs_quotes(field) {
                self.0.push('"');
                for c in field.chars() {
                    self.0.push(c);
                    if c == '"' {
                        self.0.push('"');
                    }
                }
                self.0.push('"');
            } else {
                self.0.push_str(field);
            }
        }
        self.0.push('\n');
    }

    fn blank(&mut self) {
        self.row(&[""]);
    }

    /// A heading row (`1 JS to example.com`) and the links below it.
    /// `full` is `-s` (all six columns), `title` whether a link's title has
    /// its own column (upstream leaves it empty for scripts).
    fn section(&mut self, links: &[Link], heading: &str, full: bool, title: bool) {
        self.row(&[heading]);
        for link in links {
            let title = if title { link.title.as_str() } else { "" };
            if full {
                self.row(&[
                    &link.url,
                    &link.status,
                    &link.size,
                    title,
                    &link.redirect,
                    &link.source,
                ]);
            } else {
                self.row(&[&link.url, &link.source]);
            }
        }
    }
}

fn needs_quotes(field: &str) -> bool {
    field == "\\."
        || field.contains([',', '"', '\n', '\r'])
        || field.starts_with(char::is_whitespace)
}

/// The report as JSON, laid out like upstream's file, i.e. like the output
/// of Go's `json.Marshal`:
///
/// - the keys of the top-level object are sorted (`domain`, `fuzz`, `info`,
///   `js`, `jsOther`, `url`, `urlOther`), and so are those of `info`;
/// - a link is `{"Url","Status","Size","Title","Redirect","Source"}` in
///   that order;
/// - an empty list is `null`, and so is `info` without any hits.
///
/// A script that reads upstream's JSON reads this one unchanged.
pub fn render_json(report: &Report) -> String {
    let mut top: Vec<(&str, String)> = Vec::new();
    if report.split {
        top.push(("jsOther", array(&report.js_other, link_json)));
        top.push(("urlOther", array(&report.url_other, link_json)));
    }
    top.push(("js", array(&report.js, link_json)));
    top.push(("url", array(&report.url, link_json)));
    top.push(("info", info_json(report)));
    top.push(("fuzz", array(&report.fuzz, link_json)));
    top.push((
        "domain",
        array(&report.domains, |domain| json_string(domain)),
    ));
    object(top, true)
}

/// `[a, b]`, or `null` when empty (a nil slice in Go).
fn array<T>(items: &[T], render: impl Fn(&T) -> String) -> String {
    if items.is_empty() {
        return "null".to_string();
    }
    let items: Vec<String> = items.iter().map(render).collect();
    format!("[{}]", items.join(","))
}

/// A link with upstream's field names, in the order of its `mode.Link`.
fn link_json(link: &Link) -> String {
    let fields = [
        ("Url", link.url.as_str()),
        ("Status", link.status.as_str()),
        ("Size", link.size.as_str()),
        ("Title", link.title.as_str()),
        ("Redirect", link.redirect.as_str()),
        ("Source", link.source.as_str()),
    ];
    let quoted: Vec<(&str, String)> = fields
        .iter()
        .map(|&(key, value)| (key, json_string(value)))
        .collect();
    object(quoted, false)
}

/// The `info` object: upstream's five categories, `null` when a category is
/// empty, and any custom `infoFind` category. Every hit is
/// `{"<category>": value, "Source": url of the document}`.
fn info_json(report: &Report) -> String {
    if report.infos.is_empty() {
        return "null".to_string();
    }
    let hits = |group: Option<&super::InfoGroup>| match group {
        Some(group) => {
            let items: Vec<String> = group
                .hits
                .iter()
                .map(|(value, source)| {
                    object(
                        vec![
                            (group.name.as_str(), json_string(value)),
                            ("Source", json_string(source)),
                        ],
                        true,
                    )
                })
                .collect();
            format!("[{}]", items.join(","))
        }
        None => "null".to_string(),
    };
    let mut fields: Vec<(&str, String)> = Vec::new();
    for (_, label) in super::INFO_ORDER {
        let group = report.infos.iter().find(|group| group.name == label);
        fields.push((label, hits(group)));
    }
    let custom = |group: &&super::InfoGroup| {
        !super::INFO_ORDER
            .iter()
            .any(|(_, label)| *label == group.name.as_str())
    };
    for group in report.infos.iter().filter(custom) {
        fields.push((group.name.as_str(), hits(Some(group))));
    }
    object(fields, true)
}

/// `{ "k": v, ... }` of already rendered values. With `sorted` the keys come
/// out in Go's map order, which is simply their order as strings.
fn object(mut fields: Vec<(&str, String)>, sorted: bool) -> String {
    if sorted {
        fields.sort_by(|a, b| a.0.cmp(b.0));
    }
    let mut out = String::from("{");
    for (i, (key, value)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        json_string_into(key, &mut out);
        out.push(':');
        out.push_str(value);
    }
    out.push('}');
    out
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    json_string_into(s, &mut out);
    out
}

/// `s` as a JSON string, escaped as Go does it: on top of the mandatory
/// escapes, `<`, `>`, `&` (so the output is safe to embed in HTML) and the
/// line separators U+2028 / U+2029 become `\uXXXX`.
fn json_string_into(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The console report without colours, for `-o report.txt`.
pub fn render_text(report: &Report) -> String {
    render_console(report, &Style::plain(), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{InfoHit, InfoRecord, LinkKind, LinkOrigin, TargetResult};
    use crate::rules::Rule;
    use serde_json::json;

    fn link(key: &str, kind: LinkKind, status: u16) -> Link {
        let mut link = Link::new(
            key.to_string(),
            key.to_string(),
            kind,
            "http://example.com/",
        );
        link.record_response(status, None, 1234, None);
        link
    }

    fn hit(category: &str, value: &str) -> InfoHit {
        InfoHit {
            category: category.into(),
            value: value.into(),
        }
    }

    /// Two scripts (one on another site), two pages (one of them moved) and
    /// an e-mail address; `Report::build` sorts them when verified.
    fn result() -> TargetResult {
        let mut result = TargetResult::new("http://example.com/", "example.com");
        result
            .links
            .push(link("http://example.com/app.js", LinkKind::Js, 200));
        result
            .links
            .push(link("http://other.io/lib.js", LinkKind::Js, 404));
        let mut page = link("http://example.com/", LinkKind::Url, 200);
        page.title = "Home &amp; away".into();
        result.links.push(page);
        result.links.push(Link {
            redirect: "http://example.com/new".into(),
            status: "302".into(),
            ..link("http://example.com/old", LinkKind::Url, 200)
        });
        result.infos.push(InfoRecord {
            source: "http://example.com/app.js".into(),
            hits: vec![hit("Email", "a@b.io")],
        });
        result
    }

    fn report(verified: bool) -> Report {
        Report::build(
            &result(),
            super::super::ReportOptions {
                verified,
                fuzzed: false,
                only: None,
            },
        )
    }

    #[test]
    fn csv_quoting_like_go() {
        let mut csv = Csv::default();
        csv.row(&["a,b", "c\"d", " lead", "\\.", "line\nbreak", "", "plain"]);
        assert_eq!(
            csv.0,
            "\"a,b\",\"c\"\"d\",\" lead\",\"\\.\",\"line\nbreak\",,plain\n"
        );
        // A blank row is just a line break.
        csv.blank();
        assert!(csv.0.ends_with("plain\n\n"));
        assert!(!needs_quotes("a b") && !needs_quotes("x.y") && !needs_quotes(""));
    }

    #[test]
    fn csv_with_statuses_split_and_fuzz() {
        let mut result = result();
        result.fuzz.push(Link {
            source: "Fuzz".into(),
            origin: LinkOrigin::Fuzz,
            ..link("http://example.com/upload", LinkKind::Url, 200)
        });
        let report = Report::build(
            &result,
            super::super::ReportOptions {
                verified: true,
                fuzzed: true,
                only: None,
            },
        );
        let rows = [
            "url,Status,Size,Title,Redirect,Source",
            "1 JS to example.com",
            "http://example.com/app.js,200,1234,,,http://example.com/",
            "",
            "1 JS to Other",
            "http://other.io/lib.js,404,1234,,,http://example.com/",
            "",
            "2 URL to example.com",
            "http://example.com/,200,1234,Home &amp; away,,http://example.com/",
            "http://example.com/old,302,1234,,http://example.com/new,http://example.com/",
            "",
            "0 URL to Other",
            "",
            "1 URL to Fuzz",
            "http://example.com/upload,200,1234,,,Fuzz",
            "",
            "2 Domain",
            "example.com",
            "other.io",
            "",
            "Email",
            "a@b.io,,,,http://example.com/app.js",
        ];
        assert_eq!(render_csv(&report), rows.join("\n") + "\n");
    }

    #[test]
    fn csv_without_statuses_or_with_d() {
        let rows = [
            "url,Source",
            "1 JS to example.com",
            "http://example.com/app.js,http://example.com/",
            "",
            "1 JS to Other",
            "http://other.io/lib.js,http://example.com/",
            "",
            "2 URL to example.com",
            "http://example.com/,http://example.com/",
            "http://example.com/old,http://example.com/",
            "",
            "0 URL to Other",
            "",
            "2 Domain",
            "example.com",
            "other.io",
            "",
            "Email",
            "a@b.io,,,,http://example.com/app.js",
        ];
        assert_eq!(render_csv(&report(false)), rows.join("\n") + "\n");

        // `-d`: one group named after the pattern, no "Other" rows.
        let rule = Rule::new("example\\.com").unwrap();
        let only = super::super::ReportOptions {
            verified: true,
            fuzzed: false,
            only: Some(("example\\.com", &rule)),
        };
        let csv = render_csv(&Report::build(&result(), only));
        assert_eq!(
            csv.lines().take(4).collect::<Vec<_>>(),
            [
                "url,Status,Size,Title,Redirect,Source",
                "1 JS to example\\.com",
                "http://example.com/app.js,200,1234,,,http://example.com/",
                ""
            ]
        );
        assert!(csv.contains("\n2 URL to example\\.com\n"), "{csv}");
        assert!(!csv.contains("Other") && !csv.contains("other.io"), "{csv}");
    }

    #[test]
    fn json_matches_upstream_layout() {
        let mut result = result();
        result.fuzz.push(Link {
            source: "Fuzz".into(),
            origin: LinkOrigin::Fuzz,
            ..link("http://example.com/upload", LinkKind::Url, 200)
        });
        let report = Report::build(
            &result,
            super::super::ReportOptions {
                verified: true,
                fuzzed: true,
                only: None,
            },
        );
        let text = render_json(&report);
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            value,
            json!({
                "domain": ["example.com", "other.io"],
                "fuzz": [{"Url": "http://example.com/upload", "Status": "200", "Size": "1234", "Title": "", "Redirect": "", "Source": "Fuzz"}],
                "info": {
                    "Email": [{"Email": "a@b.io", "Source": "http://example.com/app.js"}],
                    "IDcard": null,
                    "JWT": null,
                    "Other": null,
                    "Phone": null,
                },
                "js": [{"Url": "http://example.com/app.js", "Status": "200", "Size": "1234", "Title": "", "Redirect": "", "Source": "http://example.com/"}],
                "jsOther": [{"Url": "http://other.io/lib.js", "Status": "404", "Size": "1234", "Title": "", "Redirect": "", "Source": "http://example.com/"}],
                "url": [
                    {"Url": "http://example.com/", "Status": "200", "Size": "1234", "Title": "Home &amp; away", "Redirect": "", "Source": "http://example.com/"},
                    {"Url": "http://example.com/old", "Status": "302", "Size": "1234", "Title": "", "Redirect": "http://example.com/new", "Source": "http://example.com/"},
                ],
                "urlOther": null,
            })
        );
        // Not only the same data, the same bytes as `json.Marshal`: sorted
        // keys, no spaces, `<`, `>`, `&` escaped.
        assert!(text.starts_with(r#"{"domain":["example.com","other.io"],"fuzz":[{"Url":"http://example.com/upload","#), "{text}");
        assert!(
            text.contains(r#""info":{"Email":[{"Email":"a@b.io","Source":"http://example.com/app.js"}],"IDcard":null,"JWT":null,"Other":null,"Phone":null},"js":[{"Url":"#),
            "{text}"
        );
        assert!(text.contains(r#""Title":"Home \u0026amp; away""#), "{text}");
        assert!(text.ends_with(r#""urlOther":null}"#), "{text}");
    }

    #[test]
    fn json_string_escapes_like_go() {
        assert_eq!(
            json_string("<b> & \"q\" \\ \u{2028}\u{2029} \u{1} \t \u{7f} 中文"),
            "\"\\u003cb\\u003e \\u0026 \\\"q\\\" \\\\ \\u2028\\u2029 \\u0001 \\t \u{7f} 中文\""
        );
    }

    #[test]
    fn json_empty_d_and_custom_categories() {
        let opts = super::super::ReportOptions::default();
        // Nothing found: every list is null.
        let empty = Report::build(&TargetResult::new("http://h/", "h"), opts.clone());
        assert_eq!(
            render_json(&empty),
            r#"{"domain":null,"fuzz":null,"info":null,"js":null,"jsOther":null,"url":null,"urlOther":null}"#
        );

        // Custom categories sit next to upstream's five; `Jwt` is reported as `JWT`.
        let mut result = TargetResult::new("http://h/", "h");
        result.infos.push(InfoRecord {
            source: "http://h/a.js".into(),
            hits: vec![hit("jwt", "eyJhbGci"), hit("ApiKey", "sk-1")],
        });
        let text = render_json(&Report::build(&result, opts));
        assert!(text.contains(r#""info":{"ApiKey":[{"ApiKey":"sk-1","Source":"http://h/a.js"}],"Email":null,"IDcard":null,"JWT":[{"JWT":"eyJhbGci","Source":"http://h/a.js"}],"Other":null,"Phone":null}"#), "{text}");

        // With `-d` the two "Other" keys are left out entirely.
        let rule = Rule::new("h").unwrap();
        let only = super::super::ReportOptions {
            only: Some(("h", &rule)),
            ..Default::default()
        };
        let text = render_json(&Report::build(&TargetResult::new("http://h/", "h"), only));
        assert_eq!(
            text,
            r#"{"domain":null,"fuzz":null,"info":null,"js":null,"url":null}"#
        );
    }

    #[test]
    fn text_is_the_plain_console_report() {
        let report = report(true);
        assert_eq!(
            render_text(&report),
            render_console(&report, &Style::plain(), false)
        );
    }
}
