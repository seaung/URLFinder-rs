//! The HTML report: one self-contained page with upstream's layout (a blue
//! title bar, then a card holding a table per section), built here without a
//! template engine and loading nothing from the network.
//!
//! Everything on the page comes from the scanned site, so every value is
//! escaped and only `http` / `https` values become links (upstream also
//! links whatever else it found, a `javascript:` URL included).

use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use super::Report;
use crate::model::Link;

/// What the page says about the run, besides the results.
#[derive(Debug, Clone, Default)]
pub struct ReportMeta<'a> {
    /// The target as it was given.
    pub target: &'a str,
    /// Name and version for the header, e.g. `URLFinder-rs 0.2.0`.
    pub tool: &'a str,
    /// When the report was written (see [`utc_now`]).
    pub generated: &'a str,
}

/// The page for `report`: a summary card, then one card per section in the
/// order of the console report.
pub fn render_html(report: &Report, meta: &ReportMeta) -> String {
    let mut out = String::with_capacity(16 * 1024);
    let owner = escape_html(&report.owner);
    let _ = write!(
        out,
        "<!DOCTYPE html>\n\
         <html lang=\"en\">\n\
         <head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"generator\" content=\"{}\">\n\
         <title>URLFinder Report - {owner}</title>\n\
         <style>{CSS}</style>\n\
         </head>\n\
         <body>\n\
         <header class=\"topbar\"><h1>URLFinder Report</h1><span>{owner}</span></header>\n\
         <main>\n",
        escape_html(meta.tool)
    );
    if report.truncated {
        out.push_str("<p class=\"note\">注：链接数达到 -max 上限，结果不完整</p>\n");
    }
    if report.interrupted {
        out.push_str("<p class=\"note\">注：运行被中断，结果不完整</p>\n");
    }
    summary(&mut out, report, meta);

    link_card(
        &mut out,
        report,
        &format!("JS to {}", report.owner),
        &report.js,
        false,
    );
    if report.split {
        link_card(&mut out, report, "JS to Other", &report.js_other, false);
    }
    link_card(
        &mut out,
        report,
        &format!("URL to {}", report.owner),
        &report.url,
        true,
    );
    if report.split {
        link_card(&mut out, report, "URL to Other", &report.url_other, true);
    }
    if report.fuzzed {
        link_card(&mut out, report, "URL to Fuzz", &report.fuzz, true);
    }

    // One row per host, its registrable domain first; hosts of one domain
    // follow each other, so the table reads like the console's groups.
    let domains: Vec<String> = report
        .domain_groups()
        .iter()
        .flat_map(|group| {
            group
                .hosts
                .iter()
                .map(move |host| format!("{}{}", cell(&group.domain, false), cell(host, false)))
        })
        .collect();
    card(
        &mut out,
        &count_heading("Domains", report.domains.len()),
        |out| table(out, &["Domain", "Host"], domains),
    );

    let rows: Vec<String> = report
        .infos
        .iter()
        .flat_map(|group| {
            group.hits.iter().map(|(value, source)| {
                format!(
                    "<td>{}</td>{}{}",
                    escape_html(&group.name),
                    cell(value, false),
                    cell(source, true)
                )
            })
        })
        .collect();
    card(&mut out, &count_heading("Info", rows.len()), |out| {
        table(out, &["Type", "Value", "Source"], rows)
    });

    out.push_str("</main>\n</body>\n</html>\n");
    out
}

/// A card: a grey head with the title, a white body.
fn card(out: &mut String, title: &str, body: impl FnOnce(&mut String)) {
    let _ = writeln!(out, "<section class=\"card\"><div class=\"card-head\"><h3>{title}</h3></div><div class=\"card-body\">");
    body(out);
    out.push_str("</div></section>\n");
}

fn count_heading(name: &str, count: usize) -> String {
    format!("{} <span class=\"count\">{count}</span>", escape_html(name))
}

/// A card with a table of links (`2 JS to example.com`): URL, Status, Size,
/// Redirect and Source with `-s`, URL and Source without. Pages (not scripts)
/// get a Title column.
fn link_card(out: &mut String, report: &Report, heading: &str, links: &[Link], with_title: bool) {
    let mut columns = vec!["URL"];
    let rows: Vec<String> = if report.verified {
        columns.extend(["Status", "Size"]);
        if with_title {
            columns.push("Title");
        }
        columns.extend(["Redirect", "Source"]);
        links
            .iter()
            .map(|link| link_row(link, with_title))
            .collect()
    } else {
        columns.push("Source");
        links
            .iter()
            .map(|link| format!("{}{}", cell(&link.url, true), cell(&link.source, true)))
            .collect()
    };
    card(out, &count_heading(heading, links.len()), |out| {
        table(out, &columns, rows)
    });
}

fn link_row(link: &Link, with_title: bool) -> String {
    let mut row = cell(&link.url, true);
    row.push_str(&status_cell(&link.status));
    let _ = write!(row, "<td class=\"n\">{}</td>", escape_html(&link.size));
    if with_title {
        row.push_str(&cell(&link.title, false));
    }
    row.push_str(&cell(&link.redirect, true));
    row.push_str(&cell(&link.source, true));
    row
}

/// A table with a head row; an empty body gets a single "No data" row.
fn table(out: &mut String, columns: &[&str], rows: Vec<String>) {
    out.push_str("<table><thead><tr>");
    for column in columns {
        let _ = write!(out, "<th>{column}</th>");
    }
    out.push_str("</tr></thead><tbody>");
    if rows.is_empty() {
        let _ = writeln!(
            out,
            "<tr class=\"empty\"><td colspan=\"{}\">No data</td></tr>",
            columns.len()
        );
    }
    for row in rows {
        out.push_str("<tr>");
        out.push_str(&row);
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody></table>\n");
}

/// The summary card: the target, when and by what the page was written, and
/// how much was found.
fn summary(out: &mut String, report: &Report, meta: &ReportMeta) {
    let scripts = report.js.len() + report.js_other.len();
    let pages = report.url.len() + report.url_other.len();
    let infos: usize = report.infos.iter().map(|group| group.hits.len()).sum();
    let mut facts: Vec<(&str, String)> = vec![
        ("Target", escape_html(meta.target)),
        (
            "Generated",
            format!(
                "{} by {}",
                escape_html(meta.generated),
                escape_html(meta.tool)
            ),
        ),
        ("Links", format!("{scripts} JS + {pages} URL")),
        ("Domains", report.domains.len().to_string()),
        (
            "Info",
            format!("{infos} hits in {} categories", report.infos.len()),
        ),
    ];
    if report.fuzzed {
        facts.insert(3, ("Fuzz", report.fuzz.len().to_string()));
    }
    card(out, "Summary", |out| {
        out.push_str("<table class=\"facts\"><tbody>");
        for (label, value) in facts {
            let _ = writeln!(out, "<tr><th>{label}</th><td>{value}</td></tr>");
        }
        out.push_str("</tbody></table>\n");
    });
}

/// A table cell with `value` as text; with `link`, as a link when it is an
/// `http(s)` URL. The link goes to the parsed URL, so no control character
/// or space travels in the attribute.
fn cell(value: &str, link: bool) -> String {
    if link {
        if let Some(url) = http_url(value) {
            return format!(
                "<td><a href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a></td>",
                escape_html(url.as_str()),
                escape_html(value)
            );
        }
    }
    let class = if value.is_empty() {
        " class=\"empty\""
    } else {
        ""
    };
    format!("<td{class}>{}</td>", escape_html(value))
}

/// The status as a badge: green for `2xx`, amber for `3xx`, red for the rest.
fn status_cell(status: &str) -> String {
    let class = match status.as_bytes().first() {
        Some(b'2') => "b2",
        Some(b'3') => "b3",
        _ => "bx",
    };
    format!(
        "<td class=\"n\"><span class=\"badge {class}\">{}</span></td>",
        escape_html(status)
    )
}

/// `value` as an `http` / `https` URL - the only schemes that become links.
fn http_url(value: &str) -> Option<url::Url> {
    let url = url::Url::parse(value).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(url)
}

/// `s` safe in an HTML document, like Go's `html.EscapeString`: the five
/// characters that can open a tag, an attribute or an entity are escaped.
fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            c => out.push(c),
        }
    }
    out
}

/// The current time as `YYYY-MM-DD HH:MM:SS UTC`, without a date library.
pub fn utc_now() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    utc_time(seconds)
}

/// `seconds` since the Unix epoch as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn utc_time(seconds: u64) -> String {
    let (year, month, day) = civil_from_days((seconds / 86_400) as i64);
    let clock = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        clock / 3600,
        (clock % 3600) / 60,
        clock % 60
    )
}

/// The proleptic Gregorian date of a day count since 1970-01-01 (Howard
/// Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097; // [0, 146096]
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365; // [0, 399]
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100); // [0, 365]
    let mp = (5 * day_of_year + 2) / 153; // [0, 11]
    let day = (day_of_year - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Ant Design's look for a card and a table, in a few rules.
const CSS: &str = concat!(
    "*{box-sizing:border-box}",
    "body{margin:0;background:#f0f2f5;color:rgba(0,0,0,.65);",
    "font:14px/1.5715 -apple-system,BlinkMacSystemFont,\"Segoe UI\",Roboto,",
    "\"PingFang SC\",\"Hiragino Sans GB\",\"Microsoft YaHei\",\"Helvetica Neue\",Helvetica,Arial,sans-serif}",
    ".topbar{position:sticky;top:0;z-index:10;display:flex;flex-wrap:wrap;align-items:baseline;",
    "gap:4px 24px;padding:0 24px;background:#0867c1;color:#fff}",
    ".topbar h1{margin:0;font-size:20px;line-height:64px;font-weight:600}",
    ".topbar span{opacity:.85;word-break:break-all}",
    "main{max-width:1440px;margin:0 auto;padding:24px}",
    ".note{margin:0 0 16px;padding:9px 16px;background:#fffbe6;border:1px solid #ffe58f;border-radius:2px}",
    ".card{margin-bottom:24px;background:#fff;border:1px solid #e8e8e8;border-radius:2px}",
    ".card-head{padding:0 24px;border-bottom:1px solid #e8e8e8;background:#fafafa}",
    ".card-head h3{margin:0;font-size:16px;line-height:48px;font-weight:500;word-break:break-all}",
    ".count{margin-left:8px;padding:0 8px;border-radius:10px;background:#e6f7ff;color:#1890ff;",
    "font-size:12px;line-height:20px;white-space:nowrap}",
    ".card-body{padding:24px}",
    "table{width:100%;border-collapse:collapse}",
    "th,td{padding:12px 16px;border:1px solid #e8e8e8;text-align:left;vertical-align:top;word-break:break-all}",
    "th{background:#fafafa;color:rgba(0,0,0,.85);font-weight:500;white-space:nowrap}",
    "td.n{white-space:nowrap}",
    "tr.empty td{color:rgba(0,0,0,.25);text-align:center}",
    ".facts th{width:120px;border:0}",
    ".facts td{border:0;background:none;padding:4px 16px 4px 0}",
    "a{color:#1890ff;text-decoration:none}",
    "a:hover{text-decoration:underline}",
    ".badge{display:inline-block;min-width:44px;padding:0 7px;border:1px solid;border-radius:2px;",
    "font-size:12px;line-height:20px;text-align:center}",
    ".b2{color:#389e0d;background:#f6ffed;border-color:#b7eb8f}",
    ".b3{color:#d48806;background:#fffbe6;border-color:#ffe58f}",
    ".bx{color:#cf1322;background:#fff1f0;border-color:#ffa39e}",
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{InfoHit, InfoRecord, LinkKind, LinkOrigin, TargetResult};
    use crate::output::ReportOptions;
    use crate::rules::Rule;
    use scraper::{Html, Selector};

    fn sel(css: &str) -> Selector {
        Selector::parse(css).unwrap()
    }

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

    /// The fixture of the other writers, plus a hostile page title and a
    /// `javascript:` link.
    fn result() -> TargetResult {
        let mut result = TargetResult::new("http://example.com/", "example.com");
        result
            .links
            .push(link("http://example.com/app.js", LinkKind::Js, 200));
        result
            .links
            .push(link("http://other.io/lib.js", LinkKind::Js, 404));
        let mut page = link("http://example.com/", LinkKind::Url, 200);
        page.title = "<script>alert(1)</script>".into();
        result.links.push(page);
        result.links.push(Link {
            redirect: "http://example.com/new".into(),
            status: "302".into(),
            ..link("http://example.com/old", LinkKind::Url, 200)
        });
        result.links.push(link(
            "javascript:alert(document.domain)",
            LinkKind::Url,
            200,
        ));
        result.fuzz.push(Link {
            source: "Fuzz".into(),
            origin: LinkOrigin::Fuzz,
            ..link("http://example.com/upload", LinkKind::Url, 200)
        });
        result.infos.push(InfoRecord {
            source: "http://example.com/app.js".into(),
            hits: vec![InfoHit {
                category: "Email".into(),
                value: "a@b.io".into(),
            }],
        });
        result
    }

    fn render(opts: ReportOptions) -> String {
        let meta = ReportMeta {
            target: "http://example.com/",
            tool: "URLFinder-rs 0.2.0",
            generated: "2026-12-06 10:00:00 UTC",
        };
        render_html(&Report::build(&result(), opts), &meta)
    }

    fn headings(doc: &Html) -> Vec<String> {
        doc.select(&sel("h3"))
            .map(|h| h.text().collect::<String>())
            .collect()
    }

    #[test]
    fn sections_in_order_and_only_http_links() {
        let html = render(ReportOptions {
            verified: true,
            fuzzed: true,
            only: None,
        });
        assert!(html
            .starts_with("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">"));
        assert!(html.ends_with("</main>\n</body>\n</html>\n"));
        assert!(html.contains("<title>URLFinder Report - example.com</title>"));

        let doc = Html::parse_document(&html);
        assert_eq!(
            headings(&doc),
            [
                "Summary",
                "JS to example.com 1",
                "JS to Other 1",
                "URL to example.com 2",
                "URL to Other 1",
                "URL to Fuzz 1",
                "Domains 2",
                "Info 1"
            ]
        );
        // The summary names the target, the time and the tool.
        assert!(html.contains("<th>Target</th><td>http://example.com/</td>"));
        assert!(html.contains("<td>2026-12-06 10:00:00 UTC by URLFinder-rs 0.2.0</td>"));
        assert!(html.contains("<td>2 JS + 3 URL</td>") && html.contains("<th>Fuzz</th><td>1</td>"));

        // Pages get a Title column, scripts do not.
        let card = |heading: &str| {
            html.split(heading)
                .nth(1)
                .unwrap()
                .split("</section>")
                .next()
                .unwrap()
        };
        assert!(card("<h3>URL to example.com").contains("<th>Title</th>"));
        assert!(!card("<h3>JS to example.com").contains("<th>Title</th>"));

        // Twelve links: every `http(s)` URL, redirect and source, nothing else.
        let anchor = sel("a");
        let hrefs: Vec<&str> = doc
            .select(&anchor)
            .filter(|a| a.value().attr("rel") == Some("noopener noreferrer"))
            .filter_map(|a| a.value().attr("href"))
            .collect();
        assert_eq!(hrefs.len(), 12, "{hrefs:#?}");
        assert!(hrefs
            .iter()
            .all(|href| href.starts_with("http://") || href.starts_with("https://")));
        assert!(html.contains("<a href=\"http://example.com/new\" target=\"_blank\""));
        // The status is a badge; its class follows the status class.
        assert!(
            html.contains("<span class=\"badge b2\">200</span>")
                && html.contains("<span class=\"badge b3\">302</span>")
        );
        assert!(html.contains("<span class=\"badge bx\">404</span>"));

        // A `javascript:` link and a script in a title stay text.
        assert!(html.contains("<td>javascript:alert(document.domain)</td>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert_eq!(doc.select(&sel("script")).count(), 0);
        // An information hit: its category, its value, and where it was found.
        assert!(html.contains(
            "<tr><td>Email</td><td>a@b.io</td><td><a href=\"http://example.com/app.js\""
        ));
    }

    #[test]
    fn without_statuses_the_tables_shrink() {
        let html = render(ReportOptions::default());
        let doc = Html::parse_document(&html);
        let headings = headings(&doc);
        assert!(!headings.iter().any(|h| h.contains("Fuzz")));
        let columns: Vec<String> = doc
            .select(&sel("th"))
            .map(|h| h.text().collect::<String>())
            .collect();
        assert!(!columns
            .iter()
            .any(|c| ["Status", "Size", "Title", "Redirect"].contains(&c.as_str())));
        assert_eq!(
            columns.iter().filter(|c| c.as_str() == "URL").count(),
            4,
            "{columns:#?}"
        );
        assert_eq!(
            columns.iter().filter(|c| c.as_str() == "Source").count(),
            5,
            "{columns:#?}"
        );
    }

    #[test]
    fn domains_table_groups_hosts_under_their_domain() {
        let mut result = result();
        result
            .links
            .push(link("http://sub.example.com/x", LinkKind::Url, 200));
        let html = render_html(
            &Report::build(&result, ReportOptions::default()),
            &ReportMeta::default(),
        );
        // The heading still counts hosts and there is a row per host; the
        // first column names the registrable domain, so subdomains line up.
        let card = html
            .split("<h3>Domains <span class=\"count\">3</span></h3>")
            .nth(1)
            .and_then(|rest| rest.split("</table>").next())
            .unwrap();
        let (head, body) = card.split_once("<tbody>").unwrap();
        assert!(
            head.ends_with("\n<table><thead><tr><th>Domain</th><th>Host</th></tr></thead>"),
            "{card}"
        );
        assert_eq!(
            body,
            "<tr><td>example.com</td><td>example.com</td></tr>\n\
             <tr><td>example.com</td><td>sub.example.com</td></tr>\n\
             <tr><td>other.io</td><td>other.io</td></tr>\n\
             </tbody>",
            "{card}"
        );
    }

    #[test]
    fn d_pattern_and_empty_results() {
        let rule = Rule::new("example\\.com").unwrap();
        let html = render(ReportOptions {
            verified: true,
            fuzzed: false,
            only: Some(("example\\.com", &rule)),
        });
        let doc = Html::parse_document(&html);
        assert_eq!(
            headings(&doc),
            [
                "Summary",
                "JS to example\\.com 1",
                "URL to example\\.com 2",
                "Domains 1",
                "Info 1"
            ]
        );
        assert!(html.contains("<title>URLFinder Report - example\\.com</title>"));

        // Nothing found: every card is there and says so; the notes come first.
        let mut result = TargetResult::new("http://h/", "h");
        result.truncated = true;
        result.interrupted = true;
        let html = render_html(
            &Report::build(&result, ReportOptions::default()),
            &ReportMeta::default(),
        );
        let doc = Html::parse_document(&html);
        assert_eq!(
            headings(&doc),
            [
                "Summary",
                "JS to h 0",
                "JS to Other 0",
                "URL to h 0",
                "URL to Other 0",
                "Domains 0",
                "Info 0"
            ]
        );
        assert_eq!(html.matches("No data").count(), 6);
        assert!(html.contains("<p class=\"note\">注：链接数达到 -max 上限，结果不完整</p>\n<p class=\"note\">注：运行被中断，结果不完整</p>\n"));
        assert!(
            html.contains("<meta name=\"generator\" content=\"\">")
                && html.contains("<td> by </td>")
        );
    }

    #[test]
    fn escaping_and_time() {
        assert_eq!(
            escape_html("<a href=\"x\"> & 'q'"),
            "&lt;a href=&#34;x&#34;&gt; &amp; &#39;q&#39;"
        );
        assert_eq!(escape_html(""), "");
        assert_eq!(escape_html("plain 中文"), "plain 中文");
        // Only these two schemes are linked, and a space does not reach the attribute.
        assert!(http_url("https://example.com/a?b=1").is_some() && http_url("http://h").is_some());
        for value in [
            "javascript:alert(1)",
            "data:text/html,x",
            "ftp://h/x",
            "mailto:a@b.io",
            "/relative",
            "example.com",
            "",
        ] {
            assert!(http_url(value).is_none(), "{value}");
        }
        assert_eq!(cell("http://h/a b", true), "<td><a href=\"http://h/a%20b\" target=\"_blank\" rel=\"noopener noreferrer\">http://h/a b</a></td>");

        assert_eq!(utc_time(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc_time(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(utc_time(1_700_000_000), "2023-11-14 22:13:20 UTC");
        assert_eq!(utc_time(4_102_444_800), "2100-01-01 00:00:00 UTC");
        assert!(utc_now().ends_with(" UTC"));
    }
}
