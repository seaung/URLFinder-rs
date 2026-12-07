//! The console report (upstream `Print`); `-o report.txt` holds the same text.
//!
//! ```text
//! 2 JS to example.com
//! http://example.com/a.js                    [ Status: 200, Size: 10, Source: http://example.com/ ]
//!
//! 1 URL to Other
//! ```
//!
//! Hosts of one registrable domain are grouped in the Domain section:
//!
//! ```text
//! 3 Domain
//! example.com (2)
//!     www.example.com
//!     api.example.com:8443
//! cdn.other.net
//! ```

use std::borrow::Cow;
use std::fmt::Write;

use super::{Color, Report, Style};
use crate::model::Link;

/// Longest URL the bracket column is aligned to; longer ones push it out.
const MAX_PAD: usize = 100;

/// The report as console text. With `urls_only` it is a plain list of the
/// URLs (scripts, pages, fuzz hits), one per line, for other tools.
pub fn render_console(report: &Report, style: &Style, urls_only: bool) -> String {
    let mut out = String::new();
    if urls_only {
        for link in report.links().chain(&report.fuzz) {
            out.push_str(&link.url);
            out.push('\n');
        }
        return out;
    }

    let pad = column_width(report);
    section(
        &mut out,
        "JS",
        &format!("to {}", report.owner),
        &report.js,
        report,
        style,
        pad,
        false,
    );
    if report.split {
        out.push('\n');
        section(
            &mut out,
            "JS",
            "to Other",
            &report.js_other,
            report,
            style,
            pad,
            false,
        );
    }
    out.push('\n');
    section(
        &mut out,
        "URL",
        &format!("to {}", report.owner),
        &report.url,
        report,
        style,
        pad,
        true,
    );
    if report.split {
        out.push('\n');
        section(
            &mut out,
            "URL",
            "to Other",
            &report.url_other,
            report,
            style,
            pad,
            true,
        );
    }
    if report.fuzzed {
        out.push('\n');
        section(
            &mut out,
            "URL",
            "to Fuzz",
            &report.fuzz,
            report,
            style,
            pad,
            true,
        );
    }

    out.push('\n');
    let _ = writeln!(out, "{} Domain", report.domains.len());
    // Subdomains of one registrable domain share a headline; a host that
    // stands alone gets the line upstream prints.
    for group in report.domain_groups() {
        if !group.is_grouped() {
            let _ = writeln!(out, "{} ", style.paint(group.hosts[0], Color::Url));
            continue;
        }
        let _ = writeln!(
            out,
            "{}",
            style.paint(
                &format!("{} ({})", group.domain, group.hosts.len()),
                Color::Cyan
            )
        );
        for host in &group.hosts {
            let _ = writeln!(out, "    {} ", style.paint(host, Color::Url));
        }
    }

    for group in &report.infos {
        out.push('\n');
        let _ = writeln!(out, " {} ", group.name);
        for (value, source) in &group.hits {
            let _ = writeln!(
                out,
                "{} {}",
                style.paint(&format!("{:<10}", one_line(value)), Color::Url),
                style.paint(&format!("[ Source: {} ]", one_line(source)), Color::Good)
            );
        }
    }

    if report.truncated {
        out.push_str("\n注：链接数达到 -max 上限，结果不完整\n");
    }
    if report.interrupted {
        out.push_str("\n注：运行被中断，结果不完整\n");
    }
    out
}

/// One headed list of links, e.g. `3 JS to example.com`.
#[allow(clippy::too_many_arguments)]
fn section(
    out: &mut String,
    kind: &str,
    label: &str,
    links: &[Link],
    report: &Report,
    style: &Style,
    pad: usize,
    with_title: bool,
) {
    let _ = writeln!(out, "{} {kind} {label}", links.len());
    for link in links {
        if !report.verified {
            let _ = writeln!(out, "{}", style.paint(&shown_url(link), Color::Url));
            continue;
        }
        let mut facts = format!("Status: {}", link.status);
        let _ = write!(facts, ", Size: {}", link.size);
        if with_title && !link.title.is_empty() {
            let _ = write!(facts, ", Title: {}", one_line(&link.title));
        }
        let _ = write!(facts, ", Source: {}", one_line(&link.source));
        let _ = writeln!(
            out,
            "{} {}",
            style.paint(&format!("{:<pad$}", shown_url(link)), Color::Url),
            style.paint(&format!("[ {facts} ]"), status_color(&link.status))
        );
    }
}

/// Upstream `UrlToRedirect`: a redirected link is shown as `url -> target`.
fn shown_url(link: &Link) -> Cow<'_, str> {
    if link.status == "302" && !link.redirect.is_empty() {
        format!("{} -> {}", link.url, link.redirect).into()
    } else {
        Cow::Borrowed(&link.url)
    }
}

/// Green for `2xx`, yellow for `3xx`, red for the rest (upstream's colours).
fn status_color(status: &str) -> Color {
    match status.as_bytes().first() {
        Some(b'2') => Color::Good,
        Some(b'3') => Color::Warn,
        _ => Color::Bad,
    }
}

/// Control characters (line breaks in a title) become spaces: one row is one line.
fn one_line(s: &str) -> Cow<'_, str> {
    if !s.chars().any(char::is_control) {
        return Cow::Borrowed(s);
    }
    Cow::Owned(
        s.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect(),
    )
}

/// The bracket column: after the longest URL of the report, capped.
fn column_width(report: &Report) -> usize {
    report
        .links()
        .chain(&report.fuzz)
        .map(|link| shown_url(link).chars().count())
        .max()
        .unwrap_or(0)
        .min(MAX_PAD)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{InfoRecord, LinkKind, TargetResult};
    use crate::rules::Rule;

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
        let moved = link("http://example.com/old", LinkKind::Url, 200);
        result.links.push(Link {
            redirect: "http://example.com/new".into(),
            status: "302".into(),
            ..moved
        });
        result.infos.push(InfoRecord {
            source: "http://example.com/app.js".into(),
            hits: vec![crate::model::InfoHit {
                category: "Email".into(),
                value: "a@b.io".into(),
            }],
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

    /// One row of the verified layout: the URL padded to the column, the
    /// bracket behind it.
    fn row(url: &str, facts: &str) -> String {
        format!("{url:<48} [ {facts} ]\n")
    }

    const SOURCE: &str = "http://example.com/";

    #[test]
    fn verified_layout() {
        let report = report(true);
        // The column is as wide as the longest URL shown.
        assert_eq!(
            column_width(&report),
            "http://example.com/old -> http://example.com/new".len()
        );
        assert_eq!(
            render_console(&report, &Style::plain(), false),
            format!(
                concat!(
                    "1 JS to example.com\n",
                    "{}",
                    "\n1 JS to Other\n",
                    "{}",
                    "\n2 URL to example.com\n",
                    "{}",
                    "{}",
                    "\n0 URL to Other\n",
                    "\n2 Domain\n",
                    "example.com \n",
                    "other.io \n",
                    "\n Email \n",
                    "a@b.io     [ Source: {}app.js ]\n"
                ),
                row(
                    "http://example.com/app.js",
                    "Status: 200, Size: 1234, Source: http://example.com/"
                ),
                row(
                    "http://other.io/lib.js",
                    "Status: 404, Size: 1234, Source: http://example.com/"
                ),
                row(
                    "http://example.com/",
                    "Status: 200, Size: 1234, Title: Home &amp; away, Source: http://example.com/"
                ),
                row(
                    "http://example.com/old -> http://example.com/new",
                    "Status: 302, Size: 1234, Source: http://example.com/"
                ),
                SOURCE,
            )
        );
    }

    #[test]
    fn plain_layout_is_just_urls() {
        // No `-s`: only the URLs (a redirected one with its target).
        let text = render_console(&report(false), &Style::plain(), false);
        assert_eq!(
            text,
            concat!(
                "1 JS to example.com\n",
                "http://example.com/app.js\n",
                "\n1 JS to Other\n",
                "http://other.io/lib.js\n",
                "\n2 URL to example.com\n",
                "http://example.com/\n",
                "http://example.com/old -> http://example.com/new\n",
                "\n0 URL to Other\n",
                "\n2 Domain\n",
                "example.com \n",
                "other.io \n",
                "\n Email \n",
                "a@b.io     [ Source: http://example.com/app.js ]\n",
            )
        );
    }

    #[test]
    fn subdomains_are_grouped_under_their_domain() {
        let mut result = result();
        result
            .links
            .push(link("http://sub.example.com/x", LinkKind::Url, 200));
        result
            .links
            .push(link("http://api.example.com:8443/x", LinkKind::Url, 200));
        let report = Report::build(
            &result,
            super::super::ReportOptions {
                verified: false,
                fuzzed: false,
                only: None,
            },
        );
        let text = render_console(&report, &Style::plain(), false);
        // The count is the number of hosts; a group gets a headline with its
        // own count, and the host lines are indented under it.
        let section = text.split("\n4 Domain\n").nth(1).unwrap();
        assert!(
            section.starts_with(concat!(
                "example.com (3)\n",
                "    example.com \n",
                "    sub.example.com \n",
                "    api.example.com:8443 \n",
                "other.io \n",
                "\n",
            )),
            "{section}"
        );
        // The headline is the banner's colour, the hosts stay URL blue.
        let text = render_console(&report, &Style::colored(), false);
        assert!(
            text.contains(concat!(
                "\n\x1b[96mexample.com (3)\x1b[0m\n",
                "    \x1b[94mexample.com\x1b[0m \n",
                "    \x1b[94msub.example.com\x1b[0m \n",
            )),
            "{text}"
        );
        assert_eq!(
            text.matches("\x1b[").count(),
            text.matches("\x1b[0m").count() * 2,
            "{text}"
        );
    }

    #[test]
    fn urls_only_fuzz_and_notes() {
        let mut result = result();
        result
            .fuzz
            .push(link("http://example.com/upload", LinkKind::Url, 200));
        result.truncated = true;
        result.interrupted = true;
        let opts = super::super::ReportOptions {
            verified: true,
            fuzzed: true,
            only: None,
        };
        let report = Report::build(&result, opts);
        let list = render_console(&report, &Style::plain(), true);
        assert_eq!(
            list,
            "http://example.com/app.js\n\
             http://other.io/lib.js\n\
             http://example.com/\n\
             http://example.com/old\n\
             http://example.com/upload\n"
        );
        let text = render_console(&report, &Style::plain(), false);
        assert!(
            text.contains("\n1 URL to Fuzz\nhttp://example.com/upload"),
            "{text}"
        );
        assert!(
            text.ends_with(
                "\n注：链接数达到 -max 上限，结果不完整\n\n注：运行被中断，结果不完整\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn colors_follow_the_status_class() {
        let text = render_console(&report(true), &Style::colored(), false);
        assert!(text.contains("\x1b[94mhttp://example.com/app.js"), "{text}");
        assert!(text.contains("\x1b[92m[ Status: 200"), "{text}");
        assert!(text.contains("\x1b[91m[ Status: 404"), "{text}");
        assert!(text.contains("\x1b[93m[ Status: 302"), "{text}");
        // Every opening code is closed again.
        assert_eq!(
            text.matches("\x1b[").count(),
            text.matches("\x1b[0m").count() * 2,
            "{text}"
        );
    }

    #[test]
    fn d_group_and_capped_column() {
        let rule = Rule::new("example\\.com").unwrap();
        let report = Report::build(
            &result(),
            super::super::ReportOptions {
                verified: true,
                fuzzed: false,
                only: Some(("example\\.com", &rule)),
            },
        );
        let text = render_console(&report, &Style::plain(), false);
        assert!(text.starts_with("1 JS to example\\.com\n"), "{text}");
        assert!(!text.contains("to Other"), "{text}");

        let mut result = TargetResult::new("http://h/", "h");
        result.links.push(link(
            &format!("http://h/{}", "a".repeat(300)),
            LinkKind::Url,
            200,
        ));
        result.links.push(link("http://h/b", LinkKind::Url, 200));
        let report = Report::build(
            &result,
            super::super::ReportOptions {
                verified: true,
                fuzzed: false,
                only: None,
            },
        );
        let text = render_console(&report, &Style::plain(), false);
        // Long URLs are not cut; the shorter one is padded to the cap.
        let short = text.lines().find(|l| l.starts_with("http://h/b ")).unwrap();
        assert_eq!(short.find("[ Status").unwrap(), MAX_PAD + 1, "{short:?}");
    }
}
