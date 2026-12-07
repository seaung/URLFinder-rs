//! Reports: console, CSV / JSON / TXT files and the HTML report.
//!
//! Every writer renders the same [`Report`], prepared once from a
//! [`TargetResult`] the way upstream does before printing or saving:
//!
//! - with `-s`, scripts and URLs are sorted by status (time-outs last);
//! - the links are split into the main target's group ("N JS to example.com")
//!   and "Other" (links on other sites);
//! - with `-d`, only links on hosts matching the regex are reported, in a
//!   single group named after the pattern.
//!
//! Differences from upstream, all deliberate:
//! - the sort is stable (upstream's selection sort reorders equal statuses);
//! - a link belongs to the main group when its registrable host is the
//!   target's, not when its URL merely contains that string;
//! - the Domain section of the console, text and HTML reports groups the hosts
//!   by registrable domain (Public Suffix List); CSV and JSON keep upstream's
//!   flat list;
//! - the console's bracket column lines up with the longest URL (up to 100
//!   characters) instead of upstream's average URL length plus 10;
//! - empty information categories are not printed;
//! - URLs are printed as they were requested: upstream percent-decodes URL
//!   rows for the console, which turns `+` into a space and leaves rows that
//!   cannot be copied back into a browser;
//! - `-o report.txt` writes the console report as text.

mod console;
mod csv_json_txt;
mod html;
pub mod style;

use std::path::{Path, PathBuf};

use crate::model::{InfoRecord, Link, LinkKind, TargetResult};
use crate::rules::Rule;
use crate::urlx;

pub use console::render_console;
pub use csv_json_txt::{render_csv, render_json, render_text};
pub use html::{render_html, utc_now, utc_time, ReportMeta};
pub use style::{Color, Style};

/// The categories upstream reports, in its order (`Jwt` is reported as `JWT`).
const INFO_ORDER: [(&str, &str); 5] = [
    ("Phone", "Phone"),
    ("Email", "Email"),
    ("IDcard", "IDcard"),
    ("Jwt", "JWT"),
    ("Other", "Other"),
];

/// The categories the built-in rule pack adds beyond upstream's five
/// (`config::EXTRA_INFO_FIND`), in config order.
fn added_categories() -> impl Iterator<Item = &'static str> {
    crate::config::EXTRA_INFO_FIND
        .iter()
        .map(|(key, _)| *key)
        .filter(|key| {
            !INFO_ORDER
                .iter()
                .any(|(known, _)| known.eq_ignore_ascii_case(key))
        })
}

const ALL_FORMATS: [Format; 4] = [Format::Json, Format::Csv, Format::Html, Format::Txt];

/// Hits of one sensitive-information category.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InfoGroup {
    /// Category as displayed (`Phone`, `Email`, `IDcard`, `JWT`, `Other`, or a
    /// custom `infoFind` key).
    pub name: String,
    /// `(value, URL of the document it was found in)`.
    pub hits: Vec<(String, String)>,
}

/// A target's results, ready to be rendered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Name of the main group: the target's registrable host, or the `-d` pattern.
    pub owner: String,
    /// Links outside the main group are reported in their own groups.
    /// `false` with `-d`, which keeps matching hosts only.
    pub split: bool,
    /// `-s` was given: statuses are shown.
    pub verified: bool,
    /// `-s` and `-z` were given: the fuzz section is shown.
    pub fuzzed: bool,
    /// `-max` was reached; the link list is incomplete.
    pub truncated: bool,
    /// Interrupted before every request was answered.
    pub interrupted: bool,
    pub js: Vec<Link>,
    pub js_other: Vec<Link>,
    pub url: Vec<Link>,
    pub url_other: Vec<Link>,
    /// Hits of the `-z` directory fuzz, sorted by status.
    pub fuzz: Vec<Link>,
    /// Distinct `host[:port]` of the reported links, in report order. See
    /// [`Report::domain_groups`] for them grouped by registrable domain.
    pub domains: Vec<String>,
    /// Information hits by category, empty categories left out.
    pub infos: Vec<InfoGroup>,
}

/// The hosts of one registrable domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainGroup<'a> {
    /// The registrable domain (`example.com`), an IP (`127.0.0.1`) or a single
    /// label (`localhost`).
    pub domain: String,
    /// Its `host[:port]` entries, in report order.
    pub hosts: Vec<&'a str>,
}

impl DomainGroup<'_> {
    /// More than one host: worth a headline of its own. A lone host is printed
    /// the way upstream prints it.
    pub fn is_grouped(&self) -> bool {
        self.hosts.len() > 1
    }
}

/// What a report depends on besides the results.
#[derive(Debug, Clone, Default)]
pub struct ReportOptions<'a> {
    /// `-s`
    pub verified: bool,
    /// `-s` and `-z`
    pub fuzzed: bool,
    /// `-d`: (pattern as typed, compiled). Only links on hosts matching it are
    /// reported, in one group named after the pattern.
    pub only: Option<(&'a str, &'a Rule)>,
}

impl Report {
    pub fn build(result: &TargetResult, opts: ReportOptions) -> Report {
        let mut links = result.links.clone();
        if opts.verified {
            Link::sort_by_status(&mut links);
        }
        let (owner, split) = match opts.only {
            Some((pattern, re)) => {
                links.retain(|link| re.matches_host(&link.key));
                (pattern.to_string(), false)
            }
            None => (result.host.clone(), true),
        };
        let own_site =
            |link: &Link| urlx::registrable_host(&link.key).is_some_and(|h| h == result.host);
        let split_kind = |kind| split_links(&links, kind, split, &own_site);
        let (js, js_other) = split_kind(LinkKind::Js);
        let (url, url_other) = split_kind(LinkKind::Url);

        let mut fuzz = Vec::new();
        if opts.fuzzed {
            fuzz = result.fuzz.clone();
            Link::sort_by_status(&mut fuzz);
        }

        // Upstream `GetDomains` over scripts, then URLs.
        let mut domains: Vec<String> = Vec::new();
        for link in js.iter().chain(&js_other).chain(&url).chain(&url_other) {
            if let Some(host) = urlx::host_with_port(&link.key) {
                if !domains.contains(&host) {
                    domains.push(host);
                }
            }
        }

        Report {
            owner,
            split,
            verified: opts.verified,
            fuzzed: opts.fuzzed,
            truncated: result.truncated,
            interrupted: result.interrupted,
            js,
            js_other,
            url,
            url_other,
            fuzz,
            domains,
            infos: info_groups(&result.infos),
        }
    }

    /// Number of links (scripts and URLs, the fuzz hits not counted).
    pub fn link_count(&self) -> usize {
        self.js.len() + self.js_other.len() + self.url.len() + self.url_other.len()
    }

    /// Links in report order.
    pub fn links(&self) -> impl Iterator<Item = &Link> {
        self.js
            .iter()
            .chain(&self.js_other)
            .chain(&self.url)
            .chain(&self.url_other)
    }

    /// [`Report::domains`] grouped by registrable domain (Public Suffix List),
    /// groups in order of first appearance and each group's hosts in report
    /// order: `www.example.com`, `api.example.com:8443`, `other.io` become
    /// `example.com: [www.example.com, api.example.com:8443]` and
    /// `other.io: [other.io]`. A group of one host stands for itself.
    pub fn domain_groups(&self) -> Vec<DomainGroup<'_>> {
        let mut groups: Vec<DomainGroup<'_>> = Vec::new();
        for host in &self.domains {
            let domain = urlx::registrable_domain(urlx::host_only(host));
            match groups.iter_mut().find(|group| group.domain == domain) {
                Some(group) => group.hosts.push(host.as_str()),
                None => groups.push(DomainGroup {
                    domain,
                    hosts: vec![host.as_str()],
                }),
            }
        }
        groups
    }
}

/// Links of one kind in report order: the target's site first, then - unless
/// `split` is off - the other sites.
fn split_links(
    links: &[Link],
    kind: LinkKind,
    split: bool,
    own_site: &impl Fn(&Link) -> bool,
) -> (Vec<Link>, Vec<Link>) {
    let mut own = Vec::new();
    let mut other = Vec::new();
    for link in links.iter().filter(|link| link.kind == kind) {
        if split && !own_site(link) {
            other.push(link.clone());
        } else {
            own.push(link.clone());
        }
    }
    (own, other)
}

/// Group information hits by category: upstream's five in its order, then the
/// categories of the built-in rule pack in config order, then any custom
/// `infoFind` category in order of first appearance.
pub fn info_groups(records: &[InfoRecord]) -> Vec<InfoGroup> {
    let mut groups: Vec<InfoGroup> = Vec::new();
    let known = |category: &str, key: &str| category.eq_ignore_ascii_case(key);
    for (key, label) in INFO_ORDER {
        let hits = hits_of(records, &|category| known(category, key));
        if !hits.is_empty() {
            groups.push(InfoGroup {
                name: label.to_string(),
                hits,
            });
        }
    }
    for key in added_categories() {
        let hits = hits_of(records, &|category| known(category, key));
        if !hits.is_empty() {
            groups.push(InfoGroup {
                name: key.to_string(),
                hits,
            });
        }
    }
    for record in records {
        for hit in &record.hits {
            let custom = !INFO_ORDER.iter().any(|(key, _)| known(&hit.category, key))
                && !added_categories().any(|key| known(&hit.category, key));
            if !custom {
                continue;
            }
            let entry = (hit.value.clone(), record.source.clone());
            match groups
                .iter_mut()
                .find(|group| group.name.eq_ignore_ascii_case(&hit.category))
            {
                Some(group) => group.hits.push(entry),
                None => groups.push(InfoGroup {
                    name: hit.category.clone(),
                    hits: vec![entry],
                }),
            }
        }
    }
    groups
}

fn hits_of(records: &[InfoRecord], wanted: &dyn Fn(&str) -> bool) -> Vec<(String, String)> {
    let mut hits = Vec::new();
    for record in records {
        for hit in record.hits.iter().filter(|hit| wanted(&hit.category)) {
            hits.push((hit.value.clone(), record.source.clone()));
        }
    }
    hits
}

/// Output file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Csv,
    Html,
    /// The console report as plain text.
    Txt,
}

impl Format {
    /// The format of an output path, by its extension (case-insensitive).
    pub fn from_path(path: &str) -> Option<Format> {
        match Path::new(path)
            .extension()
            .and_then(|e| e.to_str())?
            .to_ascii_lowercase()
            .as_str()
        {
            "json" => Some(Format::Json),
            "csv" => Some(Format::Csv),
            "html" | "htm" => Some(Format::Html),
            "txt" => Some(Format::Txt),
            _ => None,
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Csv => "csv",
            Format::Html => "html",
            Format::Txt => "txt",
        }
    }

    /// Render `report` in this format.
    pub fn render(self, report: &Report, meta: &ReportMeta) -> String {
        match self {
            Format::Json => render_json(report),
            Format::Csv => render_csv(report),
            Format::Html => render_html(report, meta),
            Format::Txt => render_text(report),
        }
    }
}

/// Where `-o` puts its file(s), following upstream:
///
/// `-o report.json` / `.csv` / `.html` / `.txt` names the file itself; anything
/// else is a directory, and every format is written to
/// `<o>/<site>/<site>.<ext>` (`-o out` -> `out/example.com/example.com.json`).
/// A name that exists already gets `(1)`, `(2)` ... appended.
///
/// `site` is the target's `host[:port]`.
pub fn destinations(o: &str, site: &str) -> Vec<(Format, PathBuf)> {
    if let Some(format) = Format::from_path(o) {
        return vec![(format, PathBuf::from(o))];
    }
    let site = file_name(site);
    let dir = Path::new(o).join(&site);
    ALL_FORMATS
        .iter()
        .map(|format| {
            (
                *format,
                unused(&dir.join(format!("{site}.{}", format.extension()))),
            )
        })
        .collect()
}

/// `host` as upstream names its directory (`:` becomes a full-width `：`);
/// characters no file system accepts are replaced as well.
fn file_name(host: &str) -> String {
    host.replace(':', "：")
        .chars()
        .map(|c| if "<>\"/\\|?*".contains(c) { '_' } else { c })
        .collect()
}

fn unused(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_owned();
    }
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("report");
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    (1..)
        .map(|n| path.with_file_name(format!("{stem}({n}).{ext}")))
        .find(|candidate| !candidate.exists())
        .unwrap_or_else(|| path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(key: &str, kind: LinkKind, status: u16) -> Link {
        let mut link = Link::new(
            key.to_string(),
            key.to_string(),
            kind,
            "http://example.com/",
        );
        link.record_response(status, None, 10, None);
        link
    }

    fn result() -> TargetResult {
        let mut result = TargetResult::new("http://example.com/", "example.com");
        // Status order (200, 404) differs from site order on purpose.
        result
            .links
            .push(link("http://sub.example.com/b.js", LinkKind::Js, 200));
        result
            .links
            .push(link("http://example.com/a.js", LinkKind::Js, 404));
        result
            .links
            .push(link("http://other.io/c.js", LinkKind::Js, 500));
        result
            .links
            .push(link("http://example.com:8080/p", LinkKind::Url, 301));
        result
            .links
            .push(link("http://other.io/q", LinkKind::Url, 200));
        result
    }

    fn opts(verified: bool) -> ReportOptions<'static> {
        ReportOptions {
            verified,
            fuzzed: false,
            only: None,
        }
    }

    #[test]
    fn sorted_by_status_and_split_by_site() {
        let report = Report::build(&result(), opts(true));
        assert!(report.split && report.verified);
        let urls = |links: &[Link]| links.iter().map(|l| l.key.clone()).collect::<Vec<_>>();
        // Status order holds inside the main group, subdomains included.
        assert_eq!(
            urls(&report.js),
            ["http://sub.example.com/b.js", "http://example.com/a.js"]
        );
        assert_eq!(urls(&report.js_other), ["http://other.io/c.js"]);
        assert_eq!(urls(&report.url), ["http://example.com:8080/p"]);
        assert_eq!(urls(&report.url_other), ["http://other.io/q"]);
        // Hosts of the scripts first, then of the URLs, each in report order.
        assert_eq!(
            report.domains,
            [
                "sub.example.com",
                "example.com",
                "other.io",
                "example.com:8080"
            ]
        );
        assert_eq!(report.link_count(), 5);

        // Without `-s` nothing is sorted: discovery order stays.
        let report = Report::build(&result(), opts(false));
        assert_eq!(
            urls(&report.js),
            ["http://sub.example.com/b.js", "http://example.com/a.js"]
        );
        assert_eq!(urls(&report.url), ["http://example.com:8080/p"]);
        assert!(!report.verified);
    }

    #[test]
    fn domains_are_grouped_by_registrable_domain() {
        let report = Report::build(&result(), opts(true));
        let groups = report.domain_groups();
        let shown: Vec<(&str, Vec<&str>)> = groups
            .iter()
            .map(|g| (g.domain.as_str(), g.hosts.clone()))
            .collect();
        // Order of first appearance; hosts keep their report order.
        assert_eq!(
            shown,
            [
                (
                    "example.com",
                    vec!["sub.example.com", "example.com", "example.com:8080"]
                ),
                ("other.io", vec!["other.io"]),
            ]
        );
        assert!(groups[0].is_grouped() && !groups[1].is_grouped());
        assert_eq!(
            groups.iter().map(|g| g.hosts.len()).sum::<usize>(),
            report.domains.len()
        );

        // Ports share a domain; an IP with ports is a group of its own; other
        // sites under the same suffix and IPv6 literals stand alone.
        let mut result = TargetResult::new("http://www.example.com.cn/", "example.com.cn");
        for key in [
            "http://www.example.com.cn/",
            "http://baidu.com.cn/",
            "http://127.0.0.1:8080/",
            "http://api.example.com.cn/",
            "http://[::1]:8080/",
            "http://127.0.0.1:9000/",
        ] {
            result.links.push(link(key, LinkKind::Url, 200));
        }
        let report = Report::build(&result, opts(false));
        let groups = report.domain_groups();
        let shown: Vec<(&str, Vec<&str>)> = groups
            .iter()
            .map(|g| (g.domain.as_str(), g.hosts.clone()))
            .collect();
        assert_eq!(
            shown,
            [
                (
                    "example.com.cn",
                    vec!["www.example.com.cn", "api.example.com.cn"]
                ),
                ("baidu.com.cn", vec!["baidu.com.cn"]),
                ("127.0.0.1", vec!["127.0.0.1:8080", "127.0.0.1:9000"]),
                ("[::1]", vec!["[::1]:8080"]),
            ]
        );
    }

    #[test]
    fn d_keeps_matching_hosts_in_one_group() {
        let rule = Rule::new("example\\.com").unwrap();
        let report = Report::build(
            &result(),
            ReportOptions {
                only: Some(("example\\.com", &rule)),
                ..opts(true)
            },
        );
        assert_eq!(report.owner, "example\\.com");
        assert!(!report.split);
        let urls = |links: &[Link]| links.iter().map(|l| l.key.clone()).collect::<Vec<_>>();
        assert_eq!(
            urls(&report.js),
            ["http://sub.example.com/b.js", "http://example.com/a.js"]
        );
        assert!(report.js_other.is_empty() && report.url_other.is_empty());
        assert_eq!(urls(&report.url), ["http://example.com:8080/p"]);
        assert_eq!(
            report.domains,
            ["sub.example.com", "example.com", "example.com:8080"]
        );

        // Patterns written for upstream's `://host` form work too.
        let rule = Rule::new("://(.+\\.)?example\\.com").unwrap();
        let report = Report::build(
            &result(),
            ReportOptions {
                only: Some(("://(.+\\.)?example\\.com", &rule)),
                ..opts(true)
            },
        );
        assert_eq!(
            report.link_count(),
            3,
            "the two example.com scripts and `:8080`, not other.io"
        );
    }

    #[test]
    fn fuzz_hits_are_sorted_and_reported_on_demand() {
        let mut result = result();
        result
            .fuzz
            .push(link("http://example.com/x", LinkKind::Url, 404));
        result
            .fuzz
            .push(link("http://example.com/y", LinkKind::Url, 200));
        result.truncated = true;
        let report = Report::build(
            &result,
            ReportOptions {
                fuzzed: true,
                ..opts(true)
            },
        );
        assert!(report.fuzzed && report.truncated);
        assert_eq!(
            report
                .fuzz
                .iter()
                .map(|l| l.key.as_str())
                .collect::<Vec<_>>(),
            ["http://example.com/y", "http://example.com/x"]
        );
        let report = Report::build(&result, opts(true));
        assert!(!report.fuzzed && report.fuzz.is_empty());
    }

    #[test]
    fn info_hits_are_grouped_in_upstream_order() {
        use crate::model::InfoHit;
        let hit = |category: &str, value: &str| InfoHit {
            category: category.into(),
            value: value.into(),
        };
        let mut result = TargetResult::new("http://example.com/", "example.com");
        result.infos.push(InfoRecord {
            source: "http://example.com/a.js".into(),
            hits: vec![
                hit("Other", "key-1"),
                hit("jwt", "eyJhbGci"),
                hit("Email", "a@b.io"),
            ],
        });
        result.infos.push(InfoRecord {
            source: "http://example.com/b.js".into(),
            hits: vec![
                hit("Phone", "13800000000"),
                hit("jwt", "eyJother"),
                hit("Email", "c@d.io"),
                hit("Token", "tok-1"),
            ],
        });
        result.infos.push(InfoRecord {
            source: "http://example.com/c.js".into(),
            hits: vec![hit("token", "tok-2")],
        });

        let groups = info_groups(&result.infos);
        let summary: Vec<(&str, usize)> = groups
            .iter()
            .map(|g| (g.name.as_str(), g.hits.len()))
            .collect();
        assert_eq!(
            summary,
            [
                ("Phone", 1),
                ("Email", 2),
                ("JWT", 2),
                ("Other", 1),
                ("Token", 2)
            ]
        );
        assert_eq!(
            groups[1].hits,
            [
                ("a@b.io".to_string(), "http://example.com/a.js".to_string()),
                ("c@d.io".to_string(), "http://example.com/b.js".to_string())
            ]
        );
        // `token` is the same custom category and keeps the name of its first hit.
        assert_eq!(
            groups[4]
                .hits
                .iter()
                .map(|(value, _)| value.as_str())
                .collect::<Vec<_>>(),
            ["tok-1", "tok-2"]
        );
        assert!(info_groups(&[]).is_empty());
    }

    #[test]
    fn added_categories_come_in_config_order() {
        use crate::model::InfoHit;
        let hit = |category: &str, value: &str| InfoHit {
            category: category.into(),
            value: value.into(),
        };
        // Found out of their order, and around a custom category.
        let mut result = TargetResult::new("http://example.com/", "example.com");
        result.infos.push(InfoRecord {
            source: "http://example.com/a.js".into(),
            hits: vec![hit("PrivateKey", "pem"), hit("Zebra", "z")],
        });
        result.infos.push(InfoRecord {
            source: "http://example.com/b.js".into(),
            hits: vec![hit("credential", "c"), hit("AccessKey", "a")],
        });
        let groups = info_groups(&result.infos);
        let names: Vec<&str> = groups.iter().map(|group| group.name.as_str()).collect();
        assert_eq!(names, ["AccessKey", "PrivateKey", "Credential", "Zebra"]);
    }

    #[test]
    fn formats_and_destinations() {
        for (path, format) in [
            ("a.json", Format::Json),
            ("a.JSON", Format::Json),
            ("dir.with.dots/x.csv", Format::Csv),
            ("x.html", Format::Html),
            ("x.htm", Format::Html),
            ("x.TXT", Format::Txt),
        ] {
            assert_eq!(Format::from_path(path), Some(format), "{path}");
        }
        assert_eq!(Format::from_path("out"), None);
        assert_eq!(Format::from_path("dir/x.zip"), None);
        assert_eq!(
            Format::from_path("dir/.json"),
            None,
            "a dot-file has no extension"
        );
        assert_eq!(
            destinations("r.json", "example.com"),
            [(Format::Json, PathBuf::from("r.json"))]
        );

        // A directory: every format under `<out>/<site>/`, `:` written as `：`.
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let actual: Vec<(Format, PathBuf)> =
            destinations(out.to_str().unwrap(), "example.com:8080")
                .into_iter()
                .map(|(f, p)| (f, p.strip_prefix(dir.path()).unwrap().to_path_buf()))
                .collect();
        let site = Path::new("out").join("example.com：8080");
        let expected: Vec<(Format, PathBuf)> = ALL_FORMATS
            .iter()
            .zip(["json", "csv", "html", "txt"])
            .map(|(format, ext)| (*format, site.join(format!("example.com：8080.{ext}"))))
            .collect();
        assert_eq!(actual, expected);

        // Files that exist are not overwritten.
        let on_disk = out.join("example.com：8080");
        std::fs::create_dir_all(&on_disk).unwrap();
        std::fs::write(on_disk.join("example.com：8080.json"), "old").unwrap();
        let files = destinations(out.to_str().unwrap(), "example.com:8080");
        assert_eq!(files[0].1, on_disk.join("example.com：8080(1).json"));
        assert_eq!(files[1].1, on_disk.join("example.com：8080.csv"));

        assert_eq!(file_name("a<b>:80"), "a_b_：80");
    }
}
