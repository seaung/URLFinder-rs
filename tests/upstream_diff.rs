//! Differential test against upstream pingc0y/URLFinder: the same offline
//! fixtures, served by two local servers, the same flags, the JSON of both,
//! link by link.
//!
//! Skipped unless `URLFINDER_UPSTREAM` names the Go binary:
//!
//! ```text
//! go install github.com/pingc0y/URLFinder@master
//! URLFINDER_UPSTREAM=<GOPATH>/bin/URLFinder cargo test --test upstream_diff -- --nocapture
//! ```
//!
//! With `URLFINDER_DIFF_OUT` set to a directory, the three reports of every
//! run are kept there, as `<fixture> <flags>/{upstream,parity,extended}.json`.
//!
//! What must hold:
//!
//! - parity (`--no-extra-rules`): nothing of what upstream lists is missing
//!   except upstream's own defects ([`Defect`]), and nothing is listed that
//!   upstream does not have;
//! - extended (the default): every real link of upstream's is there, and a
//!   link upstream cut at an HTML entity is there whole;
//! - with `-s`, the status and size of every link both tools list are equal.
//!
//! What more the extended passes find is printed, not asserted.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::process::{Command, Output};

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BIN: &str = env!("CARGO_BIN_EXE_urlfinder-rs");

/// The flags of one run, shared by both tools.
const RUNS: &[(&str, &[&str])] = &[
    ("-m 1", &[]),
    ("-m 2", &["-m", "2"]),
    ("-m 3", &["-m", "3"]),
    ("-s all -m 2", &["-s", "all", "-m", "2"]),
    ("-s all -m 2 -z 1", &["-s", "all", "-m", "2", "-z", "1"]),
    (
        "-m 2 -d 127\\.0\\.0\\.1",
        &["-m", "2", "-d", r"127\.0\.0\.1"],
    ),
];

/// One offline site: routes with their bodies, and the entries to scan.
struct Fixture {
    /// `(path, body, content-type)`
    routes: Routes,
    /// Served by a second server standing in for other hosts the site links to.
    offsite: Routes,
    entries: Vec<String>,
}

type Routes = Vec<(&'static str, Vec<u8>, &'static str)>;

const HTML: &str = "text/html; charset=utf-8";
const JS: &str = "application/javascript";

fn page(body: &str) -> (&'static str, Vec<u8>, &'static str) {
    ("/", body.as_bytes().to_vec(), HTML)
}

fn route(p: &'static str, body: &str, kind: &'static str) -> (&'static str, Vec<u8>, &'static str) {
    (p, body.as_bytes().to_vec(), kind)
}

/// A plain site: relative links, a script with requests, a link off-site,
/// an absolute link with the port.
fn site(b: &str, c: &str) -> Fixture {
    let routes: Routes = vec![
        route(
            "/",
            &format!(
                r#"<html><head><title>Home &amp; Garden</title><script src="/static/app.js"></script></head>
<body><a href="/about">About</a><a href="/app">App</a><a href="{c}/x">Other</a>
<a href="{b}/abs?x=1&amp;y=2">Abs</a><img src="/img/logo.png"><a href="/docs/readme">Docs</a></body></html>"#
            ),
            HTML,
        ),
        route(
            "/about",
            r#"<html><body><a href='/'>Home</a><a href="/docs/readme">Docs</a><a href="/app">App</a></body></html>"#,
            HTML,
        ),
        route(
            "/app",
            r#"<html><head><script src="/static/app.js"></script><script src="/static/lib/util.js"></script></head>
<body><a href="/about">About</a><a href="/login">Login</a></body></html>"#,
            HTML,
        ),
        route(
            "/docs/readme",
            r#"<html><body><a href="../about">Up</a></body></html>"#,
            HTML,
        ),
        route(
            "/login",
            "<html><body><form action='/session'><input name='user'></form></body></html>",
            HTML,
        ),
        route(
            "/static/app.js",
            &format!(
                r#"fetch("/api/users"); var config = {{ url: "/api/config.json" }};
axios.get('/api/items').then(r => console.log(r)); var old = "{c}/api/v1";"#
            ),
            JS,
        ),
        route(
            "/static/lib/util.js",
            r#"var base = "/static/"; var s = require("./helper.js"); var u = "/static/lib/helper.js";"#,
            JS,
        ),
        route(
            "/static/lib/helper.js",
            "module.exports = { version: 1 };",
            JS,
        ),
    ];
    let offsite: Routes = vec![
        route(
            "/x",
            &format!(
                r#"<html><body><a href="/there">There</a><a href="{c}/abs-too">Abs</a></body></html>"#
            ),
            HTML,
        ),
        route("/there", "<html><body>there</body></html>", HTML),
        route("/api/v1", r#"{"ok":true}"#, "application/json"),
    ];
    Fixture {
        routes,
        offsite,
        entries: vec![format!("{b}/")],
    }
}

/// A single-page app: hash routes, unquoted attributes, template strings,
/// an `import`, a `pushState`.
fn spa(b: &str, c: &str) -> Fixture {
    let routes: Routes = vec![
        page(&format!(
            r##"<html><head><script src="/app.js"></script></head>
<body><a href=/login>Login</a><a href="#/users">Users</a><a href="{b}/#/orders">Orders</a>
<iframe src=/embed></iframe><form action="/search"><input name=q></form>
<meta http-equiv="refresh" content="0;url=/moved"></body></html>"##
        )),
        route(
            "/app.js",
            &format!(
                r#"const routes = ["/api/users", '/api/items', `/api/orders/${{id}}`];
fetch(`/api/v1/profile`).then(r => r.json());
history.pushState({{}}, "", "/spa/page");
import "./chunk.js";
const cfg = {{ url: "/api/config", baseURL: '{c}/api' }};
const lazy = () => import('/lazy.js');"#
            ),
            JS,
        ),
        route(
            "/chunk.js",
            r#"// GET /api/chunk-data
export const endpoint = "/api/chunk";"#,
            JS,
        ),
        route("/lazy.js", "export default () => '/api/lazy';", JS),
        route(
            "/login",
            "<html><body><a href=/Logout>Out</a></body></html>",
            HTML,
        ),
        route("/embed", "<html><body>embedded</body></html>", HTML),
        route("/search", "<html><body>search</body></html>", HTML),
        route("/moved", "<html><body>moved</body></html>", HTML),
        route("/spa/page", "<html><body>page</body></html>", HTML),
    ];
    let offsite: Routes = vec![route("/api", r#"{"api":true}"#, "application/json")];
    Fixture {
        routes,
        offsite,
        entries: vec![format!("{b}/")],
    }
}

/// A GBK page: the Chinese in its link is written in GBK, not UTF-8.
fn gbk(b: &str, _c: &str) -> Fixture {
    // 搜索 / 中文 in GBK.
    let body: Vec<u8> = format!(
        "<html><head><title>GBK</title></head><body><a href=\"/gbk-page\">Page</a><a href=\"{b}/gbk\">Abs</a><a href=\"/"
    )
    .as_bytes()
    .iter()
    .copied()
    .chain(b"\xCB\xD1\xCB\xF7?q=".iter().copied())
    .chain(b"\xD6\xD0\xCE\xC4".iter().copied())
    .chain(
        br#"><img src="/img/chinese.png"></a></body></html>"#.iter().copied(),
    )
    .collect();
    let routes: Routes = vec![
        ("/", body, "text/html; charset=gbk"),
        route("/gbk-page", "<html><body>gbk</body></html>", HTML),
    ];
    Fixture {
        routes,
        offsite: Vec::new(),
        entries: vec![format!("{b}/")],
    }
}

/// A script with a source map whose `sourcesContent` holds the original code.
fn source_map(b: &str, _c: &str) -> Fixture {
    let routes: Routes = vec![
        page(r#"<html><head><script src="/dist/app.min.js"></script></head><body></body></html>"#),
        route(
            "/dist/app.min.js",
            r#"!function(){"use strict";console.log("ok")}();
//# sourceMappingURL=app.min.js.map
//# sourceURL=webpack://app/dist/app.min.js"#,
            JS,
        ),
        route(
            "/dist/app.min.js.map",
            &format!(
                r#"{{"version":3,"file":"app.min.js","sources":["../src/index.ts","../src/api.ts"],
"sourcesContent":["import {{ request }} from './api';\nrequest(\"/api/from-map\");\nconst u = '{b}/map/abs';",
"export const request = (p) => fetch(p);\n// call /api/v2/map"],"names":[],"mappings":"AAAA"}}"#
            ),
            "application/json",
        ),
        route(
            "/src/index.ts",
            "import { request } from './api'; request('/api/from-map');",
            "text/plain",
        ),
    ];
    Fixture {
        routes,
        offsite: Vec::new(),
        entries: vec![format!("{b}/")],
    }
}

/// Links written with the host and port, and protocol-relative.
fn ports(b: &str, c: &str) -> Fixture {
    let routes: Routes = vec![
        page(&format!(
            r#"<html><body>
<a href="{b}/api/things">Things</a>
<script>var u = "{b}/api/js-endpoint?x=1"; var v = "{b}/static/abs.js"; var w = "//127.0.0.1:{p}/proto.js";</script>
<a href="{c}/y">Other</a><a href="{b}:1/bad">Bad</a></body></html>"#,
            p = b.rsplit(':').next().unwrap()
        )),
        route("/api/things", r#"{"things":[]}"#, "application/json"),
        route("/static/abs.js", "var x = 1;", JS),
        route("/proto.js", "var y = 2;", JS),
    ];
    let offsite: Routes = vec![route("/y", "<html><body>y</body></html>", HTML)];
    Fixture {
        routes,
        offsite,
        entries: vec![format!("{b}/")],
    }
}

/// Builds a fixture for the two origins: the target's and the other hosts'.
type Build = fn(&str, &str) -> Fixture;

const FIXTURES: &[(&str, Build)] = &[
    ("site", site),
    ("spa", spa),
    ("gbk", gbk),
    ("map", source_map),
    ("ports", ports),
];

async fn serve(build: Build) -> (MockServer, MockServer, Fixture) {
    async fn mount(server: &MockServer, routes: &Routes) {
        for (route, body, kind) in routes {
            Mock::given(method("GET"))
                .and(path(*route))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_bytes(body.clone())
                        .insert_header("content-type", *kind),
                )
                .mount(server)
                .await;
        }
    }
    let server = MockServer::start().await;
    let offsite = MockServer::start().await;
    let base = |server: &MockServer| {
        server
            .uri()
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .map(|port| format!("http://127.0.0.1:{port}"))
            .expect("the URI ends with the port")
    };
    let fixture = build(&base(&server), &base(&offsite));
    mount(&server, &fixture.routes).await;
    mount(&offsite, &fixture.offsite).await;
    (server, offsite, fixture)
}

/// Run a tool on `url` with the flags, writing JSON to `out`; the exit code.
fn scan(bin: &str, url: &str, args: &[&str], out: &Path, workdir: &Path, extra: &[&str]) -> Output {
    Command::new(bin)
        .arg("-u")
        .arg(url)
        .args(args)
        .arg("-o")
        .arg(out)
        .args(extra)
        .current_dir(workdir)
        .output()
        .unwrap_or_else(|e| panic!("{bin} runs: {e}"))
}

/// The report a tool wrote, or why it did not.
fn report_of(file: &Path, tool: &str, run: &str, out: &Output) -> serde_json::Value {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "{tool} on {run}: not JSON ({e}); exit {:?}, stdout:\n{}\nstderr:\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

/// Run one tool and read its report; with `URLFINDER_DIFF_OUT` set to a
/// directory the three reports of every run are kept there to look into.
fn run_tool(
    bin: &str,
    tool: &str,
    entry: &str,
    args: &[&str],
    workdir: &Path,
    extra: &[&str],
    keep: Option<&Path>,
) -> (Output, serde_json::Value) {
    let _ = std::fs::create_dir_all(workdir);
    let file = workdir.join(format!("{tool}.json"));
    let _ = std::fs::remove_file(&file);
    let out = scan(bin, entry, args, &file, workdir, extra);
    let report = report_of(&file, tool, entry, &out);
    if let Some(dir) = keep {
        let _ = std::fs::copy(&file, dir.join(format!("{}.json", tool)));
    }
    (out, report)
}

/// The URL as either tool may write it: parsed and serialized, so that a
/// decoded and a percent-encoded spelling of one URL meet.
fn canonical(url: &str) -> String {
    let url = url.trim();
    url::Url::parse(url)
        .map(|u| u.to_string())
        .unwrap_or_else(|_| url.to_string())
}

/// The groups of a report, as both tools write them.
const GROUPS: [&str; 5] = ["url", "urlOther", "js", "jsOther", "fuzz"];

/// A link as a report lists it.
struct Listed {
    url: String,
    /// Status and size after `-s`; empty without it.
    status: String,
    size: String,
}

/// Every link of a report, whatever its group, in the order listed.
fn links_of(report: &serde_json::Value) -> Vec<Listed> {
    let mut links = Vec::new();
    for group in GROUPS {
        for link in report[group].as_array().into_iter().flatten() {
            links.push(Listed {
                url: link["Url"].as_str().unwrap_or_default().to_string(),
                status: link["Status"].as_str().unwrap_or_default().to_string(),
                size: link["Size"].as_str().unwrap_or_default().to_string(),
            });
        }
    }
    links
}

/// Every URL in a report, whatever its group.
fn urls_of(links: &[Listed]) -> BTreeSet<String> {
    links.iter().map(|l| canonical(&l.url)).collect()
}

/// What upstream lists that is not a link anybody could open: each a defect
/// of its regular expressions, which ours does not reproduce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Defect {
    /// Not a URL (`http://host:8080:1/x`: the attribute as written).
    NotUrl,
    /// A reference in another scheme joined onto the page: the `=` rule of
    /// `jsFind` takes `webpack://app/x.js` for a script.
    SchemeInPath,
    /// Cut at the `;` of an HTML entity: `…?x=1&amp;y=2"` gives `…?x=1&amp`.
    CutAtEntity,
}

fn defect(url: &str) -> Option<Defect> {
    let Ok(parsed) = url::Url::parse(url) else {
        return Some(Defect::NotUrl);
    };
    if parsed.path().contains("://") {
        return Some(Defect::SchemeInPath);
    }
    parsed
        .query()
        .is_some_and(|q| q.ends_with("&amp"))
        .then_some(Defect::CutAtEntity)
}

/// Whether `ours` has the link upstream cut at an entity, whole.
fn restored(url: &str, ours: &BTreeSet<String>) -> bool {
    let stem = url.strip_suffix("amp").unwrap_or(url);
    ours.range(stem.to_string()..)
        .next()
        .is_some_and(|u| u.starts_with(stem))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_url_upstream_finds_is_found() {
    let Ok(upstream) = std::env::var("URLFINDER_UPSTREAM") else {
        eprintln!("URLFINDER_UPSTREAM is not set: skipped");
        return;
    };
    let keep = std::env::var_os("URLFINDER_DIFF_OUT").map(std::path::PathBuf::from);
    if let Some(dir) = &keep {
        let _ = std::fs::create_dir_all(dir);
    }
    let work = tempfile::tempdir().unwrap();
    let mut problems = Vec::new();
    // Upstream's real links over every run, and how many of them ours lists.
    let (mut real, mut found, mut verified) = (0, 0, 0);
    // The defects of upstream ours does not reproduce, over the parity runs.
    let mut defects: BTreeMap<Defect, usize> = BTreeMap::new();
    let mut garbled = 0;

    for &(name, build) in FIXTURES {
        let (server, _offsite, fixture) = serve(build).await;
        for entry in &fixture.entries {
            for (label, args) in RUNS {
                let run = format!("{name} {label}");
                // The reports of one run are kept under a name of their own.
                let keep = keep
                    .as_ref()
                    .map(|dir| dir.join(format!("{} {}", name, label.replace([' ', '\\'], "_"))));
                if let Some(dir) = &keep {
                    let _ = std::fs::create_dir_all(dir);
                }
                let workdir = work.path().to_path_buf();
                let (theirs, theirs_report) = run_tool(
                    &upstream,
                    "upstream",
                    entry,
                    args,
                    &workdir,
                    &[],
                    keep.as_deref(),
                );
                let (parity, parity_report) = run_tool(
                    BIN,
                    "parity",
                    entry,
                    args,
                    &workdir,
                    &["--no-banner", "--no-extra-rules"],
                    keep.as_deref(),
                );
                let (extended, extended_report) = run_tool(
                    BIN,
                    "extended",
                    entry,
                    args,
                    &workdir,
                    &["--no-banner"],
                    keep.as_deref(),
                );

                // Nothing compared would pass unnoticed.
                let theirs_links = links_of(&theirs_report);
                if theirs_links.is_empty() {
                    problems.push(format!(
                        "{run}: upstream lists nothing (exit {:?}): its CLI or these fixtures changed",
                        theirs.status.code()
                    ));
                    continue;
                }
                for (mode, out) in [("parity", &parity), ("extended", &extended)] {
                    if out.status.code() != Some(0) {
                        problems.push(format!(
                            "{run}: urlfinder-rs ({mode}) exits {:?}: {}",
                            out.status.code(),
                            String::from_utf8_lossy(&out.stderr)
                        ));
                    }
                }

                // What upstream made of bytes that are not UTF-8 is not a URL
                // anybody could compare: counted apart.
                let (not_utf8, theirs_urls): (BTreeSet<String>, BTreeSet<String>) =
                    urls_of(&theirs_links)
                        .into_iter()
                        .partition(|u| u.contains("%EF%BF%BD"));
                garbled += not_utf8.len();
                let parity_links = links_of(&parity_report);
                let extended_links = links_of(&extended_report);
                let parity_urls = urls_of(&parity_links);
                let extended_urls = urls_of(&extended_links);

                // Parity (`--no-extra-rules`): upstream's result set, less its defects.
                for url in parity_urls.difference(&theirs_urls) {
                    problems.push(format!(
                        "{run}: --no-extra-rules lists what upstream does not: {url}"
                    ));
                }
                for url in theirs_urls.difference(&parity_urls) {
                    match defect(url) {
                        Some(d) => *defects.entry(d).or_default() += 1,
                        None => problems.push(format!("{run}: --no-extra-rules misses {url}")),
                    }
                }

                // Extended (the default): every real link of upstream's is
                // there, and what upstream cut at an entity is there whole.
                for url in theirs_urls.difference(&extended_urls) {
                    match defect(url) {
                        Some(Defect::CutAtEntity) if restored(url, &extended_urls) => {}
                        Some(_) => {}
                        None => problems.push(format!("{run}: misses {url}")),
                    }
                }
                real += theirs_urls.iter().filter(|u| defect(u).is_none()).count();
                found += theirs_urls
                    .intersection(&extended_urls)
                    .filter(|u| defect(u).is_none())
                    .count();

                // What `-s` verified: the status and size of the links both list.
                let ours: HashMap<String, (String, String)> = extended_links
                    .iter()
                    .map(|l| (canonical(&l.url), (l.status.clone(), l.size.clone())))
                    .collect();
                for link in &theirs_links {
                    if link.status.is_empty() {
                        continue;
                    }
                    let Some((status, size)) = ours.get(&canonical(&link.url)) else {
                        continue;
                    };
                    verified += 1;
                    if status != &link.status || size != &link.size {
                        problems.push(format!(
                            "{run}: {} is {} / {} bytes upstream, {status} / {size} ours",
                            link.url, link.status, link.size
                        ));
                    }
                }

                let more: Vec<&String> = extended_urls.difference(&theirs_urls).collect();
                println!(
                    "{name:5} {label:22} upstream {:3} | parity {:3} | extended {:3} (+{})",
                    theirs_links.len(),
                    parity_links.len(),
                    extended_links.len(),
                    more.len(),
                );
                if !more.is_empty() {
                    println!("      extended also finds: {more:?}");
                }
            }
        }
        drop(server);
    }
    println!("upstream URLs that are not UTF-8 (not compared): {garbled}");
    println!("upstream defects, not reproduced: {defects:?}");
    println!("upstream's real links: {real}; listed by urlfinder-rs: {found}");
    println!("links both tools verified, status and size compared: {verified}");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(
        real > 0 && found == real,
        "found {found} of upstream's {real} links"
    );
    assert!(verified > 0, "no verified link was compared");
}

#[test]
fn upstream_defects_are_told_from_links() {
    assert_eq!(defect("http://h:8080:1/x"), Some(Defect::NotUrl));
    assert_eq!(
        defect("http://h/dist/webpack://app/dist/x.js"),
        Some(Defect::SchemeInPath)
    );
    assert_eq!(defect("http://h/abs?x=1&amp"), Some(Defect::CutAtEntity));
    // Links that only look like one of these.
    assert_eq!(defect("http://h/abs?x=1&amp;y=2"), None);
    assert_eq!(defect("http://h/x?next=https://h//y"), None);
    assert_eq!(defect("http://h/x?a=1&amp=2"), None);
    assert_eq!(defect("http://h/x?amp"), None);

    let whole: BTreeSet<String> = ["http://h/abs?x=1&y=2".to_string()].into_iter().collect();
    assert!(restored("http://h/abs?x=1&amp", &whole));
    let other: BTreeSet<String> = ["http://h/abs".to_string()].into_iter().collect();
    assert!(!restored("http://h/abs?x=1&amp", &other));
}
