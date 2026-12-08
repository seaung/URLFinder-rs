//! The binary end to end, against a local server: what goes to stdout, what
//! to stderr, the files of `-o`, and the exit codes.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BIN: &str = env!("CARGO_BIN_EXE_urlfinder-rs");

/// The home page: links, a script, a quoted address (upstream's info rules
/// want the quotes), and one link leaving the site (only ever listed: the
/// page behind it is never fetched).
const PAGE: &str = r#"<html><head><title>Home &amp; Garden</title><script src="/static/app.js"></script></head>
<body><a href="/about">About</a><a href="https://other.io/x">Other</a><script>var contact = "dev@example.com";</script></body></html>"#;

/// A page that stays on the site, for the modes that request every link.
const APP_PAGE: &str = r#"<html><head><title>App</title><script src="/static/app.js"></script></head>
<body><a href="/about">About</a></body></html>"#;

const APP_JS: &str = r#"fetch("/api/users"); var config = { url: "/api/config.json" };"#;

/// A site with a home page, an app page, a script and an about page;
/// everything else is a 404.
async fn site() -> MockServer {
    let server = MockServer::start().await;
    for (route, body, kind) in [
        ("/", PAGE, "text/html; charset=utf-8"),
        ("/app", APP_PAGE, "text/html; charset=utf-8"),
        ("/static/app.js", APP_JS, "application/javascript"),
        (
            "/about",
            "<html><body><a href='/'>Home</a></body></html>",
            "text/html",
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(body)
                    .insert_header("content-type", kind),
            )
            .mount(&server)
            .await;
    }
    server
}

/// The port of `server` (wiremock names it in the URI only).
fn port(server: &MockServer) -> u16 {
    server
        .uri()
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .expect("the URI ends with the port")
}

/// Run the tool. The blocking call needs a worker to spare, hence the
/// multi-thread runtime of every test.
fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("the binary runs")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_on_stdout_status_on_stderr() {
    let server = site().await;
    let url = format!("{}/", server.uri());
    let out = run(&["-u", &url, "--no-banner"]);
    assert_eq!(out.status.code(), Some(0));
    let (out, err) = (stdout(&out), stderr(&out));
    // The report: the page's links and the address it contains.
    for expected in [
        "URL to 127.0.0.1",
        "/static/app.js",
        "/about",
        "https://other.io/x",
        "dev@example.com",
    ] {
        assert!(out.contains(expected), "stdout lacks {expected:?}:\n{out}");
    }
    // Without `-s` nothing is verified: no status column.
    assert!(!out.contains("Status:"), "{out}");
    // The chatter stays off stdout, and so does every colour code.
    assert!(
        err.contains("Target URL: ") && err.contains("Spider OK"),
        "{err}"
    );
    assert!(
        !out.contains("Spider OK") && !out.contains("Target URL"),
        "{out}"
    );
    assert!(!out.contains('\x1b') && !err.contains('\x1b'), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verified_report_and_url_list() {
    let server = site().await;
    let url = format!("{}/app", server.uri());
    let out = stdout(&run(&["-u", &url, "-s", "all", "--no-banner"]));
    assert!(
        out.contains("/about") && out.contains("Status: 200"),
        "{out}"
    );
    // The script directory and the root are probed with the default names;
    // what is missing is labelled 404, not dropped.
    assert!(out.contains("Status: 404"), "{out}");

    let urls = stdout(&run(&[
        "-u",
        &url,
        "-s",
        "all",
        "--urls-only",
        "--no-banner",
    ]));
    let lines: Vec<&str> = urls.lines().collect();
    assert!(lines.iter().any(|l| l.ends_with("/about")), "{urls}");
    assert!(lines.iter().all(|l| l.starts_with("http://")), "{urls}");
    // Only what answers 200 is kept.
    let ok = stdout(&run(&[
        "-u",
        &url,
        "-s",
        "200",
        "--urls-only",
        "--no-banner",
    ]));
    assert!(ok.contains("/about") && !ok.contains("Status: 404"), "{ok}");
    assert!(
        ok.lines()
            .all(|l| l.ends_with("/about") || l.ends_with("/app") || l.ends_with("app.js")),
        "{ok}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subdomains_are_grouped_in_the_reports() {
    let server = MockServer::start().await;
    let mirror = MockServer::start().await;
    // Links to the page's own host, to the same host on another port, to a
    // subdomain and to the apex domain (`example.com` would do, but upstream's
    // default `urlFiler` blacklists it as a placeholder).
    let page = format!(
        r#"<html><body><a href="{server}/self">Self</a><a href="{mirror}/x">Mirror</a><a href="https://www.other.io/a">Sub</a><a href="https://other.io/b">Apex</a></body></html>"#,
        server = server.uri(),
        mirror = mirror.uri()
    );
    for (route, body) in [
        (&server, page.as_str()),
        (&mirror, "<html><body></body></html>"),
    ] {
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(body)
                    .insert_header("content-type", "text/html"),
            )
            .mount(route)
            .await;
    }
    let (here, there) = (port(&server), port(&mirror));
    let url = format!("{}/", server.uri());
    let out = run(&["-u", &url, "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let report = stdout(&out);
    // Two hosts under `127.0.0.1`, two under `other.io`: the count is the
    // number of hosts, each group a headline over indented host lines.
    let grouped = format!(
        "4 Domain\n127.0.0.1 (2)\n    127.0.0.1:{here} \n    127.0.0.1:{there} \nother.io (2)\n    www.other.io \n    other.io \n"
    );
    assert!(report.contains(&grouped), "{report}");

    // The text file holds the same section, the HTML table a column per
    // domain and host, a domain with several hosts named once over their
    // rows; CSV and JSON keep upstream's flat list.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let out = run(&["-u", &url, "-o", root.to_str().unwrap(), "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let host = format!("127.0.0.1：{here}");
    let read = |ext: &str| {
        let file = root.join(&host).join(format!("{host}.{ext}"));
        std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
    };
    assert!(read("txt").contains(&grouped), "{}", read("txt"));
    assert!(
        read("html").contains(&format!(
            "<th>Domain</th><th>Host</th></tr></thead><tbody>\
             <tr><td rowspan=\"2\" class=\"group\">127.0.0.1</td><td>127.0.0.1:{here}</td></tr>\n\
             <tr><td>127.0.0.1:{there}</td></tr>\n\
             <tr><td rowspan=\"2\" class=\"group\">other.io</td><td>www.other.io</td></tr>\n\
             <tr><td>other.io</td></tr>\n"
        )),
        "{}",
        read("html")
    );
    let csv = read("csv");
    assert!(
        csv.contains(&format!(
            "4 Domain\n127.0.0.1:{here}\n127.0.0.1:{there}\nwww.other.io\nother.io\n"
        )),
        "{csv}"
    );
    let json: serde_json::Value = serde_json::from_str(&read("json")).unwrap();
    assert_eq!(
        json["domain"],
        serde_json::json!([
            format!("127.0.0.1:{here}"),
            format!("127.0.0.1:{there}"),
            "www.other.io",
            "other.io"
        ])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fragment_is_not_a_redirect() {
    // The fragment never reaches the server: `/#/orders` answers like `/`,
    // and is verified as such, not as a redirect to `/`.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"<html><body><a href="/#/orders">Orders</a></body></html>"#)
                .insert_header("content-type", "text/html; charset=utf-8"),
        )
        .mount(&server)
        .await;
    let out = run(&[
        "-u",
        &format!("{}/", server.uri()),
        "-s",
        "all",
        "--no-banner",
    ]);
    let out = stdout(&out);
    assert!(
        out.contains("/#/orders") && out.contains("Status: 200"),
        "{out}"
    );
    assert!(!out.contains("302") && !out.contains(" -> "), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn thorough_mode_reads_the_script() {
    let server = site().await;
    let url = format!("{}/app", server.uri());
    // Mode 2 follows one level of links and three of scripts.
    let out = run(&["-u", &url, "-m", "2", "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = stdout(&out);
    assert!(
        out.contains("/api/users") && out.contains("/api/config.json"),
        "{out}"
    );
    // `-max` cuts the list and says so.
    let out = stdout(&run(&["-u", &url, "-m", "2", "-max", "3", "--no-banner"]));
    assert!(out.contains("达到 -max 上限"), "{out}");
    // Upstream's spellings of the multi-letter flags keep working.
    let out = run(&[
        "-u",
        &url,
        "-m",
        "2",
        "-time",
        "10",
        "-t",
        "3",
        "--no-banner",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn o_writes_files_and_names_them() {
    let server = site().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let url = format!("{}/", server.uri());
    let host = format!("127.0.0.1：{}", port(&server));

    // A directory: every format under `<o>/<site>/`.
    let o = root.join("out");
    let out = run(&["-u", &url, "-o", o.to_str().unwrap(), "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let printed = stdout(&out);
    assert!(
        printed.contains("URL --> ") && !printed.contains("JS to"),
        "{printed}"
    );
    for ext in ["json", "csv", "html", "txt"] {
        let file = o.join(&host).join(format!("{host}.{ext}"));
        let text =
            std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        assert!(text.contains("/about"), "{ext}: {text}");
    }
    let json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(o.join(&host).join(format!("{host}.json"))).unwrap(),
    )
    .unwrap();
    let keys: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        ["domain", "fuzz", "info", "js", "jsOther", "url", "urlOther"]
    );
    assert_eq!(json["fuzz"], serde_json::Value::Null);
    let html = std::fs::read_to_string(o.join(&host).join(format!("{host}.html"))).unwrap();
    assert!(
        html.contains("URLFinder Report") && html.contains("/about"),
        "{html}"
    );

    // A file name: that format alone.
    let file = root.join("report.json");
    let out = run(&["-u", &url, "-o", file.to_str().unwrap(), "--no-banner"]);
    assert_eq!(stdout(&out).lines().count(), 1, "{}", stdout(&out));
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .starts_with("{\"domain\":"),
        "{}",
        std::fs::read_to_string(&file).unwrap()
    );
    assert!(!root.join("report.csv").exists());

    // `--urls-only` ignores `-o`.
    let out = run(&[
        "-u",
        &url,
        "--urls-only",
        "-o",
        file.to_str().unwrap(),
        "--no-banner",
    ]);
    let listed = stdout(&out);
    assert_eq!(listed.lines().count(), 3, "{listed}");
    assert!(listed.lines().all(|l| l.starts_with("http")), "{listed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_report_per_line_and_one_for_all() {
    let server = site().await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("targets.txt");
    let url = format!("{}/", server.uri());
    std::fs::write(&file, format!("{url}\n\n{url}about\n")).unwrap();
    let file = file.to_str().unwrap();

    // `-f`: a report per target, a rule behind each, as upstream.
    let out = run(&["-f", file, "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (printed, err) = (stdout(&out), stderr(&out));
    assert_eq!(printed.matches("URL to 127.0.0.1").count(), 2, "{printed}");
    assert_eq!(printed.matches(&"-".repeat(40)).count(), 2, "{printed}");
    assert!(printed.trim_end().ends_with(&"-".repeat(40)), "{printed}");
    assert_eq!(err.matches("Target URL:").count(), 2, "{err}");

    // `-ff`: every target is one result.
    let out = run(&["-ff", file, "--no-banner"]);
    let (printed, err) = (stdout(&out), stderr(&out));
    assert_eq!(printed.matches("URL to 127.0.0.1").count(), 1, "{printed}");
    assert!(!printed.contains(&"-".repeat(40)), "{printed}");
    assert_eq!(err.matches("Target URL:").count(), 2, "{err}");

    // Targets from stdin.
    let mut child = Command::new(BIN)
        .args(["-f", "-", "--no-banner"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{url}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("/about"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_found_and_unreachable_targets() {
    // An empty page: the report says so on stderr, stdout stays empty.
    let server = MockServer::start().await;
    let out = run(&["-u", &format!("{}/", server.uri()), "--no-banner"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(stderr(&out).contains("未获取到数据"), "{}", stderr(&out));

    // A port nothing listens on: the protocol cannot be told (exit code 1).
    // The OS picks the number by handing out a listener, which is closed again.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let out = run(&["-u", &format!("127.0.0.1:{port}"), "--no-banner"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("无法识别协议"), "{}", stderr(&out));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_target_that_could_not_be_reached_says_why() {
    // Nothing listens on the port, and the URL says which scheme to speak:
    // not an error (upstream exits 0 as well), but the crawl's one failed
    // request is counted and its reason shown - without `-v`.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = format!("http://127.0.0.1:{port}/");
    let out = run(&["-u", &url, "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("Spider OK (1 failed)"), "{err}");
    assert!(err.contains(&format!("{url}: 连接失败")), "{err}");
    assert!(err.contains("未获取到数据"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exit_codes_and_messages() {
    let out = run(&["--no-banner"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("至少使用 -u -f -ff 指定一个url"),
        "{}",
        stderr(&out)
    );

    for (args, message) in [
        (
            &["-u", "https://a.com", "-t", "0"][..],
            "参数错误: thread must be greater than 0",
        ),
        (
            &["-u", "https://a.com", "-z", "1"],
            "参数错误: -z 需要与 -s 一起使用",
        ),
        (&["-u", "https://a.com", "-d", "("], "参数错误: -d 正则错误"),
        (
            &["-u", "https://a.com", "-s", "x"],
            "参数错误: -s 状态码无效",
        ),
    ] {
        let out = run(&[args, &["--no-banner"]].concat());
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(stderr(&out).contains(message), "{args:?}: {}", stderr(&out));
    }

    // Clap's own exit code for an unknown flag, and no banner before errors.
    let out = run(&["-q"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!stderr(&out).contains("Github:"), "{}", stderr(&out));

    // A broken config file.
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.yaml");
    std::fs::write(&config, "thread: [broken").unwrap();
    let out = run(&[
        "-u",
        "https://a.com",
        "-i",
        config.to_str().unwrap(),
        "--no-banner",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("配置文件错误"), "{}", stderr(&out));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn help_banner_and_completion() {
    for help in ["-h", "--help", "-help", "help"] {
        let out = run(&[help]);
        assert_eq!(out.status.code(), Some(0), "{help}");
        let printed = stdout(&out);
        for flag in [
            "-u, --url <URL>",
            "-ff <FILE>",
            "--max <N>",
            "--timeout",
            "--urls-only",
            "--check-update",
        ] {
            assert!(printed.contains(flag), "{help} lacks {flag:?}");
        }
        // The banner comes first, on stderr.
        assert!(stderr(&out).contains("Github:"), "{help}");
        assert!(!printed.contains("Github:"), "{help}");
    }
    // Opt-out of the banner.
    let out = run(&["-h", "--no-banner"]);
    assert!(!stderr(&out).contains("Github:"));
    // Completion scripts, and the version.
    assert!(stdout(&run(&["--completion", "bash"])).contains("urlfinder-rs"));
    assert_eq!(
        stdout(&run(&["--version"])),
        format!("urlfinder-rs {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i_creates_or_loads_the_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.yaml");
    let config = config.to_str().unwrap();

    // Missing: the default one is written and nothing is scanned.
    let out = run(&["-i", config, "-u", "https://a.com", "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("已创建默认配置"), "{}", stderr(&out));
    assert!(Path::new(config).is_file());

    // Present: an explicit flag still beats the file.
    let text = std::fs::read_to_string(config)
        .unwrap()
        .replace("thread: 50", "thread: 7");
    std::fs::write(config, text).unwrap();
    let out = run(&[
        "-i",
        config,
        "-t",
        "0",
        "-u",
        "https://a.com",
        "--no-banner",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("thread must be greater than 0"),
        "{}",
        stderr(&out)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn headers_of_the_flags_are_sent() {
    let server = MockServer::start().await;
    let url = format!("{}/", server.uri());
    let out = run(&[
        "-u",
        &url,
        "-a",
        "cli-ua",
        "-H",
        "X-Token: abc",
        "--no-banner",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let requests = server.received_requests().await.unwrap_or_default();
    let first = requests.first().expect("the page was requested");
    let header = |name: &str| {
        first
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    assert_eq!(header("user-agent").as_deref(), Some("cli-ua"));
    assert_eq!(header("x-token").as_deref(), Some("abc"));
}

/// The update API of `--check-update` as a server: every request answered
/// with `status` and the release `tag` (whose page is `url`).
async fn releases(status: u16, tag: &str, url: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(status).set_body_json(serde_json::json!({
                "tag_name": tag,
                "html_url": url,
                "draft": false,
                "prerelease": false,
            })),
        )
        .mount(&server)
        .await;
    server
}

/// Run the tool with the update API of `--check-update` at `api`.
fn run_checking(api: &str, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env("URLFINDER_UPDATE_URL", api)
        .output()
        .expect("the binary runs")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_check_is_opt_in_and_leaves_the_result_alone() {
    let server = site().await;
    let target = format!("{}/", server.uri());
    let current = env!("CARGO_PKG_VERSION");
    let page = "https://example.com/releases/tag/v999.0.0";
    let api = releases(200, "v999.0.0", page).await;
    // The cookies and the header are the target's, not the API's.
    let scan = [
        "-u",
        &target,
        "-c",
        "sid=1",
        "-H",
        "X-Token: abc",
        "--no-banner",
    ];
    let checking = [scan.as_slice(), &["--check-update"]].concat();

    // Without the flag nothing is asked and nothing said.
    let plain = run(&scan);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    assert!(api.received_requests().await.unwrap_or_default().is_empty());
    assert!(!stderr(&plain).contains("版本"));

    // With it: the notice on stderr, before the run; the result as it was.
    let out = run_checking(&api.uri(), &checking);
    assert_eq!(out.status.code(), plain.status.code(), "{}", stderr(&out));
    assert_eq!(stdout(&out), stdout(&plain));
    let err = stderr(&out);
    let notice = err.find("新版本可用").expect("the notice");
    assert!(
        err.contains(&format!("新版本可用: v999.0.0 (当前 {current})")),
        "{err}"
    );
    assert!(err.contains(&format!("下载: {page}")), "{err}");
    assert!(
        notice < err.find("Target URL: ").unwrap_or(usize::MAX),
        "{err}"
    );
    assert!(!stdout(&out).contains("新版本可用"));
    // Asked once, as the tool, with nothing of the target's.
    let requests = api.received_requests().await.unwrap_or_default();
    assert_eq!(requests.len(), 1);
    let headers = &requests[0].headers;
    assert_eq!(
        headers
            .get("user-agent")
            .and_then(|value| value.to_str().ok()),
        Some(concat!("urlfinder-rs/", env!("CARGO_PKG_VERSION")))
    );
    assert!(headers.get("cookie").is_none() && headers.get("x-token").is_none());

    // The latest release being the one running, a check that fails, an
    // answer that is no release: a line each, the result as it was.
    let same = releases(200, &format!("v{current}"), "").await;
    let out = run_checking(&same.uri(), &checking);
    assert_eq!((out.status.code(), stdout(&out)), (Some(0), stdout(&plain)));
    assert!(
        stderr(&out).contains(&format!("已是最新版本 ({current})")),
        "{}",
        stderr(&out)
    );
    for (status, tag, said) in [
        (403, "", "检查更新失败: HTTP 403"),
        (500, "", "检查更新失败: HTTP 500"),
        (200, "nightly", "检查更新失败: 发布信息的版本号无法识别"),
        (200, "", "检查更新失败: 发布信息的版本号无法识别"),
    ] {
        let api = releases(status, tag, "").await;
        let out = run_checking(&api.uri(), &checking);
        assert_eq!(
            (out.status.code(), stdout(&out)),
            (Some(0), stdout(&plain)),
            "{status} {tag:?}"
        );
        assert!(
            stderr(&out).contains(said),
            "{status} {tag:?}: {}",
            stderr(&out)
        );
    }
    // An answer from something else altogether (a proxy's error page).
    let garbage = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>gateway</html>"))
        .mount(&garbage)
        .await;
    let out = run_checking(&garbage.uri(), &checking);
    assert_eq!((out.status.code(), stdout(&out)), (Some(0), stdout(&plain)));
    assert!(
        stderr(&out).contains("检查更新失败: 发布信息无法解析"),
        "{}",
        stderr(&out)
    );
    // Nowhere to ask (a port nothing listens on): said the same way.
    let out = run_checking("http://127.0.0.1:9/latest", &checking);
    assert_eq!((out.status.code(), stdout(&out)), (Some(0), stdout(&plain)));
    let err = stderr(&out);
    assert!(
        err.contains("检查更新失败: 连接失败") && err.contains("Spider OK"),
        "{err}"
    );

    // A run that fails fails as it would: the check is not what failed it.
    // (A report that cannot be written: a directory sits where the file goes.)
    let blocked = tempfile::tempdir().unwrap();
    let report = blocked.path().join("out.json");
    std::fs::create_dir(&report).unwrap();
    let failing = ["-u", &target, "-o", report.to_str().unwrap(), "--no-banner"];
    let plain = run(&failing);
    assert_eq!(plain.status.code(), Some(1), "{}", stderr(&plain));
    let out = run_checking(
        &same.uri(),
        &[failing.as_slice(), &["--check-update"]].concat(),
    );
    assert_eq!(out.status.code(), plain.status.code(), "{}", stderr(&out));
    assert_eq!(stdout(&out), stdout(&plain));
    assert!(stderr(&out).contains("已是最新版本"), "{}", stderr(&out));

    // Nothing is asked of a run that does not scan: `-i` writing the config,
    // or a parameter error.
    let api = releases(200, "v999.0.0", page).await;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.yaml");
    let out = run_checking(
        &api.uri(),
        &[
            "-i",
            config.to_str().unwrap(),
            "--no-banner",
            "--check-update",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(config.is_file());
    let out = run_checking(
        &api.uri(),
        &[
            "-u",
            "https://a.com",
            "-t",
            "0",
            "--no-banner",
            "--check-update",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("参数错误: thread must be greater than 0"));
    assert!(!stderr(&out).contains("版本"));
    assert!(api.received_requests().await.unwrap_or_default().is_empty());
}

/// A page with sensitive information the way it turns up for real: in text
/// and attributes, without the quotes upstream's rules want. One address is
/// quoted, so that upstream's own rule has something to find too.
const LEAKY: &str = r#"<html><head><title>Portal</title></head><body>
<p>技术支持 13800138000</p><input type="hidden" id="ak" value="AKIAIOSFODNN7EXAMPLE">
<script>var cfg = {password: "admin123", intranet: "http://192.168.1.10:8080/api",
  contact: "dev@example.com"};</script></body></html>"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn added_info_rules_and_no_extra_rules() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(LEAKY)
                .insert_header("content-type", "text/html; charset=utf-8"),
        )
        .mount(&server)
        .await;
    let url = format!("{}/", server.uri());
    let dir = tempfile::tempdir().unwrap();

    // By default the rule pack is on: its categories follow upstream's.
    let out = run(&["-u", &url, "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let report = stdout(&out);
    for expected in [
        "13800138000",
        "dev@example.com",
        "AKIAIOSFODNN7EXAMPLE",
        "password: \"admin123\"",
        "192.168.1.10",
    ] {
        assert!(
            report.contains(expected),
            "stdout lacks {expected:?}:\n{report}"
        );
    }
    let groups = [
        "Phone",
        "Email",
        "Other",
        "AccessKey",
        "Credential",
        "PrivateIp",
    ];
    let at: Vec<usize> = groups
        .iter()
        .map(|name| {
            report
                .find(&format!(" {name} "))
                .expect("the group is listed")
        })
        .collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "{report}");

    // The JSON report: upstream's five are always there, the added ones when
    // they have a hit (in Go's key order).
    let file = dir.path().join("report.json");
    let out = run(&["-u", &url, "-o", file.to_str().unwrap(), "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let info = json["info"].as_object().unwrap();
    let keys: Vec<&str> = info.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "AccessKey",
            "Credential",
            "Email",
            "IDcard",
            "JWT",
            "Other",
            "Phone",
            "PrivateIp"
        ]
    );
    assert_eq!(info["IDcard"], serde_json::Value::Null);
    assert_eq!(info["JWT"], serde_json::Value::Null);
    assert_eq!(info["AccessKey"][0]["AccessKey"], "AKIAIOSFODNN7EXAMPLE");
    assert_eq!(
        info["Credential"][0]["Credential"],
        "password: \"admin123\""
    );
    assert_eq!(info["PrivateIp"][0]["PrivateIp"], "192.168.1.10");
    assert_eq!(info["Phone"][0]["Phone"], "13800138000");
    assert!(
        info["AccessKey"][0]["Source"]
            .as_str()
            .unwrap()
            .starts_with("http://127.0.0.1"),
        "{}",
        info["AccessKey"][0]["Source"]
    );

    // Upstream's result set: the added rules are left out, upstream's own
    // (the quoted address; the quoted intranet URL as a link) stay. Also with
    // a config file written by `-i`, which carries them merged into the
    // categories.
    let config = dir.path().join("config.yaml");
    let out = run(&["-i", config.to_str().unwrap(), "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(std::fs::read_to_string(&config).unwrap().contains("AKIA"));
    for extra in [
        vec!["--no-extra-rules"],
        vec!["-i", config.to_str().unwrap(), "--no-extra-rules"],
    ] {
        let mut args = vec!["-u", url.as_str()];
        args.extend_from_slice(&extra);
        args.push("--no-banner");
        let out = run(&args);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let parity = stdout(&out);
        assert!(parity.contains("dev@example.com"), "{parity}");
        for absent in [
            "AKIAIOSFODNN7EXAMPLE",
            "13800138000",
            "AccessKey",
            "Credential",
            "PrivateIp",
        ] {
            assert!(!parity.contains(absent), "stdout has {absent:?}:\n{parity}");
        }
    }
    let parity = dir.path().join("parity.json");
    let out = run(&[
        "-u",
        &url,
        "--no-extra-rules",
        "-o",
        parity.to_str().unwrap(),
        "--no-banner",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&parity).unwrap()).unwrap();
    let keys: Vec<&str> = json["info"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["Email", "IDcard", "JWT", "Other", "Phone"]);
    assert_eq!(json["info"]["Phone"], serde_json::Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passive_adds_what_the_archive_holds() {
    use wiremock::matchers::query_param;

    let server = site().await;
    let base = format!("http://127.0.0.1:{}", port(&server));
    // What a CDX server answers for the target: a URL the crawl has, two it
    // has not, a static asset and a URL of another host.
    let cdx_body = format!(
        "{base}/about\n{base}/old/page\n{base}/static/old.js\n{base}/img/logo.png\nhttp://elsewhere.io/y\n"
    );
    Mock::given(method("GET"))
        .and(path("/cdx/search/cdx"))
        .and(query_param("url", format!("127.0.0.1:{}/*", port(&server))))
        .and(query_param("fl", "original"))
        .and(query_param("collapse", "urlkey"))
        .and(query_param("limit", "20000"))
        .respond_with(ResponseTemplate::new(200).set_body_string(cdx_body))
        .mount(&server)
        .await;
    let cdx = format!("{base}/cdx/search/cdx");

    // Without `--passive` the archive is not asked.
    let out = run(&["-u", &format!("{base}/"), "-s", "all", "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(!stderr(&out).contains("Passive"), "{}", stderr(&out));
    let asked = server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .any(|r| r.url.path().starts_with("/cdx/"));
    assert!(!asked);

    // With it: the archived links are listed like the crawled ones, labelled
    // with their source and verified with the rest; the ones the crawl has
    // already are not repeated, the asset and the other host are left out.
    let out = run(&[
        "-u",
        &format!("{base}/"),
        "-s",
        "all",
        "--passive",
        "--cdx",
        &cdx,
        "--no-banner",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (report, err) = (stdout(&out), stderr(&out));
    assert!(
        err.contains("Passive OK (Wayback: 返回 5, 新增 2)"),
        "{err}"
    );
    let wayback: Vec<&str> = report
        .lines()
        .filter(|line| line.contains("Source: Wayback"))
        .collect();
    assert_eq!(wayback.len(), 2, "{report}");
    // Not on the site any more: 404, kept by `-s all`.
    assert!(
        wayback.iter().all(|line| line.contains("Status: 404")),
        "{report}"
    );
    for expected in ["/old/page", "/static/old.js"] {
        assert!(
            wayback.iter().any(|line| line.contains(expected)),
            "{report}"
        );
    }
    for absent in ["/img/logo.png", "elsewhere.io"] {
        assert!(!report.contains(absent), "stdout has {absent:?}:\n{report}");
    }
    assert_eq!(
        report
            .lines()
            .filter(|line| line.contains("/about"))
            .count(),
        1,
        "{report}"
    );
    // The JSON report names the source as well.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("report.json");
    let out = run(&[
        "-u",
        &format!("{base}/"),
        "--passive",
        "--cdx",
        &cdx,
        "-o",
        file.to_str().unwrap(),
        "--no-banner",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let json = std::fs::read_to_string(&file).unwrap();
    assert!(json.contains(r#""Source":"Wayback""#), "{json}");

    // An archive that does not answer costs a line, not the run.
    let down = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&down)
        .await;
    let out = run(&[
        "-u",
        &format!("{base}/"),
        "--passive",
        "--cdx",
        &format!("{}/cdx", down.uri()),
        "--no-banner",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains(&format!(
            "Passive 失败 (127.0.0.1:{}): CDX 接口返回 503",
            port(&server)
        )),
        "{err}"
    );
    assert!(!err.contains("Passive OK"), "{err}");
    assert!(stdout(&out).contains("/about"), "{}", stdout(&out));

    // `-ff`: every target's host is asked, a repeated one once.
    let other = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("<html><body></body></html>")
                .insert_header("content-type", "text/html"),
        )
        .mount(&other)
        .await;
    let other_base = format!("http://127.0.0.1:{}", port(&other));
    Mock::given(method("GET"))
        .and(path("/cdx/search/cdx"))
        .and(query_param("url", format!("127.0.0.1:{}/*", port(&other))))
        .and(query_param("fl", "original"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("{other_base}/gone\n")))
        .mount(&server)
        .await;
    let targets = dir.path().join("targets.txt");
    std::fs::write(&targets, format!("{base}/\n{other_base}/\n{base}/app\n")).unwrap();
    let out = run(&[
        "-ff",
        targets.to_str().unwrap(),
        "--passive",
        "--cdx",
        &cdx,
        "-v",
        "--no-banner",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (report, err) = (stdout(&out), stderr(&out));
    assert!(err.contains("返回 6, 新增 3"), "{err}");
    for host in [
        format!("127.0.0.1:{}", port(&server)),
        format!("127.0.0.1:{}", port(&other)),
    ] {
        assert!(err.contains(&host), "{err}");
    }
    assert!(
        report.contains("/old/page") && report.contains("/gone"),
        "{report}"
    );

    // `--cdx` alone names nothing.
    let out = run(&["-u", &format!("{base}/"), "--cdx", &cdx, "--no-banner"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("--cdx 需要与 --passive 一起使用"),
        "{}",
        stderr(&out)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unique_keeps_one_link_per_endpoint() {
    // Seven links, four endpoints: the parameter order, a tracker and an
    // anchor do not make an endpoint of their own.
    const PAGE: &str = r#"<html><body>
<a href="/api?b=2&amp;a=1">A</a><a href="/api?a=1&amp;b=2">B</a>
<a href="/x?utm_source=news">X</a><a href="/x">X</a>
<a href="/page#top">T</a><a href="/page">P</a>
<a href="/#/login">L</a></body></html>"#;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(PAGE)
                .insert_header("content-type", "text/html; charset=utf-8"),
        )
        .mount(&server)
        .await;
    let base = server.uri();

    // As found.
    let out = run(&["-u", &base, "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let report = stdout(&out);
    for expected in [
        "/api?b=2&a=1",
        "/api?a=1&b=2",
        "/x?utm_source=news",
        "/x",
        "/page#top",
        "/page",
        "/#/login",
    ] {
        assert!(
            report.contains(expected),
            "stdout lacks {expected:?}:\n{report}"
        );
    }
    assert!(!stderr(&out).contains("Unique"), "{}", stderr(&out));

    // One per endpoint: the first found on a tie, the shortest writing
    // otherwise, in the order found.
    let out = run(&["-u", &base, "--unique", "--no-banner"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (report, err) = (stdout(&out), stderr(&out));
    assert!(err.contains("Unique OK (7 -> 4, 合并 3)"), "{err}");
    for expected in ["/api?b=2&a=1", "/x", "/page", "/#/login"] {
        assert!(
            report.contains(expected),
            "stdout lacks {expected:?}:\n{report}"
        );
    }
    for absent in ["a=1&b=2", "utm_source", "#top"] {
        assert!(!report.contains(absent), "stdout has {absent:?}:\n{report}");
    }
    // The list, and the same dedupe once the archive has added its links.
    let urls = stdout(&run(&[
        "-u",
        &base,
        "--unique",
        "--urls-only",
        "--no-banner",
    ]));
    assert_eq!(urls.lines().count(), 4, "{urls}");
    use wiremock::matchers::query_param;
    Mock::given(method("GET"))
        .and(path("/cdx"))
        .and(query_param("url", format!("127.0.0.1:{}/*", port(&server))))
        .and(query_param("fl", "original"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!("{base}/x?utm_source=mail\n")),
        )
        .mount(&server)
        .await;
    let cdx = format!("{base}/cdx");
    let out = run(&[
        "-u",
        &base,
        "--passive",
        "--cdx",
        &cdx,
        "--unique",
        "--urls-only",
        "--no-banner",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (urls, err) = (stdout(&out), stderr(&out));
    assert!(
        err.contains("Passive OK (Wayback: 返回 1, 新增 1)")
            && err.contains("Unique OK (8 -> 4, 合并 4)"),
        "{err}"
    );
    assert_eq!(urls.lines().count(), 4, "{urls}");
}
