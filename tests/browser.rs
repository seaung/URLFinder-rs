//! The `browser` feature end to end, against a local single-page
//! application: the DOM as its scripts left it, the requests the page made
//! with what they answered, and the flags around `--browser`.
//!
//! Skipped, as passing, where no Chromium-based browser is installed.
#![cfg(feature = "browser")]

use std::collections::BTreeSet;
use std::process::{Command, Output};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use urlfinder_rs::browser::{Browser, BrowserOptions};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BIN: &str = env!("CARGO_BIN_EXE_urlfinder-rs");

/// The shell of the application: its links and title exist only once the
/// inline script ran, and it goes on requesting after `load`.
const SHELL: &str = r#"<html><head><title>Shell</title></head><body><div id="app">loading</div>
<script>
fetch('/api/users').then((r) => r.json()).then((d) => {
  document.getElementById('app').innerHTML = '<a href="' + d.profile + '">Profile</a>';
  document.title = d.title;
});
fetch('/api/missing');
setTimeout(() => {
  const s = document.createElement('script');
  s.src = '/static/lazy.js';
  document.body.appendChild(s);
}, 300);
</script></body></html>"#;

const USERS: &str = r#"{"profile":"/users/42","title":"Console"}"#;

const LAZY_JS: &str = "fetch(\"/from-lazy\");";

/// The application: the shell, an API answering slowly, one that is not
/// there, and a script the page loads by itself; everything else is a 404.
async fn app() -> MockServer {
    let server = MockServer::start().await;
    // `set_body_raw`: the MIME type is what the browser goes by.
    let routes = [
        (
            "/",
            ResponseTemplate::new(200).set_body_raw(SHELL, "text/html; charset=utf-8"),
        ),
        (
            "/api/users",
            ResponseTemplate::new(200)
                .set_body_raw(USERS, "application/json")
                .set_delay(Duration::from_millis(400)),
        ),
        (
            "/api/missing",
            ResponseTemplate::new(404).set_body_raw("gone", "text/plain"),
        ),
        (
            "/static/lazy.js",
            ResponseTemplate::new(200).set_body_raw(LAZY_JS, "application/javascript"),
        ),
    ];
    for (route, response) in routes {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(response)
            .mount(&server)
            .await;
    }
    server
}

/// How long the page's scripts may go on after `load` in the tests.
const WAIT: Duration = Duration::from_millis(1500);

/// One browser at a time: the tests share the temp directory, and one of
/// them looks at what a dropped browser leaves there.
static ONE_AT_A_TIME: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

/// The profile directories this process's browsers have in the temp
/// directory (they are named after the process).
fn profiles() -> BTreeSet<String> {
    let prefix = format!("urlfinder-browser-{}-", std::process::id());
    std::fs::read_dir(std::env::temp_dir())
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| name.starts_with(&prefix))
                .collect()
        })
        .unwrap_or_default()
}

/// A browser, or `None` with a note where none is installed.
async fn browser() -> Option<Arc<Browser>> {
    let options = BrowserOptions {
        wait: WAIT,
        ..BrowserOptions::default()
    };
    match Browser::launch(options).await {
        Ok(browser) => Some(browser),
        Err(err) => {
            eprintln!("skipped, no browser: {err}");
            None
        }
    }
}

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
async fn the_rendered_page_and_its_requests() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let Some(browser) = browser().await else {
        return;
    };
    let server = app().await;
    let rendered = browser
        .render(&server.uri())
        .await
        .expect("the page renders");
    browser.close().await;

    // The DOM as the scripts left it, not the shell that was served.
    assert!(
        rendered.html.contains(r#"<a href="/users/42">Profile</a>"#),
        "{}",
        rendered.html
    );
    assert!(
        rendered.html.contains("<title>Console</title>"),
        "{}",
        rendered.html
    );

    // Every request the page made, with what it answered - the document and
    // the favicon the browser asks for on its own included; the size is the
    // body's length, the way the plain client reports it.
    let origin = server.uri();
    let requests: Vec<_> = rendered
        .requests
        .iter()
        .map(|r| {
            (
                r.url[origin.len()..].to_string(),
                r.status,
                r.size,
                r.script,
            )
        })
        .collect();
    assert_eq!(
        requests,
        [
            ("/".to_string(), Some(200), Some(SHELL.len()), false),
            ("/api/missing".to_string(), Some(404), Some(4), false),
            (
                "/api/users".to_string(),
                Some(200),
                Some(USERS.len()),
                false
            ),
            ("/favicon.ico".to_string(), Some(404), Some(0), false),
            ("/from-lazy".to_string(), Some(404), Some(0), false),
            (
                "/static/lazy.js".to_string(),
                Some(200),
                Some(LAZY_JS.len()),
                true
            ),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_report_lists_what_the_page_requested() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let Some(browser) = browser().await else {
        return;
    };
    let server = app().await;
    let out = run(&[
        "--browser",
        "-u",
        &server.uri(),
        "-m",
        "1",
        "-s",
        "all",
        "--no-banner",
        "--no-progress",
    ]);
    browser.close().await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let stdout = stdout(&out);
    let line = |route: &str| {
        let url = format!("{}{route}", server.uri());
        let line = stdout
            .lines()
            .find(|l| l.starts_with(&url) && l[url.len()..].starts_with(char::is_whitespace))
            .unwrap_or_else(|| panic!("{url} is not listed:\n{stdout}"));
        line.to_string()
    };

    // A link of the rendered DOM, verified by the tool like any other.
    assert!(
        line("/users/42").contains("[ Status: 404, Size: 0, "),
        "{}",
        line("/users/42")
    );
    // A request of the page, with its answer recorded rather than asked for
    // again; the script the page loaded by itself is a script, with its size.
    assert!(line("/api/users").contains(&format!("[ Status: 200, Size: {}, ", USERS.len())));
    assert!(line("/api/missing").contains("[ Status: 404, Size: 4, "));
    assert!(line("/static/lazy.js").contains(&format!("[ Status: 200, Size: {}, ", LAZY_JS.len())));
    // The status line names the browser.
    let stderr = stderr(&out);
    assert!(stderr.contains("Browser: "), "{stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_browser_dropped_without_being_closed_leaves_nothing() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let before = profiles();
    let Some(browser) = browser().await else {
        return;
    };
    // The directory is there while the browser runs; dropping the handle
    // (a run that ends where it stands) kills the browser and removes it,
    // synchronously - nothing is left to clean up later.
    assert!(
        profiles().len() > before.len(),
        "no profile directory appeared"
    );
    drop(browser);
    assert_eq!(profiles(), before);
}

#[test]
fn the_browser_flags_are_checked_together() {
    let out = run(&["--browser-path", "nowhere.exe", "-u", "http://127.0.0.1:1/"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).is_empty());
    assert!(
        stderr(&out).contains("--browser-path 需要与 --browser 一起使用"),
        "{}",
        stderr(&out)
    );

    let out = run(&["--browser", "--no-extra-rules", "-u", "http://127.0.0.1:1/"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).is_empty());
    assert!(
        stderr(&out).contains("--browser 不能与 --no-extra-rules 一起使用"),
        "{}",
        stderr(&out)
    );
}
