//! Headless browser (`browser` feature): render the pages whose links only
//! exist once their JavaScript has run (single-page applications), and
//! report the requests such a page makes.
//!
//! - Nothing is downloaded. The browser is looked up the way `chromiumoxide`
//!   does it (`CHROME` environment variable, `PATH`, the usual installation
//!   directories, Edge included on Windows) or named with `--browser-path`.
//! - One browser serves a run. Every page is rendered in a browser context
//!   of its own, so targets share neither cookies nor storage, and at most
//!   [`PAGES`] pages render at once.
//! - A page that does not render is no error: the results of its plain
//!   fetch are kept.
//! - [`Browser::close`] ends the browser with the run and removes its
//!   profile; a browser that is dropped without being closed (a run that
//!   ends where it stands) is killed by its `Drop`, and the profile goes
//!   once the process is gone.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chromiumoxide::browser::{Browser as Chromium, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::network::{
    EventRequestWillBeSent, EventResponseReceived, GetResponseBodyParams, ResourceType,
};
use chromiumoxide::cdp::browser_protocol::target::{
    CreateBrowserContextParams, CreateTargetParams,
};
use chromiumoxide::page::Page;
use futures::{Stream, StreamExt};
use tokio::sync::{Mutex as Async, Semaphore};
use tokio::task::JoinHandle;

use crate::urlx;

/// Pages rendered at the same time.
const PAGES: usize = 4;
/// How long the browser may take to start.
const LAUNCH: Duration = Duration::from_secs(20);
/// How long the `load` of one page may take; what the page holds at the end
/// of that time is read anyway.
const NAVIGATE: Duration = Duration::from_secs(30);
/// Time for the events still on their way after the page was read.
const SETTLE: Duration = Duration::from_millis(150);
/// How long the browser may take to end, before it is killed.
const CLOSE: Duration = Duration::from_secs(3);
/// How long a killed browser may take to be gone - the `Drop` of a browser
/// that was never closed waits that long for its directory to be removable.
const EXIT: Duration = Duration::from_secs(1);
/// What is said when no browser is installed.
const NOT_FOUND: &str = "未找到 Chromium 内核的浏览器 (Chrome / Edge / Chromium): 用 --browser-path 指定可执行文件, 或设置环境变量 CHROME";

/// How the browser is found and run.
#[derive(Debug, Clone)]
pub struct BrowserOptions {
    /// The executable to run; looked up when `None`.
    pub path: Option<PathBuf>,
    /// How long the page's scripts may go on after `load`, for the
    /// requests they send later.
    pub wait: Duration,
    /// `-a`: the user agent the pages see; the browser's own when `None`.
    pub user_agent: Option<String>,
    /// `-x`, as `--proxy-server` takes it.
    pub proxy: Option<String>,
    /// `--verify-tls`: a certificate error fails the request.
    pub verify_tls: bool,
}

impl Default for BrowserOptions {
    fn default() -> Self {
        BrowserOptions {
            path: None,
            wait: Duration::from_millis(2000),
            user_agent: None,
            proxy: None,
            verify_tls: false,
        }
    }
}

/// A request a rendered page made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    pub url: String,
    /// `None` when nothing answered: failed, blocked, or not answered in
    /// time.
    pub status: Option<u16>,
    /// Length of the decoded body, as the plain client reports it; `None`
    /// when the browser no longer had it (a redirect's hop, a failed load).
    pub size: Option<usize>,
    pub mime: Option<String>,
    /// A script (`<script src>`, `import()` ...): a link of kind `Js`.
    pub script: bool,
}

/// What one rendered page gave: its DOM after its scripts ran, and the
/// requests it made meanwhile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rendered {
    pub html: String,
    pub requests: Vec<Observed>,
}

/// The browser of a run, shared by the workers: [`Arc<Browser>`].
#[derive(Debug)]
pub struct Browser {
    inner: Async<Chromium>,
    /// Bounds the pages rendering at once.
    pages: Semaphore,
    options: BrowserOptions,
    /// The browser's profile directory, removed with the browser.
    profile: PathBuf,
}

impl Browser {
    /// Start the browser. The error is a sentence for the user.
    pub async fn launch(options: BrowserOptions) -> Result<Arc<Self>, String> {
        let profile = std::env::temp_dir().join(format!(
            "urlfinder-browser-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos())
        ));
        // A profile of its own: the default one is shared by every run, and
        // a browser cannot open the profile another one holds.
        let mut builder = BrowserConfig::builder()
            .user_data_dir(&profile)
            .window_size(1280, 800)
            .launch_timeout(LAUNCH)
            .request_timeout(NAVIGATE)
            .arg("--disable-gpu")
            .arg("--disable-dev-shm-usage")
            .arg("--no-first-run");
        if let Some(path) = &options.path {
            builder = builder.chrome_executable(path);
        }
        // The plain client does not verify certificates either, unless told to.
        if !options.verify_tls {
            builder = builder.respect_https_errors();
        }
        // The switch takes no credentials: a proxy with them is left to the
        // system settings.
        if let Some(proxy) = options.proxy.as_deref().filter(|p| !p.contains('@')) {
            builder = builder.arg(format!("--proxy-server={proxy}"));
        }
        // One switch for every page and every request of them.
        if let Some(agent) = &options.user_agent {
            builder = builder.arg(format!("--user-agent={agent}"));
        }
        let started = match builder.build() {
            Err(_) => Err(NOT_FOUND.to_string()),
            Ok(config) => match Chromium::launch(config).await {
                Err(err) => Err(format!("浏览器启动失败: {err}")),
                Ok((browser, mut handler)) => {
                    // The browser talks to its handler: the handler must be
                    // polled for as long as the browser runs.
                    tokio::spawn(async move { while handler.next().await.is_some() {} });
                    Ok(Arc::new(Browser {
                        inner: Async::new(browser),
                        pages: Semaphore::new(PAGES),
                        options,
                        profile: profile.clone(),
                    }))
                }
            },
        };
        if started.is_err() {
            let _ = std::fs::remove_dir_all(&profile);
        }
        started
    }

    /// Render `url`: the page as it stands `wait` after its `load`, and the
    /// requests it made meanwhile. The page is closed before returning.
    pub async fn render(&self, url: &str) -> Result<Rendered, String> {
        let _permit = self
            .pages
            .acquire()
            .await
            .map_err(|_| "浏览器已关闭".to_string())?;
        // A fresh context per page: no cookies, no storage of another target.
        let (context, page) = {
            let browser = self.inner.lock().await;
            let context = browser
                .create_browser_context(CreateBrowserContextParams::default())
                .await
                .map_err(|err| err.to_string())?;
            // The page starts empty, in the context created for it.
            let mut params = CreateTargetParams::new("about:blank");
            params.browser_context_id = Some(context.clone());
            match browser.new_page(params).await {
                Ok(page) => (context, page),
                Err(err) => {
                    let _ = browser.dispose_browser_context(context).await;
                    return Err(err.to_string());
                }
            }
        };
        let seen = Arc::new(Mutex::new(Collector::default()));
        let rendered = self.draw(&page, url, seen).await;
        let _ = page.close().await;
        let browser = self.inner.lock().await;
        let _ = browser.dispose_browser_context(context).await;
        rendered
    }

    /// Navigate, wait, read the DOM and collect what the page requested.
    async fn draw(
        &self,
        page: &Page,
        url: &str,
        seen: Arc<Mutex<Collector>>,
    ) -> Result<Rendered, String> {
        let error = |err: chromiumoxide::error::CdpError| err.to_string();
        let requests = page
            .event_listener::<EventRequestWillBeSent>()
            .await
            .map_err(error)?;
        let responses = page
            .event_listener::<EventResponseReceived>()
            .await
            .map_err(error)?;
        let tasks = [
            collect(seen.clone(), requests, requested),
            collect(seen.clone(), responses, responded),
        ];
        // Whatever becomes of the navigation (a page that redirects itself
        // reports `ERR_ABORTED`), the page is read once its scripts had time.
        let _ = tokio::time::timeout(NAVIGATE + SETTLE, page.goto(url)).await;
        tokio::time::sleep(self.options.wait).await;
        let html = page.content().await.map_err(error)?;
        // Answers that came in the last moments are still on their way.
        tokio::time::sleep(SETTLE).await;
        for task in tasks {
            // Awaited, not just aborted: until the task is gone it holds its
            // share of the collector, and could still write to it.
            task.abort();
            let _ = task.await;
        }
        // Taken out under the lock rather than by `Arc::try_unwrap`: the
        // page's listeners keep their share of it.
        // The size of each answer, the way the plain client reports one: the
        // decoded body. Asked while the page is still open - a body the
        // browser no longer has leaves the size unknown.
        let answered = {
            let seen = seen.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            seen.answered()
        };
        let bodies = futures::future::join_all(
            answered
                .iter()
                .map(|(id, _)| page.execute(GetResponseBodyParams::new(id.clone()))),
        )
        .await;
        let mut seen = seen.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        for ((id, _), body) in answered.into_iter().zip(bodies) {
            if let Ok(body) = body {
                let body = body.result;
                seen.sized(&id, body_length(&body.body, body.base64_encoded));
            }
        }
        let requests = std::mem::take(&mut *seen).finish();
        Ok(Rendered { html, requests })
    }

    /// What the browser calls itself (`Chrome/126.0.6478.114`).
    pub async fn version(&self) -> Option<String> {
        self.inner
            .lock()
            .await
            .version()
            .await
            .ok()
            .map(|version| version.product)
    }

    /// End the browser and remove its profile. A browser that does not end
    /// within a few seconds is killed.
    pub async fn close(&self) {
        let mut browser = self.inner.lock().await;
        let _ = tokio::time::timeout(CLOSE, async {
            let _ = browser.close().await;
            let _ = browser.wait().await;
        })
        .await;
        if running(&mut browser) {
            let _ = browser.kill().await;
        }
        drop(browser);
        remove_profile(&self.profile);
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        // After a normal end the directory is gone already. A browser still
        // running here was not closed (the run was dropped where it stood):
        // it is killed, and the directory goes once the process ended - it
        // holds its files open until then.
        if let Ok(mut browser) = self.inner.try_lock() {
            if running(&mut browser) {
                if let Some(child) = browser.get_mut_child() {
                    let _ = child.as_mut_inner().start_kill();
                }
                let until = std::time::Instant::now() + EXIT;
                while running(&mut browser) && std::time::Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        remove_profile(&self.profile);
    }
}

/// Whether the browser's process is still running.
fn running(browser: &mut Chromium) -> bool {
    browser.get_mut_child().is_some() && browser.try_wait().ok().flatten().is_none()
}

/// Remove the profile directory; its last files are released a moment after
/// the process ended, so a directory that resists is asked again for a second.
fn remove_profile(profile: &std::path::Path) {
    let until = std::time::Instant::now() + EXIT;
    loop {
        match std::fs::remove_dir_all(profile) {
            Ok(()) => return,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if std::time::Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return,
        }
    }
}

// --- The requests of a page -------------------------------------------------

/// A request that was sent; answered or not.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    url: String,
    script: bool,
    status: Option<u16>,
    /// Length of the decoded body, once asked of the browser.
    size: Option<usize>,
    mime: Option<String>,
}

/// The network events of one page, joined by request id.
#[derive(Debug, Default)]
struct Collector {
    pending: HashMap<String, Pending>,
    /// The requests a redirect ended: `redirectResponse` of the next hop.
    done: Vec<Observed>,
}

impl Collector {
    /// A request was sent; `redirect` is the hop before it, when there was
    /// one (a redirect keeps the id of the request it redirects).
    fn requested(&mut self, id: &str, request: Pending, redirect: Option<Observed>) {
        if let Some(previous) = redirect {
            self.done.push(previous);
        }
        self.pending.insert(id.to_string(), request);
    }

    /// The request's answer: its status, and the URL it really came from.
    fn responded(&mut self, id: &str, url: &str, status: Option<u16>, mime: Option<String>) {
        if let Some(request) = self.pending.get_mut(id) {
            request.url = url.to_string();
            request.status = status;
            request.mime = mime;
        }
    }

    /// The requests that got an answer, each with the id the browser knows
    /// it by: only those have a body to ask for.
    fn answered(&self) -> Vec<(String, Pending)> {
        self.pending
            .iter()
            .filter(|(_, request)| request.status.is_some())
            .map(|(id, request)| (id.clone(), request.clone()))
            .collect()
    }

    fn sized(&mut self, id: &str, size: usize) {
        if let Some(request) = self.pending.get_mut(id) {
            request.size = Some(size);
        }
    }

    /// The page's requests: HTTP(S) only, sorted, each URL once. A size is
    /// reported only when the browser still had the body (the hop before a
    /// redirect, a request that failed, have none).
    fn finish(self) -> Vec<Observed> {
        let Collector { pending, mut done } = self;
        done.extend(pending.into_values().map(|request| Observed {
            url: request.url,
            status: request.status,
            size: request.size,
            mime: request.mime,
            script: request.script,
        }));
        done.retain(|request| {
            urlx::reference_scheme(&request.url).is_some_and(urlx::is_http_scheme)
        });
        done.sort_by(|a, b| a.url.cmp(&b.url));
        done.dedup_by(|a, b| a.url == b.url);
        done
    }
}

fn mime(mime: &str) -> Option<String> {
    (!mime.is_empty()).then(|| mime.to_string())
}

/// Length of the body behind what `Network.getResponseBody` hands over.
fn body_length(body: &str, base64: bool) -> usize {
    if !base64 {
        return body.len();
    }
    // Base64: 3 bytes per 4 characters; what is left over by missing padding
    // stands for 1 or 2 bytes.
    let data = body.trim_end_matches('=').len();
    data / 4 * 3
        + match data % 4 {
            2 => 1,
            3 => 2,
            _ => 0,
        }
}

fn requested(collector: &mut Collector, event: &EventRequestWillBeSent) {
    // A CORS preflight is part of the request before it, not a request.
    if matches!(&event.r#type, Some(ResourceType::Preflight)) {
        return;
    }
    let script = matches!(&event.r#type, Some(ResourceType::Script));
    let redirect = event.redirect_response.as_ref().map(|response| Observed {
        url: response.url.clone(),
        status: u16::try_from(response.status).ok(),
        size: None,
        mime: mime(&response.mime_type),
        script,
    });
    collector.requested(
        event.request_id.inner(),
        Pending {
            url: event.request.url.clone(),
            script,
            status: None,
            size: None,
            mime: None,
        },
        redirect,
    );
}

fn responded(collector: &mut Collector, event: &EventResponseReceived) {
    collector.responded(
        event.request_id.inner(),
        &event.response.url,
        u16::try_from(event.response.status).ok(),
        mime(&event.response.mime_type),
    );
}

/// Feed one event stream into the collector until the task is aborted.
fn collect<S, T, F>(seen: Arc<Mutex<Collector>>, stream: S, apply: F) -> JoinHandle<()>
where
    S: Stream<Item = Arc<T>> + Unpin + Send + 'static,
    T: Send + Sync + 'static,
    F: Fn(&mut Collector, &T) + Send + 'static,
{
    tokio::spawn(async move {
        let mut stream = stream;
        while let Some(event) = stream.next().await {
            if let Ok(mut collector) = seen.lock() {
                apply(&mut collector, &event);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(url: &str, script: bool) -> Pending {
        Pending {
            url: url.to_string(),
            script,
            status: None,
            size: None,
            mime: None,
        }
    }

    #[test]
    fn a_request_is_joined_across_its_events() {
        let mut collector = Collector::default();
        collector.requested("1", request("https://h/api/users", false), None);
        collector.responded(
            "1",
            "https://h/api/users",
            Some(200),
            Some("application/json".into()),
        );
        collector.sized("1", 512);
        collector.requested("2", request("https://h/app.js?v=2", true), None);
        assert_eq!(
            collector.finish(),
            vec![
                Observed {
                    url: "https://h/api/users".into(),
                    status: Some(200),
                    size: Some(512),
                    mime: Some("application/json".into()),
                    script: false,
                },
                Observed {
                    url: "https://h/app.js?v=2".into(),
                    status: None,
                    size: None,
                    mime: None,
                    script: true,
                },
            ]
        );
    }

    #[test]
    fn only_what_was_answered_has_a_body_to_ask_for() {
        let mut collector = Collector::default();
        collector.requested("1", request("https://h/api/users", false), None);
        collector.responded("1", "https://h/api/users", Some(200), None);
        collector.requested("2", request("https://h/app.js", true), None);
        let answered: Vec<_> = collector.answered().into_iter().map(|(id, _)| id).collect();
        assert_eq!(answered, ["1"]);
        // A size comes back by id, and only for a request still known.
        collector.sized("1", 41);
        collector.sized("gone", 1);
        let sizes: Vec<_> = collector.finish().into_iter().map(|r| r.size).collect();
        assert_eq!(sizes, [Some(41), None]);
    }

    #[test]
    fn the_length_of_a_base64_body() {
        assert_eq!(body_length("{}", false), 2);
        assert_eq!(body_length("e30=", true), 2);
        assert_eq!(body_length("e30", true), 2);
        assert_eq!(body_length("AAAA", true), 3);
        assert_eq!(body_length("AAAAAA==", true), 4);
        assert_eq!(body_length("", true), 0);
    }

    #[test]
    fn a_redirect_ends_the_hop_before_it() {
        let mut collector = Collector::default();
        collector.requested("7", request("https://h/old", false), None);
        collector.responded("7", "https://h/old", Some(302), None);
        // The next hop comes with the previous one's answer.
        collector.requested(
            "7",
            request("https://h/new/", false),
            Some(Observed {
                url: "https://h/old".into(),
                status: Some(302),
                size: None,
                mime: None,
                script: false,
            }),
        );
        collector.responded("7", "https://h/new/", Some(200), Some("text/html".into()));
        let urls: Vec<_> = collector
            .finish()
            .into_iter()
            .map(|r| (r.url, r.status))
            .collect();
        assert_eq!(
            urls,
            [
                ("https://h/new/".to_string(), Some(200)),
                ("https://h/old".to_string(), Some(302))
            ]
        );
    }

    #[test]
    fn failures_keep_the_status_that_came_and_nothing_else_does() {
        let mut collector = Collector::default();
        // Not answered at all: listed without a status.
        collector.requested("1", request("https://h/refused", false), None);
        // Blocked after the server answered (CORS): the answer is the server's.
        collector.requested("2", request("https://h/blocked", false), None);
        collector.responded("2", "https://h/blocked", Some(200), None);
        // Not a page of the web; an answer for a request never sent.
        collector.requested("3", request("data:text/plain,hi", false), None);
        collector.requested("4", request("wss://h/ws", false), None);
        collector.responded("gone", "https://h/x", Some(200), None);
        collector.sized("gone", 10);
        assert_eq!(
            collector.finish(),
            vec![
                Observed {
                    url: "https://h/blocked".into(),
                    status: Some(200),
                    size: None,
                    mime: None,
                    script: false,
                },
                Observed {
                    url: "https://h/refused".into(),
                    status: None,
                    size: None,
                    mime: None,
                    script: false,
                },
            ]
        );
    }

    #[test]
    fn the_same_url_is_listed_once() {
        let mut collector = Collector::default();
        collector.requested("b", request("https://h/b", false), None);
        collector.requested("a", request("https://h/a", false), None);
        collector.requested("a2", request("https://h/a", false), None);
        let urls: Vec<_> = collector.finish().into_iter().map(|r| r.url).collect();
        assert_eq!(urls, ["https://h/a", "https://h/b"]);
    }
}
