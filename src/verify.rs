//! Status-code verification (`-s`), following upstream `state.go`.
//!
//! With `-s all` every link keeps its status; with `-s 200,301` only links
//! answering one of these codes remain. Documents the crawl already fetched
//! carry their metadata ([`Link::verified`]) and are not requested again;
//! everything else (endpoints, unfollowed pages, mode 1) is requested here.
//!
//! Upstream conventions kept:
//! - a request that was redirected is reported as `302` plus its final URL;
//! - the filter is applied to the real status code, before that rewrite;
//! - mode 3 labels risk routes instead of requesting them: `疑似危险路由`
//!   for scripts, `疑似危险路由,已跳过验证` as the title of URLs;
//! - a link is dropped when its request fails, except for timeouts under `-s all`.
//!
//! One deliberate difference: upstream drops a *script* that times out even
//! with `-s all` (the branch that would keep it is unreachable there). `all`
//! is taken at its word: timeouts of both kinds are kept.

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::{mpsc, watch};

use crate::model::{Link, LinkKind, TargetResult};
use crate::net::{self, FetchError, Need};
use crate::urlx;

/// `-s`: which links are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusFilter {
    /// `-s all`
    All,
    /// `-s 200,301`
    Codes(Vec<u16>),
}

impl StatusFilter {
    /// `all` (any case) or a comma-separated list of HTTP status codes.
    pub fn parse(s: &str) -> Result<StatusFilter, String> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("all") {
            return Ok(StatusFilter::All);
        }
        let mut codes = Vec::new();
        for part in s.split(',') {
            let part = part.trim();
            let code: u16 = part
                .parse()
                .map_err(|_| format!("-s 状态码无效: {part:?}（all 或 200,301 这样的列表）"))?;
            if !(100..=599).contains(&code) {
                return Err(format!("-s 状态码超出范围: {code}"));
            }
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
        Ok(StatusFilter::Codes(codes))
    }

    /// Upstream `statusCodeSelected`.
    pub fn accepts(&self, code: u16) -> bool {
        match self {
            StatusFilter::All => true,
            StatusFilter::Codes(codes) => codes.contains(&code),
        }
    }
}

/// Verification behaviour, from the CLI flags and the config file.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub filter: StatusFilter,
    /// `-m 3`: risk routes are labelled, never requested.
    pub mode: u8,
    pub risks: Vec<String>,
    /// Requests in flight, overall and per host.
    pub concurrency: usize,
    pub host_concurrency: usize,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        VerifyOptions {
            filter: StatusFilter::All,
            mode: 3,
            risks: Vec::new(),
            concurrency: 50,
            host_concurrency: 50,
        }
    }
}

/// Snapshot handed to the progress callback after every answered request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerifyProgress {
    /// Requests answered (successfully or not).
    pub done: usize,
    /// Requests that were needed.
    pub total: usize,
}

pub type VerifyCallback = Arc<dyn Fn(VerifyProgress) + Send + Sync>;

/// A link whose status has to be requested.
struct Job {
    /// Index of the link in `TargetResult::links`.
    index: usize,
    key: String,
    kind: LinkKind,
}

struct Done {
    /// Queue the job was taken from.
    queue: usize,
    /// Index of the link in `TargetResult::links`.
    index: usize,
    result: Result<net::Fetched, FetchError>,
}

/// Runs the `-s` verification of one target.
#[derive(Clone)]
pub struct Verifier {
    client: net::Client,
    opts: VerifyOptions,
    on_progress: Option<VerifyCallback>,
}

impl Verifier {
    pub fn new(client: &net::Client, opts: VerifyOptions) -> Self {
        Verifier {
            client: client.clone(),
            opts,
            on_progress: None,
        }
    }

    pub fn with_progress(mut self, callback: VerifyCallback) -> Self {
        self.on_progress = Some(callback);
        self
    }

    /// Verify `result` in place: links are labelled, filled in or removed.
    /// The value is how many links were removed because their request
    /// failed (a timeout kept as such is not one of them).
    ///
    /// Sending `true` on `stop` ends the verification early: links whose
    /// request was not answered stay as they are (listed, without status) and
    /// `interrupted` is set on the result.
    pub async fn run(self, result: &mut TargetResult, stop: &mut watch::Receiver<bool>) -> usize {
        // Links answered during the crawl need no request; the filter applies
        // to them right away. Risk routes in mode 3 are labelled, not requested.
        let mut keep: Vec<bool> = Vec::with_capacity(result.links.len());
        let mut jobs: Vec<Job> = Vec::new();
        for (index, link) in result.links.iter_mut().enumerate() {
            if link.verified {
                keep.push(self.opts.filter.accepts(link.code));
            } else if self.opts.mode == 3 && urlx::is_risk_url(&link.key, &self.opts.risks) {
                label_risk(link);
                keep.push(true);
            } else {
                keep.push(true);
                jobs.push(Job {
                    index,
                    key: link.key.clone(),
                    kind: link.kind,
                });
            }
        }

        let keys = jobs
            .iter()
            .map(|job| {
                (
                    job.key.clone(),
                    if job.kind == LinkKind::Url {
                        Need::Body
                    } else {
                        Need::Meta
                    },
                )
            })
            .collect();
        let limits = Limits {
            concurrency: self.opts.concurrency,
            host_concurrency: self.opts.host_concurrency,
        };
        let (answers, interrupted) =
            request_all(&self.client, limits, keys, &self.on_progress, stop).await;
        let mut failed = 0;
        for (job, answer) in jobs.into_iter().zip(answers) {
            if let (Some(answer), Some(link)) = (answer, result.links.get_mut(job.index)) {
                let errored = answer.is_err();
                keep[job.index] = apply(link, answer, &self.opts.filter);
                failed += usize::from(errored && !keep[job.index]);
            }
        }
        let mut keep = keep.into_iter();
        result.links.retain(|_| keep.next().unwrap_or(false));
        result.refresh_domains();
        if interrupted {
            result.interrupted = true;
        }
        failed
    }
}

/// How many requests may be in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub concurrency: usize,
    pub host_concurrency: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            concurrency: 50,
            host_concurrency: 50,
        }
    }
}

/// Request every URL within the limits (used by the verification and the fuzzing).
///
/// Position `i` of the result is the answer to `keys[i]`, or `None` when the
/// request was never made. Sending `true` on `stop` stops after the answers
/// already in flight; the second element then is `true`.
#[allow(clippy::too_many_arguments)]
pub async fn request_all(
    client: &net::Client,
    limits: Limits,
    keys: Vec<(String, Need)>,
    on_progress: &Option<VerifyCallback>,
    stop: &mut watch::Receiver<bool>,
) -> (Vec<Option<Result<net::Fetched, FetchError>>>, bool) {
    let total = keys.len();
    let mut answers: Vec<Option<Result<net::Fetched, FetchError>>> =
        (0..total).map(|_| None).collect();
    let limit = limits.concurrency.max(1);
    let host_limit = limits.host_concurrency.max(1);
    let report = |done: usize| {
        if let Some(callback) = on_progress {
            callback(VerifyProgress { done, total });
        }
    };
    report(0);
    // One queue per host, so a slow host cannot occupy every slot.
    let mut queues: Vec<(String, VecDeque<usize>)> = Vec::new();
    for (i, (key, _)) in keys.iter().enumerate() {
        let host = urlx::host_of(key).unwrap_or_default();
        match queues.iter_mut().find(|(h, _)| *h == host) {
            Some((_, queue)) => queue.push_back(i),
            None => queues.push((host, VecDeque::from([i]))),
        }
    }
    if queues.is_empty() {
        return (answers, false);
    }
    let mut busy = vec![0usize; queues.len()];
    let mut in_flight = 0usize;
    let mut answered = 0usize;
    let mut round = 0usize;
    let mut interrupted = false;

    let (tx, mut rx) = mpsc::channel::<Done>(limit * 2);
    let mut stop_open = true;
    loop {
        if *stop.borrow() {
            interrupted = true;
            break;
        }
        // Fill the free slots, starting from the host after the last one served.
        for offset in 0..queues.len() {
            let q = (round + offset) % queues.len();
            while in_flight < limit && busy[q] < host_limit {
                let Some(index) = queues[q].1.pop_front() else {
                    break;
                };
                in_flight += 1;
                busy[q] += 1;
                let client = client.clone();
                let tx = tx.clone();
                let (key, need) = keys[index].clone();
                tokio::spawn(async move {
                    let result = client.get(&key, need).await;
                    let _ = tx
                        .send(Done {
                            queue: q,
                            index,
                            result,
                        })
                        .await;
                });
            }
        }
        if in_flight == 0 {
            break;
        }
        round = round.wrapping_add(1);
        tokio::select! {
            message = rx.recv() => match message {
                Some(message) => {
                    in_flight -= 1;
                    busy[message.queue] -= 1;
                    answered += 1;
                    answers[message.index] = Some(message.result);
                    report(answered);
                }
                None => break,
            },
            _ = stop.changed(), if stop_open => {
                if *stop.borrow_and_update() {
                    interrupted = true;
                    // Keep what was answered already.
                    while let Ok(message) = rx.try_recv() {
                        answers[message.index] = Some(message.result);
                    }
                    break;
                }
                // Without a sender the signal can never come.
                if stop.has_changed().is_err() {
                    stop_open = false;
                }
            }
        }
    }
    (answers, interrupted)
}

/// Upstream mode 3: a risk route is reported without being requested.
fn label_risk(link: &mut Link) {
    if link.kind == LinkKind::Js {
        link.status = "疑似危险路由".to_string();
    } else {
        link.status = "0".to_string();
        link.size = "0".to_string();
        link.title = "疑似危险路由,已跳过验证".to_string();
    }
}

/// Fill a link in from its answer; `false` removes it.
fn apply(
    link: &mut Link,
    outcome: Result<net::Fetched, FetchError>,
    filter: &StatusFilter,
) -> bool {
    match outcome {
        Ok(fetched) => {
            if !filter.accepts(fetched.status) {
                return false;
            }
            let title = if link.kind == LinkKind::Url {
                title_of(&fetched)
            } else {
                None
            };
            let final_url = fetched
                .redirected_from
                .is_some()
                .then_some(fetched.url.as_str());
            link.record_response(fetched.status, final_url, fetched.size, title);
            true
        }
        Err(FetchError::Timeout) => {
            if *filter == StatusFilter::All {
                link.record_timeout();
                true
            } else {
                false
            }
        }
        Err(_) => false,
    }
}

/// `<title>` of the response, decoded like a browser would.
fn title_of(fetched: &net::Fetched) -> Option<String> {
    if fetched.body.is_empty() {
        return None;
    }
    let text = net::decode_text(fetched.content_type.as_deref(), &fetched.body, true).text;
    urlx::html_title(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LinkOrigin;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn client(timeout: std::time::Duration) -> net::Client {
        net::Client::new(net::ClientOptions {
            timeout,
            ..net::ClientOptions::default()
        })
        .unwrap()
    }

    fn link(key: &str, kind: LinkKind) -> Link {
        let url = urlx::display_url(key).into_owned();
        let mut link = Link::new(url, key.to_string(), kind, "http://h/");
        link.origin = LinkOrigin::Heuristic;
        link
    }

    async fn site() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::path("/ok"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes("<html><head><title>OK &amp; fine</title></head></html>"),
            )
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::path("/gone"))
            .respond_with(ResponseTemplate::new(404).set_body_bytes("gone"))
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::path("/moved"))
            .respond_with(ResponseTemplate::new(301).insert_header("Location", "/ok"))
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::path("/app.js"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "application/javascript")
                    .set_body_bytes("var a=1;"),
            )
            .mount(&server)
            .await;
        server
    }

    async fn run(result: &mut TargetResult, opts: VerifyOptions, stop: &mut watch::Receiver<bool>) {
        let client = client(std::time::Duration::from_secs(5));
        Verifier::new(&client, opts).run(result, stop).await;
    }

    fn opts(filter: &str) -> VerifyOptions {
        VerifyOptions {
            filter: StatusFilter::parse(filter).unwrap(),
            ..VerifyOptions::default()
        }
    }

    #[test]
    fn filter_parsing() {
        assert_eq!(StatusFilter::parse(" all ").unwrap(), StatusFilter::All);
        assert_eq!(
            StatusFilter::parse("200, 301,200").unwrap(),
            StatusFilter::Codes(vec![200, 301])
        );
        assert!(StatusFilter::parse("200").unwrap().accepts(200));
        assert!(!StatusFilter::parse("200").unwrap().accepts(301));
        assert!(StatusFilter::parse("all").unwrap().accepts(500));
        for bad in ["", "timeout", "200,", "99", "600", "20a"] {
            assert!(StatusFilter::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn keeps_only_selected_codes() {
        let server = site().await;
        let origin = server.uri();
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        for path in ["/ok", "/gone", "/moved"] {
            result
                .links
                .push(link(&format!("{origin}{path}"), LinkKind::Url));
        }
        result
            .links
            .push(link(&format!("{origin}/app.js"), LinkKind::Js));
        result.refresh_domains();

        let (_tx, mut stop) = watch::channel(false);
        run(&mut result, opts("200"), &mut stop).await;
        let urls: Vec<&str> = result.links.iter().map(|l| l.url.as_str()).collect();
        // The filter looks at the real code (200 after the redirect), the
        // status column shows upstream's `302` and the final URL.
        assert_eq!(
            urls,
            [
                format!("{origin}/ok").as_str(),
                format!("{origin}/moved").as_str(),
                format!("{origin}/app.js").as_str()
            ]
        );
        let moved = result
            .links
            .iter()
            .find(|l| l.url.ends_with("/moved"))
            .unwrap();
        assert_eq!(
            (moved.status.as_str(), moved.code, moved.redirect.as_str()),
            ("302", 200, format!("{origin}/ok").as_str())
        );
        let ok = &result.links[0];
        assert_eq!(
            (ok.status.as_str(), ok.title.as_str(), ok.verified),
            ("200", "OK & fine", true)
        );
        assert_eq!(
            result.domains,
            [origin.trim_start_matches("http://").to_string()]
        );

        let mut result = TargetResult::new(format!("{origin}/"), "h");
        for path in ["/ok", "/gone"] {
            result
                .links
                .push(link(&format!("{origin}{path}"), LinkKind::Url));
        }
        run(&mut result, opts("404"), &mut stop).await;
        assert_eq!(result.links.len(), 1, "{:?}", result.links);
        assert_eq!(result.links[0].status, "404");

        let mut result = TargetResult::new(format!("{origin}/"), "h");
        for path in ["/ok", "/gone", "/moved"] {
            result
                .links
                .push(link(&format!("{origin}{path}"), LinkKind::Url));
        }
        run(&mut result, opts("all"), &mut stop).await;
        assert_eq!(result.links.len(), 3);
        assert!(
            result.links.iter().all(|l| l.verified),
            "{:?}",
            result.links
        );
    }

    #[tokio::test]
    async fn crawl_metadata_is_reused() {
        let server = site().await;
        let origin = server.uri();
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        let mut crawled = link(&format!("{origin}/page"), LinkKind::Url);
        crawled.record_response(200, None, 120, Some("Page".to_string()));
        result.links.push(crawled);
        result
            .links
            .push(link(&format!("{origin}/ok"), LinkKind::Url));

        let (_tx, mut stop) = watch::channel(false);
        run(&mut result, opts("200"), &mut stop).await;
        assert_eq!(result.links.len(), 2);
        let requests = server.received_requests().await.unwrap();
        // Only the link whose status was unknown is requested.
        assert_eq!(requests.len(), 1, "{:?}", requests);
        assert!(requests[0].url.path().ends_with("/ok"));
        assert_eq!(result.links[0].title, "Page");

        // And the filter applies to the status known from the crawl.
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        let mut crawled = link(&format!("{origin}/page"), LinkKind::Url);
        crawled.record_response(404, None, 0, None);
        result.links.push(crawled);
        run(&mut result, opts("200"), &mut stop).await;
        assert!(result.links.is_empty());
    }

    #[tokio::test]
    async fn mode_three_labels_risk_routes() {
        let server = site().await;
        let origin = server.uri();
        let (_tx, mut stop) = watch::channel(false);
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        result
            .links
            .push(link(&format!("{origin}/admin/delete_user"), LinkKind::Url));
        result
            .links
            .push(link(&format!("{origin}/app.js"), LinkKind::Js));
        let options = VerifyOptions {
            risks: vec!["delete".into()],
            ..opts("200")
        };
        run(&mut result, options, &mut stop).await;
        let risk = result
            .links
            .iter()
            .find(|l| l.url.ends_with("/delete_user"))
            .expect("labelled, not requested, kept regardless of the filter");
        assert_eq!(
            (
                risk.status.as_str(),
                risk.size.as_str(),
                risk.title.as_str()
            ),
            ("0", "0", "疑似危险路由,已跳过验证")
        );
        assert!(
            !risk.verified
                && !server
                    .received_requests()
                    .await
                    .unwrap()
                    .iter()
                    .any(|r| r.url.path().contains("delete"))
        );

        let mut result = TargetResult::new(format!("{origin}/"), "h");
        result
            .links
            .push(link(&format!("{origin}/admin/delete.js"), LinkKind::Js));
        let options = VerifyOptions {
            risks: vec!["delete".into()],
            ..opts("200")
        };
        run(&mut result, options, &mut stop).await;
        assert_eq!(result.links[0].status, "疑似危险路由");
    }

    #[tokio::test]
    async fn timeouts_are_kept_only_under_all() {
        let server = MockServer::start().await;
        let origin = server.uri();
        for path in ["/slow", "/slow.js"] {
            Mock::given(wiremock::matchers::path(path))
                .respond_with(
                    ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(5)),
                )
                .mount(&server)
                .await;
        }
        let (_tx, mut stop) = watch::channel(false);
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        result
            .links
            .push(link(&format!("{origin}/slow"), LinkKind::Url));
        result
            .links
            .push(link(&format!("{origin}/slow.js"), LinkKind::Js));
        let client = client(std::time::Duration::from_millis(300));
        Mock::given(wiremock::matchers::path("/gone"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        result
            .links
            .push(link(&format!("{origin}/slow"), LinkKind::Url));
        result
            .links
            .push(link(&format!("{origin}/slow.js"), LinkKind::Js));
        let lost = Verifier::new(&client, opts("all"))
            .run(&mut result, &mut stop)
            .await;
        assert_eq!(result.links.len(), 2, "{:?}", result.links);
        for l in &result.links {
            assert_eq!((l.status.as_str(), l.size.as_str()), ("timeout", "0"));
        }
        // Kept as `timeout`, they are no loss.
        assert_eq!(lost, 0);

        let mut result = TargetResult::new(format!("{origin}/"), "h");
        result
            .links
            .push(link(&format!("{origin}/slow"), LinkKind::Url));
        result
            .links
            .push(link(&format!("{origin}/gone"), LinkKind::Url));
        let lost = Verifier::new(&client, opts("200"))
            .run(&mut result, &mut stop)
            .await;
        assert!(result.links.is_empty());
        // The timeout is a loss; the 404 is the filter's doing.
        assert_eq!(lost, 1);
    }

    #[tokio::test]
    async fn interruption_keeps_unanswered_links() {
        let server = MockServer::start().await;
        let origin = server.uri();
        for i in 0..12 {
            Mock::given(wiremock::matchers::path(format!("/p{i}")))
                .respond_with(
                    ResponseTemplate::new(200).set_delay(std::time::Duration::from_millis(300)),
                )
                .mount(&server)
                .await;
        }
        let (tx, mut stop) = watch::channel(false);
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        for i in 0..12 {
            result
                .links
                .push(link(&format!("{origin}/p{i}"), LinkKind::Url));
        }
        let client = client(std::time::Duration::from_secs(5));
        let opts = VerifyOptions {
            concurrency: 2,
            host_concurrency: 2,
            ..opts("404")
        };
        let stop_tx = tx.clone();
        let verifier = Verifier::new(&client, opts).with_progress(Arc::new(move |p| {
            if p.done >= 2 {
                let _ = stop_tx.send(true);
            }
        }));
        verifier.run(&mut result, &mut stop).await;
        assert!(result.interrupted);
        // Answered links went through the filter (404 wanted, 200 answered: removed);
        // the links never requested are kept as they were.
        let unanswered: Vec<&Link> = result.links.iter().filter(|l| !l.verified).collect();
        assert_eq!(unanswered.len(), 10, "{:?}", result.links);
        assert!(
            result.links.iter().all(|l| l.status.is_empty()),
            "{:?}",
            result.links
        );
    }
}
