//! Crawler: breadth-first scheduling with the upstream semantics
//! (`-m` / `urlSteps` / `jsSteps` / `-max` / `-d` / `-b` / `risks`).
//!
//! One coordinator owns all state. Worker tasks do the network and CPU work -
//! fetch, decode, extract - and report back over a channel, so the coordinator
//! only resolves and records. Concurrency is bounded globally and per host.
//!
//! Upstream differences, all deliberate:
//! - a document is requested once even when many pages link to it;
//! - static assets (images, fonts, archives ...) are listed but not downloaded;
//! - style sheets and source maps are fetched for scanning even when a blacklist
//!   keeps them out of the report (extended mode only);
//! - with a browser (`browser` feature, `--browser`) an HTML page is rendered
//!   after its plain fetch: the DOM as its scripts left it is read too, and
//!   the requests the page made are recorded with what they answered.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use tokio::sync::{mpsc, watch};

use crate::extract::{detect_kind, DocKind, Document, Extractor, Found};
use crate::model::{InfoRecord, Link, LinkKind, LinkOrigin, TargetResult};
use crate::net::{self, Need};
use crate::rules::{Rule, RuleSet};
use crate::urlx::{self, Base, Resolver};

#[cfg(feature = "browser")]
use crate::browser::Browser;

/// Crawl behaviour, from the CLI flags and the config file.
#[derive(Debug, Clone)]
pub struct CrawlOptions {
    /// `-m 1`: entry page only; `2`: follow links; `3`: follow, but never request risk routes.
    pub mode: u8,
    /// `urlSteps` / `jsSteps`: how deep URLs / scripts are followed.
    pub url_steps: u8,
    pub js_steps: u8,
    /// `-max`: stop recording after this many links.
    pub max: usize,
    /// `-b`: replacement origin for relative references.
    pub base: Option<String>,
    /// `-d`: only documents matching this regex are crawled (depth > 1).
    pub only: Option<String>,
    /// `-m 3`: URLs containing one of these are never requested.
    pub risks: Vec<String>,
    /// `--map-sources`: list the `sources` of source maps as links.
    pub map_sources: bool,
    /// Requests in flight, overall and per host.
    pub concurrency: usize,
    pub host_concurrency: usize,
}

/// The built-in values, as the tool uses them without flags or config file.
impl Default for CrawlOptions {
    fn default() -> Self {
        CrawlOptions {
            mode: 1,
            url_steps: crate::config::DEFAULT_URL_STEPS as u8,
            js_steps: crate::config::DEFAULT_JS_STEPS as u8,
            max: crate::config::DEFAULT_MAX,
            base: None,
            only: None,
            risks: crate::config::DEFAULT_RISKS
                .iter()
                .map(|r| r.to_string())
                .collect(),
            map_sources: false,
            concurrency: crate::config::DEFAULT_THREAD,
            host_concurrency: crate::config::DEFAULT_THREAD,
        }
    }
}

/// Snapshot of the crawl, handed to the progress callback after every document.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CrawlProgress {
    /// Documents fetched and parsed.
    pub done: usize,
    /// Requests in flight.
    pub in_flight: usize,
    /// Documents waiting to be fetched.
    pub queued: usize,
    /// Links recorded so far.
    pub links: usize,
}

pub type ProgressCallback = Arc<dyn Fn(CrawlProgress) + Send + Sync>;

/// Runs crawls with one shared client and rule set.
#[derive(Clone)]
pub struct Crawler {
    shared: Arc<Shared>,
    opts: CrawlOptions,
    only: Option<Rule>,
    on_progress: Option<ProgressCallback>,
    /// Renders HTML pages once their scripts ran (`browser` feature).
    #[cfg(feature = "browser")]
    browser: Option<Arc<Browser>>,
}

struct Shared {
    client: net::Client,
    rules: Arc<RuleSet>,
    /// Extended extraction passes (DOM / heuristics / source maps).
    extra: bool,
}

/// A document to fetch.
#[derive(Debug, Clone)]
struct Task {
    /// Normalized URL to request.
    key: String,
    /// Page that (transitively) includes the document; the document itself for pages.
    page: String,
    /// 1 = entry page.
    depth: u8,
    kind: LinkKind,
}

/// Position of a found document relative to the one that references it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    /// Found inside the document: one step deeper.
    Child,
    /// Belongs to the document - its source map or style sheet: on the
    /// document's own step, so the step budget of a script also covers its
    /// map and a page's budget covers its style sheets.
    Companion,
}

/// What a worker reports back.
struct Done {
    task: Task,
    result: Result<Parsed, net::FetchError>,
}

/// A fetched document and everything found in it.
struct Parsed {
    fetched: net::Fetched,
    found: Found,
    /// Kind of the document, from its URL, content type and content.
    kind: DocKind,
    /// The requests the rendered page made (`browser` feature).
    #[cfg(feature = "browser")]
    observed: Vec<crate::browser::Observed>,
}

struct State {
    result: TargetResult,
    /// Keys of the recorded links (index of `result.links`).
    recorded: HashSet<String>,
    /// Keys of every document that was queued, so nothing is requested twice.
    scheduled: HashSet<String>,
    per_host: HashMap<String, usize>,
    queue: VecDeque<Task>,
    in_flight: usize,
}

impl Crawler {
    /// `extra` enables the extended extraction passes, the scanning of
    /// blacklisted style sheets / source maps, and the information rules
    /// URLFinder-rs adds ([`RuleSet::without_extra_info`] says which). Without
    /// it the result set is upstream's.
    pub fn new(
        client: net::Client,
        rules: Arc<RuleSet>,
        opts: CrawlOptions,
        extra: bool,
    ) -> anyhow::Result<Crawler> {
        // Parity mode: upstream's rules only, so that the result set is
        // upstream's (the information rules URLFinder-rs adds go too).
        let rules = if extra {
            rules
        } else {
            Arc::new((*rules).clone().without_extra_info())
        };
        let only = match opts.only.as_deref().map(str::trim) {
            Some(pattern) if !pattern.is_empty() => {
                Some(Rule::new(pattern).map_err(|e| anyhow::anyhow!("-d 正则错误: {e}"))?)
            }
            _ => None,
        };
        Ok(Crawler {
            shared: Arc::new(Shared {
                client,
                rules,
                extra,
            }),
            opts,
            only,
            on_progress: None,
            #[cfg(feature = "browser")]
            browser: None,
        })
    }

    pub fn with_progress(mut self, callback: ProgressCallback) -> Self {
        self.on_progress = Some(callback);
        self
    }

    /// The same crawler (rules, options, progress callback) over another
    /// client: a target gets a client of its own, so the connections it
    /// opens go when the target is over.
    pub fn with_client(self, client: net::Client) -> Self {
        Crawler {
            shared: Arc::new(Shared {
                client,
                rules: Arc::clone(&self.shared.rules),
                extra: self.shared.extra,
            }),
            opts: self.opts,
            only: self.only,
            on_progress: self.on_progress,
            #[cfg(feature = "browser")]
            browser: self.browser,
        }
    }

    /// Render HTML pages with the browser (`browser` feature): after the
    /// plain fetch, the page's DOM as its scripts left it is read too, and
    /// the requests the page made are recorded with what they answered.
    /// A page that does not render keeps its plain results.
    #[cfg(feature = "browser")]
    pub fn with_browser(mut self, browser: Arc<Browser>) -> Self {
        self.browser = Some(browser);
        self
    }

    pub fn options(&self) -> &CrawlOptions {
        &self.opts
    }

    /// Crawl the entry URLs into one result (`seeds` has several entries for `-ff`).
    ///
    /// Sending `true` on `stop` ends the crawl early: nothing new is requested
    /// and `interrupted` is set on the result.
    pub async fn crawl(
        &self,
        target: &str,
        seeds: &[String],
        stop: &mut watch::Receiver<bool>,
    ) -> TargetResult {
        let mut state = State::new(target, seeds.first().map(String::as_str).unwrap_or(target));
        for seed in seeds {
            let Some(key) = urlx::normalize(seed) else {
                state.result.errors += 1;
                continue;
            };
            if state.scheduled.insert(key.clone()) {
                state.queue.push_back(Task {
                    key,
                    page: seed.clone(),
                    depth: 1,
                    kind: LinkKind::Url,
                });
            }
        }

        let (tx, mut rx) = mpsc::channel::<Done>(self.opts.concurrency.max(1) * 2);
        let mut stop_open = true;
        loop {
            while state.in_flight < self.opts.concurrency {
                let Some(task) = self.next_task(&mut state) else {
                    break;
                };
                let host = urlx::host_of(&task.key).unwrap_or_default();
                *state.per_host.entry(host).or_default() += 1;
                state.in_flight += 1;
                let worker = Worker {
                    client: self.shared.client.clone(),
                    rules: Arc::clone(&self.shared.rules),
                    extra: self.shared.extra,
                    #[cfg(feature = "browser")]
                    browser: self.browser.clone(),
                };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(worker.run(task).await).await;
                });
            }
            if state.in_flight == 0 {
                break;
            }
            let done = tokio::select! {
                done = rx.recv() => match done {
                    Some(done) => done,
                    None => break,
                },
                _ = stop.changed(), if stop_open => {
                    if *stop.borrow_and_update() {
                        state.result.interrupted = true;
                        break;
                    }
                    // Without a sender the signal can never come.
                    if stop.has_changed().is_err() {
                        stop_open = false;
                    }
                    continue;
                }
            };
            state.finished(&done.task);
            self.process(&mut state, done);
            self.report(&state);
        }
        state.result.refresh_domains();
        self.report(&state);
        state.result
    }

    /// Next fetchable document, dropping the ones that are never requested.
    fn next_task(&self, state: &mut State) -> Option<Task> {
        let mut i = 0;
        while i < state.queue.len() {
            if self.skipped(&state.queue[i]) {
                state.queue.remove(i);
                continue;
            }
            let limit = self.opts.host_concurrency.max(1);
            let host = urlx::host_of(&state.queue[i].key).unwrap_or_default();
            if state.per_host.get(&host).is_none_or(|n| *n < limit) {
                return state.queue.remove(i);
            }
            i += 1;
        }
        None
    }

    /// Listed but never requested: documents outside `-d` (depth > 1) and,
    /// in mode 3, risk routes.
    fn skipped(&self, task: &Task) -> bool {
        if task.depth > 1 {
            if let Some(only) = &self.only {
                let display = urlx::display_url(&task.key);
                if !only.is_match(&display) {
                    return true;
                }
            }
        }
        self.opts.mode == 3 && urlx::is_risk_url(&task.key, &self.opts.risks)
    }

    fn process(&self, state: &mut State, done: Done) {
        let Done { task, result } = done;
        #[cfg_attr(not(feature = "browser"), allow(unused_mut))]
        let mut parsed = match result {
            Ok(parsed) => parsed,
            Err(err) => {
                state.result.errors += 1;
                state.result.error = Some(format!("{}: {err}", task.page));
                return;
            }
        };
        // What the rendered page asked for (`browser` feature).
        #[cfg(feature = "browser")]
        let observed = std::mem::take(&mut parsed.observed);
        let Parsed {
            fetched,
            found,
            kind: doc_kind,
            ..
        } = parsed;
        state.result.crawled += 1;

        // What a later `-s` verification would have requested is already known.
        if let Some(link) = state.result.find_mut(&task.key) {
            let title = if task.kind == LinkKind::Url {
                found.title.clone()
            } else {
                None
            };
            let final_url = fetched
                .redirected_from
                .is_some()
                .then_some(fetched.url.as_str());
            link.record_response(fetched.status, final_url, fetched.size, title);
        }

        // References resolve against where the content really lives: the final
        // URL after redirects, moved by `<base href>` when the page has one.
        let Some(doc_base) = Base::from_url(&fetched.url) else {
            return;
        };
        let document_base = found
            .base_href
            .as_deref()
            .and_then(|href| urlx::join(&fetched.url, href))
            .and_then(|b| Base::from_url(&b))
            .unwrap_or_else(|| doc_base.clone());
        let including_page = Base::from_url(&task.page);
        let (page, doc) = match task.kind {
            // The document is the page itself: scripts and links both follow `<base>`.
            LinkKind::Url => (&document_base, &document_base),
            // A script imports relative to its own URL, while endpoint strings
            // inside it resolve against the page that includes it.
            LinkKind::Js => (including_page.as_ref().unwrap_or(&document_base), &doc_base),
        };
        let resolver = Resolver::new(page, doc, self.opts.base.as_deref());
        let source = urlx::display_url(&task.key).into_owned();

        let Found {
            js,
            urls,
            info,
            source_map,
            map_sources,
            ..
        } = found;
        if !info.is_empty() {
            state.result.infos.push(InfoRecord {
                source: source.clone(),
                hits: info,
            });
        }
        let references = js
            .iter()
            .map(|r| (r, LinkKind::Js))
            .chain(urls.iter().map(|r| (r, LinkKind::Url)));
        for (r, kind) in references {
            // A style sheet belongs to a page like a source map belongs to a
            // script; an `@import` inside a style sheet is an ordinary step
            // (extended mode only; parity mode keeps upstream's steps).
            let companion =
                self.shared.extra && doc_kind != DocKind::Css && is_stylesheet(&r.reference);
            let level = if companion {
                Level::Companion
            } else {
                Level::Child
            };
            self.add_link(
                state,
                &resolver,
                &task,
                &source,
                &r.reference,
                r.origin,
                kind,
                level,
            );
        }
        if let Some(target) = source_map {
            // The map belongs to the script and lives on the script's step.
            self.add_link(
                state,
                &resolver,
                &task,
                &source,
                &target,
                LinkOrigin::SourceMap,
                LinkKind::Js,
                Level::Companion,
            );
        }
        if self.opts.map_sources {
            for s in &map_sources {
                let kind = if urlx::is_js_reference(s) {
                    LinkKind::Js
                } else {
                    LinkKind::Url
                };
                self.add_link(
                    state,
                    &resolver,
                    &task,
                    &source,
                    s,
                    LinkOrigin::SourceMap,
                    kind,
                    Level::Child,
                );
            }
        }
        // The browser made the page's requests already: what they answered
        // is recorded, so that `-s` does not ask again. The risk routes of
        // mode 3 stay as they are: the tool did not request them.
        #[cfg(feature = "browser")]
        for request in observed {
            let kind = if request.script {
                LinkKind::Js
            } else {
                LinkKind::Url
            };
            let Some(key) = resolver.resolve(&request.url, kind) else {
                continue;
            };
            self.add_link(
                state,
                &resolver,
                &task,
                &source,
                &request.url,
                LinkOrigin::Browser,
                kind,
                Level::Child,
            );
            if let Some(link) = state.result.find_mut(&key) {
                let risky = self.opts.mode == 3 && urlx::is_risk_url(&key, &self.opts.risks);
                if let Some(status) = request.status {
                    if !link.verified && !risky {
                        link.record_response(status, None, request.size.unwrap_or(0), None);
                    }
                }
            }
        }
    }

    /// Resolve one reference, record it and maybe schedule it for crawling.
    #[allow(clippy::too_many_arguments)]
    fn add_link(
        &self,
        state: &mut State,
        resolver: &Resolver<'_>,
        task: &Task,
        source: &str,
        reference: &str,
        origin: LinkOrigin,
        kind: LinkKind,
        level: Level,
    ) {
        if state.result.links.len() >= self.opts.max {
            state.result.truncated = true;
            return;
        }
        // `#top`, `javascript:`, `mailto:` ... are not something to request (upstream
        // drops them for rule matches; the DOM and heuristic passes need the same gate).
        if urlx::is_non_fetchable(reference) {
            return;
        }
        // The blacklists apply to the reference as written and to nothing else
        // (upstream `jsFilter` / `urlFilter`): resolved, they would also hit
        // the target's own host, and `jsFiler`'s `example\.com` would hide
        // every script of a scan of example.com.
        let allowed = self.shared.rules.allowed(kind, reference);
        if !allowed && !self.scanned_regardless(reference) {
            return;
        }
        let Some(key) = resolver.resolve(reference, kind) else {
            return;
        };

        if allowed && state.recorded.insert(key.clone()) {
            let url = urlx::display_url(&key).into_owned();
            let mut link = Link::new(url, key.clone(), kind, source);
            link.origin = origin;
            link.depth = task.depth;
            state.result.links.push(link);
        }
        if self.should_crawl(task, kind, &key, level) {
            // Fragments are never sent to the server: `/#/a` and `/#/b` are one document.
            let fetch_key = urlx::strip_fragment(&key).to_string();
            if state.scheduled.insert(fetch_key.clone()) {
                let page = match kind {
                    LinkKind::Js => task.page.clone(),
                    LinkKind::Url => fetch_key.clone(),
                };
                state.queue.push_back(Task {
                    key: fetch_key,
                    page,
                    depth: match level {
                        Level::Child => task.depth.saturating_add(1),
                        Level::Companion => task.depth,
                    },
                    kind,
                });
            }
        }
    }

    /// A document is followed when the mode allows it and the parent is within
    /// the step budget (upstream: `num <= steps && (mode == 2 || mode == 3)`).
    /// A companion adds no step: it is fetched whenever its document was.
    fn should_crawl(&self, task: &Task, kind: LinkKind, key: &str, level: Level) -> bool {
        if self.opts.mode < 2 {
            return false;
        }
        let steps = match kind {
            LinkKind::Js => self.opts.js_steps,
            LinkKind::Url => self.opts.url_steps,
        };
        let budget = match level {
            Level::Child => task.depth,
            Level::Companion => task.depth.saturating_sub(1),
        };
        if budget > steps {
            return false;
        }
        // Images, fonts, archives ... never hold references: listed, not downloaded.
        kind == LinkKind::Js || !is_static_asset(key)
    }

    /// Style sheets and source maps are fetched for scanning even when a
    /// blacklist keeps them out of the report.
    fn scanned_regardless(&self, reference: &str) -> bool {
        self.shared.extra
            && (is_stylesheet(reference) || reference_extension(reference) == Some("map"))
    }

    fn report(&self, state: &State) {
        if let Some(callback) = &self.on_progress {
            callback(CrawlProgress {
                done: state.result.crawled,
                in_flight: state.in_flight,
                queued: state.queue.len(),
                links: state.result.links.len(),
            });
        }
    }
}

impl State {
    fn new(target: &str, host_seed: &str) -> State {
        let host = urlx::registrable_host(host_seed).unwrap_or_default();
        State {
            result: TargetResult::new(urlx::display_url(target).into_owned(), host),
            recorded: HashSet::new(),
            scheduled: HashSet::new(),
            per_host: HashMap::new(),
            queue: VecDeque::new(),
            in_flight: 0,
        }
    }

    fn finished(&mut self, task: &Task) {
        self.in_flight = self.in_flight.saturating_sub(1);
        if let Some(host) = urlx::host_of(&task.key) {
            if let Some(n) = self.per_host.get_mut(&host) {
                *n = n.saturating_sub(1);
            }
        }
    }
}

/// Fetches and extracts one document; runs inside a spawned task.
#[derive(Clone)]
struct Worker {
    client: net::Client,
    rules: Arc<RuleSet>,
    extra: bool,
    /// Renders HTML pages after their scripts ran (`browser` feature).
    #[cfg(feature = "browser")]
    browser: Option<Arc<Browser>>,
}

impl Worker {
    async fn run(self, task: Task) -> Done {
        let fetched = match self.client.get(&task.key, Need::Body).await {
            Ok(fetched) => fetched,
            Err(e) => {
                return Done {
                    task,
                    result: Err(e),
                }
            }
        };
        let content_type = fetched.content_type.as_deref();
        let mut kind = DocKind::Text;
        let mut found = Found::default();
        #[cfg(feature = "browser")]
        let mut observed = Vec::new();
        if !net::is_binary(content_type, &fetched.body) {
            let is_html = detect_kind(&fetched.url, content_type, "") == DocKind::Html;
            let text = net::decode_text(content_type, &fetched.body, is_html).text;
            let doc = Document {
                url: &fetched.url,
                content_type,
                text: &text,
            };
            kind = doc.kind();
            let extractor = Extractor::new(&self.rules);
            found = if self.extra {
                extractor.extract(&doc)
            } else {
                extractor.upstream_only().extract(&doc)
            };
            // The page rendered by the browser, after its scripts ran.
            #[cfg(feature = "browser")]
            if self.extra && kind == DocKind::Html {
                if let Some(rendered) = self.render(&fetched.url).await {
                    let doc = Document {
                        url: &fetched.url,
                        content_type: Some("text/html; charset=utf-8"),
                        text: &rendered.html,
                    };
                    found.merge(Extractor::new(&self.rules).extract(&doc));
                    observed = rendered.requests;
                }
            }
        }
        Done {
            task,
            result: Ok(Parsed {
                fetched,
                found,
                kind,
                #[cfg(feature = "browser")]
                observed,
            }),
        }
    }

    /// `url` in the browser, when there is one; `None` when there is none
    /// or the page does not render, in which case its plain results stand.
    #[cfg(feature = "browser")]
    async fn render(&self, url: &str) -> Option<crate::browser::Rendered> {
        let browser = self.browser.as_ref()?;
        browser.render(url).await.ok()
    }
}

/// URL extensions of files that never hold references.
const STATIC_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "avif", "bmp", "ico", "tif", "tiff", "psd", "heic",
    "svgz", "mp3", "mp4", "m4a", "m4v", "webm", "ogg", "wav", "avi", "mov", "wmv", "flv", "mkv",
    "woff", "woff2", "ttf", "otf", "eot", "fon", "pdf", "doc", "docx", "xls", "xlsx", "ppt",
    "pptx", "odt", "ods", "odp", "rtf", "zip", "gz", "tgz", "tar", "bz2", "xz", "7z", "rar", "jar",
    "war", "apk", "ipa", "dmg", "iso", "exe", "msi", "bin", "wasm", "swf",
];

/// Extension of the last path segment, without query and fragment.
fn reference_extension(reference: &str) -> Option<&str> {
    let path = reference.split(['?', '#']).next().unwrap_or(reference);
    let file = path.rsplit('/').next().unwrap_or(path);
    let (name, ext) = file.rsplit_once('.')?;
    (!name.is_empty() && !ext.is_empty()).then_some(ext)
}

fn is_static_asset(key: &str) -> bool {
    reference_extension(key).is_some_and(|e| {
        let lower = e.to_ascii_lowercase();
        STATIC_EXTENSIONS.contains(&lower.as_str())
    })
}

/// `/theme.css`, `/theme.css?v=1` (without query and fragment, case-insensitive).
fn is_stylesheet(reference: &str) -> bool {
    reference_extension(reference).is_some_and(|e| e.eq_ignore_ascii_case("css"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const HTML: &str = "text/html; charset=utf-8";
    const JS: &str = "application/javascript";

    fn crawler(opts: CrawlOptions, extra: bool) -> Crawler {
        let rules = Arc::new(crate::config::Config::builtin().rules);
        let client = net::Client::new(net::ClientOptions::default()).unwrap();
        Crawler::new(client, rules, opts, extra).unwrap()
    }

    /// Everything followed, nothing held back: what the tests build on
    /// (`CrawlOptions::default()` is the tool's own mode 1).
    fn thorough() -> CrawlOptions {
        CrawlOptions {
            mode: 3,
            risks: Vec::new(),
            ..CrawlOptions::default()
        }
    }

    #[test]
    fn default_options_are_the_tools() {
        let opts = CrawlOptions::default();
        assert_eq!((opts.mode, opts.url_steps, opts.js_steps), (1, 1, 3));
        assert_eq!(
            opts.risks,
            ["remove", "delete", "insert", "update", "logout"]
        );
        assert_eq!(
            (opts.max, opts.concurrency, opts.host_concurrency),
            (99_999, 50, 50)
        );
        assert!(opts.base.is_none() && opts.only.is_none() && !opts.map_sources);
    }

    #[tokio::test]
    async fn blacklists_match_the_reference_not_the_resolved_url() {
        // Upstream's `jsFilter` / `urlFilter` see the reference as written.
        // Tested against the resolved URL, the defaults would also hit the
        // target's own host: a scan of example.com would list no script at all.
        let server = site().await;
        let seed = format!("{}/", server.uri());
        let mut rules = crate::config::Config::builtin().rules;
        rules.js_filer.push(Rule::new(r"127\.0\.0\.1").unwrap());
        rules.url_filer.push(Rule::new("^http://").unwrap());
        let client = net::Client::new(net::ClientOptions::default()).unwrap();
        let crawler = Crawler::new(client, Arc::new(rules), thorough(), true).unwrap();
        let (_tx, mut stop) = watch::channel(false);
        let result = crawler
            .crawl(&seed, std::slice::from_ref(&seed), &mut stop)
            .await;

        // `/static/js/app.js` only matches once resolved: listed all the same.
        let js = urls(&result, LinkKind::Js);
        assert!(
            js.iter().any(|u| u.ends_with("/static/js/app.js")),
            "{js:?}"
        );
        // `/about` and `contact.html` pass; the absolute `/abs` is written
        // with the filtered prefix and goes.
        let pages = urls(&result, LinkKind::Url);
        assert!(pages.iter().any(|u| u.ends_with("/about")), "{pages:?}");
        assert!(
            pages.iter().any(|u| u.ends_with("/contact.html")),
            "{pages:?}"
        );
        assert!(!pages.iter().any(|u| u.ends_with("/abs")), "{pages:?}");
    }

    async fn mount(
        server: &MockServer,
        path: &str,
        content_type: &'static str,
        body: impl Into<Vec<u8>>,
    ) {
        Mock::given(wiremock::matchers::path(path))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", content_type)
                    .set_body_bytes(body.into()),
            )
            .mount(server)
            .await;
    }

    /// Crawl `seed` and return the result together with the paths requested
    /// by *this* crawl (the request log of a server shared by several runs
    /// keeps everything).
    async fn run(
        server: &MockServer,
        seed: &str,
        opts: CrawlOptions,
        extra: bool,
    ) -> (TargetResult, Vec<String>) {
        let before = server
            .received_requests()
            .await
            .map(|r| r.len())
            .unwrap_or(0);
        let (_tx, mut stop) = watch::channel(false);
        let result = crawler(opts, extra)
            .crawl(seed, &[seed.to_string()], &mut stop)
            .await;
        let requests = server
            .received_requests()
            .await
            .expect("request log")
            .into_iter()
            .skip(before)
            .map(|r| r.url.path().to_string())
            .collect();
        (result, requests)
    }

    fn urls(result: &TargetResult, kind: LinkKind) -> Vec<String> {
        result
            .links
            .iter()
            .filter(|l| l.kind == kind)
            .map(|l| l.url.clone())
            .collect()
    }

    /// `/` links to pages and a script; the script imports another script and
    /// references a source map whose `sourcesContent` holds an endpoint.
    async fn site() -> MockServer {
        let server = MockServer::start().await;
        let origin = server.uri();
        let host = origin.trim_start_matches("http://").to_string();
        let home = r##"<html><head><title>Home</title></head><body>
            <a href="/about">about</a> <a href="contact.html">contact</a>
            <a href="{ORIGIN}/abs">absolute</a> <a href="//{HOST}/proto">protocol-relative</a>
            <a href="mailto:x@y.io">mail</a> <a href="#top">top</a> <img src="/logo.png">
            <script src="/static/js/app.js"></script></body></html>"##
            .replace("{ORIGIN}", &origin)
            .replace("{HOST}", &host);
        mount(&server, "/", HTML, home).await;
        mount(&server, "/about", HTML, r#"<a href="deep">deep</a>"#).await;
        let app = "import \"./util.js\";\nfetch(\"/api/user\");\nvar u = \"/api/from-string\";\n//# sourceMappingURL=app.js.map";
        mount(&server, "/static/js/app.js", JS, app).await;
        mount(&server, "/static/js/util.js", JS, "fetch(\"/api/util\");").await;
        mount(
            &server,
            "/static/js/app.js.map",
            "application/json",
            r#"{"version":3,"sources":["webpack://app/src/api/user.js"],"sourcesContent":["axios.get(\"/api/from-map\")"]}"#,
        )
        .await;
        server
    }

    #[tokio::test]
    async fn crawls_links_scripts_and_source_maps() {
        let server = site().await;
        let origin = server.uri();
        let (result, requests) = run(&server, &format!("{origin}/"), thorough(), true).await;
        for u in [
            format!("{origin}/about"),
            format!("{origin}/contact.html"),
            format!("{origin}/abs"),
            format!("{origin}/proto"),
            format!("{origin}/deep"),
            format!("{origin}/api/user"),
            format!("{origin}/api/from-string"),
            format!("{origin}/api/util"),
            format!("{origin}/api/from-map"),
        ] {
            assert!(
                result
                    .links
                    .iter()
                    .any(|l| l.url == u && l.kind == LinkKind::Url),
                "missing {u}"
            );
        }
        let js = urls(&result, LinkKind::Js);
        for u in [
            format!("{origin}/static/js/app.js"),
            format!("{origin}/static/js/util.js"),
        ] {
            assert!(js.contains(&u), "missing {u}: {js:?}");
        }
        // Non-fetchable references and filtered images never show up.
        assert!(!result
            .links
            .iter()
            .any(|l| l.url.contains("mailto:") || l.url.contains("logo.png")));
        // Depth budget: `urlSteps` 1 lists `/deep` without fetching it.
        assert!(result
            .links
            .iter()
            .any(|l| l.url == format!("{origin}/deep") && l.depth == 2));
        assert!(!requests.contains(&"/deep".to_string()), "{requests:?}");
        assert!(requests.contains(&"/about".to_string()));
        assert!(
            requests.contains(&"/static/js/app.js.map".to_string()),
            "{requests:?}"
        );

        // Where a link comes from, and how deep it was found. Quoted endpoint
        // strings also satisfy the upstream rules, which run first.
        let user = result
            .links
            .iter()
            .find(|l| l.url.ends_with("/api/user"))
            .unwrap();
        assert_eq!(user.source, format!("{origin}/static/js/app.js"));
        assert_eq!((user.depth, user.origin), (2, LinkOrigin::Rule));
        let util = result
            .links
            .iter()
            .find(|l| l.url.ends_with("/api/util"))
            .unwrap();
        assert_eq!(
            (util.depth, util.source.as_str()),
            (3, format!("{origin}/static/js/util.js").as_str())
        );
        // Only the source map knows about this one.
        let from_map = result
            .links
            .iter()
            .find(|l| l.url.ends_with("/api/from-map"))
            .unwrap();
        assert_eq!(
            (from_map.origin, from_map.depth),
            (LinkOrigin::SourceMap, 2)
        );
        let about = result
            .links
            .iter()
            .find(|l| l.url.ends_with("/about"))
            .unwrap();
        assert_eq!((about.depth, about.status.as_str()), (1, "200"));

        assert_eq!(result.crawled, 8, "{requests:?}");
        assert_eq!(result.errors, 0);
        assert!(!result.truncated && !result.interrupted);
        assert_eq!(
            result.domains,
            [origin.trim_start_matches("http://").to_string()]
        );

        // Static assets are listed when the blacklist allows it, but not downloaded.
        assert!(result
            .links
            .iter()
            .any(|l| l.url.ends_with("/static/js/app.js.map")));
    }

    #[tokio::test]
    async fn concurrency_limits_change_nothing() {
        let server = site().await;
        let origin = server.uri();
        let opts = CrawlOptions {
            concurrency: 1,
            host_concurrency: 1,
            ..thorough()
        };
        let (result, _) = run(&server, &format!("{origin}/"), opts, true).await;
        assert_eq!(result.crawled, 8);
        assert!(result
            .links
            .iter()
            .any(|l| l.url.ends_with("/api/from-map")));
    }

    #[tokio::test]
    async fn script_references_resolve_like_a_browser() {
        let server = MockServer::start().await;
        mount(
            &server,
            "/portal/index.html",
            HTML,
            r#"<script src="/static/js/app.js"></script>"#,
        )
        .await;
        let app = "import \"./util.js\"; import \"../lib/dep.js\"; fetch(\"api/user\"); axios.get(\"/root/api\");";
        mount(&server, "/static/js/app.js", JS, app).await;
        let (result, _) = run(
            &server,
            &format!("{}/portal/index.html", server.uri()),
            thorough(),
            true,
        )
        .await;

        let origin = server.uri();
        let js = urls(&result, LinkKind::Js);
        assert!(
            js.contains(&format!("{origin}/static/js/util.js")),
            "{js:?}"
        );
        assert!(
            js.contains(&format!("{origin}/static/lib/dep.js")),
            "{js:?}"
        );
        let pages = urls(&result, LinkKind::Url);
        // Scripts import relative to their own directory; endpoint strings inside
        // a script resolve against the page that includes it.
        assert!(
            pages.contains(&format!("{origin}/portal/api/user")),
            "{pages:?}"
        );
        assert!(pages.contains(&format!("{origin}/root/api")), "{pages:?}");
    }

    #[tokio::test]
    async fn base_href_moves_relative_links() {
        let server = MockServer::start().await;
        let origin = server.uri();
        // The upstream `jsFind` rules need five characters before `.js`, so the
        // script path is long enough for parity mode as well.
        let page = r#"<html><head><base href="{ORIGIN}/app/"></head><body><a href="x.html">x</a><script src="js/app.js"></script></body></html>"#
            .replace("{ORIGIN}", &origin);
        mount(&server, "/page.html", HTML, page).await;
        for extra in [true, false] {
            let (result, _) = run(&server, &format!("{origin}/page.html"), thorough(), extra).await;
            let pages = urls(&result, LinkKind::Url);
            assert!(
                pages.contains(&format!("{origin}/app/x.html")),
                "extra={extra}: {pages:?}"
            );
            assert!(
                urls(&result, LinkKind::Js).contains(&format!("{origin}/app/js/app.js")),
                "extra={extra}"
            );
        }
    }

    #[tokio::test]
    async fn mode_steps_max_and_filters() {
        let server = MockServer::start().await;
        let origin = server.uri();
        let home = r#"<a href="/one">1</a><a href="/two">2</a><a href="/admin/delete_user">risk</a><script src="/static/app.js"></script>"#;
        mount(&server, "/", HTML, home).await;
        mount(&server, "/static/app.js", JS, "fetch(\"/from-js\");").await;
        let seed = format!("{origin}/");

        // Mode 1: the entry page only.
        let (result, requests) = run(
            &server,
            &seed,
            CrawlOptions {
                mode: 1,
                ..thorough()
            },
            false,
        )
        .await;
        assert_eq!((result.crawled, requests.len()), (1, 1));
        assert_eq!(
            result.links.len(),
            4,
            "links are still listed: {:?}",
            result.links
        );

        // Mode 3: the risk route is listed but never requested.
        let opts = CrawlOptions {
            mode: 3,
            risks: vec!["delete".into()],
            ..thorough()
        };
        let (result, requests) = run(&server, &seed, opts, false).await;
        assert!(result
            .links
            .iter()
            .any(|l| l.url.ends_with("/admin/delete_user")));
        assert!(
            !requests.contains(&"/admin/delete_user".to_string()),
            "{requests:?}"
        );
        assert!(
            requests.contains(&"/one".to_string())
                && requests.contains(&"/static/app.js".to_string())
        );

        // Mode 2 asks for it.
        let (result, requests) = run(
            &server,
            &seed,
            CrawlOptions {
                mode: 2,
                ..thorough()
            },
            false,
        )
        .await;
        assert!(requests.contains(&"/admin/delete_user".to_string()));
        assert!(result.links.iter().any(|l| l.url.ends_with("/from-js")));

        // Step budgets: `jsSteps` 1 reaches the page's scripts but not their imports.
        let opts = CrawlOptions {
            url_steps: 0,
            js_steps: 1,
            ..thorough()
        };
        let (_, requests) = run(&server, &seed, opts, false).await;
        assert!(!requests.contains(&"/one".to_string()), "{requests:?}");
        assert!(requests.contains(&"/static/app.js".to_string()));
        assert!(!requests.contains(&"/from-js".to_string()));

        // `-d`: only matching documents are followed.
        let opts = CrawlOptions {
            only: Some("/one|/static/app.js".into()),
            ..thorough()
        };
        let (result, requests) = run(&server, &seed, opts, false).await;
        assert!(
            requests.contains(&"/one".to_string())
                && requests.contains(&"/static/app.js".to_string())
        );
        assert!(!requests.contains(&"/two".to_string()), "{requests:?}");
        assert_eq!(
            result.links.len(),
            5,
            "unfollowed links stay listed, and the followed script adds `/from-js`"
        );

        // `-max`.
        let (result, _) = run(
            &server,
            &seed,
            CrawlOptions {
                max: 2,
                ..thorough()
            },
            false,
        )
        .await;
        assert_eq!((result.links.len(), result.truncated), (2, true));
    }

    #[tokio::test]
    async fn redirected_documents_resolve_against_the_final_url() {
        let server = MockServer::start().await;
        let origin = server.uri();
        mount(&server, "/", HTML, r#"<a href="/old">old</a>"#).await;
        Mock::given(wiremock::matchers::path("/old"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", "/new/page.html"))
            .mount(&server)
            .await;
        mount(
            &server,
            "/new/page.html",
            HTML,
            "<title>New</title><a href=\"child\">c</a>",
        )
        .await;

        let (result, _) = run(&server, &format!("{origin}/"), thorough(), false).await;
        let old = result
            .links
            .iter()
            .find(|l| l.url.ends_with("/old"))
            .unwrap();
        assert_eq!((old.status.as_str(), old.verified), ("302", true));
        assert_eq!(old.redirect, format!("{origin}/new/page.html"));
        assert_eq!(old.title, "New");
        let child = result
            .links
            .iter()
            .find(|l| l.url.ends_with("/new/child"))
            .expect("resolved against the final URL");
        assert_eq!(child.source, format!("{origin}/old"));
    }

    #[tokio::test]
    async fn gbk_pages_are_decoded() {
        let server = MockServer::start().await;
        let (body, _, _) = encoding_rs::GBK.encode(
            "<html><head><meta charset=\"gbk\"></head><body><a href=\"/\u{4E2D}\u{6587}.html\">x</a></body></html>",
        );
        mount(&server, "/", "text/html", body.into_owned()).await;
        let (result, _) = run(&server, &format!("{}/", server.uri()), thorough(), true).await;
        let link = result
            .links
            .iter()
            .find(|l| l.url.ends_with("/\u{4E2D}\u{6587}.html"))
            .expect("decoded link");
        assert!(
            link.key.ends_with("/%E4%B8%AD%E6%96%87.html"),
            "key stays ASCII: {}",
            link.key
        );
    }

    #[tokio::test]
    async fn blacklisted_style_sheets_are_still_scanned() {
        let server = MockServer::start().await;
        let origin = server.uri();
        mount(
            &server,
            "/",
            HTML,
            r#"<link rel="stylesheet" href="/css/site.css">"#,
        )
        .await;
        mount(
            &server,
            "/css/site.css",
            "text/css",
            "a{background:url('/img/bg.png')} @import '/css/extra.css';",
        )
        .await;
        mount(
            &server,
            "/css/extra.css",
            "text/css",
            ".b{background:url(/img/second.png)} @import '/css/deep.css';",
        )
        .await;
        mount(
            &server,
            "/css/deep.css",
            "text/css",
            ".c{background:url(/img/third.png)}",
        )
        .await;

        // The default `urlFiler` drops `*.css` and images from the report ...
        let (result, requests) = run(&server, &format!("{origin}/"), thorough(), true).await;
        assert!(
            !result
                .links
                .iter()
                .any(|l| l.url.ends_with(".css") || l.url.ends_with(".png")),
            "{:?}",
            result.links
        );
        // ... but style sheets are still fetched and parsed. The page's sheets
        // live on the page's step, so `urlSteps` 1 also follows one level of
        // `@import` and stops there (extended mode only).
        assert!(
            requests.contains(&"/css/site.css".to_string()),
            "{requests:?}"
        );
        assert!(
            requests.contains(&"/css/extra.css".to_string()),
            "{requests:?}"
        );
        assert!(
            !requests.contains(&"/css/deep.css".to_string()),
            "{requests:?}"
        );
        assert_eq!(requests.len(), 3, "{requests:?}");

        // Parity mode never requests a filtered document.
        let (_, requests) = run(&server, &format!("{origin}/"), thorough(), false).await;
        assert_eq!(requests, ["/".to_string()]);
    }

    #[tokio::test]
    async fn source_maps_live_on_the_script_step() {
        let server = MockServer::start().await;
        let origin = server.uri();
        mount(
            &server,
            "/",
            HTML,
            r#"<script src="/static/js/app.js"></script>"#,
        )
        .await;
        mount(
            &server,
            "/static/js/app.js",
            JS,
            "//# sourceMappingURL=app.js.map",
        )
        .await;
        mount(
            &server,
            "/static/js/app.js.map",
            "application/json",
            r#"{"version":3,"sources":["a.js"],"sourcesContent":["fetch(\"/from-map\")"]}"#,
        )
        .await;

        // Whatever scripts are fetched, their maps are scanned: `jsSteps` 1 reaches
        // the page's own scripts and therefore their maps ...
        let opts = CrawlOptions {
            js_steps: 1,
            ..thorough()
        };
        let (result, requests) = run(&server, &format!("{origin}/"), opts, true).await;
        assert!(
            requests.contains(&"/static/js/app.js".to_string()),
            "{requests:?}"
        );
        assert!(
            requests.contains(&"/static/js/app.js.map".to_string()),
            "{requests:?}"
        );
        assert!(
            result
                .links
                .iter()
                .any(|l| l.url.ends_with("/from-map") && l.depth == 2),
            "{:?}",
            result.links
        );
        // ... while `jsSteps` 0 reaches neither.
        let (result, requests) = run(
            &server,
            &format!("{origin}/"),
            CrawlOptions {
                js_steps: 0,
                ..thorough()
            },
            true,
        )
        .await;
        assert!(
            !requests.contains(&"/static/js/app.js".to_string()),
            "{requests:?}"
        );
        assert!(
            !requests.contains(&"/static/js/app.js.map".to_string()),
            "{requests:?}"
        );
        assert!(result.links.iter().any(|l| l.url.ends_with("/app.js")));
    }

    #[tokio::test]
    async fn stop_signal_ends_the_crawl() {
        let server = MockServer::start().await;
        let origin = server.uri();
        let links: String = (0..20)
            .map(|i| format!("<a href=\"/p{i}\">{i}</a>"))
            .collect();
        mount(&server, "/", HTML, links).await;
        let (tx, mut stop) = watch::channel(false);
        let crawler = crawler(thorough(), false).with_progress(Arc::new(move |p| {
            if p.done >= 1 {
                let _ = tx.send(true);
            }
        }));
        let seed = format!("{origin}/");
        let result = crawler
            .crawl(&seed, std::slice::from_ref(&seed), &mut stop)
            .await;
        assert!(result.interrupted);
        assert_eq!(result.crawled, 1);
    }

    /// A document that could not be fetched is counted, and the last of
    /// them kept with its reason: all a target that came back empty-handed
    /// has to say for itself.
    #[tokio::test]
    async fn a_failed_document_is_counted_and_explained() {
        // A port nothing listens on: the OS hands out the number.
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let seed = format!("http://127.0.0.1:{port}/");
        let (_tx, mut stop) = watch::channel(false);
        let result = crawler(thorough(), false)
            .crawl(&seed, std::slice::from_ref(&seed), &mut stop)
            .await;
        assert_eq!((result.crawled, result.errors), (0, 1));
        let error = result.error.clone().expect("the failure is remembered");
        assert!(error.starts_with(&seed), "{error}");
        assert!(error.contains("连接失败"), "{error}");
        assert!(result.is_empty() && !result.interrupted);
    }

    #[test]
    fn static_assets_by_extension() {
        for u in [
            "http://h/a/b.png",
            "http://h/a.JPEG?x=1",
            "http://h/app.js.map#x",
            "http://h/a.tar.gz",
        ] {
            let expected = !u.contains(".map");
            assert_eq!(is_static_asset(u), expected, "{u}");
        }
        for u in [
            "http://h/",
            "http://h/.well-known/x",
            "http://h/a.js",
            "http://h/json",
            "http://h/.env",
        ] {
            assert!(!is_static_asset(u), "{u}");
        }
        assert_eq!(reference_extension("../a/b.CSS?v=1#f"), Some("CSS"));
    }
}
