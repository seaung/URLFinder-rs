//! Core data model shared by every stage of the pipeline
//! (crawl → verify → fuzz → output).

use serde::Serialize;

/// Kind of a discovered link: a regular URL, or a JavaScript file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkKind {
    #[default]
    Url,
    Js,
}

/// How a link was discovered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkOrigin {
    /// Upstream-compatible `urlFind` / `jsFind` regex rules.
    #[default]
    Rule,
    /// HTML DOM (href / src / action ...).
    Dom,
    /// JavaScript heuristics (fetch / axios / routers ...).
    Heuristic,
    /// Source map (`*.map`).
    SourceMap,
    /// `-z` / `jsFuzzPath` brute force.
    Fuzz,
    /// Passive source (Wayback ...).
    Passive,
}

/// A resolved, absolute link discovered on a target.
///
/// `status` / `size` / `title` / `redirect` are kept as strings so the
/// upstream vocabulary ("200", "timeout", "疑似危险路由" ...) round-trips
/// unchanged into CSV / JSON / HTML.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Link {
    /// URL as displayed to the user (non-ASCII percent sequences decoded).
    pub url: String,
    /// Normalized URL used for dedupe and requests (always ASCII).
    pub key: String,
    pub kind: LinkKind,
    pub origin: LinkOrigin,
    /// URL of the document the link was found in.
    pub source: String,
    /// Crawl depth: 1 = link found on the entry page.
    pub depth: u8,
    /// Status as displayed: the HTTP code, `302` for a redirected request
    /// (upstream convention), `timeout`, or a label such as `疑似危险路由`.
    pub status: String,
    /// The HTTP status code the request really returned (`200` for a request
    /// redirected to a page that answers 200); 0 when none was received.
    pub code: u16,
    pub size: String,
    pub title: String,
    pub redirect: String,
    /// Metadata already known from the crawl phase (no re-verification needed).
    pub verified: bool,
}

impl Link {
    pub fn new(url: String, key: String, kind: LinkKind, source: impl Into<String>) -> Self {
        Link {
            url,
            key,
            kind,
            source: source.into(),
            origin: LinkOrigin::Rule,
            ..Link::default()
        }
    }

    pub fn is_js(&self) -> bool {
        self.kind == LinkKind::Js
    }

    /// Record what a request for this link answered (during the crawl or the
    /// `-s` verification). `final_url` is set when the request was redirected;
    /// the link is then shown as `302` with that URL, like upstream, while the
    /// real code is kept in `code`.
    pub fn record_response(
        &mut self,
        code: u16,
        final_url: Option<&str>,
        size: usize,
        title: Option<String>,
    ) {
        self.code = code;
        self.size = size.to_string();
        match final_url {
            Some(final_url) => {
                self.status = "302".to_string();
                self.redirect = crate::urlx::display_url(final_url).into_owned();
            }
            None => {
                self.status = code.to_string();
                self.redirect.clear();
            }
        }
        if let Some(title) = title {
            self.title = title;
        }
        self.verified = true;
    }

    /// Record that the request timed out (status `timeout`, like upstream).
    pub fn record_timeout(&mut self) {
        self.code = 0;
        self.status = "timeout".to_string();
        self.size = "0".to_string();
        self.verified = true;
    }

    /// Sort key mirroring upstream `SelectSort`: unverified / timed-out
    /// entries sink to the bottom, non-numeric statuses (e.g. "疑似危险路由") float to the top.
    pub fn status_rank(&self) -> i32 {
        if self.url.is_empty() || self.size.is_empty() || self.status == "timeout" {
            999
        } else {
            self.status.parse().unwrap_or(0)
        }
    }

    pub fn sort_by_status(links: &mut [Link]) {
        links.sort_by_key(Link::status_rank);
    }
}

/// One sensitive-information hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoHit {
    /// Category name as used in `infoFind` (Phone / Email / IDcard / Jwt / Other / ...).
    pub category: String,
    pub value: String,
}

/// All hits found in one document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InfoRecord {
    /// URL of the document the hits were found in.
    pub source: String,
    pub hits: Vec<InfoHit>,
}

/// Everything collected for one target (one `-u`, or all of `-ff`).
#[derive(Debug, Clone, Default)]
pub struct TargetResult {
    /// Entry URL as given on the command line (after protocol detection).
    pub target: String,
    /// Registrable host of the target, used to split "main" vs "Other" groups.
    pub host: String,
    /// Deduplicated links in discovery order.
    pub links: Vec<Link>,
    pub infos: Vec<InfoRecord>,
    /// Results of `-z` directory fuzzing.
    pub fuzz: Vec<Link>,
    /// Distinct `host[:port]` values seen across all links.
    pub domains: Vec<String>,
    /// Pages / scripts actually fetched during the crawl phase.
    pub crawled: usize,
    /// Failed requests during the crawl phase.
    pub errors: usize,
    /// `-max` was reached: the link list is truncated.
    pub truncated: bool,
    /// Interrupted by Ctrl+C: results are partial.
    pub interrupted: bool,
}

impl TargetResult {
    pub fn new(target: impl Into<String>, host: impl Into<String>) -> Self {
        TargetResult {
            target: target.into(),
            host: host.into(),
            ..TargetResult::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.links.is_empty() && self.fuzz.is_empty() && self.infos.is_empty()
    }

    /// True when a link with this key is already recorded.
    pub fn contains(&self, key: &str) -> bool {
        self.links.iter().any(|l| l.key == key)
    }

    pub fn find(&self, key: &str) -> Option<&Link> {
        self.links.iter().find(|l| l.key == key)
    }

    pub fn find_mut(&mut self, key: &str) -> Option<&mut Link> {
        self.links.iter_mut().find(|l| l.key == key)
    }

    pub fn js_links(&self) -> impl Iterator<Item = &Link> {
        self.links.iter().filter(|l| l.kind == LinkKind::Js)
    }

    pub fn url_links(&self) -> impl Iterator<Item = &Link> {
        self.links.iter().filter(|l| l.kind == LinkKind::Url)
    }

    /// Rebuild the distinct host list (called once after crawling).
    pub fn refresh_domains(&mut self) {
        let mut domains: Vec<String> = Vec::new();
        for link in &self.links {
            if let Some(host) = crate::urlx::host_with_port(&link.key) {
                if !domains.iter().any(|d| d == &host) {
                    domains.push(host);
                }
            }
        }
        self.domains = domains;
    }
}
