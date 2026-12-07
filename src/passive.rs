//! Passive discovery: what the Wayback Machine already knows about a target.
//!
//! [`Wayback`] asks a CDX server for every URL it holds for the target's
//! hosts; [`merge`] adds them to a result as links of their own kind (scripts
//! among them), run past the same blacklists as references found on a page.
//! They are listed like any other link, with `Source: Wayback`, and verified
//! like any other link when `-s` is given. Nothing else is requested of the
//! target: an archived page is not crawled again.

use std::collections::HashSet;

use tokio::sync::watch;
use url::Url;

use crate::model::{Link, LinkKind, LinkOrigin, TargetResult};
use crate::net::{self, FetchError};
use crate::rules::{Rule, RuleSet};
use crate::urlx;

/// The CDX API of the Internet Archive's Wayback Machine.
pub const DEFAULT_CDX: &str = "https://web.archive.org/cdx/search/cdx";

/// The most asked for in one query. A big site holds millions of archived
/// URLs, and they come in the order of the archive's keys, so a limit keeps
/// the answer, and the `-s` run that may follow, within reason.
pub const MAX_LIMIT: usize = 20_000;

/// `Source` of a link that came from the archive.
pub const SOURCE: &str = "Wayback";

/// A Wayback CDX server: the Internet Archive's, or a self-hosted one (pywb).
#[derive(Debug, Clone)]
pub struct Wayback {
    cdx: Url,
}

impl Default for Wayback {
    fn default() -> Self {
        Wayback::new(DEFAULT_CDX).expect("the built-in CDX address is valid")
    }
}

/// What the archive answered, for [`merge`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Archived {
    /// The hosts asked, `host[:port]` in lower case: the only ones [`merge`]
    /// takes URLs of.
    pub hosts: Vec<String>,
    /// The archived URLs, as the archive wrote them.
    pub urls: Vec<String>,
    /// An answer held as many URLs as were asked for: there are probably more.
    pub capped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassiveError {
    Fetch(FetchError),
    /// The archive answered, but not with `200`.
    Status(u16),
}

impl std::fmt::Display for PassiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PassiveError::Fetch(e) => write!(f, "{e}"),
            PassiveError::Status(code) => write!(f, "CDX 接口返回 {code}"),
        }
    }
}

impl std::error::Error for PassiveError {}

/// The hosts to ask for a target (`host[:port]`): its own and, when it is
/// `example.com` or `www.example.com`, the other of the two, the same site
/// archived under either name. Lower case.
pub fn hosts_to_ask(host: &str) -> Vec<String> {
    let host = host.to_ascii_lowercase();
    let mut hosts = vec![host.clone()];
    // An IP literal has no `www.` twin (nor has a single label, nor a
    // subdomain: `www.a.example.com` is a guess too far).
    let is_literal = host.starts_with('[');
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) if !is_literal => (name, port),
        _ => (host.as_str(), ""),
    };
    let twin = if is_literal {
        None
    } else if let Some(apex) = name.strip_prefix("www.") {
        apex.contains('.').then(|| apex.to_string())
    } else if name.matches('.').count() == 1 {
        Some(format!("www.{name}"))
    } else {
        None
    };
    if let Some(twin) = twin {
        hosts.push(match port.is_empty() {
            true => twin,
            false => format!("{twin}:{port}"),
        });
    }
    hosts
}

impl Wayback {
    /// `base` is the endpoint of the CDX server, `https://host/cdx` or
    /// [`DEFAULT_CDX`]; it carries no query of its own.
    pub fn new(base: &str) -> anyhow::Result<Wayback> {
        let trimmed = base.trim();
        let cdx = Url::parse(trimmed).map_err(|e| anyhow::anyhow!("CDX 地址无效 {base:?}: {e}"))?;
        if !urlx::is_http_scheme(cdx.scheme()) || cdx.host_str().is_none() {
            anyhow::bail!("CDX 地址需要是完整的 http(s) URL, 如 {DEFAULT_CDX}");
        }
        if cdx.query().is_some() || cdx.fragment().is_some() {
            anyhow::bail!("CDX 地址不能带查询参数或片段: {base:?}");
        }
        Ok(Wayback { cdx })
    }

    /// The address of the endpoint, as given.
    pub fn address(&self) -> &str {
        self.cdx.as_str()
    }

    /// The query for `host`: every archived URL, once each, at most `limit`.
    pub fn query_url(&self, host: &str, limit: usize) -> Url {
        let mut url = self.cdx.clone();
        url.query_pairs_mut()
            .append_pair("url", &format!("{host}/*"))
            .append_pair("fl", "original")
            .append_pair("collapse", "urlkey")
            .append_pair("limit", &limit.to_string());
        url
    }

    /// Ask for every host of [`hosts_to_ask`]. The target's own host has to
    /// answer; the `www.` twin is a guess, and its failure is not one.
    pub async fn collect(
        &self,
        client: &net::Client,
        target: &str,
        limit: usize,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<Archived, PassiveError> {
        let Some(host) = urlx::host_with_port(target) else {
            return Ok(Archived::default());
        };
        let hosts = hosts_to_ask(&host);
        let mut twin_stop = stop.clone();
        let (own, twin) = tokio::join!(self.urls(client, &hosts[0], limit, stop), async {
            match hosts.get(1) {
                Some(host) => self.urls(client, host, limit, &mut twin_stop).await,
                None => Ok(Vec::new()),
            }
        });
        let mut urls = own?;
        let mut capped = urls.len() >= limit;
        if let Ok(more) = twin {
            capped |= more.len() >= limit;
            urls.extend(more);
        }
        Ok(Archived {
            hosts,
            urls,
            capped,
        })
    }

    /// The archived URLs of `host`, in the order of the archive. An empty
    /// list is also what an interrupted query leaves: `true` on `stop` ends
    /// the request.
    pub async fn urls(
        &self,
        client: &net::Client,
        host: &str,
        limit: usize,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<Vec<String>, PassiveError> {
        let query = self.query_url(host, limit).to_string();
        let mut request = Box::pin(client.get(&query, net::Need::Body));
        let mut stop_open = true;
        let fetched = loop {
            tokio::select! {
                fetched = &mut request => break fetched.map_err(PassiveError::Fetch)?,
                _ = stop.changed(), if stop_open => {
                    if *stop.borrow_and_update() {
                        return Ok(Vec::new());
                    }
                    // Without a sender the signal can never come.
                    if stop.has_changed().is_err() {
                        stop_open = false;
                    }
                }
            }
        };
        if fetched.status != 200 {
            return Err(PassiveError::Status(fetched.status));
        }
        let text = String::from_utf8_lossy(&fetched.body);
        // A body cut at the size limit may end in half a line: only whole
        // lines count.
        let text = if fetched.truncated {
            match text.rfind('\n') {
                Some(end) => &text[..=end],
                None => "",
            }
        } else {
            &text
        };
        Ok(text.lines().filter_map(archived_url).collect())
    }
}

/// The URL of one line of a CDX answer: `fl=original` gives the URL alone; a
/// server that ignored it gives more columns, and the URL is the one starting
/// with a scheme. The archive writes no spaces inside a URL.
fn archived_url(line: &str) -> Option<String> {
    line.split_whitespace()
        .find(|field| field.starts_with("http://") || field.starts_with("https://"))
        .map(str::to_string)
}

/// What [`merge`] keeps.
#[derive(Debug, Clone, Copy)]
pub struct MergeOptions<'a> {
    /// `-d`: only links on hosts matching the rule are kept, as in the report.
    pub only: Option<&'a Rule>,
    /// `-max`: the size bound of the link list, the crawl's and this one
    /// together; `usize::MAX` for none.
    pub max: usize,
}

impl Default for MergeOptions<'_> {
    fn default() -> Self {
        MergeOptions {
            only: None,
            max: usize::MAX,
        }
    }
}

/// Add the archived URLs to `result`; the number of links added.
///
/// An archived URL becomes a link the way a reference found on a page does: a
/// script when it ends in `.js`; run past the `jsFiler` / `urlFiler`
/// blacklists, written as the page would have it (path and query, so a
/// blacklist entry like `example\.com` does not hit every absolute URL of a
/// target called example.com); skipped when the crawl has it already.
pub fn merge(
    result: &mut TargetResult,
    rules: &RuleSet,
    archived: &Archived,
    opts: MergeOptions<'_>,
) -> usize {
    let hosts: HashSet<&str> = archived.hosts.iter().map(String::as_str).collect();
    let mut known: HashSet<String> = result.links.iter().map(|l| l.key.clone()).collect();
    let mut added = 0;
    for raw in &archived.urls {
        if result.links.len() >= opts.max {
            result.truncated = true;
            break;
        }
        let Some(key) = urlx::normalize(raw) else {
            continue;
        };
        let on_asked_host = urlx::host_with_port(&key)
            .is_some_and(|host| hosts.contains(host.to_ascii_lowercase().as_str()));
        if !on_asked_host {
            continue;
        }
        let Some(path) = urlx::path_with_query(&key) else {
            continue;
        };
        let kind = if urlx::is_js_reference(&path) {
            LinkKind::Js
        } else {
            LinkKind::Url
        };
        if !rules.allowed(kind, &path) {
            continue;
        }
        if let Some(only) = opts.only {
            if !only.matches_host(&key) {
                continue;
            }
        }
        if known.insert(key.clone()) {
            let url = urlx::display_url(&key).into_owned();
            let mut link = Link::new(url, key, kind, SOURCE);
            link.origin = LinkOrigin::Passive;
            result.links.push(link);
            added += 1;
        }
    }
    if added > 0 {
        result.refresh_domains();
    }
    added
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::time::Duration;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn rules() -> RuleSet {
        Config::builtin().rules
    }

    fn result_with(links: &[(&str, LinkKind)]) -> TargetResult {
        let mut result = TargetResult::new("http://example.com/", "example.com");
        for (url, kind) in links {
            result.links.push(Link::new(
                (*url).to_string(),
                (*url).to_string(),
                *kind,
                "http://example.com/",
            ));
        }
        result
    }

    fn archived(urls: &[&str]) -> Archived {
        Archived {
            hosts: hosts_to_ask("example.com"),
            urls: urls.iter().map(|u| u.to_string()).collect(),
            capped: false,
        }
    }

    fn keys(result: &TargetResult) -> Vec<&str> {
        result.links.iter().map(|l| l.key.as_str()).collect()
    }

    #[test]
    fn the_hosts_a_target_is_asked_for() {
        assert_eq!(
            hosts_to_ask("example.com"),
            ["example.com", "www.example.com"]
        );
        assert_eq!(
            hosts_to_ask("WWW.Example.COM"),
            ["www.example.com", "example.com"]
        );
        assert_eq!(
            hosts_to_ask("example.com:8080"),
            ["example.com:8080", "www.example.com:8080"]
        );
        // A subdomain, an IP literal, a single label: the host alone.
        for alone in [
            "app.example.com",
            "example.com.cn",
            "192.168.1.1",
            "localhost",
            "[::1]:8080",
        ] {
            assert_eq!(hosts_to_ask(alone), [alone.to_ascii_lowercase()]);
        }
    }

    #[test]
    fn the_cdx_address_and_the_query() {
        let w = Wayback::new(" https://archive.test/cdx/search/cdx/ ").unwrap();
        assert_eq!(w.address(), "https://archive.test/cdx/search/cdx/");
        let url = w.query_url("example.com", 500).to_string();
        assert_eq!(
            url,
            "https://archive.test/cdx/search/cdx/?url=example.com%2F*&fl=original&collapse=urlkey&limit=500"
        );
        assert_eq!(
            Wayback::default().query_url("example.com", 1).as_str(),
            "https://web.archive.org/cdx/search/cdx?url=example.com%2F*&fl=original&collapse=urlkey&limit=1"
        );
        // Not an address, not http(s), or carrying a query of its own.
        for bad in [
            "cdx",
            "ftp://a.test/cdx",
            "https://a.test/cdx?url=x",
            "https://a.test/cdx#f",
        ] {
            assert!(Wayback::new(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_archives_answer_is_read_and_a_failure_is_named() {
        let server = MockServer::start().await;
        // The last line is what a server that ignored `fl=original` answers.
        let body = "http://example.com/a\r\nhttp://example.com/b.js\n\n  http://example.com/c  \ncom,example)/ a 20180101000000 http://example.com/x text/html 200\n";
        Mock::given(method("GET"))
            .and(path("/cdx"))
            .and(query_param("url", "example.com/*"))
            .and(query_param("fl", "original"))
            .and(query_param("collapse", "urlkey"))
            .and(query_param("limit", "7"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/cdx"))
            .and(query_param("url", "www.example.com/*"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let wayback = Wayback::new(&format!("{}/cdx", server.uri())).unwrap();
        let client = net::Client::new(net::ClientOptions::default()).unwrap();
        let (_keep, mut stop) = watch::channel(false);

        let got = wayback.urls(&client, "example.com", 7, &mut stop).await;
        assert_eq!(
            got.unwrap(),
            [
                "http://example.com/a",
                "http://example.com/b.js",
                "http://example.com/c",
                "http://example.com/x"
            ]
        );
        // Not 200: the status is the error.
        let err = wayback.urls(&client, "www.example.com", 7, &mut stop).await;
        assert_eq!(err, Err(PassiveError::Status(503)));
        assert_eq!(err.unwrap_err().to_string(), "CDX 接口返回 503");

        // The whole target: the twin host is asked too, and its failure is not one.
        let all = wayback
            .collect(&client, "http://Example.com/", 7, &mut stop)
            .await;
        assert_eq!(
            all.unwrap(),
            Archived {
                hosts: vec!["example.com".into(), "www.example.com".into()],
                urls: vec![
                    "http://example.com/a".into(),
                    "http://example.com/b.js".into(),
                    "http://example.com/c".into(),
                    "http://example.com/x".into(),
                ],
                capped: false,
            }
        );
        // A target without a host is not asked for at all.
        assert_eq!(
            wayback
                .collect(&client, "mailto:a@b.io", 7, &mut stop)
                .await
                .unwrap(),
            Archived::default()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cut_answer_and_an_interrupted_one() {
        let server = MockServer::start().await;
        let body = "http://example.com/aaaa\nhttp://example.com/bbbb\nhttp://example.com/cccc";
        Mock::given(method("GET"))
            .and(path("/cdx"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        let wayback = Wayback::new(&format!("{}/cdx", server.uri())).unwrap();
        // Cut inside the third line: the half line is dropped.
        let client = net::Client::new(net::ClientOptions {
            max_body: 50,
            ..net::ClientOptions::default()
        })
        .unwrap();
        let (_keep, mut stop) = watch::channel(false);
        assert_eq!(
            wayback
                .urls(&client, "example.com", 100, &mut stop)
                .await
                .unwrap(),
            ["http://example.com/aaaa", "http://example.com/bbbb"]
        );

        // `stop` ends the request: nothing is waited for.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .mount(&server)
            .await;
        let wayback = Wayback::new(&format!("{}/cdx", server.uri())).unwrap();
        let (tx, mut stop) = watch::channel(false);
        let query = wayback.urls(&client, "example.com", 100, &mut stop);
        let press = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            tx.send(true).unwrap();
        };
        let (got, ()) = tokio::join!(query, press);
        assert_eq!(got.unwrap(), Vec::<String>::new());
        // A receiver without a sender is no signal: the request runs its course.
        drop(tx);
        let client = net::Client::new(net::ClientOptions {
            timeout: Duration::from_millis(300),
            ..net::ClientOptions::default()
        })
        .unwrap();
        let mut orphan = watch::channel(false).1;
        assert_eq!(
            wayback.urls(&client, "example.com", 100, &mut orphan).await,
            Err(PassiveError::Fetch(FetchError::Timeout))
        );
    }

    #[test]
    fn archived_urls_become_links_like_references_do() {
        let mut result = result_with(&[
            ("http://example.com/", LinkKind::Url),
            ("http://example.com/about", LinkKind::Url),
        ]);
        let added = merge(
            &mut result,
            &rules(),
            &archived(&[
                "http://example.com/",              // the crawl has it
                "http://example.com/about?x=1",     // another query: another endpoint
                "HTTP://EXAMPLE.COM/about",         // the same, differently written
                "http://example.com/static/old.js", // a script
                "http://example.com/static/app.js?v=2",
                "http://example.com/img/logo.png", // a static asset: urlFiler
                "http://example.com/style.css",
                "http://www.w3.org/TR/dom", // another host
                "http://other.io/x",
                "javascript:alert(1)",
                "/relative/thing",
                "http://example.com/js/lib.js", // a script under /js/: jsFiler lets it through
            ]),
            MergeOptions::default(),
        );
        assert_eq!(added, 4);
        assert_eq!(
            keys(&result),
            [
                "http://example.com/",
                "http://example.com/about",
                "http://example.com/about?x=1",
                "http://example.com/static/old.js",
                "http://example.com/static/app.js?v=2",
                "http://example.com/js/lib.js",
            ]
        );
        let old = result.find("http://example.com/static/old.js").unwrap();
        assert_eq!(
            (
                old.kind,
                old.origin,
                old.source.as_str(),
                old.depth,
                old.verified
            ),
            (LinkKind::Js, LinkOrigin::Passive, "Wayback", 0, false)
        );
        assert_eq!(
            result.find("http://example.com/about?x=1").unwrap().kind,
            LinkKind::Url
        );
        // The display form is the decoded one.
        let mut result = result_with(&[]);
        merge(
            &mut result,
            &rules(),
            &archived(&["http://example.com/%E6%90%9C%E7%B4%A2?q=%E4%B8%AD"]),
            MergeOptions::default(),
        );
        assert_eq!(result.links[0].url, "http://example.com/搜索?q=中");
        assert_eq!(
            result.links[0].key,
            "http://example.com/%E6%90%9C%E7%B4%A2?q=%E4%B8%AD"
        );
        assert_eq!(result.domains, ["example.com"]);
    }

    #[test]
    fn the_blacklist_sees_the_path_as_a_page_would_write_it() {
        // `example\.com` is in both default blacklists to drop the W3C school
        // of examples; written absolutely, every archived URL of a target
        // called example.com would match it. The blacklist sees `/a.js`.
        let mut result = result_with(&[]);
        let added = merge(
            &mut result,
            &rules(),
            &archived(&["http://example.com/a.js", "http://example.com/a/b"]),
            MergeOptions::default(),
        );
        assert_eq!(added, 2);
        // In the path, it does hit: jsFiler for a script, urlFiler for the rest.
        let mut result = result_with(&[]);
        let added = merge(
            &mut result,
            &rules(),
            &archived(&[
                "http://example.com/a/example.com.js",
                "http://example.com/a/example.com/x",
            ]),
            MergeOptions::default(),
        );
        assert_eq!(added, 0);
    }

    #[test]
    fn only_the_matching_hosts_within_max() {
        let mut result = result_with(&[]);
        let only = Rule::new(r"www\.").unwrap();
        let added = merge(
            &mut result,
            &rules(),
            &archived(&["http://example.com/a", "http://www.example.com/b"]),
            MergeOptions {
                only: Some(&only),
                max: 0,
            },
        );
        // `-max` comes first: nothing is added, and the list is marked cut.
        assert_eq!((added, result.truncated), (0, true));

        let mut result = result_with(&[]);
        let added = merge(
            &mut result,
            &rules(),
            &archived(&[
                "http://example.com/a",
                "http://www.example.com/b",
                "http://example.com/c",
            ]),
            MergeOptions {
                only: Some(&only),
                max: 2,
            },
        );
        assert_eq!(added, 1);
        assert_eq!(keys(&result), ["http://www.example.com/b"]);
        assert!(!result.truncated);

        // A twin's URL is taken only when the twin was asked for.
        let mut result = result_with(&[]);
        let mut archived = archived(&["http://www.example.com/b"]);
        archived.hosts = vec!["example.com".into()];
        assert_eq!(
            merge(&mut result, &rules(), &archived, MergeOptions::default()),
            0
        );
    }
}
