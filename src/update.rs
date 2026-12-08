//! The update check of `--check-update`: whether a release newer than the
//! one running is out.
//!
//! It is opt-in. Without the flag nothing of it runs: no request, no name
//! looked up. With it, one request goes to the GitHub API - or to the
//! address in [`ENV_API`] - before the first target is touched, and it takes
//! nothing of the run's client but its proxy: not the cookies, not the
//! headers of `-H`, not the lax TLS policy a target is scanned with. What
//! the request comes to is said on stderr by the binary, in a line or two,
//! and changes nothing else: stdout, the files of `-o` and the exit code
//! are those of the run without the flag. A check that fails costs its
//! line, not the scan.
//!
//! ```no_run
//! # use urlfinder_rs::net::{self, ClientOptions};
//! # use urlfinder_rs::update;
//! # #[tokio::main]
//! # async fn main() -> Result<(), update::UpdateError> {
//! let client = net::Client::new(update::client_options(None)).unwrap();
//! let checker = update::Checker::new(client);
//! match checker.check("0.1.0").await? {
//!     update::Status::Outdated(release) => println!("新版本可用: {}", release.version),
//!     update::Status::Current => println!("已是最新版本"),
//! }
//! # Ok(())
//! # }
//! ```

use std::cmp::Ordering;
use std::time::Duration;

use serde::Deserialize;
use url::Url;

use crate::net::{self, ClientOptions, FetchError, Need};
use crate::urlx;

/// Where the latest release is asked for: GitHub's API, answering with the
/// release marked latest there (neither a draft nor a pre-release).
pub const DEFAULT_API: &str = "https://api.github.com/repos/seaung/URLFinder-rs/releases/latest";

/// Where the releases are listed, for an answer that names nowhere to
/// download from.
pub const RELEASES: &str = "https://github.com/seaung/URLFinder-rs/releases";

/// The environment variable that replaces [`DEFAULT_API`]: a mirror of the
/// API, or an address of one's own.
pub const ENV_API: &str = "URLFINDER_UPDATE_URL";

/// How long the whole request may take, connection included: the check is
/// a courtesy before a scan, not part of it.
pub const TIMEOUT: Duration = Duration::from_secs(3);

/// The most of the answer that is read. A release's notes are long, but
/// hardly this long; anything longer is not an answer.
const MAX_BODY: usize = 1024 * 1024;

/// How the check names itself to the API, which answers nothing to a
/// request without a user agent.
const USER_AGENT: &str = concat!("urlfinder-rs/", env!("CARGO_PKG_VERSION"));

/// A release, as the API describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// The tag of the release, as it is written there (`v0.5.0`).
    pub version: String,
    /// Where it is downloaded ([`RELEASES`] when the answer names nowhere).
    pub url: String,
}

/// What a check comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// A release newer than the one running.
    Outdated(Release),
    /// Nothing newer: the latest release is the one running, or older.
    Current,
}

/// Why a check did not come to a [`Status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    /// The request itself failed ([`FetchError`]: a timeout, a connection
    /// that could not be made, ...).
    Fetch(FetchError),
    /// The answer was an error status.
    Status(u16),
    /// The answer was not what the API documents.
    Body,
    /// The release's tag is not a version this can compare: a `v` and
    /// numbers separated by dots ([`compare`]).
    Tag,
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpdateError::Fetch(err) => err.fmt(f),
            UpdateError::Status(403) => write!(f, "HTTP 403 (API 限流或拒绝访问)"),
            UpdateError::Status(404) => write!(f, "HTTP 404 (没有发布版本)"),
            UpdateError::Status(code) => write!(f, "HTTP {code}"),
            UpdateError::Body => write!(f, "发布信息无法解析"),
            UpdateError::Tag => write!(f, "发布信息的版本号无法识别"),
        }
    }
}

impl std::error::Error for UpdateError {}

/// The options of the client a check asks with. Strict where the run's
/// client is lax for its targets (the API's certificate is verified), and
/// holding of the run its proxy only.
pub fn client_options(proxy: Option<&str>) -> ClientOptions {
    ClientOptions {
        timeout: TIMEOUT,
        connect_timeout: TIMEOUT,
        proxy: proxy.filter(|p| !p.trim().is_empty()).map(str::to_string),
        verify_tls: true,
        retries: 0,
        max_body: MAX_BODY,
        headers: vec![
            ("user-agent".to_string(), USER_AGENT.to_string()),
            (
                "accept".to_string(),
                "application/vnd.github+json".to_string(),
            ),
            ("x-github-api-version".to_string(), "2022-11-28".to_string()),
        ],
        max_redirects: 3,
        pool_idle_per_host: 1,
    }
}

/// The address a check asks: what [`ENV_API`] holds when it holds
/// something, else [`DEFAULT_API`].
pub fn api_address() -> String {
    std::env::var(ENV_API)
        .ok()
        .map(|address| address.trim().to_string())
        .filter(|address| !address.is_empty())
        .unwrap_or_else(|| DEFAULT_API.to_string())
}

/// `current` against `latest` by their numbers: `0.5.0` is less than
/// `v0.6.0`, equal to `0.5`, greater than `v0.4.9-rc1`. What follows a `-`
/// or a `+` is not looked at - the API's latest release is never a
/// pre-release, and a build's number is not its version - and what is
/// missing counts as zero. A tag that is not a version is an error rather
/// than a guess.
pub fn compare(current: &str, latest: &str) -> Result<Ordering, UpdateError> {
    let (current, latest) = (numbers(current)?, numbers(latest)?);
    Ok((0..current.len().max(latest.len()))
        .map(|i| {
            current
                .get(i)
                .unwrap_or(&0)
                .cmp(latest.get(i).unwrap_or(&0))
        })
        .find(|order| order.is_ne())
        .unwrap_or(Ordering::Equal))
}

/// The numbers of a version: `v0.5.0-beta1` is `[0, 5, 0]`. What is left
/// has to be a `v` and numbers separated by dots, and the rest of the tag
/// printable: it is printed as it stands, and a terminal is told what to do
/// by what it reads.
fn numbers(version: &str) -> Result<Vec<u64>, UpdateError> {
    let version = version.trim();
    if !version.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(UpdateError::Tag);
    }
    let core = version.strip_prefix(['v', 'V']).unwrap_or(version);
    core.split(['-', '+'])
        .next()
        .unwrap_or("")
        .split('.')
        .map(|part| {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(UpdateError::Tag);
            }
            part.parse().map_err(|_| UpdateError::Tag)
        })
        .collect()
}

/// The release in the API's answer.
fn release_from(body: &[u8]) -> Result<Release, UpdateError> {
    #[derive(Deserialize)]
    struct Latest {
        tag_name: String,
        #[serde(default)]
        html_url: String,
    }
    let latest: Latest = serde_json::from_slice(body).map_err(|_| UpdateError::Body)?;
    let version = latest.tag_name.trim().to_string();
    numbers(&version)?;

    let address = latest.html_url.trim();
    let downloadable = address.bytes().all(|b| b.is_ascii_graphic())
        && Url::parse(address).is_ok_and(|u| urlx::is_http_scheme(u.scheme()));
    let url = if downloadable {
        address.to_string()
    } else {
        RELEASES.to_string()
    };
    Ok(Release { version, url })
}

/// Asks for the latest release.
#[derive(Debug, Clone)]
pub struct Checker {
    client: net::Client,
    /// The address asked: [`DEFAULT_API`], or what [`ENV_API`] holds, or
    /// what [`Checker::with_api`] was given.
    api: String,
}

impl Checker {
    /// A checker over `client`, asking [`DEFAULT_API`] or the address in
    /// the environment ([`ENV_API`]).
    pub fn new(client: net::Client) -> Checker {
        Checker {
            client,
            api: api_address(),
        }
    }

    /// A checker over `client`, asking `api`: a mirror, or a test's server.
    pub fn with_api(client: net::Client, api: impl Into<String>) -> Checker {
        Checker {
            client,
            api: api.into(),
        }
    }

    /// The address asked.
    pub fn api(&self) -> &str {
        &self.api
    }

    /// Whether a release newer than `current` (`0.5.0`, `v0.5.0`) is out.
    pub async fn check(&self, current: &str) -> Result<Status, UpdateError> {
        let release = self.latest().await?;
        Ok(match compare(current, &release.version)? {
            Ordering::Less => Status::Outdated(release),
            Ordering::Equal | Ordering::Greater => Status::Current,
        })
    }

    /// The release the API marks latest.
    pub async fn latest(&self) -> Result<Release, UpdateError> {
        let answer = self
            .client
            .get(&self.api, Need::Body)
            .await
            .map_err(UpdateError::Fetch)?;
        match answer.status {
            200 => release_from(&answer.body),
            code => Err(UpdateError::Status(code)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const RELEASE: &str = r#"{"tag_name":"v9.0.0","name":"9.0.0","draft":false,"prerelease":false,
        "html_url":"https://github.com/seaung/URLFinder-rs/releases/tag/v9.0.0","body":"notes","assets":[]}"#;

    #[test]
    fn versions_compare_by_their_numbers() {
        for (current, latest) in [
            ("0.5.0", "v0.5.0"),
            ("0.5", "v0.5.0"),
            ("v0.5.0-rc1", "0.5.0"),
            ("0.5.0+build.7", "V0.5.0"),
        ] {
            assert_eq!(
                compare(current, latest),
                Ok(Ordering::Equal),
                "{current} ~ {latest}"
            );
        }
        for (current, latest) in [
            ("0.5.0", "v0.5.1"),
            ("0.5.0", "v0.6.0"),
            // By numbers, not as text.
            ("0.5.9", "v0.10.0"),
            ("9.0.0", "v10.0.0-rc1"),
        ] {
            assert_eq!(
                compare(current, latest),
                Ok(Ordering::Less),
                "{current} ~ {latest}"
            );
        }
        assert_eq!(compare("1.0.0", "v0.9.9"), Ok(Ordering::Greater));
        assert_eq!(compare("0.5.1", "v0.5"), Ok(Ordering::Greater));
    }

    #[test]
    fn what_is_not_a_version_is_not_compared() {
        for tag in [
            "",
            "v",
            "latest",
            "v0.x.1",
            "v0..1",
            "v 0.5.0",
            "+0.5.0",
            "release-0.5.0",
            "\u{1b}[31mv0.5.0",
            "v0.5.0-\u{1b}[31m",
        ] {
            assert_eq!(compare("0.5.0", tag), Err(UpdateError::Tag), "{tag:?}");
        }
    }

    #[test]
    fn the_release_is_read_from_the_answer() {
        let page = "https://github.com/seaung/URLFinder-rs/releases/tag/v9.0.0";
        assert_eq!(
            release_from(RELEASE.as_bytes()),
            Ok(Release {
                version: "v9.0.0".to_string(),
                url: page.to_string(),
            })
        );
        // Without an address, or with one that leads nowhere it should
        // print, the releases page is named.
        let bodies: [&[u8]; 4] = [
            br#"{"tag_name":"v9.0.0"}"#,
            br#"{"tag_name":"v9.0.0","html_url":"  "}"#,
            br#"{"tag_name":"v9.0.0","html_url":"file:///etc/passwd"}"#,
            br#"{"tag_name":"v9.0.0","html_url":"javascript:alert(1)"}"#,
        ];
        for body in bodies {
            let release = release_from(body).unwrap();
            assert_eq!(release.url, RELEASES, "{}", String::from_utf8_lossy(body));
        }
        // Not a release.
        let bodies: [&[u8]; 6] = [
            b"",
            b"[]",
            br#"{"message":"Not Found"}"#,
            br#"{"tag_name":"latest"}"#,
            br#"{"tag_name":42}"#,
            "{\"tag_name\":\"v9.0.0\",".as_bytes(),
        ];
        for body in bodies {
            assert!(
                release_from(body).is_err(),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    /// (`URLFINDER_UPDATE_URL` is the binary's to read: a test of it is in
    /// `tests/cli.rs`, where it can be set for the process that reads it.)
    #[test]
    fn the_address_is_the_default_api() {
        assert_eq!(api_address(), DEFAULT_API);
    }

    /// The API as a server answering every request with `status` and `body`.
    async fn api(status: u16, body: &'static str) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .mount(&server)
            .await;
        server
    }

    /// A checker asking `server`, with a timeout short enough for a test.
    fn checker(server: &MockServer) -> Checker {
        let mut opts = client_options(None);
        opts.timeout = Duration::from_millis(300);
        Checker::with_api(net::Client::new(opts).unwrap(), server.uri())
    }

    #[tokio::test]
    async fn the_latest_release_decides() {
        let server = api(200, RELEASE).await;
        let checker = checker(&server);
        assert_eq!(checker.api(), server.uri());
        assert_eq!(
            checker.check("1.0.0").await,
            Ok(Status::Outdated(Release {
                version: "v9.0.0".to_string(),
                url: "https://github.com/seaung/URLFinder-rs/releases/tag/v9.0.0".to_string(),
            }))
        );
        assert_eq!(checker.check("9.0.0").await, Ok(Status::Current));
        assert_eq!(checker.check("v9.0.0-rc1").await, Ok(Status::Current));
        assert_eq!(checker.check("10.0.0").await, Ok(Status::Current));
        // The running version not being a version is not the release's fault.
        assert_eq!(checker.check("dev").await, Err(UpdateError::Tag));
    }

    #[tokio::test]
    async fn what_went_wrong_is_told_apart() {
        let latest = |status, body| async move { checker(&api(status, body).await).latest().await };
        assert_eq!(
            latest(403, r#"{"message":"API rate limit exceeded for 1.2.3.4."}"#).await,
            Err(UpdateError::Status(403))
        );
        assert_eq!(
            latest(404, r#"{"message":"Not Found"}"#).await,
            Err(UpdateError::Status(404))
        );
        assert_eq!(latest(500, "").await, Err(UpdateError::Status(500)));
        assert_eq!(latest(302, "").await, Err(UpdateError::Status(302)));
        assert_eq!(
            latest(200, r#"{"message":"Not Found"}"#).await,
            Err(UpdateError::Body)
        );
        assert_eq!(
            latest(200, r#"{"tag_name":"latest"}"#).await,
            Err(UpdateError::Tag)
        );

        // In so many words.
        assert_eq!(
            UpdateError::Status(403).to_string(),
            "HTTP 403 (API 限流或拒绝访问)"
        );
        assert_eq!(
            UpdateError::Status(404).to_string(),
            "HTTP 404 (没有发布版本)"
        );
        assert_eq!(UpdateError::Status(502).to_string(), "HTTP 502");
        assert_eq!(
            UpdateError::Fetch(FetchError::Timeout).to_string(),
            FetchError::Timeout.to_string()
        );
    }

    #[tokio::test]
    async fn a_slow_answer_is_a_timeout() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(RELEASE)
                    .set_delay(Duration::from_secs(30)),
            )
            .mount(&server)
            .await;
        assert_eq!(
            checker(&server).latest().await,
            Err(UpdateError::Fetch(FetchError::Timeout))
        );
    }

    #[tokio::test]
    async fn the_request_is_the_tools_own() {
        let opts = client_options(None);
        // Nothing a target gets is the API's to get.
        assert!(opts.verify_tls);
        assert_eq!((opts.retries, opts.max_redirects), (0, 3));
        assert_eq!(opts.timeout, TIMEOUT);
        let names: Vec<_> = opts.headers.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["user-agent", "accept", "x-github-api-version"]);

        let server = api(200, RELEASE).await;
        checker(&server).latest().await.unwrap();
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        let header = |name: &str| {
            request
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
        };
        assert_eq!(header("user-agent"), Some(USER_AGENT));
        assert_eq!(header("accept"), Some("application/vnd.github+json"));
        assert!(header("cookie").is_none() && header("authorization").is_none());
        assert!(request.body.is_empty());
    }

    #[tokio::test]
    async fn the_run_s_proxy_is_asked_through() {
        // The proxy, answering whatever is asked through it.
        let proxy = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(RELEASE))
            .mount(&proxy)
            .await;
        let checker = Checker::with_api(
            net::Client::new(client_options(Some(&proxy.uri()))).unwrap(),
            "http://releases.invalid/latest",
        );
        assert_eq!(checker.latest().await.unwrap().version, "v9.0.0");
        assert_eq!(proxy.received_requests().await.unwrap().len(), 1);

        // A blank proxy is no proxy.
        assert_eq!(client_options(Some("  ")).proxy, None);
    }
}
