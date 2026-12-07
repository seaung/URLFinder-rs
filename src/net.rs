//! HTTP layer: one shared async client, capped response bodies, charset
//! detection, binary sniffing, retries, proxy and redirect tracking.
//!
//! TLS defaults to rustls with the `ring` provider (no NASM / cmake needed).
//! Certificate errors are ignored unless `--verify-tls` is given, which mirrors
//! upstream's `InsecureSkipVerify: true`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use encoding_rs::{Encoding, GB18030, UTF_16BE, UTF_16LE, UTF_8};
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE,
};
use reqwest::redirect::Policy;
use reqwest::{Client as HttpClient, Proxy};

/// How much of the response the caller needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Full body (up to the cap) for extraction.
    Body,
    /// Status / size / title only: binary bodies with a known length are not transferred.
    Meta,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientOptions {
    pub timeout: Duration,
    pub connect_timeout: Duration,
    /// `http://user:pass@host:port`, `socks5://host:port`, ... CLI > config.
    pub proxy: Option<String>,
    /// Verify TLS certificates (default false, like upstream).
    pub verify_tls: bool,
    /// Extra attempts after a timeout / connection error.
    pub retries: u8,
    /// Maximum body size kept in memory.
    pub max_body: usize,
    /// Headers sent with every request; empty values are skipped.
    pub headers: Vec<(String, String)>,
    pub max_redirects: usize,
    pub pool_idle_per_host: usize,
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(10),
            proxy: None,
            verify_tls: false,
            retries: 0,
            max_body: crate::config::MAX_BODY_BYTES,
            headers: Vec::new(),
            max_redirects: 10,
            pool_idle_per_host: 50,
        }
    }
}

/// A successful response.
#[derive(Debug, Clone)]
pub struct Fetched {
    pub status: u16,
    /// Final URL after redirects (normalized).
    pub url: String,
    /// The URL that was requested, when a redirect happened.
    pub redirected_from: Option<String>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    /// Body size (decoded); may come from `Content-Length` when the body was skipped.
    pub size: usize,
    pub truncated: bool,
    pub elapsed: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    InvalidUrl(String),
    Timeout,
    /// DNS / TCP / TLS failure.
    Connect(String),
    /// The system had nothing left to open the connection with: no local
    /// port (every one it may use is taken, by connections of this very
    /// scanner sitting in TIME_WAIT), no buffer. Over in a moment, as
    /// those expire, so [`Client::get`] tries again whatever `retries`
    /// says.
    Exhausted(String),
    /// Anything else (too many redirects, protocol error, ...).
    Transport(String),
}

impl FetchError {
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            FetchError::Timeout | FetchError::Connect(_) | FetchError::Exhausted(_)
        )
    }

    /// Short label used in result columns (upstream writes "timeout").
    pub fn label(&self) -> &'static str {
        match self {
            FetchError::Timeout => "timeout",
            FetchError::Connect(_) | FetchError::Exhausted(_) => "connect error",
            FetchError::InvalidUrl(_) => "invalid url",
            FetchError::Transport(_) => "error",
        }
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::InvalidUrl(u) => write!(f, "非法URL: {u}"),
            FetchError::Timeout => write!(f, "请求超时"),
            FetchError::Connect(m) | FetchError::Exhausted(m) => {
                write!(f, "连接失败: {m}")
            }
            FetchError::Transport(m) => write!(f, "请求失败: {m}"),
        }
    }
}

/// Shared HTTP client. Cheap to clone; every stage uses the same connection
/// pool and redirect log.
#[derive(Clone)]
pub struct Client {
    http: HttpClient,
    opts: ClientOptions,
    /// requested URL -> final URL, for URLs that were redirected.
    redirects: std::sync::Arc<Mutex<HashMap<String, String>>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").field("opts", &self.opts).finish()
    }
}

/// Install the `ring` crypto provider once per process (reqwest is built with
/// `rustls-no-provider`). Safe to call repeatedly.
///
/// rustls deprecates its `ring` provider only because it lacks post-quantum
/// key exchange. It is kept on purpose: it builds on every platform without
/// NASM / cmake, which matters more for a portable CLI.
#[allow(deprecated)]
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

impl Client {
    pub fn new(mut opts: ClientOptions) -> anyhow::Result<Client> {
        install_crypto_provider();
        if opts.connect_timeout > opts.timeout {
            opts.connect_timeout = opts.timeout;
        }

        let mut headers = HeaderMap::new();
        for (name, value) in &opts.headers {
            if value.is_empty() {
                continue;
            }
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| anyhow::anyhow!("请求头名称无效 {name:?}: {e}"))?;
            let hv = HeaderValue::from_str(value)
                .map_err(|e| anyhow::anyhow!("请求头 {name} 的值无效: {e}"))?;
            headers.append(name, hv);
        }

        let mut builder = HttpClient::builder()
            .timeout(opts.timeout)
            .connect_timeout(opts.connect_timeout)
            .redirect(Policy::limited(opts.max_redirects))
            .danger_accept_invalid_certs(!opts.verify_tls)
            .pool_max_idle_per_host(opts.pool_idle_per_host)
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_nodelay(true)
            .default_headers(headers);

        if let Some(proxy) = opts.proxy.as_deref().filter(|p| !p.trim().is_empty()) {
            let proxy = Proxy::all(proxy.trim())
                .map_err(|e| anyhow::anyhow!("代理地址错误 {proxy:?}: {e}"))?
                .no_proxy(reqwest::NoProxy::from_env());
            builder = builder.proxy(proxy);
        }

        let http = builder
            .build()
            .map_err(|e| anyhow::anyhow!("HTTP 客户端初始化失败: {e}"))?;
        Ok(Client {
            http,
            opts,
            redirects: std::sync::Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn options(&self) -> &ClientOptions {
        &self.opts
    }

    /// The same client (proxy, headers, TLS policy) with another request
    /// timeout, for a service that answers more slowly than the target.
    pub fn with_timeout(&self, timeout: Duration) -> anyhow::Result<Client> {
        let mut opts = self.opts.clone();
        opts.timeout = timeout;
        Client::new(opts)
    }

    /// The same client (proxy, headers, TLS policy, timeouts) over a new,
    /// empty connection pool. A run over many targets gives every target a
    /// client of its own: the connections a target opens go when the target
    /// is over, instead of idling in the pool of the whole run.
    pub fn with_new_pool(&self) -> anyhow::Result<Client> {
        Client::new(self.opts.clone())
    }

    /// Final URL recorded for a redirected request, if any.
    pub fn redirect_target(&self, requested: &str) -> Option<String> {
        self.redirects.lock().ok()?.get(requested).cloned()
    }

    /// GET, tried again while it fails in a way another try may mend. A
    /// timeout or a connection failure is tried `retries` times more (each
    /// try costs a full timeout at worst); a connection the system had
    /// nothing left for ([`FetchError::Exhausted`]) at least six times
    /// more, whatever `retries` says: it fails at once, so trying again
    /// costs only the pause before it.
    pub async fn get(&self, url: &str, need: Need) -> Result<Fetched, FetchError> {
        let mut attempt = 0;
        loop {
            let err = match self.attempt(url, need).await {
                Ok(fetched) => return Ok(fetched),
                Err(err) => err,
            };
            if attempt >= tries_after(&err, self.opts.retries) {
                return Err(err);
            }
            attempt += 1;
            tokio::time::sleep(pause(url, attempt, &err)).await;
        }
    }

    async fn attempt(&self, url: &str, need: Need) -> Result<Fetched, FetchError> {
        let mut sent = url::Url::parse(url).map_err(|_| FetchError::InvalidUrl(url.to_string()))?;
        if !crate::urlx::is_http_scheme(sent.scheme()) {
            return Err(FetchError::InvalidUrl(url.to_string()));
        }
        // The fragment never goes over the wire, so the URL a request ends at
        // lacks it even when nothing redirected: what went out is compared.
        sent.set_fragment(None);
        let start = Instant::now();
        let mut resp = self.http.get(sent.clone()).send().await.map_err(classify)?;

        let status = resp.status().as_u16();
        let final_url =
            crate::urlx::normalize(resp.url().as_str()).unwrap_or_else(|| resp.url().to_string());
        let redirected_from = (final_url != sent.as_str()).then(|| url.to_string());
        if let Some(from) = &redirected_from {
            if let Ok(mut map) = self.redirects.lock() {
                map.insert(from.clone(), final_url.clone());
            }
        }

        let headers = resp.headers().clone();
        let content_type = header_str(&headers, CONTENT_TYPE);
        let compressed = headers.contains_key(CONTENT_ENCODING);
        let content_length =
            header_str(&headers, CONTENT_LENGTH).and_then(|s| s.parse::<usize>().ok());

        // A binary body with a known decoded length does not need to be transferred.
        let skip_body = need == Need::Meta
            && !compressed
            && content_type
                .as_deref()
                .is_some_and(|ct| is_binary_content_type(&essence(ct)))
            && content_length.is_some();
        if skip_body {
            return Ok(Fetched {
                status,
                url: final_url,
                redirected_from,
                content_type,
                body: Vec::new(),
                size: content_length.unwrap_or(0),
                truncated: false,
                elapsed: start.elapsed(),
            });
        }

        let cap = self.opts.max_body;
        let mut body = Vec::with_capacity(content_length.map(|l| l.min(cap)).unwrap_or(0));
        let mut truncated = false;
        while let Some(chunk) = resp.chunk().await.map_err(classify)? {
            if body.len() + chunk.len() > cap {
                let take = cap.saturating_sub(body.len());
                body.extend_from_slice(&chunk[..take]);
                truncated = true;
                break;
            }
            body.extend_from_slice(&chunk);
        }
        let size = body.len();
        let elapsed = start.elapsed();
        drop(resp);
        Ok(Fetched {
            status,
            url: final_url,
            redirected_from,
            content_type,
            body,
            size,
            truncated,
            elapsed,
        })
    }

    /// Probe `https://input` then `http://input`; any HTTP response counts.
    pub async fn detect_scheme(&self, input: &str) -> Option<String> {
        for scheme in ["https", "http"] {
            let candidate = format!("{scheme}://{input}");
            if self.get(&candidate, Need::Meta).await.is_ok() {
                return Some(candidate);
            }
        }
        None
    }
}

fn classify(e: reqwest::Error) -> FetchError {
    if e.is_timeout() {
        FetchError::Timeout
    } else if e.is_connect() && out_of_resources(&e) {
        FetchError::Exhausted(short_error(&e))
    } else if e.is_connect() {
        FetchError::Connect(short_error(&e))
    } else {
        FetchError::Transport(short_error(&e))
    }
}

/// Times more a request that failed with `err` is tried, `configured`
/// being [`ClientOptions::retries`].
fn tries_after(err: &FetchError, configured: u8) -> u64 {
    match err {
        FetchError::Exhausted(_) => u64::from(configured).max(EXHAUSTED_RETRIES),
        _ if err.is_retryable() => u64::from(configured),
        _ => 0,
    }
}

/// The pause before retry number `attempt` of a request that failed with
/// `err`: longer with each retry, and not the same for two URLs, so that
/// fifty requests refused together do not come back together.
fn pause(url: &str, attempt: u64, err: &FetchError) -> Duration {
    let base = match err {
        // Only the expiry of TIME_WAIT entries ends this, a few thousand a
        // second once it begins: wait longer each time, up to a point.
        FetchError::Exhausted(_) => {
            (RETRY_PAUSE_MS << attempt.saturating_sub(1).min(4)).min(EXHAUSTED_PAUSE_MS)
        }
        _ => RETRY_PAUSE_MS * attempt,
    };
    Duration::from_millis(base + u64::from(spread(url, attempt)) % base)
}

/// FNV-1a of `url` and `attempt`: a spread, not a secret.
fn spread(url: &str, attempt: u64) -> u32 {
    url.bytes()
        .chain(attempt.to_le_bytes())
        .fold(0x811c_9dc5, |hash, byte| {
            (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
        })
}

/// Whether a failed connection had nothing to work with: no local port
/// (`EADDRINUSE`, `EADDRNOTAVAIL`), no buffer (`ENOBUFS`). That is some
/// way down the chain of errors.
fn out_of_resources(e: &reqwest::Error) -> bool {
    use std::error::Error as _;
    let mut cause = e.source();
    while let Some(err) = cause {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            return no_resources(io);
        }
        cause = err.source();
    }
    false
}

fn no_resources(io: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    if matches!(
        io.kind(),
        ErrorKind::AddrInUse | ErrorKind::AddrNotAvailable | ErrorKind::OutOfMemory
    ) {
        return true;
    }
    #[cfg(windows)]
    {
        // `WSAENOBUFS` has no `ErrorKind` of its own.
        if io.raw_os_error() == Some(10055) {
            return true;
        }
    }
    false
}

/// Times more a connection is tried when the system had no port for it,
/// whatever `ClientOptions::retries` says. A scanner that closes its own
/// connections - each then sits in TIME_WAIT for two minutes - runs out of
/// local ports under sustained load (Windows answers `os error 10048`),
/// and that is over as the first of them expire.
const EXHAUSTED_RETRIES: u64 = 6;

/// Milliseconds to wait before a retry, times the number of the retry;
/// doubled every time instead for a system out of ports, up to
/// `EXHAUSTED_PAUSE_MS`.
const RETRY_PAUSE_MS: u64 = 150;
const EXHAUSTED_PAUSE_MS: u64 = 2000;

/// reqwest errors embed the full URL; keep only the cause for compact logs.
/// The cause of the cause, rather: hyper-util's errors read `client error
/// (Connect)` and hold the reason - `No such host is known. (os error
/// 11001)` - a level or two further down.
fn short_error(e: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut cause = e.source();
    while let Some(inner) = cause.and_then(|c| c.source()) {
        cause = Some(inner);
    }
    cause
        .map(|c| c.to_string())
        .unwrap_or_else(|| e.to_string())
}

fn header_str(headers: &HeaderMap, name: HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// Media type without parameters, lower-case: `text/html; charset=utf-8` -> `text/html`.
fn essence(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Extract `charset=...` from a `Content-Type` header value.
pub fn charset_from_content_type(content_type: &str) -> Option<String> {
    let lower = content_type.to_ascii_lowercase();
    let idx = lower.find("charset=")?;
    let rest = content_type[idx + "charset=".len()..].trim();
    let value: String = rest
        .trim_start_matches(['"', '\''])
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect();
    (!value.is_empty()).then_some(value)
}

/// `<meta charset="...">` of an HTML head. The same expression also covers
/// `<meta http-equiv="Content-Type" content="...; charset=...">`.
fn charset_from_html_meta(head: &str) -> Option<String> {
    static META_CHARSET: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = META_CHARSET.get_or_init(|| {
        regex::Regex::new(r#"(?i)<meta[^>]*charset\s*=\s*["']?\s*([a-zA-Z0-9_.\-]+)"#)
            .expect("valid regex")
    });
    re.captures(head).map(|c| c[1].to_string())
}

/// Media types that are always text (SVG and XHTML are XML, hence text).
fn is_text_essence(e: &str) -> bool {
    e.starts_with("text/")
        || e.ends_with("+json")
        || e.ends_with("+xml")
        || matches!(
            e,
            "application/javascript"
                | "application/x-javascript"
                | "application/ecmascript"
                | "application/json"
                | "application/xml"
                | "application/x-www-form-urlencoded"
                | "application/yaml"
                | "application/x-yaml"
                | "application/graphql"
        )
}

/// Media types that are never parsed as text, by declaration alone.
fn is_binary_content_type(e: &str) -> bool {
    e.starts_with("image/")
        || e.starts_with("video/")
        || e.starts_with("audio/")
        || e.starts_with("font/")
        || e.starts_with("model/")
        || matches!(
            e,
            "application/pdf"
                | "application/zip"
                | "application/x-rar-compressed"
                | "application/x-rar"
                | "application/x-7z-compressed"
                | "application/x-tar"
                | "application/gzip"
                | "application/x-gzip"
                | "application/x-bzip2"
                | "application/x-xz"
                | "application/wasm"
                | "application/java-archive"
                | "application/vnd.android.package-archive"
                | "application/vnd.ms-fontobject"
                | "application/x-font-woff"
                | "application/x-iso9660-image"
        )
}

/// Magic-number check on the first bytes. Text never contains NUL (UTF-16 is
/// detected through its BOM by [`is_binary`] first).
pub fn looks_binary(head: &[u8]) -> bool {
    const MAGICS: &[&[u8]] = &[
        b"%PDF",
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"\x89PNG",
        b"\xFF\xD8\xFF",
        b"GIF8",
        b"RIFF",
        b"\x00asm",
        b"wOFF",
        b"wOF2",
        b"\x00\x01\x00\x00",
        b"OTTO",
        b"ttcf",
        b"7z\xBC\xAF'\x1C",
        b"Rar!",
        b"\x1F\x8B",
        b"BZh",
        b"\xFD7zXZ",
        b"OggS",
        b"fLaC",
        b"ID3",
        b"\xFF\xFB",
        b"\xFF\xF3",
        b"\xFF\xF1",
        b"\xCA\xFE\xBA\xBE",
        b"\xFE\xED\xFA\xCE",
        b"dex\n",
        b"\x7FELF",
        b"MZ",
    ];
    let sample = &head[..head.len().min(1024)];
    MAGICS.iter().any(|m| sample.starts_with(m)) || sample.contains(&0)
}

/// Should this response be treated as binary (not parsed for links)?
///
/// A declared text type wins (some servers ship `.js` as `octet-stream`), then
/// a declared binary type wins, otherwise the bytes are sniffed.
pub fn is_binary(content_type: Option<&str>, body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    if let Some(e) = content_type.map(essence) {
        if is_text_essence(&e) {
            return false;
        }
        if is_binary_content_type(&e) {
            return true;
        }
    }
    // UTF-16 text starts with a BOM, not with a magic number.
    if body.starts_with(&[0xFF, 0xFE]) || body.starts_with(&[0xFE, 0xFF]) {
        return false;
    }
    looks_binary(body)
}

/// Decoded text of a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub text: String,
    pub charset: &'static str,
    /// The decoder had to replace malformed sequences.
    pub had_errors: bool,
}

/// Decode a body to text.
///
/// Priority: BOM → bytes that are valid UTF-8 (whatever a legacy server claims)
/// → `Content-Type` charset → `<meta charset>` (HTML) → GB18030 (superset of GBK).
pub fn decode_text(content_type: Option<&str>, body: &[u8], is_html: bool) -> Decoded {
    if body.is_empty() {
        return Decoded {
            text: String::new(),
            charset: "UTF-8",
            had_errors: false,
        };
    }
    if body.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return decode_with(UTF_8, &body[3..]);
    }
    if body.starts_with(&[0xFF, 0xFE]) {
        return decode_with(UTF_16LE, body);
    }
    if body.starts_with(&[0xFE, 0xFF]) {
        return decode_with(UTF_16BE, body);
    }
    if let Ok(text) = std::str::from_utf8(body) {
        return Decoded {
            text: text.to_string(),
            charset: "UTF-8",
            had_errors: false,
        };
    }
    let meta = is_html
        .then(|| charset_from_html_meta(&String::from_utf8_lossy(&body[..body.len().min(4096)])))
        .flatten();
    let label = content_type.and_then(charset_from_content_type).or(meta);
    if let Some(encoding) = label
        .as_deref()
        .and_then(|l| Encoding::for_label(l.as_bytes()))
    {
        if encoding != UTF_8 {
            return decode_with(encoding, body);
        }
    }
    decode_with(GB18030, body)
}

fn decode_with(encoding: &'static Encoding, body: &[u8]) -> Decoded {
    let (text, _, had_errors) = encoding.decode(body);
    Decoded {
        text: text.into_owned(),
        charset: encoding.name(),
        had_errors,
    }
}

/// Normalize a target given on the command line or in a file:
/// `example.com` / `example.com/a` get a scheme probed, full URLs are kept.
pub async fn normalize_target(client: &Client, input: &str) -> Result<String, String> {
    let input = input.trim();
    let input = input.strip_prefix("//").unwrap_or(input);
    if input.is_empty() {
        return Err("URL为空".into());
    }
    match crate::urlx::reference_scheme(input) {
        Some(s) if crate::urlx::is_http_scheme(s) => {
            return crate::urlx::normalize(input)
                .ok_or_else(|| "url格式错误,请填写正确url".to_string());
        }
        Some(s) => {
            // RFC 3986 reads `localhost:8080/x` as a scheme; a scheme-like label followed by a
            // port, or one containing a dot, is a host that only lacks its `http(s)://`.
            let port_like = input[s.len()..]
                .strip_prefix(':')
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
            if !(port_like || (s.contains('.') && !input.contains("://"))) {
                return Err(format!("不支持的协议 {s}: (仅支持 http/https)"));
            }
        }
        None => {}
    }
    client
        .detect_scheme(input)
        .await
        .and_then(|u| crate::urlx::normalize(&u))
        .ok_or_else(|| "无法识别协议(http/https),请填写完整URL".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn charset_from_header() {
        assert_eq!(
            charset_from_content_type("text/html; charset=GBK").as_deref(),
            Some("GBK")
        );
        assert_eq!(
            charset_from_content_type("text/html; charset=\"utf-8\"").as_deref(),
            Some("utf-8")
        );
        assert_eq!(
            charset_from_content_type("text/html; CHARSET=utf-8; x=1").as_deref(),
            Some("utf-8")
        );
        assert_eq!(charset_from_content_type("text/html"), None);
        assert_eq!(charset_from_content_type("text/html; charset="), None);
    }

    #[test]
    fn charset_from_meta() {
        assert_eq!(
            charset_from_html_meta("<html><head><meta charset=\"gbk\"></head>").as_deref(),
            Some("gbk")
        );
        assert_eq!(
            charset_from_html_meta(
                "<meta http-equiv=\"Content-Type\" content=\"text/html; charset=gb2312\">"
            )
            .as_deref(),
            Some("gb2312")
        );
        assert_eq!(
            charset_from_html_meta("<meta charset=utf-8>").as_deref(),
            Some("utf-8")
        );
        assert_eq!(
            charset_from_html_meta("<html><head><title>x</title></head>"),
            None
        );
    }

    #[test]
    fn binary_sniff() {
        assert!(looks_binary(b"\x89PNG\r\n\x1a\n"));
        assert!(looks_binary(b"%PDF-1.4"));
        assert!(looks_binary(b"a\0b\0"));
        assert!(looks_binary(b"MZ\x90\x00"));
        assert!(!looks_binary(b"<html><body>hi</body></html>"));
        assert!(!looks_binary(b"var x = 1;\n"));
        assert!(!looks_binary(b""));
    }

    #[test]
    fn is_binary_decides_by_type_then_content() {
        // Declared text wins, even with a stray NUL.
        assert!(!is_binary(Some("text/html; charset=utf-8"), b"a\0b"));
        // Declared binary wins.
        assert!(is_binary(Some("image/png"), b"not really png"));
        assert!(is_binary(Some("video/mp4"), b"xxxx"));
        // Unknown / octet-stream: sniff.
        assert!(!is_binary(Some("application/octet-stream"), b"var a=1;"));
        assert!(is_binary(Some("application/octet-stream"), b"\x89PNG"));
        assert!(!is_binary(None, b"hello"));
        assert!(is_binary(None, b"hello\0world"));
        // UTF-16LE text (BOM) and SVG are text.
        assert!(!is_binary(None, b"\xFF\xFEh\0i\0"));
        assert!(!is_binary(Some("image/svg+xml"), b"<svg/>"));
        assert!(!is_binary(None, b""));
    }

    #[test]
    fn decode_text_charsets() {
        let gbk: &[u8] = &[0xD6, 0xD0, 0xCE, 0xC4]; // "中文" in GBK
        let d = decode_text(None, gbk, false);
        assert_eq!((d.text.as_str(), d.charset), ("中文", "gb18030"));
        let d = decode_text(Some("text/html; charset=gbk"), gbk, true);
        assert_eq!(d.text, "中文");
        let meta =
            b"<html><head><meta charset=\"gbk\"></head><body>\xD6\xD0\xCE\xC4</body>".to_vec();
        let d = decode_text(Some("text/html"), &meta, true);
        assert!(d.text.ends_with("中文</body>"), "{}", d.text);
        // Declared legacy charset but the bytes are valid UTF-8: trust the bytes.
        let d = decode_text(
            Some("text/html; charset=iso-8859-1"),
            "中文".as_bytes(),
            true,
        );
        assert_eq!((d.text.as_str(), d.charset), ("中文", "UTF-8"));
        // BOM handling.
        let d = decode_text(Some("text/html"), b"\xEF\xBB\xBF<html>", true);
        assert_eq!(d.text, "<html>");
        let d = decode_text(Some("text/html"), b"\xFF\xFEA\x00B\x00", true);
        assert_eq!(d.text, "AB");
        let d = decode_text(Some("text/plain"), b"\xFE\xFF\x00A\x00B", false);
        assert_eq!(d.text, "AB");
        // Big5 via header.
        let (big5, _, _) = encoding_rs::BIG5.encode("台");
        assert_ne!(big5.len(), 3, "fixture must not be UTF-8");
        let d = decode_text(Some("text/html; charset=big5"), &big5, true);
        assert_eq!(d.text, "台");
        let d = decode_text(None, b"", false);
        assert_eq!(d.text, "");
    }

    #[test]
    fn error_labels() {
        assert_eq!(FetchError::Timeout.label(), "timeout");
        assert!(FetchError::Timeout.is_retryable());
        assert!(FetchError::Connect("refused".into()).is_retryable());
        assert_eq!(
            FetchError::Exhausted("10048".into()).label(),
            "connect error"
        );
        assert!(FetchError::Exhausted("10048".into()).is_retryable());
        assert!(!FetchError::InvalidUrl("x".into()).is_retryable());
        assert!(!FetchError::Transport("loop".into()).is_retryable());
    }

    /// Retries are the user's for a timeout or a refused connection, and
    /// never fewer than six for a connection the system had no port for.
    #[test]
    fn retries_are_decided_by_the_failure() {
        let exhausted = FetchError::Exhausted(String::new());
        assert_eq!(tries_after(&exhausted, 0), 6);
        assert_eq!(tries_after(&exhausted, 2), 6);
        assert_eq!(tries_after(&exhausted, 5), 6);
        assert_eq!(tries_after(&exhausted, 8), 8);
        assert_eq!(tries_after(&FetchError::Timeout, 0), 0);
        assert_eq!(tries_after(&FetchError::Timeout, 2), 2);
        assert_eq!(tries_after(&FetchError::Connect(String::new()), 0), 0);
        assert_eq!(tries_after(&FetchError::Connect(String::new()), 2), 2);
        assert_eq!(tries_after(&FetchError::InvalidUrl(String::new()), 3), 0);
        assert_eq!(tries_after(&FetchError::Transport(String::new()), 3), 0);
    }

    /// A timeout or a refused connection is tried again after a pause that
    /// grows with the retry; a system out of ports after one that doubles,
    /// up to two seconds.
    #[test]
    fn a_pause_grows_with_the_retry_and_differs_per_url() {
        let refused = FetchError::Connect(String::new());
        let first = pause("http://a/1", 1, &refused);
        let second = pause("http://a/1", 2, &refused);
        assert!((150..300).contains(&first.as_millis()));
        assert!((300..600).contains(&second.as_millis()));
        assert!(pause("http://a/1", 3, &refused) >= Duration::from_millis(450));
        assert_ne!(first, pause("http://a/2", 1, &refused));
        assert_eq!(first, pause("http://a/1", 1, &FetchError::Timeout));

        let exhausted = FetchError::Exhausted(String::new());
        let within = |attempt, low, high| {
            let ms = pause("http://a/1", attempt, &exhausted).as_millis();
            assert!((low..high).contains(&ms), "retry {attempt}: {ms} ms");
        };
        within(1, 150, 300);
        within(2, 300, 600);
        within(3, 600, 1200);
        within(4, 1200, 2400);
        within(5, 2000, 4000);
        within(9, 2000, 4000);
        // Six retries: 150 + 300 + 600 + 1200 + 2000 + 2000 at the very
        // least, before a request is given up on.
        let total: u128 = (1..=EXHAUSTED_RETRIES)
            .map(|attempt| pause("http://a/1", attempt, &exhausted).as_millis())
            .sum();
        assert!(total >= 6250, "{total}");
    }

    /// The errors a system out of ports and buffers gives, and the ones it
    /// does not.
    #[test]
    fn no_port_or_buffer() {
        use std::io::ErrorKind;
        assert!(no_resources(&std::io::Error::new(
            ErrorKind::AddrInUse,
            "taken"
        )));
        assert!(no_resources(&std::io::Error::new(
            ErrorKind::AddrNotAvailable,
            "none left"
        )));
        assert!(no_resources(&std::io::Error::new(
            ErrorKind::OutOfMemory,
            "no buffer"
        )));
        assert!(!no_resources(&std::io::Error::new(
            ErrorKind::ConnectionRefused,
            "nothing there"
        )));
        // What Windows hands out: a local port it cannot give (`WSAEADDRINUSE`
        // on connect, 10048), and no buffer for a socket (10055).
        #[cfg(windows)]
        {
            assert!(no_resources(&std::io::Error::from_raw_os_error(10048)));
            assert!(no_resources(&std::io::Error::from_raw_os_error(10055)));
            assert!(!no_resources(&std::io::Error::from_raw_os_error(10061)));
        }
    }

    /// A server that leaves one request unanswered, answers the next, and
    /// so on: its URL and the number of requests it read.
    fn alternating_server() -> (String, Arc<AtomicUsize>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let seen = Arc::clone(&seen);
                std::thread::spawn(move || {
                    // A GET has no body: whatever arrives is a whole request.
                    let mut request = [0u8; 4096];
                    if !stream.read(&mut request).is_ok_and(|n| n > 0) {
                        return;
                    }
                    // An unanswered request keeps its connection open past
                    // any timeout its client may have been given.
                    if seen.fetch_add(1, Ordering::SeqCst) % 2 == 1 {
                        let answer = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                                      Content-Length: 2\r\n\r\nok";
                        let _ = stream.write_all(answer.as_bytes());
                    } else {
                        std::thread::sleep(Duration::from_secs(2));
                    }
                });
            }
        });
        (url, requests)
    }

    /// A request that times out is tried again while `retries` lasts: the
    /// try after the timeout goes through, after a pause; without
    /// `retries` the timeout is what comes back.
    #[tokio::test]
    async fn a_timeout_is_tried_again_while_retries_last() {
        let (url, requests) = alternating_server();
        let opts = ClientOptions {
            timeout: Duration::from_millis(100),
            ..ClientOptions::default()
        };
        // The server's first request is left hanging, its second answered.
        let retrying = Client::new(ClientOptions {
            retries: 1,
            ..opts.clone()
        })
        .unwrap();
        let started = Instant::now();
        let fetched = retrying.get(&url, Need::Body).await.unwrap();
        assert_eq!((fetched.status, fetched.body.as_slice()), (200, &b"ok"[..]));
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        // A timeout, then the pause before the retry.
        assert!(started.elapsed() >= Duration::from_millis(250));

        // The third request hangs again, and nothing asks a fourth time.
        let plain = Client::new(opts).unwrap();
        assert_eq!(
            plain.get(&url, Need::Body).await.unwrap_err(),
            FetchError::Timeout
        );
        assert_eq!(requests.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn client_fetch_redirect_timeout_and_skip() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::path("/page"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<title>t</title>"))
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::path("/redir"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", "/page"))
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::path("/slow"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(3)))
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::path("/img.png"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "image/png")
                    .set_body_bytes(vec![0u8; 100]),
            )
            .mount(&server)
            .await;
        Mock::given(wiremock::matchers::path("/moved"))
            .respond_with(ResponseTemplate::new(301).insert_header("Location", "/page"))
            .mount(&server)
            .await;

        let opts = ClientOptions {
            timeout: Duration::from_millis(300),
            ..Default::default()
        };
        let client = Client::new(opts).unwrap();

        let page = client
            .get(&format!("{}/page", server.uri()), Need::Body)
            .await
            .unwrap();
        assert_eq!(page.status, 200);
        assert_eq!(page.body.as_slice(), b"<title>t</title>");
        assert_eq!(page.size, 16);
        assert_eq!(page.redirected_from, None);

        // A fragment is not sent, so a URL carrying one is not a redirect.
        let fragment = client
            .get(&format!("{}/page#/orders", server.uri()), Need::Body)
            .await
            .unwrap();
        assert_eq!(fragment.status, 200);
        assert_eq!(fragment.redirected_from, None);
        assert_eq!(fragment.url, format!("{}/page", server.uri()));

        let redirected = client
            .get(&format!("{}/moved", server.uri()), Need::Body)
            .await
            .unwrap();
        assert_eq!(redirected.status, 200);
        assert_eq!(redirected.url, format!("{}/page", server.uri()));
        assert!(redirected.redirected_from.is_some());
        assert_eq!(
            client
                .redirect_target(&format!("{}/moved", server.uri()))
                .as_deref(),
            Some(redirected.url.as_str())
        );

        let err = client
            .get(&format!("{}/slow", server.uri()), Need::Body)
            .await
            .unwrap_err();
        assert_eq!(err, FetchError::Timeout);

        let img = client
            .get(&format!("{}/img.png", server.uri()), Need::Meta)
            .await
            .unwrap();
        assert!(img.body.is_empty());
        assert_eq!(img.size, 100);
        let img = client
            .get(&format!("{}/img.png", server.uri()), Need::Body)
            .await
            .unwrap();
        assert_eq!(img.size, 100);
        assert!(is_binary(img.content_type.as_deref(), &img.body));

        // Body cap.
        let opts = ClientOptions {
            timeout: Duration::from_secs(5),
            max_body: 10,
            ..Default::default()
        };
        let small = Client::new(opts).unwrap();
        let cut = small
            .get(&format!("{}/page", server.uri()), Need::Body)
            .await
            .unwrap();
        assert!(cut.truncated);
        assert_eq!(cut.body.len(), 10);
    }

    #[tokio::test]
    async fn scheme_detection_and_target_normalization() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::path("/"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let client = Client::new(ClientOptions::default()).unwrap();
        let host = server.uri().trim_start_matches("http://").to_string();

        let url = normalize_target(&client, &host).await.unwrap();
        assert_eq!(url, format!("{}/", server.uri()));
        let url = normalize_target(&client, &format!("{host}/a/b"))
            .await
            .unwrap();
        assert_eq!(url, format!("http://{host}/a/b"));
        let url = normalize_target(&client, "https://example.com:443/x")
            .await
            .unwrap();
        assert_eq!(url, "https://example.com/x");
        assert_eq!(
            normalize_target(&client, "http://1.2.3.4:5:6/x")
                .await
                .unwrap_err(),
            "url格式错误,请填写正确url"
        );
        let url = normalize_target(&client, &format!("//{host}/a"))
            .await
            .unwrap();
        assert_eq!(url, format!("http://{host}/a"));
        assert_eq!(
            normalize_target(&client, "ftp://x/").await.unwrap_err(),
            "不支持的协议 ftp: (仅支持 http/https)"
        );
        assert_eq!(
            normalize_target(&client, "mailto:a@b.c").await.unwrap_err(),
            "不支持的协议 mailto: (仅支持 http/https)"
        );
        assert_eq!(
            normalize_target(&client, "javascript:void(0)")
                .await
                .unwrap_err(),
            "不支持的协议 javascript: (仅支持 http/https)"
        );
        assert_eq!(
            normalize_target(&client, "   ").await.unwrap_err(),
            "URL为空"
        );
        // `host:port` is not a scheme: probed like a bare host.
        assert!(normalize_target(&client, "localhost:1/nothing")
            .await
            .is_err());
        assert_eq!(
            normalize_target(&client, "localhost:1/nothing")
                .await
                .unwrap_err(),
            "无法识别协议(http/https),请填写完整URL"
        );
    }

    /// A server that keeps every connection open for the next request and
    /// counts the connections it got: its URL and the count.
    fn counting_server() -> (String, Arc<AtomicUsize>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    // A GET has no body: whatever arrives is a whole request.
                    let mut request = [0u8; 4096];
                    while stream.read(&mut request).is_ok_and(|n| n > 0) {
                        let answer = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                                      Content-Length: 2\r\n\r\nok";
                        if stream.write_all(answer.as_bytes()).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (url, count)
    }

    /// A client over a new pool keeps nothing of the old one: a connection
    /// is reused within a pool and opened again for another.
    #[tokio::test]
    async fn a_new_pool_opens_its_own_connections() {
        let (url, connections) = counting_server();
        let client = Client::new(ClientOptions::default()).unwrap();
        client.get(&url, Need::Body).await.unwrap();
        client.get(&url, Need::Body).await.unwrap();
        assert_eq!(
            connections.load(Ordering::SeqCst),
            1,
            "reused within a pool"
        );

        let target = client.with_new_pool().unwrap();
        assert_eq!(target.options(), client.options(), "the same options");
        target.get(&url, Need::Body).await.unwrap();
        assert_eq!(
            connections.load(Ordering::SeqCst),
            2,
            "the new pool borrows no connection of the old one"
        );
        client.get(&url, Need::Body).await.unwrap();
        target.get(&url, Need::Body).await.unwrap();
        assert_eq!(
            connections.load(Ordering::SeqCst),
            2,
            "each keeps to its own"
        );
    }
}
