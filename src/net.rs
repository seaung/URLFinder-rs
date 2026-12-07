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
    /// Anything else (too many redirects, protocol error, ...).
    Transport(String),
}

impl FetchError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, FetchError::Timeout | FetchError::Connect(_))
    }

    /// Short label used in result columns (upstream writes "timeout").
    pub fn label(&self) -> &'static str {
        match self {
            FetchError::Timeout => "timeout",
            FetchError::Connect(_) => "connect error",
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
            FetchError::Connect(m) => write!(f, "连接失败: {m}"),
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

    /// GET with retries on timeout / connection errors.
    pub async fn get(&self, url: &str, need: Need) -> Result<Fetched, FetchError> {
        let mut last: Option<FetchError> = None;
        for attempt in 0..=self.opts.retries {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(150 * u64::from(attempt))).await;
            }
            match self.attempt(url, need).await {
                Ok(fetched) => return Ok(fetched),
                Err(e) if e.is_retryable() => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or(FetchError::Transport("no attempt".into())))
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
    } else if e.is_connect() {
        FetchError::Connect(short_error(&e))
    } else {
        FetchError::Transport(short_error(&e))
    }
}

/// reqwest errors embed the full URL; keep only the cause for compact logs.
fn short_error(e: &reqwest::Error) -> String {
    use std::error::Error as _;
    match e.source() {
        Some(src) => src.to_string(),
        None => e.to_string(),
    }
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
        assert!(!FetchError::InvalidUrl("x".into()).is_retryable());
        assert!(!FetchError::Transport("loop".into()).is_retryable());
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
