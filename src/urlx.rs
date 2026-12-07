//! URL helpers: RFC 3986 reference resolution, normalization, display and grouping.
//!
//! Design notes
//! - *key*: what [`url::Url`] produces. Always ASCII, used for dedupe and requests.
//! - *display*: the key with non-ASCII percent sequences decoded, so
//!   `http://host/%E4%B8%AD.html` is shown as `http://host/中.html`.
//!   ASCII escapes (`%2F`, `%3F` ...) stay encoded because they are semantically
//!   significant.
//! - Fragments are **kept** (hash-router routes such as `/#/login` are real findings);
//!   only empty fragments are dropped.

use std::borrow::Cow;
use std::net::IpAddr;

use url::Url;

use crate::model::LinkKind;

/// Scheme + `host[:port]` + directory path of a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    pub scheme: String,
    /// `host` or `host:port` (default ports are omitted by the parser).
    pub host: String,
    /// Directory of the path; starts and ends with `/`.
    pub dir: String,
}

impl Base {
    pub fn from_url(url: &str) -> Option<Base> {
        let u = Url::parse(url).ok()?;
        if !is_http_scheme(u.scheme()) {
            return None;
        }
        let host = u.host_str()?;
        let mut authority = host.to_string();
        if let Some(port) = u.port() {
            authority.push(':');
            authority.push_str(&port.to_string());
        }
        let path = u.path();
        let dir = match path.rfind('/') {
            Some(i) => path[..=i].to_string(),
            None => "/".to_string(),
        };
        Some(Base {
            scheme: u.scheme().to_string(),
            host: authority,
            dir,
        })
    }

    /// `scheme://host[:port]`
    pub fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.host)
    }

    /// `scheme://host[:port]/dir/` - what page-relative references resolve against.
    pub fn dir_url(&self) -> String {
        format!("{}://{}{}", self.scheme, self.host, self.dir)
    }
}

pub fn is_http_scheme(scheme: &str) -> bool {
    scheme == "http" || scheme == "https"
}

fn starts_ici(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Parse an absolute http(s) URL and return its normalized form.
pub fn normalize(raw: &str) -> Option<String> {
    let u = Url::parse(raw).ok()?;
    if !is_http_scheme(u.scheme()) || u.host_str().is_none() {
        return None;
    }
    let s = u.to_string();
    // `http://host/#` (empty fragment) -> `http://host/`
    Some(if s.ends_with('#') {
        s[..s.len() - 1].to_string()
    } else {
        s
    })
}

/// RFC 3986 reference resolution against an absolute base.
pub fn join(base: &str, reference: &str) -> Option<String> {
    let b = Url::parse(base).ok()?;
    if !is_http_scheme(b.scheme()) {
        return None;
    }
    normalize(b.join(reference).ok()?.as_str())
}

/// Resolves raw references against the document they were found in.
pub struct Resolver<'a> {
    /// Base of the HTML page that (transitively) includes the current document.
    page: &'a Base,
    /// Base of the document being parsed (the page itself, or a script).
    doc: &'a Base,
    /// `-b`: origin that root-relative references are resolved against.
    cli_base: Option<&'a str>,
}

impl<'a> Resolver<'a> {
    pub fn new(page: &'a Base, doc: &'a Base, cli_base: Option<&'a str>) -> Self {
        Resolver {
            page,
            doc,
            cli_base,
        }
    }

    /// Convenience for parsing an HTML page.
    pub fn for_page(page: &'a Base, cli_base: Option<&'a str>) -> Self {
        Resolver::new(page, page, cli_base)
    }

    /// Resolve a (already decoded and trimmed) reference to an absolute URL.
    pub fn resolve(&self, reference: &str, kind: LinkKind) -> Option<String> {
        let r = reference.trim();
        if r.is_empty() {
            return None;
        }
        if starts_ici(r, "https://") || starts_ici(r, "http://") {
            return normalize(r);
        }
        if let Some(rest) = r.strip_prefix("//") {
            return normalize(&format!("{}://{}", self.doc.scheme, rest));
        }
        if r.starts_with('/') {
            let origin = match self.cli_base {
                Some(b) => b.trim_end_matches('/').to_string(),
                None => self.doc.origin(),
            };
            return normalize(&format!("{}{}", origin, r));
        }
        // Page-relative reference.
        let base = match (kind, self.cli_base) {
            (LinkKind::Url, Some(b)) => ensure_trailing_slash(b),
            // Scripts import each other relative to their own directory ...
            (LinkKind::Js, _) => self.doc.dir_url(),
            // ... while endpoint strings inside a script resolve against the page
            // that includes it (upstream's `Jsinurl` behaviour).
            (LinkKind::Url, None) => self.page.dir_url(),
        };
        join(&base, r)
    }
}

fn ensure_trailing_slash(b: &str) -> String {
    let t = b.trim_end_matches('/');
    if t.is_empty() {
        "/".to_string()
    } else {
        format!("{}/", t)
    }
}

/// Decoded display form of a URL key: non-ASCII percent sequences become characters.
pub fn display_url(url: &str) -> Cow<'_, str> {
    let bytes = url.as_bytes();
    if !bytes.contains(&b'%') {
        return Cow::Borrowed(url);
    }
    let mut out = String::with_capacity(url.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(b) = hex_pair(bytes[i + 1], bytes[i + 2]) {
                if b < 0x80 {
                    out.push('%');
                    out.push(bytes[i + 1] as char);
                    out.push(bytes[i + 2] as char);
                    i += 3;
                    continue;
                }
                // A run of high-bit escapes should form valid UTF-8; otherwise keep it encoded.
                let mut run: Vec<u8> = Vec::new();
                let mut j = i;
                while j + 2 < bytes.len() && bytes[j] == b'%' {
                    match hex_pair(bytes[j + 1], bytes[j + 2]) {
                        Some(b) if b >= 0x80 => {
                            run.push(b);
                            j += 3;
                        }
                        _ => break,
                    }
                }
                match std::str::from_utf8(&run) {
                    Ok(s) => {
                        out.push_str(s);
                        i = j;
                        changed = true;
                    }
                    Err(_) => {
                        out.push('%');
                        out.push(bytes[i + 1] as char);
                        out.push(bytes[i + 2] as char);
                        i += 3;
                    }
                }
                continue;
            }
        }
        let ch = url[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }
    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(url)
    }
}

fn hex_pair(hi: u8, lo: u8) -> Option<u8> {
    let h = (hi as char).to_digit(16)?;
    let l = (lo as char).to_digit(16)?;
    Some((h * 16 + l) as u8)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode a captured reference (`%2F` -> `/`). `+` is *not* turned into a
/// space (upstream's `url.QueryUnescape` does that and corrupts `a+b` paths).
/// If the result would not be valid UTF-8 the input is returned unchanged.
pub fn percent_decode(s: &str) -> Cow<'_, str> {
    if !s.contains('%') {
        return Cow::Borrowed(s);
    }
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    match String::from_utf8(out) {
        Ok(decoded) => Cow::Owned(decoded),
        Err(_) => Cow::Borrowed(s),
    }
}

/// Scheme of a reference, if it has one (`a:b`, but not `/a:b` or `//a:b`).
pub fn reference_scheme(r: &str) -> Option<&str> {
    let colon = r.find(':')?;
    let scheme = &r[..colon];
    if scheme.is_empty() {
        return None;
    }
    let mut chars = scheme.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }
    Some(scheme)
}

/// `javascript:`, `mailto:`, `data:`, `tel:`, `ftp:` ... cannot be fetched.
pub fn is_non_fetchable(r: &str) -> bool {
    let r = r.trim();
    if r.is_empty() || r.starts_with('#') {
        return true;
    }
    if r.starts_with('/') {
        return false;
    }
    match reference_scheme(r) {
        Some(s) => !s.eq_ignore_ascii_case("http") && !s.eq_ignore_ascii_case("https"),
        None => false,
    }
}

const FILE_EXTENSIONS: &[&str] = &[
    "css", "js", "mjs", "json", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "woff",
    "woff2", "ttf", "eot", "otf", "map", "html", "htm", "txt", "xml", "pdf", "zip", "gz", "tar",
    "rar", "7z", "mp4", "mp3", "avi", "webm", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "wasm",
    "scss", "less", "ts", "vue", "jsx", "tsx", "bak", "sql", "log", "conf", "ini", "yaml", "yml",
    "md", "csv", "apk", "exe", "dmg", "iso", "jar", "war", "class", "py", "java", "go", "c", "cpp",
    "php", "asp", "aspx", "jsp", "jspx", "do", "action", "cgi", "ashx", "axd", "svc",
];

/// True for references written as a bare host, e.g. `www.example.com/x` or
/// `api.example.com:8080` (like upstream's domain heuristic, but anchored at the
/// start of the reference so `style.min.css`-like relative paths are rejected).
pub fn looks_like_bare_host(r: &str) -> bool {
    let Some((labels, end)) = parse_host_labels(r) else {
        return false;
    };
    // Upstream's pattern needs at least `sub.domain.tld`.
    if labels.len() < 3 || labels.len() > 8 {
        return false;
    }
    let mut rest = r[end..].chars();
    match rest.next() {
        None => {}
        Some(':') => {
            let port = rest.as_str();
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        Some('/' | '?' | '#') => {}
        Some(_) => return false,
    }
    let tld = labels[labels.len() - 1].to_ascii_lowercase();
    !FILE_EXTENSIONS.contains(&tld.as_str())
}

fn parse_host_labels(r: &str) -> Option<(Vec<&str>, usize)> {
    let bytes = r.as_bytes();
    let is_label_char = |c: u8| c.is_ascii_alphanumeric() || c == b'-';
    let mut labels = Vec::new();
    let mut i = 0;
    loop {
        let start = i;
        while i < bytes.len() && is_label_char(bytes[i]) {
            i += 1;
        }
        if i == start {
            return None;
        }
        labels.push(&r[start..i]);
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
        } else {
            return Some((labels, i));
        }
    }
}

/// `host[:port]` of a URL key, or `None` when it cannot be parsed.
pub fn host_with_port(url: &str) -> Option<String> {
    let u = Url::parse(url).ok()?;
    let host = u.host_str()?;
    Some(match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    })
}

/// Host without port.
pub fn host_of(url: &str) -> Option<String> {
    let u = Url::parse(url).ok()?;
    u.host_str().map(str::to_string)
}

/// The "main" host used for grouping: an IP literal, a single label (`localhost`)
/// or the registrable domain (`a.b.example.com` -> `example.com`,
/// `www.example.com.cn` -> `example.com.cn`).
///
/// Unlike upstream's `GetHost` (always the last two labels) the domain follows
/// the Public Suffix List, so a target `www.example.com.cn` does not pull every
/// `*.com.cn` link into its main group.
pub fn registrable_host(url: &str) -> Option<String> {
    let u = Url::parse(url).ok()?;
    let host = u.host_str()?;
    match u.host() {
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => return Some(host.to_string()),
        Some(url::Host::Domain(_)) | None => {}
    }
    Some(registrable_domain(host))
}

/// The registrable domain of a host name: itself for IPs, single labels and
/// bare public suffixes (`localhost`, `com.cn`), otherwise the domain the
/// Public Suffix List registers one level beneath the suffix (`a.b.example.com`
/// -> `example.com`, `foo.github.io` -> `foo.github.io`, `x.github.com` ->
/// `github.com`).
pub fn registrable_domain(host: &str) -> String {
    let host = host.trim_end_matches('.');
    if host.parse::<IpAddr>().is_ok() {
        return host.to_string();
    }
    if let Some((labels, _)) = parse_host_labels(host) {
        if labels.len() >= 4 && labels.iter().all(|l| l.bytes().all(|b| b.is_ascii_digit())) {
            return host.to_string(); // e.g. 999.1.1.1 - treated as an address
        }
    }
    let lower;
    let name = if host.bytes().any(|b| b.is_ascii_uppercase()) {
        lower = host.to_ascii_lowercase();
        lower.as_str()
    } else {
        host
    };
    psl::domain_str(name).unwrap_or(name).to_string()
}

/// The host of a `host[:port]` string, IPv6 brackets kept (`[::1]:8080` ->
/// `[::1]`, `example.com:8080` -> `example.com`).
pub fn host_only(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return match rest.find(']') {
            Some(end) => &host[..end + 2],
            None => host,
        };
    }
    host.split(':').next().unwrap_or(host)
}

/// True when `url` belongs to the registrable `host` (used for main/other grouping).
pub fn belongs_to_host(url: &str, host: &str) -> bool {
    match registrable_host(url) {
        Some(h) => h.eq_ignore_ascii_case(host),
        None => false,
    }
}

/// Reference points to a JavaScript file: `/a/app.js`, `/a/app.js?v=1`.
pub fn is_js_reference(r: &str) -> bool {
    let path = r.split(['?', '#']).next().unwrap_or(r);
    path.ends_with(".js") || r.contains(".js?")
}

/// Case-insensitive check of upstream's `risks` keywords anywhere in the URL.
pub fn is_risk_url(url: &str, risks: &[String]) -> bool {
    let lower = url.to_ascii_lowercase();
    risks
        .iter()
        .any(|risk| !risk.is_empty() && lower.contains(&risk.to_ascii_lowercase()))
}

/// Path + query of a URL (no scheme, host or fragment), e.g. `/a/b/c?x=1`.
pub fn path_with_query(url: &str) -> Option<String> {
    let u = Url::parse(url).ok()?;
    let mut s = u.path().to_string();
    if let Some(q) = u.query() {
        s.push('?');
        s.push_str(q);
    }
    Some(s)
}

/// The URL without its fragment: what a server sees. `http://h/a#x` -> `http://h/a`.
///
/// Hash-router routes (`/#/login`) stay in the report, but `/#/login` and
/// `/#/about` are one document to fetch.
pub fn strip_fragment(url: &str) -> &str {
    let before = url.split('#').next().unwrap_or(url);
    // `http://h/a?#` normalizes to `http://h/a?` which is the same request as `/a`.
    before.strip_suffix('?').unwrap_or(before)
}

/// Directory part of a URL path: `/a/b/c.js` -> `/a/b/`, `/a/b/` -> `/a/b/`.
pub fn path_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "/",
    }
}

const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "dclid",
    "yclid",
    "msclkid",
    "mc_eid",
    "igshid",
    "_ga",
    "_gl",
    "ga_source",
    "ga_medium",
    "ga_campaign",
];

/// Endpoint identity used by `--unique`: anchors and tracker parameters are
/// dropped and the remaining query parameters sorted, so that
/// `/api?b=2&a=1&utm_source=x` and `/api?a=1&b=2` collapse into one endpoint.
/// A hash route (`#/login`, `#!/login`) names a page of its own and is part
/// of the identity; an anchor (`#top`) names a place in the page and is not.
pub fn endpoint_key(url: &str) -> Option<String> {
    let u = Url::parse(url).ok()?;
    let mut pairs: Vec<(String, String)> = Vec::new();
    if let Some(q) = u.query() {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            let kl = k.to_ascii_lowercase();
            if TRACKING_PARAMS.contains(&kl.as_str()) {
                continue;
            }
            pairs.push((k.to_string(), v.to_string()));
        }
    }
    pairs.sort();
    let mut out = format!("{}://{}", u.scheme(), u.host_str()?);
    if let Some(p) = u.port() {
        out.push(':');
        out.push_str(&p.to_string());
    }
    out.push_str(u.path());
    if !pairs.is_empty() {
        out.push('?');
        let joined: Vec<String> = pairs
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    k.clone()
                } else {
                    format!("{k}={v}")
                }
            })
            .collect();
        out.push_str(&joined.join("&"));
    }
    if let Some(f) = u.fragment() {
        if f.starts_with('/') || f.starts_with("!/") {
            out.push('#');
            out.push_str(f);
        }
    }
    Some(out)
}

/// `<title>` of an HTML document: entities decoded, whitespace collapsed.
pub fn html_title(body: &str) -> Option<String> {
    static TITLE_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = TITLE_RE
        .get_or_init(|| regex::Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("valid regex"));
    let raw = re.captures(body)?.get(1)?.as_str();
    let title = html_unescape(raw);
    let title: String = title.split_whitespace().collect::<Vec<_>>().join(" ");
    if title.is_empty() {
        None
    } else {
        Some(title)
    }
}

/// HTML entity decoding (`&amp;` `&#123;` `&#x1F;` and named entities).
pub fn html_unescape(s: &str) -> String {
    html_escape::decode_html_entities(s).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(base: &str, r: &str) -> String {
        join(base, r).unwrap()
    }

    #[test]
    fn join_keeps_port_and_resolves_dots() {
        assert_eq!(
            norm("http://127.0.0.1:8080/", "/api/user"),
            "http://127.0.0.1:8080/api/user"
        );
        assert_eq!(
            norm("https://example.com/a/b/c.html", "foo/bar.js"),
            "https://example.com/a/b/foo/bar.js"
        );
        assert_eq!(
            norm("https://example.com/a/b/c.html", "../lib/x.js"),
            "https://example.com/a/lib/x.js"
        );
        assert_eq!(
            norm("https://example.com/a/b/c.html", "./x"),
            "https://example.com/a/b/x"
        );
        assert_eq!(
            norm("https://example.com/", "a/../b"),
            "https://example.com/b"
        );
        assert_eq!(norm("https://example.com", "a"), "https://example.com/a");
    }

    #[test]
    fn join_handles_special_references() {
        // A fragment-only reference keeps the base query (RFC 3986 §5.3).
        assert_eq!(norm("http://h/a/b?x=1#f", "?y=2"), "http://h/a/b?y=2");
        assert_eq!(
            norm("http://h/a/b?x=1#f", "#/login"),
            "http://h/a/b?x=1#/login"
        );
        assert_eq!(norm("http://h/a/b#f", "#/login"), "http://h/a/b#/login");
        assert_eq!(norm("http://h/a/b", "//cdn.io/x.js"), "http://cdn.io/x.js");
        assert_eq!(norm("http://h/", ""), "http://h/");
        // `a%20b` has no trailing slash, so it is a file in `/` (RFC 3986 §5.3).
        assert_eq!(norm("http://h/a%20b", "c d"), "http://h/c%20d");
        assert_eq!(norm("http://h/dir/a%20b", "c d"), "http://h/dir/c%20d");
    }

    #[test]
    fn normalize_adds_slash_and_strips_empty_fragment() {
        assert_eq!(normalize("http://host").as_deref(), Some("http://host/"));
        assert_eq!(normalize("http://host/#").as_deref(), Some("http://host/"));
        assert_eq!(
            normalize("HTTP://HOST:80/X").as_deref(),
            Some("http://host/X")
        );
        assert_eq!(normalize("ftp://host/"), None);
        assert_eq!(normalize("/relative"), None);
    }

    #[test]
    fn fragment_is_not_part_of_a_request() {
        assert_eq!(strip_fragment("http://h/a?x=1#/login"), "http://h/a?x=1");
        assert_eq!(strip_fragment("http://h/a#top"), "http://h/a");
        assert_eq!(strip_fragment("http://h/a"), "http://h/a");
        // `http://h/a?#` is the request `/a`.
        assert_eq!(strip_fragment("http://h/a?#"), "http://h/a");
        assert_eq!(strip_fragment("http://h/a?x=1#"), "http://h/a?x=1");
        for u in ["http://h/#/login", "http://h/#/about", "http://h/"] {
            let key = normalize(u).unwrap();
            assert_eq!(strip_fragment(&key), "http://h/", "{u}");
        }
    }

    #[test]
    fn base_dir_and_authority() {
        let b = Base::from_url("http://h:8080/a/b/c.html").unwrap();
        assert_eq!(b.scheme, "http");
        assert_eq!(b.host, "h:8080");
        assert_eq!(b.dir, "/a/b/");
        assert_eq!(b.dir_url(), "http://h:8080/a/b/");
        let root = Base::from_url("https://h").unwrap();
        assert_eq!(root.dir, "/");
    }

    #[test]
    fn resolver_follows_upstream_branches() {
        let page = Base::from_url("http://h/a/b/index.html").unwrap();
        let r = Resolver::for_page(&page, None);
        assert_eq!(
            r.resolve("https://x.io/y", LinkKind::Url).as_deref(),
            Some("https://x.io/y")
        );
        assert_eq!(
            r.resolve("//x.io/y.js", LinkKind::Js).as_deref(),
            Some("http://x.io/y.js")
        );
        assert_eq!(
            r.resolve("/root.js", LinkKind::Js).as_deref(),
            Some("http://h/root.js")
        );
        assert_eq!(
            r.resolve("api/user", LinkKind::Url).as_deref(),
            Some("http://h/a/b/api/user")
        );
        assert_eq!(
            r.resolve("  spaced.js  ", LinkKind::Js).as_deref(),
            Some("http://h/a/b/spaced.js")
        );
        assert_eq!(r.resolve("", LinkKind::Url), None);
    }

    #[test]
    fn resolver_uses_page_dir_for_endpoints_in_scripts() {
        let page = Base::from_url("http://www.h/a/index.html").unwrap();
        let script = Base::from_url("http://cdn.h/static/js/app.js").unwrap();
        let r = Resolver::new(&page, &script, None);
        assert_eq!(
            r.resolve("./util.js", LinkKind::Js).as_deref(),
            Some("http://cdn.h/static/js/util.js")
        );
        assert_eq!(
            r.resolve("api/user", LinkKind::Url).as_deref(),
            Some("http://www.h/a/api/user")
        );
        assert_eq!(
            r.resolve("/api/user", LinkKind::Url).as_deref(),
            Some("http://cdn.h/api/user")
        );
    }

    #[test]
    fn resolver_honours_cli_base() {
        let page = Base::from_url("http://h/a/index.html").unwrap();
        let r = Resolver::for_page(&page, Some("http://h/prefix"));
        assert_eq!(
            r.resolve("/x.js", LinkKind::Js).as_deref(),
            Some("http://h/prefix/x.js")
        );
        assert_eq!(
            r.resolve("y", LinkKind::Url).as_deref(),
            Some("http://h/prefix/y")
        );
        let r2 = Resolver::for_page(&page, Some("http://h/prefix/"));
        assert_eq!(
            r2.resolve("y", LinkKind::Url).as_deref(),
            Some("http://h/prefix/y")
        );
    }

    #[test]
    fn display_decodes_only_non_ascii() {
        assert_eq!(display_url("http://h/%E4%B8%AD.html"), "http://h/中.html");
        assert_eq!(display_url("http://h/a%2Fb?x=%3F"), "http://h/a%2Fb?x=%3F");
        assert_eq!(display_url("http://h/plain"), "http://h/plain");
        // GBK bytes are not UTF-8: keep them encoded
        assert_eq!(display_url("http://h/%D6%D0"), "http://h/%D6%D0");
    }

    #[test]
    fn percent_decode_keeps_plus() {
        assert_eq!(percent_decode("a%2Fb%3Fc%3Dd"), "a/b?c=d");
        assert_eq!(percent_decode("a+b%20c"), "a+b c");
        assert_eq!(percent_decode("%D6%D0"), "%D6%D0");
        assert_eq!(percent_decode("100%"), "100%");
    }

    #[test]
    fn scheme_detection() {
        assert!(is_non_fetchable("javascript:void(0)"));
        assert!(is_non_fetchable("mailto:a@b.c"));
        assert!(is_non_fetchable("#top"));
        assert!(is_non_fetchable("data:text/html,x"));
        assert!(!is_non_fetchable("/a:b"));
        assert!(!is_non_fetchable("a/b:c"));
        assert!(!is_non_fetchable("http://x"));
        assert!(!is_non_fetchable("api/x"));
    }

    #[test]
    fn registrable_host_follows_the_public_suffix_list() {
        assert_eq!(
            registrable_host("http://www.a.b.example.com:8080/x").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_host("http://www.example.com.cn/").as_deref(),
            Some("example.com.cn")
        );
        // The private part of the list: every tenant gets a domain of their own.
        assert_eq!(
            registrable_host("http://foo.bar.github.io/").as_deref(),
            Some("bar.github.io")
        );
        assert_eq!(
            registrable_host("http://foo.github.com/").as_deref(),
            Some("github.com")
        );
        // Unknown TLD, trailing dot, uppercase.
        assert_eq!(
            registrable_host("http://a.b.Example.Invalid./").as_deref(),
            Some("example.invalid")
        );
        assert_eq!(
            registrable_host("http://www.example.xn--fiqs8s/").as_deref(),
            Some("example.xn--fiqs8s")
        );
        assert_eq!(
            registrable_host("http://xn--fiqs8s.example.cn/").as_deref(),
            Some("example.cn")
        );
    }

    #[test]
    fn registrable_host_keeps_addresses_and_single_labels() {
        assert_eq!(
            registrable_host("http://example.com.cn/").as_deref(),
            Some("example.com.cn")
        );
        assert_eq!(registrable_domain("com.cn"), "com.cn");
        assert_eq!(
            registrable_host("http://127.0.0.1:8080/").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            registrable_host("http://[::1]:8080/").as_deref(),
            Some("[::1]")
        );
        assert_eq!(
            registrable_host("http://localhost:8080/").as_deref(),
            Some("localhost")
        );
        assert_eq!(registrable_domain("999.1.1.1"), "999.1.1.1");
        assert_eq!(registrable_host("http://999.1.1.1/"), None); // rejected by the parser
        assert_eq!(host_only("example.com"), "example.com");
        assert_eq!(host_only("example.com:8080"), "example.com");
        assert_eq!(host_only("[::1]"), "[::1]");
        assert_eq!(host_only("[::1]:8080"), "[::1]");
        assert_eq!(host_only("[::1"), "[::1");
        assert!(belongs_to_host("http://api.example.com/x", "example.com"));
        assert!(belongs_to_host(
            "http://api.example.com.cn/x",
            "example.com.cn"
        ));
        assert!(!belongs_to_host("http://example.com.cn/x", "other.com.cn"));
        assert!(!belongs_to_host(
            "http://example.com.evil.io/x",
            "example.com"
        ));
        assert!(!belongs_to_host(
            "http://other.github.io/x",
            "foo.github.io"
        ));
    }

    #[test]
    fn host_with_port_keeps_non_default_port() {
        assert_eq!(host_with_port("http://h:8080/x").as_deref(), Some("h:8080"));
        assert_eq!(host_with_port("http://h/x").as_deref(), Some("h"));
        assert_eq!(host_of("http://h:8080/x").as_deref(), Some("h"));
    }

    #[test]
    fn js_and_risk_checks() {
        assert!(is_js_reference("/a/app.js"));
        assert!(is_js_reference("/a/app.js?v=1"));
        assert!(is_js_reference("/a/app.js#v1"));
        assert!(!is_js_reference("/a/app.json"));
        let risks = vec!["delete".to_string(), "Update".to_string()];
        assert!(is_risk_url("http://h/api/DELETE_USER", &risks));
        assert!(is_risk_url("http://h/update", &risks));
        assert!(!is_risk_url("http://h/users", &risks));
    }

    #[test]
    fn bare_host_detection() {
        assert!(looks_like_bare_host("www.example.com/path"));
        assert!(looks_like_bare_host("api.example.com:8080"));
        assert!(looks_like_bare_host("a.b.example.com/x?y"));
        assert!(!looks_like_bare_host("example.com"));
        assert!(!looks_like_bare_host("style.min.css"));
        assert!(!looks_like_bare_host("images/logo.png"));
        assert!(!looks_like_bare_host("api/user"));
        assert!(!looks_like_bare_host("www.example.com:abc"));
        assert!(!looks_like_bare_host("www.example.com_evil"));
    }

    #[test]
    fn endpoint_key_normalizes_query() {
        assert_eq!(
            endpoint_key("http://h/api?b=2&a=1&utm_source=x").as_deref(),
            Some("http://h/api?a=1&b=2")
        );
        assert_eq!(
            endpoint_key("http://h/api?x=&y").as_deref(),
            Some("http://h/api?x&y")
        );
        assert_eq!(
            endpoint_key("http://h/api?a=2&a=1").as_deref(),
            Some("http://h/api?a=1&a=2")
        );
        // Trackers go, whatever their case and value; other parameters stay.
        assert_eq!(
            endpoint_key("http://h/x?FBCLID=abc&ref=1").as_deref(),
            Some("http://h/x?ref=1")
        );
        assert_eq!(endpoint_key("http://h/x?").as_deref(), Some("http://h/x"));
        assert_eq!(
            endpoint_key("http://h:8080/x").as_deref(),
            Some("http://h:8080/x")
        );
        // What stays apart: the value, the case of a name, the scheme, the
        // slash, a hash route.
        assert_ne!(
            endpoint_key("http://h/api?a=1").as_deref(),
            endpoint_key("http://h/api?a=2").as_deref()
        );
        assert_ne!(
            endpoint_key("http://h/x?A=1").as_deref(),
            endpoint_key("http://h/x?a=1").as_deref()
        );
        assert_ne!(
            endpoint_key("http://h/x").as_deref(),
            endpoint_key("https://h/x").as_deref()
        );
        assert_ne!(
            endpoint_key("http://h/x").as_deref(),
            endpoint_key("http://h/x/").as_deref()
        );
        assert_eq!(
            endpoint_key("http://h/#/login").as_deref(),
            Some("http://h/#/login")
        );
        assert_ne!(
            endpoint_key("http://h/#/login").as_deref(),
            endpoint_key("http://h/#/users").as_deref()
        );
        // An anchor is a place in the page, not an endpoint of its own.
        assert_eq!(endpoint_key("http://h/#").as_deref(), Some("http://h/"));
        assert_eq!(
            endpoint_key("http://h/page#top").as_deref(),
            Some("http://h/page")
        );
        assert_eq!(
            endpoint_key("http://h/#!/login").as_deref(),
            Some("http://h/#!/login")
        );
        assert!(endpoint_key("mailto:a@b.io").is_none());
    }

    #[test]
    fn title_extraction() {
        assert_eq!(
            html_title("<html><title> Hello &amp; 世界 </title></html>").as_deref(),
            Some("Hello & 世界")
        );
        assert_eq!(
            html_title("<title>\n  Multi\nline </title>").as_deref(),
            Some("Multi line")
        );
        assert_eq!(html_title("<TITLE X=1>t</TITLE>").as_deref(), Some("t"));
        assert_eq!(html_title("<title></title>"), None);
        assert_eq!(html_title("no title"), None);
    }
}
