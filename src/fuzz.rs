//! Fuzzing with the words found on a target, following upstream `urlFuzz.go`
//! and `jsFuzz.go`. Both run with `-s` only, and on the links of the main
//! target (the entry URL's host, plus `-d` when given).
//!
//! - `jsFuzzPath` (always with `-s`): every directory that holds a script, and
//!   the site root, are probed for the usual companion scripts (`config.js`,
//!   `map.js` ...). The candidates join the script list before verification,
//!   so they get a status like every other link.
//! - `-z 1` *decreasing*: for every link answering 404, the same file name is
//!   probed in every upper directory (`/a/b/x.js` -> `/a/x.js`) and with every
//!   leading directory dropped (`/a/b/x.js` -> `/b/x.js`, `/x.js`): a file
//!   deployed from another base path is often served one level up.
//! - `-z 2` / `-z 3` *combination*: the directory names seen on the site are
//!   combined into two- / three-level paths and probed with the file names
//!   that were missing (plus `upload`).
//!
//! Answers whose body size is shared by more than half of the results are
//! dropped: that is the site's catch-all page, answering every path (upstream
//! `Del404`).

use tokio::sync::watch;
use url::Url;

use crate::model::{Link, LinkKind, LinkOrigin, TargetResult};
use crate::net::{self, Need};
use crate::rules::Rule;
use crate::urlx::{self, Base};
use crate::verify::{request_all, Limits, StatusFilter, VerifyCallback};

/// Upper bound of directory-fuzz requests per target. The combinations grow
/// with the square (or cube) of the directory count, which a large site can
/// push far beyond what a `-t 50` run finishes in reasonable time.
pub const MAX_CANDIDATES: usize = 20_000;

/// More 404 links than this: their names are still probe targets, but their
/// directories no longer become probe paths (upstream: 防止太多跑不完).
const MAX_404_SOURCES: usize = 20;

/// `-z`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FuzzMode {
    #[default]
    Off,
    /// `-z 1`: decreasing directories.
    Decreasing,
    /// `-z 2`: two-level directory combinations.
    Combine,
    /// `-z 3`: three-level directory combinations.
    CombineDeep,
}

impl FuzzMode {
    pub fn parse(z: i64) -> Result<FuzzMode, String> {
        match z {
            0 => Ok(FuzzMode::Off),
            1 => Ok(FuzzMode::Decreasing),
            2 => Ok(FuzzMode::Combine),
            3 => Ok(FuzzMode::CombineDeep),
            _ => Err("-z 必须是 0、1、2 或 3".into()),
        }
    }

    pub fn is_off(&self) -> bool {
        *self == FuzzMode::Off
    }
}

/// Directory-fuzz behaviour, from the CLI flags and the config file.
#[derive(Debug, Clone)]
pub struct FuzzOptions {
    pub mode: FuzzMode,
    /// `-s`: only answers passing the filter are reported.
    pub filter: StatusFilter,
    /// `-m 3`: candidates containing a risk keyword are never requested.
    pub crawl_mode: u8,
    pub risks: Vec<String>,
    /// `-d`: links matching this regex belong to the main target too.
    pub only: Option<String>,
    pub limits: Limits,
}

impl Default for FuzzOptions {
    fn default() -> Self {
        FuzzOptions {
            mode: FuzzMode::Off,
            filter: StatusFilter::All,
            crawl_mode: 3,
            risks: Vec::new(),
            only: None,
            limits: Limits::default(),
        }
    }
}

/// What a directory fuzz did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuzzReport {
    /// Candidates generated (after de-duplication and the mode-3 skip).
    pub candidates: usize,
    /// Requests answered.
    pub answered: usize,
    /// Requests that failed: paths that were not looked at.
    pub failed: usize,
    /// Entries left after removing the catch-all page.
    pub kept: usize,
    /// `candidates` was cut at [`MAX_CANDIDATES`].
    pub truncated: bool,
    /// Stopped before every request was answered.
    pub interrupted: bool,
}

/// Upstream `JsFuzz`: probe every script directory and the site root with the
/// `jsFuzzPath` names. The candidates are appended to the links (origin
/// `Fuzz`, source `Fuzz`) so the `-s` verification gives them a status.
/// Returns how many were added.
pub fn add_script_candidates(result: &mut TargetResult, js_fuzz_path: &[String]) -> usize {
    let mut dirs: Vec<String> = Vec::new();
    for link in result.js_links() {
        // The script's own directory ...
        if let Some(slash) = link.key.rfind('/') {
            push_unique(&mut dirs, link.key[..=slash].to_string());
        }
        // ... and the root of the site it lives on.
        if let Some(root) = Base::from_url(&link.key).map(|b| format!("{}/", b.origin())) {
            push_unique(&mut dirs, root);
        }
    }
    let mut added = 0;
    for dir in &dirs {
        for name in js_fuzz_path {
            let name = name.trim().trim_start_matches('/');
            if name.is_empty() {
                continue;
            }
            let Some(key) = urlx::join(dir, name) else {
                continue;
            };
            if result.contains(&key) {
                continue;
            }
            let mut link = Link::new(
                urlx::display_url(&key).into_owned(),
                key,
                LinkKind::Js,
                "Fuzz",
            );
            link.origin = LinkOrigin::Fuzz;
            result.links.push(link);
            added += 1;
        }
    }
    added
}

/// Runs the `-z` directory fuzz of one target.
#[derive(Clone)]
pub struct Fuzzer {
    client: net::Client,
    opts: FuzzOptions,
    only: Option<Rule>,
    on_progress: Option<VerifyCallback>,
}

impl Fuzzer {
    pub fn new(client: &net::Client, opts: FuzzOptions) -> anyhow::Result<Fuzzer> {
        let only = match opts.only.as_deref().map(str::trim) {
            Some(pattern) if !pattern.is_empty() => {
                Some(Rule::new(pattern).map_err(|e| anyhow::anyhow!("-d 正则错误: {e}"))?)
            }
            _ => None,
        };
        Ok(Fuzzer {
            client: client.clone(),
            opts,
            only,
            on_progress: None,
        })
    }

    pub fn with_progress(mut self, callback: VerifyCallback) -> Self {
        self.on_progress = Some(callback);
        self
    }

    /// Append the hits to `result.fuzz`. Links must carry their status
    /// (run the `-s` verification first).
    pub async fn run(
        self,
        result: &mut TargetResult,
        target: &str,
        stop: &mut watch::Receiver<bool>,
    ) -> FuzzReport {
        let mut report = FuzzReport::default();
        if self.opts.mode.is_off() {
            return report;
        }
        let main = main_links(result, target, self.only.as_ref());
        let (candidates, truncated) = self.candidates(&main, target);
        report.truncated = truncated;
        report.candidates = candidates.len();

        let keys = candidates.iter().map(|c| (c.clone(), Need::Body)).collect();
        let (answers, interrupted) = request_all(
            &self.client,
            self.opts.limits,
            keys,
            &self.on_progress,
            stop,
        )
        .await;
        report.interrupted = interrupted;
        if interrupted {
            result.interrupted = true;
        }
        let fuzz: &mut Vec<Link> = result.fuzz.as_mut();
        for (candidate, answer) in candidates.into_iter().zip(answers) {
            let Some(Ok(fetched)) = answer else {
                report.failed += usize::from(answer.is_some_and(|a| a.is_err()));
                continue;
            };
            report.answered += 1;
            if !self.opts.filter.accepts(fetched.status) {
                continue;
            }
            let title = title_of(&fetched);
            let mut link = Link::new(
                urlx::display_url(&candidate).into_owned(),
                candidate,
                LinkKind::Url,
                "Fuzz",
            );
            link.origin = LinkOrigin::Fuzz;
            let final_url = fetched
                .redirected_from
                .is_some()
                .then_some(fetched.url.as_str());
            link.record_response(fetched.status, final_url, fetched.size, title);
            fuzz.push(link);
        }
        drop_catch_all(result.fuzz.as_mut());
        report.kept = result.fuzz.len();
        report
    }

    /// The requests to make, without the risk routes of mode 3 and at most
    /// [`MAX_CANDIDATES`]; the second element tells whether that cut.
    fn candidates(&self, main: &[(&str, u16)], target: &str) -> (Vec<String>, bool) {
        let mut candidates: Vec<String> = match self.opts.mode {
            FuzzMode::Decreasing => decreasing_candidates(main),
            FuzzMode::Combine | FuzzMode::CombineDeep => {
                combine_candidates(main, target, self.opts.mode == FuzzMode::CombineDeep)
            }
            FuzzMode::Off => unreachable!("checked by the caller"),
        };
        // Mode 3 never requests a risk route.
        if self.opts.crawl_mode == 3 {
            candidates.retain(|c| !urlx::is_risk_url(c, &self.opts.risks));
        }
        let truncated = candidates.len() > MAX_CANDIDATES;
        candidates.truncate(MAX_CANDIDATES);
        (candidates, truncated)
    }
}

/// Links of the main target with their status codes (0 = timeout): those
/// under the entry URL plus those matching `-d`. The entry URL itself counts
/// as an answered link (upstream appends it with status 200).
fn main_links<'a>(
    result: &'a TargetResult,
    target: &'a str,
    only: Option<&Rule>,
) -> Vec<(&'a str, u16)> {
    let mut out = vec![(target, 200)];
    for link in &result.links {
        let is_main = link.key.contains(target) || only.is_some_and(|re| re.is_match(&link.key));
        if is_main {
            out.push((link.key.as_str(), link.code));
        }
    }
    out
}

fn origin_of(url: &str) -> Option<String> {
    Base::from_url(url).map(|b| b.origin())
}

/// `-z 1`: every 404 link gives the same file name in each upper directory
/// and with each leading directory dropped.
pub fn decreasing_candidates(main: &[(&str, u16)]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (key, code) in main {
        if *code != 404 {
            continue;
        }
        let (Some(origin), Some(path)) = (origin_of(key), urlx::path_with_query(key)) else {
            continue;
        };
        for candidate in decreasing(&path) {
            push_unique(&mut out, format!("{origin}{candidate}"));
        }
    }
    out
}

/// Variants of one path (with its query), each starting with `/`, nearest
/// first: the same file with leading directories dropped (`/a/b/c/x.js` ->
/// `/b/c/x.js`, `/c/x.js`, `/x.js`), then in the upper directories (`/a/b/x.js`,
/// `/a/x.js`); a directory gives its parents (`/a/b/c/` -> `/b/c/`, `/c/`,
/// `/a/b/`, `/a/`).
pub fn decreasing(path: &str) -> Vec<String> {
    // The query travels along unchanged; only the path is rearranged.
    let (path, query) = match path.split_once('?') {
        Some((p, q)) => (p, format!("?{q}")),
        None => (path, String::new()),
    };
    let is_dir = path.ends_with('/');
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let join = |parts: &[&str]| -> String {
        let mut s = format!("/{}", parts.join("/"));
        if is_dir {
            s.push('/');
        }
        s.push_str(&query);
        s
    };
    let mut out: Vec<String> = Vec::new();
    for i in 1..segments.len() {
        out.push(join(&segments[i..]));
    }
    // Keep `i` of the leading directories, nearest first. A file gets its name
    // appended again (`/a/b/c/x.js` -> `/a/b/x.js`, `/a/x.js`); for a directory
    // the last segment already is the name (`/a/b/c/` -> `/a/b/`, `/a/`).
    // Keeping all of them would be the original path.
    let last_file = if is_dir { None } else { segments.last() };
    for i in (1..segments.len().saturating_sub(usize::from(!is_dir))).rev() {
        match last_file {
            None => out.push(join(&segments[..i])),
            Some(name) => {
                let mut parts = segments[..i].to_vec();
                parts.push(name);
                out.push(join(&parts));
            }
        }
    }
    out
}

/// `-z 2` / `-z 3`: the directory names seen on the site, combined, each
/// probed with the names that were missing.
pub fn combine_candidates(main: &[(&str, u16)], target: &str, deep: bool) -> Vec<String> {
    let missing: Vec<&str> = main
        .iter()
        .filter(|(_, code)| *code == 404)
        .map(|(key, _)| *key)
        .collect();
    // With many 404s their directories are noise (a scanner's own requests,
    // a dead path prefix); only their names stay interesting.
    let sources: Vec<&str> = main
        .iter()
        .filter(|(_, code)| *code != 0 && (missing.len() <= MAX_404_SOURCES || *code != 404))
        .map(|(key, _)| *key)
        .collect();
    let (catalogues, _) = catalogues_and_targets(&sources);
    let (_, targets) = catalogues_and_targets(&missing);
    let Some(origin) = origin_of(target) else {
        return Vec::new();
    };
    let dirs = combine(&catalogues, deep);
    let mut out: Vec<String> = Vec::new();
    for target in targets {
        for dir in &dirs {
            out.push(format!("{origin}{dir}{target}"));
        }
    }
    out
}

/// Directory names of the paths (segments followed by `/`, without `..`) and
/// the file names of the paths that do not end with `/`; `upload` is always
/// a target (upstream `PathExtract`).
pub fn catalogues_and_targets(urls: &[&str]) -> (Vec<String>, Vec<String>) {
    let mut catalogues: Vec<String> = Vec::new();
    let mut targets: Vec<String> = Vec::new();
    for url in urls {
        let Ok(parsed) = Url::parse(url) else {
            continue;
        };
        let path = parsed.path();
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        // Every segment followed by a slash is a directory name.
        let dirs = if path.ends_with('/') {
            segments.len()
        } else {
            segments.len().saturating_sub(1)
        };
        for segment in &segments[..dirs] {
            if !segment.contains("..") {
                push_unique(&mut catalogues, (*segment).to_string());
            }
        }
        if !path.ends_with('/') {
            if let Some(file) = segments.last() {
                push_unique(&mut targets, (*file).to_string());
            }
        }
    }
    push_unique(&mut targets, "upload".to_string());
    (catalogues, targets)
}

/// Probe directories, each ending with `/`: the single names, all ordered
/// pairs of distinct names, with `deep` also the triples, and the root.
pub fn combine(catalogues: &[String], deep: bool) -> Vec<String> {
    let names: Vec<&str> = catalogues.iter().map(String::as_str).collect();
    let mut dirs: Vec<Vec<&str>> = Vec::new();
    for name in &names {
        dirs.push(vec![name]);
    }
    let mut pairs: Vec<Vec<&str>> = Vec::new();
    for first in &names {
        for second in &names {
            if first != second {
                pairs.push(vec![second, first]);
            }
        }
    }
    dirs.extend(pairs.iter().cloned());
    if deep {
        for pair in &pairs {
            for name in &names {
                if !pair.contains(name) {
                    let mut triple = pair.clone();
                    triple.push(name);
                    dirs.push(triple);
                }
            }
        }
    }
    let mut out: Vec<String> = dirs
        .iter()
        .map(|parts| format!("/{}/", parts.join("/")))
        .collect();
    out.push("/".to_string());
    out
}

/// Upstream `Del404`: a body size shared by more than half of the hits (and
/// at least three of them) is the catch-all page every path answers with.
pub fn drop_catch_all(links: &mut Vec<Link>) {
    if links.len() < 3 {
        return;
    }
    let mut sizes: Vec<(&str, usize)> = Vec::new();
    for link in links.iter() {
        match sizes
            .iter_mut()
            .find(|(size, _)| *size == link.size.as_str())
        {
            Some((_, count)) => *count += 1,
            None => sizes.push((link.size.as_str(), 1)),
        }
    }
    let Some((catch_all, _)) = sizes.iter().find(|(_, count)| *count > links.len() / 2) else {
        return;
    };
    let catch_all = (*catch_all).to_string();
    links.retain(|link| link.size != catch_all);
}

fn push_unique(out: &mut Vec<String>, value: String) {
    if !out.contains(&value) {
        out.push(value);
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

    #[test]
    fn decreasing_variants() {
        // Leading directories dropped, then the upper directories, nearest first.
        assert_eq!(
            decreasing("/a/b/c/d.js"),
            ["/b/c/d.js", "/c/d.js", "/d.js", "/a/b/d.js", "/a/d.js"]
        );
        assert_eq!(
            decreasing("/a/b/missing.js"),
            ["/b/missing.js", "/missing.js", "/a/missing.js"]
        );
        // A directory gives its parents and keeps its slash.
        assert_eq!(decreasing("/a/b/c/"), ["/b/c/", "/c/", "/a/b/", "/a/"]);
        assert_eq!(decreasing("/a/b/"), ["/b/", "/a/"]);
        // Nothing to drop.
        for p in ["/", "/a/", "/x.js"] {
            assert!(decreasing(p).is_empty(), "{p}");
        }
        // The query travels along unchanged.
        assert_eq!(
            decreasing("/a/b/c.js?v=1"),
            ["/b/c.js?v=1", "/c.js?v=1", "/a/c.js?v=1"]
        );
        assert_eq!(decreasing("/a/b/?x=1"), ["/b/?x=1", "/a/?x=1"]);
    }

    #[test]
    fn catalogues_and_combinations() {
        let urls = [
            "http://h/a/x.js",
            "http://h/b/y/",
            "http://h/a/b/z.png",
            "http://h/c/../skip/",
            "http://h/..%2Fnope/",
        ];
        let (catalogues, targets) = catalogues_and_targets(&urls);
        // `/b/y/`: `y` is a directory too. `/c/../skip/` is the directory
        // `/skip/` (the URL parser resolves `..`; upstream keeps `c` as well).
        assert_eq!(catalogues, ["a", "b", "y", "skip"]);
        assert_eq!(targets, ["x.js", "z.png", "upload"]);

        assert_eq!(combine(&["a".to_string()], false), ["/a/", "/"]);
        assert_eq!(
            combine(&["a".to_string(), "b".to_string()], false),
            ["/a/", "/b/", "/b/a/", "/a/b/", "/"]
        );
        let three = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        assert_eq!(combine(&three, false).len(), 3 + 6 + 1);
        assert_eq!(combine(&three, true).len(), 3 + 6 + 6 + 1);
        assert!(combine(&three, true).contains(&"/b/a/c/".to_string()));
    }

    #[test]
    fn candidates_follow_the_mode() {
        let main = [
            ("http://h/a/b/missing.js", 404),
            ("http://h/static/app.js", 200),
            ("http://h/api/prefix/x.js", 404),
            ("http://h/gone/", 404),
            ("http://h/slow", 0),
        ];
        let dec = decreasing_candidates(&main);
        for expected in [
            "http://h/a/missing.js",
            "http://h/missing.js",
            "http://h/b/missing.js",
            "http://h/api/x.js",
        ] {
            assert!(
                dec.contains(&expected.to_string()),
                "missing {expected}: {dec:?}"
            );
        }
        assert!(
            !dec.iter().any(|c| c.ends_with("/a/b/missing.js")),
            "the original is not a candidate"
        );
        assert!(
            !dec.contains(&"http://h/gone/".to_string()),
            "a single directory has no variant: {dec:?}"
        );

        let combo = combine_candidates(&main, "http://h/", false);
        // Six directory names (a, b, static, api, prefix, gone): single, pairs, root;
        // probed with the missing names and `upload`.
        assert!(
            combo.contains(&"http://h/static/missing.js".to_string()),
            "{combo:#?}"
        );
        assert!(
            combo.contains(&"http://h/api/a/upload".to_string()),
            "{combo:#?}"
        );
        assert!(combo.contains(&"http://h/upload".to_string()), "{combo:#?}");
        assert_eq!(combo.len(), (6 + 30 + 1) * 3, "{combo:#?}");
    }

    #[test]
    fn candidate_cap() {
        // 50 directory names plus `a` and `b`: 52 + 52 * 51 + 1 paths, times
        // the three targets `missing.js`, `gone.js`, `upload`.
        let names: Vec<String> = (0..50).map(|i| format!("http://h/d{i}/x.js")).collect();
        let mut main: Vec<(&str, u16)> = names.iter().map(|k| (k.as_str(), 200)).collect();
        main.insert(0, ("http://h/", 200));
        main.push(("http://h/a/b/missing.js", 404));
        main.push(("http://h/gone.js", 404));
        let (candidates, truncated) = Fuzzer::new(&client(), opts(FuzzMode::Combine, "all"))
            .unwrap()
            .candidates(&main, "http://h/");
        assert!(!truncated);
        assert_eq!(candidates.len(), (52 + 52 * 51 + 1) * 3);
        // The triples of `-z 3` do not fit.
        let (candidates, truncated) = Fuzzer::new(&client(), opts(FuzzMode::CombineDeep, "all"))
            .unwrap()
            .candidates(&main, "http://h/");
        assert!(truncated);
        assert_eq!(candidates.len(), MAX_CANDIDATES);
    }

    #[test]
    fn many_404s_only_contribute_their_names() {
        // More than `MAX_404_SOURCES` links answering 404: their names stay
        // probe targets, their directories are not probed (upstream: 防止太多跑不完).
        let missing: Vec<String> = (0..=20)
            .map(|i| format!("http://h/n{i}/missing{i}.js"))
            .collect();
        let mut main: Vec<(&str, u16)> = missing.iter().map(|k| (k.as_str(), 404)).collect();
        main.extend([("http://h/static/app.js", 200), ("http://h/slow", 0)]);
        let combo = combine_candidates(&main, "http://h/", false);
        // Directory names: `static` only; targets: 21 names + `upload`.
        assert_eq!(combo.len(), (1 + 1) * 22, "{combo:#?}");
        assert!(combo.iter().all(|c| c.starts_with("http://h/static/") || !c["http://h/".len()..].contains('/')), "{combo:#?}");

        // Up to the limit, the 404 directories take part.
        let mut few: Vec<(&str, u16)> = missing[..20].iter().map(|k| (k.as_str(), 404)).collect();
        few.push(("http://h/static/app.js", 200));
        let combo = combine_candidates(&few, "http://h/", false);
        assert!(
            combo
                .iter()
                .any(|c| c.starts_with("http://h/static/n0/missing0.js")),
            "{combo:#?}"
        );
    }

    #[test]
    fn main_target_scope_and_risks() {
        let mut result = TargetResult::new("http://h/", "h");
        let mut other = Link::new(
            "http://other.io/a/missing.js".to_string(),
            "http://other.io/a/missing.js".to_string(),
            LinkKind::Url,
            "s",
        );
        other.record_response(404, None, 0, None);
        result.links.push(other);
        let main = main_links(&result, "http://h/", None);
        assert_eq!(main, [("http://h/", 200)]);
        let rule = Rule::new("other\\.io").unwrap();
        assert_eq!(main_links(&result, "http://h/", Some(&rule)).len(), 2);
    }

    #[test]
    fn script_candidates_are_added_once() {
        let mut result = TargetResult::new("http://h/", "h");
        for (key, kind) in [
            ("http://h/static/js/app.js", LinkKind::Js),
            ("http://h/other/lib.js", LinkKind::Js),
            ("http://h/map.js", LinkKind::Js),
            ("http://h/page", LinkKind::Url),
        ] {
            result
                .links
                .push(Link::new(key.to_string(), key.to_string(), kind, "s"));
        }
        let names = vec![
            "config.js".to_string(),
            "/map.js".to_string(),
            "  ".to_string(),
        ];
        assert_eq!(add_script_candidates(&mut result, &names), 5);
        let fuzzed: Vec<&str> = result
            .links
            .iter()
            .filter(|l| l.origin == LinkOrigin::Fuzz)
            .map(|l| l.key.as_str())
            .collect();
        assert_eq!(
            fuzzed,
            [
                "http://h/static/js/config.js",
                "http://h/static/js/map.js",
                "http://h/config.js",
                "http://h/other/config.js",
                "http://h/other/map.js"
            ]
        );
        assert!(result
            .links
            .iter()
            .filter(|l| l.origin == LinkOrigin::Fuzz)
            .all(|l| { l.kind == LinkKind::Js && l.source == "Fuzz" && !l.verified }));
        // Nothing is added twice.
        assert_eq!(add_script_candidates(&mut result, &names), 0);
    }

    fn verified(key: &str, code: u16) -> Link {
        let mut link = Link::new(key.to_string(), key.to_string(), LinkKind::Url, "s");
        link.record_response(code, None, 0, None);
        link
    }

    fn client() -> net::Client {
        net::Client::new(net::ClientOptions::default()).unwrap()
    }

    async fn mount(server: &MockServer, path: &str, status: u16, body: &'static str) {
        Mock::given(wiremock::matchers::path(path))
            .respond_with(ResponseTemplate::new(status).set_body_bytes(body))
            .mount(server)
            .await;
    }

    fn opts(mode: FuzzMode, filter: &str) -> FuzzOptions {
        FuzzOptions {
            mode,
            filter: StatusFilter::parse(filter).unwrap(),
            ..FuzzOptions::default()
        }
    }

    #[tokio::test]
    async fn decreasing_fuzz_reports_moved_files() {
        let server = MockServer::start().await;
        let origin = server.uri();
        mount(
            &server,
            "/missing.js",
            200,
            "<html><head><title>Moved</title></head></html>",
        )
        .await;
        // Two 404s with different body sizes (a third size shared by the two
        // would count as the catch-all page, see below).
        mount(&server, "/a/missing.js", 404, "one-404").await;
        mount(&server, "/b/missing.js", 404, "two-404!!").await;
        // Everything else is a 404.
        Mock::given(wiremock::matchers::path_regex(".+".to_string()))
            .respond_with(ResponseTemplate::new(404).set_body_bytes("nope"))
            .mount(&server)
            .await;
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        result
            .links
            .push(verified(&format!("{origin}/a/b/missing.js"), 404));
        let (_tx, mut stop) = watch::channel(false);

        // `/a/b/missing.js` -> `/b/missing.js`, `/missing.js`, `/a/missing.js`.
        let report = Fuzzer::new(&client(), opts(FuzzMode::Decreasing, "200"))
            .unwrap()
            .run(&mut result, &format!("{origin}/"), &mut stop)
            .await;
        assert_eq!((report.candidates, report.answered, report.kept), (3, 3, 1));
        assert!(!report.truncated && !report.interrupted);
        assert_eq!(result.fuzz.len(), 1);
        let hit = &result.fuzz[0];
        assert_eq!(
            (hit.url.as_str(), hit.status.as_str(), hit.title.as_str()),
            (format!("{origin}/missing.js").as_str(), "200", "Moved")
        );
        assert_eq!(
            (hit.origin, hit.source.as_str(), hit.kind),
            (LinkOrigin::Fuzz, "Fuzz", LinkKind::Url)
        );

        // `-s all` keeps the 404 answers too: three different sizes are no catch-all page.
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        result
            .links
            .push(verified(&format!("{origin}/a/b/missing.js"), 404));
        let report = Fuzzer::new(&client(), opts(FuzzMode::Decreasing, "all"))
            .unwrap()
            .run(&mut result, &format!("{origin}/"), &mut stop)
            .await;
        assert_eq!((report.answered, report.kept), (3, 3));
        let mut statuses: Vec<&str> = result.fuzz.iter().map(|l| l.status.as_str()).collect();
        statuses.sort_unstable();
        assert_eq!(statuses, ["200", "404", "404"]);
    }

    #[tokio::test]
    async fn catch_all_answers_are_dropped() {
        let server = MockServer::start().await;
        let origin = server.uri();
        // A catch-all page answers every path with the same body.
        Mock::given(wiremock::matchers::path_regex(".+".to_string()))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes("<html><title>SPA</title></html>"),
            )
            .mount(&server)
            .await;
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        for path in ["/a/one.js", "/b/two.js", "/c/three.js"] {
            result.links.push(verified(&format!("{origin}{path}"), 404));
        }
        let (_tx, mut stop) = watch::channel(false);
        let report = Fuzzer::new(&client(), opts(FuzzMode::Decreasing, "200"))
            .unwrap()
            .run(&mut result, &format!("{origin}/"), &mut stop)
            .await;
        assert!(report.answered >= 3, "{report:?}");
        assert!(result.fuzz.is_empty(), "{:?}", result.fuzz);
        assert_eq!(report.kept, 0);
    }

    /// A candidate whose request failed was not looked at: it is counted,
    /// for the status line to say so.
    #[tokio::test]
    async fn failed_requests_are_counted() {
        let server = MockServer::start().await;
        let origin = server.uri();
        // Everything takes longer than the client will wait.
        Mock::given(wiremock::matchers::path_regex(".+".to_string()))
            .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(5)))
            .mount(&server)
            .await;
        let client = net::Client::new(net::ClientOptions {
            timeout: std::time::Duration::from_millis(200),
            ..net::ClientOptions::default()
        })
        .unwrap();
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        result
            .links
            .push(verified(&format!("{origin}/a/b/missing.js"), 404));
        let (_tx, mut stop) = watch::channel(false);
        let report = Fuzzer::new(&client, opts(FuzzMode::Decreasing, "200"))
            .unwrap()
            .run(&mut result, &format!("{origin}/"), &mut stop)
            .await;
        assert_eq!(
            (report.candidates, report.answered, report.failed),
            (3, 0, 3)
        );
        assert_eq!(report.kept, 0);
        assert!(result.fuzz.is_empty() && !report.interrupted);
    }

    #[tokio::test]
    async fn mode_three_never_requests_risks() {
        let server = MockServer::start().await;
        let origin = server.uri();
        mount(&server, "/a/delete.js", 200, "x").await;
        Mock::given(wiremock::matchers::path_regex(".+".to_string()))
            .respond_with(ResponseTemplate::new(404).set_body_bytes("nope"))
            .mount(&server)
            .await;
        let mut result = TargetResult::new(format!("{origin}/"), "h");
        result
            .links
            .push(verified(&format!("{origin}/a/b/delete.js"), 404));
        let (_tx, mut stop) = watch::channel(false);

        // Every variant of `/a/b/delete.js` keeps the keyword in its name.
        let options = FuzzOptions {
            risks: vec!["delete".into()],
            ..opts(FuzzMode::Decreasing, "all")
        };
        let report = Fuzzer::new(&client(), options)
            .unwrap()
            .run(&mut result, &format!("{origin}/"), &mut stop)
            .await;
        assert_eq!((report.candidates, report.kept), (0, 0));
        assert!(server.received_requests().await.unwrap().is_empty());

        // Mode 2 asks for all three variants.
        let options = FuzzOptions {
            crawl_mode: 2,
            ..opts(FuzzMode::Decreasing, "all")
        };
        let report = Fuzzer::new(&client(), options)
            .unwrap()
            .run(&mut result, &format!("{origin}/"), &mut stop)
            .await;
        assert_eq!(report.answered, 3);
        // The two identical 404 bodies make up the catch-all size (2 of 3)
        // and are dropped; the real hit stays.
        assert_eq!(result.fuzz.len(), 1, "{:?}", result.fuzz);
        assert_eq!(
            (result.fuzz[0].url.as_str(), result.fuzz[0].status.as_str()),
            (format!("{origin}/a/delete.js").as_str(), "200")
        );
    }

    #[test]
    fn catch_all_detection() {
        let mut links = vec![
            verified("http://h/a", 200),
            verified("http://h/b", 200),
            verified("http://h/c", 200),
        ];
        links[0].size = "10".into();
        links[1].size = "10".into();
        links[2].size = "99".into();
        drop_catch_all(&mut links);
        assert_eq!(links.len(), 1, "the majority size is the catch-all page");
        // A single hit or a pair is never treated as a catch-all page.
        let mut few = vec![verified("http://h/a", 200), verified("http://h/b", 200)];
        drop_catch_all(&mut few);
        assert_eq!(few.len(), 2);
    }

    #[test]
    fn fuzz_mode_parsing() {
        assert_eq!(FuzzMode::parse(0).unwrap(), FuzzMode::Off);
        assert_eq!(FuzzMode::parse(3).unwrap(), FuzzMode::CombineDeep);
        assert!(FuzzMode::parse(4).is_err());
        assert!(FuzzMode::parse(-1).is_err());
        assert!(FuzzMode::default().is_off());
    }
}
