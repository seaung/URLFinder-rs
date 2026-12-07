//! Compiled regex rules plus the upstream-compatible extraction and filter passes.
//!
//! A [`Rule`] is compiled with the `regex` crate first. Syntax that crate does not
//! support (look-around, backreferences - common in third-party rule packs) is
//! retried with `fancy-regex`, so any Go / Python rule works unchanged.

use std::borrow::Cow;
use std::collections::HashSet;

use crate::model::{InfoHit, LinkKind};
use crate::urlx;

/// A single regular expression, backed by `regex` or `fancy-regex`.
#[derive(Debug, Clone)]
pub struct Rule {
    /// The pattern exactly as written by the user (for messages and tests).
    pattern: String,
    inner: Engine,
}

#[derive(Debug, Clone)]
enum Engine {
    Std(regex::Regex),
    Fancy(fancy_regex::Regex),
}

/// Go (RE2) and Python read `\<` and `\>` as the literals `<` and `>`; the
/// `regex` crate reads them as start / end-of-word assertions. Rule packs are
/// written for the Go meaning (upstream's default `urlFiler` contains `\<|\>`,
/// which would otherwise reject every URL), so they are rewritten here.
fn translate_re2_escapes(pattern: &str) -> Cow<'_, str> {
    if !pattern.contains("\\<") && !pattern.contains("\\>") {
        return Cow::Borrowed(pattern);
    }
    let mut out = String::with_capacity(pattern.len());
    let mut changed = false;
    let mut i = 0;
    while i < pattern.len() {
        let tail = &pattern[i..];
        let mut chars = tail.chars();
        if chars.next() == Some('\\') {
            match chars.next() {
                // `\\` is an escaped backslash; it does not escape what follows.
                Some('\\') => {
                    out.push_str("\\\\");
                    i += 2;
                    continue;
                }
                Some('<') => {
                    out.push('<');
                    changed = true;
                    i += 2;
                    continue;
                }
                Some('>') => {
                    out.push('>');
                    changed = true;
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        let ch = tail.chars().next().unwrap_or('\\');
        out.push(ch);
        i += ch.len_utf8();
    }
    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(pattern)
    }
}

impl Rule {
    /// Compile a rule written in Go (RE2) / Python syntax.
    pub fn new(pattern: &str) -> Result<Rule, String> {
        let translated = translate_re2_escapes(pattern);
        let source = translated.as_ref();
        let inner = match regex::Regex::new(source) {
            Ok(re) => Engine::Std(re),
            Err(std_err) => match fancy_regex::Regex::new(source) {
                Ok(re) => Engine::Fancy(re),
                Err(fancy_err) => return Err(format!("{std_err} (fancy-regex: {fancy_err})")),
            },
        };
        Ok(Rule {
            // The user's pattern is kept verbatim; only the engine sees the translation.
            pattern: pattern.to_string(),
            inner,
        })
    }

    /// True when the rule needed the backtracking engine.
    pub fn is_fancy(&self) -> bool {
        matches!(self.inner, Engine::Fancy(_))
    }

    /// The pattern as written by the user.
    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    /// Number of capture groups (excluding group 0).
    pub fn capture_count(&self) -> usize {
        match &self.inner {
            Engine::Std(re) => re.captures_len() - 1,
            Engine::Fancy(re) => re.captures_len() - 1,
        }
    }

    pub fn is_match(&self, text: &str) -> bool {
        match &self.inner {
            Engine::Std(re) => re.is_match(text),
            Engine::Fancy(re) => re.is_match(text).unwrap_or(false),
        }
    }

    /// `-d` (upstream `RemoveRepeatElement`): whether a link with this key is
    /// on a host the rule names. The rule is matched against the link's
    /// `host[:port]`, against `://host[:port]` (the form upstream uses, so
    /// patterns written for it keep working) and against the key itself.
    pub fn matches_host(&self, key: &str) -> bool {
        urlx::host_with_port(key).is_some_and(|host| {
            self.is_match(&host) || self.is_match(&format!("://{host}")) || self.is_match(key)
        })
    }

    /// All non-overlapping matches, in order.
    pub fn find_all<'r, 't>(&'r self, text: &'t str) -> Vec<Match<'t>> {
        let to_match = |c: regex::Captures<'t>| Match {
            full: c.get(0).map(|m| m.as_str()).unwrap_or(""),
            groups: (0..c.len()).map(|i| c.get(i).map(|m| m.as_str())).collect(),
        };
        match &self.inner {
            Engine::Std(re) => re.captures_iter(text).map(to_match).collect(),
            Engine::Fancy(re) => re
                .captures_iter(text)
                .filter_map(|r| r.ok())
                .map(|c| Match {
                    full: c.get(0).map(|m| m.as_str()).unwrap_or(""),
                    groups: (0..c.len()).map(|i| c.get(i).map(|m| m.as_str())).collect(),
                })
                .collect(),
        }
    }
}

/// One match: the whole match and every capture group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match<'t> {
    pub full: &'t str,
    /// `groups[0]` is the whole match, `groups[i]` is group `i`.
    pub groups: Vec<Option<&'t str>>,
}

impl<'t> Match<'t> {
    /// Upstream reads group 1. We take the **first non-empty** group so
    /// alternations that capture in different groups (`href=..|action=..`) do not
    /// lose the second branch (an upstream bug).
    pub fn captured(&self) -> Option<&'t str> {
        self.groups
            .iter()
            .skip(1)
            .flatten()
            .copied()
            .find(|g| !g.is_empty())
    }
}

/// The compiled rule groups of a config.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub js_find: Vec<Rule>,
    pub url_find: Vec<Rule>,
    pub js_filer: Vec<Rule>,
    pub url_filer: Vec<Rule>,
    /// `(category, rules)` in config order.
    pub info_find: Vec<(String, Vec<Rule>)>,
}

/// Upstream post-processing of a captured reference: percent-decode, trim,
/// unescape JSON-style slashes.
pub fn clean_reference(raw: &str) -> String {
    let decoded = urlx::percent_decode(raw);
    let trimmed = decoded.trim();
    if trimmed.contains("\\/") {
        trimmed.replace("\\/", "/")
    } else {
        trimmed.to_string()
    }
}

fn has_ascii_alnum(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_alphanumeric())
}

fn any_match(rules: &[Rule], s: &str) -> bool {
    rules.iter().any(|re| re.is_match(s))
}

impl RuleSet {
    /// JavaScript references found by the `jsFind` rules, decoded and filtered.
    pub fn find_js(&self, text: &str) -> Vec<String> {
        let mut out = Vec::new();
        for rule in &self.js_find {
            for m in rule.find_all(text) {
                let Some(raw) = m.captured() else { continue };
                let reference = clean_reference(raw);
                if !urlx::is_js_reference(&reference) || !self.js_allowed(&reference) {
                    continue;
                }
                out.push(reference);
            }
        }
        out
    }

    /// URLs found by the `urlFind` rules, decoded, filtered, bare hosts prefixed.
    pub fn find_urls(&self, text: &str) -> Vec<String> {
        let mut out = Vec::new();
        for rule in &self.url_find {
            for m in rule.find_all(text) {
                let Some(raw) = m.captured() else { continue };
                let reference = clean_reference(raw);
                // References without a letter or digit are considered garbage.
                if !has_ascii_alnum(&reference) || urlx::is_non_fetchable(&reference) {
                    continue;
                }
                let reference = if urlx::looks_like_bare_host(&reference) {
                    format!("http://{reference}")
                } else {
                    reference
                };
                if !self.url_allowed(&reference) {
                    continue;
                }
                out.push(reference);
            }
        }
        out
    }

    /// Sensitive information hits of every `infoFind` category, each
    /// `(category, value)` once.
    pub fn find_info(&self, text: &str) -> Vec<InfoHit> {
        let mut hits: Vec<InfoHit> = Vec::new();
        // Borrowed keys: a document with thousands of hits (a log full of
        // intranet addresses) must not make this quadratic.
        let mut seen: HashSet<(&str, &str)> = HashSet::new();
        for (category, rules) in &self.info_find {
            for rule in rules {
                for m in rule.find_all(text) {
                    let Some(value) = m.captured() else {
                        continue;
                    };
                    if seen.insert((category.as_str(), value)) {
                        hits.push(InfoHit {
                            category: category.clone(),
                            value: value.to_string(),
                        });
                    }
                }
            }
        }
        hits
    }

    /// The rules URLFinder-rs adds to upstream's information categories
    /// (`config::EXTRA_INFO_FIND`) left out: upstream's set, for a run that is
    /// compared with upstream's.
    pub fn without_extra_info(mut self) -> RuleSet {
        for (_, rules) in &mut self.info_find {
            rules.retain(|rule| !crate::config::is_extra_info_rule(rule.as_str()));
        }
        self.info_find.retain(|(_, rules)| !rules.is_empty());
        self
    }

    /// `jsFiler` blacklist.
    pub fn js_allowed(&self, reference: &str) -> bool {
        !any_match(&self.js_filer, reference)
    }

    /// `urlFiler` blacklist.
    pub fn url_allowed(&self, url: &str) -> bool {
        !any_match(&self.url_filer, url)
    }

    /// Apply the blacklist of the given kind (`jsFiler` for scripts, `urlFiler` otherwise).
    pub fn allowed(&self, kind: LinkKind, reference: &str) -> bool {
        match kind {
            LinkKind::Js => self.js_allowed(reference),
            LinkKind::Url => self.url_allowed(reference),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(p: &str) -> Rule {
        Rule::new(p).expect("rule compiles")
    }

    #[test]
    fn falls_back_to_fancy_for_lookaround() {
        let r = rule("(?<=href=\")([^\"]+)");
        assert!(r.is_fancy());
        let found = r.find_all("href=\"/a/b\" href=\"/c\"");
        assert_eq!(
            found
                .iter()
                .filter_map(|m| m.captured())
                .collect::<Vec<_>>(),
            vec!["/a/b", "/c"]
        );
    }

    #[test]
    fn falls_back_for_backreference() {
        let r = rule("(['\"])(/api/\\w+)\\1");
        assert!(r.is_fancy());
        let found = r.find_all("'/api/x' \"/api/y\"");
        assert_eq!(found[0].captured(), Some("'"));
        assert_eq!(found[1].captured(), Some("\""));
    }

    #[test]
    fn invalid_pattern_reports_error() {
        assert!(Rule::new("(unclosed").is_err());
        assert!(Rule::new("[a-").is_err());
    }

    #[test]
    fn first_non_empty_group_wins() {
        let r = rule("href\\s*=\\s*\"(x+)\"|action\\s*=\\s*\"(y+)\"");
        let found = r.find_all("href=\"xx\" action=\"yy\"");
        let got: Vec<_> = found.iter().filter_map(|m| m.captured()).collect();
        assert_eq!(got, vec!["xx", "yy"]);
    }

    #[test]
    fn capture_count() {
        assert_eq!(rule("a(b)(c)").capture_count(), 2);
        assert_eq!(rule("(?<=x)a(b)").capture_count(), 1);
    }

    #[test]
    fn re2_word_boundary_escapes_are_literals() {
        // Go / Python read `\<` `\>` as literal `<` `>`; the `regex` crate would
        // read them as word-boundary assertions and match almost everything.
        let r = rule(r"\<|\>");
        assert!(r.is_match("<a>"));
        assert!(!r.is_match("a b"));
        // An escaped backslash keeps the following `<` literal on its own.
        let r = rule(r"\\<");
        assert!(r.is_match("\\<"));
        assert!(!r.is_match("<"));
        assert!(rule(r"[\>]").is_match(">"));
        // The user's pattern is reported unchanged.
        assert_eq!(rule(r"\<|\>").as_str(), r"\<|\>");
        // Upstream's default `urlFiler` must not reject ordinary paths.
        let rules = crate::config::Config::builtin().rules;
        assert!(rules.url_allowed("/a/b"));
        assert!(rules.url_allowed("http://h/search?q=1&id=2"));
        assert!(!rules.url_allowed("http://h/a.js"));
        assert!(!rules.url_allowed("http://h/<x>"));
    }

    #[test]
    fn clean_reference_matches_upstream_filter() {
        assert_eq!(clean_reference("%2Fapi%2Fuser"), "/api/user");
        assert_eq!(
            clean_reference("  https:\\/\\/x.io\\/a.js "),
            "https://x.io/a.js"
        );
        assert_eq!(clean_reference("a+b"), "a+b");
        assert_eq!(clean_reference("%zz"), "%zz");
    }

    #[test]
    fn without_extra_info_is_upstreams_set() {
        use crate::config::DEFAULT_INFO_FIND;
        let upstream = crate::config::Config::builtin().rules.without_extra_info();
        assert_eq!(upstream.info_find.len(), DEFAULT_INFO_FIND.len());
        for ((name, rules), (category, patterns)) in
            upstream.info_find.iter().zip(DEFAULT_INFO_FIND)
        {
            assert_eq!(name, category);
            assert_eq!(
                rules.iter().map(Rule::as_str).collect::<Vec<_>>(),
                *patterns
            );
        }
        // Wherever the rules came from: a file written by `-i` has the added
        // ones merged into the categories, exactly like the built-in defaults.
        let raw = crate::config::RawConfig::parse(&crate::config::default_yaml()).unwrap();
        let written = crate::config::Config::from_raw(raw, None)
            .unwrap()
            .rules
            .without_extra_info();
        assert_eq!(written.info_find.len(), DEFAULT_INFO_FIND.len());
        // A rule of the user's own that merely shares a category is kept.
        let raw = crate::config::RawConfig::parse(
            "infoFind:\n  Credential: ['(hunter2)']\n  Phone: ['\"(1\\d{10})\"']\n",
        )
        .unwrap();
        let own = crate::config::Config::from_raw(raw, None)
            .unwrap()
            .rules
            .without_extra_info();
        assert_eq!(own.info_find.len(), 2);
        assert_eq!(own.info_find[0].1.len(), 1);
        assert_eq!(own.info_find[0].1[0].as_str(), "(hunter2)");
    }

    #[test]
    fn info_hits_are_listed_once() {
        let rules = &crate::config::Config::builtin().rules;
        // In quotes, upstream's Email rule and the added one both match.
        let hits = rules.find_info("var contact = \"dev@example.com\";");
        let emails: Vec<&str> = hits
            .iter()
            .filter(|hit| hit.category == "Email")
            .map(|hit| hit.value.as_str())
            .collect();
        assert_eq!(emails, ["dev@example.com"]);
        // A log full of intranet addresses: the same one ten thousand times
        // is a single hit, ten thousand different ones are ten thousand.
        assert_eq!(rules.find_info(&"192.168.1.1 ".repeat(10_000)).len(), 1);
        let log: String = (0..10_000)
            .map(|i| format!("10.{}.{}.{} ", i / 65536, i / 256 % 256, i % 256))
            .collect();
        let hits = rules.find_info(&log);
        assert_eq!(hits.len(), 10_000);
        assert!(hits.iter().all(|hit| hit.category == "PrivateIp"));
    }
}
