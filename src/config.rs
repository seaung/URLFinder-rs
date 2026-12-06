//! YAML configuration with the same keys as upstream pingc0y/URLFinder `config.yaml`.
//!
//! Compatibility
//! - Keys: `proxy timeout thread urlSteps jsSteps max headers jsFind urlFind infoFind
//!   risks jsFiler urlFiler jsFuzzPath` (+ legacy `infoFiler`).
//! - Key matching is case-insensitive and ignores `_` / `-`; numeric scalars may be
//!   quoted (`thread: '20'`); a list may be written as a single scalar.
//! - Extraction rules are validated at start-up exactly like upstream: every rule
//!   must compile and `jsFind` / `urlFind` / `infoFind.*` rules need a capture group.
//! - Unknown keys are reported (upstream ignores them silently), never fatal.
//!
//! Precedence is *explicit CLI > config file > built-in default*.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde_yaml_ng::{Mapping, Value};

use crate::rules::{Rule, RuleSet};

pub const DEFAULT_TIMEOUT: u64 = 5;
pub const DEFAULT_THREAD: usize = 50;
pub const DEFAULT_URL_STEPS: u32 = 1;
pub const DEFAULT_JS_STEPS: u32 = 3;
pub const DEFAULT_MAX: usize = 99999;
pub const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;

/// Upper bounds applied (with a notice) to keep a bad config from hanging the run.
pub const MAX_THREAD: u64 = 4096;
pub const MAX_STEPS: u64 = 64;
pub const MAX_TIMEOUT: u64 = 3600;

pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/80.0.3987.87 Safari/537.36 SE 2.X MetaSr 1.0";
pub const DEFAULT_ACCEPT: &str = "*/*";

// The rule strings below are transcribed verbatim from upstream config/config.go
// (Go and Rust share the escaping rules used here: `\\` and `\"`).

pub const DEFAULT_JS_FIND: &[&str] = &[
    "(https{0,1}:[-a-zA-Z0-9（）@:%_\\+.~#?&//=]{2,250}?[-a-zA-Z0-9（）@:%_\\+.~#?&//=]{3}[.]js)",
    "[\"'‘“`]\\s{0,6}(/{0,1}[-a-zA-Z0-9（）@:%_\\+.~#?&//=]{2,250}?[-a-zA-Z0-9（）@:%_\\+.~#?&//=]{3}[.]js)",
    "=\\s{0,6}[\",',’,”]{0,1}\\s{0,6}(/{0,1}[-a-zA-Z0-9（）@:%_\\+.~#?&//=]{2,250}?[-a-zA-Z0-9（）@:%_\\+.~#?&//=]{3}[.]js)",
];

pub const DEFAULT_URL_FIND: &[&str] = &[
    "[\"'‘“`]\\s{0,6}(https{0,1}:[-a-zA-Z0-9()@:%_\\+.~#?&//={}]{2,250}?)\\s{0,6}[\"'‘“`]",
    "=\\s{0,6}(https{0,1}:[-a-zA-Z0-9()@:%_\\+.~#?&//={}]{2,250})",
    "[\"'‘“`]\\s{0,6}([#,.]{0,2}/[-a-zA-Z0-9()@:%_\\+.~#?&//={}]{2,250}?)\\s{0,6}[\"'‘“`]",
    "\"([-a-zA-Z0-9()@:%_\\+.~#?&//={}]+?[/]{1}[-a-zA-Z0-9()@:%_\\+.~#?&//={}]+?)\"",
    "href\\s{0,6}=\\s{0,6}[\"'‘“`]{0,1}\\s{0,6}([-a-zA-Z0-9()@:%_\\+.~#?&//={}]{2,250})|action\\s{0,6}=\\s{0,6}[\"'‘“`]{0,1}\\s{0,6}([-a-zA-Z0-9()@:%_\\+.~#?&//={}]{2,250})",
];

pub const DEFAULT_JS_FILER: &[&str] = &["www\\.w3\\.org", "example\\.com"];

pub const DEFAULT_URL_FILER: &[&str] = &[
    "\\.js\\?|\\.css\\?|\\.jpeg\\?|\\.jpg\\?|\\.png\\?|.gif\\?|www\\.w3\\.org|example\\.com|\\<|\\>|\\{|\\}|\\[|\\]|\\||\\^|;|/js/|\\.src|\\.replace|\\.url|\\.att|\\.href|location\\.href|javascript:|location:|application/x-www-form-urlencoded|\\.createObject|:location|\\.path|\\*#__PURE__\\*|\\*\\$0\\*|\\n",
    ".*\\.js$|.*\\.css$|.*\\.scss$|.*,$|.*\\.jpeg$|.*\\.jpg$|.*\\.png$|.*\\.gif$|.*\\.ico$|.*\\.svg$|.*\\.vue$|.*\\.ts$",
];

/// `(category, rules)` in upstream's order.
pub const DEFAULT_INFO_FIND: &[(&str, &[&str])] = &[
    (
        "Phone",
        &["['\"](1(3([0-35-9]\\d|4[1-8])|4[14-9]\\d|5([\\d]\\d|7[1-79])|66\\d|7[2-35-8]\\d|8\\d{2}|9[89]\\d)\\d{7})['\"]"],
    ),
    (
        "Email",
        &["['\"]([\\w!#$%&'*+=?^_`{|}~-]+(?:\\.[\\w!#$%&'*+=?^_`{|}~-]+)*@(?:[\\w](?:[\\w-]*[\\w])?\\.)+[\\w](?:[\\w-]*[\\w])?)['\"]"],
    ),
    (
        "IDcard",
        &["['\"]((\\d{8}(0\\d|10|11|12)([0-2]\\d|30|31)\\d{3}$)|(\\d{6}(18|19|20)\\d{2}(0[1-9]|10|11|12)([0-2]\\d|30|31)\\d{3}(\\d|X|x)))['\"]"],
    ),
    (
        "Jwt",
        &["['\"](ey[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9._-]{10,}|ey[A-Za-z0-9_\\/+-]{10,}\\.[A-Za-z0-9._\\/+-]{10,})['\"]"],
    ),
    (
        "Other",
        &["(access.{0,1}key|access.{0,1}Key|access.{0,1}Id|access.{0,1}id|.{0,5}密码|.{0,5}账号|默认.{0,5}|加密|解密|password:.{0,10}|username:.{0,10})"],
    ),
];

pub const DEFAULT_RISKS: &[&str] = &["remove", "delete", "insert", "update", "logout"];

pub const DEFAULT_JS_FUZZ_PATH: &[&str] = &[
    "login.js",
    "app.js",
    "main.js",
    "config.js",
    "admin.js",
    "info.js",
    "open.js",
    "user.js",
    "input.js",
    "list.js",
    "upload.js",
];

/// Default headers in upstream order. `Cookie` is empty and therefore not sent.
pub fn default_headers() -> Vec<(String, String)> {
    vec![
        ("Cookie".to_string(), String::new()),
        ("User-Agent".to_string(), DEFAULT_USER_AGENT.to_string()),
        ("Accept".to_string(), DEFAULT_ACCEPT.to_string()),
    ]
}

/// Config as written by the user: every field is `None` when the key is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawConfig {
    pub proxy: Option<String>,
    pub timeout: Option<u64>,
    pub thread: Option<u64>,
    pub url_steps: Option<u64>,
    pub js_steps: Option<u64>,
    pub max: Option<u64>,
    pub headers: Option<Vec<(String, String)>>,
    pub js_find: Option<Vec<String>>,
    pub url_find: Option<Vec<String>>,
    pub info_find: Option<Vec<(String, Vec<String>)>>,
    pub risks: Option<Vec<String>>,
    pub js_filer: Option<Vec<String>>,
    pub url_filer: Option<Vec<String>>,
    pub js_fuzz_path: Option<Vec<String>>,
    /// Keys that are neither upstream nor URLFinder-rs options.
    pub unknown_keys: Vec<String>,
}

impl RawConfig {
    /// Built-in defaults, as if the generated `config.yaml` had been loaded.
    pub fn builtin() -> RawConfig {
        RawConfig {
            proxy: Some(String::new()),
            timeout: Some(DEFAULT_TIMEOUT),
            thread: Some(DEFAULT_THREAD as u64),
            url_steps: Some(DEFAULT_URL_STEPS as u64),
            js_steps: Some(DEFAULT_JS_STEPS as u64),
            max: Some(DEFAULT_MAX as u64),
            headers: Some(default_headers()),
            js_find: Some(strs(DEFAULT_JS_FIND)),
            url_find: Some(strs(DEFAULT_URL_FIND)),
            info_find: Some(
                DEFAULT_INFO_FIND
                    .iter()
                    .map(|(c, r)| (c.to_string(), strs(r)))
                    .collect(),
            ),
            risks: Some(strs(DEFAULT_RISKS)),
            js_filer: Some(strs(DEFAULT_JS_FILER)),
            url_filer: Some(strs(DEFAULT_URL_FILER)),
            js_fuzz_path: Some(strs(DEFAULT_JS_FUZZ_PATH)),
            unknown_keys: Vec::new(),
        }
    }

    pub fn parse(text: &str) -> Result<RawConfig> {
        let value: Value =
            serde_yaml_ng::from_str(text).context("配置文件解析错误,请检查yaml格式")?;
        let Value::Mapping(map) = value else {
            bail!("配置文件解析错误: 顶层必须是键值对(mapping)");
        };
        RawConfig::from_mapping(&map)
    }

    fn from_mapping(map: &Mapping) -> Result<RawConfig> {
        let mut raw = RawConfig::default();
        for (k, v) in map {
            let key = match scalar_string(k) {
                Ok(k) => k,
                Err(_) => {
                    raw.unknown_keys.push(format!("{k:?}"));
                    continue;
                }
            };
            let normalized = normalize_key(&key);
            match normalized.as_str() {
                "proxy" => raw.proxy = Some(scalar_string(v)?),
                "timeout" => raw.timeout = Some(scalar_uint(v, "timeout")?),
                "thread" => raw.thread = Some(scalar_uint(v, "thread")?),
                "urlsteps" => raw.url_steps = Some(scalar_uint(v, "urlSteps")?),
                "jssteps" => raw.js_steps = Some(scalar_uint(v, "jsSteps")?),
                "max" => raw.max = Some(scalar_uint(v, "max")?),
                "headers" => raw.headers = Some(scalar_map(v, "headers")?),
                "jsfind" => raw.js_find = Some(string_list(v, "jsFind")?),
                "urlfind" => raw.url_find = Some(string_list(v, "urlFind")?),
                // `infoFiler` is the legacy key of Python-era configs; `infoFind` wins.
                "infofind" => raw.info_find = Some(string_map(v, "infoFind")?),
                "infofiler" => {
                    let legacy = string_map(v, "infoFiler")?;
                    if raw.info_find.is_none() {
                        raw.info_find = Some(legacy);
                    }
                }
                "risks" => raw.risks = Some(string_list(v, "risks")?),
                "jsfiler" => raw.js_filer = Some(string_list(v, "jsFiler")?),
                "urlfiler" => raw.url_filer = Some(string_list(v, "urlFiler")?),
                "jsfuzzpath" => raw.js_fuzz_path = Some(string_list(v, "jsFuzzPath")?),
                _ => raw.unknown_keys.push(key),
            }
        }
        Ok(raw)
    }
}

/// Lower-case and drop `_` / `-`, so `URL_STEPS`, `url-steps` and `urlSteps` match.
fn normalize_key(key: &str) -> String {
    key.trim()
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn strs(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn scalar_string(v: &Value) -> Result<String> {
    match v {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Tagged(t) => scalar_string(&t.value),
        Value::Sequence(_) | Value::Mapping(_) => bail!("期望字符串,实际为复合值"),
    }
}

fn scalar_uint(v: &Value, name: &str) -> Result<u64> {
    let n = match v {
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| anyhow!("{name} must be greater than 0"))?,
        Value::String(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| anyhow!("{name} must be greater than 0"))?,
        _ => bail!("{name} must be greater than 0"),
    };
    if n == 0 {
        bail!("{name} must be greater than 0");
    }
    Ok(n)
}

fn string_list(v: &Value, name: &str) -> Result<Vec<String>> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Sequence(seq) => seq.iter().map(scalar_string).collect(),
        // A lone scalar is accepted as a one-element list.
        Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Tagged(_) => {
            Ok(vec![scalar_string(v)?])
        }
        Value::Mapping(_) => bail!("{name} 应为列表"),
    }
}

fn string_map(v: &Value, name: &str) -> Result<Vec<(String, Vec<String>)>> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Mapping(map) => {
            let mut out = Vec::new();
            for (k, val) in map {
                let key = scalar_string(k)?;
                out.push((key.trim().to_string(), string_list(val, name)?));
            }
            Ok(out)
        }
        _ => bail!("{name} 应为键值对"),
    }
}

/// `name: value` pairs whose values are scalars (request headers).
fn scalar_map(v: &Value, name: &str) -> Result<Vec<(String, String)>> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Mapping(map) => {
            let mut out = Vec::new();
            for (k, val) in map {
                let key = scalar_string(k)?;
                let key = key.trim().to_string();
                if key.is_empty() {
                    bail!("{name}: 请求头名称不能为空");
                }
                out.push((key, scalar_string(val)?));
            }
            Ok(out)
        }
        _ => bail!("{name} 应为键值对"),
    }
}

fn yaml_scalar(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The built-in configuration rendered as YAML (what `-i` writes when no file exists).
pub fn default_yaml() -> String {
    let mut y = String::new();
    y.push_str("# URLFinder-rs 配置文件 (键名与 pingc0y/URLFinder 的 config.yaml 兼容)\n");
    y.push_str("# 正则写在单引号内: 反斜杠不需要转义, 单引号本身写成两个单引号\n");
    y.push_str(
        "# 抓取规则 (jsFind / urlFind / infoFind.*) 必须包含捕获组, 结果取第一个非空捕获组\n\n",
    );
    y.push_str("proxy: ''\n");
    y.push_str(&format!("timeout: {DEFAULT_TIMEOUT}\n"));
    y.push_str(&format!("thread: {DEFAULT_THREAD}\n"));
    y.push_str(&format!("urlSteps: {DEFAULT_URL_STEPS}\n"));
    y.push_str(&format!("jsSteps: {DEFAULT_JS_STEPS}\n"));
    y.push_str(&format!("max: {DEFAULT_MAX}\n"));
    y.push_str("headers:\n");
    for (k, v) in default_headers() {
        y.push_str(&format!("  {}: {}\n", k, yaml_scalar(&v)));
    }
    for (key, list) in [
        ("jsFind", DEFAULT_JS_FIND),
        ("urlFind", DEFAULT_URL_FIND),
        ("jsFiler", DEFAULT_JS_FILER),
        ("urlFiler", DEFAULT_URL_FILER),
        ("risks", DEFAULT_RISKS),
        ("jsFuzzPath", DEFAULT_JS_FUZZ_PATH),
    ] {
        y.push_str(key);
        y.push_str(":\n");
        for item in list {
            y.push_str("  - ");
            y.push_str(&yaml_scalar(item));
            y.push('\n');
        }
    }
    y.push_str("infoFind:\n");
    for (category, rules) in DEFAULT_INFO_FIND.iter().copied() {
        y.push_str(&format!("  {}:\n", category));
        for rule in rules {
            y.push_str("    - ");
            y.push_str(&yaml_scalar(rule));
            y.push('\n');
        }
    }
    y
}

/// Fully resolved configuration: defaults + file + validation, rules compiled.
#[derive(Debug, Clone)]
pub struct Config {
    pub proxy: String,
    pub timeout: u64,
    pub thread: usize,
    pub url_steps: u32,
    pub js_steps: u32,
    pub max: usize,
    /// Request headers in config order. Empty values are not sent.
    pub headers: Vec<(String, String)>,
    pub rules: RuleSet,
    pub risks: Vec<String>,
    pub js_fuzz_path: Vec<String>,
    /// File the config was loaded from (`None` = built-in defaults).
    pub source: Option<PathBuf>,
    /// Non-fatal notices (unknown keys, adjusted values).
    pub notices: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config::builtin()
    }
}

impl Config {
    /// The built-in defaults. Panics only if the compiled-in rules were broken,
    /// which the unit tests rule out.
    pub fn builtin() -> Config {
        Config::from_raw(RawConfig::builtin(), None).expect("built-in config is valid")
    }

    /// Load and validate a config file.
    pub fn load(path: &Path) -> Result<Config> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("无法读取配置文件 {}", path.display()))?;
        let raw = RawConfig::parse(&text)?;
        Config::from_raw(raw, Some(path.to_path_buf()))
    }

    /// Resolve a raw config over the defaults and compile its rules.
    pub fn from_raw(raw: RawConfig, source: Option<PathBuf>) -> Result<Config> {
        let mut notices = Vec::new();
        if !raw.unknown_keys.is_empty() {
            notices.push(format!("忽略未知配置项: {}", raw.unknown_keys.join(", ")));
        }

        let timeout = clamp(
            raw.timeout.unwrap_or(DEFAULT_TIMEOUT),
            1,
            MAX_TIMEOUT,
            "timeout",
            &mut notices,
        );
        let thread = clamp(
            raw.thread.unwrap_or(DEFAULT_THREAD as u64),
            1,
            MAX_THREAD,
            "thread",
            &mut notices,
        );
        let url_steps = clamp(
            raw.url_steps.unwrap_or(DEFAULT_URL_STEPS as u64),
            1,
            MAX_STEPS,
            "urlSteps",
            &mut notices,
        );
        let js_steps = clamp(
            raw.js_steps.unwrap_or(DEFAULT_JS_STEPS as u64),
            1,
            MAX_STEPS,
            "jsSteps",
            &mut notices,
        );
        let max = usize::try_from(raw.max.unwrap_or(DEFAULT_MAX as u64)).unwrap_or(usize::MAX);
        // Compile before the fields below are moved out of `raw`.
        let rules = compile_rules(&raw)?;

        Ok(Config {
            proxy: raw.proxy.unwrap_or_default().trim().to_string(),
            timeout,
            thread: thread as usize,
            url_steps: url_steps as u32,
            js_steps: js_steps as u32,
            max,
            headers: raw.headers.unwrap_or_else(default_headers),
            rules,
            risks: raw.risks.unwrap_or_else(|| strs(DEFAULT_RISKS)),
            js_fuzz_path: raw
                .js_fuzz_path
                .unwrap_or_else(|| strs(DEFAULT_JS_FUZZ_PATH)),
            source,
            notices,
        })
    }

    /// Name of the file the config came from, for logs.
    pub fn source_name(&self) -> String {
        self.source
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "内置默认配置".to_string())
    }
}

fn clamp(value: u64, lo: u64, hi: u64, name: &str, notices: &mut Vec<String>) -> u64 {
    if value < lo {
        notices.push(format!("{name} {value} 无效, 已调整为 {lo}"));
        lo
    } else if value > hi {
        notices.push(format!("{name} {value} 过大, 已限制为 {hi}"));
        hi
    } else {
        value
    }
}

fn compile_rules(raw: &RawConfig) -> Result<RuleSet> {
    // Absent lists keep their built-in defaults; `key: []` disables a list.
    macro_rules! group {
        ($field:ident, $name:literal, $default:ident, $capture:expr) => {
            match &raw.$field {
                Some(v) => compile_group($name, v.as_slice(), $capture)?,
                None => compile_group($name, $default, $capture)?,
            }
        };
    }
    let js_find = group!(js_find, "jsFind", DEFAULT_JS_FIND, true);
    let url_find = group!(url_find, "urlFind", DEFAULT_URL_FIND, true);
    let js_filer = group!(js_filer, "jsFiler", DEFAULT_JS_FILER, false);
    let url_filer = group!(url_filer, "urlFiler", DEFAULT_URL_FILER, false);

    // An absent infoFind keeps the built-in categories; `infoFind: {}` disables them.
    let mut info_find = Vec::new();
    match &raw.info_find {
        None => {
            for (category, patterns) in DEFAULT_INFO_FIND {
                let name = format!("infoFind.{category}");
                info_find.push((
                    category.to_string(),
                    compile_group(&name, &strs(patterns), true)?,
                ));
            }
        }
        Some(categories) => {
            for (category, patterns) in categories {
                let category = category.trim();
                if category.is_empty() {
                    bail!("配置文件正则错误: infoFind: 类别名不能为空");
                }
                let name = format!("infoFind.{category}");
                info_find.push((category.to_string(), compile_group(&name, patterns, true)?));
            }
        }
    }

    Ok(RuleSet {
        js_find,
        url_find,
        js_filer,
        url_filer,
        info_find,
    })
}

fn compile_group<S: AsRef<str>>(
    name: &str,
    patterns: &[S],
    require_capture: bool,
) -> Result<Vec<Rule>> {
    let mut rules = Vec::with_capacity(patterns.len());
    for (i, pattern) in patterns.iter().enumerate() {
        let pattern = pattern.as_ref();
        if pattern.trim().is_empty() {
            bail!("配置文件正则错误: {name}[{i}]: 规则为空");
        }
        let rule = Rule::new(pattern).map_err(|e| anyhow!("配置文件正则错误: {name}[{i}]: {e}"))?;
        if require_capture && rule.capture_count() == 0 {
            bail!("配置文件正则错误: {name}[{i}]: missing capture group");
        }
        rules.push(rule);
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterns(rules: &[Rule]) -> Vec<&str> {
        rules.iter().map(|r| r.as_str()).collect()
    }

    fn same_rules(a: &RuleSet, b: &RuleSet) {
        assert_eq!(patterns(&a.js_find), patterns(&b.js_find));
        assert_eq!(patterns(&a.url_find), patterns(&b.url_find));
        assert_eq!(patterns(&a.js_filer), patterns(&b.js_filer));
        assert_eq!(patterns(&a.url_filer), patterns(&b.url_filer));
        assert_eq!(a.info_find.len(), b.info_find.len());
        for (x, y) in a.info_find.iter().zip(&b.info_find) {
            assert_eq!(x.0, y.0);
            assert_eq!(patterns(&x.1), patterns(&y.1));
        }
    }

    #[test]
    fn builtin_rules_match_upstream_literals() {
        let c = Config::builtin();
        assert_eq!(patterns(&c.rules.js_find), DEFAULT_JS_FIND);
        assert_eq!(patterns(&c.rules.url_find), DEFAULT_URL_FIND);
        assert_eq!(patterns(&c.rules.js_filer), DEFAULT_JS_FILER);
        assert_eq!(patterns(&c.rules.url_filer), DEFAULT_URL_FILER);
        assert_eq!(c.js_fuzz_path, strs(DEFAULT_JS_FUZZ_PATH));
        assert_eq!(c.risks, strs(DEFAULT_RISKS));
        let categories: Vec<_> = c.rules.info_find.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(categories, ["Phone", "Email", "IDcard", "Jwt", "Other"]);
        for (i, (_, rules)) in c.rules.info_find.iter().enumerate() {
            assert_eq!(patterns(rules), DEFAULT_INFO_FIND[i].1);
        }
        assert_eq!(
            (c.timeout, c.thread, c.max, c.url_steps, c.js_steps),
            (5, 50, 99999, 1, 3)
        );
        assert_eq!(c.headers, default_headers());
        assert!(c.notices.is_empty());
    }

    #[test]
    fn upstream_rules_compile_on_the_linear_time_engine() {
        let c = Config::builtin();
        let all: Vec<&Rule> = c
            .rules
            .js_find
            .iter()
            .chain(&c.rules.url_find)
            .chain(&c.rules.js_filer)
            .chain(&c.rules.url_filer)
            .chain(c.rules.info_find.iter().flat_map(|(_, r)| r.iter()))
            .collect();
        assert!(all.len() >= 15);
        for rule in all {
            assert!(
                !rule.is_fancy(),
                "unexpected fancy-regex fallback: {}",
                rule.as_str()
            );
        }
        // The IDcard rule carries a `$` in the middle of an alternation: valid syntax.
        assert!(c.rules.info_find[2].1[0].is_match("\"11010119900307775X\""));
    }

    #[test]
    fn default_yaml_round_trips() {
        let yaml = default_yaml();
        let raw = RawConfig::parse(&yaml).expect("generated yaml parses");
        assert!(raw.unknown_keys.is_empty(), "{:?}", raw.unknown_keys);
        let loaded = Config::from_raw(raw, None).unwrap();
        let builtin = Config::builtin();
        same_rules(&loaded.rules, &builtin.rules);
        assert_eq!(loaded.risks, builtin.risks);
        assert_eq!(loaded.js_fuzz_path, builtin.js_fuzz_path);
        assert_eq!(loaded.headers, builtin.headers);
        assert_eq!(
            (
                loaded.timeout,
                loaded.thread,
                loaded.max,
                loaded.url_steps,
                loaded.js_steps
            ),
            (5, 50, 99999, 1, 3)
        );
        assert!(loaded.notices.is_empty());
        // Regexes are written single-quoted: a single backslash, as users expect.
        assert!(yaml.contains("- 'www\\.w3\\.org'"), "{yaml}");
    }

    #[test]
    fn lenient_keys_and_coercions() {
        let yaml = "\
Proxy: http://127.0.0.1:8080
Thread: '20'
url_steps: 2
js-steps: 4
MAX: 100
headers:
  Cookie: session=abc
  X-Id: 123
jsFind: '(https?://[^\"'' ]+\\.js)'
infoFiler:
  Phone: ['\"(1\\d{10})\"']
nope: 1
";
        let raw = RawConfig::parse(yaml).unwrap();
        assert_eq!(raw.proxy.as_deref(), Some("http://127.0.0.1:8080"));
        assert_eq!(raw.thread, Some(20));
        assert_eq!(raw.url_steps, Some(2));
        assert_eq!(raw.js_steps, Some(4));
        assert_eq!(raw.max, Some(100));
        assert_eq!(raw.unknown_keys, vec!["nope".to_string()]);
        let c = Config::from_raw(raw, None).unwrap();
        assert_eq!(c.proxy, "http://127.0.0.1:8080");
        assert_eq!((c.thread, c.url_steps, c.js_steps, c.max), (20, 2, 4, 100));
        assert_eq!(c.headers[1], ("X-Id".to_string(), "123".to_string()));
        assert_eq!(patterns(&c.rules.js_find), ["(https?://[^\"' ]+\\.js)"]);
        assert_eq!(c.rules.info_find[0].0, "Phone");
        // Absent lists keep their defaults.
        assert_eq!(patterns(&c.rules.url_find), DEFAULT_URL_FIND);
        assert_eq!(c.notices, vec!["忽略未知配置项: nope".to_string()]);
    }

    #[test]
    fn info_find_wins_over_legacy_info_filer() {
        let raw = RawConfig::parse(
            "infoFiler: {Phone: ['\"(1\\d{10})\"']}\ninfoFind: {Mail: ['(a@b\\.c)']}\n",
        )
        .unwrap();
        let c = Config::from_raw(raw, None).unwrap();
        assert_eq!(c.rules.info_find.len(), 1);
        assert_eq!(c.rules.info_find[0].0, "Mail");
    }

    #[test]
    fn invalid_values_are_rejected_with_upstream_style_errors() {
        let bad_group = RawConfig::parse("jsFind: ['abc']").unwrap();
        let err = Config::from_raw(bad_group, None).unwrap_err().to_string();
        assert_eq!(err, "配置文件正则错误: jsFind[0]: missing capture group");

        let bad_regex = RawConfig::parse("urlFind: ['(a(']").unwrap();
        let err = Config::from_raw(bad_regex, None).unwrap_err().to_string();
        assert!(err.starts_with("配置文件正则错误: urlFind[0]: "), "{err}");

        let err = RawConfig::parse("thread: 0").unwrap_err().to_string();
        assert!(err.contains("thread must be greater than 0"), "{err}");
        let err = RawConfig::parse("timeout: abc").unwrap_err().to_string();
        assert!(err.contains("timeout must be greater than 0"), "{err}");
        let err = RawConfig::parse("- a\n- b").unwrap_err().to_string();
        assert!(err.contains("顶层必须是键值对"), "{err}");
        assert!(RawConfig::parse("key: [unclosed").is_err());
    }

    #[test]
    fn empty_lists_disable_a_feature() {
        let raw =
            RawConfig::parse("urlFiler: []\njsFuzzPath: []\nrisks: []\ninfoFind: {}\n").unwrap();
        let c = Config::from_raw(raw, None).unwrap();
        assert!(c.rules.url_filer.is_empty());
        assert!(c.js_fuzz_path.is_empty());
        assert!(c.risks.is_empty());
        assert!(c.rules.info_find.is_empty());
        assert!(c.rules.url_allowed("http://x/a.js"));
    }

    #[test]
    fn out_of_range_values_are_clamped_with_a_notice() {
        // timeout 0 is an error, not something to clamp.
        let err = RawConfig::parse("thread: 99999\njsSteps: 500\ntimeout: 0\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("timeout must be greater than 0"), "{err}");
        let raw = RawConfig::parse("thread: 99999\njsSteps: 500\nurlSteps: 1\n").unwrap();
        let c = Config::from_raw(raw, None).unwrap();
        assert_eq!(
            (c.thread, c.js_steps),
            (MAX_THREAD as usize, MAX_STEPS as u32)
        );
        assert_eq!(
            c.notices,
            vec![
                "thread 99999 过大, 已限制为 4096".to_string(),
                "jsSteps 500 过大, 已限制为 64".to_string()
            ]
        );
    }

    #[test]
    fn extra_info_categories_and_lookaround_rules_work() {
        let yaml = "infoFind:\n  Token: ['(?<=token=\")([a-f0-9]{32})']\n  Jwt: ['(ey[\\w-]+\\.[\\w-]+)']\n";
        let c = Config::from_raw(RawConfig::parse(yaml).unwrap(), None).unwrap();
        assert_eq!(c.rules.info_find.len(), 2);
        assert!(c.rules.info_find[0].1[0].is_fancy());
        let hits = c
            .rules
            .find_info("token=\"0123456789abcdef0123456789abcdef\" x=1");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].value, "0123456789abcdef0123456789abcdef");
    }
}
