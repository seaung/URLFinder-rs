//! The command line: upstream's flags, spelled the way Go's `flag` package
//! takes them, plus a few extras for the Rust port.
//!
//! Upstream spells its multi-letter flags with a single dash (`-ff`, `-max`,
//! `-time`), which clap only accepts after `--`: [`normalize`] rewrites those
//! before parsing, so existing command lines keep working.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::CommandFactory;
use clap::Parser;
use urlfinder_rs::rules::Rule;
use urlfinder_rs::verify::StatusFilter;

/// Multi-letter flags that upstream spells with one dash.
const ONE_DASH_LONGS: [&str; 3] = ["ff", "max", "time"];

/// Rewrite upstream's spellings into clap's; everything else is kept:
///
/// * `-ff`, `-max`, `-time` (also with `=value`) become `--ff`, ...;
/// * `-help`, `-h=`, `-help=`, `--help=`, and a leading `help` become `--help`;
/// * nothing after `--` is touched.
pub fn normalize<I>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = OsString>,
{
    let mut out = Vec::new();
    let mut literal = false;
    for (index, arg) in args.into_iter().enumerate() {
        let Ok(text) = arg.clone().into_string() else {
            // Not UTF-8: a path, never one of ours.
            out.push(arg);
            continue;
        };
        let text = if literal {
            text
        } else if text == "--" {
            literal = true;
            text
        } else if let Some(name) = text.strip_prefix("--") {
            if name == "help" || name.starts_with("help=") {
                "--help".to_string()
            } else {
                text
            }
        } else if let Some(rest) = text.strip_prefix('-') {
            let (name, value) = rest
                .split_once('=')
                .map_or((rest, None), |(n, v)| (n, Some(v)));
            match (name, value) {
                ("help", _) | ("h", Some(_)) => "--help".to_string(),
                (n, _) if ONE_DASH_LONGS.contains(&n) => format!("--{rest}"),
                _ => text,
            }
        } else if index == 0 && text == "help" {
            "--help".to_string()
        } else {
            text
        };
        out.push(text.into());
    }
    out
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "urlfinder-rs",
    version,
    about = "抓取页面与 JS, 提取其中的链接、域名和敏感信息 (pingc0y/URLFinder 的 Rust 版本)",
    // Shown in the order of upstream's usage line (clap's default), not
    // alphabetically.
    after_help = AFTER_HELP,
)]
pub struct Cli {
    /// 目标 URL (不带协议时自动探测 http / https)
    #[arg(short = 'u', long = "url", alias = "u", value_name = "URL")]
    pub url: Option<String>,

    /// 批量抓取: 目标文件, 每行一个, 各自输出一份结果 (`-` 读取标准输入)
    #[arg(short = 'f', long = "file", alias = "f", value_name = "FILE")]
    pub file: Option<PathBuf>,

    /// 批量抓取, 但全部目标视为同一个 URL 的结果 (只输出一份结果)
    #[arg(long = "ff", value_name = "FILE")]
    pub merged_file: Option<PathBuf>,

    /// 自定义 User-Agent
    #[arg(short = 'a', long = "user-agent", alias = "a", value_name = "UA")]
    pub user_agent: Option<String>,

    /// 自定义 BaseURL: 页面内相对路径的补全前缀
    #[arg(short = 'b', long = "base-url", alias = "b", value_name = "URL")]
    pub base_url: Option<String>,

    /// Cookie
    #[arg(short = 'c', long = "cookie", alias = "c")]
    pub cookie: Option<String>,

    /// 指定获取的域名, 支持正则表达式 (只输出匹配的链接)
    #[arg(short = 'd', long = "domain", alias = "d", value_name = "REGEX")]
    pub domain: Option<String>,

    /// 加载 yaml 配置文件 (不带值时为 config.yaml; 文件不存在则创建默认配置后退出)
    #[arg(
        short = 'i',
        long = "config",
        alias = "i",
        num_args = 0..=1,
        default_missing_value = "config.yaml",
        value_name = "FILE"
    )]
    pub config: Option<PathBuf>,

    /// 抓取模式: 1 normal 正常抓取 (默认) / 2 thorough 深入抓取 (url 深入一层, js 深入三层, -i 可自定义) / 3 security 安全深入抓取 (过滤 delete, remove 等敏感路由, -i 可自定义)
    #[arg(short = 'm', long = "mode", alias = "m", default_value = "1")]
    pub mode: i64,

    /// 最大抓取链接数 (默认 99999; 未指定时取配置文件的 max)
    #[arg(long = "max", value_name = "N")]
    pub max: Option<i64>,

    /// 结果导出: 目录 (导出 csv/json/html/txt 到 <目录>/<站点>/) 或完整文件名 (.json/.csv/.html/.htm/.txt, 只导出一种); `.` 为当前目录
    #[arg(short = 'o', long = "output", alias = "o", value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// 显示指定状态码, all 为显示全部 (多个状态码用 , 隔开)
    #[arg(short = 's', long = "status", alias = "s", value_name = "CODES")]
    pub status: Option<String>,

    /// 线程数 (默认 50; 未指定时取配置文件的 thread)
    #[arg(short = 't', long = "threads", alias = "t", value_name = "N")]
    pub threads: Option<i64>,

    /// 超时时间, 单位秒 (默认 5; 未指定时取配置文件的 timeout)
    #[arg(long = "timeout", visible_alias = "time", value_name = "SECS")]
    pub timeout: Option<i64>,

    /// 代理, 格式: http://username:password@127.0.0.1:8809
    #[arg(short = 'x', long = "proxy", alias = "x")]
    pub proxy: Option<String>,

    /// 对 404 链接进行 fuzz (只对主域名下的链接生效, 需要与 -s 一起使用): 1 decreasing 目录递减 / 2 combination 两级目录组合 (适合少量链接) / 3 combination 三级目录组合 (适合少量链接)
    #[arg(short = 'z', long = "fuzz", alias = "z", default_value = "0")]
    pub fuzz: i64,

    /// 附加请求头, `Name: value`, 可重复 (同名时覆盖 -a / -c 与配置文件)
    #[arg(short = 'H', long = "header", value_name = "NAME: VALUE")]
    pub headers: Vec<String>,

    /// 请求失败 (超时 / 连接错误) 后的重试次数
    #[arg(long = "retry", default_value = "0", value_name = "N")]
    pub retry: u8,

    /// 校验 TLS 证书 (默认不校验, 与上游一致)
    #[arg(long = "verify-tls")]
    pub verify_tls: bool,

    /// 单个主机的并发请求上限 (默认与 -t 相同)
    #[arg(long = "host-concurrency", value_name = "N")]
    pub host_concurrency: Option<i64>,

    /// 输出详细信息: 配置来源、各目标失败的请求数
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,

    /// 只输出 URL 列表 (每行一个), 便于交给其他工具
    #[arg(long = "urls-only")]
    pub urls_only: bool,

    /// 不输出颜色
    #[arg(long = "no-color")]
    pub no_color: bool,

    /// 不输出 banner
    #[arg(long = "no-banner")]
    pub no_banner: bool,

    /// 不显示进度条
    #[arg(long = "no-progress")]
    pub no_progress: bool,

    /// 只用上游的规则提取 (关闭 DOM 解析、启发式匹配、source map 扫描和敏感信息规则包)
    #[arg(long = "no-extra-rules")]
    pub no_extra_rules: bool,

    /// 把 source map 的 sources 列为链接
    #[arg(long = "map-sources")]
    pub map_sources: bool,

    /// 向 Wayback Machine 查询目标的历史 URL 并并入结果 (被动收集; 存档页面不会重新抓取)
    #[arg(long = "passive")]
    pub passive: bool,

    /// 启动时向 GitHub 查询有没有新版本, 结果输出到 stderr (需要联网, 请求走 -x 代理; 不影响结果和退出码)
    #[arg(long = "check-update")]
    pub check_update: bool,

    /// 用无头浏览器渲染页面 (SPA 等由 JS 生成内容的站点): 页面脚本跑完后读取 DOM, 并记下页面发出的请求; 需要本机已安装 Chrome / Edge / Chromium
    #[cfg_attr(feature = "browser", arg(long = "browser"))]
    #[cfg_attr(not(feature = "browser"), arg(skip), allow(dead_code))]
    pub browser: bool,

    /// 浏览器可执行文件路径 (配合 --browser; 默认自动查找, 也读环境变量 CHROME)
    #[cfg_attr(feature = "browser", arg(long = "browser-path", value_name = "PATH"))]
    #[cfg_attr(not(feature = "browser"), arg(skip), allow(dead_code))]
    pub browser_path: Option<PathBuf>,

    /// 页面加载完成后继续等待的时间, 单位毫秒 (配合 --browser, 默认 2000): 给页面脚本随后发出的请求留出时间
    #[cfg_attr(
        feature = "browser",
        arg(long = "browser-wait", default_value = "2000", value_name = "MS")
    )]
    #[cfg_attr(not(feature = "browser"), arg(skip), allow(dead_code))]
    pub browser_wait: u64,

    /// CDX 接口地址, 配合 --passive (默认 https://web.archive.org/cdx/search/cdx, 可换成自建 pywb)
    #[arg(long = "cdx", value_name = "URL")]
    pub cdx: Option<String>,

    /// 同一端点只保留一条链接: 去掉 #锚点 和 utm_* 等追踪参数、查询参数排序后相同的 URL 视为同一端点 (保留写得最短的一条)
    #[arg(long = "unique")]
    pub unique: bool,

    /// 响应体读取上限, 单位 MB
    #[arg(long = "max-body", default_value = "10", value_name = "MB")]
    pub max_body: usize,

    /// 生成 shell 自动补全脚本并退出 (bash / zsh / fish / powershell / elvish)
    #[arg(long = "completion", value_name = "SHELL")]
    pub completion: Option<String>,
}

const AFTER_HELP: &str = "\
示例:
  urlfinder-rs -u https://example.com
  urlfinder-rs -u example.com -s all -m 3
  urlfinder-rs -f targets.txt -s 200 -o out
  urlfinder-rs -u https://example.com -s all -z 1 --urls-only
  urlfinder-rs -u https://example.com --passive -s all

状态行与进度输出到 stderr, 结果输出到 stdout (可安全重定向)。";

impl Cli {
    /// Parse the arguments after the program name.
    pub fn parse<I>(args: I) -> Result<Cli, clap::Error>
    where
        I: IntoIterator<Item = OsString>,
    {
        Cli::try_parse_from(std::iter::once(OsString::from("urlfinder-rs")).chain(normalize(args)))
    }

    /// The `-s` filter.
    pub fn status_filter(&self) -> Result<Option<StatusFilter>, String> {
        self.status.as_deref().map(StatusFilter::parse).transpose()
    }

    /// The `-d` regular expression, with its pattern (the name of the group
    /// it builds in the report).
    pub fn domain_rule(&self) -> Result<Option<(String, Rule)>, String> {
        match self.domain.as_deref().map(str::trim) {
            Some(pattern) if !pattern.is_empty() => Rule::new(pattern)
                .map(|rule| Some((pattern.to_string(), rule)))
                .map_err(|e| format!("-d 正则错误: {e}")),
            _ => Ok(None),
        }
    }

    /// The headers to send: `base` (the config file's or the defaults) with
    /// `-a`, `-c` and `-H` on top. A header replaces one of the same name,
    /// compared without regard to case; a new name is appended.
    pub fn headers(&self, base: &[(String, String)]) -> Result<Vec<(String, String)>, String> {
        let mut overrides: Vec<(String, String)> = Vec::new();
        if let Some(ua) = &self.user_agent {
            overrides.push(("User-Agent".to_string(), ua.clone()));
        }
        if let Some(cookie) = &self.cookie {
            overrides.push(("Cookie".to_string(), cookie.clone()));
        }
        for header in &self.headers {
            overrides.push(parse_header(header)?);
        }
        Ok(merge_headers(base, overrides))
    }

    /// The completion script for `shell`.
    pub fn completion(&self, shell: &str) -> Result<String, String> {
        use clap_complete::Shell;
        let shell = match shell.to_ascii_lowercase().as_str() {
            "bash" => Shell::Bash,
            "zsh" => Shell::Zsh,
            "fish" => Shell::Fish,
            "powershell" | "pwsh" => Shell::PowerShell,
            "elvish" => Shell::Elvish,
            _ => {
                return Err(format!(
                    "不支持的 shell: {shell} (bash / zsh / fish / powershell / elvish)"
                ))
            }
        };
        let mut script = Vec::new();
        clap_complete::generate(shell, &mut Self::command(), "urlfinder-rs", &mut script);
        Ok(String::from_utf8_lossy(&script).into_owned())
    }
}

/// Upstream `ValidateRuntimeOptions`: the message is its English one, so
/// `参数错误: thread must be greater than 0` reads the same.
pub fn validate_runtime(
    thread: i64,
    timeout: i64,
    max: i64,
    mode: i64,
    fuzz: i64,
) -> Result<(), String> {
    if thread < 1 {
        return Err("thread must be greater than 0".to_string());
    }
    if timeout < 1 {
        return Err("timeout must be greater than 0".to_string());
    }
    if max < 1 {
        return Err("max must be greater than 0".to_string());
    }
    if !(1..=3).contains(&mode) {
        return Err("mode must be 1, 2, or 3".to_string());
    }
    if !(0..=3).contains(&fuzz) {
        return Err("fuzz must be 0, 1, 2, or 3".to_string());
    }
    Ok(())
}

/// One `-H` value: `Name: value`.
pub fn parse_header(header: &str) -> Result<(String, String), String> {
    let (name, value) = header
        .split_once(':')
        .ok_or_else(|| format!("-H 请求头格式错误: {header:?} (应为 \"Name: value\")"))?;
    let name = name.trim();
    if name.is_empty() {
        return Err(format!("-H 请求头缺少名称: {header:?}"));
    }
    Ok((name.to_string(), value.trim().to_string()))
}

/// `overrides` on top of `base`: a header replaces one of the same name where
/// that one stood; the last override of a name wins over earlier ones; a new
/// name is appended.
fn merge_headers(
    base: &[(String, String)],
    overrides: Vec<(String, String)>,
) -> Vec<(String, String)> {
    let mut unique: Vec<(String, String)> = Vec::new();
    for (name, value) in overrides {
        match unique
            .iter_mut()
            .find(|(n, _)| n.eq_ignore_ascii_case(&name))
        {
            Some(slot) => slot.1 = value,
            None => unique.push((name, value)),
        }
    }
    let mut used = vec![false; unique.len()];
    let mut out: Vec<(String, String)> = base
        .iter()
        .map(|(name, value)| {
            match unique
                .iter()
                .position(|(n, _)| n.eq_ignore_ascii_case(name))
            {
                Some(i) => {
                    used[i] = true;
                    (name.clone(), unique[i].1.clone())
                }
                None => (name.clone(), value.clone()),
            }
        })
        .collect();
    out.extend(
        unique
            .into_iter()
            .zip(used)
            .filter(|(_, used)| !used)
            .map(|((name, value), _)| (name, value)),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn norm(args: &[&str]) -> Vec<String> {
        normalize(os(args))
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    fn parsed(args: &[&str]) -> Cli {
        Cli::parse(os(args)).unwrap()
    }

    #[test]
    fn upstream_spellings_become_long_flags() {
        assert_eq!(
            norm(&["-ff", "targets.txt", "-max=50", "-time", "3"]),
            ["--ff", "targets.txt", "--max=50", "--time", "3"]
        );
    }

    #[test]
    fn other_dashes_are_left_alone() {
        // A short flag with an attached value, a negative number, stdin, `--`.
        assert_eq!(
            norm(&["-ftargets.txt", "-t", "-1", "-f", "-", "--", "-max"]),
            ["-ftargets.txt", "-t", "-1", "-f", "-", "--", "-max"]
        );
    }

    #[test]
    fn help_in_every_spelling() {
        assert_eq!(norm(&["help"]), ["--help"]);
        assert_eq!(norm(&["-u", "x", "-help"]), ["-u", "x", "--help"]);
        assert_eq!(
            norm(&["-h=false", "--help=x", "-help=1"]),
            ["--help", "--help", "--help"]
        );
        // ... but not as a value, nor after the first argument.
        assert_eq!(norm(&["-u", "help"]), ["-u", "help"]);
        assert_eq!(norm(&["-s", "all", "help"]), ["-s", "all", "help"]);
    }

    #[test]
    fn upstream_command_lines_parse() {
        let cli = parsed(&[
            "-u",
            "https://example.com",
            "-s",
            "all",
            "-m",
            "3",
            "-z",
            "1",
            "-t",
            "20",
            "-time",
            "2",
            "-max",
            "10",
        ]);
        assert_eq!(cli.url.as_deref(), Some("https://example.com"));
        assert_eq!(cli.status.as_deref(), Some("all"));
        assert_eq!((cli.mode, cli.fuzz), (3, 1));
        assert_eq!(
            (cli.threads, cli.timeout, cli.max),
            (Some(20), Some(2), Some(10))
        );

        let cli = parsed(&[
            "-ff=targets.txt",
            "-o",
            "out",
            "-d",
            "example\\.com",
            "-x",
            "http://127.0.0.1:8809",
            "-a",
            "ua",
        ]);
        assert_eq!(
            cli.merged_file.as_deref(),
            Some(std::path::Path::new("targets.txt"))
        );
        assert_eq!(cli.output.as_deref(), Some(std::path::Path::new("out")));
        assert_eq!(cli.domain.as_deref(), Some("example\\.com"));
        assert_eq!(cli.proxy.as_deref(), Some("http://127.0.0.1:8809"));
        assert_eq!(cli.user_agent.as_deref(), Some("ua"));
        assert_eq!((cli.mode, cli.fuzz, cli.max), (1, 0, None));
        assert!(!cli.verify_tls);

        // Go's `-u=value` and the double-dash single-letter spellings.
        let cli = parsed(&["-u=example.com", "--a", "ua"]);
        assert_eq!(cli.url.as_deref(), Some("example.com"));
        assert_eq!(cli.user_agent.as_deref(), Some("ua"));
    }

    #[test]
    fn config_flag_is_optional_per_default() {
        assert_eq!(parsed(&["-u", "x"]).config, None);
        assert_eq!(
            parsed(&["-i"]).config.as_deref(),
            Some(std::path::Path::new("config.yaml"))
        );
        assert_eq!(
            parsed(&["-i", "conf.yaml"]).config.as_deref(),
            Some(std::path::Path::new("conf.yaml"))
        );
        // A following flag is not taken for the file name.
        let cli = parsed(&["-i", "-s", "all", "-u", "x"]);
        assert_eq!(
            cli.config.as_deref(),
            Some(std::path::Path::new("config.yaml"))
        );
        assert_eq!(cli.status.as_deref(), Some("all"));
    }

    #[test]
    fn extras_parse() {
        let cli = parsed(&[
            "-u",
            "x",
            "-H",
            "Cookie: a=b",
            "--header",
            "X-A: 1",
            "--retry",
            "2",
            "--verify-tls",
            "--host-concurrency",
            "5",
            "--urls-only",
            "--no-color",
            "--no-banner",
            "--no-progress",
            "--no-extra-rules",
            "--map-sources",
            "--max-body",
            "3",
            "--passive",
            "--cdx",
            "http://127.0.0.1:8080/cdx",
            "--unique",
            "--completion",
            "bash",
            "-v",
        ]);
        assert_eq!(cli.headers, ["Cookie: a=b", "X-A: 1"]);
        assert_eq!(
            (cli.retry, cli.host_concurrency, cli.max_body),
            (2, Some(5), 3)
        );
        assert!(cli.verify_tls && cli.urls_only && cli.no_color && cli.no_banner);
        assert!(cli.no_progress && cli.no_extra_rules && cli.map_sources && cli.verbose);
        assert!(cli.passive && cli.unique);
        assert_eq!(cli.cdx.as_deref(), Some("http://127.0.0.1:8080/cdx"));
        assert_eq!(cli.completion.as_deref(), Some("bash"));
    }

    #[test]
    fn unknown_and_malformed_arguments_are_rejected() {
        // No such flag; targets are named, never positional.
        assert!(Cli::parse(os(&["-q"])).is_err());
        assert!(Cli::parse(os(&["--url"])).is_err());
        assert!(Cli::parse(os(&["example.com"])).is_err());
    }

    #[test]
    fn runtime_validation_keeps_upstream_messages() {
        assert_eq!(
            validate_runtime(0, 5, 10, 1, 0),
            Err("thread must be greater than 0".to_string())
        );
        assert_eq!(
            validate_runtime(5, 0, 10, 1, 0),
            Err("timeout must be greater than 0".to_string())
        );
        assert_eq!(
            validate_runtime(5, 5, 0, 1, 0),
            Err("max must be greater than 0".to_string())
        );
        assert_eq!(
            validate_runtime(5, 5, 10, 4, 0),
            Err("mode must be 1, 2, or 3".to_string())
        );
        assert_eq!(
            validate_runtime(5, 5, 10, 1, 4),
            Err("fuzz must be 0, 1, 2, or 3".to_string())
        );
        assert_eq!(validate_runtime(5, 5, 10, 3, 3), Ok(()));
    }

    #[test]
    fn header_syntax() {
        assert_eq!(
            parse_header("X-Token: abc"),
            Ok(("X-Token".to_string(), "abc".to_string()))
        );
        assert_eq!(
            parse_header("  Referer : http://a/b/?x=1 "),
            Ok(("Referer".to_string(), "http://a/b/?x=1".to_string()))
        );
        assert!(parse_header("X-Token").is_err());
        assert!(parse_header(" : v").is_err());
    }

    #[test]
    fn command_line_headers_override_the_config() {
        let base = vec![
            ("Cookie".to_string(), String::new()),
            ("User-Agent".to_string(), "config-ua".to_string()),
            ("Accept".to_string(), "*/*".to_string()),
        ];
        let cli = parsed(&[
            "-a",
            "cli-ua",
            "-c",
            "sid=1",
            "-H",
            "accept: text/html",
            "-H",
            "X-A: 1",
        ]);
        assert_eq!(
            cli.headers(&base).unwrap(),
            [
                ("Cookie".to_string(), "sid=1".to_string()),
                ("User-Agent".to_string(), "cli-ua".to_string()),
                ("Accept".to_string(), "text/html".to_string()),
                ("X-A".to_string(), "1".to_string()),
            ]
        );
        // Nothing given: the config as it is, in its order.
        assert_eq!(parsed(&["-u", "x"]).headers(&base).unwrap(), base);
        assert!(parsed(&["-H", "broken"]).headers(&base).is_err());
        // The last word wins, and it replaces the config's header where it stood.
        let cli = parsed(&[
            "-H",
            "user-agent: one",
            "-H",
            "USER-AGENT: two",
            "-H",
            "X-A: 1",
            "-H",
            "x-a: 2",
        ]);
        assert_eq!(
            cli.headers(&base).unwrap(),
            [
                ("Cookie".to_string(), String::new()),
                ("User-Agent".to_string(), "two".to_string()),
                ("Accept".to_string(), "*/*".to_string()),
                ("X-A".to_string(), "2".to_string()),
            ]
        );
    }

    #[test]
    fn filters_from_the_flags() {
        let cli = parsed(&["-s", "200,301", "-d", "example\\.com"]);
        assert_eq!(
            cli.status_filter().unwrap(),
            Some(StatusFilter::Codes(vec![200, 301]))
        );
        assert_eq!(
            cli.domain_rule()
                .unwrap()
                .map(|(pattern, rule)| (pattern, rule.as_str().to_string())),
            Some(("example\\.com".to_string(), "example\\.com".to_string()))
        );
        let cli = parsed(&["-s", "abc", "-d", "("]);
        assert!(cli.status_filter().unwrap_err().contains("状态码无效"));
        assert!(cli.domain_rule().unwrap_err().starts_with("-d 正则错误"));
        // `-d ""` is no filter.
        assert!(parsed(&["-d", ""]).domain_rule().unwrap().is_none());
    }

    #[test]
    fn completion_scripts() {
        for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
            let script = parsed(&["--completion", shell]).completion(shell).unwrap();
            assert!(script.contains("urlfinder-rs"), "{shell}: {script}");
        }
        assert!(parsed(&["--completion", "cmd"]).completion("cmd").is_err());
    }
}
