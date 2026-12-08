//! One run of the tool: the flags and the config file merged, the targets
//! crawled one after another, the results printed or written.
//!
//! stdout carries results only: the report, the URL list of `--urls-only`, or
//! the names of the files written with `-o`. The banner, the status lines and
//! the progress bars go to stderr, so `urlfinder-rs -u example.com > out.txt`
//! stays clean.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::Duration;

use clap::error::ErrorKind;
use indicatif::{ProgressBar, ProgressStyle};
use tokio::sync::{watch, Notify};

#[cfg(feature = "browser")]
use urlfinder_rs::browser::{Browser, BrowserOptions};
use urlfinder_rs::config::{self, Config};
use urlfinder_rs::crawler::{CrawlOptions, CrawlProgress, Crawler, ProgressCallback};
use urlfinder_rs::fuzz::{self, FuzzMode, FuzzOptions, Fuzzer};
use urlfinder_rs::model::TargetResult;
use urlfinder_rs::net::{self, ClientOptions};
use urlfinder_rs::output::style::{Stream, Style};
use urlfinder_rs::output::{self, Report, ReportMeta, ReportOptions};
use urlfinder_rs::passive::{self, Wayback};
use urlfinder_rs::rules::{Rule, RuleSet};
use urlfinder_rs::update;
use urlfinder_rs::urlx;
use urlfinder_rs::verify::{
    Limits, StatusFilter, Verifier, VerifyCallback, VerifyOptions, VerifyProgress,
};

use crate::banner;
use crate::cli::{self, Cli};

/// Exit code of a run that went through.
pub const OK: i32 = 0;
/// Bad parameters, an unusable config file, results that could not be written.
pub const ERROR: i32 = 1;
/// Stopped with Ctrl+C; what was found until then is printed all the same.
pub const INTERRUPTED: i32 = 130;

/// Between the results of `-f`, as upstream.
const SEPARATOR: &str = "----------------------------------------";

/// Request timeout of the archive's CDX API: a slower service than a target.
const CDX_TIMEOUT: Duration = Duration::from_secs(60);

/// What [`run`] comes back with: the exit code, and what has to outlive it.
pub struct Outcome {
    /// The exit code.
    pub code: i32,
    /// The run's Ctrl+C listener ([`held_ctrl_c`]), for the caller to keep
    /// until the process has exited. `None` when none could be registered -
    /// a Ctrl+C then ends the process as it would without one - or when
    /// nothing was run that needed it (`-h`, a parameter error).
    pub held: Option<Held>,
}

/// A Ctrl+C listener that is registered and never awaited.
pub type Held = Pin<Box<dyn Future<Output = std::io::Result<()>>>>;

/// The listener a run holds from its first request to the exit of the
/// process. It completes nothing; it is there for the handler's sake. On
/// Windows, tokio's console handler hands a Ctrl+C on to the system's
/// default handler whenever nobody listens - which ends the process with
/// STATUS_CONTROL_C_EXIT in place of the exit code - and nobody listens
/// between the first press and the moment the listener for the second is
/// registered, nor after the second press, while the files of `-o` are
/// still being written. A press that arrives then is swallowed here. The
/// listener is registered when the run starts and not before: a Ctrl+C
/// during the start-up still ends the process, as it does for any program.
fn held_ctrl_c() -> Option<Held> {
    let mut listener: Held = Box::pin(tokio::signal::ctrl_c());
    // Polled once, it is registered; it stays pending for good, and the
    // waker it was given is never woken.
    match listener
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Pending => Some(listener),
        Poll::Ready(_) => None,
    }
}

/// Run with `args` (without the program name); what comes back is the exit
/// code and the Ctrl+C listener the caller keeps until the process is gone.
pub async fn run<I>(args: I) -> Outcome
where
    I: IntoIterator<Item = OsString>,
{
    let args: Vec<OsString> = args.into_iter().collect();
    let cli = match Cli::parse(args.iter().cloned()) {
        Ok(cli) => cli,
        // `-h`: the banner comes first, as upstream's does. Help is served
        // before the flags are parsed, so `-h --no-banner` and `-h --no-color`
        // are read off the raw arguments.
        Err(err) if err.kind() == ErrorKind::DisplayHelp => {
            let on = |flag: &str| args.iter().any(|a| a == flag);
            print_banner(on("--no-banner"), on("--no-color"));
            let _ = err.print();
            let _ = std::io::stdout().flush();
            return Outcome::ended(OK);
        }
        Err(err) => err.exit(),
    };
    if let Some(shell) = &cli.completion {
        return match cli.completion(shell) {
            Ok(script) if emit(&script) => Outcome::ended(OK),
            Ok(_) => Outcome::ended(ERROR),
            Err(err) => {
                eprintln!("{err}");
                Outcome::ended(ERROR)
            }
        };
    }
    let ui = Ui::new(&cli);
    print_banner(cli.no_banner, cli.no_color);
    match Job::build(&cli, &ui) {
        Ok(Some(job)) => {
            // A listener from here to the exit, whatever the run comes to.
            let held = held_ctrl_c();
            let code = job.execute().await;
            Outcome { code, held }
        }
        Ok(None) => Outcome::ended(OK),
        Err(code) => Outcome::ended(code),
    }
}

impl Outcome {
    /// A run that ended before it needed a listener.
    fn ended(code: i32) -> Outcome {
        Outcome { code, held: None }
    }
}

/// `参数错误: ...`, exit code 1, like upstream.
fn parameter(err: impl std::fmt::Display) -> i32 {
    eprintln!("参数错误: {err}");
    ERROR
}

/// The banner on stderr (`--no-banner` skips it, `--no-color` plainens it).
fn print_banner(quiet: bool, plain: bool) {
    if quiet {
        return;
    }
    let style = if plain {
        Style::plain()
    } else {
        Style::detect(Stream::Stderr)
    };
    eprint!("{}", banner::render(env!("CARGO_PKG_VERSION"), &style));
}

/// What a run says about itself; all of it on stderr.
#[derive(Clone)]
struct Ui {
    /// Bars are wanted (`--no-progress` not given) and stderr can take them.
    progress: bool,
    verbose: bool,
}

impl Ui {
    fn new(cli: &Cli) -> Ui {
        Ui {
            progress: !cli.no_progress && std::io::stderr().is_terminal(),
            verbose: cli.verbose,
        }
    }

    /// A status line, like upstream's `Spider OK`.
    fn status(&self, text: impl std::fmt::Display) {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{text}");
    }
}

/// The progress indicator of one phase (crawl, validation, fuzzing), on
/// stderr. `Start N ...` is announced either way; the bar itself only when
/// stderr is a terminal and `--no-progress` was not given.
#[derive(Clone)]
struct Progress(Arc<Phase>);

struct Phase {
    ui: Ui,
    label: &'static str,
    announced: AtomicBool,
    /// A spinner for the crawl, a bar of `total` steps for the other phases.
    bar: Mutex<Option<ProgressBar>>,
}

impl Progress {
    fn new(ui: &Ui, label: &'static str) -> Progress {
        Progress(Arc::new(Phase {
            ui: ui.clone(),
            label,
            announced: AtomicBool::new(false),
            bar: Mutex::new(None),
        }))
    }

    /// Callback of the crawl: a spinner counting what was found.
    fn crawl(&self) -> ProgressCallback {
        let phase = Arc::clone(&self.0);
        Arc::new(move |progress| phase.on_crawl(progress))
    }

    /// Callback of the verification's and the fuzzing's requests.
    fn steps(&self) -> VerifyCallback {
        let phase = Arc::clone(&self.0);
        Arc::new(move |progress| phase.on_steps(progress))
    }

    /// A spinner with a fixed message, for a phase that reports no steps.
    fn spin(&self, message: &'static str) {
        self.0.spin(message);
    }

    /// Announce `total` steps unless the callback did already.
    fn announce(&self, total: usize) {
        self.0.announce(total);
    }

    /// Remove the indicator: what follows are status lines and results.
    fn finish(&self) {
        if let Some(bar) = self.0.bar.lock().unwrap_or_else(|e| e.into_inner()).take() {
            bar.finish_and_clear();
        }
    }
}

impl Phase {
    fn announce(&self, total: usize) {
        if !self.announced.swap(true, Ordering::SeqCst) {
            self.ui.status(format!("Start {total} {}...", self.label));
        }
    }

    fn on_crawl(&self, progress: CrawlProgress) {
        let mut slot = self.bar.lock().unwrap_or_else(|e| e.into_inner());
        let bar = slot.get_or_insert_with(|| self.spinner());
        bar.set_message(format!(
            "Spider: {} fetched, {} queued, {} links",
            progress.done, progress.queued, progress.links
        ));
    }

    fn spin(&self, message: &'static str) {
        let mut slot = self.bar.lock().unwrap_or_else(|e| e.into_inner());
        slot.get_or_insert_with(|| self.spinner())
            .set_message(message);
    }

    /// A spinner, drawn only when progress is wanted.
    fn spinner(&self) -> ProgressBar {
        let bar = if self.ui.progress {
            ProgressBar::new_spinner()
        } else {
            ProgressBar::hidden()
        };
        bar.set_style(bar_style("{spinner} {wide_msg}"));
        bar.enable_steady_tick(Duration::from_millis(150));
        bar
    }

    fn on_steps(&self, progress: VerifyProgress) {
        self.announce(progress.total);
        let mut slot = self.bar.lock().unwrap_or_else(|e| e.into_inner());
        let bar = slot.get_or_insert_with(|| {
            let bar = if self.ui.progress {
                ProgressBar::new(progress.total.max(1) as u64)
            } else {
                ProgressBar::hidden()
            };
            bar.set_style(bar_style("{wide_bar} {pos}/{len} {msg}"));
            bar.set_message(self.label);
            bar
        });
        bar.set_position(progress.done as u64);
    }
}

/// ASCII bar characters: every Windows console can draw them.
fn bar_style(template: &str) -> ProgressStyle {
    ProgressStyle::with_template(template)
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .progress_chars("=>-")
}

/// `Validate OK`, and `Validate OK (3 failed)` when requests failed: a
/// count that is not zero shows whether or not `-v` was given.
fn phase_ok(label: &str, failed: usize) -> String {
    if failed > 0 {
        format!("{label} ({failed} failed)")
    } else {
        label.to_string()
    }
}

/// Where the targets come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// `-u`
    One,
    /// `-f`: one result per line, separated by a rule.
    Separate,
    /// `-ff`: every line is one result.
    Merged,
}

/// `--passive`: the archive asked after every crawl, with a client of its
/// own timeout.
struct PassiveStep {
    wayback: Wayback,
    client: net::Client,
}

/// The HTTP side of one target: a client of its own, and the crawler and
/// archive client made from it. The connections a target opens go with its
/// session when the target is over, instead of idling in the pool of the
/// whole run: a run over a thousand targets never holds a thousand targets'
/// connections open.
struct Session {
    client: net::Client,
    crawler: Crawler,
    passive: Option<PassiveStep>,
}

/// A page of `-o`, in the order the run produced it.
enum Page {
    /// One target's report, in every destination format.
    Files {
        report: Box<Report>,
        target: String,
        generated: String,
        site: String,
    },
    /// The rule between the results of `-f`.
    Separator,
}

/// `-o` in a thread of its own: the files of one target are written while
/// the next one is crawled, which they used to hold up for a few
/// milliseconds each. What stdout gets goes through the same channel, so
/// it keeps its order and stays exact: a file is named once it is written,
/// a failed one is not named, and the rule follows the target's files.
struct Writer {
    tx: mpsc::Sender<Page>,
    /// stdout is gone (`| head`).
    gone: Arc<AtomicBool>,
    handle: thread::JoinHandle<usize>,
}

impl Writer {
    fn new(o: String, tool: String) -> Writer {
        let (tx, rx) = mpsc::channel::<Page>();
        let gone = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&gone);
        let handle = thread::spawn(move || {
            let mut failed = 0;
            for page in rx {
                match page {
                    Page::Files {
                        report,
                        target,
                        generated,
                        site,
                    } => {
                        let meta = ReportMeta {
                            target: &target,
                            tool: &tool,
                            generated: &generated,
                        };
                        failed += write_files(&report, &meta, &o, &site);
                    }
                    Page::Separator => {
                        if !emit(&format!("{SEPARATOR}\n")) {
                            flag.store(true, Ordering::Relaxed);
                        }
                    }
                }
            }
            failed
        });
        Writer { tx, gone, handle }
    }

    fn page(&self, page: Page) {
        // A writer that is gone (it panicked, and said so) loses the page:
        // `finish` turns that into a failed run.
        let _ = self.tx.send(page);
    }

    fn stdout_gone(&self) -> bool {
        self.gone.load(Ordering::Relaxed)
    }

    /// Wait for the files; the count that could not be written.
    fn finish(self) -> usize {
        // Closing the channel ends the writer's loop once it is through.
        drop(self.tx);
        self.handle.join().unwrap_or(1)
    }
}

/// A run ready to go: everything the targets share.
struct Job {
    /// The run's client: every target gets one over a pool of its own
    /// ([`Job::session`]).
    client: net::Client,
    /// The run's crawler; a session gets it over the target's client.
    crawler: Crawler,
    /// The rules the crawler was given, for `--passive`.
    rules: Arc<RuleSet>,
    /// `-m`
    mode: u8,
    concurrency: usize,
    host_concurrency: usize,
    /// `risks` of the config, for `-m 3`.
    risks: Vec<String>,
    /// `jsFuzzPath` of the config, for the `-s` step.
    js_fuzz_path: Vec<String>,
    /// `-s`
    status: Option<StatusFilter>,
    /// `-z`
    fuzz: Option<FuzzMode>,
    /// `--passive`: the archive asked after every crawl, with a client of its
    /// own timeout; a session gets it over the target's pool.
    passive: Option<PassiveStep>,
    /// `--check-update`: the ask for a newer release, made once by `execute`
    /// before the first target is touched.
    update: Option<update::Checker>,
    /// `--browser`: how the browser is found and run; started by `execute`.
    #[cfg(feature = "browser")]
    browser: Option<BrowserOptions>,
    /// `--unique`
    unique: bool,
    /// `-d`: the pattern and the compiled rule.
    only: Option<(String, Rule)>,
    /// `-o`, unless `--urls-only` puts the list on stdout.
    writer: Option<Writer>,
    urls_only: bool,
    targets: Vec<String>,
    layout: Layout,
    ui: Ui,
    out_style: Style,
    /// Targets that could not be scanned, reports that could not be written.
    failures: usize,
}

impl Job {
    /// Merge the flags with the config file and read the targets. `Ok(None)`
    /// ends the run with exit code 0 before anything is scanned (`-i` without
    /// a config file); `Err(code)` comes with the message already printed.
    fn build(cli: &Cli, ui: &Ui) -> Result<Option<Job>, i32> {
        let config = match load_config(cli.config.as_deref())? {
            Some(config) => config,
            None => return Ok(None),
        };
        for notice in &config.notices {
            eprintln!("配置提示: {notice}");
        }
        if ui.verbose {
            eprintln!("配置来源: {}", config.source_name());
        }
        if cli.url.is_none() && cli.file.is_none() && cli.merged_file.is_none() {
            eprintln!("至少使用 -u -f -ff 指定一个url");
            return Err(ERROR);
        }

        // An explicit flag beats the config file, which beats the defaults.
        let thread = cli.threads.unwrap_or(config.thread as i64);
        let timeout = cli.timeout.unwrap_or(config.timeout as i64);
        let max = cli
            .max
            .unwrap_or(i64::try_from(config.max).unwrap_or(i64::MAX));
        let host_concurrency = cli.host_concurrency.unwrap_or(thread);
        if let Err(err) = cli::validate_runtime(thread, timeout, max, cli.mode, cli.fuzz) {
            return Err(parameter(err));
        }
        if host_concurrency < 1 {
            return Err(parameter("host-concurrency must be greater than 0"));
        }
        if cli.max_body == 0 {
            return Err(parameter("--max-body must be greater than 0"));
        }
        let status = cli.status_filter().map_err(|e| parameter(&e))?;
        let fuzz = FuzzMode::parse(cli.fuzz).map_err(|e| parameter(&e))?;
        if !fuzz.is_off() && status.is_none() {
            return Err(parameter("-z 需要与 -s 一起使用"));
        }
        let only = cli.domain_rule().map_err(|e| parameter(&e))?;
        // `--cdx` is the address of `--passive`'s archive: it names nothing alone.
        let wayback = if cli.cdx.is_some() && !cli.passive {
            return Err(parameter("--cdx 需要与 --passive 一起使用"));
        } else if cli.passive {
            Some(
                match cli.cdx.as_deref() {
                    Some(address) => Wayback::new(address),
                    None => Ok(Wayback::default()),
                }
                .map_err(parameter)?,
            )
        } else {
            None
        };
        let base = match cli.base_url.as_deref().map(str::trim) {
            Some(b) if !b.is_empty() => Some(b.to_string()),
            _ => None,
        };
        if base
            .as_deref()
            .is_some_and(|b| urlx::normalize(b).is_none())
        {
            return Err(parameter(
                "-b baseurl 需要是完整的 URL, 如 https://example.com/app/",
            ));
        }
        let headers = cli.headers(&config.headers).map_err(|e| parameter(&e))?;

        let proxy = cli
            .proxy
            .clone()
            .filter(|p| !p.trim().is_empty())
            .or_else(|| (!config.proxy.is_empty()).then(|| config.proxy.clone()));
        // `--browser` renders pages with their scripts: an extended pass, so
        // it has no place next to `--no-extra-rules`. The browser is asked
        // for what the plain client sends and connects through.
        #[cfg(feature = "browser")]
        let browser = if cli.browser {
            if cli.no_extra_rules {
                return Err(parameter(
                    "--browser 不能与 --no-extra-rules 一起使用: 渲染属于扩展功能",
                ));
            }
            Some(BrowserOptions {
                path: cli.browser_path.clone(),
                wait: Duration::from_millis(cli.browser_wait),
                user_agent: headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
                    .map(|(_, value)| value.clone()),
                proxy: proxy.clone(),
                verify_tls: cli.verify_tls,
            })
        } else if cli.browser_path.is_some() {
            return Err(parameter("--browser-path 需要与 --browser 一起使用"));
        } else {
            None
        };

        let client = net::Client::new(ClientOptions {
            timeout: Duration::from_secs(timeout as u64),
            proxy: proxy.clone(),
            verify_tls: cli.verify_tls,
            retries: cli.retry,
            max_body: cli.max_body.saturating_mul(1024 * 1024),
            headers,
            pool_idle_per_host: thread as usize,
            ..ClientOptions::default()
        })
        .map_err(|err| {
            let hint = if proxy.is_some() {
                " (请检查 -x 代理地址)"
            } else {
                ""
            };
            eprintln!("HTTP 客户端初始化失败: {err:#}{hint}");
            ERROR
        })?;
        // The archive is asked with the same client, proxy included, only
        // more patiently.
        let passive = match wayback {
            Some(wayback) => Some(PassiveStep {
                wayback,
                client: client.with_timeout(CDX_TIMEOUT).map_err(|err| {
                    eprintln!("HTTP 客户端初始化失败 (CDX): {err:#}");
                    ERROR
                })?,
            }),
            None => None,
        };
        // The update check asks with the run's proxy and nothing else of
        // the run's client (`update::client_options`).
        let update = if cli.check_update {
            match net::Client::new(update::client_options(proxy.as_deref())) {
                Ok(client) => Some(update::Checker::new(client)),
                Err(err) => {
                    eprintln!("HTTP 客户端初始化失败 (更新检查): {err:#}");
                    return Err(ERROR);
                }
            }
        } else {
            None
        };

        let (targets, layout) = read_targets(cli)?;
        if targets.is_empty() {
            eprintln!("目标列表为空");
            return Err(ERROR);
        }

        let mode = cli.mode as u8;
        let rules = Arc::new(config.rules);
        let crawler = Crawler::new(
            client.clone(),
            Arc::clone(&rules),
            CrawlOptions {
                mode,
                url_steps: config.url_steps as u8,
                js_steps: config.js_steps as u8,
                max: max as usize,
                base,
                only: only.as_ref().map(|(pattern, _)| pattern.clone()),
                risks: config.risks.clone(),
                map_sources: cli.map_sources,
                concurrency: thread as usize,
                host_concurrency: host_concurrency as usize,
            },
            !cli.no_extra_rules,
        )
        .map_err(parameter)?;

        Ok(Some(Job {
            client,
            crawler,
            rules,
            mode,
            concurrency: thread as usize,
            host_concurrency: host_concurrency as usize,
            risks: config.risks,
            js_fuzz_path: config.js_fuzz_path,
            status,
            fuzz: (!fuzz.is_off()).then_some(fuzz),
            passive,
            update,
            #[cfg(feature = "browser")]
            browser,
            unique: cli.unique,
            only,
            writer: match (&cli.output, cli.urls_only) {
                (Some(path), false) => Some(Writer::new(
                    path.to_string_lossy().into_owned(),
                    format!("URLFinder-rs {}", env!("CARGO_PKG_VERSION")),
                )),
                _ => None,
            },
            urls_only: cli.urls_only,
            targets,
            layout,
            ui: ui.clone(),
            out_style: if cli.no_color {
                Style::plain()
            } else {
                Style::detect(Stream::Stdout)
            },
            failures: 0,
        }))
    }

    /// The HTTP side of one target: the run's client, crawler and archive
    /// client over pools of their own.
    fn session(&self) -> anyhow::Result<Session> {
        let client = self.client.with_new_pool()?;
        Ok(Session {
            crawler: self.crawler.clone().with_client(client.clone()),
            passive: match &self.passive {
                Some(step) => Some(PassiveStep {
                    wayback: step.wayback.clone(),
                    client: step.client.with_new_pool()?,
                }),
                None => None,
            },
            client,
        })
    }

    #[cfg_attr(not(feature = "browser"), allow(unused_mut))]
    async fn execute(mut self) -> i32 {
        // `--check-update`: said before anything else of the run, whatever
        // it comes to, and where it changes nothing if it comes to nothing.
        if let Some(checker) = &self.update {
            self.check_update(checker).await;
        }
        // The browser is started here rather than in `build`: starting it
        // needs the runtime, and one serves every target of the run.
        #[cfg(feature = "browser")]
        let browser = match self.start_browser().await {
            Ok(browser) => browser,
            Err(code) => return code,
        };
        // The first Ctrl+C ends the run gracefully, a second one ends it now,
        // dropping `scan_all` where it stands. Both leave through `run`, the
        // program's one exit, which shuts the runtime down first.
        let (stop_tx, stop) = watch::channel(false);
        let again = Arc::new(Notify::new());
        let pressed = again.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok()
                && stop_tx.send(true).is_ok()
                && tokio::signal::ctrl_c().await.is_ok()
            {
                pressed.notify_one();
            }
        });
        let code = self.until_stopped(stop, &again).await;
        // However the run ended, the browser ends with it.
        #[cfg(feature = "browser")]
        if let Some(browser) = browser {
            browser.close().await;
        }
        code
    }

    /// `--check-update`: the latest release asked for and reported on
    /// stderr. A check that fails is reported the same way and goes no
    /// further: it is not the scan that failed.
    async fn check_update(&self, checker: &update::Checker) {
        let current = env!("CARGO_PKG_VERSION");
        match checker.check(current).await {
            Ok(update::Status::Outdated(release)) => {
                self.ui
                    .status(format!("新版本可用: {} (当前 {current})", release.version));
                self.ui.status(format_args!("下载: {}", release.url));
            }
            Ok(update::Status::Current) => {
                self.ui.status(format!("已是最新版本 ({current})"));
            }
            Err(err) => self.ui.status(format!("检查更新失败: {err}")),
        }
    }

    /// `--browser`: start the browser and hand it to the crawler; `Ok(None)`
    /// without the flag, `Err(code)` with the message shown.
    #[cfg(feature = "browser")]
    async fn start_browser(&mut self) -> Result<Option<Arc<Browser>>, i32> {
        let Some(options) = self.browser.take() else {
            return Ok(None);
        };
        match Browser::launch(options).await {
            Ok(browser) => {
                if let Some(version) = browser.version().await {
                    self.ui.status(format!("Browser: {version}"));
                }
                self.crawler = self.crawler.clone().with_browser(Arc::clone(&browser));
                Ok(Some(browser))
            }
            Err(err) => {
                self.ui.status(err);
                Err(ERROR)
            }
        }
    }

    /// The run of [`scan_all`](Self::scan_all), cut short by the second
    /// Ctrl+C: what comes first decides the exit code.
    async fn until_stopped(mut self, mut stop: watch::Receiver<bool>, again: &Notify) -> i32 {
        tokio::select! {
            // A run that is over is not cut short by a press that came late.
            biased;
            code = self.scan_all(&mut stop) => code,
            _ = again.notified() => INTERRUPTED,
        }
    }

    /// The targets in the layout asked for, and the exit code they add up to.
    async fn scan_all(&mut self, stop: &mut watch::Receiver<bool>) -> i32 {
        if self.layout == Layout::Merged {
            let seeds = self.seeds().await;
            if !seeds.is_empty() {
                match self.session() {
                    Ok(session) => {
                        let result = self.scan(&session, seeds[0].as_str(), &seeds, stop).await;
                        self.report(&result);
                    }
                    Err(err) => {
                        self.ui.status(format!("HTTP 客户端初始化失败: {err:#}"));
                        self.failures += 1;
                    }
                }
            }
        } else {
            for index in 0..self.targets.len() {
                if *stop.borrow() || self.stdout_gone() {
                    break;
                }
                let input = self.targets[index].clone();
                match self.one(&input, stop).await {
                    Ok(true) => {}
                    // No stdout left (`| head`): nothing more to show.
                    Ok(false) => break,
                    Err(err) => {
                        self.ui.status(format!("目标 {input}: {err}"));
                        self.failures += 1;
                    }
                }
                if self.layout == Layout::Separate {
                    match self.writer.as_ref() {
                        // Through the writer, after the target's files.
                        Some(writer) => writer.page(Page::Separator),
                        None => {
                            if !emit(&format!("{SEPARATOR}\n")) {
                                break;
                            }
                        }
                    }
                }
            }
        }
        // The files of `-o` are waited for: they decide the exit code.
        if let Some(writer) = self.writer.take() {
            self.failures += writer.finish();
        }
        if *stop.borrow() {
            INTERRUPTED
        } else if self.failures > 0 {
            ERROR
        } else {
            OK
        }
    }

    /// One target of the separate layout: found, scanned and reported over a
    /// session of its own, which goes with it. `Err`: what could not be done.
    /// `Ok(false)`: no stdout left (`| head`).
    async fn one(&mut self, input: &str, stop: &mut watch::Receiver<bool>) -> Result<bool, String> {
        let session = self
            .session()
            .map_err(|err| format!("HTTP 客户端初始化失败: {err:#}"))?;
        let target = net::normalize_target(&session.client, input).await?;
        self.ui.status(format!("Target URL: {target}"));
        let result = self
            .scan(&session, &target, std::slice::from_ref(&target), stop)
            .await;
        Ok(self.report(&result))
    }

    /// `-ff`: the targets with their protocol found, each announced.
    async fn seeds(&mut self) -> Vec<String> {
        let mut seeds = Vec::new();
        for input in self.targets.clone() {
            // A client of the target's own: the probe's connection goes with it.
            let found = match self.client.with_new_pool() {
                Ok(client) => net::normalize_target(&client, &input).await,
                Err(err) => Err(format!("HTTP 客户端初始化失败: {err:#}")),
            };
            match found {
                Ok(target) => {
                    self.ui.status(format!("Target URL: {target}"));
                    seeds.push(target);
                }
                Err(err) => {
                    self.ui.status(format!("目标 {input}: {err}"));
                    self.failures += 1;
                }
            }
        }
        seeds
    }

    /// Crawl `seeds` into one result; `--passive` adds what the archive holds
    /// and `--unique` keeps one link per endpoint; with `-s` the links are
    /// verified, with `-z` the directories fuzzed afterwards.
    async fn scan(
        &self,
        session: &Session,
        target: &str,
        seeds: &[String],
        stop: &mut watch::Receiver<bool>,
    ) -> TargetResult {
        let progress = Progress::new(&self.ui, "Spider");
        let crawler = session.crawler.clone().with_progress(progress.crawl());
        let mut result = crawler.crawl(target, seeds, stop).await;
        progress.finish();
        // A count of failed documents is shown whether or not `-v` was
        // given: a target that came back short should not look whole. With
        // `-v` it comes with the documents crawled; when there is nothing
        // else to show, the last failure says why.
        let status = match (self.ui.verbose, result.errors) {
            (true, _) => format!(
                "Spider OK ({} documents, {} failed)",
                result.crawled, result.errors
            ),
            (false, 0) => "Spider OK".to_string(),
            (false, failed) => format!("Spider OK ({failed} failed)"),
        };
        self.ui.status(status);
        if let Some(error) = &result.error {
            if self.ui.verbose || result.is_empty() {
                self.ui.status(format!("  {error}"));
            }
        }
        if result.interrupted || *stop.borrow() {
            return result;
        }
        if let Some(step) = &session.passive {
            self.collect_archived(step, seeds, &mut result, stop).await;
            if result.interrupted || *stop.borrow() {
                return result;
            }
        }
        if self.unique {
            let before = result.links.len();
            let dropped = result.unique_endpoints();
            self.ui.status(format!(
                "Unique OK ({before} -> {}, 合并 {dropped})",
                result.links.len()
            ));
        }

        let Some(filter) = &self.status else {
            return result;
        };
        // Script directories are probe targets as well: they get a status
        // like every other link.
        fuzz::add_script_candidates(&mut result, &self.js_fuzz_path);
        let progress = Progress::new(&self.ui, "Validate");
        let limits = Limits {
            concurrency: self.concurrency,
            host_concurrency: self.host_concurrency,
        };
        let failed = Verifier::new(
            &session.client,
            VerifyOptions {
                filter: filter.clone(),
                mode: self.mode,
                risks: self.risks.clone(),
                concurrency: limits.concurrency,
                host_concurrency: limits.host_concurrency,
            },
        )
        .with_progress(progress.steps())
        .run(&mut result, stop)
        .await;
        progress.finish();
        progress.announce(0);
        self.ui.status(phase_ok("Validate OK", failed));
        if result.interrupted || *stop.borrow() {
            return result;
        }

        if let Some(mode) = self.fuzz {
            let progress = Progress::new(&self.ui, "Fuzz");
            let opts = FuzzOptions {
                mode,
                filter: filter.clone(),
                crawl_mode: self.mode,
                risks: self.risks.clone(),
                only: self.crawler.options().only.clone(),
                limits,
            };
            match Fuzzer::new(&session.client, opts) {
                Ok(fuzzer) => {
                    let fuzzed = fuzzer
                        .with_progress(progress.steps())
                        .run(&mut result, target, stop)
                        .await;
                    progress.finish();
                    progress.announce(0);
                    self.ui.status(phase_ok("Fuzz OK", fuzzed.failed));
                    if fuzzed.truncated {
                        self.ui.status(format!(
                            "注: fuzz 候选超过 {} 个, 已截断",
                            fuzz::MAX_CANDIDATES
                        ));
                    }
                }
                Err(err) => self.ui.status(format!("跳过 fuzz: {err}")),
            }
        }
        result
    }

    /// `--passive`: what the archive holds for the hosts of `seeds` (one for
    /// a target, every target of `-ff`), added to the links of the crawl
    /// under the same blacklists, `-d` and `-max`. An archive that does not
    /// answer costs a line on stderr, not the run.
    async fn collect_archived(
        &self,
        step: &PassiveStep,
        seeds: &[String],
        result: &mut TargetResult,
        stop: &mut watch::Receiver<bool>,
    ) {
        let max = self.crawler.options().max;
        if result.links.len() >= max {
            self.ui.status("Passive 跳过: 链接数已达 -max 上限");
            return;
        }
        let progress = Progress::new(&self.ui, "Passive");
        progress.spin("Passive: 查询 Wayback 存档...");
        let only = self.only.as_ref().map(|(_, rule)| rule);
        let mut asked: HashSet<String> = HashSet::new();
        let (mut returned, mut added, mut answered) = (0, 0, 0);
        let mut capped = false;
        let mut failed = Vec::new();
        for seed in seeds {
            if result.links.len() >= max {
                break;
            }
            // `-ff` may list a host twice; the archive is asked once.
            let Some(host) = urlx::host_with_port(seed).map(|h| h.to_ascii_lowercase()) else {
                continue;
            };
            if !asked.insert(host.clone()) {
                continue;
            }
            match step
                .wayback
                .collect(&step.client, seed, passive::MAX_LIMIT, stop)
                .await
            {
                Ok(archived) => {
                    answered += 1;
                    returned += archived.urls.len();
                    capped |= archived.capped;
                    added += passive::merge(
                        result,
                        &self.rules,
                        &archived,
                        passive::MergeOptions { only, max },
                    );
                }
                Err(err) => failed.push((host, err.to_string())),
            }
            if *stop.borrow() {
                break;
            }
        }
        progress.finish();
        if *stop.borrow() {
            result.interrupted = true;
            return;
        }
        // Some host answering is a success, the failures listed after it;
        // none answering is the archive's doing, and only that is said.
        if answered > 0 || failed.is_empty() {
            let mut line = format!("Passive OK (Wayback: 返回 {returned}, 新增 {added}");
            if capped {
                line.push_str(", 可能有更多");
            }
            if self.ui.verbose {
                let hosts: Vec<&str> = asked.iter().map(String::as_str).collect();
                line.push_str(&format!(", 查询 {}", hosts.join(" ")));
            }
            line.push(')');
            self.ui.status(line);
        }
        for (host, err) in failed {
            self.ui.status(format!("Passive 失败 ({host}): {err}"));
        }
    }

    /// Print the result, or hand it to the `-o` writer. `false`: stdout is
    /// gone.
    fn report(&mut self, result: &TargetResult) -> bool {
        if result.is_empty() {
            self.ui.status("未获取到数据");
            return true;
        }
        let only = self
            .only
            .as_ref()
            .map(|(pattern, rule)| (pattern.as_str(), rule));
        let report = Report::build(
            result,
            ReportOptions {
                verified: self.status.is_some(),
                fuzzed: self.fuzz.is_some(),
                only,
            },
        );
        let Some(writer) = self.writer.as_ref() else {
            let text = output::render_console(&report, &self.out_style, self.urls_only);
            return emit(&text);
        };
        writer.page(Page::Files {
            report: Box::new(report),
            target: result.target.clone(),
            generated: output::utc_now(),
            site: urlx::host_with_port(&result.target).unwrap_or_else(|| result.host.clone()),
        });
        true
    }

    /// `-o`: whether the writer found stdout gone.
    fn stdout_gone(&self) -> bool {
        self.writer.as_ref().is_some_and(Writer::stdout_gone)
    }
}

/// The config file of `-i`, if any. `Ok(None)`: the file was missing, the
/// default one was written and the run is over (exit code 0).
fn load_config(path: Option<&Path>) -> Result<Option<Config>, i32> {
    let Some(path) = path else {
        return Ok(Some(Config::builtin()));
    };
    if path.exists() {
        return Config::load(path).map(Some).map_err(|err| {
            eprintln!("配置文件错误: {err:#}");
            ERROR
        });
    }
    // `-i` without a file: write the default config, as upstream, and stop.
    match fs::write(path, config::default_yaml()) {
        Ok(()) => {
            eprintln!("未找到配置文件, 已创建默认配置: {}", path.display());
            Ok(None)
        }
        Err(err) => {
            eprintln!("创建配置文件 {} 失败: {err}", path.display());
            Err(ERROR)
        }
    }
}

/// What to scan: `-f` first, then `-ff`, then `-u`, in the order upstream
/// picks them.
fn read_targets(cli: &Cli) -> Result<(Vec<String>, Layout), i32> {
    let (file, layout) = match (&cli.file, &cli.merged_file) {
        (Some(file), _) => (file, Layout::Separate),
        (None, Some(file)) => (file, Layout::Merged),
        (None, None) => return Ok((vec![cli.url.clone().unwrap_or_default()], Layout::One)),
    };
    if cli.url.is_some() {
        eprintln!(
            "同时指定了 -u 与 {}: 只扫描文件",
            if layout == Layout::Merged {
                "-ff"
            } else {
                "-f"
            }
        );
    }
    let bytes = if file == Path::new("-") {
        let mut bytes = Vec::new();
        if std::io::stdin().lock().read_to_end(&mut bytes).is_err() {
            eprintln!("无法读取标准输入");
            return Err(ERROR);
        }
        bytes
    } else {
        match fs::read(file) {
            Ok(bytes) => bytes,
            Err(err) => {
                eprintln!("无法读取目标文件 {}: {err}", file.display());
                return Err(ERROR);
            }
        }
    };
    // Decoded leniently: an ASCII URL list in a GBK file still works.
    Ok((lines_of(&String::from_utf8_lossy(&bytes)), layout))
}

/// The targets of a file: one per line, trimmed, empty lines skipped
/// (upstream also drops lines shorter than six characters).
fn lines_of(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// Results to stdout. `false`: stdout is gone (`| head`), nothing more to print.
fn emit(text: &str) -> bool {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|_| out.flush())
        .is_ok()
}

/// `-o`: write the report in every destination format and name each file on
/// stdout, as upstream; the count of files that could not be written.
fn write_files(report: &Report, meta: &ReportMeta, o: &str, site: &str) -> usize {
    let mut failed = 0;
    for (format, path) in output::destinations(o, site) {
        if let Err(err) = write(&path, &format.render(report, meta)) {
            eprintln!("写入 {} 失败: {err}", path.display());
            failed += 1;
            continue;
        }
        let js = report.js.len() + report.js_other.len();
        let urls = report.url.len() + report.url_other.len();
        emit(&format!("{js}JS + {urls}URL --> {}\n", path.display()));
    }
    failed
}

/// One report file, its directories created.
fn write(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use urlfinder_rs::model::{InfoHit, InfoRecord, Link, LinkKind};
    use urlfinder_rs::output::Format;

    fn build(args: &[&str]) -> Result<Option<Job>, i32> {
        let cli = Cli::parse(args.iter().map(OsString::from)).unwrap();
        Job::build(&cli, &Ui::new(&cli))
    }

    /// The exit code of a run built from `args`.
    fn code(args: &[&str]) -> i32 {
        build(args).err().unwrap_or(OK)
    }

    #[test]
    fn lines_of_a_target_file() {
        assert_eq!(
            lines_of(" a.com\r\n\n  https://b.com/x  \n\n"),
            ["a.com", "https://b.com/x"]
        );
        assert_eq!(lines_of(" \n\n"), Vec::<String>::new());
        assert_eq!(lines_of("a.com"), ["a.com"]);
    }

    #[test]
    fn bad_parameters_stop_before_scanning() {
        assert_eq!(code(&[]), ERROR);
        assert_eq!(code(&["-t", "0", "-u", "https://a.com"]), ERROR);
        assert_eq!(code(&["-u", "https://a.com", "-m", "4"]), ERROR);
        assert_eq!(code(&["-u", "https://a.com", "-z", "9"]), ERROR);
        assert_eq!(code(&["-u", "https://a.com", "-z", "1"]), ERROR);
        assert_eq!(code(&["-u", "https://a.com", "-s", "nope"]), ERROR);
        assert_eq!(code(&["-u", "https://a.com", "-d", "("]), ERROR);
        assert_eq!(code(&["-u", "https://a.com", "-b", "example.com"]), ERROR);
        assert_eq!(code(&["-u", "https://a.com", "-H", "broken"]), ERROR);
        assert_eq!(code(&["-u", "https://a.com", "--max-body", "0"]), ERROR);
        assert_eq!(
            code(&["-u", "https://a.com", "--host-concurrency", "0"]),
            ERROR
        );
        // A file that cannot be read.
        assert_eq!(code(&["-f", "no-such-dir/no-such-file.txt"]), ERROR);
        // `--cdx` is `--passive`'s, and it has to be an address.
        assert_eq!(
            code(&["-u", "https://a.com", "--cdx", "http://a.test/cdx"]),
            ERROR
        );
        assert_eq!(
            code(&["-u", "https://a.com", "--passive", "--cdx", "a.test"]),
            ERROR
        );
        assert_eq!(
            code(&[
                "-u",
                "https://a.com",
                "--passive",
                "--cdx",
                "http://a.test/cdx?x=1"
            ]),
            ERROR
        );
        // Sound arguments build a run.
        assert_eq!(code(&["-u", "https://a.com", "-s", "all", "-z", "1"]), OK);
    }

    #[test]
    fn passive_asks_the_archive_named() {
        // Nothing said: the Internet Archive's, with a timeout of its own.
        let job = build(&["-u", "https://a.com", "--passive"])
            .unwrap()
            .unwrap();
        let step = job.passive.as_ref().unwrap();
        assert_eq!(step.wayback.address(), passive::DEFAULT_CDX);
        assert_eq!(step.client.options().timeout, CDX_TIMEOUT);
        assert_eq!(
            job.client.options().timeout,
            ClientOptions::default().timeout
        );
        // A self-hosted CDX, as given.
        let job = build(&[
            "-u",
            "https://a.com",
            "--passive",
            "--cdx",
            " http://127.0.0.1:8080/cdx/ ",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            job.passive.as_ref().unwrap().wayback.address(),
            "http://127.0.0.1:8080/cdx/"
        );
        // Without `--passive`, no archive at all.
        let job = build(&["-u", "https://a.com"]).unwrap().unwrap();
        assert!(job.passive.is_none());
    }

    /// A session is the run's client, crawler and archive client over pools
    /// of their own.
    #[test]
    fn a_session_is_the_run_over_pools_of_its_own() {
        let job = build(&["-u", "http://a.com", "--passive"])
            .unwrap()
            .unwrap();
        let session = job.session().unwrap();
        assert_eq!(session.client.options(), job.client.options());
        assert_eq!(session.crawler.options().max, job.crawler.options().max);
        let step = session.passive.as_ref().unwrap();
        assert_eq!(
            step.wayback.address(),
            job.passive.as_ref().unwrap().wayback.address()
        );
        assert_eq!(step.client.options().timeout, CDX_TIMEOUT);

        let job = build(&["-u", "http://a.com"]).unwrap().unwrap();
        assert!(job.session().unwrap().passive.is_none());
    }

    /// `run` comes back with the Ctrl+C listener of a run, for `main` to
    /// keep until the exit; what ended before a run started has none.
    #[tokio::test]
    async fn a_run_comes_back_with_the_listener_main_keeps() {
        let help = run(["-h", "--no-banner"].map(OsString::from)).await;
        assert_eq!((help.code, help.held.is_some()), (OK, false));
        // A port nothing listens on: the run gets as far as asking.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let job = run([
            OsString::from("-u"),
            format!("http://127.0.0.1:{port}/").into(),
            OsString::from("--no-banner"),
        ]
        .into_iter())
        .await;
        assert!(
            job.held.is_some(),
            "the listener of a run, code {}",
            job.code
        );
    }

    #[test]
    fn flags_merge_over_the_config() {
        let job = build(&[
            "-u",
            "https://a.com",
            "-z",
            "2",
            "-s",
            "200",
            "-t",
            "7",
            "-d",
            "a\\.com",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(job.mode, 1);
        assert_eq!((job.concurrency, job.host_concurrency), (7, 7));
        assert_eq!(job.status, Some(StatusFilter::Codes(vec![200])));
        assert_eq!(job.fuzz, Some(FuzzMode::Combine));
        assert_eq!(job.only.as_ref().map(|(p, _)| p.as_str()), Some("a\\.com"));
        assert_eq!(job.crawler.options().max, config::DEFAULT_MAX);

        // The built-in values where nothing was said.
        let job = build(&["-u", "https://a.com"]).unwrap().unwrap();
        assert_eq!((job.concurrency, job.host_concurrency), (50, 50));
        assert_eq!(
            (
                job.crawler.options().url_steps,
                job.crawler.options().js_steps
            ),
            (1, 3)
        );
        assert!(job.status.is_none() && job.fuzz.is_none() && job.only.is_none());
        assert!(job.passive.is_none() && !job.unique);
        assert_eq!(job.layout, Layout::One);
    }

    #[test]
    fn targets_in_the_upstream_order() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("targets.txt");
        fs::write(&file, "https://a.com\nb.com\n\n").unwrap();
        let file = file.to_str().unwrap();
        // `-f` beats `-u`.
        let job = build(&["-f", file, "-u", "https://ignored.com"])
            .unwrap()
            .unwrap();
        assert_eq!(job.targets, ["https://a.com", "b.com"]);
        assert_eq!(job.layout, Layout::Separate);
        let job = build(&["-ff", file]).unwrap().unwrap();
        assert_eq!(job.layout, Layout::Merged);
        // An empty file is not a run.
        fs::write(file, " \n\n").unwrap();
        assert_eq!(code(&["-f", file]), ERROR);
    }

    #[test]
    fn missing_config_is_created_and_ends_the_run() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let args = ["-i", path.to_str().unwrap(), "-u", "https://a.com"];
        assert!(matches!(build(&args), Ok(None)));
        assert!(Config::load(&path).is_ok());
        // A second run loads it.
        assert!(build(&args).unwrap().is_some());
    }

    fn report() -> Report {
        let mut result = TargetResult::new("http://example.com/", "example.com");
        let mut link = Link::new(
            "http://example.com/".to_string(),
            "http://example.com/".to_string(),
            LinkKind::Url,
            "http://example.com/",
        );
        link.record_response(200, None, 10, None);
        result.links.push(link);
        result.infos.push(InfoRecord {
            source: "http://example.com/".to_string(),
            hits: vec![InfoHit {
                category: "Email".into(),
                value: "a@b.io".into(),
            }],
        });
        Report::build(
            &result,
            ReportOptions {
                verified: true,
                fuzzed: false,
                only: None,
            },
        )
    }

    #[test]
    fn o_names_a_file_or_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let meta = ReportMeta {
            target: "http://example.com/",
            tool: "URLFinder-rs test",
            generated: "2026-01-01 00:00:00 UTC",
        };

        // A file name: that file alone.
        let file = dir.path().join("report.json");
        assert_eq!(
            write_files(&report(), &meta, file.to_str().unwrap(), "example.com"),
            0
        );
        assert!(fs::read_to_string(&file)
            .unwrap()
            .starts_with("{\"domain\":"));

        // Anything else is a directory holding every format.
        let out = dir.path().join("out");
        assert_eq!(
            write_files(&report(), &meta, out.to_str().unwrap(), "example.com"),
            0
        );
        for format in [Format::Json, Format::Csv, Format::Html, Format::Txt] {
            let path = out
                .join("example.com")
                .join(format!("example.com.{}", format.extension()));
            assert!(
                !fs::read_to_string(&path).unwrap().is_empty(),
                "{}",
                path.display()
            );
        }
    }

    #[test]
    fn unwritable_output_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        // A file where a directory is needed: all four formats fail.
        let blocked = dir.path().join("file.txt");
        fs::write(&blocked, "x").unwrap();
        let out = blocked.join("out");
        let meta = ReportMeta {
            target: "http://example.com/",
            tool: "URLFinder-rs test",
            generated: "",
        };
        assert_eq!(
            write_files(&report(), &meta, out.to_str().unwrap(), "example.com"),
            4
        );
        assert_eq!(fs::read_to_string(&blocked).unwrap(), "x");
    }

    /// A server on localhost: asked for every path and logged, it answers
    /// `body` to each request, or holds the connection without an answer
    /// (`body` is `None`). Its URL and the log of paths asked for.
    fn serve(body: Option<&'static str>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&asked);
        thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = [0u8; 4096];
                let n = stream.read(&mut request).unwrap_or(0);
                let path = String::from_utf8_lossy(&request[..n])
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                log.lock().unwrap().push(path);
                if let Some(body) = body {
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(answer.as_bytes());
                } else {
                    held.push(stream);
                }
            }
        });
        (url, asked)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_press_ends_the_run_and_a_second_one_ends_it_now() {
        // The first press: what is in hand is reported, nothing more is asked
        // for, and the exit code says the run was stopped.
        let (url, asked) = serve(Some(
            r#"<html><body><a href="/next">Next</a><a href="/app.js">App</a></body></html>"#,
        ));
        let job = build(&["-u", &url, "--no-banner"]).unwrap().unwrap();
        let (_, pressed) = watch::channel(true);
        let started = std::time::Instant::now();
        assert_eq!(
            job.until_stopped(pressed, &Notify::new()).await,
            INTERRUPTED
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        let asked = asked.lock().unwrap().clone();
        assert!(asked.iter().all(|path| path == "/"), "{asked:?}");

        // The second press: the run ends where it stands, even while a server
        // that never answers holds the request.
        let (url, _) = serve(None);
        let job = build(&["-u", &url, "--timeout", "30", "--no-banner"])
            .unwrap()
            .unwrap();
        let (_, stop) = watch::channel(false);
        let again = Arc::new(Notify::new());
        again.notify_one();
        let started = std::time::Instant::now();
        assert_eq!(job.until_stopped(stop, &again).await, INTERRUPTED);
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
