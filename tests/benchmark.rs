//! Batch benchmark against upstream pingc0y/URLFinder: a hundred local
//! sites, the same targets file for both tools, wall-clock time from process
//! start to exit and the peak memory of the process.
//!
//! Skipped unless `URLFINDER_UPSTREAM` names the Go binary, and refused in a
//! debug build (a fair race needs the release binary):
//!
//! ```text
//! URLFINDER_UPSTREAM=<GOPATH>/bin/URLFinder cargo test --release --test benchmark -- --ignored --nocapture
//! ```
//!
//! What must hold (the roadmap's performance target): with the default
//! settings, a batch of 100 targets takes at most a third of upstream's time,
//! and the peak memory stays under 500 MB. A configuration's time is its
//! fastest of `REPEATS` runs: what a machine's own agents can slow down (see
//! [`EXIT_CRASH`]) they cannot speed up.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BIN: &str = env!("CARGO_BIN_EXE_urlfinder-rs");
const SITES: usize = 100;
const REPEATS: usize = 5;
const MEMORY_LIMIT_MB: u64 = 500;
/// Windows' access violation. On the machine this benchmark was written on,
/// a third-party agent (TEC Solutions' "OCular": a driver injects
/// `winncap364.dll` into every process) faults now and then while the Rust
/// binary exits, after its reports are written (Application log, event
/// 1000). Its network filter also holds back the first requests of the odd
/// new process for some 4.6 s, which a bare `TcpStream` program reproduces.
/// Such a run counts for nothing and is taken again, at most `CRASH_RETRIES`
/// times per configuration; and the time of a configuration is its fastest
/// run, the only figure that noise cannot touch.
const EXIT_CRASH: i32 = 0xC000_0005u32 as i32;
const CRASH_RETRIES: usize = REPEATS;

const HTML: &str = "text/html; charset=utf-8";
const JS: &str = "application/javascript";
const JSON: &str = "application/json";

/// The flags of one configuration, and those upstream understands for the
/// same work (it has no `--no-extra-rules`: that run does what the
/// configuration before it asks of upstream).
const CONFIGS: &[(&str, &[&str], &[&str])] = &[
    ("-m 1", &[], &[]),
    (
        "-s all -m 2",
        &["-s", "all", "-m", "2"],
        &["-s", "all", "-m", "2"],
    ),
    (
        "-s all -m 2 --no-extra-rules",
        &["-s", "all", "-m", "2", "--no-extra-rules"],
        &["-s", "all", "-m", "2"],
    ),
];

const PAGES: [&str; 8] = [
    "/",
    "/about",
    "/app",
    "/docs/readme",
    "/login",
    "/contact",
    "/pricing",
    "/blog/post-1",
];
const SCRIPTS: [&str; 5] = [
    "/static/app.js",
    "/static/lib/util.js",
    "/static/lib/helper.js",
    "/static/vendor/vendor.js",
    "/static/api.js",
];
const APIS: [&str; 5] = [
    "/api/users",
    "/api/config.json",
    "/api/items",
    "/api/v1/things",
    "/api/v2/list",
];

/// A small site of relative links: eight pages, five scripts with requests
/// to five endpoints, an image.
fn site() -> Vec<(String, String, &'static str)> {
    let mut routes = Vec::new();
    for (i, page) in PAGES.iter().enumerate() {
        let links: String = PAGES
            .iter()
            .filter(|other| *other != page)
            .take(4)
            .map(|other| format!(r#"<a href="{other}">{other}</a>"#))
            .collect();
        let scripts: String = SCRIPTS
            .iter()
            .take(2 + i % 3)
            .map(|src| format!(r#"<script src="{src}"></script>"#))
            .collect();
        let api = APIS[i % APIS.len()];
        routes.push((
            page.to_string(),
            format!(
                r#"<html><head><title>Page {i} &amp; more</title>{scripts}</head>
<body><h1>Page {i}</h1><nav>{links}</nav><img src="/img/logo.png">
<a href="/api/users">Users</a><a href="{api}">Api</a>
<form action="/session"><input name="user"></form></body></html>"#
            ),
            HTML,
        ));
    }
    for (i, script) in SCRIPTS.iter().enumerate() {
        let (a, b, c, d, e) = (APIS[0], APIS[1], APIS[2], APIS[3], APIS[4]);
        let body = match i {
            0 => format!(
                r#"fetch("{a}"); axios.get('{b}').then(r => console.log(r));
var config = {{ url: "{c}", list: ["{d}", "{e}"] }}; var old = "{a}?page=1";"#
            ),
            1 => r#"var base = "/static/"; var s = require("./helper.js"); export const routes = ["/about", "/pricing"];"#.to_string(),
            2 => r#"module.exports = { version: 1, docs: "/docs/readme" };"#.to_string(),
            3 => r#"var vendor = { home: "/", login: "/login", logout: "/logout" };"#.to_string(),
            _ => format!(r#"const endpoints = {{ users: "{a}", things: "{d}" }}; export default endpoints;"#),
        };
        routes.push((script.to_string(), body, JS));
    }
    for api in APIS {
        routes.push((
            api.to_string(),
            r#"{"ok":true,"items":[1,2,3]}"#.to_string(),
            JSON,
        ));
    }
    routes.push(("/img/logo.png".to_string(), String::new(), "image/png"));
    routes
}

/// The sites: their entry URLs, and the servers behind them. A `MockServer`
/// that is dropped goes back into wiremock's pool and is handed out again by
/// the next `start()`, which would give every site the same address - so the
/// servers live as long as this value does.
struct Sites {
    urls: Vec<String>,
    servers: Vec<MockServer>,
}

impl Drop for Sites {
    fn drop(&mut self) {
        // The servers are shut down off the runtime. A `MockServer`'s drop
        // blocks on a tokio lock, and inside a task every lock costs
        // cooperation budget, which a blocking `block_on` cannot refill: past
        // the budget tokio wakes the waker at once and the poll spins.
        let servers = std::mem::take(&mut self.servers);
        if !servers.is_empty() {
            let _ = std::thread::spawn(move || drop(servers)).join();
        }
    }
}

/// `n` servers, one site each: as many hosts for a targets file.
async fn sites(n: usize) -> Sites {
    let site = site();
    let began = Instant::now();
    let mut urls = Vec::with_capacity(n);
    let mut servers = Vec::with_capacity(n);
    for i in 0..n {
        let server = MockServer::start().await;
        for (route, body, kind) in &site {
            Mock::given(method("GET"))
                .and(path(route.as_str()))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_string(body.clone())
                        .insert_header("content-type", *kind),
                )
                .mount(&server)
                .await;
        }
        urls.push(format!("{}/", server.uri()));
        servers.push(server);
        if (i + 1) % 25 == 0 {
            eprintln!(
                "    {} sites up, {:.1} s",
                i + 1,
                began.elapsed().as_secs_f64()
            );
        }
    }
    Sites { urls, servers }
}

/// One run of a tool: what it took and what it produced.
#[derive(Debug, Clone)]
struct Run {
    millis: u128,
    /// Peak working set in bytes, when the platform can tell.
    peak: Option<u64>,
    code: Option<i32>,
    /// Links in the JSON reports of `-o`.
    links: usize,
    stderr: String,
}

/// Watches a process's memory while it runs: on Linux by polling `/proc`,
/// elsewhere nothing is needed until [`Peak::finish`].
enum Peak {
    #[cfg(target_os = "linux")]
    Linux(std::thread::JoinHandle<Option<u64>>),
    #[cfg(windows)]
    Windows(*mut std::ffi::c_void),
    #[cfg(not(any(target_os = "linux", windows)))]
    None,
}

impl Peak {
    fn start(child: &Child) -> Peak {
        #[cfg(target_os = "linux")]
        {
            use std::time::Duration;
            let pid = child.id();
            return Peak::Linux(std::thread::spawn(move || {
                // `VmHWM` is the peak so far: the last readable value is the peak.
                let mut peak = None;
                loop {
                    match std::fs::read_to_string(format!("/proc/{pid}/status")) {
                        Ok(status) => {
                            if let Some(kb) = status
                                .lines()
                                .find_map(|l| l.strip_prefix("VmHWM:"))
                                .and_then(|rest| rest.trim().split(' ').next())
                                .and_then(|kb| kb.parse::<u64>().ok())
                            {
                                peak = Some(kb * 1024);
                            }
                        }
                        Err(_) => return peak,
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }));
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            Peak::Windows(child.as_raw_handle())
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = child;
            Peak::None
        }
    }

    /// The peak, once the process has exited.
    fn finish(self) -> Option<u64> {
        match self {
            #[cfg(target_os = "linux")]
            Peak::Linux(watcher) => watcher.join().ok().flatten(),
            #[cfg(windows)]
            Peak::Windows(handle) => {
                use windows_sys::Win32::System::ProcessStatus::{
                    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
                };
                // SAFETY: the handle is the child's own process handle, still
                // open (the `Child` lives until we are done), and the struct is
                // initialized as the function requires.
                unsafe {
                    let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
                    counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                    (GetProcessMemoryInfo(handle, &mut counters, counters.cb) != 0)
                        .then_some(counters.PeakWorkingSetSize as u64)
                }
            }
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }
}

fn read_all(mut stream: impl Read) -> Vec<u8> {
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes);
    bytes
}

/// Links in every JSON report under `dir` (upstream's keys are ours).
fn links_reported(dir: &Path) -> usize {
    let mut total = 0;
    let mut queue = vec![dir.to_path_buf()];
    while let Some(dir) = queue.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                queue.push(path);
            } else if path.extension().is_some_and(|e| e == "json") {
                let Ok(json) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let Ok(json) = serde_json::from_str::<serde_json::Value>(&json) else {
                    continue;
                };
                for key in ["js", "jsOther", "url", "urlOther"] {
                    total += json[key].as_array().map_or(0, Vec::len);
                }
            }
        }
    }
    total
}

/// Run a tool on `targets` with the flags, reports written under `out`.
fn measure(bin: &str, mode: &str, targets: &Path, out: &Path, args: &[&str]) -> Run {
    let _ = std::fs::create_dir_all(out);
    let start = Instant::now();
    let mut child = Command::new(bin)
        .arg(mode)
        .arg(targets)
        .arg("-o")
        .arg(out)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{bin} runs: {e}"));
    let peak = Peak::start(&child);
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let out_reader = std::thread::spawn(move || read_all(stdout));
    let err_reader = std::thread::spawn(move || read_all(stderr));
    let status = child.wait().expect("waited for the child");
    let millis = start.elapsed().as_millis();
    let peak = peak.finish();
    let _ = out_reader.join();
    let stderr = String::from_utf8_lossy(&err_reader.join().unwrap()).into_owned();
    Run {
        millis,
        peak,
        code: status.code(),
        links: links_reported(out),
        stderr,
    }
}

/// `REPEATS` runs; the fastest and the greatest peak. The fastest, because
/// the noise is one-sided: a run can only be slowed down, never sped up.
/// A run that ends with [`EXIT_CRASH`] is taken again, at most `CRASH_RETRIES`
/// times.
fn bench(bin: &str, mode: &str, targets: &Path, root: &Path, name: &str, args: &[&str]) -> Run {
    let mut runs: Vec<Run> = Vec::with_capacity(REPEATS);
    let mut crashes = 0;
    while runs.len() < REPEATS && crashes < CRASH_RETRIES {
        let run = measure(
            bin,
            mode,
            targets,
            &root.join(format!("{name}-{}", runs.len() + crashes)),
            args,
        );
        if run.code == Some(EXIT_CRASH) {
            crashes += 1;
            eprintln!(
                "    {name}: exit code {EXIT_CRASH} (a crash at exit, see EXIT_CRASH): taken again"
            );
            continue;
        }
        runs.push(run);
    }
    assert_eq!(
        runs.len(),
        REPEATS,
        "{name}: {crashes} runs crashed at exit, giving up"
    );
    for run in &runs {
        assert_eq!(run.code, Some(0), "{name}:\n{}", run.stderr);
    }
    assert!(
        runs.windows(2).all(|w| w[0].links == w[1].links),
        "{name}: the reports differ between runs: {:?}",
        runs.iter().map(|r| r.links).collect::<Vec<_>>()
    );
    runs.sort_by_key(|run| run.millis);
    let times: Vec<String> = runs.iter().map(|r| format!("{} ms", r.millis)).collect();
    let peak = runs.iter().filter_map(|r| r.peak).max();
    let mut fastest = runs.remove(0);
    eprintln!(
        "    {name:12} {} (fastest of {REPEATS}: {})",
        fastest.links,
        times.join(", ")
    );
    fastest.peak = peak;
    fastest
}

fn mb(bytes: Option<u64>) -> String {
    bytes.map_or("n/a".into(), |b| format!("{:.0} MB", b as f64 / 1e6))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn a_hundred_targets_take_a_third_of_upstreams_time() {
    if cfg!(debug_assertions) {
        panic!("a debug build is no fair race: cargo test --release --test benchmark");
    }
    let Ok(upstream) = std::env::var("URLFINDER_UPSTREAM") else {
        eprintln!("URLFINDER_UPSTREAM is not set: skipped");
        return;
    };
    eprintln!("starting {SITES} mock servers");
    let sites = sites(SITES).await;
    let dir = tempfile::tempdir().unwrap();
    // Not `canonicalize()`: its `\\?\` verbatim path is handed to upstream,
    // whose Go `os.MkdirAll` does not accept a `/` after that prefix.
    let root: PathBuf = dir.path().to_path_buf();
    let targets = root.join("targets.txt");
    std::fs::write(&targets, sites.urls.join("\n") + "\n").unwrap();

    eprintln!("{SITES} sites, {REPEATS} runs each, fastest:");
    let mut failures = Vec::new();
    for (label, ours, theirs) in CONFIGS {
        for mode in ["-f", "-ff"] {
            eprintln!("{label} {mode}:");
            let name = |tool: &str| {
                format!(
                    "{}-{}{}",
                    tool,
                    label.replace([' ', '-'], "_").replace('.', "_"),
                    mode.replace('-', "")
                )
            };
            let ours = bench(BIN, mode, &targets, &root, &name("ours"), ours);
            let theirs = bench(&upstream, mode, &targets, &root, &name("upstream"), theirs);
            let ratio = ours.millis as f64 / theirs.millis.max(1) as f64;
            eprintln!(
                "  {:32} ours {:>6} ms / {}   upstream {:>6} ms   ours/upstream {:.2}   links {} / {}",
                format!("{label} {mode}"),
                ours.millis,
                mb(ours.peak),
                theirs.millis,
                ratio,
                ours.links,
                theirs.links
            );
            assert!(
                ours.links > 0 && theirs.links > 0,
                "{label} {mode}: no links reported ({} / {}); the race is off",
                ours.links,
                theirs.links
            );
            if ours.millis * 3 > theirs.millis {
                failures.push(format!(
                    "{label} {mode}: {} ms is more than a third of upstream's {} ms",
                    ours.millis, theirs.millis
                ));
            }
            match ours.peak {
                Some(peak) if peak > MEMORY_LIMIT_MB * 1_000_000 => failures.push(format!(
                    "{label} {mode}: peak memory {} is over {MEMORY_LIMIT_MB} MB",
                    mb(Some(peak))
                )),
                Some(_) => {}
                None => eprintln!("    peak memory is not measured on this platform"),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
