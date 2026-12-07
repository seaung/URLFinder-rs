//! `urlfinder-rs`: the command line tool. The work is in [`runner`]; the
//! library next door holds everything it calls.

mod banner;
mod cli;
mod console;
mod runner;

use std::io::Write;

use urlfinder_rs::net;

fn main() {
    console::use_utf8();
    net::install_crypto_provider();
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed building the Runtime");
    // `held` is the run's Ctrl+C listener; it lives until `exit`, which
    // never returns, so it is never dropped: from the first request of the
    // run to the end of the process somebody listens, and a press during
    // the shutdown cannot replace the exit code.
    let runner::Outcome { code, held: _held } = runtime.block_on(runner::run(args));
    // The runtime is gone before the process leaves, its worker threads
    // included, so none of them is still in the network stack while the
    // process is torn down.
    drop(runtime);
    let _ = std::io::stdout().flush();
    console::restore();
    std::process::exit(code);
}
