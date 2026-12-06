//! `urlfinder-rs`: the command line tool. The work is in [`runner`]; the
//! library next door holds everything it calls.

mod banner;
mod cli;
mod console;
mod runner;

use std::io::Write;

use urlfinder_rs::net;

#[tokio::main]
async fn main() {
    console::use_utf8();
    net::install_crypto_provider();
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let code = runner::run(args).await;
    let _ = std::io::stdout().flush();
    console::restore();
    std::process::exit(code);
}
