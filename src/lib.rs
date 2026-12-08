//! URLFinder-rs: the links, scripts, domains and sensitive bits (phone
//! numbers, addresses, keys) that a site's pages and scripts mention.
//!
//! The pipeline is [`config`] → [`crawler`] → [`verify`] → [`fuzz`] →
//! [`output`]; the `urlfinder-rs` binary wires them together from its flags.
//!
//! Crate layout
//! - [`model`]   data model (`Link`, `TargetResult`, ...)
//! - [`urlx`]    URL resolution / normalization helpers
//! - [`rules`]   compiled regex rules and upstream-compatible extraction passes
//! - [`config`]  upstream-compatible YAML configuration; the sensitive
//!   information rules it adds to upstream's ([`config::EXTRA_INFO_FIND`])
//! - [`net`]     HTTP client (rustls, proxies, retries)
//! - [`extract`] URL / script / information extraction from documents
//! - [`crawler`] scheduling: what is fetched, parsed and followed
//! - `browser` headless rendering of JavaScript pages (`browser` feature)
//! - [`passive`] what the Wayback Machine already holds for the target
//! - [`update`]  the opt-in update check (`--check-update`)
//! - [`verify`]  `-s` status validation
//! - [`fuzz`]    `-z` directory fuzz
//! - [`output`]  console report, CSV / JSON / TXT / HTML files
//!
//! # As a library
//!
//! ```no_run
//! use std::sync::Arc;
//! use urlfinder_rs::config::Config;
//! use urlfinder_rs::crawler::{CrawlOptions, Crawler};
//! use urlfinder_rs::net::{self, ClientOptions};
//!
//! # #[tokio::main]
//! # async fn main() -> anyhow::Result<()> {
//! net::install_crypto_provider();
//! let config = Config::builtin();
//! let crawler = Crawler::new(
//!     net::Client::new(ClientOptions::default())?,
//!     Arc::new(config.rules),
//!     CrawlOptions { mode: 2, ..CrawlOptions::default() },
//!     true, // the extended passes and the added information rules
//! )?;
//! let (_keep, mut stop) = tokio::sync::watch::channel(false);
//! let target = "https://example.com/".to_string();
//! let result = crawler.crawl(&target, &[target.clone()], &mut stop).await;
//! for link in &result.links {
//!     println!("{}", link.url);
//! }
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "browser")]
pub mod browser;
pub mod config;
pub mod crawler;
pub mod extract;
pub mod fuzz;
pub mod model;
pub mod net;
pub mod output;
pub mod passive;
pub mod rules;
pub mod update;
pub mod urlx;
pub mod verify;

pub use config::Config;
pub use model::{InfoHit, InfoRecord, Link, LinkKind, LinkOrigin, TargetResult};
pub use output::Report;
pub use rules::RuleSet;
