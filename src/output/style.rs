//! Terminal colours: a handful of ANSI SGR codes, nothing more.
//!
//! Colour is used when the stream is a terminal, `NO_COLOR` is not set and
//! `--no-color` was not given. `CLICOLOR_FORCE=1` turns it on for pipes and
//! pagers; on Windows the console's VT processing is switched on first (the
//! Rust standard library does not do that by itself).

use std::io::IsTerminal;

/// A standard stream, for [`Style::detect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// The report.
    Stdout,
    /// The banner, status lines and progress.
    Stderr,
}

impl Stream {
    fn is_terminal(self) -> bool {
        match self {
            Stream::Stdout => std::io::stdout().is_terminal(),
            Stream::Stderr => std::io::stderr().is_terminal(),
        }
    }
}

/// The colours of the report (upstream's gookit `LightBlue` ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Color {
    /// URLs and hosts.
    Url,
    /// Status `2xx`.
    Good,
    /// Status `3xx`.
    Warn,
    /// Everything else.
    Bad,
    /// The banner and the headlines of grouped domains (upstream's `LightCyan`).
    Cyan,
}

impl Color {
    fn code(self) -> u8 {
        match self {
            Color::Url => 94,
            Color::Good => 92,
            Color::Warn => 93,
            Color::Bad => 91,
            Color::Cyan => 96,
        }
    }
}

/// Whether text is coloured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Style {
    enabled: bool,
}

impl Style {
    pub const fn plain() -> Style {
        Style { enabled: false }
    }

    pub const fn colored() -> Style {
        Style { enabled: true }
    }

    /// Colour for `stream` in this process (see the module notes).
    pub fn detect(stream: Stream) -> Style {
        let var = |name: &str| std::env::var_os(name);
        let forced = var("CLICOLOR_FORCE").is_some_and(|v| v != "0");
        let no_color = var("NO_COLOR").is_some_and(|v| !v.is_empty());
        let tty = stream.is_terminal();
        Style {
            enabled: !no_color && (forced || (tty && enable_ansi(stream))),
        }
    }

    pub fn is_enabled(self) -> bool {
        self.enabled
    }

    /// `text` wrapped in its colour code, or unchanged when colour is off.
    pub fn paint(self, text: &str, color: Color) -> String {
        if !self.enabled || text.is_empty() {
            return text.to_string();
        }
        format!("\x1b[{}m{text}\x1b[0m", color.code())
    }
}

/// Switch on VT processing for the console behind `stream`.
#[cfg(windows)]
fn enable_ansi(stream: Stream) -> bool {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };
    let which = match stream {
        Stream::Stdout => STD_OUTPUT_HANDLE,
        Stream::Stderr => STD_ERROR_HANDLE,
    };
    // SAFETY: plain Win32 calls on a standard handle, with a valid
    // out-pointer. They fail (and we stay without colour) when the stream is
    // not a console or the console is too old for VT sequences.
    unsafe {
        let handle = GetStdHandle(which);
        if handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut mode = 0;
        if GetConsoleMode(handle, &mut mode) == 0 {
            return false;
        }
        SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_ansi(_: Stream) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paint_only_when_enabled() {
        let plain = Style::plain();
        assert_eq!(plain.paint("x", Color::Good), "x");
        assert!(!plain.is_enabled());
        let color = Style::colored();
        assert_eq!(color.paint("a.js", Color::Url), "\x1b[94ma.js\x1b[0m");
        assert_eq!(color.paint("200", Color::Good), "\x1b[92m200\x1b[0m");
        assert_eq!(color.paint("301", Color::Warn), "\x1b[93m301\x1b[0m");
        assert_eq!(color.paint("404", Color::Bad), "\x1b[91m404\x1b[0m");
        // Nothing to wrap.
        assert_eq!(color.paint("", Color::Bad), "");
        // Whatever the environment says, both streams can be probed.
        let _ = Style::detect(Stream::Stdout);
        let _ = Style::detect(Stream::Stderr);
        assert_eq!(color.paint("logo", Color::Cyan), "\x1b[96mlogo\x1b[0m");
    }
}
