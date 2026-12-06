//! The banner: upstream's logo, shown on stderr before a run (`--no-banner`
//! skips it, and it never precedes an error).

use urlfinder_rs::output::style::{Color, Style};

const ART: &str = r"         __   __   ___ _           _
 /\ /\  /__\ / /  / __(_)_ __   __| | ___ _ __
/ / \ \/ \/// /  / _\ | | '_ \ / _` |/ _ \ '__|
\ \_/ / _  \ /___ /   | | | | | (_| |  __/ |
 \___/\/ \_\____\/    |_|_| |_|\__,_|\___|_|";

/// The banner of `version`, coloured when `style` is on.
pub fn render(version: &str, style: &Style) -> String {
    let text = format!(
        "{ART}\n\n\
         By: seaung, lihua07 (Rust port of pingc0y/URLFinder)\n\
         Version: {version}\n\
         Github: https://github.com/seaung/URLFinder-rs\n\n"
    );
    style.paint(&text, Color::Cyan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_and_colored() {
        let plain = render("0.2.0", &Style::plain());
        assert!(plain.starts_with("         __   __   ___ _           _\n"));
        assert!(plain.contains("\nVersion: 0.2.0\n"));
        assert!(plain.ends_with("https://github.com/seaung/URLFinder-rs\n\n"));
        assert_eq!(
            render("0.2.0", &Style::colored()),
            format!("\x1b[96m{plain}\x1b[0m")
        );
    }
}
