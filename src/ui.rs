use std::io::IsTerminal;

use owo_colors::OwoColorize;

/// Terminal color helper matching `great_vpn`'s palette while honoring TTY and `NO_COLOR`.
#[derive(Debug, Clone, Copy)]
pub struct Ui {
    stdout_color: bool,
    stderr_color: bool,
}

impl Ui {
    pub fn from_env() -> Self {
        let no_color = std::env::var("NO_COLOR").ok();
        let stdout_color = should_color(std::io::stdout().is_terminal(), no_color.as_deref());
        let stderr_color = should_color(std::io::stderr().is_terminal(), no_color.as_deref());
        Self {
            stdout_color,
            stderr_color,
        }
    }

    pub fn with_color(stdout_color: bool, stderr_color: bool) -> Self {
        Self {
            stdout_color,
            stderr_color,
        }
    }

    pub fn info(&self, msg: &str) -> String {
        if self.stdout_color {
            msg.cyan().to_string()
        } else {
            msg.to_string()
        }
    }

    pub fn ok(&self, msg: &str) -> String {
        if self.stdout_color {
            msg.green().to_string()
        } else {
            msg.to_string()
        }
    }

    pub fn warn(&self, msg: &str) -> String {
        if self.stdout_color {
            msg.yellow().to_string()
        } else {
            msg.to_string()
        }
    }

    pub fn err(&self, msg: &str) -> String {
        if self.stderr_color {
            msg.red().to_string()
        } else {
            msg.to_string()
        }
    }

    pub fn ewarn(&self, msg: &str) -> String {
        if self.stderr_color {
            msg.yellow().to_string()
        } else {
            msg.to_string()
        }
    }

    pub fn bold(&self, msg: &str) -> String {
        if self.stdout_color {
            msg.bold().to_string()
        } else {
            msg.to_string()
        }
    }
}

pub fn should_color(is_tty: bool, no_color: Option<&str>) -> bool {
    is_tty && no_color.is_none_or(str::is_empty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_color_disables_ansi_sequences() {
        let ui = Ui::with_color(false, false);
        assert_eq!(ui.info("hello"), "hello");
        assert_eq!(ui.ok("RUNNING"), "RUNNING");
        assert_eq!(ui.warn("STOPPED"), "STOPPED");
        assert_eq!(ui.err("boom"), "boom");
        assert_eq!(ui.ewarn("heads up"), "heads up");
        assert_eq!(ui.bold("Interface:"), "Interface:");
    }

    #[test]
    fn color_enabled_wraps_with_ansi_codes() {
        let ui = Ui::with_color(true, true);
        assert!(ui.info("hello").contains("\x1b["));
        assert!(ui.ok("RUNNING").contains("\x1b["));
        assert!(ui.warn("STOPPED").contains("\x1b["));
        assert!(ui.err("boom").contains("\x1b["));
        assert!(ui.ewarn("heads up").contains("\x1b["));
        assert!(ui.bold("Interface:").contains("\x1b["));
    }

    #[test]
    fn resolves_color_from_tty_and_no_color_env() {
        assert!(should_color(true, None));
        assert!(should_color(true, Some("")));
        assert!(!should_color(true, Some("1")));
        assert!(!should_color(false, None));
    }
}
