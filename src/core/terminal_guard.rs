//! TerminalGuard: Robust, safe terminal abstraction for Outrider.
//!
//! Provides safe terminal manipulation, cross-platform TTY detection,
//! automatic NO_COLOR and CLICOLOR compliance, panic hook terminal restoration,
//! and responsive column width adaptation.

use console::Term;
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};

static PANIC_HOOK_SET: AtomicBool = AtomicBool::new(false);

/// Manages terminal lifecycle, color capabilities, and layout constraints.
#[derive(Debug, Clone)]
pub struct TerminalGuard {
    is_tty: bool,
    #[allow(dead_code)]
    color_enabled: bool,
    quiet: bool,
    #[allow(dead_code)]
    verbose: bool,
}

impl Default for TerminalGuard {
    fn default() -> Self {
        Self::standard()
    }
}

impl TerminalGuard {
    /// Initializes terminal guard with operator preferences.
    /// Also installs a panic recovery hook once per process.
    pub fn new(quiet: bool, verbose: bool, color_pref: Option<&str>) -> Self {
        Self::install_panic_hook();

        let is_tty = std::io::stdout().is_terminal();
        let color_enabled = Self::resolve_color(is_tty, color_pref);

        console::set_colors_enabled(color_enabled);

        Self {
            is_tty,
            color_enabled,
            quiet,
            verbose,
        }
    }

    /// Default configuration for testing or standard execution.
    pub fn standard() -> Self {
        Self::new(false, false, None)
    }

    /// Evaluates NO_COLOR, CLICOLOR, and explicit CLI flag.
    pub fn resolve_color(is_tty: bool, color_pref: Option<&str>) -> bool {
        match color_pref {
            Some("always") => true,
            Some("never") => false,
            _ => {
                // If CLICOLOR_FORCE is set and != "0", color is forced on
                if let Ok(force) = std::env::var("CLICOLOR_FORCE")
                    && force != "0"
                {
                    return true;
                }
                // NO_COLOR standard (https://no-color.org)
                if std::env::var_os("NO_COLOR").is_some() {
                    return false;
                }
                // TERM=dumb disables colors
                if std::env::var("TERM").as_deref() == Ok("dumb") {
                    return false;
                }
                // Default to TTY status
                is_tty
            }
        }
    }

    /// Installs a panic hook that safely restores terminal state on unhandled panic.
    pub fn install_panic_hook() {
        if !PANIC_HOOK_SET.swap(true, Ordering::SeqCst) {
            let next_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let term = Term::stdout();
                let _ = term.show_cursor();
                next_hook(info);
            }));
        }
    }

    /// Safely clears the terminal without panicking on piped or non-TTY outputs.
    pub fn safe_clear(&self, term: &Term) {
        if self.is_tty && !self.quiet {
            let _ = term.clear_screen();
        }
    }

    /// Returns the current terminal width, falling back to 80 cols on failure.
    pub fn width(&self) -> usize {
        let (_, cols) = Term::stdout().size();
        if cols >= 40 { cols as usize } else { 80 }
    }

    pub fn is_tty(&self) -> bool {
        self.is_tty
    }

    #[allow(dead_code)]
    pub fn color_enabled(&self) -> bool {
        self.color_enabled
    }

    pub fn is_quiet(&self) -> bool {
        self.quiet
    }

    #[allow(dead_code)]
    pub fn is_verbose(&self) -> bool {
        self.verbose
    }
}

#[cfg(test)]
mod tests {
    use super::TerminalGuard;
    use console::Term;

    #[test]
    fn resolve_color_respects_explicit_flags() {
        assert!(TerminalGuard::resolve_color(false, Some("always")));
        assert!(!TerminalGuard::resolve_color(true, Some("never")));
    }

    #[test]
    fn safe_clear_does_not_panic_on_pipe() {
        let guard = TerminalGuard::new(true, false, Some("never"));
        let term = Term::stdout();
        guard.safe_clear(&term);
    }

    #[test]
    fn width_returns_sensible_default() {
        let guard = TerminalGuard::standard();
        assert!(guard.width() >= 40);
    }

    #[test]
    fn test_guard_methods_and_defaults() {
        let guard = TerminalGuard::default();
        let _ = guard.is_tty();
        let _ = guard.color_enabled();
        assert!(!guard.is_quiet());
        assert!(!guard.is_verbose());

        let custom = TerminalGuard::new(true, true, Some("never"));
        assert!(custom.is_quiet());
        assert!(custom.is_verbose());
        assert!(!custom.color_enabled());

        TerminalGuard::install_panic_hook();
        TerminalGuard::install_panic_hook(); // Idempotency check

        let term = Term::stdout();
        custom.safe_clear(&term);
    }
}
