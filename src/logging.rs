use crate::cli::LogLevel;
use anyhow::Result;
use log::{Level, Log, Metadata, Record};
use std::{
    fmt,
    io::{self, IsTerminal, Write},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

static LOGGER_INITIALIZED: AtomicBool = AtomicBool::new(false);
static LOGGER: OnceLock<PlaintextLogger> = OnceLock::new();

pub fn init(level: LogLevel) -> Result<()> {
    LOGGER
        .set(PlaintextLogger {
            max_level: level.to_filter(),
            use_color: should_use_color(),
        })
        .map_err(|_| anyhow::anyhow!("logger already initialized"))?;
    let logger = LOGGER.get().expect("logger was just initialized");
    log::set_logger(logger).map_err(|_| anyhow::anyhow!("failed to install logger"))?;
    log::set_max_level(level.to_filter());
    LOGGER_INITIALIZED.store(true, Ordering::Relaxed);
    Ok(())
}

pub fn is_initialized() -> bool {
    LOGGER_INITIALIZED.load(Ordering::Relaxed)
}

struct PlaintextLogger {
    max_level: log::LevelFilter,
    use_color: bool,
}

impl Log for PlaintextLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.max_level
            .to_level()
            .is_some_and(|max_level| metadata.level() <= max_level)
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }

        write_stderr_line(
            record.level(),
            record.target(),
            format_args!("{}", record.args()),
            self.use_color,
        );
    }

    fn flush(&self) {}
}

pub fn write_fallback_error(args: fmt::Arguments<'_>) {
    write_stderr_line(Level::Error, module_path!(), args, false);
}

fn write_stderr_line(level: Level, target: &str, args: fmt::Arguments<'_>, use_color: bool) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "{}", format_line(level, target, args, use_color));
}

fn format_line(level: Level, target: &str, args: fmt::Arguments<'_>, use_color: bool) -> String {
    let level = format_level(level, use_color);
    if target.is_empty() {
        format!("{level} {args}")
    } else {
        format!("{level} {target}: {args}")
    }
}

fn format_level(level: Level, use_color: bool) -> String {
    if !use_color {
        return level.as_str().to_string();
    }

    let color = match level {
        Level::Error => "\x1b[31m",
        Level::Warn => "\x1b[33m",
        Level::Info => "\x1b[32m",
        Level::Debug => "\x1b[34m",
        Level::Trace => "\x1b[90m",
    };
    format!("{color}{}{reset}", level.as_str(), reset = "\x1b[0m")
}

fn should_use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }

    if !io::stderr().is_terminal() {
        return false;
    }

    matches!(
        std::env::var("TERM"),
        Ok(term) if !term.is_empty() && term != "dumb"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_plain_lines_with_target() {
        let line = format_line(Level::Info, "jsh::server", format_args!("ready"), false);
        assert_eq!(line, "INFO jsh::server: ready");
    }

    #[test]
    fn omits_separator_for_empty_target() {
        let line = format_line(Level::Warn, "", format_args!("check"), false);
        assert_eq!(line, "WARN check");
    }
}
