//! Spec:
//! - The CLI intentionally mirrors the user-facing contract from the project request and does not
//!   expose optional protocol knobs.
//! - `listen` requires a TCP port, one gate IPv4 bind address, and one authorized public
//!   key path.
//! - `reverse-tunnel` requires the remote host/port, one private key path, a server-side gate
//!   port, and a client-side local port.
//! - Argument meaning is implemented in [`crate::server`] and [`crate::client`].

use clap::{
    Parser, Subcommand, ValueEnum, ValueHint,
    builder::styling::{AnsiColor, Style, Styles},
    error::ErrorKind,
};
use std::{
    fs,
    io::ErrorKind as IoErrorKind,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
};

#[derive(Debug, Parser)]
#[command(
    name = "jsh",
    version,
    about = "A small reverse-tunneling SSH-like tool",
    styles = HELP_STYLES
)]
pub struct Cli {
    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = LogLevel::Info,
        display_order = 900,
        help_heading = "Global Options",
        help = "Set log verbosity for this process"
    )]
    pub log_level: LogLevel,
    #[command(subcommand)]
    pub command: Command,
}

const KEY_PREPARATION_GUIDANCE: &str = "\
help: prepare a P-256 key pair like this:

    mkdir -p ~/.config/jsh
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \\
      -out       ~/.config/jsh/private-key.pem \\
      -outpubkey ~/.config/jsh/authorized-key.pem

then use:
  `--auth ~/.config/jsh/authorized-key.pem` on `jsh listen`
  `--id ~/.config/jsh/private-key.pem` on `jsh reverse-tunnel`";

const HELP_STYLES: Styles = Styles::styled()
    .header(help_header_style())
    .usage(help_usage_style())
    .literal(help_literal_style())
    .placeholder(help_placeholder_style())
    .error(help_error_style())
    .valid(help_valid_style())
    .invalid(help_invalid_style())
    .context(help_context_style())
    .context_value(help_context_value_style());

const fn help_header_style() -> Style {
    Style::new()
        .fg_color(Some(clap::builder::styling::Color::Ansi(AnsiColor::Blue)))
        .bold()
        .underline()
}

const fn help_usage_style() -> Style {
    Style::new()
        .fg_color(Some(clap::builder::styling::Color::Ansi(AnsiColor::Blue)))
        .bold()
        .underline()
}

const fn help_literal_style() -> Style {
    Style::new()
        .fg_color(Some(clap::builder::styling::Color::Ansi(AnsiColor::Green)))
        .bold()
}

const fn help_placeholder_style() -> Style {
    Style::new().fg_color(Some(clap::builder::styling::Color::Ansi(AnsiColor::Yellow)))
}

const fn help_error_style() -> Style {
    Style::new()
        .fg_color(Some(clap::builder::styling::Color::Ansi(AnsiColor::Red)))
        .bold()
}

const fn help_valid_style() -> Style {
    Style::new().fg_color(Some(clap::builder::styling::Color::Ansi(AnsiColor::Green)))
}

const fn help_invalid_style() -> Style {
    Style::new()
        .fg_color(Some(clap::builder::styling::Color::Ansi(AnsiColor::Yellow)))
        .bold()
}

const fn help_context_style() -> Style {
    Style::new()
        .fg_color(Some(clap::builder::styling::Color::Ansi(AnsiColor::Blue)))
        .dimmed()
}

const fn help_context_value_style() -> Style {
    Style::new()
        .fg_color(Some(clap::builder::styling::Color::Ansi(AnsiColor::Yellow)))
        .dimmed()
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Accept one authenticated control session and expose a local gate listener.
    Listen(ListenConfig),
    /// Connect to a remote listen server and publish one local TCP service through it.
    ReverseTunnel(ReverseTunnelConfig),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "UPPER")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

impl LogLevel {
    pub fn to_filter(self) -> log::LevelFilter {
        match self {
            Self::Error => log::LevelFilter::Error,
            Self::Warn => log::LevelFilter::Warn,
            Self::Info => log::LevelFilter::Info,
            Self::Debug => log::LevelFilter::Debug,
        }
    }
}

#[derive(Debug, Clone, clap::Args)]
pub struct ListenConfig {
    #[arg(
        long,
        value_name = "PORT",
        value_parser = parse_port,
        display_order = 1,
        help = "Listen for the reverse-tunnel control session on this TCP port"
    )]
    pub port: u16,
    #[arg(
        long,
        value_name = "IPV4",
        value_parser = parse_gate_ipv4,
        display_order = 2,
        help = "Bind the server-side gate listener to this IPv4 address; use 0.0.0.0 for all IPv4 interfaces"
    )]
    pub gate_ipv4: Ipv4Addr,
    #[arg(
        long,
        value_name = "PATH",
        value_hint = ValueHint::FilePath,
        value_parser = parse_key_path,
        display_order = 3,
        help = "Accept only this authorized client public key in PEM format"
    )]
    pub auth: PathBuf,
}

#[derive(Debug, Clone, clap::Args)]
#[command(group(
    clap::ArgGroup::new("remote_host")
        .args(["host_fqdn", "host_ipv4"])
        .required(true)
        .multiple(false)
))]
pub struct ReverseTunnelConfig {
    #[arg(
        long,
        value_name = "HOST",
        value_parser = parse_host_fqdn,
        conflicts_with = "host_ipv4",
        display_order = 1,
        help_heading = "Connection",
        help = "Reach the remote listen server by DNS name"
    )]
    pub host_fqdn: Option<String>,
    #[arg(
        long,
        value_name = "IPV4",
        value_parser = parse_host_ipv4,
        conflicts_with = "host_fqdn",
        display_order = 2,
        help_heading = "Connection",
        help = "Reach the remote listen server by IPv4 address"
    )]
    pub host_ipv4: Option<Ipv4Addr>,
    #[arg(
        long,
        value_name = "PORT",
        value_parser = parse_port,
        display_order = 3,
        help_heading = "Connection",
        help = "Use this TCP port on the remote listen server"
    )]
    pub host_port: u16,
    #[arg(
        long,
        value_name = "PATH",
        value_hint = ValueHint::FilePath,
        value_parser = parse_key_path,
        display_order = 4,
        help_heading = "Authentication",
        help = "Use this client private key in PEM format"
    )]
    pub id: PathBuf,
    #[arg(
        long,
        value_name = "PORT",
        value_parser = parse_port,
        display_order = 5,
        help_heading = "Tunnel",
        help = "Open this gate port on the server side"
    )]
    pub gate_port: u16,
    #[arg(
        long,
        value_name = "PORT",
        value_parser = parse_port,
        display_order = 6,
        help_heading = "Tunnel",
        help = "Forward each gate connection to 127.0.0.1 on this client-side port"
    )]
    pub local_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteHost {
    Fqdn(String),
    Ipv4(Ipv4Addr),
}

impl ReverseTunnelConfig {
    pub fn remote_host(&self) -> RemoteHost {
        match (&self.host_fqdn, self.host_ipv4) {
            (Some(host), None) => RemoteHost::Fqdn(host.clone()),
            (None, Some(ipv4)) => RemoteHost::Ipv4(ipv4),
            _ => unreachable!("clap ensures exactly one host selector"),
        }
    }
}

impl std::fmt::Display for RemoteHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fqdn(host) => write!(f, "{host}"),
            Self::Ipv4(ipv4) => write!(f, "{ipv4}"),
        }
    }
}

impl Cli {
    pub fn try_parse_with_guidance_from<I, T>(itr: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        Self::try_parse_from(itr).map_err(augment_parse_error)
    }

    pub fn parse_with_guidance() -> Self {
        match Self::try_parse_with_guidance_from(std::env::args_os()) {
            Ok(cli) => cli,
            Err(error) => error.exit(),
        }
    }
}

fn augment_parse_error(error: clap::Error) -> clap::Error {
    if !should_include_key_preparation_guidance(&error) {
        return error;
    }

    let mut rendered = ensure_trailing_newline(error.to_string());
    rendered.push('\n');
    rendered.push_str(KEY_PREPARATION_GUIDANCE);
    clap::Error::raw(error.kind(), ensure_trailing_newline(rendered))
}

fn ensure_trailing_newline(mut text: String) -> String {
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

fn should_include_key_preparation_guidance(error: &clap::Error) -> bool {
    match error.kind() {
        ErrorKind::MissingRequiredArgument
        | ErrorKind::InvalidValue
        | ErrorKind::ValueValidation => {
            let rendered = error.to_string();
            rendered.contains("--auth") || rendered.contains("--id")
        }
        _ => false,
    }
}

fn parse_port(value: &str) -> Result<u16, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("expected a TCP port in the range 1..=65535, for example `23670`".to_string());
    }
    if trimmed != value {
        return Err("leading or trailing whitespace is not allowed in port values".to_string());
    }

    let port = trimmed.parse::<u32>().map_err(|_| {
        "expected a TCP port in the range 1..=65535, for example `23670`".to_string()
    })?;

    if port == 0 {
        Err(
            "expected a TCP port in the range 1..=65535; `0` asks the OS to choose a port and is not accepted here".to_string(),
        )
    } else if port <= u16::MAX as u32 {
        Ok(port as u16)
    } else {
        Err(format!(
            "expected a TCP port in the range 1..=65535; `{port}` is too large"
        ))
    }
}

fn parse_host_ipv4(value: &str) -> Result<Ipv4Addr, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(
            "expected an IPv4 address like `192.168.0.24`; if you want to use DNS, pass `--host-fqdn`".to_string(),
        );
    }
    if trimmed != value {
        return Err("leading or trailing whitespace is not allowed in IP addresses".to_string());
    }

    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(ipv4)) => Ok(ipv4),
        Ok(IpAddr::V6(_)) => Err(format!(
            "expected an IPv4 address like `192.168.0.24`; `{value}` is IPv6, which is not accepted by `--host-ipv4`"
        )),
        Err(_) => Err(format!(
            "expected an IPv4 address like `192.168.0.24`; if you want to use a DNS name, pass `{value}` with `--host-fqdn`"
        )),
    }
}

fn parse_gate_ipv4(value: &str) -> Result<Ipv4Addr, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(
            "expected an IPv4 bind address like `127.0.0.1`, `0.0.0.0`, or `192.168.0.24`"
                .to_string(),
        );
    }
    if trimmed != value {
        return Err("leading or trailing whitespace is not allowed in IP addresses".to_string());
    }

    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(ipv4)) => Ok(ipv4),
        Ok(IpAddr::V6(_)) => Err(format!(
            "expected an IPv4 bind address; `{value}` is IPv6 and is not accepted by `--gate-ipv4`"
        )),
        Err(_) => Err(format!(
            "expected an IPv4 bind address; `{value}` looks like a host name, but `--gate-ipv4` accepts only literal IPv4 addresses"
        )),
    }
}

fn parse_host_fqdn(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(
            "expected a fully qualified domain name like `jsh.example.com`; if you want to use a literal IP, pass `--host-ipv4`".to_string(),
        );
    }
    if trimmed != value {
        return Err("leading or trailing whitespace is not allowed in host names".to_string());
    }

    if trimmed.parse::<IpAddr>().is_ok() {
        return Err(format!(
            "expected a fully qualified domain name like `jsh.example.com`; `{value}` is an IP address, so pass it with `--host-ipv4`"
        ));
    }

    let normalized = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if normalized.is_empty() {
        return Err("expected a fully qualified domain name like `jsh.example.com`".to_string());
    }
    if normalized.len() > 253 {
        return Err("host names must be at most 253 characters long".to_string());
    }

    let mut labels = normalized.split('.');
    let Some(first_label) = labels.next() else {
        return Err("expected a fully qualified domain name like `jsh.example.com`".to_string());
    };
    let Some(second_label) = labels.next() else {
        return Err(format!(
            "expected a fully qualified domain name like `jsh.example.com`; `{value}` does not include a domain suffix"
        ));
    };

    for label in std::iter::once(first_label)
        .chain(std::iter::once(second_label))
        .chain(labels)
    {
        if label.is_empty() {
            return Err("host names cannot contain empty labels such as `..`".to_string());
        }
        if label.len() > 63 {
            return Err(format!(
                "host name label `{label}` is too long; each label must be at most 63 characters"
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "host name label `{label}` cannot start or end with `-`"
            ));
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(format!(
                "host name label `{label}` contains unsupported characters; use letters, digits, `-`, and dots"
            ));
        }
    }

    Ok(trimmed.to_string())
}

fn parse_key_path(value: &str) -> Result<PathBuf, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(
            "expected a path to a readable PEM key file like `~/.config/jsh/private-key.pem`"
                .to_string(),
        );
    }
    if trimmed != value {
        return Err("leading or trailing whitespace is not allowed in key file paths".to_string());
    }
    if trimmed.ends_with('/') || trimmed.ends_with('\\') {
        return Err(format!(
            "expected a file path, but `{value}` ends with a path separator"
        ));
    }

    let path = PathBuf::from(trimmed);
    if !has_terminal_path_component(&path) {
        return Err(format!(
            "expected a file path like `~/.config/jsh/private-key.pem`; `{value}` does not name a file"
        ));
    }

    let metadata = fs::metadata(&path).map_err(|error| match error.kind() {
        IoErrorKind::NotFound => format!(
            "expected a path to an existing PEM key file, but `{}` does not exist",
            path.display()
        ),
        _ => format!("failed to inspect `{}`: {error}", path.display()),
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "expected a path to a PEM key file, but `{}` is not a regular file",
            path.display()
        ));
    }

    fs::File::open(&path).map_err(|error| {
        format!(
            "expected a readable PEM key file, but `{}` could not be opened: {error}",
            path.display()
        )
    })?;

    Ok(path)
}

fn has_terminal_path_component(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|component| component.to_str()),
        Some(component) if !component.is_empty() && component != "." && component != ".."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use tempfile::{NamedTempFile, TempDir};

    #[test]
    fn cli_debug_asserts() {
        Cli::command().debug_assert();
    }

    #[test]
    fn root_help_describes_subcommands() {
        let help = render_cli_help(["jsh", "--help"]);

        assert!(help.contains("listen          Accept one authenticated control session"));
        assert!(help.contains("reverse-tunnel  Connect to a remote listen server"));
    }

    #[test]
    fn listen_help_prioritizes_primary_options() {
        let help = render_cli_help(["jsh", "listen", "--help"]);

        assert_ordered(
            &help,
            &[
                "--port <PORT>",
                "--gate-ipv4 <IPV4>",
                "--auth <PATH>",
                "Global Options:",
                "--log-level <LOG_LEVEL>",
            ],
        );
        assert!(help.contains("Listen for the reverse-tunnel control session on this TCP port"));
        assert!(help.contains("Bind the server-side gate listener to this IPv4 address"));
        assert!(help.contains("Accept only this authorized client public key in PEM format"));
        assert!(help.contains("Global Options:"));
    }

    #[test]
    fn reverse_tunnel_help_groups_related_options() {
        let help = render_cli_help(["jsh", "reverse-tunnel", "--help"]);

        assert!(help.contains(
            "Usage: jsh reverse-tunnel [OPTIONS] --host-port <PORT> --id <PATH> --gate-port <PORT> --local-port <PORT> <--host-fqdn <HOST>|--host-ipv4 <IPV4>>"
        ));
        assert_ordered(
            &help,
            &[
                "Connection:",
                "--host-fqdn <HOST>",
                "--host-ipv4 <IPV4>",
                "--host-port <PORT>",
                "Authentication:",
                "--id <PATH>",
                "Tunnel:",
                "--gate-port <PORT>",
                "--local-port <PORT>",
                "Global Options:",
                "--log-level <LOG_LEVEL>",
            ],
        );
        assert!(help.contains("Reach the remote listen server by DNS name"));
        assert!(help.contains("Use this client private key in PEM format"));
        assert!(help.contains("Forward each gate connection to 127.0.0.1"));
    }

    #[test]
    fn cli_installs_custom_help_styles() {
        let command = Cli::command();
        let styles = command.get_styles();

        assert_eq!(styles.get_header(), &help_header_style());
        assert_eq!(styles.get_usage(), &help_usage_style());
        assert_eq!(styles.get_literal(), &help_literal_style());
        assert_eq!(styles.get_placeholder(), &help_placeholder_style());
        assert_eq!(styles.get_error(), &help_error_style());
    }

    #[test]
    fn missing_host_selector_mentions_one_of_group() {
        let id = temp_key_file();
        let error = Cli::try_parse_with_guidance_from([
            "jsh",
            "reverse-tunnel",
            "--host-port",
            "23670",
            "--id",
            id.path().to_str().unwrap(),
            "--gate-port",
            "18080",
            "--local-port",
            "8080",
        ])
        .expect_err("clap should reject a missing remote host selector");

        let rendered = error.to_string();
        assert!(rendered.contains("the following required arguments were not provided"));
        assert!(rendered.contains("--host-fqdn <HOST>"));
        assert!(rendered.contains("--host-ipv4 <IPV4>"));
        assert!(rendered.contains("<--host-fqdn <HOST>|--host-ipv4 <IPV4>>"));
    }

    #[test]
    fn parses_host_ipv4() {
        let id = temp_key_file();
        let cli = Cli::parse_from([
            "jsh",
            "reverse-tunnel",
            "--host-ipv4",
            "192.168.0.24",
            "--host-port",
            "23670",
            "--id",
            id.path().to_str().unwrap(),
            "--gate-port",
            "18080",
            "--local-port",
            "8080",
        ]);

        match cli.command {
            Command::ReverseTunnel(config) => {
                assert_eq!(config.host_fqdn, None);
                assert_eq!(config.host_ipv4, Some(Ipv4Addr::new(192, 168, 0, 24)));
            }
            _ => panic!("expected reverse-tunnel command"),
        }
    }

    #[test]
    fn parses_gate_ipv4_for_listen() {
        let auth = temp_key_file();
        for (value, expected) in [
            ("127.0.0.1", Ipv4Addr::LOCALHOST),
            ("0.0.0.0", Ipv4Addr::UNSPECIFIED),
            ("192.168.0.24", Ipv4Addr::new(192, 168, 0, 24)),
        ] {
            let cli = Cli::parse_from([
                "jsh",
                "listen",
                "--port",
                "23670",
                "--gate-ipv4",
                value,
                "--auth",
                auth.path().to_str().unwrap(),
            ]);

            match cli.command {
                Command::Listen(config) => assert_eq!(config.gate_ipv4, expected),
                _ => panic!("expected listen command"),
            }
        }
    }

    #[test]
    fn default_log_level_is_info() {
        let auth = temp_key_file();
        let cli = Cli::parse_from([
            "jsh",
            "listen",
            "--port",
            "23670",
            "--gate-ipv4",
            "127.0.0.1",
            "--auth",
            auth.path().to_str().unwrap(),
        ]);

        assert_eq!(cli.log_level, LogLevel::Info);
    }

    #[test]
    fn parses_explicit_log_level() {
        let id = temp_key_file();
        let cli = Cli::parse_from([
            "jsh",
            "--log-level",
            "DEBUG",
            "reverse-tunnel",
            "--host-ipv4",
            "192.168.0.24",
            "--host-port",
            "23670",
            "--id",
            id.path().to_str().unwrap(),
            "--gate-port",
            "18080",
            "--local-port",
            "8080",
        ]);

        assert_eq!(cli.log_level, LogLevel::Debug);
    }

    #[test]
    fn clap_rejects_both_host_flags_together() {
        let id = temp_key_file();
        let error = Cli::try_parse_from([
            "jsh",
            "reverse-tunnel",
            "--host-fqdn",
            "jsh.example.com",
            "--host-ipv4",
            "192.168.0.24",
            "--host-port",
            "23670",
            "--id",
            id.path().to_str().unwrap(),
            "--gate-port",
            "18080",
            "--local-port",
            "8080",
        ])
        .expect_err("clap should reject conflicting host selectors");

        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn rejects_ipv4_for_host_fqdn_with_guidance() {
        let id = temp_key_file();
        let error = Cli::try_parse_from([
            "jsh",
            "reverse-tunnel",
            "--host-fqdn",
            "192.168.0.24",
            "--host-port",
            "23670",
            "--id",
            id.path().to_str().unwrap(),
            "--gate-port",
            "18080",
            "--local-port",
            "8080",
        ])
        .expect_err("clap should reject IPv4 literals for --host-fqdn");

        let rendered = error.to_string();
        assert!(rendered.contains("expected a fully qualified domain name like `jsh.example.com`"));
        assert!(rendered.contains("pass it with `--host-ipv4`"));
    }

    #[test]
    fn rejects_ipv6_for_host_ipv4_with_guidance() {
        let id = temp_key_file();
        let error = Cli::try_parse_from([
            "jsh",
            "reverse-tunnel",
            "--host-ipv4",
            "2001:db8::10",
            "--host-port",
            "23670",
            "--id",
            id.path().to_str().unwrap(),
            "--gate-port",
            "18080",
            "--local-port",
            "8080",
        ])
        .expect_err("clap should reject IPv6 literals for --host-ipv4");

        let rendered = error.to_string();
        assert!(rendered.contains("expected an IPv4 address like `192.168.0.24`"));
        assert!(rendered.contains("is IPv6"));
    }

    #[test]
    fn rejects_zero_port_with_guidance() {
        let auth = temp_key_file();
        let error = Cli::try_parse_from([
            "jsh",
            "listen",
            "--port",
            "0",
            "--gate-ipv4",
            "127.0.0.1",
            "--auth",
            auth.path().to_str().unwrap(),
        ])
        .expect_err("clap should reject port 0");

        let rendered = error.to_string();
        assert!(rendered.contains("expected a TCP port in the range 1..=65535"));
        assert!(rendered.contains("`0` asks the OS to choose a port"));
    }

    #[test]
    fn missing_gate_ipv4_is_rejected() {
        let auth = temp_key_file();
        let error = Cli::try_parse_from([
            "jsh",
            "listen",
            "--port",
            "23670",
            "--auth",
            auth.path().to_str().unwrap(),
        ])
        .expect_err("clap should reject missing --gate-ipv4");

        let rendered = error.to_string();
        assert!(rendered.contains("the following required arguments were not provided"));
        assert!(rendered.contains("--gate-ipv4 <IPV4>"));
    }

    #[test]
    fn rejects_ipv6_for_gate_ipv4_with_guidance() {
        let auth = temp_key_file();
        let error = Cli::try_parse_from([
            "jsh",
            "listen",
            "--port",
            "23670",
            "--gate-ipv4",
            "::1",
            "--auth",
            auth.path().to_str().unwrap(),
        ])
        .expect_err("clap should reject IPv6 literals for --gate-ipv4");

        let rendered = error.to_string();
        assert!(rendered.contains("expected an IPv4 bind address"));
        assert!(rendered.contains("is IPv6"));
        assert!(rendered.contains("`--gate-ipv4`"));
    }

    #[test]
    fn rejects_host_name_for_gate_ipv4_with_guidance() {
        let auth = temp_key_file();
        let error = Cli::try_parse_from([
            "jsh",
            "listen",
            "--port",
            "23670",
            "--gate-ipv4",
            "home.example.com",
            "--auth",
            auth.path().to_str().unwrap(),
        ])
        .expect_err("clap should reject DNS names for --gate-ipv4");

        let rendered = error.to_string();
        assert!(rendered.contains("expected an IPv4 bind address"));
        assert!(rendered.contains("looks like a host name"));
        assert!(rendered.contains("accepts only literal IPv4 addresses"));
    }

    #[test]
    fn rejects_whitespace_padded_gate_ipv4() {
        let auth = temp_key_file();
        let error = Cli::try_parse_from([
            "jsh",
            "listen",
            "--port",
            "23670",
            "--gate-ipv4",
            " 127.0.0.1",
            "--auth",
            auth.path().to_str().unwrap(),
        ])
        .expect_err("clap should reject whitespace-padded --gate-ipv4 values");

        assert!(
            error
                .to_string()
                .contains("leading or trailing whitespace is not allowed in IP addresses")
        );
    }

    #[test]
    fn rejects_too_large_port_with_guidance() {
        let id = temp_key_file();
        let error = Cli::try_parse_from([
            "jsh",
            "reverse-tunnel",
            "--host-fqdn",
            "jsh.example.com",
            "--host-port",
            "70000",
            "--id",
            id.path().to_str().unwrap(),
            "--gate-port",
            "18080",
            "--local-port",
            "8080",
        ])
        .expect_err("clap should reject ports above 65535");

        assert!(error.to_string().contains("`70000` is too large"));
    }

    #[test]
    fn rejects_missing_key_path_with_guidance() {
        let missing = TempDir::new().unwrap().path().join("missing.pem");
        let error = Cli::try_parse_from([
            "jsh",
            "listen",
            "--port",
            "23670",
            "--gate-ipv4",
            "127.0.0.1",
            "--auth",
            missing.to_str().unwrap(),
        ])
        .expect_err("clap should reject missing key files");

        let rendered = error.to_string();
        assert!(rendered.contains("expected a path to an existing PEM key file"));
        assert!(rendered.contains("does not exist"));
    }

    #[test]
    fn rejects_directory_key_path_with_guidance() {
        let dir = TempDir::new().unwrap();
        let error = Cli::try_parse_with_guidance_from([
            "jsh",
            "listen",
            "--port",
            "23670",
            "--gate-ipv4",
            "127.0.0.1",
            "--auth",
            dir.path().to_str().unwrap(),
        ])
        .expect_err("clap should reject directory paths for key files");

        let rendered = error.to_string();
        assert!(rendered.contains("expected a path to a PEM key file"));
        assert!(rendered.contains("is not a regular file"));
        assert!(
            rendered.contains("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256")
        );
    }

    #[test]
    fn missing_auth_includes_key_preparation_guidance() {
        let error = Cli::try_parse_with_guidance_from([
            "jsh",
            "listen",
            "--port",
            "23670",
            "--gate-ipv4",
            "127.0.0.1",
        ])
        .expect_err("clap should reject missing --auth");

        let rendered = error.to_string();
        assert!(rendered.contains("the following required arguments were not provided"));
        assert!(rendered.contains("--auth <PATH>"));
        assert!(rendered.contains("mkdir -p ~/.config/jsh"));
        assert!(rendered.contains("`--auth ~/.config/jsh/authorized-key.pem`"));
    }

    #[test]
    fn missing_id_includes_key_preparation_guidance() {
        let error = Cli::try_parse_with_guidance_from([
            "jsh",
            "reverse-tunnel",
            "--host-fqdn",
            "jsh.example.com",
            "--host-port",
            "23670",
            "--gate-port",
            "18080",
            "--local-port",
            "8080",
        ])
        .expect_err("clap should reject missing --id");

        let rendered = error.to_string();
        assert!(rendered.contains("--id <PATH>"));
        assert!(
            rendered.contains("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256")
        );
        assert!(rendered.contains("`--id ~/.config/jsh/private-key.pem`"));
    }

    #[test]
    fn invalid_auth_path_includes_key_preparation_guidance() {
        let missing = TempDir::new().unwrap().path().join("missing.pem");
        let error = Cli::try_parse_with_guidance_from([
            "jsh",
            "listen",
            "--port",
            "23670",
            "--gate-ipv4",
            "127.0.0.1",
            "--auth",
            missing.to_str().unwrap(),
        ])
        .expect_err("clap should reject missing key files");

        let rendered = error.to_string();
        assert!(rendered.contains("does not exist"));
        assert!(rendered.contains("mkdir -p ~/.config/jsh"));
    }

    #[test]
    fn guided_parse_errors_end_with_newline() {
        let error = Cli::try_parse_with_guidance_from([
            "jsh",
            "listen",
            "--port",
            "23670",
            "--gate-ipv4",
            "127.0.0.1",
        ])
        .expect_err("clap should reject missing --auth");

        assert!(error.to_string().ends_with('\n'));
    }

    fn temp_key_file() -> NamedTempFile {
        NamedTempFile::new().expect("temporary key file should be created")
    }

    fn render_cli_help<const N: usize>(args: [&str; N]) -> String {
        let error = Cli::try_parse_from(args).expect_err("`--help` should stop parsing");
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
        error.to_string()
    }

    fn assert_ordered(text: &str, fragments: &[&str]) {
        let mut last_index = 0;
        for fragment in fragments {
            let offset = text[last_index..]
                .find(fragment)
                .unwrap_or_else(|| panic!("expected to find `{fragment}` in:\n{text}"));
            last_index += offset + fragment.len();
        }
    }
}
