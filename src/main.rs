//! Spec:
//! - `jsh` exposes two commands: `listen` and `reverse-tunnel`.
//! - `listen` accepts exactly one authorized P-256 public key in PEM form and waits for one
//!   reverse-tunnel control session at a time. See [`crate::server`] for the server flow.
//! - `reverse-tunnel` uses exactly one P-256 private key in PEM form and connects one local TCP
//!   service to one server-side gate port. See [`crate::client`] for the client flow.
//! - The wire protocol, frame layout, and crypto derivation are specified in
//!   [`crate::protocol`], [`crate::framing`], and [`crate::crypto`].
//! - This file only owns CLI dispatch and keeps orchestration shallow so the program structure
//!   stays small.

mod cli;
mod client;
mod crypto;
mod framing;
mod logging;
mod protocol;
mod server;

use anyhow::Result;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match try_main().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if logging::is_initialized() {
                log::error!("{error:#}");
            } else {
                logging::write_fallback_error(format_args!("{error:#}"));
            }
            ExitCode::FAILURE
        }
    }
}

async fn try_main() -> Result<()> {
    let cli = cli::Cli::parse_with_guidance();
    logging::init(cli.log_level)?;

    match cli.command {
        cli::Command::Listen(config) => server::run(config).await,
        cli::Command::ReverseTunnel(config) => client::run(config).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use tempfile::NamedTempFile;

    #[test]
    fn clap_parses_listen_command() {
        let auth = temp_key_file();
        let cli = cli::Cli::parse_from([
            "jsh",
            "listen",
            "--log-level",
            "WARN",
            "--port",
            "23670",
            "--gate-ipv4",
            "127.0.0.1",
            "--auth",
            auth.path().to_str().unwrap(),
        ]);

        match cli.command {
            cli::Command::Listen(config) => {
                assert_eq!(cli.log_level, cli::LogLevel::Warn);
                assert_eq!(config.port, 23670);
                assert_eq!(config.gate_ipv4, std::net::Ipv4Addr::LOCALHOST);
                assert_eq!(config.auth, auth.path());
            }
            _ => panic!("expected listen command"),
        }
    }

    #[test]
    fn clap_parses_reverse_tunnel_command() {
        let id = temp_key_file();
        let cli = cli::Cli::parse_from([
            "jsh",
            "reverse-tunnel",
            "--log-level",
            "DEBUG",
            "--host-fqdn",
            "jsh.example.com",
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
            cli::Command::ReverseTunnel(config) => {
                assert_eq!(cli.log_level, cli::LogLevel::Debug);
                assert_eq!(config.host_fqdn.as_deref(), Some("jsh.example.com"));
                assert_eq!(config.host_ipv4, None);
                assert_eq!(config.host_port, 23670);
                assert_eq!(config.gate_port, 18080);
                assert_eq!(config.local_port, 8080);
            }
            _ => panic!("expected reverse-tunnel command"),
        }
    }

    fn temp_key_file() -> NamedTempFile {
        NamedTempFile::new().expect("temporary key file should be created")
    }
}
