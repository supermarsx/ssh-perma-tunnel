//! Clap-derived command-line interface for `spt`.
//!
//! This crate exposes the full command tree as a `Cli` value. The binary
//! ([`spt-bin`]) is responsible for dispatching parsed commands to their
//! implementing crates; this crate intentionally contains no runtime logic
//! beyond shell-completion generation, which is trivial and lives in
//! [`groups::completion`].

#![allow(clippy::large_enum_variant)]
#![allow(clippy::doc_markdown)]
#![warn(missing_docs)]
// t8-E1: blanket allow — clap-derived Cli has 41 missing-docs (every
// public `enum Command` variant + `Args` struct field), all of which
// are documented in `docs/cli-reference.md` and shown by `--help`.
// Adding `///` to every variant is mechanical follow-up for v1.1.
#![allow(missing_docs)]

use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};

pub mod groups;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// Root `spt` command.
#[derive(Parser, Debug)]
#[command(
    name = "spt",
    version,
    about = "Permanent SSH2/SSH3 tunnels with reconnect, observability, and service integration.",
    long_about = None,
    propagate_version = true,
)]
pub struct Cli {
    /// Global options that apply to every subcommand.
    #[command(flatten)]
    pub global: GlobalOpts,
    /// The selected top-level command group.
    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    /// Parse `Cli` from the process command line, exiting on error.
    #[must_use]
    pub fn parse_args() -> Self {
        <Self as Parser>::parse()
    }
}

/// Convenience entry point used by the `spt` binary.
#[must_use]
pub fn parse() -> Cli {
    Cli::parse_args()
}

/// Output format for command results.
#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable text (default).
    Human,
    /// Structured JSON.
    Json,
    /// JSON Lines (one record per line).
    Jsonl,
    /// YAML.
    Yaml,
}

/// Tracing log-level selector.
#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum LogLevel {
    /// Only errors.
    Error,
    /// Warnings and above.
    Warn,
    /// Informational and above (default).
    Info,
    /// Debug and above.
    Debug,
    /// Trace and above (very verbose).
    Trace,
}

/// Color policy for human output.
#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum ColorMode {
    /// Auto-detect based on tty.
    Auto,
    /// Always emit color escapes.
    Always,
    /// Never emit color escapes.
    Never,
}

/// Globally-applicable flags. See spec §7.1.
#[derive(Args, Debug, Clone)]
pub struct GlobalOpts {
    /// Path to a single config file.
    #[arg(long, env = "SPT_CONFIG", global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Path to a directory of `*.toml` configs (loaded in lexical order).
    #[arg(long, global = true, value_name = "PATH")]
    pub config_dir: Option<PathBuf>,
    /// HTTPS URL of a remote config to fetch.
    #[arg(long, env = "SPT_CONFIG_URL", global = true, value_name = "URL")]
    pub config_url: Option<String>,
    /// SHA-256 fingerprint pin for `--config-url`.
    #[arg(long, global = true, value_name = "SHA256")]
    pub config_fingerprint: Option<String>,
    /// Override the runtime state directory.
    #[arg(long, env = "SPT_STATE_DIR", global = true, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,
    /// Portable mode: keep all runtime state next to the executable instead
    /// of OS-standard locations (no OS install required).
    ///
    /// `main.rs` performs a raw pre-clap scan of the argv for this flag so
    /// portable paths are resolved before the runtime is built; this
    /// declaration exists so the flag is visible to `--help`, generated
    /// shell completions, and the man pages.
    #[arg(long, global = true)]
    pub portable: bool,
    /// Restrict operations to the named profile.
    #[arg(long, global = true, value_name = "NAME")]
    pub profile: Option<String>,
    /// Output format for command results.
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
    /// Convenience alias for `--output json`.
    #[arg(long, global = true)]
    pub json: bool,
    /// Tracing log level.
    #[arg(long, global = true, value_enum, default_value_t = LogLevel::Info)]
    pub log_level: LogLevel,
    /// Color policy for human output.
    #[arg(long, global = true, value_enum, default_value_t = ColorMode::Auto)]
    pub color: ColorMode,
    /// Suppress non-essential output.
    #[arg(long, short = 'q', global = true)]
    pub quiet: bool,
    /// Increase verbosity (repeat for more).
    #[arg(long, short = 'v', action = ArgAction::Count, global = true)]
    pub verbose: u8,
    /// Disable color (legacy convenience flag; use `--color never`).
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Show what would happen without making changes.
    #[arg(long, global = true)]
    pub dry_run: bool,
}

/// Top-level command groups. See spec §7.2.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Manage configuration files (init, validate, diff, render, reload).
    Config(groups::config::ConfigCmd),
    /// Manage SSH/SSH3 tunnel profiles.
    Profile(groups::profile::ProfileCmd),
    /// Manage forwards (local/remote TCP, UDP).
    Forward(groups::forward::ForwardCmd),
    /// Run, inspect, and control tunnels.
    Tunnel(groups::tunnel::TunnelCmd),
    /// Install and control native services.
    Service(groups::service::ServiceCmd),
    /// Generate, inspect, and install SSH keys.
    Key(groups::key::KeyCmd),
    /// Manage the secret vault and OS keychain references.
    Secret(groups::secret::SecretCmd),
    /// Authentication helpers.
    Auth(groups::auth::AuthCmd),
    /// Built-in DNS resolver and hosts-file management.
    Dns(groups::dns::DnsCmd),
    /// Inspect and manage OS firewall / packet-filter rules.
    Firewall(groups::firewall::FirewallCmd),
    /// Log tailing, sink testing, and export.
    Log(groups::log::LogCmd),
    #[cfg_attr(
        feature = "snmp",
        doc = "Metrics, SNMP, and Windows Event Log helpers."
    )]
    #[cfg_attr(not(feature = "snmp"), doc = "Metrics and Windows Event Log helpers.")]
    Observe(groups::observe::ObserveCmd),
    /// Event bindings and sinks.
    Event(groups::event::EventCmd),
    /// Statistics summaries and live counters.
    Stats(groups::stats::StatsCmd),
    /// Inspect and manage active sessions.
    Session(groups::session::SessionCmd),
    // t6-Bwire: wire FTP→SFTP translator group (declared in groups::ftp by
    // t6-e6) into the top-level command tree, alongside the SFTP group.
    /// FTP→SFTP translator service.
    Ftp(groups::ftp::FtpCmd),
    /// SFTP file operations and mount planning.
    Sftp(groups::sftp::SftpCmd),
    /// Targeted diagnostics and support bundles.
    Diagnose(groups::diagnose::DiagnoseCmd),
    /// Controlled benchmarking against forwards.
    Benchmark(groups::benchmark::BenchmarkCmd),
    /// Built-in MCP server controls.
    Mcp(groups::mcp::McpCmd),
    /// Run the in-repo SSH3 (QUIC + HTTP/3) server end — the responder half of
    /// an spt↔spt SSH3 tunnel.
    #[command(name = "ssh3-serve")]
    Ssh3Serve(groups::ssh3::Ssh3ServeCmd),
    /// Show overall app status — daemon, tunnels/profiles, forwards, and
    /// subsystems (status API, MCP, DNS, metrics, remote-config, events,
    /// services).
    Status(groups::status::StatusCmd),
    /// Controls for the read-only HTTP status API.
    StatusApi(groups::status::StatusApiCmd),
    /// Generate shell completions.
    Completion(groups::completion::CompletionCmd),
    /// List bundled libraries and their licenses.
    About(groups::about::AboutCmd),
    /// Terminate every running `spt` instance on this host.
    Kill(groups::kill::KillCmd),
    /// Embedded auto-updater (off by default). Manual commands work
    /// regardless of the `[updater].enabled` flag; the background
    /// polling thread is only spawned when explicitly enabled.
    Update(groups::update::UpdateCmd),
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_debug_assert() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_root_help() {
        let err = Cli::try_parse_from(["spt", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
    }

    #[test]
    fn kill_timeout_preserves_human_readable_cli_values() {
        for (args, expected) in [
            (vec!["spt", "kill"], 5),
            (vec!["spt", "kill", "--timeout", "1m30s"], 90),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            let Command::Kill(kill) = cli.command else {
                panic!("wrong command");
            };
            assert_eq!(kill.timeout, std::time::Duration::from_secs(expected));
        }
        let invalid = Cli::try_parse_from(["spt", "kill", "--timeout", "5"]).unwrap_err();
        assert_eq!(invalid.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn parses_config_validate() {
        let cli = Cli::try_parse_from(["spt", "config", "validate", "--strict"]).unwrap();
        match cli.command {
            Command::Config(_) => {}
            _ => panic!("wrong command"),
        }
    }

    #[test]
    fn parses_profile_add() {
        Cli::try_parse_from([
            "spt",
            "profile",
            "add",
            "edge",
            "--protocol",
            "ssh2",
            "--host",
            "a.example",
            "--user",
            "ubuntu",
        ])
        .unwrap();
    }

    #[test]
    fn parses_forward_add_local() {
        Cli::try_parse_from([
            "spt",
            "forward",
            "add",
            "local",
            "--profile",
            "p1",
            "--listen",
            "127.0.0.1:5432",
            "--to",
            "db:5432",
            "--tcp",
        ])
        .unwrap();
    }

    #[test]
    fn parses_log_remote_test() {
        Cli::try_parse_from([
            "spt",
            "log",
            "remote",
            "test",
            "--sink",
            "syslog",
            "--send-test-record",
        ])
        .unwrap();
    }

    #[test]
    fn parses_tunnel_run_foreground_once() {
        Cli::try_parse_from(["spt", "tunnel", "run", "--foreground", "--once"]).unwrap();
    }

    #[test]
    fn parses_service_install() {
        Cli::try_parse_from([
            "spt", "service", "install", "--config", "c.toml", "--system",
        ])
        .unwrap();
    }

    #[test]
    fn parses_key_generate_ed25519() {
        Cli::try_parse_from([
            "spt",
            "key",
            "generate",
            "--type",
            "ed25519",
            "--out",
            "id_ed25519",
        ])
        .unwrap();
    }

    #[test]
    fn parses_secret_set_prompt() {
        Cli::try_parse_from(["spt", "secret", "set", "db/password", "--prompt"]).unwrap();
    }

    #[test]
    fn parses_auth_test() {
        Cli::try_parse_from(["spt", "auth", "test", "p1"]).unwrap();
    }

    #[test]
    fn parses_dns_record_add() {
        Cli::try_parse_from([
            "spt",
            "dns",
            "record",
            "add",
            "svc.local",
            "--addr",
            "10.0.0.1",
            "--ttl",
            "5m",
        ])
        .unwrap();
    }

    #[test]
    fn parses_firewall_apply() {
        Cli::try_parse_from(["spt", "firewall", "apply", "--system", "--dry-run"]).unwrap();
    }

    #[test]
    fn parses_sftp_mount_add() {
        Cli::try_parse_from([
            "spt",
            "sftp",
            "mount",
            "add",
            "--profile",
            "edge",
            "--name",
            "data",
            "--remote",
            "/srv/data",
            "--mount-point",
            "/mnt/data",
            "--cache",
            "metadata",
        ])
        .unwrap();
    }

    #[test]
    fn parses_log_tail_follow() {
        Cli::try_parse_from(["spt", "log", "tail", "--follow", "--since", "1h"]).unwrap();
    }

    #[test]
    fn parses_observe_metrics() {
        Cli::try_parse_from(["spt", "observe", "metrics", "--format", "prometheus"]).unwrap();
    }

    #[cfg(feature = "snmp")]
    #[test]
    fn parses_observe_snmp_when_feature_enabled() {
        Cli::try_parse_from(["spt", "observe", "snmp", "test-trap", "--sink", "ops"]).unwrap();
    }

    #[cfg(not(feature = "snmp"))]
    #[test]
    fn rejects_observe_snmp_without_feature() {
        assert!(
            Cli::try_parse_from(["spt", "observe", "snmp", "test-trap", "--sink", "ops"]).is_err()
        );
    }

    #[test]
    fn parses_event_replay() {
        Cli::try_parse_from([
            "spt",
            "event",
            "replay",
            "--since",
            "10m",
            "--binding",
            "ops",
        ])
        .unwrap();
    }

    #[test]
    fn parses_stats_summary() {
        Cli::try_parse_from(["spt", "stats", "summary", "--profile", "p1", "--json"]).unwrap();
    }

    #[test]
    fn parses_session_close() {
        Cli::try_parse_from([
            "spt", "session", "close", "abc123", "--grace", "5s", "--reason", "drain",
        ])
        .unwrap();
    }

    #[test]
    fn parses_diagnose_port() {
        Cli::try_parse_from([
            "spt",
            "diagnose",
            "port",
            "--host",
            "h",
            "--port",
            "443",
            "--tcp",
            "--autodetect-service",
        ])
        .unwrap();
    }

    #[test]
    fn parses_benchmark_run() {
        Cli::try_parse_from([
            "spt",
            "benchmark",
            "run",
            "--driver",
            "latency",
            "--profile",
            "p1",
            "--forward",
            "f1",
            "--duration",
            "30s",
        ])
        .unwrap();
    }

    #[test]
    fn parses_mcp_serve() {
        Cli::try_parse_from(["spt", "mcp", "serve", "--stdio", "--read-only", "--enable"]).unwrap();
    }

    #[test]
    fn parses_ssh3_serve() {
        let cli = Cli::try_parse_from([
            "spt",
            "ssh3-serve",
            "--listen",
            "127.0.0.1:8443",
            "--cert",
            "server.pem",
            "--key",
            "server.key",
            "--allow-target",
            "db.internal:5432",
            "--protocol-token",
            "ssh3",
        ])
        .unwrap();
        match cli.command {
            Command::Ssh3Serve(c) => {
                assert_eq!(c.listen, "127.0.0.1:8443");
                assert_eq!(c.cert.as_deref(), Some(std::path::Path::new("server.pem")));
                assert_eq!(c.key.as_deref(), Some(std::path::Path::new("server.key")));
                assert_eq!(c.allow_targets, vec!["db.internal:5432".to_string()]);
                assert_eq!(c.protocol_token, "ssh3");
                assert!(!c.self_signed);
            }
            other => panic!("expected Command::Ssh3Serve, got {other:?}"),
        }
    }

    #[test]
    fn parses_ssh3_serve_self_signed_defaults_listen() {
        let cli = Cli::try_parse_from(["spt", "ssh3-serve", "--self-signed"]).unwrap();
        match cli.command {
            Command::Ssh3Serve(c) => {
                assert_eq!(c.listen, "127.0.0.1:443");
                assert!(c.self_signed);
                assert!(c.cert.is_none());
                assert_eq!(c.protocol_token, "ssh3");
                assert_eq!(c.self_signed_sans, vec!["localhost".to_string()]);
            }
            other => panic!("expected Command::Ssh3Serve, got {other:?}"),
        }
    }

    #[test]
    fn ssh3_serve_self_signed_conflicts_with_cert() {
        // `--self-signed` and `--cert` are mutually exclusive.
        assert!(Cli::try_parse_from([
            "spt",
            "ssh3-serve",
            "--self-signed",
            "--cert",
            "server.pem",
        ])
        .is_err());
    }

    #[test]
    fn parses_status_overview() {
        let cli = Cli::try_parse_from(["spt", "status"]).unwrap();
        match cli.command {
            Command::Status(_) => {}
            other => panic!("expected Command::Status, got {other:?}"),
        }
    }

    #[test]
    fn parses_status_overview_json() {
        let cli = Cli::try_parse_from(["spt", "status", "--json"]).unwrap();
        match cli.command {
            Command::Status(c) => assert!(c.json),
            other => panic!("expected Command::Status, got {other:?}"),
        }
    }

    #[test]
    fn parses_status_overview_detail() {
        let cli = Cli::try_parse_from(["spt", "status", "--detail"]).unwrap();
        match cli.command {
            Command::Status(c) => assert!(c.detail),
            other => panic!("expected Command::Status, got {other:?}"),
        }
    }

    #[test]
    fn parses_status_overview_watch() {
        let cli = Cli::try_parse_from(["spt", "status", "--watch"]).unwrap();
        match cli.command {
            Command::Status(c) => assert!(c.watch),
            other => panic!("expected Command::Status, got {other:?}"),
        }
    }

    #[test]
    fn parses_status_api_serve() {
        let cli =
            Cli::try_parse_from(["spt", "status-api", "serve", "--bind", "127.0.0.1:0"]).unwrap();
        match cli.command {
            Command::StatusApi(c) => match c.command {
                groups::status::StatusApiSub::Serve(_) => {}
                other => panic!("expected StatusApiSub::Serve, got {other:?}"),
            },
            other => panic!("expected Command::StatusApi, got {other:?}"),
        }
    }

    #[test]
    fn parses_status_api_show() {
        let cli = Cli::try_parse_from(["spt", "status-api", "show", "--detail"]).unwrap();
        match cli.command {
            Command::StatusApi(c) => match c.command {
                groups::status::StatusApiSub::Show(args) => assert!(args.detail),
                other => panic!("expected StatusApiSub::Show, got {other:?}"),
            },
            other => panic!("expected Command::StatusApi, got {other:?}"),
        }
    }

    #[test]
    fn parses_status_api_token_rotate() {
        let cli =
            Cli::try_parse_from(["spt", "status-api", "token", "rotate", "--print-token"]).unwrap();
        match cli.command {
            Command::StatusApi(c) => match c.command {
                groups::status::StatusApiSub::Token(t) => match t.command {
                    groups::status::StatusApiTokenSub::Rotate(args) => assert!(args.print_token),
                },
                other => panic!("expected StatusApiSub::Token, got {other:?}"),
            },
            other => panic!("expected Command::StatusApi, got {other:?}"),
        }
    }

    #[test]
    fn parses_completion_generate() {
        Cli::try_parse_from(["spt", "completion", "generate", "bash"]).unwrap();
    }

    // E4-F10 / E4-F8: the `--portable` flag and the remote-config globals
    // (`--config-url` / `--config-fingerprint`) must be declared on
    // `GlobalOpts` so they are accepted in the leading global position and
    // are discoverable via `--help`, completions, and man pages.
    #[test]
    fn parses_global_portable_and_config_url() {
        let cli = Cli::try_parse_from([
            "spt",
            "--portable",
            "--config-url",
            "https://cfg.example/spt.toml",
            "--config-fingerprint",
            "abc123",
            "config",
            "validate",
        ])
        .unwrap();
        assert!(cli.global.portable);
        assert_eq!(
            cli.global.config_url.as_deref(),
            Some("https://cfg.example/spt.toml")
        );
        assert_eq!(cli.global.config_fingerprint.as_deref(), Some("abc123"));
        match cli.command {
            Command::Config(_) => {}
            other => panic!("expected Command::Config, got {other:?}"),
        }
    }

    // `--portable` must also be accepted in the trailing/global position
    // (clap `global = true`), matching the other global flags.
    #[test]
    fn parses_portable_after_subcommand() {
        let cli = Cli::try_parse_from(["spt", "config", "validate", "--portable"]).unwrap();
        assert!(cli.global.portable);
    }

    // t6-Bwire: verify the FTP translator group is reachable from the
    // top-level `spt ftp translator serve` invocation. This pins both the
    // new `Command::Ftp` variant and the underlying clap surface defined by
    // `groups::ftp`.
    #[test]
    fn parses_ftp_translator_serve() {
        let cli = Cli::try_parse_from([
            "spt",
            "ftp",
            "translator",
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--pasv-range",
            "50000-50050",
        ])
        .unwrap();
        match cli.command {
            Command::Ftp(c) => match c.command {
                groups::ftp::FtpSub::Translator(t) => match t.command {
                    groups::ftp::FtpTranslatorSub::Serve(args) => {
                        assert_eq!(args.pasv_range, "50000-50050");
                        let (lo, hi) = args.parse_pasv_range().unwrap();
                        assert_eq!((lo, hi), (50000, 50050));
                    }
                },
            },
            other => panic!("expected Command::Ftp, got {other:?}"),
        }
    }
}
