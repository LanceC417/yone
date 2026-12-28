//! Yone local operator command line. This binary never opens a remote control
//! socket and never logs configuration content or credentials.

use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::{json, Value};
use yone_cli::control::ControlServer;
use yone_cli::operator::{decode_config, read_bounded, redacted_import_preview};
use yone_core::{Config, ConfigError, RouteError};
use yone_import::{ImportError, ImportOptions};
use yone_runtime::{
    compatibility_matrix, review_input, ImportCollisionPolicy, RuntimeEngine, RuntimeError,
    RuntimeStatus, TrustAnchors,
};

const USAGE: &str = "yone <command>\n\nCommands:\n  version\n  check --config <file|->\n  explain --config <file|-> <host> <port>\n  preview --config <file|-> [--baseline <file|->]\n  import [--collect] --input <file|->\n  review --input <file|-> [--baseline <file|->] [--collect] [--replace]\n  compat\n  serve --config <file|-> [--control <loopback-addr> --control-token-env <ENV>]\n";

#[derive(Debug)]
enum CliError {
    Usage(&'static str),
    Io(&'static str),
    Config(ConfigError),
    Route(RouteError),
    Import(ImportError),
    Runtime(RuntimeError),
    Control(&'static str),
}

impl CliError {
    fn code(&self) -> &str {
        match self {
            Self::Usage(code) | Self::Io(code) | Self::Control(code) => code,
            Self::Config(error) => error.code.as_str(),
            Self::Route(error) => error.code.as_str(),
            Self::Import(error) => error.code(),
            Self::Runtime(error) => error.code.as_str(),
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::Usage(message) | Self::Io(message) | Self::Control(message) => message,
            Self::Config(error) => error.message.as_str(),
            Self::Route(error) => error.message.as_str(),
            Self::Import(error) => error.description(),
            Self::Runtime(error) => error.message.as_str(),
        }
    }

    fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::Io(_) => 3,
            Self::Config(_) | Self::Route(_) | Self::Import(_) => 4,
            Self::Runtime(_) | Self::Control(_) => 1,
        }
    }
}

impl From<ConfigError> for CliError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}
impl From<RouteError> for CliError {
    fn from(error: RouteError) -> Self {
        Self::Route(error)
    }
}
impl From<ImportError> for CliError {
    fn from(error: ImportError) -> Self {
        Self::Import(error)
    }
}
impl From<RuntimeError> for CliError {
    fn from(error: RuntimeError) -> Self {
        Self::Runtime(error)
    }
}

fn print_json(value: &Value) {
    println!("{value}");
}

fn read_config(path: &str) -> Result<String, CliError> {
    let bytes = if path == "-" {
        read_bounded(std::io::stdin().lock(), yone_core::MAX_CONFIG_BYTES + 1).map_err(|code| {
            CliError::Io(if code == "INPUT_TOO_LARGE" {
                "CONFIG_TOO_LARGE"
            } else {
                "CONFIG_READ_FAILED"
            })
        })?
    } else {
        let file =
            File::open(PathBuf::from(path)).map_err(|_| CliError::Io("CONFIG_READ_FAILED"))?;
        let mut bytes = Vec::new();
        file.take((yone_core::MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| CliError::Io("CONFIG_READ_FAILED"))?;
        bytes
    };
    if bytes.len() > yone_core::MAX_CONFIG_BYTES {
        return Err(CliError::Io("CONFIG_TOO_LARGE"));
    }
    let text = decode_config(&bytes).map_err(|_| CliError::Io("CONFIG_NOT_UTF8"))?;
    Ok(text.to_owned())
}

fn parse_config(path: &str) -> Result<Config, CliError> {
    let source = read_config(path)?;
    Ok(yone_core::parse_config(&source)?)
}

/// Read an untrusted file or stdin up to a caller-supplied byte limit.
/// Diagnostics are fixed codes and never echo content or filesystem paths.
fn read_input(path: &str, limit: usize, oversized: &'static str) -> Result<Vec<u8>, CliError> {
    if path == "-" {
        return read_bounded(std::io::stdin().lock(), limit).map_err(|code| {
            CliError::Io(if code == "INPUT_TOO_LARGE" {
                oversized
            } else {
                "INPUT_READ_FAILED"
            })
        });
    }
    let file = File::open(PathBuf::from(path)).map_err(|_| CliError::Io("INPUT_READ_FAILED"))?;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| CliError::Io("INPUT_READ_FAILED"))?;
    if bytes.len() > limit {
        return Err(CliError::Io(oversized));
    }
    Ok(bytes)
}

fn preview_command(args: &[String]) -> Result<(), CliError> {
    let mut config: Option<String> = None;
    let mut baseline: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--config" if config.is_none() => {
                config = Some(take_value(args, &mut index, "PREVIEW_CONFIG_REQUIRED")?);
            }
            "--baseline" if baseline.is_none() => {
                baseline = Some(take_value(args, &mut index, "PREVIEW_BASELINE_REQUIRED")?);
            }
            _ => {
                return Err(CliError::Usage(
                    "PREVIEW_USAGE: yone preview --config <file|-> [--baseline <file|->]",
                ))
            }
        }
        index += 1;
    }
    let config = config.ok_or(CliError::Usage(
        "PREVIEW_USAGE: yone preview --config <file|-> [--baseline <file|->]",
    ))?;
    let candidate = read_input(&config, yone_core::MAX_CONFIG_BYTES, "CONFIG_TOO_LARGE")?;
    let baseline = match baseline {
        Some(path) => Some(read_input(
            &path,
            yone_core::MAX_CONFIG_BYTES,
            "CONFIG_TOO_LARGE",
        )?),
        None => None,
    };
    let report = yone_core::preview_config_bytes(&candidate, baseline.as_deref());
    print_json(&json!({"ok": true, "data": report}));
    Ok(())
}

fn import_command(args: &[String]) -> Result<(), CliError> {
    let mut input: Option<String> = None;
    let mut collect = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--input" if input.is_none() => {
                input = Some(take_value(args, &mut index, "IMPORT_INPUT_REQUIRED")?);
            }
            "--collect" if !collect => collect = true,
            _ => {
                return Err(CliError::Usage(
                    "IMPORT_USAGE: yone import [--collect] --input <file|->",
                ))
            }
        }
        index += 1;
    }
    let input = input.ok_or(CliError::Usage(
        "IMPORT_USAGE: yone import [--collect] --input <file|->",
    ))?;
    let bytes = read_input(&input, yone_import::MAX_INPUT_BYTES, "INPUT_TOO_LARGE")?;
    let options = if collect {
        ImportOptions::collect()
    } else {
        ImportOptions::strict()
    };
    let report = yone_import::import_subscription_with_options(&bytes, options)?;
    print_json(&json!({"ok": true, "data": redacted_import_preview(&report)}));
    Ok(())
}

fn take_value(
    args: &[String],
    index: &mut usize,
    option: &'static str,
) -> Result<String, CliError> {
    *index += 1;
    args.get(*index).cloned().ok_or(CliError::Usage(option))
}

/// Offline compatibility review. Never starts a runtime, resolver, or socket
/// and never echoes raw input. The baseline is optional and must be a full-v2
/// configuration when supplied.
fn review_command(args: &[String]) -> Result<(), CliError> {
    let mut input: Option<String> = None;
    let mut baseline: Option<String> = None;
    let mut collect = false;
    let mut replace = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--input" if input.is_none() => {
                input = Some(take_value(args, &mut index, "REVIEW_INPUT_REQUIRED")?);
            }
            "--baseline" if baseline.is_none() => {
                baseline = Some(take_value(args, &mut index, "REVIEW_BASELINE_REQUIRED")?);
            }
            "--collect" if !collect => collect = true,
            "--replace" if !replace => replace = true,
            _ => {
                return Err(CliError::Usage(
                    "REVIEW_USAGE: yone review --input <file|-> [--baseline <file|->] [--collect] [--replace]",
                ))
            }
        }
        index += 1;
    }
    let input = input.ok_or(CliError::Usage(
        "REVIEW_USAGE: yone review --input <file|-> [--baseline <file|->] [--collect] [--replace]",
    ))?;
    let bytes = read_input(&input, yone_import::MAX_INPUT_BYTES, "INPUT_TOO_LARGE")?;
    let baseline = match baseline {
        Some(path) => Some(read_config(&path)?),
        None => None,
    };
    let options = if collect {
        ImportOptions::collect()
    } else {
        ImportOptions::strict()
    };
    let collision = if replace {
        ImportCollisionPolicy::Replace
    } else {
        ImportCollisionPolicy::Reject
    };
    let report = review_input(
        &bytes,
        baseline.as_deref(),
        options,
        collision,
        &TrustAnchors::Webpki,
    )?;
    print_json(&json!({"ok": true, "data": report}));
    Ok(())
}

/// Resolve one offline explanation through the runtime facade. Legacy
/// decisions keep their frozen JSON shape and route-error exit semantics;
/// full-v2 decisions are exactly the sanitized JSON produced by the facade.
fn offline_explain(config: Config, host: &str, port: u16) -> Result<Value, CliError> {
    let engine = RuntimeEngine::from_config(config);
    match engine.explain(host, port) {
        Ok(decision) => Ok(decision),
        Err(error) if !engine.is_full() => Err(CliError::Route(RouteError {
            code: error.code,
            message: error.message,
        })),
        Err(error) => Err(CliError::Runtime(error)),
    }
}

struct ServeArgs {
    config: String,
    control: Option<SocketAddr>,
    token_env: Option<String>,
}

fn parse_serve(args: &[String]) -> Result<ServeArgs, CliError> {
    let mut config = None;
    let mut control = None;
    let mut token_env = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--config" if config.is_none() => {
                config = Some(take_value(args, &mut index, "SERVE_CONFIG_REQUIRED")?)
            }
            "--control" if control.is_none() => {
                let value = take_value(args, &mut index, "SERVE_CONTROL_INVALID")?;
                control = Some(
                    value
                        .parse::<SocketAddr>()
                        .map_err(|_| CliError::Usage("SERVE_CONTROL_INVALID"))?,
                );
            }
            "--control-token-env" if token_env.is_none() => {
                token_env = Some(take_value(args, &mut index, "SERVE_TOKEN_ENV_INVALID")?)
            }
            _ => return Err(CliError::Usage("SERVE_ARGUMENT_INVALID")),
        }
        index += 1;
    }
    let config = config.ok_or(CliError::Usage("SERVE_CONFIG_REQUIRED"))?;
    if control.is_some() != token_env.is_some() {
        return Err(CliError::Usage("SERVE_CONTROL_REQUIRES_TOKEN_ENV"));
    }
    Ok(ServeArgs {
        config,
        control,
        token_env,
    })
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn serve(args: ServeArgs) -> Result<(), CliError> {
    let config = parse_config(&args.config)?;
    let control_token = match &args.token_env {
        Some(name) if name.is_empty() || name.bytes().any(|b| b == b'=' || b == 0) => {
            return Err(CliError::Usage("SERVE_TOKEN_ENV_INVALID"))
        }
        Some(name) => match std::env::var(name) {
            Ok(token) if !token.is_empty() => Some(token),
            _ => return Err(CliError::Control("CONTROL_TOKEN_UNAVAILABLE")),
        },
        None => None,
    };
    let engine = RuntimeEngine::from_config(config);
    let status = engine.start().await?;
    let mixed_address = match &status {
        RuntimeStatus::Legacy(status) => status.mixed_address.clone(),
        RuntimeStatus::Full(status) => status.mixed_address.clone(),
    };
    let control = match (args.control, control_token) {
        (Some(addr), Some(token)) => {
            match ControlServer::start(engine.clone(), addr, token).await {
                Ok(server) => Some(server),
                Err(_) => {
                    let _ = engine.stop().await;
                    return Err(CliError::Control("CONTROL_START_FAILED"));
                }
            }
        }
        _ => None,
    };
    let mut startup = json!({
        "event": "started",
        "mixed_address": mixed_address,
        "config_generation": engine.config_generation(),
    });
    if let Some(server) = &control {
        startup["control_address"] = json!(server.local_addr().to_string());
    }
    print_json(&startup);
    use std::io::Write;
    let _ = std::io::stdout().flush();
    wait_for_signal().await;
    if let Some(server) = control {
        server.shutdown().await;
    }
    let final_status = engine.stop().await;
    print_json(&json!({"event": "stopped", "status": final_status}));
    Ok(())
}

async fn run() -> Result<(), CliError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "USAGE: yone <version|check|explain|preview|import|review|compat|serve>",
        ));
    };
    let rest = &args[1..];
    match command {
        "version" | "--version" | "-V" => {
            if !rest.is_empty() {
                return Err(CliError::Usage("VERSION_TAKES_NO_ARGUMENTS"));
            }
            print_json(&json!({
                "name": "yone",
                "version": env!("CARGO_PKG_VERSION"),
                "core_version": yone_core::VERSION,
                "abi_version": yone_core::ABI_VERSION,
            }));
            Ok(())
        }
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(())
        }
        "check" | "validate" => {
            let (path, extra) = match rest {
                [flag, path] if flag == "--config" => (path.as_str(), false),
                _ => ("", true),
            };
            if extra {
                return Err(CliError::Usage("CHECK_USAGE: yone check --config <file|->"));
            }
            let config = parse_config(path)?;
            print_json(&json!({"ok": true, "data": {"summary": config.summary()}}));
            Ok(())
        }
        "explain" => {
            if rest.len() != 4 || rest[0] != "--config" {
                return Err(CliError::Usage(
                    "EXPLAIN_USAGE: yone explain --config <file|-> <host> <port>",
                ));
            }
            let config = parse_config(&rest[1])?;
            let port = rest[3]
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or(CliError::Usage("EXPLAIN_INVALID_PORT"))?;
            let decision = offline_explain(config, &rest[2], port)?;
            print_json(&json!({"ok": true, "data": decision}));
            Ok(())
        }
        "serve" => {
            let parsed = parse_serve(rest)?;
            serve(parsed).await
        }
        "preview" => preview_command(rest),
        "import" => import_command(rest),
        "review" => review_command(rest),
        "compat" => {
            if !rest.is_empty() {
                return Err(CliError::Usage("COMPAT_TAKES_NO_ARGUMENTS"));
            }
            print_json(&json!({"ok": true, "data": compatibility_matrix()}));
            Ok(())
        }
        _ => Err(CliError::Usage(
            "USAGE: yone <version|check|explain|preview|import|review|compat|serve>",
        )),
    }
}

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!(
                "{}",
                json!({"ok": false, "error": {"code": "RUNTIME_UNAVAILABLE", "message": "unable to create CLI runtime"}})
            );
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let code = error.exit_code();
            eprintln!(
                "{}",
                json!({"ok": false, "error": {"code": error.code(), "message": error.message()}})
            );
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY: &str = "mixed-port: 0\nbind-address: 127.0.0.1\nmode: rule\nrules:\n  - DOMAIN,blocked.invalid,REJECT\n  - MATCH,DIRECT\n";
    const FULL: &str = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - DOMAIN,blocked.invalid,REJECT\n  - MATCH,DIRECT\n";

    #[test]
    fn offline_explain_preserves_legacy_shape_and_route_errors() {
        let config = yone_core::parse_config(LEGACY).unwrap();
        let decision = offline_explain(config.clone(), "blocked.invalid", 443).unwrap();
        assert_eq!(decision["action"], "REJECT");
        assert_eq!(decision["target"], "REJECT");
        assert_eq!(decision["rule"], "DOMAIN,blocked.invalid,REJECT");
        assert_eq!(decision["rule_index"], 1);
        assert_eq!(decision["host"], "blocked.invalid");
        assert_eq!(decision["port"], 443);
        assert_eq!(decision.as_object().unwrap().len(), 6);

        let invalid = offline_explain(config.clone(), "blocked.invalid", 0).unwrap_err();
        assert!(matches!(&invalid, CliError::Route(error) if error.code == "INVALID_PORT"));
        assert_eq!(invalid.code(), "INVALID_PORT");
        assert_eq!(invalid.exit_code(), 4);
        let malformed = offline_explain(config, "bad..host", 443).unwrap_err();
        assert!(matches!(&malformed, CliError::Route(_)));
        assert_eq!(malformed.exit_code(), 4);
    }

    #[test]
    fn offline_explain_routes_full_profile_through_facade() {
        let config = yone_core::parse_config(FULL).unwrap();
        let engine = RuntimeEngine::from_config(config.clone());
        assert!(engine.is_full());
        let expected = engine.explain("blocked.invalid", 443).unwrap();
        assert_eq!(
            expected,
            serde_json::json!({
                "generation": 1,
                "host": "blocked.invalid",
                "port": 443,
                "network": "tcp",
                "inbound": "http|socks5",
                "inbound_candidates": ["http", "socks5"],
                "action": "REJECT",
                "target": "REJECT",
                "rule_index": 1,
                "passed_rules": [],
                "executable": true,
                "reason": null,
                "message": null,
                "plan": {"kind": "reject", "drops": false, "dial_upstream": false},
                "group": null,
                "group_kind": null,
                "selection": null,
                "node": null,
                "protocol": null,
            })
        );

        // CLI explain delegates to the same facade. Full-v2 failures keep the
        // facade's typed code and sanitized message, with runtime exit code 1.
        let decision = offline_explain(config.clone(), "blocked.invalid", 443).unwrap();
        assert_eq!(decision, expected);
        let expected_error = engine.explain("blocked.invalid", 0).unwrap_err();
        let projected = offline_explain(config.clone(), "blocked.invalid", 0).unwrap_err();
        assert!(
            matches!(&projected, CliError::Runtime(inner) if inner.code == expected_error.code && inner.message == expected_error.message)
        );
        assert_eq!(projected.exit_code(), 1);
        assert!(!projected.message().contains("full-runtime-secret"));
        let malformed = offline_explain(config, "bad..host-secret-marker", 443).unwrap_err();
        assert!(matches!(&malformed, CliError::Runtime(inner) if inner.code == "INVALID_HOST"));
        assert_eq!(malformed.exit_code(), 1);
        assert!(!malformed.message().contains("secret-marker"));
    }
}
