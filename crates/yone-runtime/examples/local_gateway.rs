//! Minimal loopback-only developer example of embedding the Rust runtime.
//!
//! This is an example, not a production daemon or accepted public control
//! surface. It accepts only a loopback bind address, never logs the supplied
//! configuration or credentials, and waits for one newline or EOF on stdin
//! before requesting an explicit graceful stop.
//!
//! Build/run with a synthetic config:
//! cargo run --locked --offline -p yone-runtime --example local_gateway -- /path/to/synthetic.yaml

use std::error::Error;
use std::io::Write;

use yone_core::parse_config;
use yone_runtime::Engine;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .ok_or("usage: local_gateway <synthetic-config.yaml>")?;
    if args.next().is_some() {
        return Err("usage: local_gateway <synthetic-config.yaml>".into());
    }
    let source = std::fs::read_to_string(path)?;
    let config = parse_config(&source)?;
    if !config.bind_address().is_loopback() {
        return Err("local_gateway refuses a non-loopback bind-address; use a controlled synthetic configuration".into());
    }
    let engine = Engine::new(config);
    let status = engine.start().await?;
    let address = status
        .mixed_address
        .ok_or("engine did not publish a mixed listen address")?;
    println!("YONE_MIXED_ADDRESS={address}");
    std::io::stdout().flush()?;

    // A stdin close (for example an orchestrator closing the pipe) also asks
    // for graceful stop. Ignoring a read error avoids treating a parent-pipe
    // condition as a panic while still allowing the explicit stop below.
    let _ = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    })
    .await;
    let stopped = engine.stop().await;
    println!(
        "YONE_STOPPED state={} accepted={} active={}",
        stopped.state, stopped.stats.accepted, stopped.stats.active
    );
    Ok(())
}
