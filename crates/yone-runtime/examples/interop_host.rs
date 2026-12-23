//! Development-only process harness for independent interoperability probes.
//!
//! This example exposes no new library or C ABI entry. It starts the ordinary
//! production Engine over TokioEnv using a caller-supplied configuration file,
//! prints only its loopback listening address, and stops when stdin closes or
//! receives a line. It deliberately has no traffic log or secret inspection.

use std::error::Error;
use std::io::{self, Write};

fn main() -> Result<(), Box<dyn Error>> {
    let config_path = std::env::args_os()
        .nth(1)
        .ok_or("usage: interop_host <yone-config-path>")?;
    let source = std::fs::read_to_string(config_path)?;
    let config = yone_core::parse_config(&source)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let engine = yone_runtime::Engine::new(config);
        let status = engine.start().await?;
        let address = status
            .mixed_address
            .ok_or("engine started without a mixed listening address")?;
        println!("LISTEN {address}");
        io::stdout().flush()?;
        let _ = tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            let _ = io::stdin().read_line(&mut line);
        })
        .await;
        let _stopped = engine.stop().await;
        println!("STOPPED");
        io::stdout().flush()?;
        Ok::<(), Box<dyn Error>>(())
    })
}
