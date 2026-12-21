use anyhow::{Context, Result};
use ar_io_gateway::observer::runner::{ContinuousObserver, ObserverConfig, USAGE};

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "--help" || arg == "-h")
    {
        println!("{USAGE}");
        return Ok(());
    }
    let config = ObserverConfig::from_env()?;
    ContinuousObserver::new(config)?
        .with_cranker_from_env()
        .context("cannot configure epoch cranker")?
        .run()
        .await
}
