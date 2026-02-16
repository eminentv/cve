mod config;
mod correlate;
mod feeds;
mod mappings;
mod models;
mod normalize;
mod output;
mod scheduler;
mod state_store;

use std::path::Path;

use anyhow::Result;
use clap::Parser;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "cve-collector", about = "CVE Collector + Correlator")]
struct Cli {
    /// Path to config file
    #[arg(short, long, default_value = "config/config.yaml")]
    config: String,

    /// Run once and exit (one-shot mode)
    #[arg(long)]
    once: bool,

    /// Export all software mappings to CSV (default: mappings_export.csv)
    #[arg(long, value_name = "PATH")]
    export_csv: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let cfg = config::AppConfig::load(Path::new(&cli.config))?;

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(&cfg.service.log_level)),
        )
        .init();

    info!("CVE Collector starting");

    if let Some(csv_path) = &cli.export_csv {
        let path = if csv_path.is_empty() {
            "mappings_export.csv"
        } else {
            csv_path.as_str()
        };
        output::csv_export::export_mappings_csv(&cfg, path)?;
        return Ok(());
    }

    let (software_index, customer_index) = mappings::loader::load_all_mappings(&cfg)?;

    info!(
        "Loaded {} software mappings, {} customers",
        software_index.len(),
        customer_index.len()
    );

    if cli.once {
        info!("Running in one-shot mode");
        scheduler::run_once(&cfg, &software_index, &customer_index).await?;
    } else {
        info!("Running in daemon mode (poll every {}s)", cfg.service.poll_interval_seconds);
        scheduler::run_daemon(&cfg, &software_index, &customer_index).await?;
    }

    Ok(())
}
