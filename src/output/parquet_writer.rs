use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::Utc;
use tracing::info;

use crate::correlate::routing::RouteResult;
use crate::models::normalized::NormalizedCve;
use crate::state_store::FeedRunRecord;

/// Writes normalized CVEs as a JSON-lines file (Parquet writing requires arrow crate;
/// using JSON-lines as a practical substitute that preserves the same schema).
/// A full Parquet implementation can be added with the `arrow` + `parquet` crates.
pub fn write_normalized_cves(out_dir: &str, cves: &[NormalizedCve]) -> Result<()> {
    if cves.is_empty() {
        return Ok(());
    }
    let date_dir = Utc::now().format("%Y-%m-%d").to_string();
    let dir = Path::new(out_dir)
        .join("normalized_cves")
        .join(&date_dir);
    fs::create_dir_all(&dir)
        .with_context(|| format!("Failed to create dir: {}", dir.display()))?;

    let path = dir.join("normalized_cves.jsonl");
    let content: String = cves
        .iter()
        .map(|c| serde_json::to_string(c).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&path, content)
        .with_context(|| format!("Failed to write {}", path.display()))?;
    info!("Wrote {} normalized CVEs to {}", cves.len(), path.display());
    Ok(())
}

pub fn write_alerts(out_dir: &str, results: &[RouteResult]) -> Result<()> {
    if results.is_empty() {
        return Ok(());
    }
    let date_dir = Utc::now().format("%Y-%m-%d").to_string();
    let dir = Path::new(out_dir).join("alerts").join(&date_dir);
    fs::create_dir_all(&dir)
        .with_context(|| format!("Failed to create dir: {}", dir.display()))?;

    let path = dir.join("alerts.jsonl");
    let mut lines = Vec::new();
    for r in results {
        for ch in &r.customer_hits {
            let line = serde_json::json!({
                "cve_id": r.cve.cve_id,
                "software": r.correlation.software,
                "vendor": r.correlation.vendor,
                "match_score": r.correlation.match_score,
                "customer_id": ch.customer_id,
                "customer_name": ch.customer_name,
                "exposure": ch.exposure,
                "priority_score": ch.final_priority_score,
                "priority_band": ch.priority_band,
            });
            lines.push(serde_json::to_string(&line).unwrap());
        }
    }
    fs::write(&path, lines.join("\n"))
        .with_context(|| format!("Failed to write {}", path.display()))?;
    info!("Wrote {} alert lines to {}", lines.len(), path.display());
    Ok(())
}

pub fn write_feed_run(out_dir: &str, run: &FeedRunRecord) -> Result<()> {
    let date_dir = Utc::now().format("%Y-%m-%d").to_string();
    let dir = Path::new(out_dir).join("feed_runs").join(&date_dir);
    fs::create_dir_all(&dir)
        .with_context(|| format!("Failed to create dir: {}", dir.display()))?;

    let path = dir.join("feed_runs.jsonl");
    let line = serde_json::json!({
        "run_id": run.run_id,
        "started_ts": run.started_ts,
        "ended_ts": run.ended_ts,
        "nvd_count": run.nvd_count,
        "kev_ok": run.kev_ok,
        "errors": run.errors,
    });

    let mut content = String::new();
    if path.exists() {
        content = fs::read_to_string(&path).unwrap_or_default();
        if !content.is_empty() {
            content.push('\n');
        }
    }
    content.push_str(&serde_json::to_string(&line).unwrap());
    fs::write(&path, content)
        .with_context(|| format!("Failed to write {}", path.display()))?;
    info!("Wrote feed run to {}", path.display());
    Ok(())
}
