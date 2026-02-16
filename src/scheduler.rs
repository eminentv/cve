use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use tracing::{error, info};
use uuid::Uuid;

use crate::config::AppConfig;
use crate::correlate::matcher::correlate_cve;
use crate::correlate::routing::{route_by_customer_alert_rules, route_high_cvss_to_all_customers, route_to_customers, RouteResult};
use crate::feeds::cisa_kev;
use crate::feeds::nvd::NvdFeed;
use crate::feeds::Feed;
use crate::mappings::customers::CustomerIndex;
use crate::mappings::software::SoftwareIndex;
use crate::output::parquet_writer;
use crate::output::webhook::WebhookSender;
use crate::state_store::duckdb::DuckDbStateStore;
use crate::state_store::{FeedRunRecord, StateStore};

pub async fn run_once(
    config: &AppConfig,
    software_index: &SoftwareIndex,
    customer_index: &CustomerIndex,
) -> Result<()> {
    let started = Utc::now();
    let run_id = Uuid::new_v4().to_string();
    let mut errors = Vec::new();

    info!("Starting feed run {}", run_id);

    let timeout = Duration::from_secs(config.service.http_timeout_seconds);
    let state = DuckDbStateStore::open(Path::new(&config.state.duckdb_path))?;
    let last_run_ts = state.get_last_run_ts()?;

    // On first run, use lookback window to avoid fetching entire NVD
    let effective_ts = last_run_ts.or_else(|| {
        let days = config.feeds.nvd.first_run_lookback_days.unwrap_or(7);
        let ts = Utc::now() - chrono::Duration::days(days as i64);
        info!("First run: looking back {} days (since {})", days, ts);
        Some(ts)
    });

    // Fetch NVD
    let nvd_feed = NvdFeed::new(config.feeds.nvd.clone(), timeout)?;
    let mut cves = match nvd_feed.fetch(effective_ts).await {
        Ok(cves) => cves,
        Err(e) => {
            error!("NVD fetch failed: {} — not advancing state", e);
            errors.push(format!("NVD: {}", e));
            // Record failed run and return
            let run = FeedRunRecord {
                run_id,
                started_ts: started,
                ended_ts: Utc::now(),
                nvd_count: 0,
                kev_ok: false,
                errors: errors.join("; "),
            };
            state.record_feed_run(&run)?;
            return Err(e);
        }
    };

    let nvd_count = cves.len() as i32;
    info!("Fetched {} CVEs from NVD", nvd_count);

    // KEV enrichment
    let kev_ok = cisa_kev::fetch_and_enrich(&config.feeds.cisa_kev, timeout, &mut cves)
        .await
        .unwrap_or_else(|e| {
            errors.push(format!("KEV: {}", e));
            false
        });

    // RSS feed enrichment
    if let Some(rss_feeds) = &config.feeds.rss {
        crate::feeds::rss::fetch_and_enrich(rss_feeds, timeout, &mut cves)
            .await
            .unwrap_or_else(|e| {
                errors.push(format!("RSS: {}", e));
            });
    }

    // Correlate + route
    let min_cvss_auto = config.alerts.min_cvss_auto_alert;
    let mut all_results = Vec::new();
    let mut auto_alerted_cves = std::collections::HashSet::new();

    for cve in &cves {
        let hits = correlate_cve(cve, software_index);

        // Path 1: Normal correlation-based routing
        if !hits.is_empty() {
            let routed = route_to_customers(cve, &hits, customer_index);
            for result in routed {
                if state.should_alert(&result.cve.cve_id, config.state.suppression_hours)? {
                    let sources = result.cve.sources.join(",");
                    state.record_alert(&result.cve.cve_id, &sources, result.cve.modified)?;
                    auto_alerted_cves.insert(result.cve.cve_id.clone());
                    all_results.push(result);
                } else {
                    info!("Suppressed duplicate alert for {}", result.cve.cve_id);
                }
            }

            // Path 3: Per-customer alert_rules (with correlation context)
            for customer_file in customer_index.all_customers() {
                if let Some(ch) = route_by_customer_alert_rules(cve, customer_file, hits.first()) {
                    // Only add if this customer wasn't already alerted for this CVE
                    let already = all_results.iter().any(|r: &RouteResult| {
                        r.cve.cve_id == cve.cve_id
                            && r.customer_hits.iter().any(|h| h.customer_id == ch.customer_id)
                    });
                    if !already
                        && state.should_alert(&cve.cve_id, config.state.suppression_hours)?
                    {
                        let correlation = hits.first().cloned().unwrap();
                        all_results.push(RouteResult {
                            cve: cve.clone(),
                            correlation,
                            customer_hits: vec![ch],
                        });
                    }
                }
            }
        }

        // Path 2: Global high-CVSS auto-alert (no correlation required)
        if let Some(threshold) = min_cvss_auto {
            let cvss = cve.cvss.unwrap_or(0.0);
            if cvss >= threshold && !auto_alerted_cves.contains(&cve.cve_id) {
                info!(
                    "High-CVSS auto-alert: {} (CVSS {}) >= threshold {}",
                    cve.cve_id, cvss, threshold
                );
                if state.should_alert(&cve.cve_id, config.state.suppression_hours)? {
                    if let Some(result) = route_high_cvss_to_all_customers(cve, customer_index) {
                        let sources = cve.sources.join(",");
                        state.record_alert(&cve.cve_id, &sources, cve.modified)?;
                        all_results.push(result);
                    }
                }
            }
        }

        // Path 3 fallback: Per-customer alert_rules (no correlation)
        if hits.is_empty() {
            for customer_file in customer_index.all_customers() {
                if let Some(ch) = route_by_customer_alert_rules(cve, customer_file, None) {
                    let already = all_results.iter().any(|r: &RouteResult| {
                        r.cve.cve_id == cve.cve_id
                            && r.customer_hits.iter().any(|h| h.customer_id == ch.customer_id)
                    });
                    if !already
                        && state.should_alert(&cve.cve_id, config.state.suppression_hours)?
                    {
                        let synthetic = crate::correlate::routing::synthetic_correlation_for(cve);
                        all_results.push(RouteResult {
                            cve: cve.clone(),
                            correlation: synthetic,
                            customer_hits: vec![ch],
                        });
                    }
                }
            }
        }
    }

    info!(
        "Correlated: {} alert groups from {} CVEs",
        all_results.len(),
        cves.len()
    );

    // Send webhook
    if config.output.webhook.enabled {
        if let Some(url) = config.webhook_url() {
            let sender = WebhookSender::new(
                config.output.webhook.clone(),
                timeout,
                url,
                config.hmac_secret(),
            )?;
            if let Err(e) = sender.send_batch(&all_results).await {
                error!("Webhook send failed: {}", e);
                errors.push(format!("Webhook: {}", e));
            }
        } else {
            info!("WEBHOOK_URL not set, skipping webhook output");
        }
    }

    // Optional parquet/jsonl output
    if let Some(pq) = &config.output.parquet {
        if pq.enabled {
            if let Err(e) = parquet_writer::write_normalized_cves(&pq.out_dir, &cves) {
                error!("Parquet normalized write failed: {}", e);
            }
            if let Err(e) = parquet_writer::write_alerts(&pq.out_dir, &all_results) {
                error!("Parquet alerts write failed: {}", e);
            }
        }
    }

    // Advance state
    state.set_last_run_ts(Utc::now())?;

    // Record feed run
    let ended = Utc::now();
    let run = FeedRunRecord {
        run_id: run_id.clone(),
        started_ts: started,
        ended_ts: ended,
        nvd_count,
        kev_ok,
        errors: errors.join("; "),
    };
    state.record_feed_run(&run)?;

    if let Some(pq) = &config.output.parquet {
        if pq.enabled {
            if let Err(e) = parquet_writer::write_feed_run(&pq.out_dir, &run) {
                error!("Parquet feed_run write failed: {}", e);
            }
        }
    }

    info!("Feed run {} complete", run_id);
    Ok(())
}

pub async fn run_daemon(
    config: &AppConfig,
    software_index: &SoftwareIndex,
    customer_index: &CustomerIndex,
) -> Result<()> {
    let interval = Duration::from_secs(config.service.poll_interval_seconds);

    loop {
        if let Err(e) = run_once(config, software_index, customer_index).await {
            error!("Feed run failed: {}", e);
        }
        info!("Sleeping for {:?} before next run", interval);
        tokio::time::sleep(interval).await;
    }
}
