use std::time::Duration;

use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use reqwest::Client;
use sha2::Sha256;
use tracing::{info, warn};

use crate::config::WebhookConfig;
use crate::correlate::routing::RouteResult;
use crate::models::payload::AlertItem;

pub struct WebhookSender {
    config: WebhookConfig,
    client: Client,
    url: String,
    hmac_secret: Option<String>,
}

impl WebhookSender {
    pub fn new(
        config: WebhookConfig,
        timeout: Duration,
        url: String,
        hmac_secret: Option<String>,
    ) -> Result<Self> {
        let client = Client::builder()
            .timeout(timeout)
            .user_agent("cve-collector/0.1")
            .http1_only()
            .build()?;
        Ok(Self {
            config,
            client,
            url,
            hmac_secret,
        })
    }

    pub async fn send_batch(&self, results: &[RouteResult]) -> Result<()> {
        if !self.config.enabled {
            info!("Webhook disabled, skipping send");
            return Ok(());
        }

        let items: Vec<AlertItem> = results
            .iter()
            .flat_map(|r| {
                let is_auto_alert = r
                    .correlation
                    .match_signals
                    .contains(&"cvss_auto_alert".to_string());

                let alert_type = if is_auto_alert { "global" } else { "customer" };

                let vendor_display = if r.correlation.vendor.is_empty() {
                    "Unknown"
                } else {
                    &r.correlation.vendor
                };
                let software_display = if r.correlation.software.is_empty() {
                    "Unknown"
                } else {
                    &r.correlation.software
                };
                let base_name = format!("{} | {}", vendor_display, software_display);
                let matched_software = software_display.to_string();
                let action = generate_action(&r.cve.severity, r.cve.known_exploited);
                let platforms = r.correlation.platforms.join(", ");
                let match_signals = r.correlation.match_signals.join(", ");
                let sources = r.cve.sources.join(", ");

                if is_auto_alert {
                    // Global: one item per customer
                    if r.customer_hits.is_empty() {
                        // No customers matched — still send one alert with empty customer fields
                        vec![AlertItem {
                            cve_id: r.cve.cve_id.clone(),
                            name: base_name.clone(),
                            summary: r.cve.summary.clone(),
                            cvss: r.cve.cvss,
                            severity: r.cve.severity.clone(),
                            known_exploited: r.cve.known_exploited,
                            action: action.clone(),
                            alert_type: alert_type.to_string(),
                            matched_software: matched_software.clone(),
                            category: r.correlation.category.clone(),
                            platforms: platforms.clone(),
                            match_score: r.correlation.match_score,
                            match_signals: match_signals.clone(),
                            customer_id: None,
                            customer_name: None,
                            exposure: None,
                            criticality: None,
                            priority_score: 0,
                            priority_band: "low".to_string(),
                            sources: sources.clone(),
                        }]
                    } else {
                        r.customer_hits
                            .iter()
                            .map(|ch| AlertItem {
                                cve_id: r.cve.cve_id.clone(),
                                name: base_name.clone(),
                                summary: r.cve.summary.clone(),
                                cvss: r.cve.cvss,
                                severity: r.cve.severity.clone(),
                                known_exploited: r.cve.known_exploited,
                                action: action.clone(),
                                alert_type: alert_type.to_string(),
                                matched_software: matched_software.clone(),
                                category: r.correlation.category.clone(),
                                platforms: platforms.clone(),
                                match_score: r.correlation.match_score,
                                match_signals: match_signals.clone(),
                                customer_id: Some(ch.customer_id.clone()),
                                customer_name: Some(ch.customer_name.clone()),
                                exposure: Some(ch.exposure.clone()),
                                criticality: ch.customer_criticality.clone(),
                                priority_score: ch.final_priority_score,
                                priority_band: ch.priority_band.clone(),
                                sources: sources.clone(),
                            })
                            .collect()
                    }
                } else {
                    // Customer: one item per customer hit
                    r.customer_hits
                        .iter()
                        .map(|ch| AlertItem {
                            cve_id: r.cve.cve_id.clone(),
                            name: base_name.clone(),
                            summary: r.cve.summary.clone(),
                            cvss: r.cve.cvss,
                            severity: r.cve.severity.clone(),
                            known_exploited: r.cve.known_exploited,
                            action: action.clone(),
                            alert_type: alert_type.to_string(),
                            matched_software: matched_software.clone(),
                            category: r.correlation.category.clone(),
                            platforms: platforms.clone(),
                            match_score: r.correlation.match_score,
                            match_signals: match_signals.clone(),
                            customer_id: Some(ch.customer_id.clone()),
                            customer_name: Some(ch.customer_name.clone()),
                            exposure: Some(ch.exposure.clone()),
                            criticality: ch.customer_criticality.clone(),
                            priority_score: ch.final_priority_score,
                            priority_band: ch.priority_band.clone(),
                            sources: sources.clone(),
                        })
                        .collect()
                }
            })
            .collect();

        if items.is_empty() {
            info!("No alert items to send");
            return Ok(());
        }

        // Send each finding as an individual POST
        let mut sent = 0u32;
        let mut failed = 0u32;

        for item in &items {
            let body =
                serde_json::to_string(item).context("Failed to serialize alert item")?;

            let mut req = self
                .client
                .post(&self.url)
                .header("Content-Type", "application/json");

            if let Some(secret) = &self.hmac_secret {
                let signature = compute_hmac(secret, &body);
                req = req.header("X-Signature-256", format!("sha256={}", signature));
            }

            let resp = req.body(body).send().await;

            match resp {
                Ok(r) if r.status().is_success() => {
                    sent += 1;
                }
                Ok(r) => {
                    let status = r.status();
                    let body = r.text().await.unwrap_or_default();
                    warn!(
                        "Webhook returned HTTP {} for {}: {}",
                        status, item.cve_id, body
                    );
                    failed += 1;
                }
                Err(e) => {
                    warn!("Webhook send failed for {}: {}", item.cve_id, e);
                    failed += 1;
                }
            }
        }

        info!("Webhook: {} sent, {} failed", sent, failed);

        Ok(())
    }
}

fn generate_action(severity: &Option<String>, known_exploited: bool) -> Option<String> {
    if known_exploited {
        return Some("Apply vendor mitigations immediately or remove exposure.".into());
    }
    match severity.as_deref() {
        Some("CRITICAL") => Some("Apply vendor patch urgently.".into()),
        Some("HIGH") => Some("Apply vendor patch at earliest opportunity.".into()),
        _ => None,
    }
}

fn compute_hmac(secret: &str, body: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC can take key of any size");
    mac.update(body.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}
