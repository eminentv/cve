use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use reqwest::Client;
use serde::Deserialize;
use tracing::{info, warn};

use crate::config::CisaKevConfig;
use crate::models::normalized::NormalizedCve;

#[derive(Debug, Deserialize)]
struct KevResponse {
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Deserialize)]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve_id: String,
    #[serde(rename = "dueDate")]
    due_date: Option<String>,
}

pub struct KevRecord {
    pub due_date: Option<DateTime<Utc>>,
}

pub struct CisaKevFeed {
    config: CisaKevConfig,
    client: Client,
}

impl CisaKevFeed {
    pub fn new(config: CisaKevConfig, timeout: Duration) -> Result<Self> {
        let client = Client::builder()
            .timeout(timeout)
            .user_agent("cve-collector/0.1")
            .http1_only()
            .build()?;
        Ok(Self { config, client })
    }

    pub async fn fetch_kev_map(&self) -> Result<HashMap<String, KevRecord>> {
        if !self.config.enabled {
            info!("CISA KEV feed disabled, skipping");
            return Ok(HashMap::new());
        }

        info!("Fetching CISA KEV catalog");

        let resp = self
            .client
            .get(&self.config.url)
            .send()
            .await
            .context("Failed to fetch CISA KEV")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("CISA KEV returned HTTP {}: {}", status, body);
        }

        let kev: KevResponse = resp
            .json()
            .await
            .context("Failed to parse CISA KEV JSON")?;

        let mut map = HashMap::new();
        for entry in kev.vulnerabilities {
            let due_date = entry.due_date.as_ref().and_then(|d| {
                NaiveDate::parse_from_str(d, "%Y-%m-%d")
                    .ok()
                    .map(|nd| nd.and_hms_opt(0, 0, 0).unwrap().and_utc())
            });
            map.insert(entry.cve_id, KevRecord { due_date });
        }

        info!("KEV catalog loaded: {} entries", map.len());
        Ok(map)
    }

    pub fn enrich(cves: &mut [NormalizedCve], kev_map: &HashMap<String, KevRecord>) {
        for cve in cves.iter_mut() {
            if let Some(record) = kev_map.get(&cve.cve_id) {
                cve.known_exploited = true;
                cve.kev_due_date = record.due_date;
                if !cve.sources.contains(&"KEV".to_string()) {
                    cve.sources.push("KEV".to_string());
                }
            }
        }
    }
}

pub async fn fetch_and_enrich(
    config: &CisaKevConfig,
    timeout: Duration,
    cves: &mut [NormalizedCve],
) -> Result<bool> {
    let feed = CisaKevFeed::new(config.clone(), timeout)?;
    match feed.fetch_kev_map().await {
        Ok(kev_map) => {
            CisaKevFeed::enrich(cves, &kev_map);
            Ok(true)
        }
        Err(e) => {
            warn!("KEV fetch failed (proceeding without enrichment): {}", e);
            Ok(false)
        }
    }
}
