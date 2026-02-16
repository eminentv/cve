use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::Client;
use tracing::{info, warn};

use crate::config::NvdConfig;
use crate::feeds::Feed;
use crate::models::normalized::NormalizedCve;
use crate::normalize::canonical::normalize_nvd_item;
use crate::normalize::nvd_model::NvdResponse;

pub struct NvdFeed {
    config: NvdConfig,
    client: Client,
}

impl NvdFeed {
    pub fn new(config: NvdConfig, timeout: Duration) -> Result<Self> {
        let client = Client::builder()
            .timeout(timeout)
            .user_agent("cve-collector/0.1")
            .http1_only()
            .build()?;
        Ok(Self { config, client })
    }

    async fn fetch_page(
        &self,
        start_index: u32,
        last_run_ts: Option<DateTime<Utc>>,
    ) -> Result<NvdResponse> {
        let mut url = format!(
            "{}?resultsPerPage={}&startIndex={}",
            self.config.api_base, self.config.page_size, start_index
        );

        if let Some(ts) = last_run_ts {
            let formatted = ts.format("%Y-%m-%dT%H:%M:%S.000").to_string();
            let now = Utc::now().format("%Y-%m-%dT%H:%M:%S.000").to_string();
            url.push_str(&format!(
                "&lastModStartDate={}&lastModEndDate={}",
                formatted, now
            ));
        }

        info!("NVD request URL: {}", url);

        let api_key = self
            .config
            .api_key_env
            .as_ref()
            .and_then(|env_var| std::env::var(env_var).ok());

        let mut req = self.client.get(&url);
        if let Some(key) = &api_key {
            req = req.header("apiKey", key);
        }

        let mut last_err = None;
        for attempt in 0..3 {
            if attempt > 0 {
                let backoff = Duration::from_secs(2u64.pow(attempt));
                warn!("NVD fetch attempt {} failed, retrying in {:?}", attempt, backoff);
                tokio::time::sleep(backoff).await;
            }

            info!("NVD attempt {} sending request...", attempt + 1);

            let result = req
                .try_clone()
                .expect("request should be cloneable")
                .send()
                .await;

            match result {
                Ok(resp) => {
                    let status = resp.status();
                    let headers = format!("{:?}", resp.headers());
                    if !status.is_success() {
                        let body = resp.text().await.unwrap_or_default();
                        warn!(
                            "NVD attempt {} returned HTTP {}: headers={} body={}",
                            attempt + 1, status, headers, body
                        );
                        last_err = Some(anyhow::anyhow!(
                            "NVD returned HTTP {}: {}",
                            status,
                            body
                        ));
                        continue;
                    }
                    let body = resp
                        .json::<NvdResponse>()
                        .await
                        .context("Failed to parse NVD response JSON")?;
                    return Ok(body);
                }
                Err(e) => {
                    warn!("NVD attempt {} connection error: {}", attempt + 1, e);
                    last_err = Some(e.into());
                }
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("NVD fetch failed after 3 attempts")))
    }
}

#[async_trait]
impl Feed for NvdFeed {
    fn name(&self) -> &str {
        "NVD"
    }

    async fn fetch(
        &self,
        last_run_ts: Option<DateTime<Utc>>,
    ) -> Result<Vec<NormalizedCve>> {
        if !self.config.enabled {
            info!("NVD feed disabled, skipping");
            return Ok(vec![]);
        }

        let mut all_cves = Vec::new();
        let mut start_index = 0u32;

        loop {
            info!(
                "Fetching NVD page at startIndex={}, last_run_ts={:?}",
                start_index, last_run_ts
            );

            let page = self.fetch_page(start_index, last_run_ts).await?;
            let page_count = page.vulnerabilities.len() as u32;

            for vuln in &page.vulnerabilities {
                all_cves.push(normalize_nvd_item(&vuln.cve));
            }

            info!(
                "NVD page: got {} items (total: {})",
                page_count, page.total_results
            );

            start_index += page_count;
            if start_index >= page.total_results || page_count == 0 {
                break;
            }
        }

        info!("NVD fetch complete: {} CVEs", all_cves.len());
        Ok(all_cves)
    }
}
