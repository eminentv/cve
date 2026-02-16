use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use regex::Regex;
use reqwest::Client;
use tracing::{info, warn};

use crate::config::RssFeedEntry;
use crate::models::normalized::NormalizedCve;

/// An advisory extracted from an RSS/Atom feed entry that references a CVE.
#[derive(Debug, Clone)]
pub struct RssAdvisory {
    pub source_name: String,
    pub advisory_url: String,
    pub title: String,
    pub published: Option<DateTime<Utc>>,
}

/// Fetch all enabled RSS feeds, parse them, extract CVE IDs, and enrich the
/// NVD-sourced CVE list. CVEs found in the feeds but not in the NVD batch are
/// appended as minimal entries so they can still be correlated and alerted on.
pub async fn fetch_and_enrich(
    feeds: &[RssFeedEntry],
    timeout: Duration,
    cves: &mut Vec<NormalizedCve>,
) -> Result<()> {
    let client = Client::builder()
        .timeout(timeout)
        .user_agent("cve-collector/0.1")
        .http1_only()
        .build()
        .context("Failed to build HTTP client for RSS")?;

    let cve_re = Regex::new(r"CVE-\d{4}-\d{4,}").expect("invalid CVE regex");

    let mut all_advisories: HashMap<String, Vec<RssAdvisory>> = HashMap::new();

    for entry in feeds {
        if !entry.enabled {
            info!("RSS feed '{}' disabled, skipping", entry.name);
            continue;
        }

        info!("Fetching RSS feed '{}'", entry.name);

        let resp = match client.get(&entry.url).send().await {
            Ok(r) => r,
            Err(e) => {
                warn!("RSS feed '{}' fetch failed: {}", entry.name, e);
                continue;
            }
        };

        if !resp.status().is_success() {
            warn!(
                "RSS feed '{}' returned HTTP {}",
                entry.name,
                resp.status()
            );
            continue;
        }

        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                warn!("RSS feed '{}' body read failed: {}", entry.name, e);
                continue;
            }
        };

        let feed = match feed_rs::parser::parse(&body[..]) {
            Ok(f) => f,
            Err(e) => {
                warn!("RSS feed '{}' parse failed: {}", entry.name, e);
                continue;
            }
        };

        for item in &feed.entries {
            let title = item
                .title
                .as_ref()
                .map(|t| t.content.clone())
                .unwrap_or_default();

            let description = item
                .summary
                .as_ref()
                .map(|s| s.content.clone())
                .unwrap_or_default();

            let advisory_url = item
                .links
                .first()
                .map(|l| l.href.clone())
                .or_else(|| item.id.clone().into())
                .unwrap_or_default();

            let published = item.published.or(item.updated);

            // Search for CVE IDs in both title and description
            let combined = format!("{} {}", title, description);
            for cap in cve_re.find_iter(&combined) {
                let cve_id = cap.as_str().to_string();

                all_advisories
                    .entry(cve_id)
                    .or_default()
                    .push(RssAdvisory {
                        source_name: entry.name.clone(),
                        advisory_url: advisory_url.clone(),
                        title: title.clone(),
                        published,
                    });
            }
        }

        info!(
            "RSS feed '{}': parsed {} entries",
            entry.name,
            feed.entries.len()
        );
    }

    // Enrich existing CVEs and track which CVE IDs were already present
    let mut enriched_count = 0usize;
    let existing_ids: std::collections::HashSet<String> =
        cves.iter().map(|c| c.cve_id.clone()).collect();

    for cve in cves.iter_mut() {
        if let Some(advisories) = all_advisories.get(&cve.cve_id) {
            for adv in advisories {
                if !cve.sources.contains(&adv.source_name) {
                    cve.sources.push(adv.source_name.clone());
                }
                if !adv.advisory_url.is_empty()
                    && !cve.references.contains(&adv.advisory_url)
                {
                    cve.references.push(adv.advisory_url.clone());
                }
            }
            enriched_count += 1;
        }
    }

    // Create minimal entries for CVEs found in RSS but not in the NVD batch
    let mut new_count = 0usize;
    for (cve_id, advisories) in &all_advisories {
        if existing_ids.contains(cve_id) {
            continue;
        }

        // Use the first advisory for the summary/published date
        let first = &advisories[0];
        let mut sources: Vec<String> = Vec::new();
        let mut references: Vec<String> = Vec::new();

        for adv in advisories {
            if !sources.contains(&adv.source_name) {
                sources.push(adv.source_name.clone());
            }
            if !adv.advisory_url.is_empty() && !references.contains(&adv.advisory_url) {
                references.push(adv.advisory_url.clone());
            }
        }

        cves.push(NormalizedCve {
            cve_id: cve_id.clone(),
            summary: first.title.clone(),
            published: first.published,
            modified: None,
            cvss: None,
            severity: None,
            vendors: Vec::new(),
            products: Vec::new(),
            cpe_uris: Vec::new(),
            references,
            sources,
            known_exploited: false,
            kev_due_date: None,
        });

        new_count += 1;
    }

    info!(
        "RSS enrichment: {} existing CVEs enriched, {} new CVEs added from RSS feeds",
        enriched_count, new_count
    );

    Ok(())
}
