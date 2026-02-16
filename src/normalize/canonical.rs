use chrono::{DateTime, Utc};

use crate::models::normalized::NormalizedCve;
use crate::normalize::nvd_model::NvdCveItem;

pub fn normalize_nvd_item(item: &NvdCveItem) -> NormalizedCve {
    let summary = item
        .descriptions
        .iter()
        .find(|d| d.lang == "en")
        .map(|d| d.value.clone())
        .unwrap_or_default();

    let published = item
        .published
        .as_ref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));

    let modified = item
        .last_modified
        .as_ref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));

    let (cvss, severity) = extract_cvss(item);

    let (vendors, products, cpe_uris) = extract_cpe_info(item);

    let references = item
        .references
        .as_ref()
        .map(|refs| refs.iter().map(|r| r.url.clone()).collect())
        .unwrap_or_default();

    NormalizedCve {
        cve_id: item.id.clone(),
        summary,
        published,
        modified,
        cvss,
        severity,
        vendors,
        products,
        cpe_uris,
        references,
        sources: vec!["NVD".to_string()],
        known_exploited: false,
        kev_due_date: None,
    }
}

fn extract_cvss(item: &NvdCveItem) -> (Option<f32>, Option<String>) {
    if let Some(metrics) = &item.metrics {
        if let Some(v31) = &metrics.cvss_v31 {
            if let Some(m) = v31.first() {
                let score = m.cvss_data.base_score;
                let sev = m
                    .cvss_data
                    .base_severity
                    .clone()
                    .unwrap_or_else(|| NormalizedCve::severity_from_cvss(score).to_string());
                return (Some(score), Some(sev));
            }
        }
        if let Some(v2) = &metrics.cvss_v2 {
            if let Some(m) = v2.first() {
                let score = m.cvss_data.base_score;
                let sev = NormalizedCve::severity_from_cvss(score).to_string();
                return (Some(score), Some(sev));
            }
        }
    }
    (None, None)
}

fn extract_cpe_info(item: &NvdCveItem) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut vendors = Vec::new();
    let mut products = Vec::new();
    let mut cpe_uris = Vec::new();

    if let Some(configs) = &item.configurations {
        for config in configs {
            for node in &config.nodes {
                for cpe_match in &node.cpe_match {
                    if !cpe_match.vulnerable {
                        continue;
                    }
                    let uri = &cpe_match.criteria;
                    cpe_uris.push(uri.clone());

                    // CPE 2.3 format: cpe:2.3:a:vendor:product:version:...
                    let parts: Vec<&str> = uri.split(':').collect();
                    if parts.len() >= 5 {
                        let vendor = parts[3].to_string();
                        let product = parts[4].to_string();
                        if !vendors.contains(&vendor) {
                            vendors.push(vendor);
                        }
                        if !products.contains(&product) {
                            products.push(product);
                        }
                    }
                }
            }
        }
    }

    (vendors, products, cpe_uris)
}
