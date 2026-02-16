use crate::mappings::software::SoftwareIndex;
use crate::models::mapping::{CorrelationHit, SoftwareEntry};
use crate::models::normalized::NormalizedCve;

const MATCH_THRESHOLD: u16 = 4;

pub fn correlate_cve(cve: &NormalizedCve, index: &SoftwareIndex) -> Vec<CorrelationHit> {
    let mut hits = Vec::new();

    for entry in index.all_entries() {
        if let Some(hit) = score_entry(cve, entry) {
            hits.push(hit);
        }
    }

    hits.sort_by(|a, b| b.match_score.cmp(&a.match_score));
    hits
}

fn score_entry(cve: &NormalizedCve, entry: &SoftwareEntry) -> Option<CorrelationHit> {
    let mut score: u16 = 0;
    let mut signals = Vec::new();
    let rules = &entry.match_rules;

    // Vendor match: +3
    if let Some(match_vendors) = &rules.vendors {
        let cve_vendors_lower: Vec<String> = cve.vendors.iter().map(|v| v.to_lowercase()).collect();
        for mv in match_vendors {
            if cve_vendors_lower.contains(&mv.to_lowercase()) {
                score += 3;
                signals.push("vendor_match".to_string());
                break;
            }
        }
    }

    // Product match: +3
    if let Some(match_products) = &rules.products {
        let cve_products_lower: Vec<String> =
            cve.products.iter().map(|p| p.to_lowercase()).collect();
        for mp in match_products {
            if cve_products_lower.contains(&mp.to_lowercase()) {
                score += 3;
                signals.push("product_match".to_string());
                break;
            }
        }
    }

    // Keyword match: +2
    if let Some(keywords) = &rules.keywords {
        let summary_lower = cve.summary.to_lowercase();
        for kw in keywords {
            if summary_lower.contains(&kw.to_lowercase()) {
                score += 2;
                signals.push("keyword_match".to_string());
                break;
            }
        }
    }

    // CPE contains match: +5
    if let Some(cpe_patterns) = &rules.cpe_contains {
        for pattern in cpe_patterns {
            let pattern_lower = pattern.to_lowercase();
            for cpe in &cve.cpe_uris {
                if cpe.to_lowercase().contains(&pattern_lower) {
                    score += 5;
                    signals.push("cpe_match".to_string());
                    break;
                }
            }
            if signals.contains(&"cpe_match".to_string()) {
                break;
            }
        }
    }

    if score >= MATCH_THRESHOLD {
        Some(CorrelationHit {
            software_key: entry.dedup_key(),
            software: entry.software.clone(),
            vendor: entry.vendor.clone(),
            category: entry.category.clone(),
            platforms: entry.platforms.clone().unwrap_or_default(),
            match_score: score,
            match_signals: signals,
            prevalence_percent: entry.prevalence_percent,
            prevalence_metric: entry.prevalence_metric.clone(),
            confidence: entry.confidence.clone(),
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::mapping::{MatchRules, SoftwareEntry};

    fn make_cve(vendors: &[&str], products: &[&str], cpe_uris: &[&str], summary: &str) -> NormalizedCve {
        NormalizedCve {
            cve_id: "CVE-2026-0001".into(),
            summary: summary.into(),
            published: None,
            modified: None,
            cvss: Some(9.8),
            severity: Some("CRITICAL".into()),
            vendors: vendors.iter().map(|s| s.to_string()).collect(),
            products: products.iter().map(|s| s.to_string()).collect(),
            cpe_uris: cpe_uris.iter().map(|s| s.to_string()).collect(),
            references: vec![],
            sources: vec!["NVD".into()],
            known_exploited: false,
            kev_due_date: None,
        }
    }

    fn make_entry() -> SoftwareEntry {
        SoftwareEntry {
            software: "Chrome".into(),
            vendor: "Google".into(),
            category: Some("Web Browser".into()),
            platforms: Some(vec!["Windows".into()]),
            match_rules: MatchRules {
                vendors: Some(vec!["google".into()]),
                products: Some(vec!["chrome".into()]),
                keywords: Some(vec!["chrome browser".into()]),
                cpe_contains: Some(vec!["google:chrome".into()]),
            },
            prevalence_percent: Some(71),
            prevalence_metric: Some("browser_share".into()),
            confidence: Some("high".into()),
        }
    }

    #[test]
    fn test_vendor_product_match() {
        let cve = make_cve(&["google"], &["chrome"], &[], "A flaw in Chrome");
        let entry = make_entry();
        let hit = score_entry(&cve, &entry).unwrap();
        assert!(hit.match_score >= 6);
        assert!(hit.match_signals.contains(&"vendor_match".to_string()));
        assert!(hit.match_signals.contains(&"product_match".to_string()));
    }

    #[test]
    fn test_cpe_match() {
        let cve = make_cve(&[], &[], &["cpe:2.3:a:google:chrome:100.0:*:*:*:*:*:*:*"], "");
        let entry = make_entry();
        let hit = score_entry(&cve, &entry).unwrap();
        assert!(hit.match_score >= 5);
        assert!(hit.match_signals.contains(&"cpe_match".to_string()));
    }

    #[test]
    fn test_below_threshold() {
        let cve = make_cve(&[], &[], &[], "some unrelated vulnerability");
        let entry = make_entry();
        let hit = score_entry(&cve, &entry);
        assert!(hit.is_none());
    }
}
