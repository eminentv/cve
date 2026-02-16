use crate::correlate::scoring::build_customer_hit;
use crate::mappings::customers::CustomerIndex;
use crate::models::customer::{CustomerHit, CustomerMappingFile};
use crate::models::mapping::CorrelationHit;
use crate::models::normalized::NormalizedCve;

pub struct RouteResult {
    pub cve: NormalizedCve,
    pub correlation: CorrelationHit,
    pub customer_hits: Vec<CustomerHit>,
}

/// Route correlated CVEs to customers whose tech_stack includes the matched software.
pub fn route_to_customers(
    cve: &NormalizedCve,
    hits: &[CorrelationHit],
    customer_index: &CustomerIndex,
) -> Vec<RouteResult> {
    let mut results = Vec::new();

    for hit in hits {
        let mut customer_hits = Vec::new();

        for customer_file in customer_index.all_customers() {
            let cust = &customer_file.customer;

            for tech_entry in &customer_file.tech_stack {
                let tech_sw = tech_entry.software.to_lowercase();
                let hit_sw = hit.software.to_lowercase();

                if tech_sw == hit_sw {
                    let ch = build_customer_hit(
                        cve,
                        hit,
                        &cust.id,
                        &cust.name,
                        cust.criticality.as_deref(),
                        tech_entry,
                    );
                    customer_hits.push(ch);
                }
            }
        }

        if !customer_hits.is_empty() {
            results.push(RouteResult {
                cve: cve.clone(),
                correlation: hit.clone(),
                customer_hits,
            });
        }
    }

    results
}

/// Route a high-CVSS CVE to ALL customers (global auto-alert).
/// Used when CVSS >= min_cvss_auto_alert, regardless of software correlation.
/// Returns a RouteResult with a synthetic CorrelationHit.
pub fn route_high_cvss_to_all_customers(
    cve: &NormalizedCve,
    customer_index: &CustomerIndex,
) -> Option<RouteResult> {
    let mut customer_hits = Vec::new();

    for customer_file in customer_index.all_customers() {
        let cust = &customer_file.customer;

        // Find the highest-exposure tech_stack entry for priority scoring
        let best_entry = most_exposed_entry(customer_file);

        if let Some(tech_entry) = best_entry {
            let synthetic_hit = synthetic_correlation(cve);
            let ch = build_customer_hit(
                cve,
                &synthetic_hit,
                &cust.id,
                &cust.name,
                cust.criticality.as_deref(),
                tech_entry,
            );
            customer_hits.push(ch);
        }
    }

    if customer_hits.is_empty() {
        return None;
    }

    Some(RouteResult {
        cve: cve.clone(),
        correlation: synthetic_correlation(cve),
        customer_hits,
    })
}

/// Route a CVE to a specific customer based on their alert_rules.
/// Returns a CustomerHit if the CVE meets the customer's threshold + filters.
pub fn route_by_customer_alert_rules(
    cve: &NormalizedCve,
    customer_file: &CustomerMappingFile,
    correlation_hit: Option<&CorrelationHit>,
) -> Option<CustomerHit> {
    let rules = customer_file.alert_rules.as_ref()?;
    let cust = &customer_file.customer;

    // Check min_cvss threshold
    if let Some(min_cvss) = rules.min_cvss {
        let cvss = cve.cvss.unwrap_or(0.0);
        if cvss < min_cvss {
            return None;
        }
    }

    // Check require_exploited
    if rules.require_exploited == Some(true) && !cve.known_exploited {
        return None;
    }

    // Check require_exposure — only if we have a correlation hit that matched
    // a tech_stack entry with one of the required exposures
    if let Some(required_exposures) = &rules.require_exposure {
        if !required_exposures.is_empty() {
            let has_matching_exposure = customer_file.tech_stack.iter().any(|te| {
                let exposure = te.effective_exposure().to_lowercase();
                required_exposures.iter().any(|re| re.to_lowercase() == exposure)
            });
            if !has_matching_exposure {
                return None;
            }
        }
    }

    // Use the best tech_stack entry for scoring
    let best_entry = if let Some(required_exposures) = &rules.require_exposure {
        if !required_exposures.is_empty() {
            customer_file.tech_stack.iter().find(|te| {
                let exposure = te.effective_exposure().to_lowercase();
                required_exposures.iter().any(|re| re.to_lowercase() == exposure)
            })
        } else {
            most_exposed_entry(customer_file)
        }
    } else {
        most_exposed_entry(customer_file)
    };

    let tech_entry = best_entry?;
    let hit = correlation_hit
        .cloned()
        .unwrap_or_else(|| synthetic_correlation(cve));

    Some(build_customer_hit(
        cve,
        &hit,
        &cust.id,
        &cust.name,
        cust.criticality.as_deref(),
        tech_entry,
    ))
}

pub fn synthetic_correlation_for(cve: &NormalizedCve) -> CorrelationHit {
    synthetic_correlation(cve)
}

fn synthetic_correlation(cve: &NormalizedCve) -> CorrelationHit {
    let vendor = cve
        .vendors
        .first()
        .map(|v| titlecase_cpe(v))
        .unwrap_or_else(|| "Unknown".to_string());

    let software = cve
        .products
        .first()
        .map(|p| titlecase_cpe(p))
        .unwrap_or_else(|| "Unknown".to_string());

    CorrelationHit {
        software_key: "auto::high_cvss".to_string(),
        software,
        vendor,
        category: None,
        platforms: vec![],
        match_score: 0,
        match_signals: vec!["cvss_auto_alert".to_string()],
        prevalence_percent: None,
        prevalence_metric: None,
        confidence: None,
    }
}

/// Convert a CPE-style name like `endpoint_manager_mobile` to `Endpoint Manager Mobile`.
fn titlecase_cpe(s: &str) -> String {
    s.split('_')
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                None => String::new(),
                Some(c) => {
                    let upper: String = c.to_uppercase().collect();
                    upper + chars.as_str()
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn most_exposed_entry(
    customer_file: &CustomerMappingFile,
) -> Option<&crate::models::customer::TechStackEntry> {
    let exposure_rank = |e: &str| -> u8 {
        match e {
            "internet" => 5,
            "edge" => 4,
            "saas" => 3,
            "endpoint" => 2,
            "internal" => 1,
            _ => 0,
        }
    };

    customer_file
        .tech_stack
        .iter()
        .max_by_key(|te| exposure_rank(te.effective_exposure()))
}
