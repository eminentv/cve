use crate::models::customer::{CustomerHit, TechStackEntry};
use crate::models::mapping::CorrelationHit;
use crate::models::normalized::NormalizedCve;

pub fn compute_priority(
    cve: &NormalizedCve,
    hit: &CorrelationHit,
    tech_entry: &TechStackEntry,
    _customer_criticality: Option<&str>,
) -> (u16, String) {
    let base = cve.cvss.unwrap_or(0.0).clamp(0.0, 10.0);

    let mut bonus: u16 = 0;

    // +4 if known exploited
    if cve.known_exploited {
        bonus += 4;
    }

    // +2 if exposure is internet or edge
    let exposure = tech_entry.effective_exposure();
    if exposure == "internet" || exposure == "edge" {
        bonus += 2;
    }

    // +2 if customer critical flag true/high
    if tech_entry
        .critical
        .as_ref()
        .is_some_and(|c| c.is_high())
    {
        bonus += 2;
    }

    // +1 if prevalence >= 50
    if hit.prevalence_percent.unwrap_or(0) >= 50 {
        bonus += 1;
    }

    // +1 if confidence == high
    if hit
        .confidence
        .as_ref()
        .is_some_and(|c| c.to_lowercase() == "high")
    {
        bonus += 1;
    }

    // score_100 = min(100, round((base/10)*60) + bonus*10)
    let score_100 = ((base / 10.0 * 60.0).round() as u16 + bonus * 10).min(100);

    let band = match score_100 {
        85..=100 => "urgent",
        70..=84 => "high",
        40..=69 => "medium",
        _ => "low",
    };

    (score_100, band.to_string())
}

pub fn build_customer_hit(
    cve: &NormalizedCve,
    hit: &CorrelationHit,
    customer_id: &str,
    customer_name: &str,
    customer_criticality: Option<&str>,
    tech_entry: &TechStackEntry,
) -> CustomerHit {
    let (score, band) = compute_priority(cve, hit, tech_entry, customer_criticality);

    let critical_str = tech_entry.critical.as_ref().map(|c| match c {
        crate::models::customer::CriticalValue::Bool(b) => b.to_string(),
        crate::models::customer::CriticalValue::Str(s) => s.clone(),
    });

    CustomerHit {
        customer_id: customer_id.to_string(),
        customer_name: customer_name.to_string(),
        customer_criticality: customer_criticality.map(String::from),
        exposure: tech_entry.effective_exposure().to_string(),
        critical: critical_str,
        final_priority_score: score,
        priority_band: band,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::customer::CriticalValue;
    use crate::models::mapping::{CorrelationHit, MatchRules};

    fn make_cve(cvss: f32, known_exploited: bool) -> NormalizedCve {
        NormalizedCve {
            cve_id: "CVE-2026-0001".into(),
            summary: "test".into(),
            published: None,
            modified: None,
            cvss: Some(cvss),
            severity: Some("CRITICAL".into()),
            vendors: vec![],
            products: vec![],
            cpe_uris: vec![],
            references: vec![],
            sources: vec!["NVD".into()],
            known_exploited,
            kev_due_date: None,
        }
    }

    fn make_hit(prevalence: Option<u8>, confidence: Option<&str>) -> CorrelationHit {
        CorrelationHit {
            software_key: "test::test".into(),
            software: "Test".into(),
            vendor: "Test".into(),
            category: None,
            platforms: vec![],
            match_score: 6,
            match_signals: vec![],
            prevalence_percent: prevalence,
            prevalence_metric: None,
            confidence: confidence.map(String::from),
        }
    }

    fn make_tech(exposure: &str, critical: bool) -> TechStackEntry {
        TechStackEntry {
            software: "Test".into(),
            exposure: Some(exposure.into()),
            critical: Some(CriticalValue::Bool(critical)),
            notes: None,
        }
    }

    #[test]
    fn test_max_priority() {
        let cve = make_cve(9.8, true);
        let hit = make_hit(Some(80), Some("high"));
        let tech = make_tech("internet", true);
        let (score, band) = compute_priority(&cve, &hit, &tech, None);
        // base: round(9.8/10*60) = 59, bonus: 4+2+2+1+1 = 10, bonus*10 = 100
        // total = 59 + 100 = 159 -> capped at 100
        assert_eq!(score, 100);
        assert_eq!(band, "urgent");
    }

    #[test]
    fn test_low_priority() {
        let cve = make_cve(2.0, false);
        let hit = make_hit(None, None);
        let tech = make_tech("internal", false);
        let (score, band) = compute_priority(&cve, &hit, &tech, None);
        // base: round(2/10*60)=12, bonus: 0
        assert_eq!(score, 12);
        assert_eq!(band, "low");
    }
}
