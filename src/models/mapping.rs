use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwareMappingFile {
    pub software: Vec<SoftwareEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwareEntry {
    pub software: String,
    pub vendor: String,
    pub category: Option<String>,
    pub platforms: Option<Vec<String>>,
    #[serde(rename = "match")]
    pub match_rules: MatchRules,
    pub prevalence_percent: Option<u8>,
    pub prevalence_metric: Option<String>,
    pub confidence: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchRules {
    pub vendors: Option<Vec<String>>,
    pub products: Option<Vec<String>>,
    pub keywords: Option<Vec<String>>,
    pub cpe_contains: Option<Vec<String>>,
}

impl MatchRules {
    pub fn has_at_least_one_rule(&self) -> bool {
        self.vendors.as_ref().is_some_and(|v| !v.is_empty())
            || self.products.as_ref().is_some_and(|v| !v.is_empty())
            || self.keywords.as_ref().is_some_and(|v| !v.is_empty())
            || self.cpe_contains.as_ref().is_some_and(|v| !v.is_empty())
    }
}

impl SoftwareEntry {
    pub fn dedup_key(&self) -> String {
        format!("{}::{}", self.vendor.to_lowercase(), self.software.to_lowercase())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelationHit {
    pub software_key: String,
    pub software: String,
    pub vendor: String,
    pub category: Option<String>,
    pub platforms: Vec<String>,
    pub match_score: u16,
    pub match_signals: Vec<String>,
    pub prevalence_percent: Option<u8>,
    pub prevalence_metric: Option<String>,
    pub confidence: Option<String>,
}
