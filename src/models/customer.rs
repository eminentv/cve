use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomerMappingFile {
    pub customer: CustomerInfo,
    pub tech_stack: Vec<TechStackEntry>,
    pub alert_rules: Option<CustomerAlertRules>,
}

/// Per-customer alert rules. When set, a CVE meeting these criteria
/// triggers an alert for this customer even without a software mapping match.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomerAlertRules {
    /// Minimum CVSS score to trigger alert (e.g. 7.0)
    pub min_cvss: Option<f32>,
    /// Only alert if the CVE matches software with one of these exposures
    /// in this customer's tech stack. If empty/omitted, exposure is not filtered.
    pub require_exposure: Option<Vec<String>>,
    /// Only alert if known_exploited is true
    pub require_exploited: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomerInfo {
    pub id: String,
    pub name: String,
    pub criticality: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechStackEntry {
    pub software: String,
    pub exposure: Option<String>,
    pub critical: Option<CriticalValue>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CriticalValue {
    Bool(bool),
    Str(String),
}

impl CriticalValue {
    pub fn to_criticality_score(&self) -> u8 {
        match self {
            CriticalValue::Bool(true) => 3,
            CriticalValue::Bool(false) => 0,
            CriticalValue::Str(s) => match s.to_lowercase().as_str() {
                "high" => 3,
                "medium" => 2,
                "low" => 1,
                _ => 0,
            },
        }
    }

    pub fn is_high(&self) -> bool {
        match self {
            CriticalValue::Bool(b) => *b,
            CriticalValue::Str(s) => s.eq_ignore_ascii_case("high"),
        }
    }
}

impl TechStackEntry {
    pub fn effective_exposure(&self) -> &str {
        self.exposure.as_deref().unwrap_or("unknown")
    }

    pub fn software_key(&self) -> String {
        self.software.to_lowercase()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomerHit {
    pub customer_id: String,
    pub customer_name: String,
    pub customer_criticality: Option<String>,
    pub exposure: String,
    pub critical: Option<String>,
    pub final_priority_score: u16,
    pub priority_band: String,
}
