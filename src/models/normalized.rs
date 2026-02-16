use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedCve {
    pub cve_id: String,
    pub summary: String,
    pub published: Option<DateTime<Utc>>,
    pub modified: Option<DateTime<Utc>>,
    pub cvss: Option<f32>,
    pub severity: Option<String>,
    pub vendors: Vec<String>,
    pub products: Vec<String>,
    pub cpe_uris: Vec<String>,
    pub references: Vec<String>,
    pub sources: Vec<String>,
    pub known_exploited: bool,
    pub kev_due_date: Option<DateTime<Utc>>,
}

impl NormalizedCve {
    pub fn severity_from_cvss(cvss: f32) -> &'static str {
        match cvss {
            v if v >= 9.0 => "CRITICAL",
            v if v >= 7.0 => "HIGH",
            v if v >= 4.0 => "MEDIUM",
            _ => "LOW",
        }
    }
}
