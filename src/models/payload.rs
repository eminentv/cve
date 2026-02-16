use serde::{Deserialize, Serialize};

/// Flat webhook payload — no nested objects or arrays.
/// Every field is a simple string, number, or boolean so consumers
/// like Power Automate can use fields directly without parsing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertItem {
    pub cve_id: String,
    pub name: String,
    pub summary: String,
    pub cvss: Option<f32>,
    pub severity: Option<String>,
    pub known_exploited: bool,
    pub action: Option<String>,
    /// "global" or "customer"
    pub alert_type: String,

    // Correlation (flattened)
    pub matched_software: String,
    pub category: Option<String>,
    /// Comma-separated list (e.g. "Windows, macOS, Linux")
    pub platforms: String,
    pub match_score: u16,
    /// Comma-separated list (e.g. "vendor_match, product_match, cpe_match")
    pub match_signals: String,

    // Customer (flattened — one customer per payload)
    pub customer_id: Option<String>,
    pub customer_name: Option<String>,
    pub exposure: Option<String>,
    pub criticality: Option<String>,

    // Priority (flattened)
    pub priority_score: u16,
    /// "urgent", "high", "medium", or "low"
    pub priority_band: String,

    /// Comma-separated list (e.g. "NVD, KEV")
    pub sources: String,
}
