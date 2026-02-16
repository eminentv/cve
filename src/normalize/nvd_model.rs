use serde::Deserialize;

/// Raw NVD API 2.0 response types
#[derive(Debug, Deserialize)]
pub struct NvdResponse {
    #[serde(rename = "resultsPerPage")]
    pub results_per_page: u32,
    #[serde(rename = "startIndex")]
    pub start_index: u32,
    #[serde(rename = "totalResults")]
    pub total_results: u32,
    pub vulnerabilities: Vec<NvdVulnWrapper>,
}

#[derive(Debug, Deserialize)]
pub struct NvdVulnWrapper {
    pub cve: NvdCveItem,
}

#[derive(Debug, Deserialize)]
pub struct NvdCveItem {
    pub id: String,
    pub descriptions: Vec<NvdDescription>,
    pub published: Option<String>,
    #[serde(rename = "lastModified")]
    pub last_modified: Option<String>,
    pub metrics: Option<NvdMetrics>,
    pub configurations: Option<Vec<NvdConfiguration>>,
    pub references: Option<Vec<NvdReference>>,
}

#[derive(Debug, Deserialize)]
pub struct NvdDescription {
    pub lang: String,
    pub value: String,
}

#[derive(Debug, Deserialize)]
pub struct NvdMetrics {
    #[serde(rename = "cvssMetricV31")]
    pub cvss_v31: Option<Vec<CvssMetricV31>>,
    #[serde(rename = "cvssMetricV2")]
    pub cvss_v2: Option<Vec<CvssMetricV2>>,
}

#[derive(Debug, Deserialize)]
pub struct CvssMetricV31 {
    #[serde(rename = "cvssData")]
    pub cvss_data: CvssDataV31,
}

#[derive(Debug, Deserialize)]
pub struct CvssDataV31 {
    #[serde(rename = "baseScore")]
    pub base_score: f32,
    #[serde(rename = "baseSeverity")]
    pub base_severity: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CvssMetricV2 {
    #[serde(rename = "cvssData")]
    pub cvss_data: CvssDataV2,
}

#[derive(Debug, Deserialize)]
pub struct CvssDataV2 {
    #[serde(rename = "baseScore")]
    pub base_score: f32,
}

#[derive(Debug, Deserialize)]
pub struct NvdConfiguration {
    pub nodes: Vec<NvdNode>,
}

#[derive(Debug, Deserialize)]
pub struct NvdNode {
    #[serde(rename = "cpeMatch")]
    pub cpe_match: Vec<NvdCpeMatch>,
}

#[derive(Debug, Deserialize)]
pub struct NvdCpeMatch {
    pub criteria: String,
    pub vulnerable: bool,
}

#[derive(Debug, Deserialize)]
pub struct NvdReference {
    pub url: String,
}
