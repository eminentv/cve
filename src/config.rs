use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub service: ServiceConfig,
    pub feeds: FeedsConfig,
    pub mappings: MappingsConfig,
    pub state: StateConfig,
    pub output: OutputConfig,
    #[serde(default)]
    pub alerts: AlertsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    pub poll_interval_seconds: u64,
    pub http_timeout_seconds: u64,
    pub max_concurrency: usize,
    pub log_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedsConfig {
    pub nvd: NvdConfig,
    pub cisa_kev: CisaKevConfig,
    pub rss: Option<Vec<RssFeedEntry>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RssFeedEntry {
    pub name: String,
    pub url: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NvdConfig {
    pub enabled: bool,
    pub api_base: String,
    pub page_size: u32,
    pub api_key_env: Option<String>,
    /// On first run (no last_run_ts), only fetch CVEs modified in the last N days.
    /// Prevents fetching the entire NVD database. Default: 7.
    pub first_run_lookback_days: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CisaKevConfig {
    pub enabled: bool,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MappingsConfig {
    pub root_dir: String,
    pub recursive: bool,
    pub software_dir: String,
    pub customers_dir: String,
    pub duplicate_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateConfig {
    pub backend: String,
    pub duckdb_path: String,
    pub parquet_path: Option<String>,
    pub suppression_hours: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputConfig {
    pub webhook: WebhookConfig,
    pub parquet: Option<ParquetOutputConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub enabled: bool,
    pub url_env: String,
    pub mode: String,
    pub batch_max_items: usize,
    pub hmac: Option<HmacConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HmacConfig {
    pub enabled: bool,
    pub secret_env: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParquetOutputConfig {
    pub enabled: bool,
    pub out_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertsConfig {
    /// CVEs at or above this CVSS score are auto-sent to all customers
    /// regardless of software mapping correlation. Set to null/omit to disable.
    pub min_cvss_auto_alert: Option<f32>,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            min_cvss_auto_alert: Some(9.3),
        }
    }
}

impl AppConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config from {}", path.display()))?;
        let config: AppConfig = serde_yaml::from_str(&contents)
            .with_context(|| "Failed to parse config YAML")?;
        Ok(config)
    }

    pub fn nvd_api_key(&self) -> Option<String> {
        self.feeds
            .nvd
            .api_key_env
            .as_ref()
            .and_then(|env_var| std::env::var(env_var).ok())
    }

    pub fn webhook_url(&self) -> Option<String> {
        std::env::var(&self.output.webhook.url_env).ok()
    }

    pub fn hmac_secret(&self) -> Option<String> {
        self.output
            .webhook
            .hmac
            .as_ref()
            .filter(|h| h.enabled)
            .and_then(|h| std::env::var(&h.secret_env).ok())
    }

    pub fn duplicate_policy(&self) -> DuplicatePolicy {
        match self.mappings.duplicate_policy.as_str() {
            "last_wins" => DuplicatePolicy::LastWins,
            "first_wins" => DuplicatePolicy::FirstWins,
            "allow" => DuplicatePolicy::Allow,
            _ => DuplicatePolicy::Error,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicatePolicy {
    Error,
    LastWins,
    FirstWins,
    /// Keep all entries even when keys collide. Duplicates are logged at
    /// warn level but never dropped — correlation will evaluate every entry.
    Allow,
}
