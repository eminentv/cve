pub mod duckdb;
pub mod parquet;

use anyhow::Result;
use chrono::{DateTime, Utc};

pub trait StateStore: Send {
    fn init(&self) -> Result<()>;
    fn get_last_run_ts(&self) -> Result<Option<DateTime<Utc>>>;
    fn set_last_run_ts(&self, ts: DateTime<Utc>) -> Result<()>;
    fn should_alert(&self, cve_id: &str, suppression_hours: u64) -> Result<bool>;
    fn record_alert(&self, cve_id: &str, sources: &str, modified_ts: Option<DateTime<Utc>>) -> Result<()>;
    fn record_feed_run(&self, run: &FeedRunRecord) -> Result<()>;
}

pub struct FeedRunRecord {
    pub run_id: String,
    pub started_ts: DateTime<Utc>,
    pub ended_ts: DateTime<Utc>,
    pub nvd_count: i32,
    pub kev_ok: bool,
    pub errors: String,
}
