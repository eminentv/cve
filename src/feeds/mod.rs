pub mod nvd;
pub mod cisa_kev;
pub mod rss;

use anyhow::Result;
use async_trait::async_trait;

use crate::models::normalized::NormalizedCve;

#[async_trait]
pub trait Feed: Send + Sync {
    fn name(&self) -> &str;
    async fn fetch(&self, last_run_ts: Option<chrono::DateTime<chrono::Utc>>)
        -> Result<Vec<NormalizedCve>>;
}
