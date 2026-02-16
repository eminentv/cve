use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use duckdb::{params, Connection};

use crate::state_store::{FeedRunRecord, StateStore};

pub struct DuckDbStateStore {
    conn: Connection,
}

impl DuckDbStateStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create state dir: {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("Failed to open DuckDB at {}", path.display()))?;
        let store = Self { conn };
        store.init()?;
        Ok(store)
    }
}

impl StateStore for DuckDbStateStore {
    fn init(&self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS seen_cves (
                cve_id TEXT PRIMARY KEY,
                first_seen_ts TEXT,
                last_seen_ts TEXT,
                last_alerted_ts TEXT,
                last_sources TEXT,
                last_hash TEXT,
                last_modified_ts TEXT
            );
            CREATE TABLE IF NOT EXISTS feed_runs (
                run_id TEXT PRIMARY KEY,
                started_ts TEXT,
                ended_ts TEXT,
                nvd_count INTEGER,
                kev_ok BOOLEAN,
                errors TEXT
            );
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT
            );",
        )?;
        Ok(())
    }

    fn get_last_run_ts(&self) -> Result<Option<DateTime<Utc>>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM meta WHERE key = 'last_run_ts'")?;
        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            let val: String = row.get(0)?;
            let dt = DateTime::parse_from_rfc3339(&val)
                .with_context(|| format!("Invalid last_run_ts: {}", val))?;
            Ok(Some(dt.with_timezone(&Utc)))
        } else {
            Ok(None)
        }
    }

    fn set_last_run_ts(&self, ts: DateTime<Utc>) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES ('last_run_ts', ?1)
             ON CONFLICT (key) DO UPDATE SET value = ?1",
            params![ts.to_rfc3339()],
        )?;
        Ok(())
    }

    fn should_alert(&self, cve_id: &str, suppression_hours: u64) -> Result<bool> {
        let mut stmt = self
            .conn
            .prepare("SELECT last_alerted_ts FROM seen_cves WHERE cve_id = ?1")?;
        let mut rows = stmt.query(params![cve_id])?;
        if let Some(row) = rows.next()? {
            let last_alerted: Option<String> = row.get(0)?;
            if let Some(ts_str) = last_alerted {
                if let Ok(last) = DateTime::parse_from_rfc3339(&ts_str) {
                    let cutoff = Utc::now() - Duration::hours(suppression_hours as i64);
                    return Ok(last.with_timezone(&Utc) < cutoff);
                }
            }
        }
        Ok(true) // Not seen before or no alert timestamp
    }

    fn record_alert(
        &self,
        cve_id: &str,
        sources: &str,
        modified_ts: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let mod_ts = modified_ts.map(|t| t.to_rfc3339());
        self.conn.execute(
            "INSERT INTO seen_cves (cve_id, first_seen_ts, last_seen_ts, last_alerted_ts, last_sources, last_modified_ts)
             VALUES (?1, ?2, ?2, ?2, ?3, ?4)
             ON CONFLICT (cve_id) DO UPDATE SET
                last_seen_ts = ?2,
                last_alerted_ts = ?2,
                last_sources = ?3,
                last_modified_ts = ?4",
            params![cve_id, now, sources, mod_ts],
        )?;
        Ok(())
    }

    fn record_feed_run(&self, run: &FeedRunRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO feed_runs (run_id, started_ts, ended_ts, nvd_count, kev_ok, errors)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                run.run_id,
                run.started_ts.to_rfc3339(),
                run.ended_ts.to_rfc3339(),
                run.nvd_count,
                run.kev_ok,
                run.errors,
            ],
        )?;
        Ok(())
    }
}
