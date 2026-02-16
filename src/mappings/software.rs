use std::collections::HashMap;

use crate::models::mapping::SoftwareEntry;

#[derive(Debug, Clone)]
pub struct SoftwareIndex {
    pub entries: HashMap<String, Vec<SoftwareEntry>>,
}

impl SoftwareIndex {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn get(&self, key: &str) -> Option<&[SoftwareEntry]> {
        self.entries.get(key).map(|v| v.as_slice())
    }

    pub fn all_entries(&self) -> impl Iterator<Item = &SoftwareEntry> {
        self.entries.values().flat_map(|v| v.iter())
    }

    /// Number of unique dedup keys.
    pub fn key_count(&self) -> usize {
        self.entries.len()
    }

    /// Total number of software entries (including duplicates under the same key).
    pub fn len(&self) -> usize {
        self.entries.values().map(|v| v.len()).sum()
    }
}
