use std::path::Path;

use anyhow::{bail, Context, Result};
use tracing::{info, warn};

use crate::config::{AppConfig, DuplicatePolicy};
use crate::mappings::customers::CustomerIndex;
use crate::mappings::software::SoftwareIndex;
use crate::mappings::validate;
use crate::models::customer::CustomerMappingFile;
use crate::models::mapping::SoftwareMappingFile;

pub fn load_all_mappings(config: &AppConfig) -> Result<(SoftwareIndex, CustomerIndex)> {
    let root = Path::new(&config.mappings.root_dir);
    let sw_dir = root.join(&config.mappings.software_dir);
    let cust_dir = root.join(&config.mappings.customers_dir);

    let software_index = load_software_mappings(&sw_dir, config)?;
    let customer_index = load_customer_mappings(&cust_dir)?;

    info!(
        "Loaded {} software mappings ({} unique keys), {} customers",
        software_index.len(),
        software_index.key_count(),
        customer_index.len()
    );

    Ok((software_index, customer_index))
}

fn load_software_mappings(dir: &Path, config: &AppConfig) -> Result<SoftwareIndex> {
    let mut index = SoftwareIndex::new();
    let policy = config.duplicate_policy();

    if !dir.exists() {
        warn!("Software mappings directory does not exist: {}", dir.display());
        return Ok(index);
    }

    let pattern = if config.mappings.recursive {
        format!("{}/**/*.yaml", dir.display())
    } else {
        format!("{}/*.yaml", dir.display())
    };

    let paths: Vec<_> = glob::glob(&pattern)
        .with_context(|| format!("Invalid glob pattern: {}", pattern))?
        .filter_map(|r| r.ok())
        .collect();

    // Sort for deterministic load order
    let mut paths = paths;
    paths.sort();

    let mut dup_count = 0u32;

    for path in &paths {
        let path_str = path.display().to_string();
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read {}", path_str))?;
        let file: SoftwareMappingFile = serde_yaml::from_str(&contents)
            .with_context(|| format!("Failed to parse {}", path_str))?;

        for entry in file.software {
            validate::validate_software_entry(&entry, &path_str)?;
            let key = entry.dedup_key();

            if index.entries.contains_key(&key) {
                match policy {
                    DuplicatePolicy::Error => {
                        bail!(
                            "Duplicate software mapping key '{}' found in {}. \
                             Existing entry already loaded. Set duplicate_policy to \
                             'allow', 'last_wins', or 'first_wins' to allow.",
                            key,
                            path_str
                        );
                    }
                    DuplicatePolicy::FirstWins => {
                        continue;
                    }
                    DuplicatePolicy::LastWins => {
                        // Replace existing vec with single new entry
                        index.entries.insert(key, vec![entry]);
                        continue;
                    }
                    DuplicatePolicy::Allow => {
                        dup_count += 1;
                        warn!("Duplicate key '{}' in {} — keeping all entries (allow mode)", key, path_str);
                        index.entries.get_mut(&key).unwrap().push(entry);
                        continue;
                    }
                }
            }

            index.entries.insert(key, vec![entry]);
        }
    }

    if dup_count > 0 {
        warn!("{} duplicate mapping keys kept under 'allow' policy", dup_count);
    }

    Ok(index)
}

fn load_customer_mappings(dir: &Path) -> Result<CustomerIndex> {
    let mut index = CustomerIndex::new();

    if !dir.exists() {
        warn!("Customer mappings directory does not exist: {}", dir.display());
        return Ok(index);
    }

    let pattern = format!("{}/**/*.yaml", dir.display());
    let mut paths: Vec<_> = glob::glob(&pattern)
        .with_context(|| format!("Invalid glob pattern: {}", pattern))?
        .filter_map(|r| r.ok())
        .collect();
    paths.sort();

    for path in &paths {
        let path_str = path.display().to_string();
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read {}", path_str))?;
        let file: CustomerMappingFile = serde_yaml::from_str(&contents)
            .with_context(|| format!("Failed to parse {}", path_str))?;

        validate::validate_customer_file(&file, &path_str)?;

        let id = file.customer.id.clone();
        if index.customers.contains_key(&id) {
            bail!(
                "Duplicate customer id '{}' found in {}",
                id,
                path_str
            );
        }
        index.customers.insert(id, file);
    }

    Ok(index)
}
