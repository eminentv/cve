use anyhow::{bail, Result};

use crate::models::customer::CustomerMappingFile;
use crate::models::mapping::SoftwareEntry;

const VALID_EXPOSURES: &[&str] = &[
    "internet", "edge", "internal", "endpoint", "saas", "unknown",
];

pub fn validate_software_entry(entry: &SoftwareEntry, file_path: &str) -> Result<()> {
    if entry.software.trim().is_empty() {
        bail!(
            "Software name is empty in mapping file: {}",
            file_path
        );
    }
    if entry.vendor.trim().is_empty() {
        bail!(
            "Vendor is empty for software '{}' in: {}",
            entry.software,
            file_path
        );
    }
    if !entry.match_rules.has_at_least_one_rule() {
        bail!(
            "Match rules must contain at least one of vendors/products/keywords/cpe_contains \
             for software '{}' in: {}",
            entry.software,
            file_path
        );
    }
    if let Some(p) = entry.prevalence_percent {
        if p > 100 {
            bail!(
                "prevalence_percent {} out of range (0..100) for software '{}' in: {}",
                p,
                entry.software,
                file_path
            );
        }
    }
    Ok(())
}

pub fn validate_customer_file(file: &CustomerMappingFile, file_path: &str) -> Result<()> {
    if file.customer.id.trim().is_empty() {
        bail!("customer.id is required in: {}", file_path);
    }
    if file.customer.name.trim().is_empty() {
        bail!("customer.name is required in: {}", file_path);
    }
    for entry in &file.tech_stack {
        if entry.software.trim().is_empty() {
            bail!(
                "tech_stack[].software is required in customer '{}' file: {}",
                file.customer.id,
                file_path
            );
        }
        let exposure = entry.effective_exposure();
        if !VALID_EXPOSURES.contains(&exposure) {
            bail!(
                "Invalid exposure '{}' for software '{}' in customer '{}' file: {}. \
                 Valid values: {:?}",
                exposure,
                entry.software,
                file.customer.id,
                file_path,
                VALID_EXPOSURES
            );
        }
    }
    Ok(())
}
