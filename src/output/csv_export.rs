use std::fmt::Write as FmtWrite;
use std::path::Path;

use anyhow::{Context, Result};
use tracing::info;

use crate::config::AppConfig;
use crate::models::mapping::SoftwareMappingFile;

/// Quote a CSV field if it contains commas, quotes, or newlines.
/// Internal quotes are doubled per RFC 4180.
fn csv_quote(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') {
        let escaped = value.replace('"', "\"\"");
        format!("\"{}\"", escaped)
    } else {
        value.to_string()
    }
}

/// Join a list of strings with semicolons, then CSV-quote the result.
fn join_semicolon(items: &Option<Vec<String>>) -> String {
    match items {
        Some(v) if !v.is_empty() => csv_quote(&v.join(";")),
        _ => String::new(),
    }
}

/// Export all software mappings to a CSV file.
///
/// Walks the YAML mapping files directly (rather than using SoftwareIndex)
/// so we can track which source file each entry came from.
pub fn export_mappings_csv(config: &AppConfig, output_path: &str) -> Result<()> {
    let root = Path::new(&config.mappings.root_dir);
    let sw_dir = root.join(&config.mappings.software_dir);

    if !sw_dir.exists() {
        anyhow::bail!(
            "Software mappings directory does not exist: {}",
            sw_dir.display()
        );
    }

    let pattern = if config.mappings.recursive {
        format!("{}/**/*.yaml", sw_dir.display())
    } else {
        format!("{}/*.yaml", sw_dir.display())
    };

    let mut paths: Vec<_> = glob::glob(&pattern)
        .with_context(|| format!("Invalid glob pattern: {}", pattern))?
        .filter_map(|r| r.ok())
        .collect();
    paths.sort();

    let mut buf = String::new();
    let header = [
        "software",
        "vendor",
        "category",
        "platforms",
        "vendors",
        "products",
        "keywords",
        "cpe_contains",
        "prevalence_percent",
        "prevalence_metric",
        "confidence",
        "source_file",
    ];
    writeln!(buf, "{}", header.join(",")).unwrap();

    let mut total = 0usize;

    for path in &paths {
        let path_str = path.display().to_string();
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read {}", path_str))?;
        let file: SoftwareMappingFile = serde_yaml::from_str(&contents)
            .with_context(|| format!("Failed to parse {}", path_str))?;

        // Use the filename (not full path) as source_file
        let source_file = path
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_else(|| path_str.clone());

        for entry in &file.software {
            let fields: Vec<String> = vec![
                csv_quote(&entry.software),
                csv_quote(&entry.vendor),
                csv_quote(entry.category.as_deref().unwrap_or("")),
                join_semicolon(&entry.platforms),
                join_semicolon(&entry.match_rules.vendors),
                join_semicolon(&entry.match_rules.products),
                join_semicolon(&entry.match_rules.keywords),
                join_semicolon(&entry.match_rules.cpe_contains),
                entry
                    .prevalence_percent
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                csv_quote(entry.prevalence_metric.as_deref().unwrap_or("")),
                csv_quote(entry.confidence.as_deref().unwrap_or("")),
                csv_quote(&source_file),
            ];
            writeln!(buf, "{}", fields.join(",")).unwrap();
            total += 1;
        }
    }

    std::fs::write(output_path, &buf)
        .with_context(|| format!("Failed to write CSV to {}", output_path))?;

    info!("Exported {} software entries to {}", total, output_path);
    println!("Exported {} software entries to {}", total, output_path);

    Ok(())
}
