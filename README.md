# CVE Collector & Correlator

A Rust service that continuously pulls CVE data from multiple sources, correlates vulnerabilities against your software mappings and customer tech stacks, and delivers prioritized alerts via webhooks.

## Building

### Prerequisites

- **Rust 2024 edition** (1.85+) &mdash; install via [rustup](https://rustup.rs/)
- A C compiler (required by the bundled DuckDB build)

### Compile

```bash
# Debug build
cargo build

# Release build (recommended for production)
cargo build --release
```

The binary is output to `target/release/cve-collector` (or `target/debug/` for debug builds).

### Run tests

```bash
cargo test
```

## Usage

```bash
# Daemon mode — polls every poll_interval_seconds
./cve-collector

# One-shot mode — run once and exit
./cve-collector --once

# Custom config path
./cve-collector --config path/to/config.yaml

# Export all software mappings to CSV
./cve-collector --export-csv mappings_export.csv
```

### Environment Variables

| Variable             | Required | Description                          |
|----------------------|----------|--------------------------------------|
| `NVD_API_KEY`        | No       | NVD API key (higher rate limits)     |
| `WEBHOOK_URL`        | Yes*     | Destination URL for alert webhooks   |
| `WEBHOOK_HMAC_SECRET`| No       | HMAC-SHA256 secret for signing       |

*Required when `output.webhook.enabled` is `true`.

## Configuration

All configuration lives in `config/config.yaml`. Key sections:

```yaml
service:
  poll_interval_seconds: 300    # How often to poll feeds (daemon mode)
  http_timeout_seconds: 30      # HTTP request timeout
  max_concurrency: 8            # Concurrent feed fetches
  log_level: info               # trace, debug, info, warn, error

feeds:
  nvd:
    enabled: true
    first_run_lookback_days: 7  # Only fetch last N days on first run
  cisa_kev:
    enabled: true
  rss:                          # Additional RSS/Atom feeds
    - name: "ZDI Published"
      url: "https://www.zerodayinitiative.com/rss/published/"
      enabled: true

mappings:
  duplicate_policy: "allow"     # allow | first_wins | last_wins | error

alerts:
  min_cvss_auto_alert: 9.3      # CVEs at/above this CVSS go to ALL customers

state:
  suppression_hours: 24          # Suppress duplicate alerts for N hours
```

### Duplicate Policy

Controls what happens when two software mapping entries share the same `vendor::software` key:

| Policy      | Behavior                                                  |
|-------------|-----------------------------------------------------------|
| `allow`     | Keep all entries; correlation evaluates every one          |
| `first_wins`| Keep the first loaded entry, skip later duplicates        |
| `last_wins` | Later entries overwrite earlier ones                      |
| `error`     | Fail on startup if any duplicates are found               |

## Data Sources

| Source   | Description                                      |
|----------|--------------------------------------------------|
| **NVD**  | NIST National Vulnerability Database (REST 2.0)  |
| **CISA KEV** | Known Exploited Vulnerabilities catalog      |
| **RSS**  | Any RSS/Atom feed (e.g. ZDI advisories)          |

RSS feeds extract CVE IDs from titles and descriptions, enrich existing NVD entries with advisory links, and create minimal entries for CVEs not yet in NVD.

## How It Works

1. **Poll** &mdash; Fetches new/modified CVEs from NVD incrementally; fetches CISA KEV catalog; parses RSS feeds
2. **Normalize** &mdash; Converts raw records into a canonical `NormalizedCve` model
3. **Enrich** &mdash; Marks CVEs in the KEV catalog as `known_exploited`; adds RSS advisory links
4. **Correlate** &mdash; Scores each CVE against all software mappings using weighted matching
5. **Route** &mdash; For each correlation hit, checks which customers use that software
6. **Score** &mdash; Computes priority (0&ndash;100) based on CVSS, exploitability, exposure, criticality
7. **Dedup** &mdash; Suppresses repeated alerts within the configured window (default 24h)
8. **Output** &mdash; Sends webhook payloads; writes Parquet/JSONL files

## Software Mappings

YAML files in `mappings/software/` define what software to watch. Each entry specifies match rules that are scored against incoming CVEs:

```yaml
software:
  - software: Google Chrome
    vendor: Google
    category: Web Browser
    platforms: [Windows, macOS, Linux]
    match:
      vendors: ["google"]
      products: ["chrome", "google_chrome"]
      keywords: ["chrome browser"]
      cpe_contains: ["google:chrome"]
    prevalence_percent: 71
    prevalence_metric: browser_share
    confidence: high
```

### Match Scoring

| Signal       | Points | Description                        |
|--------------|--------|------------------------------------|
| vendor       | +3     | CVE vendor matches entry vendor    |
| product      | +3     | CVE product matches entry product  |
| keyword      | +2     | Keyword found in CVE summary       |
| cpe_contains | +5     | CPE URI substring match            |

A score of **4 or higher** is required for a correlation hit.

## Customer Mappings

YAML files in `mappings/customers/` define each customer's tech stack and optional alert rules:

```yaml
customer:
  id: acme-financial
  name: Acme Financial
  tech_stack:
    - software: Google Chrome
      vendor: Google
      exposure: endpoint
      critical: high
  alert_rules:
    min_cvss: 7.0
    require_exploited: false
    exposures: [internet, edge, endpoint]
```

## Webhook Payload

Alerts are delivered as JSON. Each finding is sent as an individual POST request. See `examples/` for complete samples.

### Payload Fields

Every field is a top-level scalar &mdash; no nested objects or arrays. This makes the payload directly consumable by Power Automate and similar low-code platforms without JSON parsing.

| Field              | Type           | Description                                                                |
|--------------------|----------------|----------------------------------------------------------------------------|
| `cve_id`           | string         | CVE identifier (e.g. `CVE-2026-1281`)                                     |
| `name`             | string         | `"{vendor} \| {software}"` display name                                    |
| `summary`          | string         | CVE description text                                                       |
| `cvss`             | float or null  | CVSS v3.x score (0.0&ndash;10.0)                                          |
| `severity`         | string or null | `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`                                     |
| `known_exploited`  | boolean        | `true` if the CVE appears in the CISA KEV catalog                          |
| `action`           | string or null | Suggested remediation action (auto-generated from severity)                |
| `alert_type`       | string         | `"global"` or `"customer"` (see Alert Types below)                         |
| `matched_software` | string         | Name of the software entry that matched                                    |
| `category`         | string or null | Software category (e.g. `"MDM"`, `"Web Browser"`)                         |
| `platforms`        | string         | Comma-separated affected platforms (e.g. `"Windows, macOS, Linux"`)        |
| `match_score`      | integer        | Total correlation score (threshold is 4)                                   |
| `match_signals`    | string         | Comma-separated list of signals that fired (e.g. `"vendor_match, cpe_match"`) |
| `customer_id`      | string or null | Customer identifier (null for global alerts with no matching customers)     |
| `customer_name`    | string or null | Customer display name (null for global alerts with no matching customers)   |
| `exposure`         | string or null | Exposure level: `internet`, `edge`, `internal`, `endpoint`, or `unknown`   |
| `criticality`      | string or null | How critical this software is for the customer                             |
| `priority_score`   | integer        | Computed priority score (0&ndash;100)                                      |
| `priority_band`    | string         | Human-readable urgency tier: `urgent`, `high`, `medium`, or `low`          |
| `sources`          | string         | Comma-separated data sources (e.g. `"NVD, KEV"`)                          |

Global alerts produce **one POST per customer** that has the software in their tech stack. If no customers match, a single POST is sent with `customer_id`, `customer_name`, `exposure`, and `criticality` set to `null`.

### Alert Types

| Type       | When it fires                                                                                 |
|------------|-----------------------------------------------------------------------------------------------|
| `global`   | CVSS score meets or exceeds `min_cvss_auto_alert` (default 9.3) &mdash; sent to all customers |
| `customer` | CVE matched a specific customer's tech stack via correlation                                   |

For global alerts triggered purely by CVSS threshold, `match_signals` contains `"cvss_auto_alert"` and `match_score` may be 0 if no software mapping matched.

#### How the Priority Score is Calculated

The score combines multiple risk factors:

```
base  = round(cvss / 10 * 60)            # CVSS contributes up to 60 points
bonus = 0

+4  if known_exploited is true            # Actively exploited in the wild
+2  if exposure is "internet" or "edge"   # Externally reachable
+2  if criticality is "high"              # Business-critical system
+1  if prevalence_percent >= 50           # Widely deployed software
+1  if confidence is "high"               # High-confidence match

score = min(100, base + bonus * 10)
```

#### Priority Bands

| Score   | Band     | Meaning                                          |
|---------|----------|--------------------------------------------------|
| 85-100  | `urgent` | Immediate action required                        |
| 70-84   | `high`   | Address within hours                             |
| 40-69   | `medium` | Address within days                              |
| 0-39    | `low`    | Schedule for next maintenance window             |

### Severity Levels

Derived from the CVSS score:

| CVSS Range | Severity   |
|------------|------------|
| 9.0-10.0   | `CRITICAL` |
| 7.0-8.9    | `HIGH`     |
| 4.0-6.9    | `MEDIUM`   |
| 0.0-3.9    | `LOW`      |

### HMAC Webhook Signing

When HMAC is enabled, each request includes an `X-Hub-Signature-256` header containing an HMAC-SHA256 hex digest of the request body, allowing the receiver to verify authenticity.

## Example Payloads

Three example payloads are provided in `examples/`:

| File                                       | Scenario                                                            |
|--------------------------------------------|---------------------------------------------------------------------|
| `example_payload_global.json`              | Global alert (CVSS >= 9.3), correlated software, multiple customers |
| `example_payload_customer.json`            | Customer-specific alert matched via tech stack                      |
| `example_payload_global_no_customers.json` | Global alert with no matching customers (null customer fields)      |

## Deployment

### Docker (recommended)

```bash
# Copy and fill in your secrets
cp .env.example .env
# Edit .env with your NVD_API_KEY, WEBHOOK_URL, etc.

# Build and run
docker compose up -d

# View logs
docker compose logs -f

# One-shot run
docker compose run --rm cve-collector --once

# Export CSV
docker compose run --rm cve-collector --export-csv /app/out/mappings.csv
```

State and output are persisted via volume mounts to `./state/` and `./out/`.

### systemd (bare metal Linux)

1. Build the release binary and deploy:

```bash
cargo build --release

# Create service user
sudo useradd -r -s /usr/sbin/nologin cve-collector

# Create install directory
sudo mkdir -p /opt/cve-collector
sudo cp target/release/cve-collector /opt/cve-collector/
sudo cp -r config/ mappings/ /opt/cve-collector/
sudo mkdir -p /opt/cve-collector/state /opt/cve-collector/out
sudo chown -R cve-collector:cve-collector /opt/cve-collector
```

2. Create your environment file with secrets:

```bash
sudo cp .env.example /opt/cve-collector/.env
sudo chmod 600 /opt/cve-collector/.env
# Edit /opt/cve-collector/.env with your NVD_API_KEY, WEBHOOK_URL, etc.
```

3. Install and start the service:

```bash
sudo cp cve-collector.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cve-collector

# Check status
sudo systemctl status cve-collector

# View logs
sudo journalctl -u cve-collector -f
```

## Project Structure

```
config/config.yaml          # Service configuration
mappings/
  software/                 # Software mapping YAML files (~820+ entries)
  customers/                # Customer tech stack YAML files
examples/                   # Example webhook payloads
src/
  main.rs                   # CLI entrypoint (clap)
  lib.rs                    # Public library root
  config.rs                 # Configuration parsing
  scheduler.rs              # Daemon/one-shot orchestration
  feeds/                    # Data source adapters (NVD, KEV, RSS)
  normalize/                # CVE normalization
  correlate/                # Matching, routing, and priority scoring
  mappings/                 # YAML loader and validation
  models/                   # Data structures (CVE, payload, customer, mapping)
  output/                   # Webhook delivery, Parquet export, CSV export
  state_store/              # DuckDB persistence and suppression
state/                      # Runtime state (DuckDB)
out/                        # Output artifacts (alerts, feed runs, normalized CVEs)
```
