# Data dictionary — warehouse (`dw` schema)

Constellation schema of section 11.2 of the specification (FR-19): three fact tables that share conformed dimensions. The `dw` schema is rebuilt by SQL (ELT) from the operational schema (`public`, see [data_dictionary.md](data_dictionary.md)).

## How it is loaded

| Topic | Rule |
|---|---|
| When | Last step of every pipeline run (UC21, FR-16), after the data load, the effective severity and the alerts. By hand: `docker compose exec -T web python manage.py refresh_warehouse` |
| Scripts | `warehouse/sql/01_constellation_ddl.sql` creates the tables if they do not exist; `warehouse/sql/02_refresh.sql` rebuilds them. Queries of FR-20 are in `warehouse/sql/olap/` (they are never run by the refresh). |
| Method | Full rebuild in **one transaction**: all or nothing. Running the refresh twice gives the same rows (tested). |
| Failure | The run becomes `PARTIAL`, the `dw` schema keeps its previous content. The error is printed in the console output; it is not stored in the database yet. |
| Keys | The key of a loaded dimension is the id of the operational row (`vuln_key` = `cti_vulnerability.id`, `product_key` = `cti_product.id`, `source_key` = `pipeline_source.id`), so keys do not change between refreshes. Key `0` is the "unknown" member of a dimension. |
| Counting CVEs | `fact_vulnerability` has one row per CVE × affected product: always count CVEs with `DISTINCTCOUNT(vuln_key)`. |
| Power BI | Read-only login `powerbi_reader` (`SELECT` on the `dw` schema, `search_path = dw`). |

## What is loaded today

| Table | State | Why |
|---|---|---|
| `dim_date`, `dim_source`, `dim_vulnerability`, `dim_product`, `dim_weakness`, `dim_severity`, `dim_alert_status`, `fact_vulnerability` | Loaded | Sources exist in `public` |
| `fact_alert` | Loaded, empty while no product is watched | Alerts come from the watchlist |
| `dim_technique`, `bridge_cve_technique` | Loaded | From `cti_technique` (attack) and `cti_vulnerabilitytechnique` (ctid): every ATT&CK technique, and the techniques of 419 KEV CVEs (23.4 % of the KEV catalog, partial coverage); the other CVEs are linked to technique 0 `unknown` |
| `ml_model_metric` | Loaded | One row per numeric metric of each model version, from `ml_mlmodel.metrics` (#62) |
| `dim_indicator`, `dim_malware`, `dim_threat_type`, `fact_ioc` | Loaded | From `cti_indicator` and `cti_malware` (ThreatFox) |

## Fact tables

### `fact_vulnerability` — grain: one row per CVE × affected product

A CVE that names no affected product gets one row with `product_key = 0` (unknown product), so that no CVE is lost. Primary key: (`vuln_key`, `product_key`).

| Column | Type | Description |
|---|---|---|
| `vuln_key` | FK → `dim_vulnerability` | The CVE |
| `product_key` | FK → `dim_product` | Affected product; `0` when the CVE names none |
| `published_date_key` | FK → `dim_date` (role: published) | UTC date of `published_at` |
| `kev_date_key` | FK → `dim_date` (role: kev_added), null | Date added to CISA KEV; empty when the CVE is not in KEV |
| `weakness_key` | FK → `dim_weakness` | Primary CWE of the CVE (rule below); `0` when the record names no CWE. The full list stays in `cti_vulnerabilityweakness`. |
| `severity_key` | FK → `dim_severity` | Effective severity (FR-06): CVSS score, else the class predicted by M1; `NO_SCORE` when the CVE has neither |
| `source_key` | FK → `dim_source` | Source of the record (`cve`) |
| `cvss_score` | float 0–10, null | Effective CVSS base score; empty when there is no score |
| `epss_score` | float 0–1, null | Latest EPSS score; empty when the CVE is not in the EPSS file |
| `epss_percentile` | float 0–1, null | Latest EPSS percentile |
| `is_kev` | boolean | The CVE is in the CISA KEV catalog |
| `days_to_kev` | integer, null | KEV date minus publication date. Large for the older CVEs that CISA added when the catalog started: use the median, not the average |
| `exploit_probability` | float 0–1, null | Probability given by the active M2 version (`ml_exploitationprediction`): CVEs published in the last 180 days and not in KEV when they were scored; empty for the others or without an active M2 version. A benchmark: EPSS stays in the priority score |
| `is_severity_predicted` | boolean | `true` when the severity comes from model M1 (`cvss_score` is then empty) |

**Primary CWE** (spec 11.2: `fact_vulnerability` keeps one CWE per CVE). Among the CWEs named by the record: NVD first, then the CNA, then CISA ADP; a weakness before a category; then the first CWE cited. The CVE record page of the console uses the same rule and marks this CWE *Primary*.

### `fact_alert` — grain: one row per alert, rebuilt at each run

An alert belongs to one watched product of one organization, so a CVE that touches the watched products of two organizations gives two rows. Primary key: `alert_id`.

| Column | Type | Description |
|---|---|---|
| `alert_id` | bigint, PK | Id of `alerts_alert` (added to give the grain a key) |
| `vuln_key` | FK → `dim_vulnerability` | The CVE |
| `product_key` | FK → `dim_product` | The watched product |
| `severity_key` | FK → `dim_severity` | Effective severity of the CVE |
| `status_key` | FK → `dim_alert_status` | Current status |
| `created_date_key` | FK → `dim_date` (role: alert_created) | UTC date of creation |
| `closed_date_key` | FK → `dim_date` (role: alert_closed), null | Date of the last change to `FIXED`, `RISK_ACCEPTED` or `FALSE_POSITIVE`; empty while the alert is open. This path is not covered by a test yet: no alert can be closed before Sprint 3. |
| `priority_score` | float | `alerts_alert.priority_score` (0 until the prioritization exists) |
| `criticality` | smallint 1–4 | Criticality of the watched product |
| `days_open` | integer | Days from creation to closing, or to today while the alert is open |
| `is_kev` | boolean | The CVE is in KEV |
| `is_overdue` | boolean | The alert is open and its due date is before today |

### `fact_ioc` — grain: one row per indicator × first-seen day × source

From `cti_indicator` (ThreatFox gives one `first_seen` per IOC, so one row per IOC). Primary key: (`indicator_key`, `first_seen_date_key`, `source_key`). FR-14: IOC volume by malware family and threat type = `SUM(ioc_count)`.

| Column | Type | Description |
|---|---|---|
| `indicator_key` | FK → `dim_indicator` | The indicator |
| `first_seen_date_key` | FK → `dim_date` (role: first_seen) | First day the indicator was seen |
| `malware_key` | FK → `dim_malware`, null | Malware family, when known |
| `threat_type_key` | FK → `dim_threat_type` | Type of threat |
| `source_key` | FK → `dim_source` | Source |
| `ioc_count` | integer | Number of indicators |
| `confidence` | integer 0–100, null | Confidence given by the source |

## Dimensions

| Table | Key | Columns | Loading rule |
|---|---|---|---|
| `dim_date` | `date_key` (yyyymmdd) | `full_date`, `day`, `week` (ISO), `month`, `quarter`, `year` | One row per day, from the earliest to the latest date used by the data (and today). One table, four roles: published, kev_added, alert_created, alert_closed (and first_seen for IOCs). |
| `dim_source` | `source_key` | `name`, `source_type`, `url` | From `pipeline_source`. `source_type` is a label chosen for the warehouse: `cve` = vulnerability catalog, `cwe` = weakness catalog, `nvd` = vulnerability enrichment, `kev` = exploitation catalog, `epss` = scoring, `threatfox` = threat indicators, `attack` = adversary techniques, `ctid` = vulnerability to technique mapping. |
| `dim_vulnerability` | `vuln_key` | `cve_id`, `description`, `nvd_status`, `published_at` (date) | From `cti_vulnerability` |
| `dim_product` | `product_key` (0 = unknown) | `vendor`, `product`, `cpe_prefix`, `is_watched`, `criticality` | From `cti_product`. `is_watched` is true when an organization watches the product; `criticality` is the **highest** criticality among the organizations that watch it. Names are as published by the CNAs (risk R10): the same vendor may appear under several spellings. |
| `dim_weakness` | `weakness_key` (0 = unknown) | `cwe_id`, `name` | The whole MITRE CWE catalog from `cti_weakness` (weaknesses and categories), plus `0` = the CVE record names no CWE |
| `dim_severity` | `severity_key` | `label`, `score_min`, `score_max` | Static: 0 `NO_SCORE` (no CVSS score and no M1 prediction), 1 `NONE` (0.0), 2 `LOW` (0.1–3.9), 3 `MEDIUM` (4.0–6.9), 4 `HIGH` (7.0–8.9), 5 `CRITICAL` (9.0–10.0) |
| `dim_alert_status` | `status_key` | `label`, `is_open` | Static: 1 `NEW` and 2 `IN_PROGRESS` (open), 3 `FIXED`, 4 `RISK_ACCEPTED`, 5 `FALSE_POSITIVE` (closed) |
| `dim_technique` | `technique_key` (0 = unknown) | `technique_id`, `name`, `tactic` | One row per `cti_technique`: the techniques and sub-techniques of MITRE ATT&CK Enterprise (706 on 26 Nov 2026); `tactic` = comma-separated tactics, cut to 100 characters. Plus `0` = no ATT&CK technique mapped to the CVE |
| `dim_indicator` | `indicator_key` | `value`, `ioc_type` | One row per `cti_indicator` (`value` cut to 500 characters) |
| `dim_malware` | `malware_key` | `family`, `category` | One row per `cti_malware`; `category` = target platform |
| `dim_threat_type` | `threat_type_key` | `label`, `description` | Distinct `threat_type` of `cti_indicator`, with a description for `botnet_cc`, `payload_delivery`, `payload` |

### `bridge_cve_technique` — CVE × ATT&CK technique

| Column | Type | Description |
|---|---|---|
| `vuln_key` | FK → `dim_vulnerability` | The CVE |
| `technique_key` | FK → `dim_technique` | The technique |
| `mapping_source` | varchar | Where the mapping comes from (`ctid_kev`; empty for technique 0) |

From `cti_vulnerabilitytechnique` (`mapping_source` = `ctid_kev`): one row per CVE × technique, a CVE mapped to the same technique with two mapping types counts once (1,171 rows, 419 CVEs on 26 Nov 2026). A CVE with no mapping gets one row with `technique_key` 0 (`unknown`): every CVE has at least one row, so the drill-down of the decision report counts it under "unknown" (#61). Coverage counts use `technique_key <> 0`. Primary key: (`vuln_key`, `technique_key`).

### `ml_model_metric` — one row per numeric metric of each model version (#62)

Copied from `ml_mlmodel.metrics` at each refresh, because Power BI only reads the `dw` schema (FR-21). The files `ml/models/*_metrics.json` are not used: they differ between machines.

| Column | Type | Description |
|---|---|---|
| `model_key` | bigint | `ml_mlmodel.id` |
| `model` | varchar | Model name, e.g. `m1-severity` |
| `version` | varchar | Version, e.g. `1` |
| `task` | varchar | Task of the model, e.g. `SEVERITY` for M1 |
| `is_active` | boolean | The version used by the scoring of its task |
| `trained_date` | date | Training date (UTC) |
| `metric` | varchar | Path of the metric in the JSON: a nested key is joined with a dot (`retrained_each_quarter.macro_f1`), a list item gets its position (`by_confidence[0].macro_f1`) |
| `value` | double precision | The number; a true/false metric is 1/0 (`meets_target`). Texts are left out |

Primary key: (`model_key`, `metric`).

## Checks

| Check | Where |
|---|---|
| Range checks in the tables: CVSS 0–10, EPSS 0–1, criticality 1–4, confidence 0–100 | `01_constellation_ddl.sql` (`CHECK`) |
| Foreign keys are enforced, so no fact row can point to a missing dimension row | `01_constellation_ddl.sql` and test `test_every_fact_row_joins_to_its_dimensions` |
| Refresh twice gives the same row counts | test `test_running_the_refresh_twice_gives_the_same_row_counts` |
| A CVE without product is kept, with its `NO_SCORE` severity | test `test_one_row_per_cve_and_product_and_a_cve_without_product_is_kept` |
| An open alert becomes one row of `fact_alert`; a watched product is flagged | tests in `WarehouseAlertTests` |
| The primary CWE follows the rule and is the same as on the CVE record; `dim_weakness` is the whole catalog | tests in `WarehouseWeaknessTests` |
| The pipeline runs the refresh as its last step; a failing refresh makes the run `PARTIAL` | tests in `WarehouseInPipelineTests` |
| Each CVE × technique counts once; a CVE with no mapping is linked to technique 0 `unknown` | tests `test_the_warehouse_bridge_counts_each_cve_and_technique_once` and `test_a_cve_without_mapping_is_counted_under_the_unknown_technique` |

All tests are in `backend/pipeline/tests/test_warehouse.py`, except the two bridge tests, in `test_ctid.py`.
