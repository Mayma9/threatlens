-- warehouse/sql/02_refresh.sql
-- ELT refresh of the dw schema from the operational (public) schema. It is a full rebuild: it empties
-- the tables it fills, then loads the dimensions, then the fact tables. Run it inside ONE transaction
-- (psql -1, or the refresh_warehouse command): if anything fails, nothing changes.
-- Running it twice gives the same rows (idempotent).
--
-- dim_technique and bridge_cve_technique come from the attack and ctid connectors (#61): the techniques of
-- MITRE ATT&CK Enterprise and the CTID mappings of the KEV CVEs (partial coverage). Technique 0 (unknown) holds
-- the CVEs with no mapping, so that the drill-down of the decision report still counts them.

TRUNCATE
    dw.fact_vulnerability, dw.fact_alert, dw.fact_ioc, dw.bridge_cve_technique,
    dw.dim_date, dw.dim_source, dw.dim_vulnerability, dw.dim_product,
    dw.dim_weakness, dw.dim_severity, dw.dim_alert_status, dw.dim_technique,
    dw.dim_indicator, dw.dim_malware, dw.dim_threat_type, dw.ml_model_metric;

-- ============================================================ dimensions

-- Calendar from the earliest to the latest date used by the data (and today).
WITH bounds AS (
    SELECT
        least(
            (SELECT min((published_at AT TIME ZONE 'UTC')::date) FROM public.cti_vulnerability),
            (SELECT min(date_added) FROM public.cti_keventry),
            (SELECT min((created_at AT TIME ZONE 'UTC')::date) FROM public.alerts_alert),
            (SELECT min((first_seen AT TIME ZONE 'UTC')::date) FROM public.cti_indicator),
            (now() AT TIME ZONE 'UTC')::date
        ) AS first_day,
        greatest(
            (SELECT max((published_at AT TIME ZONE 'UTC')::date) FROM public.cti_vulnerability),
            (SELECT max(date_added) FROM public.cti_keventry),
            (SELECT max((created_at AT TIME ZONE 'UTC')::date) FROM public.alerts_alert),
            (SELECT max((first_seen AT TIME ZONE 'UTC')::date) FROM public.cti_indicator),
            (now() AT TIME ZONE 'UTC')::date
        ) AS last_day
)
INSERT INTO dw.dim_date (date_key, full_date, day, week, month, quarter, year)
SELECT
    to_char(g.d::date, 'YYYYMMDD')::integer,
    g.d::date,
    EXTRACT(day FROM g.d)::smallint,
    EXTRACT(week FROM g.d)::smallint,
    EXTRACT(month FROM g.d)::smallint,
    EXTRACT(quarter FROM g.d)::smallint,
    EXTRACT(year FROM g.d)::smallint
FROM bounds
CROSS JOIN LATERAL generate_series(bounds.first_day::timestamp, bounds.last_day::timestamp, interval '1 day') AS g(d);

INSERT INTO dw.dim_source (source_key, name, source_type, url)
SELECT
    id,
    name,
    CASE name
        WHEN 'cve'  THEN 'vulnerability catalog'
        WHEN 'cwe'  THEN 'weakness catalog'
        WHEN 'nvd'  THEN 'vulnerability enrichment'
        WHEN 'threatfox' THEN 'threat indicators'
        WHEN 'kev'  THEN 'exploitation catalog'
        WHEN 'epss' THEN 'scoring'
        WHEN 'attack' THEN 'adversary techniques'
        WHEN 'ctid' THEN 'vulnerability to technique mapping'
        ELSE 'other'
    END,
    COALESCE(url, '')
FROM public.pipeline_source;

-- Severity labels as stored in cti_vulnerability.effective_severity (CVSS score, else M1 prediction);
-- an empty value = no CVSS score and no prediction.
INSERT INTO dw.dim_severity (severity_key, label, score_min, score_max) VALUES
    (0, 'NO_SCORE', NULL, NULL),
    (1, 'NONE',     0.0,  0.0),
    (2, 'LOW',      0.1,  3.9),
    (3, 'MEDIUM',   4.0,  6.9),
    (4, 'HIGH',     7.0,  8.9),
    (5, 'CRITICAL', 9.0, 10.0);

INSERT INTO dw.dim_alert_status (status_key, label, is_open) VALUES
    (1, 'NEW',            true),
    (2, 'IN_PROGRESS',    true),
    (3, 'FIXED',          false),
    (4, 'RISK_ACCEPTED',  false),
    (5, 'FALSE_POSITIVE', false);

-- CWE catalog (cwe connector) and the CWEs named by the CVE records. Key 0: the record names no CWE.
INSERT INTO dw.dim_weakness (weakness_key, cwe_id, name) VALUES
    (0, 'unknown', 'No CWE named by the CVE record');

INSERT INTO dw.dim_weakness (weakness_key, cwe_id, name)
SELECT id, cwe_id, name
FROM public.cti_weakness;

INSERT INTO dw.dim_vulnerability (vuln_key, cve_id, description, nvd_status, published_at)
SELECT id, cve_id, description, nvd_status, (published_at AT TIME ZONE 'UTC')::date
FROM public.cti_vulnerability;

-- Unknown product (key 0): CVEs that name no affected product stay in fact_vulnerability.
INSERT INTO dw.dim_product (product_key, vendor, product, cpe_prefix, is_watched, criticality)
VALUES (0, 'unknown', 'unknown', '', false, NULL);

-- A product watched by several organizations takes the highest criticality.
INSERT INTO dw.dim_product (product_key, vendor, product, cpe_prefix, is_watched, criticality)
SELECT
    p.id,
    p.vendor,
    p.name,
    COALESCE(p.cpe_prefix, ''),
    (w.product_id IS NOT NULL),
    w.criticality
FROM public.cti_product p
LEFT JOIN (
    SELECT product_id, max(criticality) AS criticality
    FROM public.watchlist_watchlistitem
    GROUP BY product_id
) w ON w.product_id = p.id;

-- ============================================================ ATT&CK (attack and ctid connectors)

-- Key 0: no ATT&CK technique is mapped to the CVE.
INSERT INTO dw.dim_technique (technique_key, technique_id, name, tactic) VALUES
    (0, 'unknown', 'No ATT&CK technique mapped', '');

INSERT INTO dw.dim_technique (technique_key, technique_id, name, tactic)
SELECT id, technique_id, name, left(tactics, 100)
FROM public.cti_technique;

-- One row per CVE x technique: a CVE mapped to the same technique with two mapping types counts once.
INSERT INTO dw.bridge_cve_technique (vuln_key, technique_key, mapping_source)
SELECT vulnerability_id, technique_id, min(source)
FROM public.cti_vulnerabilitytechnique
GROUP BY vulnerability_id, technique_id;

-- A CVE with no mapping gets one row with technique 0 (unknown): every CVE has at least one row.
INSERT INTO dw.bridge_cve_technique (vuln_key, technique_key, mapping_source)
SELECT v.id, 0, ''
FROM public.cti_vulnerability v
WHERE NOT EXISTS (SELECT 1 FROM public.cti_vulnerabilitytechnique m WHERE m.vulnerability_id = v.id);

-- ============================================================ fact tables

-- Grain: one row per CVE x affected product (a CVE with no affected product gets product 0).
INSERT INTO dw.fact_vulnerability (
    vuln_key, product_key, published_date_key, kev_date_key, weakness_key, severity_key, source_key,
    cvss_score, epss_score, epss_percentile, is_kev, days_to_kev, exploit_probability, is_severity_predicted
)
SELECT
    v.id,
    COALESCE(a.product_id, 0),
    to_char((v.published_at AT TIME ZONE 'UTC')::date, 'YYYYMMDD')::integer,
    to_char(k.date_added, 'YYYYMMDD')::integer,
    COALESCE(pw.weakness_id, 0),
    s.severity_key,
    (SELECT source_key FROM dw.dim_source WHERE name = 'cve'),
    v.effective_score,
    v.epss_score,
    v.epss_percentile,
    (k.vulnerability_id IS NOT NULL),
    CASE WHEN k.vulnerability_id IS NOT NULL
         THEN k.date_added - (v.published_at AT TIME ZONE 'UTC')::date END,
    m2.probability,             -- exploit_probability: active M2 version, CVEs of the last 180 days not in KEV
    v.is_severity_predicted     -- severity_key is then the class predicted by M1 and cvss_score is empty
FROM public.cti_vulnerability v
LEFT JOIN public.cti_affectedproduct a ON a.vulnerability_id = v.id
LEFT JOIN public.cti_keventry k ON k.vulnerability_id = v.id
-- Exploitation probability of the active M2 version (FR-24): one prediction per CVE and model version
LEFT JOIN (
    SELECT p.vulnerability_id, p.probability
    FROM public.ml_exploitationprediction p
    JOIN public.ml_mlmodel m ON m.id = p.model_id AND m.is_active
) m2 ON m2.vulnerability_id = v.id
-- Primary CWE of each CVE, same rule as the CVE record (Vulnerability.ordered_weaknesses):
-- NVD > CNA > CISA ADP, weaknesses before categories, then the first CWE cited in the record.
LEFT JOIN (
    SELECT DISTINCT ON (vw.vulnerability_id) vw.vulnerability_id, vw.weakness_id
    FROM public.cti_vulnerabilityweakness vw
    JOIN public.cti_weakness w ON w.id = vw.weakness_id
    ORDER BY vw.vulnerability_id,
             CASE vw.provider WHEN 'NVD' THEN 0 WHEN 'CNA' THEN 1 WHEN 'CISA_ADP' THEN 2 ELSE 9 END,
             (w.kind = 'CATEGORY'),
             vw.id
) pw ON pw.vulnerability_id = v.id
JOIN dw.dim_severity s ON s.label = COALESCE(NULLIF(v.effective_severity, ''), 'NO_SCORE');

-- Grain: one row per alert (rebuilt at each run). The closing date is the last change to a closed status.
INSERT INTO dw.fact_alert (
    alert_id, vuln_key, product_key, severity_key, status_key, created_date_key, closed_date_key,
    priority_score, criticality, days_open, is_kev, is_overdue
)
SELECT
    al.id,
    al.vulnerability_id,
    wi.product_id,
    s.severity_key,
    st.status_key,
    to_char((al.created_at AT TIME ZONE 'UTC')::date, 'YYYYMMDD')::integer,
    CASE WHEN NOT st.is_open
         THEN to_char((closed.closed_at AT TIME ZONE 'UTC')::date, 'YYYYMMDD')::integer END,
    al.priority_score,
    wi.criticality,
    (COALESCE(CASE WHEN NOT st.is_open THEN closed.closed_at END, now()) AT TIME ZONE 'UTC')::date
        - (al.created_at AT TIME ZONE 'UTC')::date,
    (k.vulnerability_id IS NOT NULL),
    (st.is_open AND al.due_date < (now() AT TIME ZONE 'UTC')::date)
FROM public.alerts_alert al
JOIN public.watchlist_watchlistitem wi ON wi.id = al.watchlist_item_id
JOIN public.cti_vulnerability v ON v.id = al.vulnerability_id
JOIN dw.dim_severity s ON s.label = COALESCE(NULLIF(v.effective_severity, ''), 'NO_SCORE')
JOIN dw.dim_alert_status st ON st.label = al.status
LEFT JOIN public.cti_keventry k ON k.vulnerability_id = al.vulnerability_id
LEFT JOIN LATERAL (
    SELECT max(c.changed_at) AS closed_at
    FROM public.alerts_alertstatuschange c
    WHERE c.alert_id = al.id AND c.new_status IN ('FIXED', 'RISK_ACCEPTED', 'FALSE_POSITIVE')
) closed ON true;

-- ============================================================ threat activity (ThreatFox)

INSERT INTO dw.dim_malware (malware_key, family, category)
SELECT id, name, category
FROM public.cti_malware;

INSERT INTO dw.dim_threat_type (threat_type_key, label, description)
SELECT
    row_number() OVER (ORDER BY threat_type),
    threat_type,
    CASE threat_type
        WHEN 'botnet_cc'        THEN 'Botnet command and control server'
        WHEN 'payload_delivery' THEN 'Host or URL that delivers a malware payload'
        WHEN 'payload'          THEN 'Malware payload (file hash)'
        ELSE ''
    END
FROM (SELECT DISTINCT threat_type FROM public.cti_indicator) AS t;

INSERT INTO dw.dim_indicator (indicator_key, value, ioc_type)
SELECT id, left(value, 500), ioc_type
FROM public.cti_indicator;

-- Grain: one row per indicator x first-seen day x source (ThreatFox gives one first_seen per IOC).
INSERT INTO dw.fact_ioc (indicator_key, first_seen_date_key, malware_key, threat_type_key, source_key, ioc_count, confidence)
SELECT
    i.id,
    to_char((i.first_seen AT TIME ZONE 'UTC')::date, 'YYYYMMDD')::integer,
    i.malware_id,
    tt.threat_type_key,
    src.source_key,
    1,
    i.confidence
FROM public.cti_indicator i
JOIN dw.dim_threat_type tt ON tt.label = i.threat_type
CROSS JOIN (SELECT source_key FROM dw.dim_source WHERE name = 'threatfox') AS src;

-- ============================================================ machine learning (#62)

-- One row per numeric metric of each model version (ml_mlmodel.metrics): Power BI cannot read the public
-- schema (FR-21). A nested key becomes a dotted path (retrained_each_quarter.macro_f1), a list item gets its
-- position (by_confidence[0].macro_f1), a true/false metric becomes 1/0 (meets_target); texts are left out.
INSERT INTO dw.ml_model_metric (model_key, model, version, task, is_active, trained_date, metric, value)
WITH RECURSIVE node (model_id, path, value) AS (
    SELECT m.id, e.key, e.value
    FROM public.ml_mlmodel m
    CROSS JOIN LATERAL jsonb_each(CASE WHEN jsonb_typeof(m.metrics) = 'object' THEN m.metrics ELSE '{}' END) AS e
  UNION ALL
    SELECT n.model_id, child.path, child.value
    FROM node n
    CROSS JOIN LATERAL (
        SELECT n.path || '.' || o.key AS path, o.value
        FROM jsonb_each(CASE WHEN jsonb_typeof(n.value) = 'object' THEN n.value ELSE '{}' END) AS o
        UNION ALL
        SELECT n.path || '[' || (a.position - 1) || ']', a.value
        FROM jsonb_array_elements(CASE WHEN jsonb_typeof(n.value) = 'array' THEN n.value ELSE '[]' END)
             WITH ORDINALITY AS a (value, position)
    ) AS child
)
SELECT
    m.id,
    m.name,
    m.version,
    m.task,
    m.is_active,
    (m.trained_at AT TIME ZONE 'UTC')::date,
    n.path,
    CASE WHEN jsonb_typeof(n.value) = 'boolean'
         THEN CASE WHEN n.value = 'true'::jsonb THEN 1.0 ELSE 0.0 END
         ELSE (n.value #>> '{}')::double precision
    END
FROM node n
JOIN public.ml_mlmodel m ON m.id = n.model_id
WHERE jsonb_typeof(n.value) IN ('number', 'boolean');

ANALYZE dw.fact_vulnerability;
ANALYZE dw.fact_alert;
ANALYZE dw.fact_ioc;
