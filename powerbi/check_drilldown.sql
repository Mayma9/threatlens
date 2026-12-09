-- powerbi/check_drilldown.sql
-- Expected values of the page "Drill-down" of threatlens_decision.pbix (vendor -> CWE -> ATT&CK technique -> CVE),
-- computed in SQL. CVEs are counted once (distinct vuln_key); CVEs with no affected product (product_key 0) are left out.
-- A CVE with several techniques is counted under each of them, so the technique bars of a CWE can add up to more
-- than the CWE bar.
-- Run: docker compose exec -T db psql -U threatlens -d threatlens < powerbi/check_drilldown.sql

-- 1. The "unknown" member of dim_weakness (CVEs without a CWE)
SELECT weakness_key, cwe_id FROM dw.dim_weakness WHERE weakness_key = 0;

-- 2. Top 10 vendors by CVEs (first level of the chart)
SELECT p.vendor, count(DISTINCT f.vuln_key) AS cves
FROM dw.fact_vulnerability f
JOIN dw.dim_product p ON p.product_key = f.product_key
WHERE f.product_key <> 0
GROUP BY p.vendor
ORDER BY cves DESC, p.vendor
LIMIT 10;

-- 3. Top 10 CWEs of the first vendor (second level, after a click on the first bar)
WITH top_vendor AS (
    SELECT p.vendor
    FROM dw.fact_vulnerability f
    JOIN dw.dim_product p ON p.product_key = f.product_key
    WHERE f.product_key <> 0
    GROUP BY p.vendor
    ORDER BY count(DISTINCT f.vuln_key) DESC, p.vendor
    LIMIT 1
)
SELECT p.vendor, w.cwe_id, count(DISTINCT f.vuln_key) AS cves
FROM dw.fact_vulnerability f
JOIN dw.dim_product p ON p.product_key = f.product_key
JOIN dw.dim_weakness w ON w.weakness_key = f.weakness_key
WHERE f.product_key <> 0 AND p.vendor = (SELECT vendor FROM top_vendor)
GROUP BY p.vendor, w.cwe_id
ORDER BY cves DESC, w.cwe_id
LIMIT 10;

-- 4. The "unknown" member of dim_technique (CVEs with no ATT&CK technique mapped)
SELECT technique_key, technique_id, name FROM dw.dim_technique WHERE technique_key = 0;

-- 5. Techniques of the first CWE of the first vendor (third level, after a click on the first bar of each level)
WITH top_vendor AS (
    SELECT p.vendor
    FROM dw.fact_vulnerability f
    JOIN dw.dim_product p ON p.product_key = f.product_key
    WHERE f.product_key <> 0
    GROUP BY p.vendor
    ORDER BY count(DISTINCT f.vuln_key) DESC, p.vendor
    LIMIT 1
), top_cwe AS (
    SELECT f.weakness_key
    FROM dw.fact_vulnerability f
    JOIN dw.dim_product p ON p.product_key = f.product_key
    JOIN dw.dim_weakness w ON w.weakness_key = f.weakness_key
    WHERE f.product_key <> 0 AND p.vendor = (SELECT vendor FROM top_vendor)
    GROUP BY f.weakness_key, w.cwe_id
    ORDER BY count(DISTINCT f.vuln_key) DESC, w.cwe_id
    LIMIT 1
)
SELECT p.vendor, w.cwe_id, t.technique_id, count(DISTINCT f.vuln_key) AS cves
FROM dw.fact_vulnerability f
JOIN dw.dim_product p ON p.product_key = f.product_key
JOIN dw.dim_weakness w ON w.weakness_key = f.weakness_key
JOIN dw.bridge_cve_technique b ON b.vuln_key = f.vuln_key
JOIN dw.dim_technique t ON t.technique_key = b.technique_key
WHERE f.product_key <> 0
  AND p.vendor = (SELECT vendor FROM top_vendor)
  AND f.weakness_key = (SELECT weakness_key FROM top_cwe)
GROUP BY p.vendor, w.cwe_id, t.technique_id
ORDER BY cves DESC, t.technique_id
LIMIT 10;

-- 6. A path that reaches mapped techniques (for the demo): in the first vendor, the CWE with the most CVEs that
-- have an ATT&CK technique, then the techniques of that CWE
WITH top_vendor AS (
    SELECT p.vendor
    FROM dw.fact_vulnerability f
    JOIN dw.dim_product p ON p.product_key = f.product_key
    WHERE f.product_key <> 0
    GROUP BY p.vendor
    ORDER BY count(DISTINCT f.vuln_key) DESC, p.vendor
    LIMIT 1
), mapped_cwe AS (
    SELECT f.weakness_key
    FROM dw.fact_vulnerability f
    JOIN dw.dim_product p ON p.product_key = f.product_key
    JOIN dw.dim_weakness w ON w.weakness_key = f.weakness_key
    JOIN dw.bridge_cve_technique b ON b.vuln_key = f.vuln_key AND b.technique_key <> 0
    WHERE f.product_key <> 0 AND p.vendor = (SELECT vendor FROM top_vendor)
    GROUP BY f.weakness_key, w.cwe_id
    ORDER BY count(DISTINCT f.vuln_key) DESC, w.cwe_id
    LIMIT 1
)
SELECT p.vendor, w.cwe_id, t.technique_id, t.name, count(DISTINCT f.vuln_key) AS cves
FROM dw.fact_vulnerability f
JOIN dw.dim_product p ON p.product_key = f.product_key
JOIN dw.dim_weakness w ON w.weakness_key = f.weakness_key
JOIN dw.bridge_cve_technique b ON b.vuln_key = f.vuln_key
JOIN dw.dim_technique t ON t.technique_key = b.technique_key
WHERE f.product_key <> 0
  AND p.vendor = (SELECT vendor FROM top_vendor)
  AND f.weakness_key = (SELECT weakness_key FROM mapped_cwe)
GROUP BY p.vendor, w.cwe_id, t.technique_id, t.name
ORDER BY cves DESC, t.technique_id
LIMIT 10;

-- 7. Coverage of the page: CVEs with an affected product, and how many of them have at least one ATT&CK technique
WITH mapped AS (
    SELECT DISTINCT vuln_key FROM dw.bridge_cve_technique WHERE technique_key <> 0
)
SELECT count(DISTINCT f.vuln_key) AS cves,
       count(DISTINCT m.vuln_key) AS cves_with_technique,
       round(100.0 * count(DISTINCT m.vuln_key) / count(DISTINCT f.vuln_key), 2) AS pct_with_technique
FROM dw.fact_vulnerability f
LEFT JOIN mapped m ON m.vuln_key = f.vuln_key
WHERE f.product_key <> 0;
