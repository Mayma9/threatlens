-- warehouse/sql/olap/04_attack_techniques.sql
-- FR-20 (4): most frequent ATT&CK techniques among exploited (KEV) CVEs.
-- Technique 0 (unknown) groups the CVEs with no CTID mapping: it is left out here.

SELECT t.technique_id, t.name, t.tactic, count(DISTINCT b.vuln_key) AS exploited_cves
FROM dw.bridge_cve_technique b
JOIN dw.dim_technique t USING (technique_key)
JOIN dw.fact_vulnerability f ON f.vuln_key = b.vuln_key AND f.is_kev
WHERE b.technique_key <> 0
GROUP BY t.technique_id, t.name, t.tactic
ORDER BY exploited_cves DESC, t.technique_id
LIMIT 10;
