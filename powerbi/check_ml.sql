-- powerbi/check_ml.sql
-- Expected values of the ML page of threatlens_decision.pbix (#62), computed in SQL from dw.ml_model_metric
-- (active version of each model: M1 = SEVERITY, M2 = EXPLOITATION). After a refresh, the Power BI cards and the
-- chart "M2 against EPSS" must show the same numbers. M2 needs an active version (train_m2 --activate, #21).
-- Run: docker compose exec -T db psql -U threatlens -d threatlens < powerbi/check_ml.sql
-- PowerShell: Get-Content powerbi\check_ml.sql | docker compose exec -T db psql -U threatlens -d threatlens

SELECT kpi, expected FROM (
SELECT 1 AS n, 'M1 active version' AS kpi, max(model || ' v' || version) AS expected
FROM dw.ml_model_metric WHERE task = 'SEVERITY' AND is_active
UNION ALL
SELECT 2, 'M1 macro-F1, strict split', round(max(value)::numeric, 3)::text
FROM dw.ml_model_metric WHERE task = 'SEVERITY' AND is_active AND metric = 'macro_f1'
UNION ALL
SELECT 3, 'M1 macro-F1, retrained each quarter', round(max(value)::numeric, 3)::text
FROM dw.ml_model_metric WHERE task = 'SEVERITY' AND is_active AND metric = 'retrained_each_quarter.macro_f1'
UNION ALL
SELECT 4, 'M1 macro-F1, CVEs not scored by the CNA (the ones M1 predicts)', round(max(value)::numeric, 3)::text
FROM dw.ml_model_metric WHERE task = 'SEVERITY' AND is_active AND metric = 'by_scorer.not scored by the CNA.macro_f1'
UNION ALL
SELECT 5, 'Indicative target (FR-23)', round(max(value)::numeric, 3)::text
FROM dw.ml_model_metric WHERE task = 'SEVERITY' AND is_active AND metric = 'target_macro_f1'
UNION ALL
SELECT 6, 'Target reached', CASE max(value) WHEN 1 THEN 'yes' WHEN 0 THEN 'no' END
FROM dw.ml_model_metric WHERE task = 'SEVERITY' AND is_active AND metric = 'meets_target'
UNION ALL
SELECT 7, 'M2 active version', max(model || ' v' || version)
FROM dw.ml_model_metric WHERE task = 'EXPLOITATION' AND is_active
UNION ALL
SELECT 8, 'M2 PR-AUC, same CVEs as EPSS', round(max(value)::numeric, 4)::text
FROM dw.ml_model_metric WHERE task = 'EXPLOITATION' AND is_active AND metric = 'compared_with_epss.m2.pr_auc'
UNION ALL
SELECT 9, 'EPSS PR-AUC (Sunday after publication), same CVEs', round(max(value)::numeric, 4)::text
FROM dw.ml_model_metric WHERE task = 'EXPLOITATION' AND is_active AND metric = 'compared_with_epss.epss.pr_auc'
UNION ALL
SELECT 10, 'M2 precision@50, same CVEs', round(max(value)::numeric, 2)::text
FROM dw.ml_model_metric WHERE task = 'EXPLOITATION' AND is_active AND metric = 'compared_with_epss.m2.precision_at_50'
UNION ALL
SELECT 11, 'EPSS precision@50, same CVEs', round(max(value)::numeric, 2)::text
FROM dw.ml_model_metric WHERE task = 'EXPLOITATION' AND is_active AND metric = 'compared_with_epss.epss.precision_at_50'
UNION ALL
SELECT 12, 'Test CVEs compared with EPSS', round(max(value))::text
FROM dw.ml_model_metric WHERE task = 'EXPLOITATION' AND is_active AND metric = 'compared_with_epss.cves'
UNION ALL
SELECT 13, 'EPSS better than M2 (PR-AUC)', CASE max(value) WHEN 1 THEN 'yes' WHEN 0 THEN 'no' END
FROM dw.ml_model_metric WHERE task = 'EXPLOITATION' AND is_active AND metric = 'epss_better'
) AS checks
ORDER BY n;

-- Chart "M2 against EPSS, same test CVEs": one bar per model and metric (columns Compared model and Compared metric)
SELECT split_part(metric, '.', 2) AS model, split_part(metric, '.', 3) AS metric, round(value::numeric, 4) AS value
FROM dw.ml_model_metric
WHERE task = 'EXPLOITATION' AND is_active
  AND split_part(metric, '.', 1) = 'compared_with_epss'
  AND split_part(metric, '.', 2) IN ('m2', 'epss', 'cna_cvss', 'random')
  AND split_part(metric, '.', 3) IN ('pr_auc', 'precision_at_50', 'precision_at_100', 'precision_at_500')
ORDER BY CASE split_part(metric, '.', 2) WHEN 'm2' THEN 1 WHEN 'epss' THEN 2 WHEN 'cna_cvss' THEN 3 ELSE 4 END,
         CASE split_part(metric, '.', 3) WHEN 'pr_auc' THEN 1 WHEN 'precision_at_50' THEN 2 WHEN 'precision_at_100' THEN 3 ELSE 4 END;
