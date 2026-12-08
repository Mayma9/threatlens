-- powerbi/check_ml.sql
-- Expected values of the ML page of threatlens_decision.pbix (#62), computed in SQL from dw.ml_model_metric
-- (active version of each model). After a refresh, the Power BI cards must show the same numbers.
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
) AS checks
ORDER BY n;
