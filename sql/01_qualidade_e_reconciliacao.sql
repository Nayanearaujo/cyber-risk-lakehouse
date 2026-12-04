-- ============================================================================
-- Auditoria completa das camadas Bronze, Silver, Gold e ML (cyber_risk)
-- ============================================================================

-- 1. Reconciliação da Bronze contra totalResults da API NVD
SELECT
    severidade,
    COUNT(*) AS arquivos,
    SUM(totalResults) AS total_api,
    SUM(qtd_bronze) AS total_bronze,
    SUM(CASE WHEN totalResults = qtd_bronze THEN 1 ELSE 0 END) AS meses_ok,
    SUM(com_rescued) AS linhas_com_rescued
FROM (
    SELECT severidade, totalResults, size(vulnerabilities) AS qtd_bronze,
           CASE WHEN _rescued_data IS NOT NULL THEN 1 ELSE 0 END AS com_rescued
    FROM cyber_risk.bronze.cves_critical_raw
    UNION ALL
    SELECT severidade, totalResults, size(vulnerabilities) AS qtd_bronze,
           CASE WHEN _rescued_data IS NOT NULL THEN 1 ELSE 0 END AS com_rescued
    FROM cyber_risk.bronze.cves_high_raw
    UNION ALL
    SELECT severidade, totalResults, size(vulnerabilities) AS qtd_bronze,
           CASE WHEN _rescued_data IS NOT NULL THEN 1 ELSE 0 END AS com_rescued
    FROM cyber_risk.bronze.cves_medium_raw
)
GROUP BY severidade
ORDER BY severidade;

-- 2. Reconciliação Silver x Bronze + resumo de Data Quality
SELECT
    severidade_fatia,
    COUNT(*) AS linhas_silver,
    COUNT(DISTINCT cve_id) AS cves_distintas,
    COUNT_IF(eh_explorada_cisa_kev) AS cisa_kev,
    COUNT_IF(dq_anomalia_score_ou_data) AS violacoes_score_ou_data,
    COUNT_IF(dq_apenas_cvss_secundario) AS violacoes_cvss_secundario,
    COUNT_IF(dq_cwe_generico) AS violacoes_cwe_generico,
    COUNT_IF(dq_divulgacao_tardia) AS flag_divulgacao_tardia
FROM cyber_risk.silver.cves
GROUP BY severidade_fatia
ORDER BY severidade_fatia;

-- 3. Histórico Delta da Silver (comprovação de idempotência: 0 linhas inseridas/atualizadas no 2o MERGE)
SELECT
    version,
    timestamp,
    operation,
    operationMetrics['numTargetRowsInserted'] AS inseridas,
    operationMetrics['numTargetRowsUpdated'] AS atualizadas
FROM (DESCRIBE HISTORY cyber_risk.silver.cves)
ORDER BY version;

-- 4. Reconciliação conjunta das 3 tabelas Gold contra a Silver
WITH silver AS (
    SELECT COUNT(*) AS total
    FROM cyber_risk.silver.cves
    WHERE vuln_status NOT IN ('Rejected', 'Disputed')
),
gold_mes AS (
    SELECT SUM(total_cves) AS total FROM cyber_risk.gold.cves_por_mes
),
gold_cwe AS (
    SELECT SUM(total_cves) AS total FROM cyber_risk.gold.cves_por_cwe
),
gold_vetor AS (
    SELECT SUM(total_cves) AS total, SUM(pct_do_total) AS soma_pct, COUNT(*) AS grupos
    FROM cyber_risk.gold.cves_por_vetor_ataque
)
SELECT
    s.total AS silver_validas,
    m.total AS gold_por_mes,
    c.total AS gold_por_cwe,
    v.total AS gold_por_vetor,
    v.soma_pct AS soma_pct_vetor,
    CASE
        WHEN s.total > 0 AND s.total = m.total AND s.total = c.total AND s.total = v.total
         AND ABS(v.soma_pct - 100.00) <= 0.005 * v.grupos
        THEN 'OK' ELSE 'REVISAR'
    END AS status
FROM silver s
CROSS JOIN gold_mes m
CROSS JOIN gold_cwe c
CROSS JOIN gold_vetor v;
