-- ============================================================================
-- Auditoria ponta a ponta das camadas Bronze, Silver, Gold e ML (cyber_risk)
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
    SELECT severidade, totalResults, SIZE(vulnerabilities) AS qtd_bronze,
           CASE WHEN _rescued_data IS NOT NULL THEN 1 ELSE 0 END AS com_rescued
    FROM cyber_risk.bronze.cves_critical_raw
    UNION ALL
    SELECT severidade, totalResults, SIZE(vulnerabilities) AS qtd_bronze,
           CASE WHEN _rescued_data IS NOT NULL THEN 1 ELSE 0 END AS com_rescued
    FROM cyber_risk.bronze.cves_high_raw
    UNION ALL
    SELECT severidade, totalResults, SIZE(vulnerabilities) AS qtd_bronze,
           CASE WHEN _rescued_data IS NOT NULL THEN 1 ELSE 0 END AS com_rescued
    FROM cyber_risk.bronze.cves_medium_raw
) AS bronze_unida
GROUP BY severidade
ORDER BY severidade;

-- 2. Reconciliação Silver x Bronze + resumo de Data Quality
SELECT
    severidade_fatia,
    COUNT(*) AS linhas_silver,
    COUNT(DISTINCT cve_id) AS cves_distintas,
    COUNT_IF(eh_explorada_cisa_kev) AS cisa_kev,
    COUNT_IF(vendor_principal != 'nao_informado') AS com_vendor_cpe,
    COUNT_IF(dq_anomalia_score_ou_data) AS violacoes_score_ou_data,
    COUNT_IF(dq_sem_cvss_v31) AS violacoes_sem_cvss,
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

-- 4. Reconciliação conjunta das 4 tabelas Gold de grão completo contra a Silver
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
),

gold_vendor AS (
    SELECT SUM(total_cves) AS total FROM cyber_risk.gold.cves_por_vendor
)

SELECT
    s.total AS silver_validas,
    m.total AS gold_por_mes,
    c.total AS gold_por_cwe,
    v.total AS gold_por_vetor,
    vd.total AS gold_por_vendor,
    v.soma_pct AS soma_pct_vetor,
    CASE
        WHEN s.total > 0 AND s.total = m.total AND s.total = c.total
         AND s.total = v.total AND s.total = vd.total
         AND ABS(v.soma_pct - 100.00) <= 0.005 * v.grupos
        THEN 'OK' ELSE 'REVISAR'
    END AS status
FROM silver s
CROSS JOIN gold_mes m
CROSS JOIN gold_cwe c
CROSS JOIN gold_vetor v
CROSS JOIN gold_vendor vd;

-- 5. Funil de observabilidade e retenção entre camadas (Bronze -> Silver -> Gold)
SELECT
    ordem,
    camada,
    total_registros,
    cves_unicas,
    duplicados_retidos,
    taxa_retencao_pct,
    pct_cwe_especifico,
    pct_cvss_avaliado,
    pct_vendor_mapeado,
    sla_medio_revisao_dias,
    ultima_atualizacao
FROM cyber_risk.gold.pipeline_observabilidade
ORDER BY ordem;

-- 6. Curva de ganho acumulado (Cumulative Gains / Lift) do modelo MLflow no teste out-of-time
WITH ranked AS (
    SELECT
        cve_id,
        prob_critical,
        severidade_fatia,
        eh_explorada_cisa_kev,
        NTILE(10) OVER (ORDER BY prob_critical DESC, cve_id ASC) AS decil_risco,
        SUM(CASE WHEN severidade_fatia = 'CRITICAL' THEN 1 ELSE 0 END) OVER () AS total_critical,
        SUM(CASE WHEN eh_explorada_cisa_kev THEN 1 ELSE 0 END) OVER () AS total_kev
    FROM cyber_risk.gold.cves_priorizacao_risco
    WHERE conjunto_validacao = 'teste_out_dez'
),

por_decil AS (
    SELECT
        decil_risco,
        COUNT(*) AS qtd_cves,
        ROUND(MIN(prob_critical) * 100, 1) AS prob_min_pct,
        ROUND(MAX(prob_critical) * 100, 1) AS prob_max_pct,
        SUM(CASE WHEN severidade_fatia = 'CRITICAL' THEN 1 ELSE 0 END) AS crit_decil,
        SUM(CASE WHEN eh_explorada_cisa_kev THEN 1 ELSE 0 END) AS kev_decil,
        MAX(total_critical) AS total_critical,
        MAX(total_kev) AS total_kev
    FROM ranked
    GROUP BY decil_risco
)

SELECT
    decil_risco,
    decil_risco * 10 AS pct_backlog_inspecionado,
    qtd_cves,
    prob_min_pct,
    prob_max_pct,
    SUM(crit_decil) OVER (ORDER BY decil_risco) AS critical_acumuladas,
    ROUND(100.0 * SUM(crit_decil) OVER (ORDER BY decil_risco) / NULLIF(total_critical, 0), 1) AS recall_acum_critical_pct,
    ROUND(100.0 * SUM(kev_decil) OVER (ORDER BY decil_risco) / NULLIF(total_kev, 0), 1) AS recall_acum_kev_pct,
    ROUND((100.0 * SUM(crit_decil) OVER (ORDER BY decil_risco) / NULLIF(total_critical, 0)) / (decil_risco * 10.0), 2) AS lift_acumulado
FROM por_decil
ORDER BY decil_risco;
