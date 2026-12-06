-- Databricks notebook source
-- MAGIC %md
-- MAGIC # 03 · Camada Gold: indicadores de risco, Threat Hunting e observabilidade (2026)
-- MAGIC
-- MAGIC Este notebook lê `cyber_risk.silver.cves`, aplica o filtro explícito de escopo analítico (`vuln_status NOT IN ('Rejected', 'Disputed')`) e recria as tabelas Gold:
-- MAGIC
-- MAGIC 1. `cyber_risk.gold.cves_por_mes`: série mensal por severidade, CISA KEV, dias médios até revisão e `status_maturidade_dado` (mês parcial vs janela de fila CVSS NIST vs consolidado).
-- MAGIC 2. `cyber_risk.gold.cves_por_cwe`: ranking de fraquezas técnicas (`CWE`), ponto cego (`HIGH`/`MEDIUM` em CISA KEV) e risco remoto sem login.
-- MAGIC 3. `cyber_risk.gold.cves_por_vetor_ataque`: matriz de exposição operacional (`attack_vector` x `privileges_required` x `user_interaction`).
-- MAGIC 4. `cyber_risk.gold.cves_por_vendor`: superfície de ataque por fornecedor (`vendor_principal` extraído do CPE 2.3).
-- MAGIC 5. `cyber_risk.gold.cves_cisa_kev_acao`: tabela acionável de Threat Hunting listando todas as falhas com exploração ativa confirmada (CISA KEV).
-- MAGIC 6. `cyber_risk.gold.pipeline_observabilidade`: funil de reconciliação Bronze -> Silver -> Gold e indicadores de qualidade e frescor.

-- COMMAND ----------

SET TIME ZONE 'UTC';

-- COMMAND ----------

CREATE SCHEMA IF NOT EXISTS cyber_risk.gold;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 1 · Evolução mensal e governança de latência (`cves_por_mes`)

-- COMMAND ----------

CREATE OR REPLACE TABLE cyber_risk.gold.cves_por_mes
USING DELTA
COMMENT 'Evolução mensal UTC das CVEs de 2026 por severidade, com status de maturidade (mês parcial / janela de fila CVSS NIST / consolidado), CISA KEV e tempo até revisão.'
AS
SELECT
    CAST(DATE_TRUNC('MONTH', publicado_em) AS DATE) AS mes,
    severidade_fatia,
    CAST(DATE_TRUNC('MONTH', publicado_em) AS DATE) = CAST(DATE_TRUNC('MONTH', CURRENT_DATE()) AS DATE) AS mes_parcial,
    CASE
        WHEN CAST(DATE_TRUNC('MONTH', publicado_em) AS DATE) >= CAST(DATE_TRUNC('MONTH', CURRENT_DATE()) AS DATE)
            THEN 'Parcial (Mês Corrente)'
        WHEN DATEDIFF(CURRENT_DATE(), CAST(DATE_TRUNC('MONTH', publicado_em) AS DATE)) <= 105
            THEN 'Janela de Fila CVSS (NIST)'
        ELSE 'Consolidado'
    END AS status_maturidade_dado,
    COUNT(*) AS total_cves,
    COUNT_IF(eh_explorada_cisa_kev) AS cves_cisa_kev,
    ROUND(AVG(cvss_score), 2) AS score_medio,
    MAX(cvss_score) AS score_maximo,
    ROUND(AVG(dias_ate_revisao), 1) AS dias_medios_ate_revisao,
    ROUND(100.0 * COUNT_IF(dq_apenas_cvss_secundario) / COUNT(*), 2) AS pct_apenas_cvss_secundario
FROM cyber_risk.silver.cves
WHERE vuln_status NOT IN ('Rejected', 'Disputed')
GROUP BY
    CAST(DATE_TRUNC('MONTH', publicado_em) AS DATE),
    severidade_fatia;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 2 · Ranking de fraquezas técnicas e ponto cego (`cves_por_cwe`)

-- COMMAND ----------

CREATE OR REPLACE TABLE cyber_risk.gold.cves_por_cwe
USING DELTA
COMMENT 'Agregação por fraqueza técnica (CWE), com total por severidade, CISA KEV, ponto cego (KEV fora de CRITICAL) e percentual explorável pela rede sem autenticação.'
AS
SELECT
    cwe_principal,
    COUNT(*) AS total_cves,
    COUNT_IF(severidade_fatia = 'CRITICAL') AS cves_critical,
    COUNT_IF(severidade_fatia = 'HIGH') AS cves_high,
    COUNT_IF(severidade_fatia = 'MEDIUM') AS cves_medium,
    COUNT_IF(eh_explorada_cisa_kev) AS cves_cisa_kev,
    COUNT_IF(eh_explorada_cisa_kev AND severidade_fatia <> 'CRITICAL') AS kev_ponto_cego_high_med,
    COUNT_IF(attack_vector = 'NETWORK' AND privileges_required = 'NONE') AS cves_rede_sem_auth,
    ROUND(100.0 * COUNT_IF(attack_vector = 'NETWORK' AND privileges_required = 'NONE') / COUNT(*), 2) AS pct_rede_sem_auth,
    ROUND(AVG(cvss_score), 2) AS score_medio
FROM cyber_risk.silver.cves
WHERE vuln_status NOT IN ('Rejected', 'Disputed')
GROUP BY cwe_principal;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 3 · Matriz de exposição operacional (`cves_por_vetor_ataque`)

-- COMMAND ----------

CREATE OR REPLACE TABLE cyber_risk.gold.cves_por_vetor_ataque
USING DELTA
COMMENT 'Perfil de exposição operacional por vetor de ataque, privilégios exigidos e interação do usuário, com participação percentual sobre o total válido.'
AS
WITH base AS (
    SELECT
        COALESCE(attack_vector, 'NAO_INFORMADO') AS attack_vector,
        COALESCE(privileges_required, 'NAO_INFORMADO') AS privileges_required,
        COALESCE(user_interaction, 'NAO_INFORMADO') AS user_interaction,
        CASE
            WHEN attack_vector = 'NETWORK' AND privileges_required = 'NONE' AND user_interaction = 'NONE'
                THEN 'Exposição máxima: remoto sem login e sem interação'
            WHEN attack_vector = 'NETWORK' AND privileges_required = 'NONE'
                THEN 'Exposição alta: remoto sem login (exige interação)'
            WHEN attack_vector = 'NETWORK'
                THEN 'Exposição moderada: remoto com autenticação'
            ELSE 'Exposição restrita: local, adjacente ou físico'
        END AS perfil_exposicao,
        severidade_fatia,
        eh_explorada_cisa_kev,
        cvss_score
    FROM cyber_risk.silver.cves
    WHERE vuln_status NOT IN ('Rejected', 'Disputed')
),

agregado AS (
    SELECT
        attack_vector,
        privileges_required,
        user_interaction,
        perfil_exposicao,
        COUNT(*) AS total_cves,
        COUNT_IF(severidade_fatia = 'CRITICAL') AS cves_critical,
        COUNT_IF(severidade_fatia = 'HIGH') AS cves_high,
        COUNT_IF(severidade_fatia = 'MEDIUM') AS cves_medium,
        COUNT_IF(eh_explorada_cisa_kev) AS cves_cisa_kev,
        ROUND(AVG(cvss_score), 2) AS score_medio
    FROM base
    GROUP BY attack_vector, privileges_required, user_interaction, perfil_exposicao
)

SELECT
    attack_vector,
    privileges_required,
    user_interaction,
    perfil_exposicao,
    total_cves,
    cves_critical,
    cves_high,
    cves_medium,
    cves_cisa_kev,
    CAST(ROUND(100.0 * total_cves / SUM(total_cves) OVER (), 2) AS DECIMAL(5, 2)) AS pct_do_total,
    score_medio
FROM agregado;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 4 · Superfície de ataque por fornecedor CPE (`cves_por_vendor`)

-- COMMAND ----------

CREATE OR REPLACE TABLE cyber_risk.gold.cves_por_vendor
USING DELTA
COMMENT 'Agregação por fornecedor (vendor_principal extraído do CPE 2.3), com volume total, CRITICAL, CISA KEV e exposição remota sem autenticação.'
AS
SELECT
    vendor_principal,
    COUNT(*) AS total_cves,
    COUNT_IF(severidade_fatia = 'CRITICAL') AS cves_critical,
    COUNT_IF(severidade_fatia = 'HIGH') AS cves_high,
    COUNT_IF(severidade_fatia = 'MEDIUM') AS cves_medium,
    COUNT_IF(eh_explorada_cisa_kev) AS cves_cisa_kev,
    COUNT_IF(attack_vector = 'NETWORK' AND privileges_required = 'NONE' AND user_interaction = 'NONE') AS cves_exposicao_maxima,
    ROUND(100.0 * COUNT_IF(attack_vector = 'NETWORK' AND privileges_required = 'NONE') / COUNT(*), 2) AS pct_rede_sem_auth,
    ROUND(AVG(cvss_score), 2) AS score_medio
FROM cyber_risk.silver.cves
WHERE vuln_status NOT IN ('Rejected', 'Disputed')
GROUP BY vendor_principal;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 5 · Tabela acionável de Threat Hunting (`cves_cisa_kev_acao`)

-- COMMAND ----------

CREATE OR REPLACE TABLE cyber_risk.gold.cves_cisa_kev_acao
USING DELTA
COMMENT 'Lista acionável das vulnerabilidades com exploração ativa confirmada (CISA KEV), destacando o ponto cego de severidades HIGH e MEDIUM.'
AS
SELECT
    cve_id,
    severidade_fatia,
    severidade_fatia <> 'CRITICAL' AS eh_ponto_cego_high_med,
    cvss_score,
    cisa_exploit_add,
    CAST(publicado_em AS DATE) AS publicado_em_data,
    vendor_principal,
    produto_principal,
    cwe_principal,
    attack_vector,
    privileges_required,
    user_interaction,
    vuln_status,
    dias_ate_revisao
FROM cyber_risk.silver.cves
WHERE vuln_status NOT IN ('Rejected', 'Disputed')
  AND eh_explorada_cisa_kev = true;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 6 · Observabilidade e funil de reconciliação (`pipeline_observabilidade`)

-- COMMAND ----------

CREATE OR REPLACE TABLE cyber_risk.gold.pipeline_observabilidade
USING DELTA
COMMENT 'Funil de reconciliação entre Bronze, Silver e Gold, métricas de Data Quality e frescor da última execução.'
AS
WITH bronze_union AS (
    SELECT t.v.cve.id AS cve_id, b._ingested_at FROM cyber_risk.bronze.cves_critical_raw AS b LATERAL VIEW EXPLODE(b.vulnerabilities) t AS v
    UNION ALL
    SELECT t.v.cve.id AS cve_id, b._ingested_at FROM cyber_risk.bronze.cves_high_raw AS b LATERAL VIEW EXPLODE(b.vulnerabilities) t AS v
    UNION ALL
    SELECT t.v.cve.id AS cve_id, b._ingested_at FROM cyber_risk.bronze.cves_medium_raw AS b LATERAL VIEW EXPLODE(b.vulnerabilities) t AS v
),

camadas AS (
    SELECT 1 AS ordem, '1. Bronze (Raw NVD)' AS camada, COUNT(*) AS total_registros, COUNT(DISTINCT cve_id) AS cves_unicas, MAX(_ingested_at) AS ultima_atualizacao
    FROM bronze_union
    UNION ALL
    SELECT 2 AS ordem, '2. Silver (Contrato + DQ)' AS camada, COUNT(*) AS total_registros, COUNT(DISTINCT cve_id) AS cves_unicas, MAX(_atualizado_na_silver) AS ultima_atualizacao
    FROM cyber_risk.silver.cves
    UNION ALL
    SELECT 3 AS ordem, '3. Gold (Marts de Risco)' AS camada, SUM(total_cves) AS total_registros, SUM(total_cves) AS cves_unicas, CURRENT_TIMESTAMP() AS ultima_atualizacao
    FROM cyber_risk.gold.cves_por_mes
),

dq_silver AS (
    SELECT
        COUNT(*) AS total_silver,
        ROUND(100.0 * COUNT_IF(NOT dq_cwe_generico) / COUNT(*), 2) AS pct_cwe_especifico,
        ROUND(100.0 * COUNT_IF(NOT dq_sem_cvss_v31) / COUNT(*), 2) AS pct_cvss_avaliado,
        ROUND(100.0 * COUNT_IF(vendor_principal <> 'nao_informado') / COUNT(*), 2) AS pct_vendor_mapeado,
        COUNT_IF(dq_anomalia_score_ou_data) AS dq_score_ou_data,
        COUNT_IF(dq_sem_cvss_v31) AS dq_sem_cvss,
        COUNT_IF(dq_apenas_cvss_secundario) AS dq_cvss_secundario,
        COUNT_IF(dq_cwe_generico) AS dq_cwe_generico,
        COUNT_IF(dq_divulgacao_tardia) AS dq_divulgacao_tardia,
        ROUND(AVG(dias_ate_revisao), 1) AS sla_medio_revisao_dias
    FROM cyber_risk.silver.cves
)

SELECT
    c.ordem,
    c.camada,
    c.total_registros,
    c.cves_unicas,
    (c.total_registros - c.cves_unicas) AS duplicados_retidos,
    ROUND(100.0 * c.cves_unicas / FIRST_VALUE(c.cves_unicas) OVER (ORDER BY c.ordem), 2) AS taxa_retencao_pct,
    q.pct_cwe_especifico,
    q.pct_cvss_avaliado,
    q.pct_vendor_mapeado,
    q.dq_score_ou_data,
    q.dq_sem_cvss,
    q.dq_cvss_secundario,
    q.dq_cwe_generico,
    q.dq_divulgacao_tardia,
    q.sla_medio_revisao_dias,
    c.ultima_atualizacao
FROM camadas c
CROSS JOIN dq_silver q
ORDER BY c.ordem;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 7 · Conferência conjunta das quatro Gold contra a Silver (falha o Job se divergir)

-- COMMAND ----------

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
    ASSERT_TRUE(
        s.total > 0
        AND s.total = m.total
        AND s.total = c.total
        AND s.total = v.total
        AND s.total = vd.total
        AND ABS(v.soma_pct - 100.00) <= 0.005 * v.grupos,
        CONCAT(
            'Reconciliação Gold x Silver falhou: silver=', CAST(s.total AS STRING),
            ', mes=', CAST(m.total AS STRING),
            ', cwe=', CAST(c.total AS STRING),
            ', vetor=', CAST(v.total AS STRING),
            ', vendor=', CAST(vd.total AS STRING),
            ', soma_pct=', CAST(v.soma_pct AS STRING)
        )
    ) AS validacao_ok,
    'OK' AS status
FROM silver s
CROSS JOIN gold_mes m
CROSS JOIN gold_cwe c
CROSS JOIN gold_vetor v
CROSS JOIN gold_vendor vd;
