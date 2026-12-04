-- Databricks notebook source
-- MAGIC %md
-- MAGIC # 03 · Camada Gold: indicadores de risco cibernético (2026)
-- MAGIC
-- MAGIC Este notebook lê a camada Silver (`cyber_risk.silver.cves`), aplica o filtro explícito de escopo analítico (excluindo apenas CVEs `Rejected` ou `Disputed`, caso apareçam em revisões futuras) e recria as três tabelas Gold que respondem às perguntas de negócio do projeto:
-- MAGIC
-- MAGIC 1. `cyber_risk.gold.cves_por_mes`: evolução mensal por severidade, volume CISA KEV e tempo médio de revisão (com indicação explícita de `mes_parcial` para o mês corrente).
-- MAGIC 2. `cyber_risk.gold.cves_por_cwe`: ranking de fraquezas técnicas (`CWE`), concentração de falhas críticas e percentual explorável pela rede sem autenticação.
-- MAGIC 3. `cyber_risk.gold.cves_por_vetor_ataque`: matriz de exposição operacional (`attack_vector` x `privileges_required` x `user_interaction`).
-- MAGIC
-- MAGIC Ao final, uma consulta confere se a soma de todas as tabelas Gold bate exatamente com a Silver filtrada.

-- COMMAND ----------

SET TIME ZONE 'UTC';

-- COMMAND ----------

CREATE SCHEMA IF NOT EXISTS cyber_risk.gold;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 1 · Evolução mensal por severidade (`cves_por_mes`)
-- MAGIC
-- MAGIC A coluna `mes_parcial` marca o mês corrente em andamento (`true`) para evitar comparações injustas de volume bruto entre meses fechados e o mês atual.

-- COMMAND ----------

CREATE OR REPLACE TABLE cyber_risk.gold.cves_por_mes
USING DELTA
COMMENT 'Evolução mensal UTC das CVEs de 2026 por severidade, com flag de mês parcial, contagem CISA KEV, nota média CVSS e dias médios até revisão.'
AS
SELECT
    CAST(DATE_TRUNC('MONTH', publicado_em) AS DATE) AS mes,
    severidade_fatia,
    CAST(DATE_TRUNC('MONTH', publicado_em) AS DATE) = CAST(DATE_TRUNC('MONTH', CURRENT_DATE()) AS DATE) AS mes_parcial,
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

SELECT
    mes,
    MAX(mes_parcial) AS mes_parcial,
    SUM(total_cves) FILTER (WHERE severidade_fatia = 'CRITICAL') AS critical,
    SUM(total_cves) FILTER (WHERE severidade_fatia = 'HIGH') AS high,
    SUM(total_cves) FILTER (WHERE severidade_fatia = 'MEDIUM') AS medium,
    SUM(cves_cisa_kev) AS cisa_kev,
    SUM(total_cves) AS total_mes
FROM cyber_risk.gold.cves_por_mes
GROUP BY mes
ORDER BY mes;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 2 · Ranking de fraquezas técnicas (`cves_por_cwe`)
-- MAGIC
-- MAGIC Agrupa todas as CVEs válidas por `cwe_principal` para responder quais tipos de erro de programação (ex: XSS, SQL Injection, falta de autenticação) geram mais vulnerabilidades críticas, exploração ativa (CISA KEV) e risco remoto sem login.

-- COMMAND ----------

CREATE OR REPLACE TABLE cyber_risk.gold.cves_por_cwe
USING DELTA
COMMENT 'Agregação por fraqueza técnica (CWE), com total por severidade, CISA KEV e percentual explorável pela rede sem autenticação.'
AS
SELECT
    cwe_principal,
    COUNT(*) AS total_cves,
    COUNT_IF(severidade_fatia = 'CRITICAL') AS cves_critical,
    COUNT_IF(severidade_fatia = 'HIGH') AS cves_high,
    COUNT_IF(severidade_fatia = 'MEDIUM') AS cves_medium,
    COUNT_IF(eh_explorada_cisa_kev) AS cves_cisa_kev,
    COUNT_IF(attack_vector = 'NETWORK' AND privileges_required = 'NONE') AS cves_rede_sem_auth,
    ROUND(100.0 * COUNT_IF(attack_vector = 'NETWORK' AND privileges_required = 'NONE') / COUNT(*), 2) AS pct_rede_sem_auth,
    ROUND(AVG(cvss_score), 2) AS score_medio
FROM cyber_risk.silver.cves
WHERE vuln_status NOT IN ('Rejected', 'Disputed')
GROUP BY cwe_principal;

-- COMMAND ----------

SELECT
    cwe_principal,
    total_cves,
    cves_critical,
    cves_cisa_kev,
    pct_rede_sem_auth,
    score_medio
FROM cyber_risk.gold.cves_por_cwe
ORDER BY cves_critical DESC, total_cves DESC
LIMIT 15;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 3 · Matriz de exposição operacional (`cves_por_vetor_ataque`)
-- MAGIC
-- MAGIC Combina vetor de ataque, privilégio exigido e interação do usuário para medir a fatia de falhas de maior perigo imediato: exploráveis pela rede (`NETWORK`), sem autenticação (`NONE`) e sem precisar que a vítima clique em nada (`NONE`).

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

SELECT
    perfil_exposicao,
    attack_vector,
    privileges_required,
    user_interaction,
    total_cves,
    cves_critical,
    cves_cisa_kev,
    pct_do_total
FROM cyber_risk.gold.cves_por_vetor_ataque
ORDER BY total_cves DESC;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 4 · Conferência conjunta das três Gold contra a Silver
-- MAGIC
-- MAGIC As três tabelas Gold devem somar exatamente o mesmo total de CVEs válidas da Silver, e a soma dos percentuais em `cves_por_vetor_ataque` deve fechar em 100% dentro da tolerância de arredondamento.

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
)
SELECT
    s.total AS silver_validas,
    m.total AS gold_por_mes,
    c.total AS gold_por_cwe,
    v.total AS gold_por_vetor,
    v.soma_pct AS soma_pct_vetor,
    CASE
        WHEN s.total > 0
         AND s.total = m.total
         AND s.total = c.total
         AND s.total = v.total
         AND ABS(v.soma_pct - 100.00) <= 0.005 * v.grupos
        THEN 'OK'
        ELSE 'REVISAR'
    END AS status
FROM silver s
CROSS JOIN gold_mes m
CROSS JOIN gold_cwe c
CROSS JOIN gold_vetor v;
