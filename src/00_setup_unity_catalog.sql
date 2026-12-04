-- Databricks notebook source
-- MAGIC %md
-- MAGIC # 00 · Setup do Unity Catalog (`cyber_risk`)
-- MAGIC Cria o catálogo do projeto, os schemas da arquitetura medalhão (`bronze`, `silver`, `gold`) e os volumes gerenciados (`landing` e `checkpoints`).

-- COMMAND ----------

CREATE CATALOG IF NOT EXISTS cyber_risk
COMMENT 'Lakehouse de risco cibernético com vulnerabilidades (CVEs) da API NVD/NIST.';

-- COMMAND ----------

CREATE SCHEMA IF NOT EXISTS cyber_risk.bronze
COMMENT 'Camada Bronze: payloads JSON brutos da API NVD/NIST preservados por fatia de severidade e mês.';

CREATE SCHEMA IF NOT EXISTS cyber_risk.silver
COMMENT 'Camada Silver: CVEs normalizadas com contrato explícito, regras de data quality e MERGE com Change Data Feed.';

CREATE SCHEMA IF NOT EXISTS cyber_risk.gold
COMMENT 'Camada Gold: tabelas analíticas de risco cibernético, features de ML e priorização.';

-- COMMAND ----------

CREATE VOLUME IF NOT EXISTS cyber_risk.bronze.landing
COMMENT 'Arquivos JSON mensais extraídos da API NVD/NIST, organizados por severidade e ano.';

CREATE VOLUME IF NOT EXISTS cyber_risk.bronze.checkpoints
COMMENT 'Checkpoints e schemaLocation isolados do Auto Loader por tabela Bronze.';

-- COMMAND ----------

SHOW SCHEMAS IN cyber_risk;
