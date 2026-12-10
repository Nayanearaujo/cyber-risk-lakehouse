# Databricks notebook source
# MAGIC %md
# MAGIC # 02 · Camada Silver: contrato, leitura incremental da Bronze, Data Quality e MERGE
# MAGIC
# MAGIC Orquestra a carga da fatia (`CRITICAL`, `HIGH` ou `MEDIUM`) chamando as funções modulares de `src/silver_transforms.py`:
# MAGIC - **Leitura incremental da Bronze:** filtra apenas arquivos com `_ingested_at > max(_atualizado_na_silver)` da fatia (pula `explode`/DQ/`MERGE` se nenhum arquivo novo chegou).
# MAGIC - **Contrato explícito + 6 regras de DQ + MERGE idempotente:** 1 linha por `cve_id`, `COMMENT` em todas as 39 colunas, `PRIMARY KEY` e Change Data Feed.

# COMMAND ----------

import sys
from pathlib import Path

from pyspark.sql import functions as F

for _candidate in (Path.cwd(), Path.cwd() / "src"):
    if (_candidate / "silver_transforms.py").exists() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from silver_transforms import (
    SILVER_TABLE_DEFAULT,
    TABELAS_BRONZE,
    deduplicate_latest_cves,
    ensure_silver_contract,
    evaluate_silver_dq,
    merge_silver_cves,
    normalize_bronze_cves,
    read_bronze_incremental,
    simulate_cdf_revision,
)

# COMMAND ----------

dbutils.widgets.dropdown("severidade", "CRITICAL", list(TABELAS_BRONZE))
dbutils.widgets.dropdown("simular_revisao", "nao", ["nao", "sim"])
dbutils.widgets.dropdown("backfill_contrato", "nao", ["nao", "sim"])

SEVERIDADE = dbutils.widgets.get("severidade").strip().upper()
SIMULAR = dbutils.widgets.get("simular_revisao").strip().lower() == "sim" and SEVERIDADE == "CRITICAL"
BACKFILL = dbutils.widgets.get("backfill_contrato").strip().lower() == "sim"

if SEVERIDADE not in TABELAS_BRONZE:
    raise ValueError(f"Severidade inválida: {SEVERIDADE}. Use uma de {list(TABELAS_BRONZE)}.")

BRONZE = TABELAS_BRONZE[SEVERIDADE]
SILVER = SILVER_TABLE_DEFAULT

colunas_contrato = ensure_silver_contract(spark, SILVER)
bronze_delta, watermark = read_bronze_incremental(spark, BRONZE, SILVER, SEVERIDADE, backfill=BACKFILL)
novos_arquivos = bronze_delta.count()

print(
    f"severidade={SEVERIDADE} | {BRONZE} -> {SILVER} | watermark={watermark} | "
    f"arquivos_novos={novos_arquivos} | backfill={BACKFILL}"
)

# COMMAND ----------

if novos_arquivos == 0:
    print(f"Silver ({SEVERIDADE}): 0 arquivos novos na Bronze desde {watermark}. MERGE ignorado sem reprocessamento.")
else:
    explodido = bronze_delta.select(F.explode("vulnerabilities").alias("v"), F.col("_source_file"))
    normalizado = normalize_bronze_cves(explodido, SEVERIDADE, colunas_contrato)
    origem = deduplicate_latest_cves(normalizado)

    print(f"Bronze delta ({SEVERIDADE}): {novos_arquivos} arquivos | {origem.count()} CVEs únicas prontas para MERGE")
    display(origem.groupBy("vuln_status").count().orderBy(F.desc("count")))

    dq_report = evaluate_silver_dq(origem, spark)
    display(dq_report)

    resultado_merge = merge_silver_cves(spark, origem, silver_table=SILVER, allow_backfill=BACKFILL)
    display(resultado_merge)
    print(f"MERGE ({SEVERIDADE}): {resultado_merge.collect()[0].asDict()}")

# COMMAND ----------

if SIMULAR:
    res_sim, cdf_sim = simulate_cdf_revision(spark, SILVER, SEVERIDADE)
    display(res_sim)
    display(cdf_sim)
else:
    print("Simulação de revisão desligada (simular_revisao = nao).")

# COMMAND ----------

# Conferência leve da fatia na Silver (só lê a Bronze inteira se houve carga ou backfill)
if novos_arquivos > 0:
    display(
        spark.sql(f"""
            SELECT
                '{SEVERIDADE}' AS severidade_fatia,
                (SELECT COUNT(DISTINCT v.cve.id) FROM {BRONZE} LATERAL VIEW explode(vulnerabilities) t AS v) AS cves_distintas_bronze,
                COUNT(*) AS linhas_na_silver,
                COUNT(DISTINCT cve_id) AS cves_distintas_silver,
                COUNT_IF(cve_id IS NULL OR publicado_em IS NULL OR atualizado_em IS NULL) AS chaves_ou_datas_nulas,
                COUNT_IF(vendor_principal != 'nao_informado') AS com_vendor_mapeado
            FROM {SILVER}
            WHERE severidade_fatia = '{SEVERIDADE}'
        """)
    )
else:
    display(
        spark.sql(f"""
            SELECT
                '{SEVERIDADE}' AS severidade_fatia,
                COUNT(*) AS linhas_na_silver,
                COUNT(DISTINCT cve_id) AS cves_distintas_silver,
                COUNT_IF(vendor_principal != 'nao_informado') AS com_vendor_mapeado,
                MAX(_atualizado_na_silver) AS ultima_carga_silver
            FROM {SILVER}
            WHERE severidade_fatia = '{SEVERIDADE}'
        """)
    )
