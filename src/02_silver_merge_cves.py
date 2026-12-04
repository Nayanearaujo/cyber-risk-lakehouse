# Databricks notebook source
# MAGIC %md
# MAGIC # 02 · Camada Silver: contrato, Data Quality e MERGE incremental
# MAGIC
# MAGIC Este notebook lê uma fatia da camada Bronze (`CRITICAL`, `HIGH` ou `MEDIUM`), transforma cada CVE em uma linha padronizada, aplica 5 regras de Data Quality desenhadas a partir do dado real de 2026 e grava em `cyber_risk.silver.cves` usando `MERGE` idempotente.
# MAGIC
# MAGIC Resumo do contrato da Silver:
# MAGIC - **Grão:** 1 linha por vulnerabilidade (`cve_id`), sempre na revisão mais recente (`atualizado_em` em UTC).
# MAGIC - **Chave:** `cve_id` (identificador global oficial da CVE).
# MAGIC - **Versão:** `atualizado_em` (campo `lastModified` da NVD em UTC). O `MERGE` só atualiza quando chega uma revisão estritamente mais nova.
# MAGIC - **Escopo:** todas as CVEs da Bronze ficam na Silver com `vuln_status` preservado (incluindo `Deferred`, `Awaiting Analysis` e `Received`), sem descartes silenciosos. Filtros analíticos ficam para a Gold.
# MAGIC - **Change Data Feed:** habilitado (`delta.enableChangeDataFeed = true`) para auditar revisões futuras de nota CVSS e status.

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1 · Garantir o contrato explícito da tabela Silver
# MAGIC
# MAGIC O `CREATE TABLE` declara explicitamente os nomes, tipos e comentários de todas as colunas. Quem consome a tabela pelo Unity Catalog sabe exatamente o significado de cada campo sem precisar abrir o notebook.

# COMMAND ----------

# MAGIC %sql
# MAGIC CREATE CATALOG IF NOT EXISTS cyber_risk;
# MAGIC CREATE SCHEMA IF NOT EXISTS cyber_risk.silver;
# MAGIC
# MAGIC CREATE TABLE IF NOT EXISTS cyber_risk.silver.cves (
# MAGIC   cve_id                    STRING    NOT NULL COMMENT 'Identificador único oficial da vulnerabilidade (ex: CVE-2026-12345).',
# MAGIC   severidade_fatia          STRING    NOT NULL COMMENT 'Fatia de origem na extração da Bronze: CRITICAL, HIGH ou MEDIUM.',
# MAGIC   ano_cve_id                INT       COMMENT 'Ano presente no código do cve_id (pode ser anterior ao ano de publicação em divulgações tardias).',
# MAGIC   publicado_em              TIMESTAMP COMMENT 'Data e hora de publicação da CVE na NVD, em UTC.',
# MAGIC   atualizado_em             TIMESTAMP COMMENT 'Data e hora da última revisão (lastModified) na NVD, em UTC. Critério de versão do MERGE.',
# MAGIC   dias_ate_revisao          DOUBLE    COMMENT 'Diferença em dias entre publicado_em e atualizado_em.',
# MAGIC   vuln_status               STRING    COMMENT 'Status oficial do ciclo de análise na NVD (Analyzed, Modified, Deferred, Awaiting Analysis, etc.).',
# MAGIC   source_identifier         STRING    COMMENT 'CNA ou organização responsável pela publicação inicial da CVE.',
# MAGIC   cvss_score                DOUBLE    COMMENT 'Nota base CVSS v3.1 (0,0 a 10,0), priorizando avaliação Primary da NIST sobre Secondary.',
# MAGIC   cvss_severidade           STRING    COMMENT 'Classificação textual CVSS v3.1 (CRITICAL, HIGH, MEDIUM, LOW).',
# MAGIC   cvss_origem_tipo          STRING    COMMENT 'Tipo da fonte da nota CVSS escolhida: Primary (NIST) ou Secondary (CNA/fornecedor).',
# MAGIC   attack_vector             STRING    COMMENT 'Vetor de ataque CVSS v3.1: NETWORK, ADJACENT_NETWORK, LOCAL ou PHYSICAL.',
# MAGIC   attack_complexity         STRING    COMMENT 'Complexidade de exploração: LOW ou HIGH.',
# MAGIC   privileges_required       STRING    COMMENT 'Privilégios exigidos para explorar a falha: NONE, LOW ou HIGH.',
# MAGIC   user_interaction          STRING    COMMENT 'Exige interação do usuário: NONE ou REQUIRED.',
# MAGIC   scope                     STRING    COMMENT 'Escopo do impacto: UNCHANGED ou CHANGED.',
# MAGIC   exploitability_score      DOUBLE    COMMENT 'Subscore de explorabilidade CVSS v3.1.',
# MAGIC   impact_score              DOUBLE    COMMENT 'Subscore de impacto técnico CVSS v3.1.',
# MAGIC   cwe_principal             STRING    COMMENT 'Código CWE principal (ex: CWE-79). Nulos e rótulos genéricos (NVD-CWE-Other/noinfo) viram Sem CWE específico.',
# MAGIC   eh_explorada_cisa_kev     BOOLEAN   COMMENT 'Indica se a CVE consta no catálogo CISA KEV (vulnerabilidade com exploração ativa conhecida).',
# MAGIC   cisa_exploit_add          DATE      COMMENT 'Data de inclusão no catálogo CISA KEV, quando aplicável.',
# MAGIC   qtd_referencias           INT       COMMENT 'Quantidade de links de referência técnicos associados à CVE.',
# MAGIC   qtd_cpes_afetados         INT       COMMENT 'Quantidade de padrões CPE (produtos/versões) listados nas configurações afetadas.',
# MAGIC   descricao_en              STRING    COMMENT 'Descrição técnica em inglês publicada na NVD.',
# MAGIC   dq_anomalia_score_ou_data BOOLEAN   COMMENT 'Flag de Data Quality: true se cvss_score fora de [0, 10] ou atualizado_em < publicado_em.',
# MAGIC   dq_apenas_cvss_secundario BOOLEAN   COMMENT 'Flag de Data Quality: true se a CVE ainda não possui métrica CVSS Primary da NIST.',
# MAGIC   dq_cwe_generico           BOOLEAN   COMMENT 'Flag de Data Quality: true se a CVE veio sem CWE ou com rótulo genérico da NVD.',
# MAGIC   dq_divulgacao_tardia      BOOLEAN   COMMENT 'Flag informativa: true se o ano do cve_id é anterior ao ano de publicação (embargo válido).',
# MAGIC   _arquivo_origem           STRING    COMMENT 'Caminho do arquivo mensal na Landing que originou a revisão atual.',
# MAGIC   _atualizado_na_silver     TIMESTAMP COMMENT 'Instante UTC em que o MERGE gravou esta versão na Silver.',
# MAGIC   CONSTRAINT cves_pk PRIMARY KEY (cve_id)
# MAGIC )
# MAGIC COMMENT 'Vulnerabilidades (CVEs) da API NVD/NIST normalizadas, 1 linha por cve_id na revisão mais recente, com auditoria de Data Quality e Change Data Feed.'
# MAGIC TBLPROPERTIES (delta.enableChangeDataFeed = true);

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2 · Leitura dos parâmetros e explosão da Bronze
# MAGIC
# MAGIC Na Bronze, cada arquivo mensal ocupa uma linha com o array `vulnerabilities`. O `explode` transforma cada vulnerabilidade em uma linha, mantendo `_source_file` para rastreabilidade.

# COMMAND ----------

from pyspark.sql import functions as F
from pyspark.sql.window import Window

TABELAS_BRONZE = {
    "CRITICAL": "cyber_risk.bronze.cves_critical_raw",
    "HIGH": "cyber_risk.bronze.cves_high_raw",
    "MEDIUM": "cyber_risk.bronze.cves_medium_raw",
}

dbutils.widgets.dropdown("severidade", "CRITICAL", list(TABELAS_BRONZE))
dbutils.widgets.dropdown("simular_revisao", "nao", ["nao", "sim"])

SEVERIDADE = dbutils.widgets.get("severidade").strip().upper()
SIMULAR = dbutils.widgets.get("simular_revisao").strip().lower() == "sim" and SEVERIDADE == "CRITICAL"

if SEVERIDADE not in TABELAS_BRONZE:
    raise ValueError(f"Severidade inválida: {SEVERIDADE}. Use uma de {list(TABELAS_BRONZE)}.")

BRONZE = TABELAS_BRONZE[SEVERIDADE]
SILVER = "cyber_risk.silver.cves"
COLUNAS = spark.table(SILVER).columns

print(f"severidade={SEVERIDADE} | {BRONZE} -> {SILVER} | simular_revisao={SIMULAR}")

bronze = spark.table(BRONZE)
explodido = bronze.select(F.explode("vulnerabilities").alias("v"), F.col("_source_file"))

print(f"Bronze ({SEVERIDADE}): {bronze.count()} arquivos | {explodido.count()} CVEs explodidas")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3 · Normalização de campos e seleção determinística do CVSS
# MAGIC
# MAGIC Ao inspecionar os dados reais de 2026 na Bronze, quase metade das CVEs (49%) trouxe mais de uma métrica em `cvssMetricV31`: uma `Primary` (NIST) e uma ou mais `Secondary` (fornecedor/CNA).
# MAGIC Por isso, a Silver escolhe primeiro a métrica `Primary` e só recorre à `Secondary` quando a avaliação primária ainda não existe, registrando essa origem na coluna `cvss_origem_tipo`.
# MAGIC
# MAGIC Da mesma forma, rótulos genéricos de fraqueza (`NVD-CWE-Other`, `NVD-CWE-noinfo` ou nulo) são padronizados para `'Sem CWE específico'` com a flag `dq_cwe_generico = true`.

# COMMAND ----------

m31 = F.col("v.cve.metrics.cvssMetricV31")
primary_m31 = F.expr("element_at(filter(v.cve.metrics.cvssMetricV31, x -> x.type = 'Primary'), 1)")
chosen_m31 = F.coalesce(primary_m31, F.element_at(m31, 1))

cwe_raw = F.expr(
    "element_at(flatten(transform(v.cve.weaknesses, w -> transform(w.description, d -> d.value))), 1)"
)
desc_en = F.expr(
    "coalesce(element_at(filter(v.cve.descriptions, d -> d.lang = 'en'), 1).value, element_at(v.cve.descriptions, 1).value)"
)
cpes_count = F.expr(
    "coalesce(aggregate(v.cve.configurations, 0, (acc, cfg) -> acc + coalesce(aggregate(cfg.nodes, 0, (nacc, nd) -> nacc + CASE WHEN nd.cpeMatch IS NULL THEN 0 ELSE size(nd.cpeMatch) END), 0)), 0)"
)

publicado_ts = F.to_timestamp(F.col("v.cve.published"))
atualizado_ts = F.to_timestamp(F.col("v.cve.lastModified"))
ano_cve = F.regexp_extract(F.col("v.cve.id"), r"^CVE-([0-9]{4})-", 1).cast("int")
cvss_score = chosen_m31.getField("cvssData").getField("baseScore").cast("double")
cvss_tipo = chosen_m31.getField("type")

cwe_is_generic = cwe_raw.isNull() | (F.trim(cwe_raw) == "") | cwe_raw.isin("NVD-CWE-Other", "NVD-CWE-noinfo")

normalizado = (
    explodido.select(
        F.col("v.cve.id").alias("cve_id"),
        F.lit(SEVERIDADE).alias("severidade_fatia"),
        ano_cve.alias("ano_cve_id"),
        publicado_ts.alias("publicado_em"),
        atualizado_ts.alias("atualizado_em"),
        F.round((F.unix_timestamp(atualizado_ts) - F.unix_timestamp(publicado_ts)) / 86400.0, 2).alias("dias_ate_revisao"),
        F.col("v.cve.vulnStatus").alias("vuln_status"),
        F.col("v.cve.sourceIdentifier").alias("source_identifier"),
        cvss_score.alias("cvss_score"),
        chosen_m31.getField("cvssData").getField("baseSeverity").alias("cvss_severidade"),
        cvss_tipo.alias("cvss_origem_tipo"),
        chosen_m31.getField("cvssData").getField("attackVector").alias("attack_vector"),
        chosen_m31.getField("cvssData").getField("attackComplexity").alias("attack_complexity"),
        chosen_m31.getField("cvssData").getField("privilegesRequired").alias("privileges_required"),
        chosen_m31.getField("cvssData").getField("userInteraction").alias("user_interaction"),
        chosen_m31.getField("cvssData").getField("scope").alias("scope"),
        chosen_m31.getField("exploitabilityScore").cast("double").alias("exploitability_score"),
        chosen_m31.getField("impactScore").cast("double").alias("impact_score"),
        F.when(cwe_is_generic, F.lit("Sem CWE específico")).otherwise(cwe_raw).alias("cwe_principal"),
        F.col("v.cve.cisaExploitAdd").isNotNull().alias("eh_explorada_cisa_kev"),
        F.to_date(F.col("v.cve.cisaExploitAdd")).alias("cisa_exploit_add"),
        F.when(F.col("v.cve.references").isNull(), F.lit(0)).otherwise(F.size(F.col("v.cve.references"))).cast("int").alias("qtd_referencias"),
        cpes_count.cast("int").alias("qtd_cpes_afetados"),
        desc_en.alias("descricao_en"),
        (
            cvss_score.isNull()
            | (cvss_score < 0.0)
            | (cvss_score > 10.0)
            | (atualizado_ts < publicado_ts)
        ).alias("dq_anomalia_score_ou_data"),
        (cvss_tipo != F.lit("Primary")).alias("dq_apenas_cvss_secundario"),
        cwe_is_generic.alias("dq_cwe_generico"),
        (ano_cve < F.year(publicado_ts)).alias("dq_divulgacao_tardia"),
        F.col("_source_file").alias("_arquivo_origem"),
        F.current_timestamp().alias("_atualizado_na_silver"),
    )
    .select(*COLUNAS)
)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4 · Deduplicação antes do MERGE e decisão de escopo
# MAGIC
# MAGIC Antes do `MERGE`, garantimos no máximo uma linha por `cve_id` na origem, escolhendo a revisão com `atualizado_em` mais recente (e `_arquivo_origem` como desempate determinístico).
# MAGIC Também exibimos a distribuição de `vuln_status` desta fatia para deixar a decisão de escopo documentada com números reais.

# COMMAND ----------

janela_mais_nova = Window.partitionBy("cve_id").orderBy(
    F.col("atualizado_em").desc(),
    F.col("_arquivo_origem").desc(),
)

origem = (
    normalizado
    .withColumn("_ordem", F.row_number().over(janela_mais_nova))
    .where(F.col("_ordem") == 1)
    .drop("_ordem")
)

total_antes = normalizado.count()
total_depois = origem.count()
print(f"Antes da deduplicação: {total_antes} | Depois (1 por cve_id): {total_depois}")

display(origem.groupBy("vuln_status").count().orderBy(F.desc("count")))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 5 · Data Quality nascido do dado real (5 regras)
# MAGIC
# MAGIC Cada regra abaixo mede quantas linhas a violam e declara explicitamente o que o pipeline faz:
# MAGIC
# MAGIC 1. **Chave e datas obrigatórias válidas (`dq_chave_e_datas_validas`):** `cve_id`, `publicado_em` e `atualizado_em` não podem ser nulos e `publicado_em` não pode estar no futuro. **Ação:** falha o Job imediatamente se houver qualquer violação.
# MAGIC 2. **Score CVSS e ordem temporal (`dq_anomalia_score_ou_data`):** `cvss_score` deve ficar entre 0,0 e 10,0 e `atualizado_em >= publicado_em`. **Ação:** mantém na Silver com a flag `dq_anomalia_score_ou_data = true` para auditoria.
# MAGIC 3. **Cobertura de avaliação primária da NIST (`dq_apenas_cvss_secundario`):** identifica CVEs cuja nota CVSS ainda vem apenas de fonte `Secondary` (CNA/fornecedor). **Ação:** mantém na Silver com flag explícita e `cvss_origem_tipo = 'Secondary'`.
# MAGIC 4. **CWE genérico ou ausente (`dq_cwe_generico`):** identifica CVEs que chegaram sem CWE ou com `NVD-CWE-Other`/`NVD-CWE-noinfo`. **Ação:** normaliza para `'Sem CWE específico'`, marca `dq_cwe_generico = true` e mantém na Silver.
# MAGIC 5. **Divulgação tardia (`dq_divulgacao_tardia`):** identifica CVEs com ID de ano anterior publicadas em 2026 (embargo coordenado válido, não é erro). **Ação:** mantém na Silver com flag informativa.

# COMMAND ----------

dq_metrics = origem.agg(
    F.count("*").alias("total_linhas"),
    F.sum(
        F.when(
            F.col("cve_id").isNull()
            | F.col("publicado_em").isNull()
            | F.col("atualizado_em").isNull()
            | (F.col("publicado_em") > F.current_timestamp()),
            1,
        ).otherwise(0)
    ).alias("violacoes_regra_1_chave_datas"),
    F.sum(F.when(F.col("dq_anomalia_score_ou_data"), 1).otherwise(0)).alias("violacoes_regra_2_score_ordem"),
    F.sum(F.when(F.col("dq_apenas_cvss_secundario"), 1).otherwise(0)).alias("violacoes_regra_3_cvss_secundario"),
    F.sum(F.when(F.col("dq_cwe_generico"), 1).otherwise(0)).alias("violacoes_regra_4_cwe_generico"),
    F.sum(F.when(F.col("dq_divulgacao_tardia"), 1).otherwise(0)).alias("violacoes_regra_5_divulgacao_tardia"),
).collect()[0]

dq_report = spark.createDataFrame(
    [
        ("1. Chave e datas obrigatórias (sem nulo/futuro)", int(dq_metrics["violacoes_regra_1_chave_datas"]), "FALHA O JOB"),
        ("2. Score CVSS [0..10] e atualizado_em >= publicado_em", int(dq_metrics["violacoes_regra_2_score_ordem"]), "MARCA FLAG E MANTÉM"),
        ("3. Avaliação CVSS apenas Secondary (sem Primary NIST)", int(dq_metrics["violacoes_regra_3_cvss_secundario"]), "MARCA FLAG E MANTÉM"),
        ("4. CWE ausente ou genérico (NVD-CWE-Other/noinfo)", int(dq_metrics["violacoes_regra_4_cwe_generico"]), "NORMALIZA E MANTÉM"),
        ("5. ID de ano anterior publicado em 2026 (embargo válido)", int(dq_metrics["violacoes_regra_5_divulgacao_tardia"]), "FLAG INFORMATIVA E MANTÉM"),
    ],
    ["regra_data_quality", "linhas_violadas", "acao_no_pipeline"],
)

display(dq_report)

if int(dq_metrics["violacoes_regra_1_chave_datas"]) > 0:
    raise ValueError(
        f"Regra 1 de Data Quality falhou: {dq_metrics['violacoes_regra_1_chave_datas']} linhas com chave/data inválida."
    )

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6 · MERGE idempotente por `cve_id` com condição de versão
# MAGIC
# MAGIC Três comportamentos garantidos por uma única instrução:
# MAGIC - `cve_id` novo: **INSERT**.
# MAGIC - `cve_id` existente com `atualizado_em` mais recente: **UPDATE**.
# MAGIC - `cve_id` existente com a mesma revisão ou mais antiga: **ignorado** (0 linhas afetadas na reexecução).

# COMMAND ----------

def merge_cves(df):
    df.createOrReplaceTempView("origem_cves")
    return spark.sql(f"""
        MERGE INTO {SILVER} AS t
        USING origem_cves AS s
        ON t.cve_id = s.cve_id
        WHEN MATCHED AND s.atualizado_em > t.atualizado_em THEN UPDATE SET *
        WHEN NOT MATCHED THEN INSERT *
    """)

resultado_merge = merge_cves(origem)
display(resultado_merge)
res_row = resultado_merge.collect()[0].asDict()
print(f"MERGE ({SEVERIDADE}): {res_row}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 7 · Teste opcional de revisão com Change Data Feed (`simular_revisao = sim`)
# MAGIC
# MAGIC Quando ativado manualmente para `CRITICAL`, simula uma revisão mais recente em uma CVE, confere o antes e o depois em `table_changes` e restaura a tabela com `RESTORE TABLE` para a versão anterior.

# COMMAND ----------

if SIMULAR:
    versao_antes = spark.sql(f"DESCRIBE HISTORY {SILVER} LIMIT 1").first().version
    sample_id = spark.table(SILVER).where(f"severidade_fatia = '{SEVERIDADE}'").select("cve_id").first().cve_id
    print(f"Simulando revisão na {sample_id} (versão antes: {versao_antes})")

    revisao = (
        spark.table(SILVER)
        .where(F.col("cve_id") == sample_id)
        .withColumn("cvss_score", F.lit(10.0))
        .withColumn("atualizado_em", F.current_timestamp())
        .withColumn("_arquivo_origem", F.lit("simulacao_cdf"))
        .withColumn("_atualizado_na_silver", F.current_timestamp())
    )
    display(merge_cves(revisao))
    display(
        spark.sql(f"SELECT _change_type, _commit_version, cve_id, cvss_score, atualizado_em FROM table_changes('{SILVER}', {versao_antes + 1})")
    )
    spark.sql(f"RESTORE TABLE {SILVER} TO VERSION AS OF {versao_antes}")
    print(f"Tabela restaurada para a versão {versao_antes}.")
else:
    print("Simulação de revisão desligada (simular_revisao = nao).")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 8 · Conferência Silver contra Bronze
# MAGIC
# MAGIC Confere se todos os `cve_id` distintos da fatia na Bronze chegaram íntegros na Silver, sem chaves nulas e sem duplicidades.

# COMMAND ----------

display(
    spark.sql(f"""
        SELECT
            '{SEVERIDADE}' AS severidade_fatia,
            (SELECT COUNT(DISTINCT v.cve.id) FROM {BRONZE} LATERAL VIEW explode(vulnerabilities) t AS v) AS cves_distintas_bronze,
            COUNT(*) AS linhas_na_silver,
            COUNT(DISTINCT cve_id) AS cves_distintas_silver,
            COUNT_IF(cve_id IS NULL OR publicado_em IS NULL OR atualizado_em IS NULL) AS chaves_ou_datas_nulas
        FROM {SILVER}
        WHERE severidade_fatia = '{SEVERIDADE}'
    """)
)
