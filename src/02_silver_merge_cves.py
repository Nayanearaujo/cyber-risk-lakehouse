# Databricks notebook source
# MAGIC %md
# MAGIC # 02 · Camada Silver: contrato, Data Quality, CPE e MERGE incremental
# MAGIC
# MAGIC Este notebook lê uma fatia da camada Bronze (`CRITICAL`, `HIGH` ou `MEDIUM`), normaliza cada CVE em uma linha padronizada, extrai `vendor_principal` e `produto_principal` da estrutura CPE 2.3, aplica 6 regras de Data Quality nascidas do dado real de 2026 e grava em `cyber_risk.silver.cves` usando `MERGE` idempotente.
# MAGIC
# MAGIC Resumo do contrato da Silver:
# MAGIC - **Grão:** 1 linha por vulnerabilidade (`cve_id`), sempre na revisão mais recente (`atualizado_em` em UTC).
# MAGIC - **Chave:** `cve_id` (identificador global oficial da CVE).
# MAGIC - **Versão:** `atualizado_em` (campo `lastModified` da NVD em UTC). O `MERGE` só atualiza quando chega uma revisão estritamente mais nova.
# MAGIC - **Escopo:** todas as CVEs da Bronze ficam na Silver com `vuln_status` preservado, sem descartes silenciosos. Filtros analíticos ficam para a Gold.
# MAGIC - **Change Data Feed:** habilitado (`delta.enableChangeDataFeed = true`) para auditar revisões futuras de nota CVSS e status.

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1 · Garantir o contrato explícito da tabela Silver
# MAGIC
# MAGIC O `CREATE TABLE` declara explicitamente nomes, tipos e comentários. Caso a tabela já exista de uma versão anterior sem as colunas novas (`cwes_todos`, `vendor_principal`, `produto_principal`, `dq_sem_cvss_v31`), o bloco `ALTER TABLE` abaixo garante evolução controlada e compatível do contrato.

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
# MAGIC   cwe_principal             STRING    COMMENT 'Código CWE principal (primeiro código específico encontrado; ausentes/genéricos viram Sem CWE específico).',
# MAGIC   cwes_todos                STRING    COMMENT 'Lista de todos os códigos CWE distintos reportados na CVE, separados por vírgula.',
# MAGIC   vendor_principal          STRING    COMMENT 'Fornecedor (vendor) extraído do primeiro CPE 2.3 afetado (ex: microsoft, apache, linux).',
# MAGIC   produto_principal         STRING    COMMENT 'Produto extraído do primeiro CPE 2.3 afetado.',
# MAGIC   vendor_cna_dia0           STRING    COMMENT 'Fornecedor informado pela CNA no campo affected (disponível em 100% das CVEs já no Dia 0).',
# MAGIC   url_tem_github            BOOLEAN   COMMENT 'Sinal Dia 0: true se alguma URL bruta de referência aponta para GitHub.',
# MAGIC   url_tem_exploit_poc       BOOLEAN   COMMENT 'Sinal Dia 0: true se alguma URL bruta de referência menciona exploit, PoC, packetstorm ou nuclei.',
# MAGIC   url_tem_advisory          BOOLEAN   COMMENT 'Sinal Dia 0: true se alguma URL bruta de referência aponta para advisory, boletim de segurança ou CERT.',
# MAGIC   defasagem_anos            INT       COMMENT 'Sinal Dia 0: diferença em anos entre o ano de publicação e o ano do cve_id (>= 0).',
# MAGIC   eh_explorada_cisa_kev     BOOLEAN   COMMENT 'Indica se a CVE consta no catálogo CISA KEV (vulnerabilidade com exploração ativa conhecida).',
# MAGIC   cisa_exploit_add          DATE      COMMENT 'Data de inclusão no catálogo CISA KEV, quando aplicável.',
# MAGIC   qtd_referencias           INT       COMMENT 'Quantidade de links de referência técnicos associados à CVE.',
# MAGIC   qtd_cpes_afetados         INT       COMMENT 'Quantidade de padrões CPE (produtos/versões) listados nas configurações afetadas.',
# MAGIC   descricao_en              STRING    COMMENT 'Descrição técnica em inglês publicada na NVD.',
# MAGIC   dq_anomalia_score_ou_data BOOLEAN   COMMENT 'Flag de Data Quality: true se cvss_score fora de [0, 10] ou atualizado_em < publicado_em.',
# MAGIC   dq_sem_cvss_v31           BOOLEAN   COMMENT 'Flag de Data Quality: true se a CVE chegou sem nenhuma métrica CVSS v3.1.',
# MAGIC   dq_apenas_cvss_secundario BOOLEAN   COMMENT 'Flag de Data Quality: true se a CVE tem CVSS v3.1, mas apenas de fonte Secondary (sem Primary NIST).',
# MAGIC   dq_cwe_generico           BOOLEAN   COMMENT 'Flag de Data Quality: true se a CVE veio sem CWE específico (nulo ou NVD-CWE-Other/noinfo).',
# MAGIC   dq_divulgacao_tardia      BOOLEAN   COMMENT 'Flag informativa: true se o ano do cve_id é anterior ao ano de publicação (embargo válido).',
# MAGIC   _arquivo_origem           STRING    COMMENT 'Caminho do arquivo mensal na Landing que originou a revisão atual.',
# MAGIC   _atualizado_na_silver     TIMESTAMP COMMENT 'Instante UTC em que o MERGE gravou esta versão na Silver.',
# MAGIC   CONSTRAINT cves_pk PRIMARY KEY (cve_id)
# MAGIC )
# MAGIC COMMENT 'Vulnerabilidades (CVEs) da API NVD/NIST normalizadas, 1 linha por cve_id na revisão mais recente, com CPEs, auditoria de Data Quality e Change Data Feed.'
# MAGIC TBLPROPERTIES (delta.enableChangeDataFeed = true);

# COMMAND ----------

# Garante evolução segura de schema caso a tabela já exista sem as colunas adicionadas nesta versão
existing_cols = set(spark.table("cyber_risk.silver.cves").columns)
new_cols_ddl = [
    ("cwes_todos", "STRING COMMENT 'Lista de todos os códigos CWE distintos reportados na CVE, separados por vírgula.'"),
    ("vendor_principal", "STRING COMMENT 'Fornecedor (vendor) extraído do primeiro CPE 2.3 afetado.'"),
    ("produto_principal", "STRING COMMENT 'Produto extraído do primeiro CPE 2.3 afetado.'"),
    ("vendor_cna_dia0", "STRING COMMENT 'Fornecedor informado pela CNA no campo affected (disponível no Dia 0).'"),
    ("url_tem_github", "BOOLEAN COMMENT 'Sinal Dia 0: true se alguma URL bruta de referência aponta para GitHub.'"),
    ("url_tem_exploit_poc", "BOOLEAN COMMENT 'Sinal Dia 0: true se alguma URL bruta de referência menciona exploit/PoC.'"),
    ("url_tem_advisory", "BOOLEAN COMMENT 'Sinal Dia 0: true se alguma URL bruta de referência aponta para advisory/boletim.'"),
    ("defasagem_anos", "INT COMMENT 'Sinal Dia 0: diferença em anos entre ano de publicação e ano do cve_id.'"),
    ("dq_sem_cvss_v31", "BOOLEAN COMMENT 'Flag de Data Quality: true se a CVE chegou sem nenhuma métrica CVSS v3.1.'"),
]
missing_ddl = [f"{col} {ddl}" for col, ddl in new_cols_ddl if col not in existing_cols]
if missing_ddl:
    spark.sql(f"ALTER TABLE cyber_risk.silver.cves ADD COLUMNS ({', '.join(missing_ddl)})")
    print("Colunas adicionadas ao contrato Silver:", [c.split()[0] for c in missing_ddl])

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2 · Leitura dos parâmetros e explosão da Bronze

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
dbutils.widgets.dropdown("backfill_contrato", "nao", ["nao", "sim"])

SEVERIDADE = dbutils.widgets.get("severidade").strip().upper()
SIMULAR = dbutils.widgets.get("simular_revisao").strip().lower() == "sim" and SEVERIDADE == "CRITICAL"
BACKFILL = dbutils.widgets.get("backfill_contrato").strip().lower() == "sim"

if SEVERIDADE not in TABELAS_BRONZE:
    raise ValueError(f"Severidade inválida: {SEVERIDADE}. Use uma de {list(TABELAS_BRONZE)}.")

BRONZE = TABELAS_BRONZE[SEVERIDADE]
SILVER = "cyber_risk.silver.cves"
COLUNAS = spark.table(SILVER).columns

print(f"severidade={SEVERIDADE} | {BRONZE} -> {SILVER} | simular_revisao={SIMULAR} | backfill_contrato={BACKFILL}")

bronze = spark.table(BRONZE)
explodido = bronze.select(F.explode("vulnerabilities").alias("v"), F.col("_source_file"))

print(f"Bronze ({SEVERIDADE}): {bronze.count()} arquivos | {explodido.count()} CVEs explodidas")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3 · Normalização determinística de CVSS, CWEs e CPE (vendor/produto)
# MAGIC
# MAGIC - **CVSS v3.1:** prioriza `type = 'Primary'` (NIST) com fallback para `Secondary` (CNA), distinguindo explicitamente ausência de métrica (`dq_sem_cvss_v31`) de métrica apenas secundária (`dq_apenas_cvss_secundario`).
# MAGIC - **CWEs:** preserva todos os códigos distintos em `cwes_todos` e seleciona o primeiro código específico (não genérico) como `cwe_principal`, padronizando nulos e rótulos genéricos (`NVD-CWE-Other`/`noinfo`) para `'Sem CWE específico'`.
# MAGIC - **CPE 2.3:** extrai `vendor_principal` e `produto_principal` do padrão `cpe:2.3:<parte>:<vendor>:<product>:...` para análises de superfície de ataque por fornecedor.

# COMMAND ----------

primary_m31 = F.expr("get(filter(v.cve.metrics.cvssMetricV31, x -> x.type = 'Primary'), 0)")
chosen_m31 = F.coalesce(primary_m31, F.expr("get(v.cve.metrics.cvssMetricV31, 0)"))

all_cwes_sql = (
    "array_distinct(filter(flatten(transform(v.cve.weaknesses, "
    "w -> coalesce(transform(w.description, d -> d.value), cast(array() as array<string>)))), "
    "x -> x IS NOT NULL AND trim(x) != ''))"
)
all_cwes = F.expr(all_cwes_sql)
cwe_principal_raw = F.expr(
    f"get(filter({all_cwes_sql}, x -> NOT x IN ('NVD-CWE-Other', 'NVD-CWE-noinfo')), 0)"
)
cwes_todos_str = F.when(F.size(all_cwes) > 0, F.array_join(all_cwes, ", ")).otherwise(F.lit("Sem CWE específico"))

first_cpe_sql = (
    "get(flatten(transform(v.cve.configurations, "
    "cfg -> coalesce(flatten(transform(cfg.nodes, "
    "nd -> coalesce(transform(nd.cpeMatch, cm -> cm.criteria), cast(array() as array<string>)))), "
    "cast(array() as array<string>)))), 0)"
)
vendor_raw = F.lower(F.trim(F.expr(f"get(split({first_cpe_sql}, ':'), 3)")))
produto_raw = F.lower(F.trim(F.expr(f"get(split({first_cpe_sql}, ':'), 4)")))

vendor_cna_raw = F.lower(
    F.trim(
        F.expr(
            "get(flatten(transform(v.cve.affected, "
            "a -> coalesce(transform(a.affectedData, ad -> ad.vendor), cast(array() as array<string>)))), 0)"
        )
    )
)
url_tem_github = F.coalesce(
    F.expr("exists(v.cve.references, r -> lower(r.url) rlike 'github\\\\.com|githubusercontent\\\\.com')"),
    F.lit(False),
)
url_tem_exploit_poc = F.coalesce(
    F.expr("exists(v.cve.references, r -> lower(r.url) rlike 'exploit-db|packetstorm|nuclei|metasploit|/poc|exploit|0day')"),
    F.lit(False),
)
url_tem_advisory = F.coalesce(
    F.expr("exists(v.cve.references, r -> lower(r.url) rlike 'advisory|advisories|security|bulletin|cert\\\\.|cisa\\\\.gov|huntr|wpscan|wordfence')"),
    F.lit(False),
)

desc_en = F.expr(
    "coalesce(get(filter(v.cve.descriptions, d -> d.lang = 'en'), 0).value, get(v.cve.descriptions, 0).value)"
)
cpes_count = F.expr(
    "coalesce(aggregate(v.cve.configurations, 0, (acc, cfg) -> acc + coalesce(aggregate(cfg.nodes, 0, (nacc, nd) -> nacc + CASE WHEN nd.cpeMatch IS NULL THEN 0 ELSE size(nd.cpeMatch) END), 0)), 0)"
)

publicado_ts = F.to_timestamp(F.col("v.cve.published"))
atualizado_ts = F.to_timestamp(F.col("v.cve.lastModified"))
ano_cve = F.regexp_extract(F.col("v.cve.id"), r"^CVE-([0-9]{4})-", 1).cast("int")
cvss_score = chosen_m31.getField("cvssData").getField("baseScore").cast("double")
cvss_tipo = chosen_m31.getField("type")

sem_cvss = cvss_score.isNull() | cvss_tipo.isNull()
apenas_secundario = cvss_tipo.isNotNull() & (cvss_tipo != F.lit("Primary"))
cwe_is_generic = cwe_principal_raw.isNull()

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
        F.when(cwe_is_generic, F.lit("Sem CWE específico")).otherwise(cwe_principal_raw).alias("cwe_principal"),
        cwes_todos_str.alias("cwes_todos"),
        F.coalesce(F.when(vendor_raw.isin("", "*"), F.lit(None)).otherwise(vendor_raw), F.lit("nao_informado")).alias("vendor_principal"),
        F.coalesce(F.when(produto_raw.isin("", "*"), F.lit(None)).otherwise(produto_raw), F.lit("nao_informado")).alias("produto_principal"),
        F.coalesce(
            F.when(vendor_cna_raw.isin("", "*", "n/a", "na", "unspecified", "unknown", "none", "-"), F.lit(None)).otherwise(vendor_cna_raw),
            F.lit("nao_informado"),
        ).alias("vendor_cna_dia0"),
        url_tem_github.alias("url_tem_github"),
        url_tem_exploit_poc.alias("url_tem_exploit_poc"),
        url_tem_advisory.alias("url_tem_advisory"),
        F.greatest(F.year(publicado_ts) - ano_cve, F.lit(0)).cast("int").alias("defasagem_anos"),
        F.col("v.cve.cisaExploitAdd").isNotNull().alias("eh_explorada_cisa_kev"),
        F.to_date(F.col("v.cve.cisaExploitAdd")).alias("cisa_exploit_add"),
        F.when(F.col("v.cve.references").isNull(), F.lit(0)).otherwise(F.size(F.col("v.cve.references"))).cast("int").alias("qtd_referencias"),
        cpes_count.cast("int").alias("qtd_cpes_afetados"),
        desc_en.alias("descricao_en"),
        (
            (cvss_score.isNotNull() & ((cvss_score < 0.0) | (cvss_score > 10.0)))
            | (atualizado_ts < publicado_ts)
        ).alias("dq_anomalia_score_ou_data"),
        sem_cvss.alias("dq_sem_cvss_v31"),
        apenas_secundario.alias("dq_apenas_cvss_secundario"),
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

print(f"Antes da deduplicação: {normalizado.count()} | Depois (1 por cve_id): {origem.count()}")
display(origem.groupBy("vuln_status").count().orderBy(F.desc("count")))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 5 · Data Quality nascido do dado real (6 regras)
# MAGIC
# MAGIC 1. **Chave e datas obrigatórias válidas:** `cve_id`, `publicado_em` e `atualizado_em` sem nulo e sem data futura. **Ação:** falha o Job.
# MAGIC 2. **Score CVSS [0..10] e ordem temporal (`atualizado_em >= publicado_em`):** **Ação:** marca flag `dq_anomalia_score_ou_data` e mantém.
# MAGIC 3. **Ausência de CVSS v3.1 (`dq_sem_cvss_v31`):** distingue explicitamente CVEs sem métrica CVSS v3.1 (evitando `NULL` silencioso). **Ação:** marca flag e mantém.
# MAGIC 4. **CVSS apenas Secondary (`dq_apenas_cvss_secundario`):** CVEs com métrica apenas de CNA, sem avaliação Primary da NIST. **Ação:** marca flag e mantém.
# MAGIC 5. **CWE ausente ou genérico (`dq_cwe_generico`):** normaliza para `'Sem CWE específico'`, preservando a lista completa em `cwes_todos`. **Ação:** normaliza e mantém.
# MAGIC 6. **Divulgação tardia (`dq_divulgacao_tardia`):** ID de ano anterior publicado em 2026 (embargo válido). **Ação:** flag informativa e mantém.

# COMMAND ----------

dq_metrics = origem.agg(
    F.sum(
        F.when(
            F.col("cve_id").isNull()
            | F.col("publicado_em").isNull()
            | F.col("atualizado_em").isNull()
            | (F.col("publicado_em") > F.current_timestamp()),
            1,
        ).otherwise(0)
    ).alias("r1_chave_datas"),
    F.sum(F.when(F.col("dq_anomalia_score_ou_data"), 1).otherwise(0)).alias("r2_score_ordem"),
    F.sum(F.when(F.col("dq_sem_cvss_v31"), 1).otherwise(0)).alias("r3_sem_cvss"),
    F.sum(F.when(F.col("dq_apenas_cvss_secundario"), 1).otherwise(0)).alias("r4_cvss_sec"),
    F.sum(F.when(F.col("dq_cwe_generico"), 1).otherwise(0)).alias("r5_cwe_gen"),
    F.sum(F.when(F.col("dq_divulgacao_tardia"), 1).otherwise(0)).alias("r6_tardia"),
).collect()[0]

dq_report = spark.createDataFrame(
    [
        ("1. Chave e datas obrigatórias (sem nulo/futuro)", int(dq_metrics["r1_chave_datas"]), "FALHA O JOB"),
        ("2. Score CVSS [0..10] e atualizado_em >= publicado_em", int(dq_metrics["r2_score_ordem"]), "MARCA FLAG E MANTÉM"),
        ("3. Ausência de métrica CVSS v3.1", int(dq_metrics["r3_sem_cvss"]), "MARCA FLAG E MANTÉM"),
        ("4. Avaliação CVSS apenas Secondary (sem Primary NIST)", int(dq_metrics["r4_cvss_sec"]), "MARCA FLAG E MANTÉM"),
        ("5. CWE ausente ou genérico (NVD-CWE-Other/noinfo)", int(dq_metrics["r5_cwe_gen"]), "NORMALIZA E MANTÉM"),
        ("6. ID de ano anterior publicado em 2026 (embargo válido)", int(dq_metrics["r6_tardia"]), "FLAG INFORMATIVA E MANTÉM"),
    ],
    ["regra_data_quality", "linhas_violadas", "acao_no_pipeline"],
)

display(dq_report)

if int(dq_metrics["r1_chave_datas"]) > 0:
    raise ValueError(
        f"Regra 1 de Data Quality falhou: {dq_metrics['r1_chave_datas']} linhas com chave/data inválida."
    )

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6 · MERGE idempotente por `cve_id` com condição de versão
# MAGIC
# MAGIC Em operação normal (`backfill_contrato = nao`), o `MERGE` atualiza apenas quando `s.atualizado_em > t.atualizado_em` (2ª execução mexe em 0 linhas).
# MAGIC Quando novas colunas são adicionadas ao contrato Silver, o parâmetro `backfill_contrato = sim` permite preencher apenas linhas onde `t.vendor_principal IS NULL` uma única vez, mantendo a idempotência nas execuções normais.

# COMMAND ----------

def merge_cves(df, allow_backfill=False):
    df.createOrReplaceTempView("origem_cves")
    cond = (
        "(s.atualizado_em > t.atualizado_em OR t.vendor_principal IS NULL OR t.vendor_cna_dia0 IS NULL)"
        if allow_backfill
        else "s.atualizado_em > t.atualizado_em"
    )
    return spark.sql(f"""
        MERGE INTO {SILVER} AS t
        USING origem_cves AS s
        ON t.cve_id = s.cve_id
        WHEN MATCHED AND {cond} THEN UPDATE SET *
        WHEN NOT MATCHED THEN INSERT *
    """)

resultado_merge = merge_cves(origem, allow_backfill=BACKFILL)
display(resultado_merge)
print(f"MERGE ({SEVERIDADE}): {resultado_merge.collect()[0].asDict()}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 7 · Teste opcional de revisão com Change Data Feed (`simular_revisao = sim`)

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

# COMMAND ----------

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
