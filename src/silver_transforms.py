"""Transformações, contrato Delta, Data Quality e MERGE incremental da camada Silver."""
from pyspark.sql import functions as F
from pyspark.sql.window import Window

TABELAS_BRONZE = {
    "CRITICAL": "cyber_risk.bronze.cves_critical_raw",
    "HIGH": "cyber_risk.bronze.cves_high_raw",
    "MEDIUM": "cyber_risk.bronze.cves_medium_raw",
}

SILVER_TABLE_DEFAULT = "cyber_risk.silver.cves"

SILVER_CREATE_DDL = """
CREATE TABLE IF NOT EXISTS {silver_table} (
  cve_id                    STRING    NOT NULL COMMENT 'Identificador único oficial da vulnerabilidade (ex: CVE-2026-12345).',
  severidade_fatia          STRING    NOT NULL COMMENT 'Fatia de origem na extração da Bronze: CRITICAL, HIGH ou MEDIUM.',
  ano_cve_id                INT       COMMENT 'Ano presente no código do cve_id (pode ser anterior ao ano de publicação em divulgações tardias).',
  publicado_em              TIMESTAMP COMMENT 'Data e hora de publicação da CVE na NVD, em UTC.',
  atualizado_em             TIMESTAMP COMMENT 'Data e hora da última revisão (lastModified) na NVD, em UTC. Critério de versão do MERGE.',
  dias_ate_revisao          DOUBLE    COMMENT 'Diferença em dias entre publicado_em e atualizado_em.',
  vuln_status               STRING    COMMENT 'Status oficial do ciclo de análise na NVD (Analyzed, Modified, Deferred, Awaiting Analysis, etc.).',
  source_identifier         STRING    COMMENT 'CNA ou organização responsável pela publicação inicial da CVE.',
  cvss_score                DOUBLE    COMMENT 'Nota base CVSS v3.1 (0,0 a 10,0), priorizando avaliação Primary da NIST sobre Secondary.',
  cvss_severidade           STRING    COMMENT 'Classificação textual CVSS v3.1 (CRITICAL, HIGH, MEDIUM, LOW).',
  cvss_origem_tipo          STRING    COMMENT 'Tipo da fonte da nota CVSS escolhida: Primary (NIST) ou Secondary (CNA/fornecedor).',
  attack_vector             STRING    COMMENT 'Vetor de ataque CVSS v3.1: NETWORK, ADJACENT_NETWORK, LOCAL ou PHYSICAL.',
  attack_complexity         STRING    COMMENT 'Complexidade de exploração: LOW ou HIGH.',
  privileges_required       STRING    COMMENT 'Privilégios exigidos para explorar a falha: NONE, LOW ou HIGH.',
  user_interaction          STRING    COMMENT 'Exige interação do usuário: NONE ou REQUIRED.',
  scope                     STRING    COMMENT 'Escopo do impacto: UNCHANGED ou CHANGED.',
  exploitability_score      DOUBLE    COMMENT 'Subscore de explorabilidade CVSS v3.1.',
  impact_score              DOUBLE    COMMENT 'Subscore de impacto técnico CVSS v3.1.',
  cwe_principal             STRING    COMMENT 'Código CWE principal (primeiro código específico encontrado; ausentes/genéricos viram Sem CWE específico).',
  cwes_todos                STRING    COMMENT 'Lista de todos os códigos CWE distintos reportados na CVE, separados por vírgula.',
  vendor_principal          STRING    COMMENT 'Fornecedor (vendor) extraído do primeiro CPE 2.3 afetado (ex: microsoft, apache, linux).',
  produto_principal         STRING    COMMENT 'Produto extraído do primeiro CPE 2.3 afetado.',
  vendor_cna_dia0           STRING    COMMENT 'Fornecedor informado pela CNA no campo affected (disponível em 100% das CVEs já no Dia 0).',
  url_tem_github            BOOLEAN   COMMENT 'Sinal Dia 0: true se alguma URL bruta de referência aponta para GitHub.',
  url_tem_exploit_poc       BOOLEAN   COMMENT 'Sinal Dia 0: true se alguma URL bruta de referência menciona exploit, PoC, packetstorm ou nuclei.',
  url_tem_advisory          BOOLEAN   COMMENT 'Sinal Dia 0: true se alguma URL bruta de referência aponta para advisory, boletim de segurança ou CERT.',
  defasagem_anos            INT       COMMENT 'Sinal Dia 0: diferença em anos entre o ano de publicação e o ano do cve_id (>= 0).',
  eh_explorada_cisa_kev     BOOLEAN   COMMENT 'Indica se a CVE consta no catálogo CISA KEV (vulnerabilidade com exploração ativa conhecida).',
  cisa_exploit_add          DATE      COMMENT 'Data de inclusão no catálogo CISA KEV, quando aplicável.',
  qtd_referencias           INT       COMMENT 'Quantidade de links de referência técnicos associados à CVE.',
  qtd_cpes_afetados         INT       COMMENT 'Quantidade de padrões CPE (produtos/versões) listados nas configurações afetadas.',
  descricao_en              STRING    COMMENT 'Descrição técnica em inglês publicada na NVD.',
  dq_anomalia_score_ou_data BOOLEAN   COMMENT 'Flag de Data Quality: true se cvss_score fora de [0, 10] ou atualizado_em < publicado_em.',
  dq_sem_cvss_v31           BOOLEAN   COMMENT 'Flag de Data Quality: true se a CVE chegou sem nenhuma métrica CVSS v3.1.',
  dq_apenas_cvss_secundario BOOLEAN   COMMENT 'Flag de Data Quality: true se a CVE tem CVSS v3.1, mas apenas de fonte Secondary (sem Primary NIST).',
  dq_cwe_generico           BOOLEAN   COMMENT 'Flag de Data Quality: true se a CVE veio sem CWE específico (nulo ou NVD-CWE-Other/noinfo).',
  dq_divulgacao_tardia      BOOLEAN   COMMENT 'Flag informativa: true se o ano do cve_id é anterior ao ano de publicação (embargo válido).',
  _arquivo_origem           STRING    COMMENT 'Caminho do arquivo mensal na Landing que originou a revisão atual.',
  _atualizado_na_silver     TIMESTAMP COMMENT 'Instante UTC em que o MERGE gravou esta versão na Silver.',
  CONSTRAINT cves_pk PRIMARY KEY (cve_id)
)
COMMENT 'Vulnerabilidades (CVEs) da API NVD/NIST normalizadas, 1 linha por cve_id na revisão mais recente, com CPEs, auditoria de Data Quality e Change Data Feed.'
TBLPROPERTIES (delta.enableChangeDataFeed = true)
"""

SCHEMA_EVOLUTION_COLS = [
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


def ensure_silver_contract(spark, silver_table=SILVER_TABLE_DEFAULT):
    """Cria catálogo/schema/tabela Silver com contrato explícito e aplica evolução controlada."""
    spark.sql("CREATE CATALOG IF NOT EXISTS cyber_risk")
    spark.sql("CREATE SCHEMA IF NOT EXISTS cyber_risk.silver")
    spark.sql(SILVER_CREATE_DDL.format(silver_table=silver_table))

    existing_cols = set(spark.table(silver_table).columns)
    missing_ddl = [f"{col} {ddl}" for col, ddl in SCHEMA_EVOLUTION_COLS if col not in existing_cols]
    if missing_ddl:
        spark.sql(f"ALTER TABLE {silver_table} ADD COLUMNS ({', '.join(missing_ddl)})")
        print("Colunas adicionadas ao contrato Silver:", [c.split()[0] for c in missing_ddl])
    return spark.table(silver_table).columns


def read_bronze_incremental(spark, bronze_table, silver_table, severidade, backfill=False):
    """Lê apenas arquivos novos da Bronze desde a última carga da Silver (_ingested_at > watermark).

    Em carga inicial (Silver vazia para a severidade) ou com backfill=True, lê a Bronze completa.
    Retorna (df_bronze, watermark_usado).
    """
    bronze_df = spark.table(bronze_table)
    if backfill:
        return bronze_df, None

    row = (
        spark.table(silver_table)
        .where(F.col("severidade_fatia") == severidade)
        .agg(F.max("_atualizado_na_silver").alias("last_ts"))
        .first()
    )
    watermark = row["last_ts"] if row is not None else None
    if watermark is None:
        return bronze_df, None

    return bronze_df.where(F.col("_ingested_at") > F.lit(watermark)), watermark


def normalize_bronze_cves(explodido_df, severidade, target_columns):
    """Normaliza CVSS Primary/Secondary, multi-CWE, CPE 2.3, sinais Dia 0 e flags de Data Quality."""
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
    cwes_todos_str = F.when(F.size(all_cwes) > 0, F.array_join(all_cwes, ", ")).otherwise(
        F.lit("Sem CWE específico")
    )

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
        "coalesce(aggregate(v.cve.configurations, 0, (acc, cfg) -> acc + coalesce(aggregate(cfg.nodes, 0, "
        "(nacc, nd) -> nacc + CASE WHEN nd.cpeMatch IS NULL THEN 0 ELSE size(nd.cpeMatch) END), 0)), 0)"
    )

    publicado_ts = F.to_timestamp(F.col("v.cve.published"))
    atualizado_ts = F.to_timestamp(F.col("v.cve.lastModified"))
    ano_cve = F.regexp_extract(F.col("v.cve.id"), r"^CVE-([0-9]{4})-", 1).cast("int")
    cvss_score = chosen_m31.getField("cvssData").getField("baseScore").cast("double")
    cvss_tipo = chosen_m31.getField("type")

    sem_cvss = cvss_score.isNull() | cvss_tipo.isNull()
    apenas_secundario = cvss_tipo.isNotNull() & (cvss_tipo != F.lit("Primary"))
    cwe_is_generic = cwe_principal_raw.isNull()

    return (
        explodido_df.select(
            F.col("v.cve.id").alias("cve_id"),
            F.lit(severidade).alias("severidade_fatia"),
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
                F.when(
                    vendor_cna_raw.isin("", "*", "n/a", "na", "unspecified", "unknown", "none", "-"),
                    F.lit(None),
                ).otherwise(vendor_cna_raw),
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
        .select(*target_columns)
    )


def deduplicate_latest_cves(normalized_df):
    """Garante 1 linha por cve_id mantendo a revisão mais recente antes do MERGE."""
    janela = Window.partitionBy("cve_id").orderBy(
        F.col("atualizado_em").desc(),
        F.col("_arquivo_origem").desc(),
    )
    return (
        normalized_df.withColumn("_ordem", F.row_number().over(janela))
        .where(F.col("_ordem") == 1)
        .drop("_ordem")
    )


def evaluate_silver_dq(origem_df, spark):
    """Audita as 6 regras de Data Quality na Silver e falha o Job se a Regra 1 for violada."""
    dq = origem_df.agg(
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

    report_df = spark.createDataFrame(
        [
            ("1. Chave e datas obrigatórias (sem nulo/futuro)", int(dq["r1_chave_datas"]), "FALHA O JOB"),
            ("2. Score CVSS [0..10] e atualizado_em >= publicado_em", int(dq["r2_score_ordem"]), "MARCA FLAG E MANTÉM"),
            ("3. Ausência de métrica CVSS v3.1", int(dq["r3_sem_cvss"]), "MARCA FLAG E MANTÉM"),
            ("4. Avaliação CVSS apenas Secondary (sem Primary NIST)", int(dq["r4_cvss_sec"]), "MARCA FLAG E MANTÉM"),
            ("5. CWE ausente ou genérico (NVD-CWE-Other/noinfo)", int(dq["r5_cwe_gen"]), "NORMALIZA E MANTÉM"),
            ("6. ID de ano anterior publicado em 2026 (embargo válido)", int(dq["r6_tardia"]), "FLAG INFORMATIVA E MANTÉM"),
        ],
        ["regra_data_quality", "linhas_violadas", "acao_no_pipeline"],
    )

    if int(dq["r1_chave_datas"]) > 0:
        raise ValueError(
            f"Regra 1 de Data Quality falhou: {dq['r1_chave_datas']} linhas com chave/data inválida."
        )
    return report_df


def merge_silver_cves(spark, df, silver_table=SILVER_TABLE_DEFAULT, allow_backfill=False):
    """Executa MERGE idempotente por cve_id atualizando apenas revisões mais novas."""
    df.createOrReplaceTempView("origem_cves")
    cond = (
        "(s.atualizado_em > t.atualizado_em OR t.vendor_principal IS NULL OR t.vendor_cna_dia0 IS NULL)"
        if allow_backfill
        else "s.atualizado_em > t.atualizado_em"
    )
    return spark.sql(f"""
        MERGE INTO {silver_table} AS t
        USING origem_cves AS s
        ON t.cve_id = s.cve_id
        WHEN MATCHED AND {cond} THEN UPDATE SET *
        WHEN NOT MATCHED THEN INSERT *
    """)


def simulate_cdf_revision(spark, silver_table, severidade):
    """Simula uma revisão na Silver, lê o Change Data Feed e restaura a tabela ao estado anterior."""
    versao_antes = spark.sql(f"DESCRIBE HISTORY {silver_table} LIMIT 1").first().version
    sample_id = spark.table(silver_table).where(f"severidade_fatia = '{severidade}'").select("cve_id").first().cve_id
    print(f"Simulando revisão na {sample_id} (versão antes: {versao_antes})")

    revisao = (
        spark.table(silver_table)
        .where(F.col("cve_id") == sample_id)
        .withColumn("cvss_score", F.lit(10.0))
        .withColumn("atualizado_em", F.current_timestamp())
        .withColumn("_arquivo_origem", F.lit("simulacao_cdf"))
        .withColumn("_atualizado_na_silver", F.current_timestamp())
    )
    res_merge = merge_silver_cves(spark, revisao, silver_table=silver_table)
    cdf_df = spark.sql(
        f"SELECT _change_type, _commit_version, cve_id, cvss_score, atualizado_em "
        f"FROM table_changes('{silver_table}', {versao_antes + 1})"
    )
    spark.sql(f"RESTORE TABLE {silver_table} TO VERSION AS OF {versao_antes}")
    print(f"Tabela restaurada para a versão {versao_antes}.")
    return res_merge, cdf_df
