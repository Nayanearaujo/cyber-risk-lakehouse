# Databricks notebook source
# MAGIC %md
# MAGIC # 04 · Feature Engineering, Explicabilidade e Baseline de Priorização (MLflow)
# MAGIC
# MAGIC Este notebook constrói uma feature table reutilizável (`cyber_risk.gold.cves_features_ml`) e um baseline supervisionado interpretável registrado no **MLflow** para priorizar vulnerabilidades com maior probabilidade de severidade `CRITICAL`.
# MAGIC
# MAGIC Decisões de rigor metodológico e transparência científica:
# MAGIC - **Sem vazamento de campos CVSS:** não usamos `cvss_score`, `attack_vector`, `privileges_required`, `impact_score` nem `exploitability_score` na entrada do modelo, pois esses campos definem matematicamente o alvo.
# MAGIC - **Validação temporal (out-of-time):** treino em Jan-Set/2026 e teste em Out-Dez/2026.
# MAGIC - **Explicabilidade por CVE:** para cada vulnerabilidade pontuada, extraímos os **3 fatores positivos de maior peso** (`fatores_risco_top_tokens`) calculados diretamente a partir da contribuição `valor_feature * coeficiente` da Regressão Logística.
# MAGIC - **Limite metodológico explícito:** como a coleta da NVD filtra CVEs já pontuadas em CVSS v3.1 (`CRITICAL`, `HIGH` e `MEDIUM`) e usa o snapshot mais recente da Silver (onde CWE, CPEs e referências podem ter sido enriquecidos após a publicação inicial), o baseline comprova capacidade de separação supervisionada sem usar métricas CVSS, mas uma operação em produção no "Dia 0" (antes da análise da NIST) exigiria incluir CVEs ainda sem CVSS e reconstruir features com snapshots históricos da publicação.

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1 · Construção da tabela de features (`cyber_risk.gold.cves_features_ml`)

# COMMAND ----------

from pyspark.sql import functions as F

SILVER_TABLE = "cyber_risk.silver.cves"
FEATURES_TABLE = "cyber_risk.gold.cves_features_ml"
SCORING_TABLE = "cyber_risk.gold.cves_priorizacao_risco"

silver = spark.table(SILVER_TABLE).where("vuln_status NOT IN ('Rejected', 'Disputed')")

desc_lower = F.lower(F.coalesce(F.col("descricao_en"), F.lit("")))

features_df = silver.select(
    "cve_id",
    "severidade_fatia",
    "publicado_em",
    F.month("publicado_em").alias("mes_publicacao"),
    F.when(F.col("severidade_fatia") == "CRITICAL", F.lit(1)).otherwise(F.lit(0)).alias("alvo_critical"),
    "eh_explorada_cisa_kev",
    "cwe_principal",
    "vendor_principal",
    "produto_principal",
    "source_identifier",
    "qtd_referencias",
    "qtd_cpes_afetados",
    F.length(F.coalesce(F.col("descricao_en"), F.lit(""))).alias("tamanho_descricao"),
    F.col("dq_divulgacao_tardia").cast("int").alias("flag_divulgacao_tardia"),
    F.col("dq_cwe_generico").cast("int").alias("flag_cwe_generico"),
    desc_lower.rlike(r"remote|unauthenticated|pre-auth|without authentication").cast("int").alias("kw_remoto_sem_auth"),
    desc_lower.rlike(r"arbitrary code|remote code execution|\brce\b|command injection|os command").cast("int").alias("kw_execucao_codigo"),
    desc_lower.rlike(r"sql injection|sqli").cast("int").alias("kw_sql_injection"),
    desc_lower.rlike(r"buffer overflow|heap-based|stack-based|out-of-bounds write|use-after-free").cast("int").alias("kw_memoria"),
    desc_lower.rlike(r"authentication bypass|bypass authentication|hardcoded|default password").cast("int").alias("kw_bypass_auth"),
    desc_lower.rlike(r"cross-site scripting|\bxss\b|csrf|open redirect").cast("int").alias("kw_web_cliente"),
    F.coalesce(F.col("descricao_en"), F.lit("")).alias("descricao_en"),
    F.current_timestamp().alias("_gerado_em"),
)

(
    features_df.write.format("delta")
    .mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(FEATURES_TABLE)
)

spark.sql(f"""
    ALTER TABLE {FEATURES_TABLE}
    SET TBLPROPERTIES (
        'comment' = 'Feature table de risco cibernético construída sem uso de variáveis CVSS na entrada.'
    )
""")

print(f"{FEATURES_TABLE}: {spark.table(FEATURES_TABLE).count()} linhas gravadas.")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2 · Treinamento temporal (Jan-Set) e avaliação out-of-time (Out-Dez) no MLflow

# COMMAND ----------

import mlflow
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

pdf = spark.table(FEATURES_TABLE).toPandas()

train_mask = pdf["mes_publicacao"] <= 9
test_mask = pdf["mes_publicacao"] >= 10

train_df = pdf[train_mask].copy()
test_df = pdf[test_mask].copy()

print(
    f"Treino (Jan-Set): {len(train_df)} CVEs ({train_df['alvo_critical'].mean():.1%} CRITICAL) | "
    f"Teste (Out-Dez): {len(test_df)} CVEs ({test_df['alvo_critical'].mean():.1%} CRITICAL)"
)

num_cols = [
    "qtd_referencias",
    "qtd_cpes_afetados",
    "tamanho_descricao",
    "flag_divulgacao_tardia",
    "flag_cwe_generico",
    "kw_remoto_sem_auth",
    "kw_execucao_codigo",
    "kw_sql_injection",
    "kw_memoria",
    "kw_bypass_auth",
    "kw_web_cliente",
]
cat_cols = ["cwe_principal", "source_identifier"]
text_col = "descricao_en"

preprocessor = ColumnTransformer(
    transformers=[
        ("num", StandardScaler(), num_cols),
        ("cat", OneHotEncoder(handle_unknown="ignore", min_frequency=15), cat_cols),
        ("txt", TfidfVectorizer(max_features=1200, ngram_range=(1, 2), stop_words="english", min_df=5), text_col),
    ]
)

model = Pipeline(
    steps=[
        ("prep", preprocessor),
        ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", C=1.0, random_state=42)),
    ]
)

user_email = spark.sql("SELECT current_user()").first()[0]
mlflow.set_experiment(f"/Users/{user_email}/cyber-risk-prioritization")

with mlflow.start_run(run_name="baseline_logreg_temporal_2026") as run:
    model.fit(train_df[num_cols + cat_cols + [text_col]], train_df["alvo_critical"])
    test_probs = model.predict_proba(test_df[num_cols + cat_cols + [text_col]])[:, 1]
    test_preds = (test_probs >= 0.5).astype(int)

    metrics = {
        "roc_auc": float(roc_auc_score(test_df["alvo_critical"], test_probs)),
        "pr_auc": float(average_precision_score(test_df["alvo_critical"], test_probs)),
        "f1_critical": float(f1_score(test_df["alvo_critical"], test_preds)),
        "precision_critical": float(precision_score(test_df["alvo_critical"], test_preds)),
        "recall_critical": float(recall_score(test_df["alvo_critical"], test_preds)),
    }

    mlflow.log_params(
        {
            "model_type": "LogisticRegression_balanced",
            "split_strategy": "out_of_time_jan_sep_vs_oct_dec_2026",
            "train_rows": int(len(train_df)),
            "test_rows": int(len(test_df)),
            "tfidf_max_features": 1200,
        }
    )
    mlflow.log_metrics(metrics)
    mlflow_run_id = run.info.run_id

for nome, valor in metrics.items():
    print(f"{nome:<20}: {valor:.4f}")
print(f"MLflow run_id       : {mlflow_run_id}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3 · Explicabilidade local por CVE (`fatores_risco_top_tokens`)
# MAGIC
# MAGIC Para cada linha pontuada, calculamos a contribuição individual `valor_transformado * coeficiente` e selecionamos os 3 sinais positivos mais relevantes (termos TF-IDF, CWE ou flags de risco). Assim, o analista de SecOps entende imediatamente por que uma CVE recebeu score alto sem precisar abrir o boletim externo.

# COMMAND ----------

feature_names = model.named_steps["prep"].get_feature_names_out()
coefs = model.named_steps["clf"].coef_[0]

clean_labels = []
for raw_name in feature_names:
    if raw_name.startswith("txt__"):
        clean_labels.append(raw_name.replace("txt__", ""))
    elif raw_name.startswith("cat__cwe_principal_"):
        clean_labels.append(raw_name.replace("cat__cwe_principal_", ""))
    elif raw_name.startswith("cat__source_identifier_"):
        clean_labels.append("CNA:" + raw_name.replace("cat__source_identifier_", "").split("@")[0])
    elif raw_name.startswith("num__"):
        clean_labels.append(raw_name.replace("num__", ""))
    else:
        clean_labels.append(raw_name)
clean_labels = np.array(clean_labels)

X_all = model.named_steps["prep"].transform(pdf[num_cols + cat_cols + [text_col]])
if not sparse.issparse(X_all):
    X_all = sparse.csr_matrix(X_all)
else:
    X_all = X_all.tocsr()

top_factors_list = []
for i in range(X_all.shape[0]):
    row_start, row_end = X_all.indptr[i], X_all.indptr[i + 1]
    cols_idx = X_all.indices[row_start:row_end]
    vals = X_all.data[row_start:row_end]
    contribs = vals * coefs[cols_idx]
    pos_mask = contribs > 0.05
    if np.any(pos_mask):
        pos_cols = cols_idx[pos_mask]
        pos_contribs = contribs[pos_mask]
        best = pos_cols[np.argsort(pos_contribs)[::-1][:3]]
        top_factors_list.append(", ".join(clean_labels[best]))
    else:
        top_factors_list.append("sem sinal forte")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4 · Gravação da tabela de priorização com explicabilidade (`cyber_risk.gold.cves_priorizacao_risco`)

# COMMAND ----------

all_probs = model.predict_proba(pdf[num_cols + cat_cols + [text_col]])[:, 1]

scoring_pdf = pd.DataFrame(
    {
        "cve_id": pdf["cve_id"],
        "severidade_fatia": pdf["severidade_fatia"],
        "mes_publicacao": pdf["mes_publicacao"].astype(int),
        "conjunto_validacao": np.where(train_mask, "treino_jan_set", "teste_out_dez"),
        "eh_explorada_cisa_kev": pdf["eh_explorada_cisa_kev"].astype(bool),
        "vendor_principal": pdf["vendor_principal"],
        "produto_principal": pdf["produto_principal"],
        "cwe_principal": pdf["cwe_principal"],
        "prob_critical": np.round(all_probs, 4),
        "faixa_prioridade": np.where(
            all_probs >= 0.70,
            "P1 - Urgente",
            np.where(all_probs >= 0.40, "P2 - Alta", "P3 - Monitorar"),
        ),
        "fatores_risco_top_tokens": top_factors_list,
        "mlflow_run_id": mlflow_run_id,
    }
)

(
    spark.createDataFrame(scoring_pdf)
    .withColumn("_pontuado_em", F.current_timestamp())
    .write.format("delta")
    .mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(SCORING_TABLE)
)

spark.sql(f"""
    ALTER TABLE {SCORING_TABLE}
    SET TBLPROPERTIES (
        'comment' = 'Priorização de risco crítico gerada pelo baseline interpretável logado no MLflow, com explicabilidade por CVE (fatores_risco_top_tokens) e sem uso de variáveis CVSS na entrada.'
    )
""")

display(
    spark.sql(f"""
        SELECT cve_id, prob_critical, faixa_prioridade, severidade_fatia, vendor_principal, fatores_risco_top_tokens
        FROM {SCORING_TABLE}
        WHERE conjunto_validacao = 'teste_out_dez'
        ORDER BY prob_critical DESC
        LIMIT 10
    """)
)
