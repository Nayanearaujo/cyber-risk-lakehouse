# Databricks notebook source
# MAGIC %md
# MAGIC # 04 · Feature Engineering e Baseline de Priorização de Risco (MLflow)
# MAGIC
# MAGIC Este notebook é uma extensão analítica construída sobre a camada Silver (`cyber_risk.silver.cves`) para responder a uma dor real de times de segurança: quando uma vulnerabilidade é publicada, ela já traz descrição técnica, fraqueza (`CWE`), organização publicadora (`CNA`) e referências, muitas vezes antes de receber a avaliação CVSS final.
# MAGIC
# MAGIC Decisões de rigor metodológico adotadas aqui:
# MAGIC - **Sem vazamento de dados (no data leakage):** não usamos `cvss_score`, `attack_vector`, `privileges_required`, `impact_score` nem `exploitability_score` como entrada do modelo, pois esses campos definem matematicamente o alvo (`CRITICAL`).
# MAGIC - **Validação temporal (out-of-time):** o modelo é treinado nas CVEs publicadas de janeiro a setembro de 2026 e avaliado nas CVEs de outubro a dezembro de 2026, simulando o uso real em produção.
# MAGIC - **Interpretabilidade:** usamos um pipeline transparente (`TfidfVectorizer` + `OneHotEncoder` + `StandardScaler` + `LogisticRegression` balanceada) com métricas e principais sinais de risco registrados no **MLflow**.

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1 · Construção da tabela de features (`cyber_risk.gold.cves_features_ml`)
# MAGIC
# MAGIC Extraímos atributos estruturados e sinais textuais disponíveis no momento da publicação da CVE, gravando uma tabela Delta limpa e reutilizável na camada Gold.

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
        'comment' = 'Feature table de risco cibernético construída apenas com sinais disponíveis na publicação da CVE (sem data leakage de campos CVSS).'
    )
""")

print(f"{FEATURES_TABLE}: {spark.table(FEATURES_TABLE).count()} linhas gravadas.")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2 · Treinamento temporal (Jan a Set) e avaliação (Out a Dez) no MLflow
# MAGIC
# MAGIC Como o volume de 2026 tem cerca de 15 mil CVEs, o treinamento em `scikit-learn` roda em poucos segundos no compute serverless, registrando parâmetros, métricas (`ROC AUC`, `PR AUC`, `F1`, `Precision`, `Recall`) e os sinais mais fortes no experimento do MLflow.

# COMMAND ----------

import mlflow
import numpy as np
import pandas as pd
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
# MAGIC ## 3 · Principais sinais que aumentam a chance de uma CVE ser `CRITICAL`
# MAGIC
# MAGIC Como o modelo é linear, conseguimos inspecionar diretamente quais termos, CWEs e atributos estruturados mais empurram a probabilidade de risco crítico para cima.

# COMMAND ----------

feature_names = model.named_steps["prep"].get_feature_names_out()
coefs = model.named_steps["clf"].coef_[0]
top_idx = np.argsort(coefs)[::-1][:15]

top_features_df = spark.createDataFrame(
    [(str(feature_names[i]), round(float(coefs[i]), 4)) for i in top_idx],
    ["feature", "peso_log_odds_critical"],
)
display(top_features_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4 · Gravação da tabela de priorização na Gold (`cyber_risk.gold.cves_priorizacao_risco`)
# MAGIC
# MAGIC Pontuamos toda a base com a probabilidade estimada e classificamos cada CVE em faixas operacionais (`P1 - Urgente`, `P2 - Alta`, `P3 - Monitorar`), registrando o `mlflow_run_id` para auditoria do modelo.

# COMMAND ----------

all_probs = model.predict_proba(pdf[num_cols + cat_cols + [text_col]])[:, 1]

scoring_pdf = pd.DataFrame(
    {
        "cve_id": pdf["cve_id"],
        "severidade_fatia": pdf["severidade_fatia"],
        "mes_publicacao": pdf["mes_publicacao"].astype(int),
        "conjunto_validacao": np.where(train_mask, "treino_jan_set", "teste_out_dez"),
        "eh_explorada_cisa_kev": pdf["eh_explorada_cisa_kev"].astype(bool),
        "cwe_principal": pdf["cwe_principal"],
        "prob_critical": np.round(all_probs, 4),
        "faixa_prioridade": np.where(
            all_probs >= 0.70,
            "P1 - Urgente",
            np.where(all_probs >= 0.40, "P2 - Alta", "P3 - Monitorar"),
        ),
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
        'comment' = 'Priorização de risco crítico gerada pelo baseline interpretável logado no MLflow, sem uso de variáveis CVSS na entrada.'
    )
""")

display(
    spark.sql(f"""
        SELECT
            conjunto_validacao,
            faixa_prioridade,
            COUNT(*) AS total_cves,
            COUNT_IF(severidade_fatia = 'CRITICAL') AS reais_critical,
            ROUND(100.0 * COUNT_IF(severidade_fatia = 'CRITICAL') / COUNT(*), 1) AS taxa_real_critical_pct,
            COUNT_IF(eh_explorada_cisa_kev) AS cisa_kev
        FROM {SCORING_TABLE}
        GROUP BY conjunto_validacao, faixa_prioridade
        ORDER BY conjunto_validacao, faixa_prioridade
    """)
)
