# Databricks notebook source
# MAGIC %md
# MAGIC # 04 · Feature Engineering (Dia 0), Estudo de Ablação, Calibração e MLOps (MLflow)
# MAGIC
# MAGIC Este notebook constrói uma feature table estritamente restrita ao que existe na **publicação inicial (Dia 0, antes da análise da NIST)**, valida o ganho incremental de cada grupo de sinais por meio de um **estudo de ablação out-of-time** (Jan-Set vs Out-Dez/2026), calibra as probabilidades previstas e fecha o ciclo de MLOps registrando o artefato do modelo no **MLflow / Unity Catalog**.
# MAGIC
# MAGIC ## Por que o alvo é priorização no Dia 0?
# MAGIC Prever `CRITICAL` depois que a NIST já analisou a CVE não agrega valor operacional, pois a própria nota CVSS já está disponível. O valor real está em ordenar a fila **no momento da publicação**, durante a fila média de ~101,6 dias de análise da NIST.
# MAGIC
# MAGIC ## Auditoria empírica Dia 0 vs Pós-Análise (NVD 2026)
# MAGIC Comparando na Bronze as 142 CVEs ainda em `Awaiting Analysis` / `Received` contra as 15.331 já analisadas:
# MAGIC - **Disponíveis no Dia 0 (usados no modelo de produção):** `descricao_en` (100%), `source_identifier` CNA (100%), `vendor_cna_dia0` via campo `affected` da CNA (100%), `cwe_principal` (99,3%), URLs brutas de `references` (100%) e `defasagem_anos` (100%).
# MAGIC - **Só existem após análise da NIST (excluídos do modelo Dia 0):** `configurations` / `qtd_cpes_afetados` (0,0% no Dia 0 vs 96,4% pós-análise), `references[*].tags` como `Exploit`/`Patch` (0,0% no Dia 0 vs 96,2% pós-análise) e qualquer campo CVSS ou derivado de `lastModified`.

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1 · Construção da tabela de features (`cyber_risk.gold.cves_features_ml`)

# COMMAND ----------

import sys
from pathlib import Path

from pyspark.sql import functions as F

dbutils.widgets.dropdown("rodar_ml", "sim", ["sim", "nao"])
if dbutils.widgets.get("rodar_ml").strip().lower() != "sim":
    print("Extensão de ML ignorada por parâmetro (rodar_ml=nao). Núcleo Bronze/Silver/Gold concluído.")
    dbutils.notebook.exit("ML ignorado (rodar_ml=nao)")

for _candidate in (Path.cwd(), Path.cwd() / "src"):
    if (_candidate / "pipeline_rules.py").exists() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from pipeline_rules import bayesian_target_encode, precision_recall_at_k

SILVER_TABLE = "cyber_risk.silver.cves"
FEATURES_TABLE = "cyber_risk.gold.cves_features_ml"
SCORING_TABLE = "cyber_risk.gold.cves_priorizacao_risco"
ABLATION_TABLE = "cyber_risk.gold.ml_ablacao_experimentos"
CALIBRATION_TABLE = "cyber_risk.gold.ml_calibracao"
UC_MODEL_NAME = "cyber_risk.gold.modelo_triagem_cve_dia0"

silver = spark.table(SILVER_TABLE).where("vuln_status NOT IN ('Rejected', 'Disputed')")

desc_lower = F.lower(F.coalesce(F.col("descricao_en"), F.lit("")))

features_df = silver.select(
    "cve_id",
    "severidade_fatia",
    "publicado_em",
    F.month("publicado_em").alias("mes_publicacao"),
    F.when(F.col("severidade_fatia") == "CRITICAL", F.lit(1)).otherwise(F.lit(0)).alias("alvo_critical"),
    "eh_explorada_cisa_kev",
    # Sinais estruturados disponíveis no Dia 0
    "cwe_principal",
    "source_identifier",
    "vendor_cna_dia0",
    "qtd_referencias",
    F.length(F.coalesce(F.col("descricao_en"), F.lit(""))).alias("tamanho_descricao"),
    F.coalesce(F.col("defasagem_anos"), F.lit(0)).cast("int").alias("defasagem_anos"),
    F.col("dq_divulgacao_tardia").cast("int").alias("flag_divulgacao_tardia"),
    F.col("dq_cwe_generico").cast("int").alias("flag_cwe_generico"),
    F.col("url_tem_github").cast("int").alias("url_tem_github"),
    F.col("url_tem_exploit_poc").cast("int").alias("url_tem_exploit_poc"),
    F.col("url_tem_advisory").cast("int").alias("url_tem_advisory"),
    # Sinais textuais de domínio (Dia 0)
    desc_lower.rlike(r"remote|unauthenticated|pre-auth|without authentication").cast("int").alias("kw_remoto_sem_auth"),
    desc_lower.rlike(r"arbitrary code|remote code execution|\brce\b|command injection|os command").cast("int").alias("kw_execucao_codigo"),
    desc_lower.rlike(r"sql injection|sqli").cast("int").alias("kw_sql_injection"),
    desc_lower.rlike(r"buffer overflow|heap-based|stack-based|out-of-bounds write|use-after-free").cast("int").alias("kw_memoria"),
    desc_lower.rlike(r"authentication bypass|bypass authentication|hardcoded|default password").cast("int").alias("kw_bypass_auth"),
    desc_lower.rlike(r"cross-site scripting|\bxss\b|csrf|open redirect").cast("int").alias("kw_web_cliente"),
    desc_lower.rlike(r"prior to|before |through |up to |earlier than").cast("int").alias("kw_versao_anterior"),
    desc_lower.rlike(r"server|apache|nginx|gateway|router|firewall|\bvpn\b|appliance").cast("int").alias("kw_tipo_servidor"),
    desc_lower.rlike(r"chrome|firefox|safari|webkit|kernel|linux|windows|android|firmware").cast("int").alias("kw_tipo_sistema"),
    desc_lower.rlike(r"wordpress|plugin|drupal|joomla|extension|theme").cast("int").alias("kw_tipo_cms_plugin"),
    F.coalesce(F.col("descricao_en"), F.lit("")).alias("descricao_en"),
    # Colunas pós-análise mantidas apenas para exibição SecOps e linha de referência na ablação
    "vendor_principal",
    "produto_principal",
    "qtd_cpes_afetados",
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
        'comment' = 'Feature table de risco cibernético com separação explícita entre sinais reais de Dia 0 e atributos pós-análise.'
    )
""")

print(f"{FEATURES_TABLE}: {spark.table(FEATURES_TABLE).count()} linhas gravadas.")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2 · Target Encoding Bayesiano (sem leakage), Estudo de Ablação e Calibração
# MAGIC
# MAGIC - **Split temporal estrito:** treino em Jan-Set/2026 (`train_df`) e teste out-of-time em Out-Dez/2026 (`test_df`).
# MAGIC - **Bayesian Target Encoding (taxa histórica suavizada):** calculado com validação cruzada out-of-fold dentro do treino (evitando overfitting) e aplicado ao teste usando apenas estatísticas do treino (`smoothing = 20`).
# MAGIC - **Ablação:** 6 modelos comparados no mesmo conjunto de teste, avaliando `ROC AUC`, `PR AUC` (vs prevalência), `Precision@50` (capacidade semanal do analista), `Precision@Top10%`, `Recall@Top10%`, `CISA KEV@Top10%` e `Brier Score`.
# MAGIC - **Calibração:** `CalibratedClassifierCV(method='sigmoid')` alinha as probabilidades previstas às frequências reais observadas.

# COMMAND ----------

import mlflow
import mlflow.sklearn
from mlflow.models import infer_signature
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.dummy import DummyClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import KFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

pdf = spark.table(FEATURES_TABLE).toPandas()

train_mask = (pdf["mes_publicacao"] <= 9).values
test_mask = (pdf["mes_publicacao"] >= 10).values

y_all = pdf["alvo_critical"].astype(int).values
y_train = y_all[train_mask]
y_test = y_all[test_mask]
kev_test = pdf.loc[test_mask, "eh_explorada_cisa_kev"].astype(int).values

prevalencia_teste = float(y_test.mean())
top10_k = max(1, int(round(len(y_test) * 0.10)))

print(
    f"Treino (Jan-Set): {train_mask.sum()} CVEs ({y_train.mean():.1%} CRITICAL) | "
    f"Teste (Out-Dez): {test_mask.sum()} CVEs ({prevalencia_teste:.1%} CRITICAL) | "
    f"Top 10% K={top10_k}"
)


def compute_oof_and_test_target_encoding(series_all, train_idx_mask, y_vec, smoothing=20.0):
    """Calcula target encoding Bayesiano out-of-fold no treino e treino-completo no teste."""
    result = np.zeros(len(series_all), dtype=float)
    train_positions = np.where(train_idx_mask)[0]
    test_positions = np.where(~train_idx_mask)[0]

    kf = KFold(n_splits=5, shuffle=True, random_state=42)
    for fit_rel, val_rel in kf.split(train_positions):
        fit_pos = train_positions[fit_rel]
        val_pos = train_positions[val_rel]
        result[val_pos] = bayesian_target_encode(
            series_all.iloc[fit_pos].tolist(),
            y_vec[fit_pos].tolist(),
            series_all.iloc[val_pos].tolist(),
            smoothing=smoothing,
        )

    result[test_positions] = bayesian_target_encode(
        series_all.iloc[train_positions].tolist(),
        y_vec[train_positions].tolist(),
        series_all.iloc[test_positions].tolist(),
        smoothing=smoothing,
    )
    return result


pdf["te_cna_crit_rate"] = compute_oof_and_test_target_encoding(pdf["source_identifier"], train_mask, y_all, smoothing=20.0)
pdf["te_cwe_crit_rate"] = compute_oof_and_test_target_encoding(pdf["cwe_principal"], train_mask, y_all, smoothing=20.0)
pdf["te_vendor_dia0_crit_rate"] = compute_oof_and_test_target_encoding(pdf["vendor_cna_dia0"], train_mask, y_all, smoothing=20.0)

train_df = pdf.loc[train_mask].copy()
test_df = pdf.loc[test_mask].copy()

kw_url_cols = [
    "qtd_referencias",
    "tamanho_descricao",
    "defasagem_anos",
    "flag_divulgacao_tardia",
    "flag_cwe_generico",
    "url_tem_github",
    "url_tem_exploit_poc",
    "url_tem_advisory",
    "kw_remoto_sem_auth",
    "kw_execucao_codigo",
    "kw_sql_injection",
    "kw_memoria",
    "kw_bypass_auth",
    "kw_web_cliente",
    "kw_versao_anterior",
    "kw_tipo_servidor",
    "kw_tipo_sistema",
    "kw_tipo_cms_plugin",
]
te_cols = ["te_cna_crit_rate", "te_cwe_crit_rate", "te_vendor_dia0_crit_rate"]
day0_num_cols = kw_url_cols + te_cols
day0_cat_cols = ["cwe_principal", "source_identifier", "vendor_cna_dia0"]
text_col = "descricao_en"
day0_feature_cols = day0_num_cols + day0_cat_cols + [text_col]


def build_logreg_pipeline(num_list, cat_list, include_text=False, balanced=False):
    transformers = []
    if num_list:
        transformers.append(("num", StandardScaler(), num_list))
    if cat_list:
        transformers.append(("cat", OneHotEncoder(handle_unknown="ignore", min_frequency=15), cat_list))
    if include_text:
        transformers.append(
            ("txt", TfidfVectorizer(max_features=1200, ngram_range=(1, 2), stop_words="english", min_df=5), text_col)
        )
    return Pipeline(
        steps=[
            ("prep", ColumnTransformer(transformers=transformers)),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced" if balanced else None,
                    C=1.0,
                    random_state=42,
                ),
            ),
        ]
    )


def evaluate_predictions(ordem, cenario, probs_test):
    pr_50 = precision_recall_at_k(y_test, probs_test, k=50)
    pr_top10 = precision_recall_at_k(y_test, probs_test, k=top10_k)
    kev_top10 = precision_recall_at_k(kev_test, probs_test, k=top10_k)
    roc = float(roc_auc_score(y_test, probs_test))
    prauc = float(average_precision_score(y_test, probs_test))
    brier = float(brier_score_loss(y_test, np.clip(probs_test, 0.0, 1.0)))
    return {
        "ordem": ordem,
        "cenario": cenario,
        "roc_auc": round(roc, 4),
        "pr_auc": round(prauc, 4),
        "lift_pr_auc": round(prauc / prevalencia_teste, 2) if prevalencia_teste > 0 else 0.0,
        "precision_at_50": pr_50["precision_at_k"],
        "recall_at_50": pr_50["recall_at_k"],
        "precision_top10_pct": pr_top10["precision_at_k"],
        "recall_top10_pct": pr_top10["recall_at_k"],
        "kev_top10_pct": kev_top10["recall_at_k"],
        "brier_score": round(brier, 4),
    }


ablation_rows = []

# 0. Prevalência (baseline aleatório analítico, sem viés de ordenação de empates)
dummy = DummyClassifier(strategy="prior")
dummy.fit(train_df[["te_cwe_crit_rate"]], y_train)
dummy_probs = dummy.predict_proba(test_df[["te_cwe_crit_rate"]])[:, 1]
ablation_rows.append(
    {
        "ordem": 0,
        "cenario": "0. Prevalência (Aleatório)",
        "roc_auc": 0.5,
        "pr_auc": round(prevalencia_teste, 4),
        "lift_pr_auc": 1.0,
        "precision_at_50": round(prevalencia_teste, 4),
        "recall_at_50": round(min(50, len(y_test)) / len(y_test), 4),
        "precision_top10_pct": round(prevalencia_teste, 4),
        "recall_top10_pct": round(top10_k / len(y_test), 4),
        "kev_top10_pct": round(top10_k / len(y_test), 4),
        "brier_score": round(float(brier_score_loss(y_test, dummy_probs)), 4),
    }
)

# 1. Só CWE
m_cwe = build_logreg_pipeline(["te_cwe_crit_rate"], ["cwe_principal"], include_text=False)
m_cwe.fit(train_df[["te_cwe_crit_rate", "cwe_principal"]], y_train)
ablation_rows.append(
    evaluate_predictions(1, "1. Só CWE (Dia 0)", m_cwe.predict_proba(test_df[["te_cwe_crit_rate", "cwe_principal"]])[:, 1])
)

# 2. Só palavras-chave + URLs Dia 0
m_kw = build_logreg_pipeline(kw_url_cols, [], include_text=False)
m_kw.fit(train_df[kw_url_cols], y_train)
ablation_rows.append(evaluate_predictions(2, "2. Só Palavras-chave + URLs (Dia 0)", m_kw.predict_proba(test_df[kw_url_cols])[:, 1]))

# 3. Só CNA + Vendor CNA (Bayesian Dia 0)
cna_vendor_cols = ["te_cna_crit_rate", "te_vendor_dia0_crit_rate", "source_identifier", "vendor_cna_dia0"]
m_cna = build_logreg_pipeline(["te_cna_crit_rate", "te_vendor_dia0_crit_rate"], ["source_identifier", "vendor_cna_dia0"], include_text=False)
m_cna.fit(train_df[cna_vendor_cols], y_train)
ablation_rows.append(evaluate_predictions(3, "3. Só CNA + Vendor CNA (Dia 0)", m_cna.predict_proba(test_df[cna_vendor_cols])[:, 1]))

# 4. Modelo Completo Dia 0 (Calibrado - Produção)
base_day0 = build_logreg_pipeline(day0_num_cols, day0_cat_cols, include_text=True, balanced=False)
base_day0.fit(train_df[day0_feature_cols], y_train)
raw_day0_probs = base_day0.predict_proba(test_df[day0_feature_cols])[:, 1]

calibrated_day0 = CalibratedClassifierCV(
    estimator=build_logreg_pipeline(day0_num_cols, day0_cat_cols, include_text=True, balanced=False),
    method="sigmoid",
    cv=5,
)
calibrated_day0.fit(train_df[day0_feature_cols], y_train)
cal_day0_probs = calibrated_day0.predict_proba(test_df[day0_feature_cols])[:, 1]
prod_eval = evaluate_predictions(4, "4. Completo Dia 0 (Calibrado - Produção)", cal_day0_probs)
ablation_rows.append(prod_eval)

# 5. Referência Pós-Análise (inclui qtd_cpes_afetados para comparar se CPE pós-análise agrega)
post_num_cols = day0_num_cols + ["qtd_cpes_afetados"]
post_cols = post_num_cols + day0_cat_cols + [text_col]
m_post = CalibratedClassifierCV(
    estimator=build_logreg_pipeline(post_num_cols, day0_cat_cols, include_text=True, balanced=False),
    method="sigmoid",
    cv=5,
)
m_post.fit(train_df[post_cols], y_train)
ablation_rows.append(
    evaluate_predictions(5, "5. Completo + CPE Pós-Análise (Referência)", m_post.predict_proba(test_df[post_cols])[:, 1])
)

ablation_pdf = pd.DataFrame(ablation_rows)
display(ablation_pdf)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3 · Intervalos de Confiança (Bootstrap 95%), Curva de Calibração e Registro no MLflow / Unity Catalog

# COMMAND ----------

rng = np.random.default_rng(42)
boot_roc, boot_pr, boot_p10, boot_p50 = [], [], [], []
n_test = len(y_test)

for _ in range(500):
    idx = rng.integers(0, n_test, size=n_test)
    yt = y_test[idx]
    yp = cal_day0_probs[idx]
    if yt.sum() == 0 or yt.sum() == n_test:
        continue
    boot_roc.append(roc_auc_score(yt, yp))
    boot_pr.append(average_precision_score(yt, yp))
    boot_p10.append(precision_recall_at_k(yt, yp, k=top10_k)["precision_at_k"])
    boot_p50.append(precision_recall_at_k(yt, yp, k=50)["precision_at_k"])

ci_metrics = {
    "roc_auc_ci_low": float(np.percentile(boot_roc, 2.5)),
    "roc_auc_ci_high": float(np.percentile(boot_roc, 97.5)),
    "pr_auc_ci_low": float(np.percentile(boot_pr, 2.5)),
    "pr_auc_ci_high": float(np.percentile(boot_pr, 97.5)),
    "precision_top10_ci_low": float(np.percentile(boot_p10, 2.5)),
    "precision_top10_ci_high": float(np.percentile(boot_p10, 97.5)),
    "precision_at_50_ci_low": float(np.percentile(boot_p50, 2.5)),
    "precision_at_50_ci_high": float(np.percentile(boot_p50, 97.5)),
}

# Tabela de calibração em 5 faixas no teste out-of-time
cal_df = pd.DataFrame({"prob": cal_day0_probs, "y": y_test})
cal_df["faixa_calibracao"] = pd.cut(
    cal_df["prob"],
    bins=[-0.001, 0.05, 0.12, 0.25, 0.45, 1.001],
    labels=["01 · 0% a 5%", "02 · 5% a 12%", "03 · 12% a 25%", "04 · 25% a 45%", "05 · 45% a 100%"],
)
calibration_pdf = (
    cal_df.groupby("faixa_calibracao", observed=False)
    .agg(
        qtd_cves=("y", "count"),
        prob_media_prevista=("prob", "mean"),
        taxa_real_critical=("y", "mean"),
    )
    .reset_index()
)
calibration_pdf["prob_media_prevista"] = calibration_pdf["prob_media_prevista"].fillna(0.0).round(4)
calibration_pdf["taxa_real_critical"] = calibration_pdf["taxa_real_critical"].fillna(0.0).round(4)
calibration_pdf["faixa_calibracao"] = calibration_pdf["faixa_calibracao"].astype(str)
display(calibration_pdf)

# Limiares operacionais calibrados (alinhados à prevalência real de 9,4% - 15,4%)
P1_THRESHOLD = 0.30
P2_THRESHOLD = 0.12

test_preds_p1 = (cal_day0_probs >= P1_THRESHOLD).astype(int)
brier_raw = float(brier_score_loss(y_test, raw_day0_probs))

all_metrics = {
    "roc_auc": prod_eval["roc_auc"],
    "pr_auc": prod_eval["pr_auc"],
    "lift_pr_auc": prod_eval["lift_pr_auc"],
    "precision_at_50": prod_eval["precision_at_50"],
    "recall_at_50": prod_eval["recall_at_50"],
    "precision_top10_pct": prod_eval["precision_top10_pct"],
    "recall_top10_pct": prod_eval["recall_top10_pct"],
    "kev_top10_pct": prod_eval["kev_top10_pct"],
    "brier_score_raw": round(brier_raw, 4),
    "brier_score_calibrado": prod_eval["brier_score"],
    "precision_p1": round(float(precision_score(y_test, test_preds_p1, zero_division=0)), 4),
    "recall_p1": round(float(recall_score(y_test, test_preds_p1, zero_division=0)), 4),
    "f1_p1": round(float(f1_score(y_test, test_preds_p1, zero_division=0)), 4),
    **{k: round(v, 4) for k, v in ci_metrics.items()},
}

user_email = spark.sql("SELECT current_user()").first()[0]
mlflow.set_experiment(f"/Users/{user_email}/cyber-risk-prioritization")

sample_X = test_df[day0_feature_cols].head(5).copy()
sample_proba = calibrated_day0.predict_proba(sample_X)
signature = infer_signature(sample_X, sample_proba)

modelo_nome = UC_MODEL_NAME
modelo_versao = "run_artifact"

with mlflow.start_run(run_name="day0_calibrated_logreg_ablation_2026") as run:
    mlflow.log_params(
        {
            "model_type": "CalibratedLogisticRegression_sigmoid_cv5",
            "feature_scope": "day0_only_no_cvss_no_cpe_no_nist_tags",
            "split_strategy": "out_of_time_jan_sep_vs_oct_dec_2026",
            "target_encoding": "bayesian_oof_smoothing_20",
            "train_rows": int(len(train_df)),
            "test_rows": int(len(test_df)),
            "tfidf_max_features": 1200,
            "p1_threshold_calibrated": P1_THRESHOLD,
            "p2_threshold_calibrated": P2_THRESHOLD,
        }
    )
    mlflow.log_metrics(all_metrics)
    mlflow.log_table(data=ablation_pdf, artifact_file="ablation_study.json")
    mlflow.log_table(data=calibration_pdf, artifact_file="calibration_curve.json")

    model_info = mlflow.sklearn.log_model(
        sk_model=calibrated_day0,
        artifact_path="model",
        signature=signature,
        input_example=sample_X,
    )
    mlflow_run_id = run.info.run_id

    # Tenta registrar o modelo versionado no Unity Catalog com fallback limpo se indisponível
    try:
        mlflow.set_registry_uri("databricks-uc")
        reg = mlflow.register_model(model_uri=model_info.model_uri, name=UC_MODEL_NAME)
        modelo_versao = str(reg.version)
        print(f"Modelo registrado no Unity Catalog: {UC_MODEL_NAME} v{modelo_versao}")
    except Exception as reg_exc:
        modelo_versao = f"run:{mlflow_run_id[:8]}"
        print(f"Aviso: registro UC indisponível ({type(reg_exc).__name__}: {reg_exc}). Mantendo artefato no run {mlflow_run_id}.")

for nome, valor in all_metrics.items():
    print(f"{nome:<26}: {valor:.4f}")
print(f"MLflow run_id             : {mlflow_run_id} | modelo: {modelo_nome} v{modelo_versao}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4 · Explicabilidade local por CVE (`fatores_risco_top_tokens`)

# COMMAND ----------

feature_names = base_day0.named_steps["prep"].get_feature_names_out()
coefs = base_day0.named_steps["clf"].coef_[0]

clean_labels = []
for raw_name in feature_names:
    if raw_name.startswith("txt__"):
        clean_labels.append(raw_name.replace("txt__", ""))
    elif raw_name.startswith("cat__cwe_principal_"):
        clean_labels.append(raw_name.replace("cat__cwe_principal_", ""))
    elif raw_name.startswith("cat__source_identifier_"):
        clean_labels.append("CNA:" + raw_name.replace("cat__source_identifier_", "").split("@")[0])
    elif raw_name.startswith("cat__vendor_cna_dia0_"):
        clean_labels.append("Vendor:" + raw_name.replace("cat__vendor_cna_dia0_", ""))
    elif raw_name.startswith("num__"):
        clean_labels.append(raw_name.replace("num__", ""))
    else:
        clean_labels.append(raw_name)
clean_labels = np.array(clean_labels)

X_all = base_day0.named_steps["prep"].transform(pdf[day0_feature_cols])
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
# MAGIC ## 5 · Gravação das tabelas Gold de ML (scoring calibrado, ablação e calibração)

# COMMAND ----------

all_probs = calibrated_day0.predict_proba(pdf[day0_feature_cols])[:, 1]

scoring_pdf = pd.DataFrame(
    {
        "cve_id": pdf["cve_id"],
        "severidade_fatia": pdf["severidade_fatia"],
        "mes_publicacao": pdf["mes_publicacao"].astype(int),
        "conjunto_validacao": np.where(train_mask, "treino_jan_set", "teste_out_dez"),
        "eh_explorada_cisa_kev": pdf["eh_explorada_cisa_kev"].astype(bool),
        "vendor_principal": pdf["vendor_principal"],
        "vendor_cna_dia0": pdf["vendor_cna_dia0"],
        "produto_principal": pdf["produto_principal"],
        "cwe_principal": pdf["cwe_principal"],
        "prob_critical": np.round(all_probs, 4),
        "faixa_prioridade": np.where(
            all_probs >= P1_THRESHOLD,
            "P1 - Urgente",
            np.where(all_probs >= P2_THRESHOLD, "P2 - Alta", "P3 - Monitorar"),
        ),
        "fatores_risco_top_tokens": top_factors_list,
        "modelo_nome": modelo_nome,
        "modelo_versao": modelo_versao,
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

(
    spark.createDataFrame(ablation_pdf)
    .withColumn("modelo_versao", F.lit(modelo_versao))
    .withColumn("mlflow_run_id", F.lit(mlflow_run_id))
    .withColumn("_gerado_em", F.current_timestamp())
    .write.format("delta")
    .mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(ABLATION_TABLE)
)

(
    spark.createDataFrame(calibration_pdf)
    .withColumn("brier_score_calibrado", F.lit(prod_eval["brier_score"]))
    .withColumn("modelo_versao", F.lit(modelo_versao))
    .withColumn("mlflow_run_id", F.lit(mlflow_run_id))
    .withColumn("_gerado_em", F.current_timestamp())
    .write.format("delta")
    .mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(CALIBRATION_TABLE)
)

spark.sql(f"""
    ALTER TABLE {SCORING_TABLE}
    SET TBLPROPERTIES (
        'comment' = 'Priorização calibrada de risco crítico no Dia 0 (sem CVSS, CPE ou tags pós-análise), versionada no MLflow/Unity Catalog com explicabilidade local.'
    )
""")

display(
    spark.sql(f"""
        SELECT cve_id, prob_critical, faixa_prioridade, severidade_fatia, vendor_cna_dia0, fatores_risco_top_tokens, modelo_versao
        FROM {SCORING_TABLE}
        WHERE conjunto_validacao = 'teste_out_dez'
        ORDER BY prob_critical DESC
        LIMIT 10
    """)
)
