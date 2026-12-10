# Databricks notebook source
# MAGIC %md
# MAGIC # 04 · Extensão opcional: Triagem calibrada no Dia 0 (MLflow + Unity Catalog)
# MAGIC
# MAGIC Orquestra o pipeline de ML chamando as funções modulares de `src/ml_day0_pipeline.py`:
# MAGIC - **`rodar_ml = nao` (padrão no Job):** encerra imediatamente sem custo de retreino/escrita.
# MAGIC - **`rodar_ml = auto`:** só retreina se a Silver foi alterada desde a última pontuação.
# MAGIC - **`rodar_ml = sim`:** força retreino completo (ablação, calibração, Bootstrap 95% e registro no Unity Catalog).

# COMMAND ----------

import sys
from pathlib import Path

from sklearn.metrics import brier_score_loss, f1_score, precision_score, recall_score

for _candidate in (Path.cwd(), Path.cwd() / "src"):
    if (_candidate / "ml_day0_pipeline.py").exists() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from ml_day0_pipeline import (
    DAY0_FEATURE_COLS,
    P1_THRESHOLD,
    add_oof_target_encoding,
    build_calibration_table,
    build_day0_feature_table,
    check_should_run_ml,
    compute_bootstrap_ci,
    extract_local_explanations,
    log_and_register_mlflow,
    run_ablation_study,
    save_ml_gold_tables,
)

SILVER_TABLE = "cyber_risk.silver.cves"
FEATURES_TABLE = "cyber_risk.gold.cves_features_ml"
SCORING_TABLE = "cyber_risk.gold.cves_priorizacao_risco"
ABLATION_TABLE = "cyber_risk.gold.ml_ablacao_experimentos"
CALIBRATION_TABLE = "cyber_risk.gold.ml_calibracao"
UC_MODEL_NAME = "cyber_risk.gold.modelo_triagem_cve_dia0"

# COMMAND ----------

dbutils.widgets.dropdown("rodar_ml", "nao", ["nao", "auto", "sim"])
MODO_ML = dbutils.widgets.get("rodar_ml").strip().lower()

deve_rodar, motivo = check_should_run_ml(spark, MODO_ML, SILVER_TABLE, SCORING_TABLE)
print(motivo)
if not deve_rodar:
    dbutils.notebook.exit(motivo)

# COMMAND ----------

pdf = build_day0_feature_table(spark, SILVER_TABLE, FEATURES_TABLE)
train_mask = (pdf["mes_publicacao"] <= 9).values
test_mask = (pdf["mes_publicacao"] >= 10).values
y_all = pdf["alvo_critical"].astype(int).values
y_train, y_test = y_all[train_mask], y_all[test_mask]
kev_test = pdf.loc[test_mask, "eh_explorada_cisa_kev"].astype(int).values

pdf = add_oof_target_encoding(pdf, train_mask, y_all, smoothing=20.0)
train_df, test_df = pdf.loc[train_mask].copy(), pdf.loc[test_mask].copy()

print(
    f"Treino (Jan-Set): {train_mask.sum()} CVEs ({y_train.mean():.1%} CRITICAL) | "
    f"Teste (Out-Dez): {test_mask.sum()} CVEs ({y_test.mean():.1%} CRITICAL)"
)

# COMMAND ----------

results = run_ablation_study(train_df, test_df, y_train, y_test, kev_test)
ablation_pdf = results["ablation_pdf"]
prod_eval = results["prod_eval"]
cal_probs = results["cal_day0_probs"]
display(ablation_pdf)

ci_metrics = compute_bootstrap_ci(y_test, cal_probs, results["top10_k"])
calibration_pdf = build_calibration_table(y_test, cal_probs)
display(calibration_pdf)

test_preds_p1 = (cal_probs >= P1_THRESHOLD).astype(int)
all_metrics = {
    "roc_auc": prod_eval["roc_auc"],
    "pr_auc": prod_eval["pr_auc"],
    "lift_pr_auc": prod_eval["lift_pr_auc"],
    "precision_at_50": prod_eval["precision_at_50"],
    "recall_at_50": prod_eval["recall_at_50"],
    "precision_top10_pct": prod_eval["precision_top10_pct"],
    "recall_top10_pct": prod_eval["recall_top10_pct"],
    "kev_top10_pct": prod_eval["kev_top10_pct"],
    "brier_score_raw": round(float(brier_score_loss(y_test, results["raw_day0_probs"])), 4),
    "brier_score_calibrado": prod_eval["brier_score"],
    "precision_p1": round(float(precision_score(y_test, test_preds_p1, zero_division=0)), 4),
    "recall_p1": round(float(recall_score(y_test, test_preds_p1, zero_division=0)), 4),
    "f1_p1": round(float(f1_score(y_test, test_preds_p1, zero_division=0)), 4),
    **ci_metrics,
}

mlflow_run_id, modelo_versao = log_and_register_mlflow(
    spark,
    results["calibrated_day0"],
    len(train_df),
    test_df,
    all_metrics,
    ablation_pdf,
    calibration_pdf,
    UC_MODEL_NAME,
)

for nome, valor in all_metrics.items():
    print(f"{nome:<26}: {valor:.4f}")
print(f"MLflow run_id             : {mlflow_run_id} | modelo: {UC_MODEL_NAME} v{modelo_versao}")

# COMMAND ----------

top_factors = extract_local_explanations(results["base_day0"], pdf, DAY0_FEATURE_COLS, top_n=3)
all_probs = results["calibrated_day0"].predict_proba(pdf[DAY0_FEATURE_COLS])[:, 1]

save_ml_gold_tables(
    spark,
    pdf,
    train_mask,
    all_probs,
    top_factors,
    ablation_pdf,
    calibration_pdf,
    prod_eval,
    UC_MODEL_NAME,
    modelo_versao,
    mlflow_run_id,
    SCORING_TABLE,
    ABLATION_TABLE,
    CALIBRATION_TABLE,
)

display(
    spark.sql(f"""
        SELECT cve_id, prob_critical, faixa_prioridade, severidade_fatia, vendor_cna_dia0, fatores_risco_top_tokens, modelo_versao
        FROM {SCORING_TABLE}
        WHERE conjunto_validacao = 'teste_out_dez'
        ORDER BY prob_critical DESC
        LIMIT 10
    """)
)
