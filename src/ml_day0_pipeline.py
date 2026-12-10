"""Funções modulares de Feature Engineering Dia 0, ablação, calibração e MLOps (MLflow/UC)."""
import mlflow
import mlflow.sklearn
import numpy as np
import pandas as pd
from mlflow.models import infer_signature
from pyspark.sql import functions as F
from scipy import sparse
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.dummy import DummyClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    roc_auc_score,
)
from sklearn.model_selection import KFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from pipeline_rules import bayesian_target_encode, decide_ml_execution, precision_recall_at_k

KW_URL_COLS = [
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
TE_COLS = ["te_cna_crit_rate", "te_cwe_crit_rate", "te_vendor_dia0_crit_rate"]
DAY0_NUM_COLS = KW_URL_COLS + TE_COLS
DAY0_CAT_COLS = ["cwe_principal", "source_identifier", "vendor_cna_dia0"]
TEXT_COL = "descricao_en"
DAY0_FEATURE_COLS = DAY0_NUM_COLS + DAY0_CAT_COLS + [TEXT_COL]

P1_THRESHOLD = 0.30
P2_THRESHOLD = 0.12


def check_should_run_ml(spark, mode, silver_table, scoring_table):
    """Consulta timestamps de frescor no Unity Catalog e decide se o ML deve rodar."""
    normalized = (mode or "nao").strip().lower()
    if normalized in ("nao", "sim"):
        return decide_ml_execution(normalized, None, None)

    silver_row = spark.table(silver_table).agg(F.max("_atualizado_na_silver").alias("ts")).first()
    silver_ts = silver_row["ts"] if silver_row is not None else None

    scoring_ts = None
    if spark.catalog.tableExists(scoring_table):
        sc_row = spark.table(scoring_table).agg(F.max("_pontuado_em").alias("ts")).first()
        scoring_ts = sc_row["ts"] if sc_row is not None else None

    return decide_ml_execution(normalized, silver_ts, scoring_ts)


def build_day0_feature_table(spark, silver_table, features_table):
    """Constrói e persiste a feature table de Dia 0 a partir da Silver válida."""
    silver = spark.table(silver_table).where("vuln_status NOT IN ('Rejected', 'Disputed')")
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
        "vendor_cna_dia0",
        "qtd_referencias",
        F.length(F.coalesce(F.col("descricao_en"), F.lit(""))).alias("tamanho_descricao"),
        F.coalesce(F.col("defasagem_anos"), F.lit(0)).cast("int").alias("defasagem_anos"),
        F.col("dq_divulgacao_tardia").cast("int").alias("flag_divulgacao_tardia"),
        F.col("dq_cwe_generico").cast("int").alias("flag_cwe_generico"),
        F.col("url_tem_github").cast("int").alias("url_tem_github"),
        F.col("url_tem_exploit_poc").cast("int").alias("url_tem_exploit_poc"),
        F.col("url_tem_advisory").cast("int").alias("url_tem_advisory"),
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
        "vendor_principal",
        "produto_principal",
        "qtd_cpes_afetados",
        F.current_timestamp().alias("_gerado_em"),
    )

    (
        features_df.write.format("delta")
        .mode("overwrite")
        .option("overwriteSchema", "true")
        .saveAsTable(features_table)
    )
    spark.sql(f"""
        ALTER TABLE {features_table}
        SET TBLPROPERTIES (
            'comment' = 'Feature table de risco cibernético com separação explícita entre sinais reais de Dia 0 e atributos pós-análise.'
        )
    """)
    return spark.table(features_table).toPandas()


def _compute_oof_and_test_te(series_all, train_idx_mask, y_vec, smoothing=20.0):
    result = np.zeros(len(series_all), dtype=float)
    train_pos = np.where(train_idx_mask)[0]
    test_pos = np.where(~train_idx_mask)[0]

    kf = KFold(n_splits=5, shuffle=True, random_state=42)
    for fit_rel, val_rel in kf.split(train_pos):
        fit_idx = train_pos[fit_rel]
        val_idx = train_pos[val_rel]
        result[val_idx] = bayesian_target_encode(
            series_all.iloc[fit_idx].tolist(),
            y_vec[fit_idx].tolist(),
            series_all.iloc[val_idx].tolist(),
            smoothing=smoothing,
        )

    result[test_pos] = bayesian_target_encode(
        series_all.iloc[train_pos].tolist(),
        y_vec[train_pos].tolist(),
        series_all.iloc[test_pos].tolist(),
        smoothing=smoothing,
    )
    return result


def add_oof_target_encoding(pdf, train_mask, y_all, smoothing=20.0):
    """Adiciona taxas Bayesianas out-of-fold sem vazamento para CNA, CWE e vendor Dia 0."""
    pdf["te_cna_crit_rate"] = _compute_oof_and_test_te(pdf["source_identifier"], train_mask, y_all, smoothing)
    pdf["te_cwe_crit_rate"] = _compute_oof_and_test_te(pdf["cwe_principal"], train_mask, y_all, smoothing)
    pdf["te_vendor_dia0_crit_rate"] = _compute_oof_and_test_te(pdf["vendor_cna_dia0"], train_mask, y_all, smoothing)
    return pdf


def build_logreg_pipeline(num_list, cat_list, include_text=False, balanced=False):
    """Monta pipeline scikit-learn com pré-processamento e Regressão Logística."""
    transformers = []
    if num_list:
        transformers.append(("num", StandardScaler(), num_list))
    if cat_list:
        transformers.append(("cat", OneHotEncoder(handle_unknown="ignore", min_frequency=15), cat_list))
    if include_text:
        transformers.append(
            ("txt", TfidfVectorizer(max_features=1200, ngram_range=(1, 2), stop_words="english", min_df=5), TEXT_COL)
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


def evaluate_predictions(ordem, cenario, y_test, kev_test, probs_test, prevalencia_teste, top10_k):
    """Calcula métricas de ranking e calibração no teste out-of-time."""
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


def run_ablation_study(train_df, test_df, y_train, y_test, kev_test):
    """Executa os 6 cenários de ablação out-of-time e retorna modelos, probabilidades e tabela."""
    prevalencia = float(y_test.mean())
    top10_k = max(1, int(round(len(y_test) * 0.10)))
    rows = []

    dummy = DummyClassifier(strategy="prior").fit(train_df[["te_cwe_crit_rate"]], y_train)
    dummy_probs = dummy.predict_proba(test_df[["te_cwe_crit_rate"]])[:, 1]
    rows.append(
        {
            "ordem": 0,
            "cenario": "0. Prevalência (Aleatório)",
            "roc_auc": 0.5,
            "pr_auc": round(prevalencia, 4),
            "lift_pr_auc": 1.0,
            "precision_at_50": round(prevalencia, 4),
            "recall_at_50": round(min(50, len(y_test)) / len(y_test), 4),
            "precision_top10_pct": round(prevalencia, 4),
            "recall_top10_pct": round(top10_k / len(y_test), 4),
            "kev_top10_pct": round(top10_k / len(y_test), 4),
            "brier_score": round(float(brier_score_loss(y_test, dummy_probs)), 4),
        }
    )

    m_cwe = build_logreg_pipeline(["te_cwe_crit_rate"], ["cwe_principal"]).fit(
        train_df[["te_cwe_crit_rate", "cwe_principal"]], y_train
    )
    rows.append(
        evaluate_predictions(
            1,
            "1. Só CWE (Dia 0)",
            y_test,
            kev_test,
            m_cwe.predict_proba(test_df[["te_cwe_crit_rate", "cwe_principal"]])[:, 1],
            prevalencia,
            top10_k,
        )
    )

    m_kw = build_logreg_pipeline(KW_URL_COLS, []).fit(train_df[KW_URL_COLS], y_train)
    rows.append(
        evaluate_predictions(
            2,
            "2. Só Palavras-chave + URLs (Dia 0)",
            y_test,
            kev_test,
            m_kw.predict_proba(test_df[KW_URL_COLS])[:, 1],
            prevalencia,
            top10_k,
        )
    )

    cna_cols = ["te_cna_crit_rate", "te_vendor_dia0_crit_rate", "source_identifier", "vendor_cna_dia0"]
    m_cna = build_logreg_pipeline(
        ["te_cna_crit_rate", "te_vendor_dia0_crit_rate"], ["source_identifier", "vendor_cna_dia0"]
    ).fit(train_df[cna_cols], y_train)
    rows.append(
        evaluate_predictions(
            3,
            "3. Só CNA + Vendor CNA (Dia 0)",
            y_test,
            kev_test,
            m_cna.predict_proba(test_df[cna_cols])[:, 1],
            prevalencia,
            top10_k,
        )
    )

    base_day0 = build_logreg_pipeline(DAY0_NUM_COLS, DAY0_CAT_COLS, include_text=True).fit(
        train_df[DAY0_FEATURE_COLS], y_train
    )
    raw_day0_probs = base_day0.predict_proba(test_df[DAY0_FEATURE_COLS])[:, 1]

    calibrated_day0 = CalibratedClassifierCV(
        estimator=build_logreg_pipeline(DAY0_NUM_COLS, DAY0_CAT_COLS, include_text=True),
        method="sigmoid",
        cv=5,
    ).fit(train_df[DAY0_FEATURE_COLS], y_train)
    cal_day0_probs = calibrated_day0.predict_proba(test_df[DAY0_FEATURE_COLS])[:, 1]
    prod_eval = evaluate_predictions(
        4, "4. Completo Dia 0 (Calibrado - Produção)", y_test, kev_test, cal_day0_probs, prevalencia, top10_k
    )
    rows.append(prod_eval)

    post_num_cols = DAY0_NUM_COLS + ["qtd_cpes_afetados"]
    post_cols = post_num_cols + DAY0_CAT_COLS + [TEXT_COL]
    m_post = CalibratedClassifierCV(
        estimator=build_logreg_pipeline(post_num_cols, DAY0_CAT_COLS, include_text=True),
        method="sigmoid",
        cv=5,
    ).fit(train_df[post_cols], y_train)
    rows.append(
        evaluate_predictions(
            5,
            "5. Completo + CPE Pós-Análise (Referência)",
            y_test,
            kev_test,
            m_post.predict_proba(test_df[post_cols])[:, 1],
            prevalencia,
            top10_k,
        )
    )

    return {
        "ablation_pdf": pd.DataFrame(rows),
        "prod_eval": prod_eval,
        "base_day0": base_day0,
        "calibrated_day0": calibrated_day0,
        "raw_day0_probs": raw_day0_probs,
        "cal_day0_probs": cal_day0_probs,
        "top10_k": top10_k,
    }


def compute_bootstrap_ci(y_test, probs, top10_k, n_boot=500, seed=42):
    """Calcula intervalos de confiança de 95% via Bootstrap para as métricas principais."""
    rng = np.random.default_rng(seed)
    boot_roc, boot_pr, boot_p10, boot_p50 = [], [], [], []
    n_test = len(y_test)

    for _ in range(n_boot):
        idx = rng.integers(0, n_test, size=n_test)
        yt, yp = y_test[idx], probs[idx]
        if yt.sum() == 0 or yt.sum() == n_test:
            continue
        boot_roc.append(roc_auc_score(yt, yp))
        boot_pr.append(average_precision_score(yt, yp))
        boot_p10.append(precision_recall_at_k(yt, yp, k=top10_k)["precision_at_k"])
        boot_p50.append(precision_recall_at_k(yt, yp, k=50)["precision_at_k"])

    return {
        "roc_auc_ci_low": round(float(np.percentile(boot_roc, 2.5)), 4),
        "roc_auc_ci_high": round(float(np.percentile(boot_roc, 97.5)), 4),
        "pr_auc_ci_low": round(float(np.percentile(boot_pr, 2.5)), 4),
        "pr_auc_ci_high": round(float(np.percentile(boot_pr, 97.5)), 4),
        "precision_top10_ci_low": round(float(np.percentile(boot_p10, 2.5)), 4),
        "precision_top10_ci_high": round(float(np.percentile(boot_p10, 97.5)), 4),
        "precision_at_50_ci_low": round(float(np.percentile(boot_p50, 2.5)), 4),
        "precision_at_50_ci_high": round(float(np.percentile(boot_p50, 97.5)), 4),
    }


def build_calibration_table(y_test, probs):
    """Agrupa probabilidades calibradas em 5 faixas para auditoria previsto vs observado."""
    cal_df = pd.DataFrame({"prob": probs, "y": y_test})
    cal_df["faixa_calibracao"] = pd.cut(
        cal_df["prob"],
        bins=[-0.001, 0.05, 0.12, 0.25, 0.45, 1.001],
        labels=["01 · 0% a 5%", "02 · 5% a 12%", "03 · 12% a 25%", "04 · 25% a 45%", "05 · 45% a 100%"],
    )
    out = (
        cal_df.groupby("faixa_calibracao", observed=False)
        .agg(
            qtd_cves=("y", "count"),
            prob_media_prevista=("prob", "mean"),
            taxa_real_critical=("y", "mean"),
        )
        .reset_index()
    )
    out["prob_media_prevista"] = out["prob_media_prevista"].fillna(0.0).round(4)
    out["taxa_real_critical"] = out["taxa_real_critical"].fillna(0.0).round(4)
    out["faixa_calibracao"] = out["faixa_calibracao"].astype(str)
    return out


def extract_local_explanations(base_model, pdf, feature_cols, top_n=3):
    """Calcula os principais fatores positivos por CVE (valor x coeficiente da Regressão Logística)."""
    feature_names = base_model.named_steps["prep"].get_feature_names_out()
    coefs = base_model.named_steps["clf"].coef_[0]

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

    X_all = base_model.named_steps["prep"].transform(pdf[feature_cols])
    X_all = X_all.tocsr() if sparse.issparse(X_all) else sparse.csr_matrix(X_all)

    explanations = []
    for i in range(X_all.shape[0]):
        start, end = X_all.indptr[i], X_all.indptr[i + 1]
        cols_idx = X_all.indices[start:end]
        contribs = X_all.data[start:end] * coefs[cols_idx]
        pos_mask = contribs > 0.05
        if np.any(pos_mask):
            pos_cols = cols_idx[pos_mask]
            best = pos_cols[np.argsort(contribs[pos_mask])[::-1][:top_n]]
            explanations.append(", ".join(clean_labels[best]))
        else:
            explanations.append("sem sinal forte")
    return explanations


def log_and_register_mlflow(
    spark, calibrated_model, train_len, test_df, all_metrics, ablation_pdf, calibration_pdf, uc_model_name
):
    """Registra parâmetros, métricas, tabelas, assinatura e modelo no MLflow / Unity Catalog."""
    user_email = spark.sql("SELECT current_user()").first()[0]
    mlflow.set_experiment(f"/Users/{user_email}/cyber-risk-prioritization")

    sample_x = test_df[DAY0_FEATURE_COLS].head(5).copy()
    signature = infer_signature(sample_x, calibrated_model.predict_proba(sample_x))

    with mlflow.start_run(run_name="day0_calibrated_logreg_ablation_2026") as run:
        mlflow.log_params(
            {
                "model_type": "CalibratedLogisticRegression_sigmoid_cv5",
                "feature_scope": "day0_only_no_cvss_no_cpe_no_nist_tags",
                "split_strategy": "out_of_time_jan_sep_vs_oct_dec_2026",
                "target_encoding": "bayesian_oof_smoothing_20",
                "train_rows": int(train_len),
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
            sk_model=calibrated_model,
            artifact_path="model",
            signature=signature,
            input_example=sample_x,
        )
        mlflow_run_id = run.info.run_id

        try:
            mlflow.set_registry_uri("databricks-uc")
            reg = mlflow.register_model(model_uri=model_info.model_uri, name=uc_model_name)
            modelo_versao = str(reg.version)
            print(f"Modelo registrado no Unity Catalog: {uc_model_name} v{modelo_versao}")
        except Exception as reg_exc:
            modelo_versao = f"run:{mlflow_run_id[:8]}"
            print(
                f"Aviso: registro UC indisponível ({type(reg_exc).__name__}: {reg_exc}). "
                f"Mantendo artefato no run {mlflow_run_id}."
            )
    return mlflow_run_id, modelo_versao


def save_ml_gold_tables(
    spark,
    pdf,
    train_mask,
    all_probs,
    top_factors,
    ablation_pdf,
    calibration_pdf,
    prod_eval,
    uc_model_name,
    modelo_versao,
    mlflow_run_id,
    scoring_table,
    ablation_table,
    calibration_table,
):
    """Persiste as tabelas Gold de scoring calibrado, ablação e calibração."""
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
            "fatores_risco_top_tokens": top_factors,
            "modelo_nome": uc_model_name,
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
        .saveAsTable(scoring_table)
    )
    (
        spark.createDataFrame(ablation_pdf)
        .withColumn("modelo_versao", F.lit(modelo_versao))
        .withColumn("mlflow_run_id", F.lit(mlflow_run_id))
        .withColumn("_gerado_em", F.current_timestamp())
        .write.format("delta")
        .mode("overwrite")
        .option("overwriteSchema", "true")
        .saveAsTable(ablation_table)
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
        .saveAsTable(calibration_table)
    )

    spark.sql(f"""
        ALTER TABLE {scoring_table}
        SET TBLPROPERTIES (
            'comment' = 'Priorização calibrada de risco crítico no Dia 0 (sem CVSS, CPE ou tags pós-análise), versionada no MLflow/Unity Catalog com explicabilidade local.'
        )
    """)
