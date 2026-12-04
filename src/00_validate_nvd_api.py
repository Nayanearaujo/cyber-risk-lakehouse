# Databricks notebook source
# MAGIC %md
# MAGIC # 00 · Validação de conectividade com a API NVD / NIST
# MAGIC Confirma o acesso à API NVD v2 dentro do Databricks Free Edition usando a chave armazenada no Databricks Secret Scope (`cyber-risk` / `nvd_api_key`).
# MAGIC
# MAGIC Aviso exigido pelos Termos de Uso da NIST:
# MAGIC *This product uses the NVD API but is not endorsed or certified by the NVD.*

# COMMAND ----------

import requests

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SECRET_SCOPE = "cyber-risk"
SECRET_KEY = "nvd_api_key"

api_key = dbutils.secrets.get(scope=SECRET_SCOPE, key=SECRET_KEY)
assert api_key and len(api_key) >= 16, "Secret nvd_api_key vazio ou inválido"
print("Secret carregado com sucesso via dbutils.secrets.get (valor mascarado pelo Databricks).")

# COMMAND ----------

headers = {
    "apiKey": api_key,
    "User-Agent": "cyber-risk-lakehouse/1.0",
}

for severidade in ("CRITICAL", "HIGH"):
    params = {
        "pubStartDate": "2026-01-01T00:00:00.000",
        "pubEndDate": "2026-01-31T23:59:59.999",
        "cvssV3Severity": severidade,
        "resultsPerPage": 1,
    }
    response = requests.get(API_URL, params=params, headers=headers, timeout=60)
    response.raise_for_status()
    payload = response.json()
    print(f"2026-01 | {severidade:<8} | HTTP {response.status_code} | totalResults={payload['totalResults']}")
