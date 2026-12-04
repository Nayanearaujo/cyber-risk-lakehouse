# Databricks notebook source
# MAGIC %md
# MAGIC # 00 · Validação de conectividade com a API NVD / NIST
# MAGIC Confirma o acesso à API NVD v2 dentro do Databricks Free Edition usando a chave armazenada no Databricks Secret Scope (`cyber-risk` / `nvd_api_key`).
# MAGIC
# MAGIC Aviso exigido pelos Termos de Uso da NIST:
# MAGIC *This product uses the NVD API but is not endorsed or certified by the NVD.*

# COMMAND ----------

import re

import requests

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SECRET_SCOPE = "cyber-risk"
SECRET_KEY = "nvd_api_key"
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

raw_secret = dbutils.secrets.get(scope=SECRET_SCOPE, key=SECRET_KEY)
match = UUID_RE.search(raw_secret)
if not match:
    raise ValueError(
        f"Secret '{SECRET_KEY}' sem UUID válido (tamanho={len(raw_secret)}). "
        "Esperado um UUID de 36 caracteres gerado após ativar o link da NIST."
    )
api_key = match.group(0)
print("Secret carregado com sucesso via dbutils.secrets.get (UUID válido, valor mascarado).")

# COMMAND ----------

headers = {
    "apiKey": api_key,
    "User-Agent": "cyber-risk-lakehouse/1.0",
}

for severidade in ("CRITICAL", "HIGH", "MEDIUM"):
    params = {
        "pubStartDate": "2026-01-01T00:00:00.000",
        "pubEndDate": "2026-01-31T23:59:59.999",
        "cvssV3Severity": severidade,
        "resultsPerPage": 1,
    }
    response = requests.get(API_URL, params=params, headers=headers, timeout=60)
    if response.status_code != 200:
        nvd_msg = response.headers.get("message", response.text[:200])
        raise RuntimeError(f"NVD retornou HTTP {response.status_code}: {nvd_msg}")
    payload = response.json()
    print(f"2026-01 | {severidade:<8} | HTTP {response.status_code} | totalResults={payload['totalResults']}")
