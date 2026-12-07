# Databricks notebook source
# MAGIC %md
# MAGIC # 00 · Validação de conectividade com a API NVD / NIST
# MAGIC Confirma o acesso à API NVD v2 dentro do Databricks Free Edition usando a chave armazenada no Databricks Secret Scope (`cyber-risk` / `nvd_api_key`), com fallback automático para modo público caso o scope não exista.
# MAGIC
# MAGIC Aviso exigido pelos Termos de Uso da NIST:
# MAGIC *This product uses the NVD API but is not endorsed or certified by the NVD.*

# COMMAND ----------

import sys
import time
from pathlib import Path

import requests

for _candidate in (Path.cwd(), Path.cwd() / "src"):
    if (_candidate / "pipeline_rules.py").exists() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from pipeline_rules import extract_nvd_api_uuid

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SECRET_SCOPE = "cyber-risk"
SECRET_KEY = "nvd_api_key"

headers = {"User-Agent": "cyber-risk-lakehouse/1.0"}
try:
    raw_secret = dbutils.secrets.get(scope=SECRET_SCOPE, key=SECRET_KEY)
    headers["apiKey"] = extract_nvd_api_uuid(raw_secret)
    delay_seconds = 1.5
    print("Secret carregado com sucesso via dbutils.secrets.get (UUID válido, valor mascarado).")
except Exception as exc:
    delay_seconds = 6.5
    print(
        f"Aviso: secret '{SECRET_SCOPE}/{SECRET_KEY}' indisponível ({type(exc).__name__}). "
        f"Validando conectividade em modo público (pausa de {delay_seconds}s)."
    )

# COMMAND ----------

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
    time.sleep(delay_seconds)
