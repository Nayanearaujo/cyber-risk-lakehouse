# Databricks notebook source
# MAGIC %md
# MAGIC # 01 · Ingestão da camada Bronze (API NVD / NIST)
# MAGIC
# MAGIC Este notebook atende todas as severidades do projeto (`CRITICAL`, `HIGH` e `MEDIUM`) a partir de um único código parametrizado.
# MAGIC
# MAGIC Como os parâmetros funcionam:
# MAGIC - `severidade`: define a pasta da Landing, o checkpoint e a tabela Bronze de destino (ninguém escolhe caminhos à mão).
# MAGIC - `ano`: escolhe o ano de publicação das CVEs (por padrão `2026`, ano corrente).
# MAGIC - `extrair`: quando `sim`, consulta a API da NVD mês a mês em UTC e grava os JSONs na Landing; quando `nao`, pula a API e carrega apenas os arquivos já salvos.
# MAGIC
# MAGIC Aviso exigido pelos Termos de Uso da NIST:
# MAGIC *This product uses the NVD API but is not endorsed or certified by the NVD.*

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1 · Configuração das severidades e segurança da chave
# MAGIC
# MAGIC O dicionário `SEVERIDADES` garante que cada fatia tenha sua própria pasta na Landing, seu próprio checkpoint e sua própria tabela Delta na Bronze. Isso impede que uma severidade contamine o schema ou o progresso de leitura da outra.
# MAGIC
# MAGIC A chave da API nunca aparece no código: quando `extrair = sim`, ela é lida direto do Databricks Secret Scope (`cyber-risk` / `nvd_api_key`). Caso o scope não exista no workspace, a ingestão faz fallback automático para o modo público da API NVD (pausa de 20 s por chamada, respeitando o limite público de 5 requisições / 30 s mesmo com as 3 tasks em paralelo).

# COMMAND ----------

import json
import sys
import time
from datetime import datetime, timedelta, UTC
from pathlib import Path

import requests

# Garante import do módulo compartilhado src/pipeline_rules.py em execução no DAB ou notebook
for _candidate in (Path.cwd(), Path.cwd() / "src"):
    if (_candidate / "pipeline_rules.py").exists() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from pipeline_rules import (
    canonical_vuln_hash,
    extract_nvd_api_uuid,
    resolve_snapshot_action,
)

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SECRET_SCOPE = "cyber-risk"
SECRET_KEY = "nvd_api_key"

LANDING_ROOT = Path("/Volumes/cyber_risk/bronze/landing")
CHECKPOINT_ROOT = "/Volumes/cyber_risk/bronze/checkpoints"
PAGE_SIZE = 2000
REQUEST_DELAY_WITH_KEY = 1.5
REQUEST_DELAY_PUBLIC = 20.0

SEVERIDADES = {
    "CRITICAL": ("critical", "cves_critical_raw"),
    "HIGH": ("high", "cves_high_raw"),
    "MEDIUM": ("medium", "cves_medium_raw"),
}


def get_nvd_request_config():
    """Lê a chave da NVD no Databricks Secrets; se o scope não existir, usa modo público mais lento."""
    headers = {"User-Agent": "cyber-risk-lakehouse/1.0"}
    try:
        raw_secret = dbutils.secrets.get(scope=SECRET_SCOPE, key=SECRET_KEY)
        headers["apiKey"] = extract_nvd_api_uuid(raw_secret)
        return headers, REQUEST_DELAY_WITH_KEY
    except Exception as exc:
        print(
            f"Aviso: secret '{SECRET_SCOPE}/{SECRET_KEY}' indisponível ({type(exc).__name__}). "
            f"Usando modo público da API NVD (pausa de {REQUEST_DELAY_PUBLIC}s por chamada)."
        )
        return headers, REQUEST_DELAY_PUBLIC


# COMMAND ----------

# MAGIC %md
# MAGIC ## 2 · Janelas mensais em UTC e paginação segura
# MAGIC
# MAGIC A API NVD v2 aceita intervalos de no máximo 120 dias por consulta e devolve até 2.000 CVEs por página.
# MAGIC Por isso, fatiar mês a mês em UTC (do primeiro instante ao último milissegundo) mantém todas as consultas dentro do limite e evita sobreposição na virada de mês.
# MAGIC
# MAGIC No ano atual (`2026`), o código consulta apenas até o mês corrente e limita o último dia ao horário UTC atual, para nunca pedir datas futuras.
# MAGIC
# MAGIC Entre chamadas, há uma pausa educada de 1,5 segundo com chave (ou 20 segundos no modo público sem chave, mantendo as 3 tasks paralelas abaixo do limite público de 5 requisições a cada 30 segundos, além de tentativa automática em caso de HTTP 429 ou 5xx).

# COMMAND ----------

def month_window_utc(year, month, now_utc):
    start = datetime(year, month, 1, tzinfo=UTC)
    next_month = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
    end_of_month = next_month - timedelta(milliseconds=1)
    end = min(end_of_month, now_utc) if (year == now_utc.year and month == now_utc.month) else end_of_month
    return (
        start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        end.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3],
    )


def request_with_retry(session, params, headers, max_retries=4):
    for attempt in range(1, max_retries + 1):
        response = session.get(API_URL, params=params, headers=headers, timeout=60)
        if response.status_code == 200:
            return response.json()
        if response.status_code in (429, 500, 502, 503, 504) and attempt < max_retries:
            wait = attempt * 6
            print(f"HTTP {response.status_code} na tentativa {attempt}; aguardando {wait}s...")
            time.sleep(wait)
            continue
        msg = response.headers.get("message", response.text[:200])
        raise RuntimeError(f"Erro HTTP {response.status_code} na NVD: {msg}")
    raise RuntimeError("Limite de tentativas excedido ao consultar a API NVD.")


def fetch_month(session, headers, severidade, year, month, now_utc, delay_seconds):
    start_str, end_str = month_window_utc(year, month, now_utc)
    all_items = []
    start_index = 0
    total_results = None

    while True:
        params = {
            "pubStartDate": start_str,
            "pubEndDate": end_str,
            "cvssV3Severity": severidade,
            "resultsPerPage": PAGE_SIZE,
            "startIndex": start_index,
        }
        payload = request_with_retry(session, params, headers)
        if total_results is None:
            total_results = int(payload["totalResults"])

        page_items = payload.get("vulnerabilities", [])
        all_items.extend(page_items)
        start_index += len(page_items)

        if start_index >= total_results or not page_items:
            break
        time.sleep(delay_seconds)

    if len(all_items) != total_results:
        raise ValueError(
            f"Divergência na reconciliação de {year}-{month:02d} ({severidade}): "
            f"recebidos {len(all_items)} vs totalResults={total_results}"
        )

    document = {
        "source": "NVD API 2.0",
        "severidade": severidade,
        "ano": year,
        "mes": month,
        "janelaInicioUtc": start_str,
        "janelaFimUtc": end_str,
        "totalResults": total_results,
        "extractedAtUtc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "vulnerabilities": all_items,
    }
    return document, total_results


# COMMAND ----------

# MAGIC %md
# MAGIC ## 3 · Extração para a Landing com conferência contra a API
# MAGIC
# MAGIC Cada mês gera um arquivo JSON na pasta `landing/<severidade>/ano=<ano>/mes=<MM>.json`.
# MAGIC O conteúdo de cada CVE dentro de `vulnerabilities` é preservado exatamente como veio da NVD.
# MAGIC Ao final, o notebook mostra o resumo mensal e o total anual conferido contra `totalResults`. Se qualquer mês falhar, o notebook interrompe com erro para não carregar dados parciais sem aviso.

# COMMAND ----------

def _latest_month_file(year_dir, month):
    candidates = sorted(year_dir.glob(f"mes={month:02d}*.json"))
    return candidates[-1] if candidates else None


def extract_year_to_landing(severidade, year):
    folder, _ = SEVERIDADES[severidade]
    headers, delay_seconds = get_nvd_request_config()
    now_utc = datetime.now(UTC)
    if year > now_utc.year:
        raise ValueError(f"Ano {year} está no futuro em relação à data UTC atual ({now_utc.year}).")

    last_month = now_utc.month if year == now_utc.year else 12
    failures = []
    total_ano = 0
    novos_arquivos = 0
    rev_tag = now_utc.strftime("%Y%m%dT%H%M%SZ")
    year_dir = LANDING_ROOT / folder / f"ano={year}"

    with requests.Session() as session:
        for month in range(1, last_month + 1):
            period = f"{year}-{month:02d}"
            try:
                document, expected = fetch_month(
                    session, headers, severidade, year, month, now_utc, delay_seconds
                )
                new_hash = canonical_vuln_hash(document)
                latest_existing = _latest_month_file(year_dir, month) if year_dir.exists() else None
                old_hash = (
                    canonical_vuln_hash(json.loads(latest_existing.read_text(encoding="utf-8")))
                    if latest_existing is not None
                    else None
                )
                action, filename = resolve_snapshot_action(old_hash, new_hash, month, rev_tag)

                if filename is not None:
                    year_dir.mkdir(parents=True, exist_ok=True)
                    target_file = year_dir / filename
                    target_file.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
                    novos_arquivos += 1
                    acao = f"{action} ({filename})"
                else:
                    acao = f"sem alteração ({latest_existing.name})"

                total_ano += expected
                print(f"{period} | {severidade:<8} | {expected:>5} CVEs | {acao}")
                time.sleep(delay_seconds)
            except Exception as error:
                failures.append(f"{period}: {error}")

    if failures:
        raise RuntimeError("Extração incompleta na Landing:\n" + "\n".join(failures))

    print(f"Total conferido na Landing ({severidade} / {year}): {total_ano} CVEs | novos arquivos: {novos_arquivos}")
    return total_ano


# COMMAND ----------

# MAGIC %md
# MAGIC ## 4 · Carga incremental na Bronze via Auto Loader
# MAGIC
# MAGIC O Auto Loader lê somente arquivos novos na pasta da severidade escolhida e grava uma linha por arquivo mensal na tabela Delta da Bronze, preservando o array `vulnerabilities` intacto para a Silver.
# MAGIC
# MAGIC A opção `cloudFiles.schemaEvolutionMode = rescue` protege a carga contra campos novos que a NIST possa incluir no futuro, guardando qualquer atributo inesperado em `_rescued_data` sem derrubar o pipeline.
# MAGIC
# MAGIC Ao rodar novamente com os mesmos arquivos e o mesmo checkpoint, o esperado é **0 linhas novas** (idempotência).

# COMMAND ----------

def ensure_bronze_structure():
    """Garante catálogo, schema e volumes da Bronze com IF NOT EXISTS (seguro para tasks paralelas)."""
    for stmt in (
        "CREATE CATALOG IF NOT EXISTS cyber_risk",
        "CREATE SCHEMA IF NOT EXISTS cyber_risk.bronze",
        "CREATE VOLUME IF NOT EXISTS cyber_risk.bronze.landing",
        "CREATE VOLUME IF NOT EXISTS cyber_risk.bronze.checkpoints",
    ):
        try:
            spark.sql(stmt)
        except Exception as exc:
            if "ALREADY_EXISTS" not in str(exc).upper():
                raise


def load_bronze(severidade):
    folder, table = SEVERIDADES[severidade]
    landing_path = f"/Volumes/cyber_risk/bronze/landing/{folder}"
    checkpoint_path = f"{CHECKPOINT_ROOT}/{table}"
    target_table = f"cyber_risk.bronze.{table}"
    before = spark.table(target_table).count() if spark.catalog.tableExists(target_table) else 0

    documents = (
        spark.readStream.format("cloudFiles")
        .option("cloudFiles.format", "json")
        .option("cloudFiles.schemaLocation", f"{checkpoint_path}/_schema")
        .option("cloudFiles.schemaEvolutionMode", "rescue")
        .option("cloudFiles.partitionColumns", "ano")
        .option("cloudFiles.inferColumnTypes", "true")
        .option("multiLine", "true")
        .load(landing_path)
        .selectExpr("*", "_metadata.file_path AS _source_file", "current_timestamp() AS _ingested_at")
    )

    query = (
        documents.writeStream.format("delta")
        .outputMode("append")
        .option("checkpointLocation", checkpoint_path)
        .trigger(availableNow=True)
        .toTable(target_table)
    )
    query.awaitTermination()

    after = spark.table(target_table).count()
    print(f"{target_table}: {after - before} linhas novas (total na tabela: {after} arquivos)")
    return target_table


# COMMAND ----------

# MAGIC %md
# MAGIC ## 5 · Parâmetros e execução
# MAGIC
# MAGIC No uso manual, `extrair` vem como `sim` para facilitar a primeira carga. No Job do bundle, `extrair` vem como `nao` no nível do Job para reprocessar com segurança sem repetir chamadas desnecessárias à API.

# COMMAND ----------

dbutils.widgets.dropdown("severidade", "CRITICAL", list(SEVERIDADES))
dbutils.widgets.text("ano", "2026")
dbutils.widgets.dropdown("extrair", "sim", ["sim", "nao"])

SEVERIDADE = dbutils.widgets.get("severidade").strip().upper()
ANO = int(dbutils.widgets.get("ano").strip())
EXTRAIR = dbutils.widgets.get("extrair").strip().lower() == "sim"

if SEVERIDADE not in SEVERIDADES:
    raise ValueError(f"Severidade inválida: {SEVERIDADE}. Use uma de {list(SEVERIDADES)}.")

print(f"severidade={SEVERIDADE} ano={ANO} extrair={EXTRAIR}")

# COMMAND ----------

ensure_bronze_structure()

if EXTRAIR:
    extract_year_to_landing(SEVERIDADE, ANO)
else:
    folder, _ = SEVERIDADES[SEVERIDADE]
    existing_files = list((LANDING_ROOT / folder).glob("ano=*/*.json")) if (LANDING_ROOT / folder).exists() else []
    if not existing_files:
        raise FileNotFoundError(
            f"Nenhum arquivo JSON encontrado em {LANDING_ROOT / folder}. "
            "Na primeira carga em um workspace novo, execute com --params ano=2026,extrair=sim."
        )

target_table = load_bronze(SEVERIDADE)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6 · Conferência da Bronze contra o `totalResults` informado pela API
# MAGIC
# MAGIC Confere se cada arquivo mensal carregado na Bronze preserva exatamente o mesmo número de CVEs em `size(vulnerabilities)` que a API informou em `totalResults`, sem dados perdidos no `_rescued_data`.

# COMMAND ----------

display(
    spark.sql(f"""
        SELECT
            severidade,
            CAST(ano AS INT) AS ano,
            COUNT(*) AS arquivos,
            SUM(totalResults) AS total_api,
            SUM(size(vulnerabilities)) AS total_bronze,
            SUM(CASE WHEN totalResults = size(vulnerabilities) THEN 1 ELSE 0 END) AS meses_ok,
            SUM(CASE WHEN _rescued_data IS NOT NULL THEN 1 ELSE 0 END) AS linhas_com_rescued
        FROM {target_table}
        WHERE CAST(ano AS INT) = {ANO}
        GROUP BY severidade, CAST(ano AS INT)
    """)
)
