"""Regras puras compartilhadas entre os notebooks do pipeline e os testes unitários.

Manter a lógica de negócio determinística em módulo Python puro permite que os
testes automatizados validem exatamente o mesmo código executado no Databricks.
"""
import hashlib
import json
import re
from collections import defaultdict

UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

GENERIC_CWES = {"NVD-CWE-Other", "NVD-CWE-noinfo"}
INVALID_VENDORS = {"", "*", "n/a", "na", "unspecified", "unknown", "none", "-"}


def extract_nvd_api_uuid(raw_secret):
    """Extrai o UUID oficial de 36 caracteres da chave NVD, removendo ruído invisível."""
    if not raw_secret:
        raise ValueError("Secret vazio: não foi possível extrair um UUID válido de 36 caracteres.")
    match = UUID_RE.search(str(raw_secret))
    if not match:
        raise ValueError("O segredo informado não contém um UUID válido de 36 caracteres.")
    return match.group(0)


def canonical_vuln_hash(document):
    """Calcula hash SHA-256 canônico da lista de vulnerabilidades para snapshots imutáveis."""
    encoded = json.dumps(
        document.get("vulnerabilities", []),
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def resolve_snapshot_action(existing_hash, new_hash, month, rev_tag):
    """Decide o nome de arquivo imutável na Landing sem sobrescrever snapshots anteriores."""
    if existing_hash is None:
        return "novo", f"mes={month:02d}.json"
    if existing_hash == new_hash:
        return "sem_alteracao", None
    return "revisao", f"mes={month:02d}_rev={rev_tag}.json"


def choose_cvss_v31_metric(metrics):
    """Prioriza CVSS v3.1 Primary (NIST) sobre Secondary (CNA) e retorna flags de DQ.

    Retorna tupla: (metrica_escolhida, dq_sem_cvss_v31, dq_apenas_cvss_secundario).
    """
    if not metrics:
        return None, True, False
    primary = next((m for m in metrics if m.get("type") == "Primary"), None)
    chosen = primary or metrics[0]
    score = (chosen.get("cvssData") or {}).get("baseScore")
    mtype = chosen.get("type")
    if score is None or mtype is None:
        return chosen, True, False
    return chosen, False, (mtype != "Primary")


def select_primary_cwe(raw_cwes):
    """Seleciona o primeiro CWE técnico específico, preservando todos os distintos."""
    seen = []
    for cwe in raw_cwes or []:
        cleaned = (cwe or "").strip()
        if cleaned and cleaned not in seen:
            seen.append(cleaned)
    specific = [c for c in seen if c not in GENERIC_CWES]
    if specific:
        return specific[0], ", ".join(seen), False
    todos = ", ".join(seen) if seen else "Sem CWE específico"
    return "Sem CWE específico", todos, True


def parse_cpe_23(cpe_uri):
    """Extrai (vendor_principal, produto_principal) de uma string CPE 2.3."""
    if not cpe_uri:
        return "nao_informado", "nao_informado"
    parts = str(cpe_uri).split(":")
    if len(parts) < 5:
        return "nao_informado", "nao_informado"
    vendor = parts[3].strip().lower()
    product = parts[4].strip().lower()
    return (
        vendor if vendor not in INVALID_VENDORS else "nao_informado",
        product if product not in INVALID_VENDORS else "nao_informado",
    )


def normalize_cna_vendor(raw_vendor):
    """Normaliza o fornecedor informado pela CNA no campo affected (disponível no Dia 0)."""
    cleaned = (raw_vendor or "").strip().lower()
    return cleaned if cleaned not in INVALID_VENDORS else "nao_informado"


def bayesian_target_encode(train_keys, train_y, apply_keys, smoothing=20.0):
    """Calcula target encoding suavizado exclusivamente sobre o treino (sem leakage).

    Formula: (soma_positivos + smoothing * media_global) / (contagem + smoothing).
    Chaves nunca vistas no treino recebem a media global do treino.
    """
    y_list = [float(v) for v in train_y]
    if not y_list:
        raise ValueError("Conjunto de treino vazio para target encoding.")
    prior = sum(y_list) / len(y_list)

    sums = defaultdict(float)
    counts = defaultdict(int)
    for key, target in zip(train_keys, y_list, strict=True):
        k = "nao_informado" if key is None else str(key)
        sums[k] += target
        counts[k] += 1

    encoded = []
    for key in apply_keys:
        k = "nao_informado" if key is None else str(key)
        n = counts.get(k, 0)
        if n == 0:
            encoded.append(round(prior, 6))
        else:
            val = (sums[k] + smoothing * prior) / (n + smoothing)
            encoded.append(round(val, 6))
    return encoded


def precision_recall_at_k(y_true, y_score, k):
    """Avalia capacidade operacional do analista (top-K): Precision@K, Recall@K e Lift@K."""
    pairs = sorted(zip(y_score, y_true, strict=True), key=lambda item: item[0], reverse=True)
    n = len(pairs)
    if n == 0 or k <= 0:
        return {"k": 0, "precision_at_k": 0.0, "recall_at_k": 0.0, "lift_at_k": 0.0}
    k_eff = min(int(k), n)
    total_pos = sum(int(y) for _, y in pairs)
    base_rate = total_pos / n if n > 0 else 0.0
    top_pos = sum(int(y) for _, y in pairs[:k_eff])
    precision = top_pos / k_eff
    recall = (top_pos / total_pos) if total_pos > 0 else 0.0
    lift = (precision / base_rate) if base_rate > 0 else 0.0
    return {
        "k": k_eff,
        "positives_in_k": top_pos,
        "precision_at_k": round(precision, 4),
        "recall_at_k": round(recall, 4),
        "lift_at_k": round(lift, 2),
    }


def decide_ml_execution(mode, silver_max_ts, scoring_max_ts):
    """Decide se o retreino de ML deve rodar com base no parâmetro rodar_ml e no frescor da Silver.

    Modos aceitos:
      - 'nao': nunca executa (padrão eficiente em custo no Job diário).
      - 'sim': força execução completa.
      - 'auto': executa apenas se a tabela de scoring ainda não existe ou se a Silver mudou desde a última pontuação.
    Retorna tupla (deve_executar: bool, motivo: str).
    """
    normalized = (mode or "nao").strip().lower()
    if normalized == "nao":
        return False, "ML ignorado por parâmetro (rodar_ml=nao)."
    if normalized == "sim":
        return True, "Retreino forçado por parâmetro (rodar_ml=sim)."
    if normalized == "auto":
        if scoring_max_ts is None:
            return True, "Modo auto: tabela de scoring ausente ou vazia; executando treino inicial."
        if silver_max_ts is not None and silver_max_ts > scoring_max_ts:
            return True, f"Modo auto: Silver atualizada ({silver_max_ts} > {scoring_max_ts}); retreinando."
        return False, f"Modo auto: sem alterações na Silver desde {scoring_max_ts}; retreino ignorado."
    raise ValueError(f"Valor inválido para rodar_ml: '{mode}'. Use 'nao', 'auto' ou 'sim'.")
