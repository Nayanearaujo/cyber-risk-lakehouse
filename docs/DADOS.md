# Contratos de dados, regras de Data Quality e limites

## Granularidade das tabelas

| Tabela | Grão | Chave / Estratégia |
|---|---|---|
| `cyber_risk.bronze.cves_critical_raw` | 1 linha por snapshot mensal (`CRITICAL`) | Append via Auto Loader (`availableNow=True`) com snapshots imutáveis |
| `cyber_risk.bronze.cves_high_raw` | 1 linha por snapshot mensal (`HIGH`) | Append via Auto Loader (`availableNow=True`) com snapshots imutáveis |
| `cyber_risk.bronze.cves_medium_raw` | 1 linha por snapshot mensal (`MEDIUM`) | Append via Auto Loader (`availableNow=True`) com snapshots imutáveis |
| `cyber_risk.silver.cves` | 1 linha por CVE na revisão mais recente | `MERGE` por `cve_id` com `s.atualizado_em > t.atualizado_em` + CDF + evolução de schema |
| `cyber_risk.gold.cves_por_mes` | Mês UTC e severidade (com `status_maturidade_dado`) | `CREATE OR REPLACE TABLE` |
| `cyber_risk.gold.cves_por_cwe` | Fraqueza técnica (`cwe_principal`, CISA KEV e ponto cego) | `CREATE OR REPLACE TABLE` |
| `cyber_risk.gold.cves_por_vetor_ataque` | Vetor de ataque, privilégio e interação | `CREATE OR REPLACE TABLE` |
| `cyber_risk.gold.cves_por_vendor` | Fornecedor extraído do CPE 2.3 (`vendor_principal`) | `CREATE OR REPLACE TABLE` |
| `cyber_risk.gold.cves_cisa_kev_acao` | 1 linha por CVE com exploração ativa confirmada (CISA KEV) | `CREATE OR REPLACE TABLE` |
| `cyber_risk.gold.pipeline_observabilidade` | 1 linha por camada (Bronze, Silver, Gold) + indicadores de DQ | `CREATE OR REPLACE TABLE` |
| `cyber_risk.gold.cves_features_ml` | 1 linha por CVE válida (sinais Dia 0 + referência pós-análise) | `overwrite` com `overwriteSchema=true` |
| `cyber_risk.gold.cves_priorizacao_risco` | 1 linha por CVE válida (prob. calibrada, P1/P2/P3, `fatores_risco_top_tokens` e `modelo_versao`) | `overwrite` com rastreio por `mlflow_run_id` e `modelo_nome` |
| `cyber_risk.gold.ml_ablacao_experimentos` | 1 linha por cenário do estudo de ablação (6 cenários out-of-time) | `overwrite` |
| `cyber_risk.gold.ml_calibracao` | 1 linha por faixa de probabilidade calibrada (previsto vs real) | `overwrite` |

## Decisões tomadas a partir do dado real de 2026

### 1. Seleção determinística de CVSS v3.1 (`Primary` vs `Secondary`)
Ao inspecionar a Bronze de 2026, **7.604 CVEs (49,1%)** apresentaram mais de uma avaliação no array `cvssMetricV31` (uma da NIST como `Primary` e uma ou mais de CNAs como `Secondary`). A Silver seleciona explicitamente a métrica `Primary` primeiro, com fallback para `Secondary`, registrando a origem em `cvss_origem_tipo`.

### 2. Escopo da Silver e da Gold
A Silver preserva **todas** as CVEs carregadas da Bronze com `vuln_status` visível (`Analyzed`: 12.260, `Modified`: 2.405, `Deferred`: 478, `Undergoing Analysis`: 188, `Awaiting Analysis`: 134, `Received`: 8). Nenhuma linha é apagada silenciosamente. A Gold aplica o filtro explícito `vuln_status NOT IN ('Rejected', 'Disputed')`.

### 3. Regras de Data Quality na Silver (6 regras)

| # | Regra | Violações em 2026 | Ação no pipeline | Justificativa |
|---|---|---:|---|---|
| 1 | `cve_id`, `publicado_em` e `atualizado_em` sem nulo, sem duplicidade e sem data futura | 0 | **Falha o Job** | Integridade estrutural obrigatória |
| 2 | `cvss_score` entre 0,0 e 10,0 e `atualizado_em >= publicado_em` | 0 | **Marca flag e mantém** | Audita anomalias numéricas ou de relógio sem perda silenciosa |
| 3 | Ausência de métrica CVSS v3.1 (`dq_sem_cvss_v31`) | 0 | **Marca flag e mantém** | Distingue explicitamente falta de métrica de fonte secundária, evitando `NULL` silencioso |
| 4 | Avaliação CVSS apenas `Secondary` (sem `Primary` da NIST) | 0 | **Marca flag e mantém** | Transparência sobre maturidade da avaliação |
| 5 | CWE ausente ou genérico (`NVD-CWE-Other`, `NVD-CWE-noinfo`) | 783 (5,1%) | **Normaliza e mantém** | Preserva todos os códigos em `cwes_todos`, escolhe o primeiro CWE específico e normaliza genéricos para `Sem CWE específico` |
| 6 | `ano_cve_id < ano(publicado_em)` (divulgação tardia) | 1.720 (11,1%) | **Flag informativa e mantém** | Dado válido de embargo coordenado; descartar perderia 11% da base |

**Por que essas regras nasceram do dado real (e não de palpite):**
- **Regras 5 e 6 (ocorrências reais em 2026: `783` e `1.720`):** descobertas ao perfilar a Bronze real. Ao inspecionar o array `weaknesses`, vimos que pegar só a posição 0 deixava 950 CVEs como genéricas (`NVD-CWE-Other`/`noinfo`); buscando o primeiro CWE específico em todo o array, reduzimos para **783 (5,06%)** e preservamos todos em `cwes_todos`. Da mesma forma, **1.720 CVEs (11,12%)** publicadas em 2026 carregam ID de ano anterior por embargo coordenado válido e são preservadas com flag explícita em vez de descartadas.
- **Regra 4 (`0` violações após a correção determinística):** nasceu ao descobrir **7.604 CVEs (49,1% da base)** com múltiplas notas no array `cvssMetricV31` (`Primary` da NIST e `Secondary` da CNA). Zerar essa flag confirma que todas as 15.473 CVEs de 2026 já possuem `Primary`, mas a flag segue ativa para sinalizar futuras CVEs que chegarem apenas com nota `Secondary`.
- **Regras 1, 2 e 3 (`0` violações):** barreiras preventivas de contrato (integridade de chave/datas, faixa CVSS `[0..10]` e separação explícita de ausência de CVSS v3.1) para proteger cargas futuras contra regressões da API.

### 4. Extração de fornecedor e produto (CPE 2.3)
A Silver faz parsing determinístico do padrão `cpe:2.3:<parte>:<vendor>:<product>:...` em `configurations.nodes.cpeMatch`, preenchendo `vendor_principal` e `produto_principal` (ou `'nao_informado'` quando ausente). Na base de 2026, **95,55% das CVEs** possuem fornecedor mapeado, chegando a **100% (80 de 80)** nas falhas com exploração ativa no CISA KEV.

### 5. Auditoria empírica Dia 0 vs Pós-Análise e honestidade analítica
- **Backlog da NVD nos meses recentes:** os volumes de outubro e novembro parecem menores que março porque a consulta filtra por `cvssV3Severity` (`CRITICAL`, `HIGH`, `MEDIUM`) e muitas CVEs recém-publicadas ainda aguardam a pontuação CVSS da NIST (~101,6 dias de revisão média). A tabela `cves_por_mes` explicita essa janela na coluna `status_maturidade_dado`. Mesmo assim, novembro teve o maior número de falhas **CISA KEV** (12), mostrando que volume bruto baixo não significa risco baixo.
- **Mês corrente parcial:** dezembro de 2026 vai até 04/12/2026 e está marcado com `mes_parcial = true` em `cves_por_mes`.
- **Auditoria empírica de disponibilidade no Dia 0 (142 CVEs `Awaiting Analysis`/`Received` vs 15.331 pós-análise):**
  - Disponíveis no Dia 0 (usados no modelo de produção): `descriptions` (100%), `sourceIdentifier` (100%), `affected` / `vendor_cna_dia0` (100%), URLs brutas de `references` (100%), `defasagem_anos` (100%) e `weaknesses` / CWE (99,3%).
  - Excluídos do modelo Dia 0 por só existirem após análise da NIST: `configurations` / `qtd_cpes_afetados` (0,0% no Dia 0 vs 96,4% pós-análise), `references[*].tags` como `Exploit`/`Patch` (0,0% no Dia 0 vs 96,2% pós-análise) e qualquer campo CVSS ou derivado de `lastModified`.
- **Target encoding sem leakage:** as taxas históricas suavizadas (`Bayesian target encoding`, `smoothing = 20`) por CNA, CWE e `vendor_cna_dia0` são calculadas com validação out-of-fold apenas no treino (Jan-Set) e aplicadas ao teste (Out-Dez) usando somente estatísticas do treino.
