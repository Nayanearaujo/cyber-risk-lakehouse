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
| `cyber_risk.gold.cves_features_ml` | 1 linha por CVE válida (sinais sem campos CVSS) | `overwrite` com `overwriteSchema=true` |
| `cyber_risk.gold.cves_priorizacao_risco` | 1 linha por CVE válida (score, faixa P1/P2/P3 e `fatores_risco_top_tokens`) | `overwrite` com rastreio por `mlflow_run_id` |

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

### 4. Extração de fornecedor e produto (CPE 2.3)
A Silver faz parsing determinístico do padrão `cpe:2.3:<parte>:<vendor>:<product>:...` em `configurations.nodes.cpeMatch`, preenchendo `vendor_principal` e `produto_principal` (ou `'nao_informado'` quando ausente). Na base de 2026, **95,55% das CVEs** possuem fornecedor mapeado, chegando a **100% (80 de 80)** nas falhas com exploração ativa no CISA KEV.

### 5. Limites conhecidos e honestidade analítica
- **Backlog da NVD nos meses recentes:** os volumes de outubro e novembro parecem menores que março porque a consulta filtra por `cvssV3Severity` (`CRITICAL`, `HIGH`, `MEDIUM`) e muitas CVEs recém-publicadas ainda aguardam a pontuação CVSS da NIST (~101,6 dias de revisão média). A tabela `cves_por_mes` explicita essa janela na coluna `status_maturidade_dado`. Mesmo assim, novembro teve o maior número de falhas **CISA KEV** (12), mostrando que volume bruto baixo não significa risco baixo.
- **Mês corrente parcial:** dezembro de 2026 vai até 04/12/2026 e está marcado com `mes_parcial = true` em `cves_por_mes`.
- **Escopo metodológico do baseline de ML:** o modelo não usa `cvss_score` nem subscores CVSS como entrada, mas avalia a separação supervisionada sobre CVEs já pontuadas em CVSS v3.1 usando o snapshot atual da Silver (onde CWE, CPEs e referências podem ter sido enriquecidos após a publicação inicial). Para operação em produção no "Dia 0" (antes da análise da NIST), o próximo passo é incluir CVEs `Awaiting Analysis` e reconstruir features a partir de snapshots históricos da publicação.
