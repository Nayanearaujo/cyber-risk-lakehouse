# Validação e evidências da execução (04/12/2026)

Execução completa no Databricks Free Edition sobre os dados de 2026 (janeiro a 04/12/2026).

- **Job DAB:** `[dev nayane_oaraujo] pipeline_risco_cibernetico` (8 tasks, compute serverless `STANDARD`)
- **Execução completa com todas as 8 tasks verdes:** `run_id = 477295603295175` (4 min 24 s) · [Ver run no Databricks](https://dbc-45143533-298c.cloud.databricks.com/jobs/40229019345506/runs/477295603295175?o=7474645586750804)

## 1. Conferência Landing e Bronze contra a API NVD

| Severidade | Arquivos mensais | Total informado pela API (`totalResults`) | Total na Bronze (`size(vulnerabilities)`) | Meses OK | Linhas com `_rescued_data` |
|---|---:|---:|---:|---:|---:|
| `CRITICAL` | 12 | 2.284 | 2.284 | 12 / 12 | 0 |
| `HIGH` | 12 | 5.843 | 5.843 | 12 / 12 | 0 |
| `MEDIUM` | 12 | 7.346 | 7.346 | 12 / 12 | 0 |
| **Total** | **36** | **15.473** | **15.473** | **36 / 36** | **0** |

Na segunda execução (via Job DAB com `extrair = nao`), as três tarefas Bronze gravaram **0 linhas novas**.

## 2. Conferência Silver e comprovação de idempotência (`DESCRIBE HISTORY`)

| Versão Delta | Operação | Fatia / Rodada | Inseridas | Atualizadas |
|---:|---|---|---:|---:|
| 0 | `CREATE TABLE` | Criação do contrato | | |
| 1 | `MERGE` | 1ª carga `CRITICAL` | 2.284 | 0 |
| 2 | `MERGE` | 1ª carga `HIGH` | 5.843 | 0 |
| 3 | `MERGE` | 1ª carga `MEDIUM` | 7.346 | 0 |
| 4 | `MERGE` | 2ª carga `CRITICAL` (Job DAB) | **0** | **0** |
| 5 | `MERGE` | 2ª carga `HIGH` (Job DAB) | **0** | **0** |
| 6 | `MERGE` | 2ª carga `MEDIUM` (Job DAB) | **0** | **0** |

Total na Silver: **15.473 linhas**, **15.473 `cve_id` distintos** (0 chaves nulas, 0 duplicatas, 80 CVEs ativamente exploradas no CISA KEV).

## 3. Conferência Gold contra a Silver

| Silver válida | Gold por mês | Gold por CWE | Gold por vetor | Soma % (vetor) | Status |
|---:|---:|---:|---:|---:|---|
| 15.473 | 15.473 | 15.473 | 15.473 | 100,01% | **OK** |

*(A diferença de 0,01 ponto percentual vem do arredondamento das faixas a duas casas, dentro da tolerância da conferência.)*

## 4. Principais insights de negócio encontrados

### Perfil de exposição operacional (`cves_por_vetor_ataque`)

| Perfil de exposição | Total CVEs | % do total | `CRITICAL` | CISA KEV (exploradas) |
|---|---:|---:|---:|---:|
| Exposição máxima: remoto sem login e sem interação | 5.014 | 32,40% | 1.984 | 57 |
| Exposição restrita: local, adjacente ou físico | 4.811 | 31,10% | 12 | 3 |
| Exposição moderada: remoto com autenticação | 4.206 | 27,19% | 198 | 13 |
| Exposição alta: remoto sem login (exige interação) | 1.442 | 9,32% | 90 | 7 |

Um terço da base (32,4%) concentra **86,9% das vulnerabilidades críticas** e **71,3% das falhas com exploração ativa no CISA KEV**. Além disso, **35 das 80 CISA KEV (43,8%)** estão classificadas como `HIGH` (26) ou `MEDIUM` (9), mostrando que filtrar apenas por `CRITICAL` deixaria de fora quase metade das ameaças ativas.

### Top 5 fraquezas técnicas (`cves_por_cwe`, ordenadas por `CRITICAL`)

| CWE | Total | `CRITICAL` | CISA KEV | % remoto sem auth | Nota média |
|---|---:|---:|---:|---:|---:|
| `CWE-74` (Injection) | 408 | 239 | 0 | 65,44% | 9,00 |
| `CWE-89` (SQL Injection) | 424 | 162 | 2 | 54,01% | 8,53 |
| `CWE-78` (OS Command Injection) | 381 | 94 | 5 | 27,30% | 8,46 |
| `CWE-22` (Path Traversal) | 520 | 88 | 1 | 44,81% | 7,42 |
| `CWE-287` (Improper Authentication) | 192 | 75 | 3 | 68,23% | 8,24 |

## 5. Avaliação temporal do baseline ML no MLflow

- **MLflow `run_id`:** `50443bc308c34cea8b61ed3a2a1d389f` (`baseline_logreg_temporal_2026`)
- **Split out-of-time:** treino Jan-Set/2026 (13.882 CVEs) vs teste Out-Dez/2026 (1.591 CVEs, prevalência real de `CRITICAL` = 9,4%)
- **Métricas no teste:** `ROC AUC = 0,8337` | `PR AUC = 0,3362` | `Recall (CRITICAL) = 70,7%` | `F1 = 0,3746`

| Conjunto | Faixa de prioridade | Total CVEs | Reais `CRITICAL` | Taxa real `CRITICAL` | CISA KEV |
|---|---|---:|---:|---:|---:|
| Teste (Out-Dez) | `P1 - Urgente` | 191 | 72 | **37,7%** | 9 |
| Teste (Out-Dez) | `P2 - Alta` | 346 | 46 | 13,3% | 5 |
| Teste (Out-Dez) | `P3 - Monitorar` | 1.054 | 32 | 3,0% | 6 |

Na fila `P1 - Urgente` (apenas 12% das CVEs novas de Out-Dez), a densidade de falhas `CRITICAL` é **4x maior que a média** e já captura quase metade das críticas e das CISA KEV antes mesmo da avaliação CVSS.

## 6. Onde travou e como foi resolvido

1. **Erro `400 Bad Request` da Cloudflare na primeira chamada à NVD:** ao colar a chave no prompt oculto do PowerShell no Windows (`databricks secrets put-secret`), um caractere de controle extra acabou salvo junto do segredo (tamanho 37 em vez de 36). A solução foi validar e extrair o padrão UUID de 36 caracteres direto no código de leitura do secret (sem nunca exibir a chave), resolvendo o erro definitivamente.
2. **Incompatibilidade de schema ao unir tabelas Bronze diretamente:** a fatia `HIGH` trouxe um campo opcional (`evaluatorComment`) ausente em `CRITICAL`. Em vez de forçar `UNION` sobre o struct bruto completo, as conferências calculam `size(vulnerabilities)` por tabela antes de consolidar, e a Silver aplica schema explícito.
