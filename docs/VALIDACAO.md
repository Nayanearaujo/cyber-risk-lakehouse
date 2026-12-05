# Validação e evidências da execução (04/12/2026)

Execução completa no Databricks Free Edition sobre os dados de 2026 (janeiro a 04/12/2026).

- **Job DAB:** `pipeline_risco_cibernetico` (8 tasks, compute serverless `STANDARD`)
- **Execução idempotente (2ª rodada):** `run_id = 477295603295175` (4 min 24 s, 0 linhas modificadas na Silver)
- **Execução completa com evolução de contrato (CPE + multi-CWE + 6 Gold + explicabilidade ML):** `run_id = 549474176318866` (5 min 48 s, todas as 8 tasks `SUCCESS`)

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
| 7 | `ADD COLUMNS` | Evolução de contrato (CPE, `cwes_todos`, `dq_sem_cvss_v31`) | | |
| 8 | `MERGE` | Backfill controlado `CRITICAL` (`backfill_contrato = sim`) | 0 | 2.284 |
| 9 | `MERGE` | Backfill controlado `HIGH` (`backfill_contrato = sim`) | 0 | 5.843 |
| 10 | `MERGE` | Backfill controlado `MEDIUM` (`backfill_contrato = sim`) | 0 | 7.346 |

**Nota sobre idempotência vs evolução de schema:** a comprovação de idempotência está nas **versões 4, 5 e 6**, onde o reprocessamento completo da base pelo Job DAB executou 3 `MERGE` com **0 linhas inseridas e 0 linhas atualizadas**. As **versões 8, 9 e 10** foram atualizações intencionais acionadas por `backfill_contrato = sim` logo após o `ADD COLUMNS` da versão 7 para preencher `vendor_principal`, `produto_principal`, `cwes_todos` e `dq_sem_cvss_v31` nas linhas já existentes. Em execuções normais (`backfill_contrato = nao`, padrão do Job), a cláusula de atualização permanece estritamente `s.atualizado_em > t.atualizado_em`.

Total na Silver: **15.473 linhas**, **15.473 `cve_id` distintos** (0 chaves nulas, 0 duplicatas, 80 CVEs ativamente exploradas no CISA KEV, 94,94% com CWE específico, 95,55% com fornecedor CPE mapeado).

**Regras de Data Quality com ocorrências reais na base de 2026:** das 6 regras implementadas na Silver, 4 são barreiras preventivas que registraram 0 violações (chave/datas válidas, score/ordem temporal, ausência de CVSS v3.1 e CVSS apenas Secondary), enquanto **2 regras detectaram comportamentos reais da API NVD**: **783 CVEs (5,06%)** sem CWE específico (`NVD-CWE-Other`/`noinfo`, normalizadas preservando a lista em `cwes_todos`) e **1.720 CVEs (11,12%)** com divulgação tardia (`ano_cve_id < 2026`, preservadas como embargo coordenado válido).

## 3. Conferência Gold contra a Silver (`pipeline_observabilidade`)

| Silver válida | Gold por mês | Gold por CWE | Gold por vetor | Gold por vendor | Soma % (vetor) | Retenção | Status |
|---:|---:|---:|---:|---:|---:|---:|---|
| 15.473 | 15.473 | 15.473 | 15.473 | 15.473 | 100,01% | **100,00%** | **OK** |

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

| CWE | Total | `CRITICAL` | CISA KEV | Ponto cego (KEV fora de CRITICAL) | % remoto sem auth | Nota média |
|---|---:|---:|---:|---:|---:|---:|
| `CWE-74` (Injection) | 408 | 239 | 0 | 0 | 65,44% | 9,00 |
| `CWE-89` (SQL Injection) | 425 | 163 | 2 | 0 | 54,12% | 8,53 |
| `CWE-78` (OS Command Injection) | 381 | 94 | 5 | 2 | 27,30% | 8,46 |
| `CWE-22` (Path Traversal) | 526 | 90 | 1 | 1 | 45,06% | 7,42 |
| `CWE-287` (Improper Authentication) | 193 | 75 | 3 | 1 | 67,88% | 8,22 |

### Top 5 fornecedores CPE (`cves_por_vendor`, ordenados por `CRITICAL`)

| Fornecedor (CPE) | Total | `CRITICAL` | Exposição máxima | CISA KEV | % remoto sem auth | Nota média |
|---|---:|---:|---:|---:|---:|---:|
| `ibm` | 543 | 97 | 210 | 0 | 43,09% | 7,34 |
| `microsoft` | 607 | 76 | 162 | 4 | 38,06% | 7,45 |
| `mozilla` | 108 | 75 | 100 | 0 | 98,15% | 8,98 |
| `fabian` | 52 | 44 | 44 | 0 | 86,54% | 9,20 |
| `google` | 252 | 40 | 35 | 4 | 74,21% | 7,17 |

## 5. Avaliação temporal do baseline ML no MLflow

- **MLflow `run_id`:** `a53ffaf670dc4088a5f975d2660d5737` (`baseline_logreg_temporal_2026`)
- **Split out-of-time:** treino Jan-Set/2026 (13.882 CVEs) vs teste Out-Dez/2026 (1.591 CVEs, prevalência real de `CRITICAL` = 9,4%)
- **Métricas no teste:** `ROC AUC = 0,8355` | `PR AUC = 0,3369` | `Recall (CRITICAL) = 70,7%` | `F1 = 0,3746`
- **Curva de ganho acumulado (out-of-time):** inspecionar apenas os **top 10% do backlog** (160 CVEs) captura **44,0% das `CRITICAL` (Lift 4,40x)** e **35,0% das CISA KEV**; os **top 20%** capturam **63,3% das `CRITICAL`** e **50,0% das CISA KEV**.

| Conjunto | Faixa de prioridade | Total CVEs | Reais `CRITICAL` | Taxa real `CRITICAL` | CISA KEV |
|---|---|---:|---:|---:|---:|
| Teste (Out-Dez) | `P1 - Urgente` | 191 | 72 | **37,7%** | 9 |
| Teste (Out-Dez) | `P2 - Alta` | 347 | 47 | 13,5% | 5 |
| Teste (Out-Dez) | `P3 - Monitorar` | 1.053 | 31 | 2,9% | 6 |

Na fila `P1 - Urgente` (apenas 12% das CVEs novas de Out-Dez), a densidade de falhas `CRITICAL` é **4,0x maior que a média** e captura **45% das CISA KEV** do trimestre, acompanhada dos 3 principais fatores positivos por CVE (`fatores_risco_top_tokens`).

## 6. Onde travou e como foi resolvido

1. **Erro `400 Bad Request` da Cloudflare na primeira chamada à NVD:** ao colar a chave no prompt oculto do PowerShell no Windows (`databricks secrets put-secret`), um caractere de controle extra acabou salvo junto do segredo (tamanho 37 em vez de 36). A solução foi validar e extrair o padrão UUID de 36 caracteres direto no código de leitura do secret (sem nunca exibir a chave), resolvendo o erro definitivamente.
2. **Incompatibilidade de schema ao unir tabelas Bronze diretamente:** a fatia `HIGH` trouxe um campo opcional (`evaluatorComment`) ausente em `CRITICAL`. Em vez de forçar `UNION` sobre o struct bruto completo, as conferências calculam `size(vulnerabilities)` por tabela antes de consolidar, e a Silver aplica schema explícito.
3. **Erro `INVALID_ARRAY_INDEX` em modo Spark ANSI no Serverless:** ao normalizar arrays potencialmente vazios na Silver (como `filter(cvssMetricV31, ...)` ou lista de CWEs específicos), `element_at(..., 1)` lança exceção em Spark ANSI quando o array tem 0 elementos. A correção foi substituir todos os acessos posicionais por `get(..., 0)` (tolerante a índice fora do limite, retornando `NULL`) com `coalesce(..., cast(array() as array<string>))` nos níveis aninhados de CPE/CWE.
