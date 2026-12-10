# Validação e evidências da execução (04-09/12/2026)

Execução completa no Databricks Free Edition sobre os dados de 2026 (janeiro a 04/12/2026).

- **Job DAB:** `pipeline_risco_cibernetico` (8 tasks, compute serverless `STANDARD`)
- **Execução idempotente inicial (2ª rodada):** `run_id = 477295603295175` (4 min 24 s, 0 linhas modificadas na Silver)
- **Execução com evolução de contrato Dia 0 + ML calibrado:** `run_id = 624739032543459` (7 min 43 s, todas as 8 tasks `SUCCESS`)
- **Execução idempotente com evidência do `DESCRIBE HISTORY` (parâmetros padrão `extrair=nao, backfill_contrato=nao`):** `run_id = 990590794944275` (`6 min 21 s`, 8/8 `Succeeded`, versões 15 a 17 com 0 linhas modificadas na Silver)
- **Execução de verificação com `ASSERT_TRUE` na Gold e parâmetro `rodar_ml`:** `run_id = 164491093382460` (8/8 `Succeeded`, versões 18 a 20 com 0/0 na Silver)
- **Execução de verificação após auto-setup idempotente na Bronze e 6 regras de DQ no dashboard (06/12/2026):** `run_id = 60514544214579` (`7 min 01 s`, 8/8 `Succeeded`, versões 24 a 26 com 0/0 na Silver)
- **Re-execução final v1.0 (`v1.0-entrega`, 07/12/2026):** `run_id = 984572131390391` (`7 min 08 s`, 8/8 `Succeeded`, versões 27 a 29 com 0 inseridas e 0 atualizadas na Silver, prints abaixo)
- **Refatoração v1.1 com módulos Python + leitura incremental da Silver (`rodar_ml=sim`, 09/12/2026):** `run_id = 1081985384851315` (`5 min 49 s`, 8/8 `Succeeded`, validando `silver_transforms.py` e `ml_day0_pipeline.py` ao vivo)
- **Execução diária econômica v1.1 (`v1.1-portfolio`, parâmetros padrão `extrair=nao, rodar_ml=nao`, 09/12/2026):** `run_id = 735036636928626` (`4 min 25 s`, 8/8 `Succeeded`, Silver pula leitura/MERGE por 0 arquivos novos na Bronze e ML encerra sem retreinar)

### Evidência visual da execução final (`run_id = 984572131390391`, 8/8 `Succeeded`)

![Lista das 8 tasks verdes](images/05_job_run_list.png)

![Grafo DAG das 8 tasks](images/06_job_run_graph.png)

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
| 11 | `ADD COLUMNS` | Evolução Dia 0 (`vendor_cna_dia0`, sinais de URL, `defasagem_anos`) | | |
| 12-14 | `MERGE` | Backfill controlado Dia 0 (`backfill_contrato = sim`) | 0 | 15.473 |
| 15 | `MERGE` | Rodada idempotente final `CRITICAL` (`run_id = 990590794944275`) | **0** | **0** |
| 16 | `MERGE` | Rodada idempotente final `HIGH` (`run_id = 990590794944275`) | **0** | **0** |
| 17 | `MERGE` | Rodada idempotente `MEDIUM` (`run_id = 990590794944275`, print abaixo) | **0** | **0** |
| 18-29 | `MERGE` | 4 re-execuções subsequentes até a re-execução final (`run_id = 984572131390391`, v27-v29) | **0** | **0** |

**Nota sobre idempotência vs evolução de schema:** a comprovação de idempotência está nas **versões 4 a 6** e novamente nas **versões 15 a 17** (última execução com os parâmetros padrão do Job), onde os 3 `MERGE` registraram **0 linhas inseridas e 0 linhas atualizadas**. As versões 8 a 10 e 12 a 14 foram atualizações intencionais acionadas por `backfill_contrato = sim` após cada `ADD COLUMNS` (v7 e v11). Em execuções normais (`backfill_contrato = nao`), o `MERGE` atualiza estritamente quando `s.atualizado_em > t.atualizado_em`.

![Histórico Delta da Silver comprovando idempotência (versões 4-6 e 15-17 com 0 inseridas e 0 atualizadas)](images/07_silver_idempotencia.png)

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

## 5. Modelo Dia 0 calibrado, estudo de ablação e MLOps (MLflow + Unity Catalog)

- **Modelo registrado no Unity Catalog:** `cyber_risk.gold.modelo_triagem_cve_dia0` (versão `2`, artefato `mlflow.sklearn.log_model` com assinatura e exemplo de entrada)
- **MLflow `run_id`:** `7ea353c21a9844f985af701703c283bb` (`day0_calibrated_logreg_ablation_2026`)
- **Split out-of-time:** treino Jan-Set/2026 (13.882 CVEs) vs teste Out-Dez/2026 (1.591 CVEs, prevalência real de `CRITICAL` = 9,43%)
- **Métricas principais com IC 95% (Bootstrap 500x):**
  - `ROC AUC = 0,8467` (IC 95%: `[0,8126 ; 0,8754]`)
  - `PR AUC = 0,3841` (**4,07x** a prevalência; IC 95%: `[0,3082 ; 0,4786]`)
  - `Precision@50` (capacidade semanal de 1 analista) = **`54,0%`** (IC 95%: `[40,0% ; 68,0%]`)
  - `Precision@Top10%` (159 CVEs) = **`42,8%`** (IC 95%: `[34,0% ; 51,6%]`), capturando **`45,3%` das `CRITICAL`** e **`50,0%` das CISA KEV**
  - `Brier Score calibrado = 0,0741`

### Estudo de ablação out-of-time (`cyber_risk.gold.ml_ablacao_experimentos`)

| Cenário | ROC AUC | PR AUC | Lift PR AUC | Prec@50 | Prec@10% | Recall@10% | KEV@10% | Brier |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Prevalência (Aleatório) | 0,5000 | 0,0943 | 1,00x | 9,4% | 9,4% | 10,0% | 10,0% | 0,0889 |
| 1. Só CWE (Dia 0) | 0,7249 | 0,1743 | 1,85x | 18,0% | 20,8% | 22,0% | 25,0% | 0,0870 |
| 2. Só Palavras-chave + URLs (Dia 0) | 0,6993 | 0,2838 | 3,01x | 46,0% | 34,0% | 36,0% | 50,0% | 0,0837 |
| 3. Só CNA + Vendor CNA (Dia 0) | 0,6175 | 0,1225 | 1,30x | 6,0% | 11,3% | 12,0% | 15,0% | 0,0941 |
| **4. Completo Dia 0 (Calibrado - Produção)** | **0,8467** | **0,3841** | **4,07x** | **54,0%** | **42,8%** | **45,3%** | **50,0%** | **0,0741** |
| 5. Completo + CPE Pós-Análise (Referência) | 0,8455 | 0,3818 | 4,05x | 52,0% | 43,4% | 46,0% | 45,0% | 0,0743 |

O modelo **estritamente Dia 0** alcançou desempenho estatisticamente equivalente ao modelo de referência com CPE pós-análise (`ROC AUC 0,8467` vs `0,8455` e `PR AUC 0,3841` vs `0,3818`, diferença dentro do IC 95% de `[0,8126 ; 0,8754]`), mostrando que a triagem inicial não depende da fila média de ~101,6 dias da NIST para gerar ordenação útil.

### Calibração e faixas operacionais no teste (`Out-Dez/2026`)

**Critério dos limiares (definidos exclusivamente no treino Jan-Set, sem ajuste no teste):** a prevalência de `CRITICAL` no treino é `15,4%`. Os cortes foram fixados como múltiplos dessa taxa base para controlar o tamanho da fila operacional:
- **`P1 - Urgente` (`prob >= 30%`):** aproximadamente **2x a prevalência do treino**, isolando cerca de 17% a 20% do backlog (`20,3%` no treino e `16,7%` no teste Out-Dez).
- **`P2 - Alta` (`12% <= prob < 30%`):** faixa intermediária próxima à taxa base do treino (`~0,8x` a `2x`).
- **`P3 - Monitorar` (`prob < 12%`):** abaixo da prevalência do treino, mantendo a maior parte do backlog (`61,5%` no teste) fora da triagem urgente.

| Faixa calibrada | Total CVEs | Reais `CRITICAL` | Taxa real `CRITICAL` | CISA KEV (sobre 20 no teste) |
|---|---:|---:|---:|---:|
| `P1 - Urgente` (`prob >= 30%`) | 265 | 84 | **31,7%** | **12 de 20 (60,0%)** |
| `P2 - Alta` (`12% a 30%`) | 347 | 41 | 11,8% | 4 de 20 (20,0%) |
| `P3 - Monitorar` (`< 12%`) | 979 | 25 | 2,6% | 4 de 20 (20,0%) |

*(No Top 10% do backlog, 159 CVEs, o modelo concentra **10 de 20 CISA KEV = 50,0%**; por se tratar de apenas 20 casos positivos no trimestre, o indicador KEV é usado como validação operacional complementar, nunca como alvo de treino.)*

Curva de calibração (`cyber_risk.gold.ml_calibracao`): `0-5%` (previsto 2,4% vs real 0,7%), `5-12%` (8,2% vs 5,2%), `12-25%` (17,8% vs 9,9%), `25-45%` (33,9% vs 19,3%) e `45-100%` (57,0% vs 48,3%).

### Limitações metodológicas e escolha do modelo

- **Seleção de cenário no teste temporal:** a comparação entre os 6 cenários da ablação e a escolha do modelo de produção foram feitas no mesmo recorte temporal Out-Dez/2026 em que as métricas são reportadas, sem um conjunto de validação separado. Por isso, os valores do modelo escolhido podem estar levemente otimistas. Os intervalos de confiança de bootstrap (95%) mostram a incerteza de amostragem, mas não corrigem esse efeito de seleção.
- **Validação interna ao treino:** o target encoding out-of-fold e a calibração sigmoide (`cv=5`) usam divisão aleatória dentro do treino (Jan-Set), sem respeitar a ordem temporal entre os meses. Isso não carrega informação do teste, mas é menos rigoroso do que uma validação temporal interna, que fica como próximo passo.
- **Por que Regressão Logística com TF-IDF:** o objetivo é triagem explicável: para cada CVE, o analista de segurança precisa ver os fatores que levaram ao score (`fatores_risco_top_tokens`), calculados direto pela contribuição `valor x coeficiente`. Com poucos positivos de CISA KEV (20 no teste) e uma base de 15 mil CVEs, um modelo mais complexo traria pouco ganho comprovável e perderia a interpretabilidade. Um modelo de árvore (como LightGBM) é o próximo passo natural, e a ablação e as métricas de top-K já deixam um baseline para compará-lo.

## 6. Onde travou e como foi resolvido

1. **Erro `400 Bad Request` da Cloudflare na primeira chamada à NVD:** ao colar a chave no prompt oculto do PowerShell no Windows (`databricks secrets put-secret`), um caractere de controle extra acabou salvo junto do segredo (tamanho 37 em vez de 36). A solução foi validar e extrair o padrão UUID de 36 caracteres direto no código de leitura do secret (sem nunca exibir a chave), resolvendo o erro definitivamente.
2. **Incompatibilidade de schema ao unir tabelas Bronze diretamente:** a fatia `HIGH` trouxe um campo opcional (`evaluatorComment`) ausente em `CRITICAL`. Em vez de forçar `UNION` sobre o struct bruto completo, as conferências calculam `size(vulnerabilities)` por tabela antes de consolidar, e a Silver aplica schema explícito.
3. **Erro `INVALID_ARRAY_INDEX` em modo Spark ANSI no Serverless:** ao normalizar arrays potencialmente vazios na Silver (como `filter(cvssMetricV31, ...)` ou lista de CWEs específicos), `element_at(..., 1)` lança exceção em Spark ANSI quando o array tem 0 elementos. A correção foi substituir todos os acessos posicionais por `get(..., 0)` (tolerante a índice fora do limite, retornando `NULL`) com `coalesce(..., cast(array() as array<string>))` nos níveis aninhados de CPE/CWE.
