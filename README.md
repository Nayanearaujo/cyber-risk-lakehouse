# Cyber Risk Lakehouse

![Databricks](https://img.shields.io/badge/Databricks-Free_Edition-FF3621?style=flat&logo=databricks&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat&logo=python&logoColor=white)
![PySpark](https://img.shields.io/badge/PySpark-Serverless-E25A1C?style=flat&logo=apachespark&logoColor=white)
![Spark SQL](https://img.shields.io/badge/Spark_SQL-Delta_Lake-003F5C?style=flat&logo=databricks&logoColor=white)
![Unity Catalog](https://img.shields.io/badge/Unity_Catalog-Governan%C3%A7a-1B3139?style=flat)
![MLflow](https://img.shields.io/badge/MLflow-Tracking-0194E2?style=flat&logo=mlflow&logoColor=white)
![DABs](https://img.shields.io/badge/Databricks_Asset_Bundles-IaC-21918C?style=flat)
[![Validar repositório](https://github.com/Nayanearaujo/cyber-risk-lakehouse/actions/workflows/validate.yml/badge.svg)](https://github.com/Nayanearaujo/cyber-risk-lakehouse/actions/workflows/validate.yml)

Lakehouse de risco cibernético construído no Databricks Free Edition com dados públicos de vulnerabilidades (CVEs) da API NVD / NIST v2. O projeto implementa arquitetura medalhão completa no Unity Catalog (`cyber_risk`), gestão segura de credenciais com Databricks Secrets, regras de Data Quality desenhadas a partir do dado real de 2026, orquestração como código com Databricks Asset Bundles (DABs), testes automatizados no GitHub Actions e uma extensão opcional de priorização no Dia 0 com MLflow.

**Links rápidos:** [Relatório interativo & Dashboards (GitHub Pages)](https://nayanearaujo.github.io/cyber-risk-lakehouse/) · [Pipeline CI (GitHub Actions)](https://github.com/Nayanearaujo/cyber-risk-lakehouse/actions) · [Evidências e Validação](docs/VALIDACAO.md) · [Arquitetura](docs/ARQUITETURA.md) · [Contratos e DQ](docs/DADOS.md) · [Tag `v1.0-entrega`](https://github.com/Nayanearaujo/cyber-risk-lakehouse/tree/v1.0-entrega)

## Pergunta de negócio

*Qual é o panorama atual das vulnerabilidades `CRITICAL`, `HIGH` e `MEDIUM` publicadas pela NVD em 2026, quais fraquezas técnicas (`CWE`) e vetores de ataque concentram o maior risco explorável sem autenticação (inclusive falhas já exploradas no CISA KEV) e como priorizar novas CVEs já no Dia 0, antes da pontuação CVSS final?*

## Mapa de evidências (requisitos da entrega)

| # | Requisito | Onde conferir |
|---|---|---|
| 1 | Catálogo, schemas e volumes | [src/00_setup_unity_catalog.sql](src/00_setup_unity_catalog.sql) + [docs/ARQUITETURA.md](docs/ARQUITETURA.md) |
| 2 | Extração para Landing conferida contra API | [src/01_bronze_ingestao_cves.py](src/01_bronze_ingestao_cves.py) + [docs/VALIDACAO.md](docs/VALIDACAO.md) (§1: 36/36 arquivos = 15.473) |
| 3 | Bronze parametrizada (widget `severidade`) | [src/01_bronze_ingestao_cves.py](src/01_bronze_ingestao_cves.py) + [resources/cyber_risk_pipeline.job.yml](resources/cyber_risk_pipeline.job.yml) |
| 4 | Silver com contrato, `COMMENT` e `MERGE` idempotente | [src/02_silver_merge_cves.py](src/02_silver_merge_cves.py) + [docs/VALIDACAO.md](docs/VALIDACAO.md) (§2: `DESCRIBE HISTORY` 0/0 + print) |
| 5 | Pelo menos 3 regras de Data Quality do dado real | [src/02_silver_merge_cves.py](src/02_silver_merge_cves.py) + [docs/DADOS.md](docs/DADOS.md) (§3: 6 regras, 783 e 1.720 reais) |
| 6 | Pelo menos 2 tabelas Gold com conferência | [src/03_gold_risk_marts.sql](src/03_gold_risk_marts.sql) (6 tabelas + `ASSERT_TRUE` que falha o Job se divergir) + [docs/VALIDACAO.md](docs/VALIDACAO.md) (§3) |
| 7 | Repositório com commits incrementais | Histórico Git em `main` (commits incrementais por etapa) + tag `v1.0-entrega` |
| 8 | Job no bundle DAB com execução completa | [databricks.yml](databricks.yml) + [resources/cyber_risk_pipeline.job.yml](resources/cyber_risk_pipeline.job.yml) + [docs/VALIDACAO.md](docs/VALIDACAO.md) (prints 8/8 verdes) |
| 9 | README com grão, chave, versão e escopo | Seção [Decisões de engenharia](#decisões-de-engenharia-grão-chave-versão-e-escopo) abaixo + [docs/DADOS.md](docs/DADOS.md) |
| 10 | Chave fora do repositório e do histórico | Databricks Secrets (`cyber-risk`) + [scripts/validate_repository.py](scripts/validate_repository.py) + CI em [.github/workflows/validate.yml](.github/workflows/validate.yml) |

## Como reproduzir

**Pré-requisitos:** conta Databricks Free Edition, Databricks CLI (`>= 0.218`), Python `3.12` *(para testes locais)* e chave pessoal gratuita da API NVD / NIST *(opcional; sem chave usa modo público automático)*.

1. Autentique na CLI do Databricks com OAuth:
   ```bash
   databricks auth login --host https://<seu-workspace>.cloud.databricks.com --profile dev
   ```
2. **(Opcional, recomendado)** Salve sua chave pessoal gratuita da NIST direto no Databricks Secret Scope (nunca em arquivos). Caso o scope não exista, a ingestão faz fallback automático para o modo público da API NVD (pausa de 20 s entre chamadas, respeitando o limite público de 5 requisições / 30 s mesmo com as 3 tasks da Bronze em paralelo):
   ```bash
   databricks secrets create-scope cyber-risk -p dev
   databricks secrets put-secret cyber-risk nvd_api_key -p dev
   ```
3. Crie o catálogo e os volumes executando [src/00_setup_unity_catalog.sql](src/00_setup_unity_catalog.sql) *(opcional: os próprios notebooks também garantem a estrutura com `IF NOT EXISTS` caso o Job seja disparado direto em um workspace novo)*.
4. Valide e publique o bundle *(se o SQL Warehouse do seu workspace não se chamar `Serverless Starter Warehouse`, ajuste o nome em `databricks.yml` em `variables.warehouse_id.lookup.warehouse`)*:
   ```bash
   databricks bundle validate --strict -p dev
   databricks bundle deploy -p dev
   ```
5. Rode a primeira carga extraindo da API e, nas execuções seguintes, use o padrão sem reextrair *(sem chave da NIST no Secret Scope, o modo público já aplica pausa de 20 s por task para não exceder o limite compartilhado de 5 requisições / 30 s; se preferir acelerar a 1ª carga sem chave, execute `01_bronze_ingestao_cves.py` com `extrair = sim` uma severidade por vez)*:
   ```bash
   # Primeira carga com extração das APIs
   databricks bundle run pipeline_risco_cibernetico -p dev --params ano=2026,extrair=sim

   # Reprocessamento idempotente usando os arquivos já salvos na Landing
   databricks bundle run pipeline_risco_cibernetico -p dev

   # Opcional: executar apenas o núcleo Bronze -> Silver -> Gold (pulando a extensão de ML)
   databricks bundle run pipeline_risco_cibernetico -p dev --params rodar_ml=nao
   ```
6. Validação local (segurança e testes unitários):
   ```bash
   python scripts/validate_repository.py
   python -m unittest discover -s tests -v
   ```

## Arquitetura do pipeline

```mermaid
flowchart LR
    API["API NVD / NIST v2"] --> L["Volume Landing (JSON mensal)"]
    SEC["Databricks Secrets (cyber-risk)"] -. "apiKey via dbutils.secrets.get" .-> API
    L --> B1["bronze.cves_critical_raw"]
    L --> B2["bronze.cves_high_raw"]
    L --> B3["bronze.cves_medium_raw"]
    B1 --> S["silver.cves (MERGE + CDF + DQ)"]
    B2 --> S
    B3 --> S
    S --> G1["gold.cves_por_mes"]
    S --> G2["gold.cves_por_cwe"]
    S --> G3["gold.cves_por_vetor_ataque"]
    S --> G4["gold.cves_por_vendor & cves_cisa_kev_acao"]
    S --> G5["gold.pipeline_observabilidade"]
    S --> ML["gold.cves_features_ml -> MLflow -> gold.cves_priorizacao_risco"]
    G1 --> DASH["Dashboard Databricks (4 páginas)"]
    G2 --> DASH
    G3 --> DASH
    G4 --> DASH
    G5 --> DASH
    ML --> DASH
```

Detalhes completos em [docs/ARQUITETURA.md](docs/ARQUITETURA.md), [docs/DADOS.md](docs/DADOS.md) e [docs/VALIDACAO.md](docs/VALIDACAO.md).

## Decisões de engenharia (grão, chave, versão e escopo)

- **Fatia da Bronze e snapshots imutáveis:** um único notebook parametrizado ([src/01_bronze_ingestao_cves.py](src/01_bronze_ingestao_cves.py)) recebe `severidade` (`CRITICAL`, `HIGH` ou `MEDIUM`), `ano` e `extrair`. Quando a API retorna revisões para um mês já baixado, compara o hash canônico do conteúdo e grava um arquivo imutável `mes=MM_rev=<timestamp>.json` (preservando a descoberta incremental do Auto Loader sem reprocessar arquivos iguais).
- **Grão, chave, CPE e multi-CWE na Silver:** `cyber_risk.silver.cves` tem 1 linha por vulnerabilidade (`cve_id`) na revisão mais recente, com schema explícito, `COMMENT` em todas as colunas, extração de `vendor_principal` e `produto_principal` a partir do CPE 2.3 (`95,55%` de cobertura) e preservação de todos os CWEs em `cwes_todos`.
- **Critério de versão e idempotência:** `MERGE` por `cve_id` com condição `s.atualizado_em > t.atualizado_em` usando `lastModified` da NVD em UTC e Change Data Feed ativado. Na segunda execução via Job DAB, as três cargas da Silver registraram **0 linhas inseridas e 0 atualizadas**; para evoluções de contrato com colunas novas, o parâmetro `backfill_contrato = sim` permite atualização controlada.
- **Decisão de escopo:** todas as 15.473 CVEs da Bronze permanecem na Silver com `vuln_status` preservado (`Analyzed`, `Modified`, `Deferred`, `Undergoing Analysis`, `Awaiting Analysis`, `Received`). Filtros analíticos (`vuln_status NOT IN ('Rejected', 'Disputed')`) acontecem na Gold.
- **Priorização de CVSS:** quase metade da base (7.604 CVEs) traz múltiplas métricas CVSS v3.1 (`Primary` da NIST e `Secondary` da CNA). A Silver prioriza `Primary` de forma determinística e separa `dq_sem_cvss_v31` de `dq_apenas_cvss_secundario`.

## Job DAB validado (8 tasks em serverless)

Re-execução idempotente final `984572131390391` (`07/12/2026`, `7 min 08 s`, **8/8 `Succeeded`**, versões Delta 27 a 29 com **0 inseridas e 0 atualizadas**, com prints em `docs/VALIDACAO.md`), confirmando a mesma idempotência já provada nas versões 15 a 17 da execução `990590794944275` (`6 min 21 s`, **0/0 na Silver**):

- **Bronze (em paralelo):** `bronze_critical`, `bronze_high`, `bronze_medium` (com fallback automático para modo público da NVD caso o secret scope não exista no workspace de teste)
- **Silver (encadeadas contra `ConcurrentAppendException`):** `silver_critical` -> `silver_high` -> `silver_medium`
- **Gold (6 tabelas + reconciliação com `ASSERT_TRUE`):** `gold_risco_cves`
- **ML / MLflow + Unity Catalog (`ml_priorizacao_risco`):** `cves_features_ml`, `cves_priorizacao_risco`, `ml_ablacao_experimentos`, `ml_calibracao` e modelo `cyber_risk.gold.modelo_triagem_cve_dia0`

## Principais resultados e insights de 2026 (dados até 04/12/2026)

### Conferências entre camadas

| Camada | `CRITICAL` | `HIGH` | `MEDIUM` | Total | Status |
|---|---:|---:|---:|---:|---|
| API NVD (`totalResults`) | 2.284 | 5.843 | 7.346 | 15.473 | OK |
| Bronze (36 arquivos mensais) | 2.284 | 5.843 | 7.346 | 15.473 | OK (0 `_rescued_data`) |
| Silver (`cyber_risk.silver.cves`) | 2.284 | 5.843 | 7.346 | 15.473 | OK (2º MERGE = 0 linhas) |
| Gold (`por_mes`, `por_cwe`, `por_vetor`, `por_vendor`) | 2.284 | 5.843 | 7.346 | 15.473 | OK (retenção 100%, soma 100,01%) |

### Insights de risco cibernético

- **Concentração extrema em exposição remota sem autenticação:** 32,4% das CVEs de 2026 (`5.014` falhas) são exploráveis pela rede sem login e sem interação do usuário, mas concentram **86,9% das vulnerabilidades `CRITICAL` (1.984 de 2.284)** e **71,3% das falhas com exploração ativa no catálogo CISA KEV (57 de 80)**.
- **Olhar só para `CRITICAL` gera ponto cego:** 35 das 80 vulnerabilidades ativamente exploradas (CISA KEV) têm severidade `HIGH` (26) ou `MEDIUM` (9).
- **Fraquezas técnicas e fornecedores de maior impacto:** `CWE-74` (Injection, 239 `CRITICAL`, média 9,00), `CWE-89` (SQL Injection, 163 `CRITICAL`) e `CWE-78` (OS Command Injection, 94 `CRITICAL`, 5 CISA KEV) lideram em severidade; nos registros CPE 2.3, `ibm` (97), `microsoft` (76, 4 KEV) e `mozilla` (75, 98,2% remoto sem login) lideram em `CRITICAL`.
- **Regras de Data Quality nascidas do dado real (6 regras):** 1.720 CVEs (11,1%) publicadas em 2026 possuem ID de ano anterior (embargo coordenado válido, preservadas com `dq_divulgacao_tardia = true`), e 783 (5,1%) não tinham nenhum CWE específico no array (`NVD-CWE-Other`/`noinfo`), normalizadas sem perda de linha.

### Extensão: priorização no Dia 0 (MLflow + Unity Catalog)

Como extensão opcional ao núcleo medalhão (desativável via `--params rodar_ml=nao`), construímos um modelo calibrado de triagem treinado **apenas com sinais disponíveis na publicação inicial (Dia 0)**, excluindo CVSS, CPE e tags pós-análise da NIST. No teste temporal Out-Dez/2026, o modelo registrado em `cyber_risk.gold.modelo_triagem_cve_dia0` atingiu **`PR AUC = 0,3841`** (`4,07x` a prevalência de `9,4%`) e **`ROC AUC = 0,8467`**, desempenho estatisticamente equivalente ao cenário com CPE pós-análise, sem aguardar a fila média de ~101,6 dias da NIST. A auditoria empírica Dia 0, o estudo de ablação de 6 cenários, os intervalos de confiança Bootstrap 95% e a curva de calibração estão detalhados em [docs/VALIDACAO.md](docs/VALIDACAO.md) (§5).

## Limitações conhecidas

- **Recorte de dados:** cobre apenas CVEs publicadas em 2026 (dezembro parcial até 04/12/2026) e já classificadas em CVSS v3.1 (`CRITICAL`, `HIGH` ou `MEDIUM`); CVEs ainda sem nota CVSS não entram na coleta atual.
- **Dependência temporal em `status_maturidade_dado`:** a tabela Gold `cves_por_mes` usa `CURRENT_DATE()` para classificar meses recentes na janela de fila da NIST (`<= 105 dias`), portanto o rótulo varia conforme o dia da execução.
- **Snapshot atual no ML:** embora o modelo Dia 0 exclua campos pós-análise (`CPE`, tags de referência e CVSS), o treino e o teste usam o snapshot mais recente da Silver em vez de snapshots históricos capturados no exato minuto da publicação.
- **Amostra pequena de CISA KEV no teste:** há apenas 20 falhas CISA KEV no recorte Out-Dez/2026; por isso, a taxa de captura de KEV é reportada como validação operacional complementar (sempre com denominador explícito), nunca como alvo de treino.
- **Escolha de cenário no teste:** a seleção do modelo de produção entre os 6 cenários da ablação foi feita no próprio teste temporal Out-Dez/2026 (sem validação separada), então as métricas do ML devem ser lidas como estimativa levemente otimista.

## Dashboard Databricks (versionado no DAB)

O painel `Cyber Risk Lakehouse: Panorama 2026 (NVD & MLflow)` está versionado em [dashboards/cyber_risk_dashboard.lvdash.json](dashboards/cyber_risk_dashboard.lvdash.json) e implantado via DAB em [resources/cyber_risk_dashboard.dashboard.yml](resources/cyber_risk_dashboard.dashboard.yml). Como o Databricks Free Edition restringe o link publicado ao workspace autenticado, abaixo estão as 4 páginas renderizadas *(também disponíveis com zoom em tela cheia no [Relatório interativo (GitHub Pages)](https://nayanearaujo.github.io/cyber-risk-lakehouse/) / [docs/index.html](docs/index.html))*:

### Página 1: Panorama Executivo 2026
KPIs anuais, evolução mensal com marcador da fila CVSS da NIST, distribuição por severidade, curva CISA KEV, matriz de exposição operacional e Top 10 CWEs.

![Panorama Executivo 2026](docs/images/01_panorama_executivo.png)

### Página 2: Priorização ML (MLflow)
Triagem calibrada no Dia 0 com filtro temporal, curva de ganho acumulado por decil, mix 100% empilhado por faixa ML, Top 50 CVEs clicáveis com explicabilidade local e estudo de ablação.

![Priorização ML (MLflow)](docs/images/02_priorizacao_ml.png)

### Página 3: Operações e Threat Hunting
Superfície de ataque dos Top 10 fornecedores CPE 2.3, divisão `CRITICAL` vs `Ponto cego` e fila acionável das 80 falhas CISA KEV clicáveis para a NVD.

![Operações e Threat Hunting](docs/images/03_threat_hunting.png)

### Página 4: Data Quality e Observabilidade
Funil de reconciliação Bronze -> Silver -> Gold (100% de retenção), cobertura CWE/CPE, auditoria das regras de Data Quality e monitoramento de drift do modelo.

![Data Quality e Observabilidade](docs/images/04_observabilidade.png)

## Estrutura do repositório

```text
cyber-risk-lakehouse/
├── databricks.yml                         # Bundle DAB portável (sem host/profile fixo)
├── dashboards/
│   └── cyber_risk_dashboard.lvdash.json   # Dashboard Databricks de 4 páginas (Executivo, ML, SecOps e Observabilidade)
├── resources/
│   ├── cyber_risk_dashboard.dashboard.yml # Recurso DAB do dashboard (lookup dinâmico de warehouse)
│   └── cyber_risk_pipeline.job.yml        # Job pipeline_risco_cibernetico (8 tasks, ano, extrair, backfill_contrato e rodar_ml)
├── src/
│   ├── pipeline_rules.py                  # Módulo Python puro compartilhado entre notebooks e testes unitários
│   ├── 00_setup_unity_catalog.sql         # Catálogo cyber_risk, schemas e volumes
│   ├── 00_validate_nvd_api.py             # Teste de conectividade com Databricks Secrets
│   ├── 01_bronze_ingestao_cves.py         # Ingestão parametrizada NVD com snapshots imutáveis + Auto Loader
│   ├── 02_silver_merge_cves.py            # Contrato Silver, CPE 2.3, sinais Dia 0, 6 regras de DQ e MERGE com CDF
│   ├── 03_gold_risk_marts.sql             # 6 tabelas Gold (marts, Threat Hunting e observabilidade) + ASSERT_TRUE
│   └── 04_ml_risk_prioritization.py       # Feature Engineering Dia 0, ablação, calibração, Bootstrap e registro UC
├── sql/
│   └── 01_qualidade_e_reconciliacao.sql   # Consultas de auditoria ponta a ponta e curva de ganho acumulado
├── docs/
│   ├── index.html                         # Relatório executivo e técnico interativo com zoom em tela cheia (pronto para GitHub Pages)
│   ├── images/                            # 7 prints recortados (4 do dashboard, 2 do Job 8/8 verde e 1 do DESCRIBE HISTORY)
│   ├── ARQUITETURA.md                     # Decisões técnicas, DAG e segurança
│   ├── DADOS.md                           # Contratos, regras de DQ e limitações
│   └── VALIDACAO.md                       # Evidências numéricas e visuais das execuções de 04-07/12/2026
├── scripts/
│   └── validate_repository.py             # Validação estática de segurança (zero segredos), DAB e dashboard
├── tests/
│   └── test_pipeline_rules.py             # 9 testes unitários locais (regras de DQ, CPE, snapshots, Gold e ML)
├── .github/workflows/validate.yml         # CI automático em Python 3.12 (ruff, sqlfluff, schema DAB, testes)
├── LICENSE                                # Licença MIT
├── pyproject.toml                         # Configuração do linter Python (ruff)
├── .sqlfluff                              # Configuração do linter SQL Databricks (sqlfluff)
├── requirements-dev.txt                   # Dependências de qualidade com versões fixadas
└── .gitignore
```

## Fontes e atribuição

- **NVD / NIST API 2.0:** https://nvd.nist.gov/developers/vulnerabilities
- **Aviso obrigatório dos Termos de Uso da NIST:** *"This product uses the NVD API but is not endorsed or certified by the NVD."*

## Autora

[Nayane Araujo](https://github.com/Nayanearaujo)
