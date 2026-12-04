# Cyber Risk Lakehouse

Lakehouse de risco cibernético construído no Databricks Free Edition com dados públicos de vulnerabilidades (CVEs) da API NVD / NIST v2. O projeto implementa arquitetura medalhão completa no Unity Catalog (`cyber_risk`), gestão segura de credenciais com Databricks Secrets, regras de Data Quality desenhadas a partir do dado real de 2026, orquestração como código com Databricks Asset Bundles (DABs), testes automatizados no GitHub Actions e uma extensão de Feature Engineering + baseline interpretável no MLflow.

## Pergunta de negócio

*Qual é o panorama atual das vulnerabilidades `CRITICAL`, `HIGH` e `MEDIUM` publicadas pela NVD em 2026, quais fraquezas técnicas (`CWE`) e vetores de ataque concentram o maior risco explorável sem autenticação (inclusive falhas já exploradas no CISA KEV) e como priorizar automaticamente novas CVEs antes da pontuação CVSS final?*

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
    S --> ML["gold.cves_features_ml -> MLflow -> gold.cves_priorizacao_risco"]
    G1 --> DASH["AI/BI Dashboard (2 paginas)"]
    G2 --> DASH
    G3 --> DASH
    ML --> DASH
```

Detalhes completos em [docs/ARQUITETURA.md](docs/ARQUITETURA.md), [docs/DADOS.md](docs/DADOS.md) e [docs/VALIDACAO.md](docs/VALIDACAO.md).

## Decisões de engenharia (grão, chave, versão e escopo)

- **Fatia da Bronze:** um único notebook parametrizado ([src/01_bronze_ingestao_cves.py](src/01_bronze_ingestao_cves.py)) recebe `severidade` (`CRITICAL`, `HIGH` ou `MEDIUM`), `ano` e `extrair`. Pasta na Landing, checkpoint e tabela Delta são derivados automaticamente do parâmetro.
- **Grão e chave da Silver:** `cyber_risk.silver.cves` tem 1 linha por vulnerabilidade (`cve_id`) na revisão mais recente, com schema explícito e `COMMENT` em todas as colunas.
- **Critério de versão e idempotência:** `MERGE` por `cve_id` com condição `s.atualizado_em > t.atualizado_em` usando o campo nativo `lastModified` da NVD em UTC e Change Data Feed ativado. Na segunda execução via Job DAB, as três cargas da Silver registraram **0 linhas inseridas e 0 atualizadas**.
- **Decisão de escopo:** todas as 15.473 CVEs da Bronze permanecem na Silver com `vuln_status` preservado (`Analyzed`, `Modified`, `Deferred`, `Undergoing Analysis`, `Awaiting Analysis`, `Received`). Filtros analíticos (`vuln_status NOT IN ('Rejected', 'Disputed')`) acontecem na Gold.
- **Priorização de CVSS:** quase metade da base (7.604 CVEs) traz múltiplas métricas CVSS v3.1 (`Primary` da NIST e `Secondary` da CNA). A Silver prioriza `Primary` de forma determinística e registra a origem em `cvss_origem_tipo`.

## Principais resultados e insights de 2026 (04/12/2026)

### Conferências entre camadas

| Camada | `CRITICAL` | `HIGH` | `MEDIUM` | Total | Status |
|---|---:|---:|---:|---:|---|
| API NVD (`totalResults`) | 2.284 | 5.843 | 7.346 | 15.473 | OK |
| Bronze (36 arquivos mensais) | 2.284 | 5.843 | 7.346 | 15.473 | OK (0 `_rescued_data`) |
| Silver (`cyber_risk.silver.cves`) | 2.284 | 5.843 | 7.346 | 15.473 | OK (2º MERGE = 0 linhas) |
| Gold (`por_mes`, `por_cwe`, `por_vetor`) | 2.284 | 5.843 | 7.346 | 15.473 | OK (soma 100,01%) |

### Insights de risco cibernético

- **Concentração extrema em exposição remota sem autenticação:** 32,4% das CVEs de 2026 (`5.014` falhas) são exploráveis pela rede sem login e sem interação do usuário, mas concentram **86,9% das vulnerabilidades `CRITICAL` (1.984 de 2.284)** e **71,3% das falhas com exploração ativa no catálogo CISA KEV (57 de 80)**.
- **Olhar só para `CRITICAL` gera ponto cego:** 35 das 80 vulnerabilidades ativamente exploradas (CISA KEV) têm severidade `HIGH` (26) ou `MEDIUM` (9).
- **Fraquezas técnicas mais críticas:** `CWE-74` (Injection, 239 `CRITICAL`, média 9,00), `CWE-89` (SQL Injection, 162 `CRITICAL`) e `CWE-78` (OS Command Injection, 94 `CRITICAL`, 5 CISA KEV) lideram o topo de severidade.
- **Regras de Data Quality nascidas do dado real:** 1.720 CVEs (11,1%) publicadas em 2026 possuem ID de ano anterior (embargo coordenado válido, preservadas com `dq_divulgacao_tardia = true`), e 950 (6,1%) chegaram sem CWE específico (`NVD-CWE-Other`/`noinfo`), normalizadas sem perda de linha.
- **Baseline de priorização no MLflow (sem vazamento de CVSS):** usando apenas sinais disponíveis na publicação inicial (descrição textual, CWE, CNA, referências e CPEs) em validação temporal (treino Jan-Set, teste Out-Dez), o modelo atingiu **`ROC AUC = 0,8337`** e **`Recall = 70,7%`**. A faixa **`P1 - Urgente`** (12% da fila de teste) entregou **37,7% de falhas `CRITICAL` reais (4x acima da taxa média de 9,4%)**, capturando 45% das CISA KEV do trimestre.

## Job DAB validado (8 tasks em serverless)

Execução completa `477295603295175` concluída com **SUCCESS** em todas as 8 tarefas (4 min 24 s) usando `--params ano=2026,extrair=nao`:

- **Bronze (em paralelo):** `bronze_critical`, `bronze_high`, `bronze_medium`
- **Silver (encadeadas contra `ConcurrentAppendException`):** `silver_critical` -> `silver_high` -> `silver_medium`
- **Gold:** `gold_risco_cves`
- **ML / MLflow:** `ml_priorizacao_risco`

## AI/BI Dashboard (Lakeview, versionado no DAB)

O painel `Cyber Risk Lakehouse: Panorama 2026 (NVD & MLflow)` está versionado como código em [dashboards/cyber_risk_dashboard.lvdash.json](dashboards/cyber_risk_dashboard.lvdash.json) e implantado automaticamente pelo bundle em [resources/cyber_risk_dashboard.dashboard.yml](resources/cyber_risk_dashboard.dashboard.yml) usando lookup dinâmico do SQL Warehouse (`Serverless Starter Warehouse`):

- **Página 1 (Panorama Executivo 2026):** 4 KPIs com sparkline mensal, evolução mensal por severidade, curva de falhas CISA KEV, perfil de exposição operacional, matriz de risco (`attack_vector` x `privileges_required`), Top 15 CWEs e tabela detalhada com destaque condicional.
- **Página 2 (Priorização ML / MLflow):** filtro temporal (`teste_out_dez` vs `treino_jan_set`), 3 KPIs da fila `P1 - Urgente`, gráfico de lift real por faixa, matriz `Faixa ML x Severidade Real` e tabela clicável com as Top 50 CVEs priorizadas apontando direto para o boletim oficial da NIST.
- **Filtros globais:** filtro de severidade (`CRITICAL`, `HIGH`, `MEDIUM`) sincronizado entre as páginas.

## Estrutura do repositório

```text
cyber-risk-lakehouse/
├── databricks.yml                         # Bundle DAB portável (sem host/profile fixo)
├── dashboards/
│   └── cyber_risk_dashboard.lvdash.json   # AI/BI Dashboard de 2 páginas (Executivo + MLflow)
├── resources/
│   ├── cyber_risk_dashboard.dashboard.yml # Recurso DAB do dashboard (lookup dinâmico de warehouse)
│   └── cyber_risk_pipeline.job.yml        # Job pipeline_risco_cibernetico (8 tasks, ano e extrair)
├── src/
│   ├── 00_setup_unity_catalog.sql         # Catálogo cyber_risk, schemas e volumes
│   ├── 00_validate_nvd_api.py             # Teste de conectividade com Databricks Secrets
│   ├── 01_bronze_ingestao_cves.py         # Ingestão parametrizada NVD + Auto Loader
│   ├── 02_silver_merge_cves.py            # Contrato Silver, 5 regras de DQ e MERGE com CDF
│   ├── 03_gold_risk_marts.sql             # 3 tabelas Gold e conferência contra a Silver
│   └── 04_ml_risk_prioritization.py       # Feature Engineering e baseline temporal no MLflow
├── sql/
│   └── 01_qualidade_e_reconciliacao.sql   # Consultas de auditoria ponta a ponta
├── docs/
│   ├── ARQUITETURA.md                     # Decisões técnicas, DAG e segurança
│   ├── DADOS.md                           # Contratos, regras de DQ e limitações
│   └── VALIDACAO.md                       # Evidências numéricas da execução de 04/12/2026
├── scripts/
│   └── validate_repository.py             # Validação estática de segurança (zero segredos) e DAB
├── tests/
│   └── test_pipeline_rules.py             # Testes unitários locais (regras de DQ, Gold e no-leakage)
├── .github/workflows/validate.yml         # CI automático no GitHub Actions
├── requirements-dev.txt
└── .gitignore
```

## Como reproduzir

1. Autentique na CLI do Databricks com OAuth:
   ```bash
   databricks auth login --host https://<seu-workspace>.cloud.databricks.com --profile dev
   ```
2. Salve sua chave pessoal gratuita da NIST direto no Databricks Secret Scope (nunca em arquivos):
   ```bash
   databricks secrets create-scope cyber-risk -p dev
   databricks secrets put-secret cyber-risk nvd_api_key -p dev
   ```
3. Crie o catálogo e os volumes executando [src/00_setup_unity_catalog.sql](src/00_setup_unity_catalog.sql).
4. Valide e publique o bundle:
   ```bash
   databricks bundle validate --strict -p dev
   databricks bundle deploy -p dev
   ```
5. Rode a primeira carga extraindo da API e, nas execuções seguintes, use o padrão sem reextrair:
   ```bash
   # Primeira carga com extração das APIs
   databricks bundle run pipeline_risco_cibernetico -p dev --params ano=2026,extrair=sim

   # Reprocessamento idempotente usando os arquivos já salvos na Landing
   databricks bundle run pipeline_risco_cibernetico -p dev
   ```
6. Validação local (segurança e testes unitários):
   ```bash
   python scripts/validate_repository.py
   python -m unittest discover -s tests -v
   ```

## Fontes e atribuição

- **NVD / NIST API 2.0:** https://nvd.nist.gov/developers/vulnerabilities
- **Aviso obrigatório dos Termos de Uso da NIST:** *"This product uses the NVD API but is not endorsed or certified by the NVD."*

## Autora

[Nayane Araujo](https://github.com/Nayanearaujo)
