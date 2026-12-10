# Cyber Risk Lakehouse

[![Validar repositório](https://github.com/Nayanearaujo/cyber-risk-lakehouse/actions/workflows/validate.yml/badge.svg)](https://github.com/Nayanearaujo/cyber-risk-lakehouse/actions/workflows/validate.yml)

Lakehouse de risco cibernético no Databricks (Unity Catalog, Delta Lake, PySpark Serverless, Spark SQL e Databricks Asset Bundles) sobre vulnerabilidades públicas (CVEs) de 2026 da API NVD / NIST v2.

**Links rápidos:** [Relatório interativo (GitHub Pages)](https://nayanearaujo.github.io/cyber-risk-lakehouse/) · [Dashboard (prints)](docs/DASHBOARD.md) · [Validação e ML](docs/VALIDACAO.md) · [Arquitetura](docs/ARQUITETURA.md) · [Contratos e DQ](docs/DADOS.md) · [CI (Actions)](https://github.com/Nayanearaujo/cyber-risk-lakehouse/actions)

## Pergunta de negócio

*Qual é o panorama das vulnerabilidades `CRITICAL`, `HIGH` e `MEDIUM` publicadas pela NVD em 2026, quais fraquezas técnicas (`CWE`), fornecedores (`CPE`) e vetores de ataque concentram o maior risco explorável sem autenticação (inclusive falhas ativas no CISA KEV), e como priorizar novas CVEs já no Dia 0?*

## Mapa de evidências

| # | Requisito | Onde conferir |
|---|---|---|
| 1 | Catálogo, schemas e volumes | [src/00_setup_unity_catalog.sql](src/00_setup_unity_catalog.sql) + [docs/ARQUITETURA.md](docs/ARQUITETURA.md) |
| 2 | Extração para Landing conferida contra API | [src/01_bronze_ingestao_cves.py](src/01_bronze_ingestao_cves.py) + [docs/VALIDACAO.md](docs/VALIDACAO.md) (§1: 36/36 = 15.473) |
| 3 | Bronze parametrizada (widget `severidade`) | [src/01_bronze_ingestao_cves.py](src/01_bronze_ingestao_cves.py) + [resources/cyber_risk_pipeline.job.yml](resources/cyber_risk_pipeline.job.yml) |
| 4 | Silver com contrato, `COMMENT` e `MERGE` idempotente | [src/02_silver_merge_cves.py](src/02_silver_merge_cves.py) + [src/silver_transforms.py](src/silver_transforms.py) + [docs/VALIDACAO.md](docs/VALIDACAO.md) (§2: 0/0) |
| 5 | Pelo menos 3 regras de Data Quality do dado real | [src/silver_transforms.py](src/silver_transforms.py) + [docs/DADOS.md](docs/DADOS.md) (§3: 6 regras, 783 e 1.720 reais) |
| 6 | Pelo menos 2 tabelas Gold com conferência | [src/03_gold_risk_marts.sql](src/03_gold_risk_marts.sql) (6 tabelas + `ASSERT_TRUE`) + [docs/VALIDACAO.md](docs/VALIDACAO.md) (§3) |
| 7 | Repositório com commits incrementais | Histórico Git em `main` + tags `v1.0-entrega` e `v1.1-portfolio` |
| 8 | Job no bundle DAB com execução completa | [databricks.yml](databricks.yml) + [resources/cyber_risk_pipeline.job.yml](resources/cyber_risk_pipeline.job.yml) + [docs/VALIDACAO.md](docs/VALIDACAO.md) |
| 9 | README com grão, chave, versão e escopo | Seção [Decisões de engenharia](#decisões-de-engenharia-grão-chave-versão-e-escopo) + [docs/DADOS.md](docs/DADOS.md) |
| 10 | Chave fora do repositório e do histórico | Databricks Secrets (`cyber-risk`) + [scripts/validate_repository.py](scripts/validate_repository.py) + [.github/workflows/validate.yml](.github/workflows/validate.yml) |

## Arquitetura e camadas

```mermaid
flowchart LR
    API["API NVD / NIST v2"] --> L["Volume Landing (JSON mensal)"]
    SEC["Databricks Secrets (cyber-risk)"] -. "apiKey via dbutils.secrets.get" .-> API
    L --> B["Bronze (3 tabelas via Auto Loader)"]
    B --> S["Silver: silver.cves (leitura incremental + DQ + MERGE + CDF)"]
    S --> G["Gold: 6 tabelas SQL + ASSERT_TRUE"]
    S -. "rodar_ml=auto|sim" .-> ML["Extensão ML: Dia 0 (MLflow + UC)"]
    G --> DASH["Dashboard Databricks (4 páginas)"]
    ML --> DASH
```

| Camada | Objeto no Unity Catalog (`cyber_risk`) | Reconciliação (2026) |
|---|---|---|
| Landing / Bronze | `bronze.cves_{critical,high,medium}_raw` | 36/36 meses = **15.473** CVEs (0 `_rescued_data`) |
| Silver | `silver.cves` (39 colunas comentadas + CDF) | **15.473** CVEs (0/0 linhas nas re-execuções) |
| Gold | 6 marts SQL (`por_mes`, `por_cwe`, `por_vetor`, `por_vendor`, `cisa_kev_acao`, `pipeline_observabilidade`) | **15.473** CVEs (retenção 100%, `ASSERT_TRUE` OK) |
| ML (opcional) | `gold.cves_priorizacao_risco` + `gold.modelo_triagem_cve_dia0` | Desligado por padrão no Job (`rodar_ml=nao`) |

## Decisões de engenharia (grão, chave, versão e escopo)

- **Bronze parametrizada e snapshots imutáveis:** um notebook único ([src/01_bronze_ingestao_cves.py](src/01_bronze_ingestao_cves.py)) atende `CRITICAL`, `HIGH` e `MEDIUM` com pastas, checkpoints e tabelas isolados. Só grava nova revisão (`mes=MM_rev=<ts>.json`) quando o hash canônico do conteúdo muda.
- **Leitura incremental na Silver (eficiência de custo):** [src/silver_transforms.py](src/silver_transforms.py) filtra apenas arquivos da Bronze com `_ingested_at > max(_atualizado_na_silver)` da fatia; sem arquivos novos, pula `explode`, DQ e `MERGE` sem reprocessar a Bronze inteira (`backfill_contrato=sim` permite recarga controlada em evoluções de schema).
- **Grão, chave, versão e idempotência:** `cyber_risk.silver.cves` mantém 1 linha por `cve_id` com `MERGE` condicionado a `s.atualizado_em > t.atualizado_em` (UTC), `PRIMARY KEY`, Change Data Feed e 6 regras de DQ do dado real (preservando 1.720 embargos tardios válidos e normalizando 783 CWEs genéricos).
- **Escopo analítico e seleção de CVSS:** a Silver preserva todas as 15.473 CVEs com `vuln_status` visível e prioriza CVSS v3.1 `Primary` (NIST) sobre `Secondary` (CNA); a Gold aplica `vuln_status NOT IN ('Rejected', 'Disputed')` e falha o Job via `ASSERT_TRUE` se houver divergência de contagem.
- **Extensão de ML sob demanda:** o treino/calibração no Dia 0 ([src/ml_day0_pipeline.py](src/ml_day0_pipeline.py)) vem com `rodar_ml = "nao"` por padrão no Job para não pagar retreino sem alteração na Silver; suporta `rodar_ml = "auto"` (só retreina se a Silver mudou) e `rodar_ml = "sim"` (força retreino). Detalhes em [docs/VALIDACAO.md](docs/VALIDACAO.md) (§5).
- **Limitações conhecidas:** recorte de 2026 até 04/12/2026 sobre CVEs já pontuadas em CVSS v3.1; `status_maturidade_dado` usa `CURRENT_DATE()`; o ML usa snapshot atual com 20 casos CISA KEV no teste Out-Dez/2026 (detalhes em [docs/DADOS.md](docs/DADOS.md) e [docs/VALIDACAO.md](docs/VALIDACAO.md)).

## Como reproduzir

**Pré-requisitos:** Databricks Free Edition, Databricks CLI (`>= 0.218`), Python `3.12` *(testes locais)* e chave gratuita da API NVD / NIST *(opcional; sem chave usa modo público com pausa de 20 s)*.

1. Autentique na CLI com OAuth:
   ```bash
   databricks auth login --host https://<seu-workspace>.cloud.databricks.com --profile dev
   ```
2. *(Opcional, recomendado)* Salve sua chave NIST no Databricks Secret Scope (nunca em arquivos):
   ```bash
   databricks secrets create-scope cyber-risk -p dev
   databricks secrets put-secret cyber-risk nvd_api_key -p dev
   ```
3. Valide e publique o bundle *(ajuste `variables.warehouse_id.lookup.warehouse` em `databricks.yml` se seu SQL Warehouse tiver outro nome; os notebooks criam catálogo/schemas/volumes com `IF NOT EXISTS` ou rode [src/00_setup_unity_catalog.sql](src/00_setup_unity_catalog.sql))*:
   ```bash
   databricks bundle validate --strict -p dev
   databricks bundle deploy -p dev
   ```
4. Execute a 1ª carga extraindo da API e, nas execuções seguintes, rode com o padrão eficiente em custo (`extrair=nao, rodar_ml=nao`):
   ```bash
   # Primeira carga com extração da API (sem chave, execute uma severidade por vez no notebook 01)
   databricks bundle run pipeline_risco_cibernetico -p dev --params ano=2026,extrair=sim,rodar_ml=auto

   # Execução diária idempotente e sem reprocessamento desnecessário
   databricks bundle run pipeline_risco_cibernetico -p dev
   ```
5. Validação local (segurança, DAB e 10 testes unitários):
   ```bash
   python scripts/validate_repository.py
   python -m unittest discover -s tests -v
   ```

## Estrutura do repositório

```text
cyber-risk-lakehouse/
├── databricks.yml                         # Bundle DAB portável (sem host/profile fixo)
├── resources/
│   ├── cyber_risk_pipeline.job.yml        # Job serverless (8 tasks; extrair=nao, rodar_ml=nao)
│   └── cyber_risk_dashboard.dashboard.yml # Recurso DAB do dashboard (lookup dinâmico de warehouse)
├── dashboards/
│   └── cyber_risk_dashboard.lvdash.json   # Dashboard Databricks de 4 páginas
├── src/
│   ├── pipeline_rules.py                  # Regras puras compartilhadas (DQ, CPE, TE, gating ML)
│   ├── silver_transforms.py               # Funções modulares da Silver (leitura incremental + MERGE)
│   ├── ml_day0_pipeline.py                # Funções modulares de ML Dia 0, ablação, calibração e MLflow
│   ├── 00_setup_unity_catalog.sql         # Setup do catálogo cyber_risk, schemas e volumes
│   ├── 00_validate_nvd_api.py             # Teste de conectividade com Databricks Secrets / modo público
│   ├── 01_bronze_ingestao_cves.py         # Notebook Bronze parametrizado (snapshots imutáveis + Auto Loader)
│   ├── 02_silver_merge_cves.py            # Notebook orquestrador da Silver (~108 linhas)
│   ├── 03_gold_risk_marts.sql             # 6 tabelas Gold SQL + reconciliação com ASSERT_TRUE
│   └── 04_ml_risk_prioritization.py       # Notebook orquestrador opcional de ML (~133 linhas)
├── sql/01_qualidade_e_reconciliacao.sql   # Auditoria SQL ponta a ponta
├── docs/                                  # ARQUITETURA.md, DADOS.md, VALIDACAO.md, DASHBOARD.md, index.html e images/
├── scripts/validate_repository.py         # Validação estática de segurança, DAB e dashboard
├── tests/test_pipeline_rules.py           # 10 testes unitários sobre código compartilhado
└── .github/workflows/validate.yml         # CI em Python 3.12 (ruff, sqlfluff, schema DAB e testes)
```

## Fontes e atribuição

- **NVD / NIST API 2.0:** https://nvd.nist.gov/developers/vulnerabilities
- **Aviso obrigatório dos Termos de Uso da NIST:** *"This product uses the NVD API but is not endorsed or certified by the NVD."*

## Autora

[Nayane Araujo](https://github.com/Nayanearaujo)
