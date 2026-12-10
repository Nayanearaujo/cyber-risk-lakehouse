# Arquitetura e decisões técnicas

## Visão geral

O `cyber-risk-lakehouse` extrai vulnerabilidades de software (CVEs) publicadas em 2026 na API pública NVD / NIST v2 e processa os dados no Databricks Free Edition seguindo a arquitetura medalhão no Unity Catalog (`cyber_risk`).

Todo o fluxo é declarado como código via Databricks Asset Bundles (`databricks.yml` e `resources/cyber_risk_pipeline.job.yml`), com compute serverless em modo `STANDARD` e validação estática contínua no GitHub Actions.

## Armazenamento e Unity Catalog

| Objeto | Nome no Databricks | Responsabilidade |
|---|---|---|
| Catálogo | `cyber_risk` | Isolamento completo dos dados do projeto |
| Schemas | `bronze`, `silver`, `gold` | Separação das camadas medalhão |
| Volume Landing | `/Volumes/cyber_risk/bronze/landing/<severidade>/ano=2026/mes=MM*.json` | Snapshots JSON imutáveis (com arquivo de revisão `_rev=<ts>` apenas quando o conteúdo muda) conferidos contra `totalResults` |
| Volume Checkpoints | `/Volumes/cyber_risk/bronze/checkpoints/cves_<severidade>_raw` | Estado do Auto Loader e `_schema` isolados por fatia |
| Secret Scope | `cyber-risk` (chave `nvd_api_key`) | Chave pessoal da API NVD lida somente por `dbutils.secrets.get` |

## Grafo do Job (`pipeline_risco_cibernetico`)

```mermaid
flowchart TD
    BC["bronze_critical"] --> SC["silver_critical"]
    BH["bronze_high"] --> SH["silver_high"]
    BM["bronze_medium"] --> SM["silver_medium"]
    SC --> SH
    SH --> SM
    SM --> G["gold_risco_cves"]
    G --> ML["ml_priorizacao_risco"]
    ML --> D["cyber_risk_dashboard (Databricks)"]
```

### Por que o DAG foi desenhado assim

- **Bronze em paralelo (`bronze_critical`, `bronze_high`, `bronze_medium`):** cada severidade escreve em sua própria pasta, checkpoint e tabela Delta (`cves_critical_raw`, `cves_high_raw`, `cves_medium_raw`), sem risco de colisão.
- **Silver incremental e encadeada (`silver_critical` -> `silver_high` -> `silver_medium`):** usa `src/silver_transforms.py` para filtrar apenas arquivos novos da Bronze (`_ingested_at > max(_atualizado_na_silver)` da fatia), evitando reler a Bronze inteira em execuções sem novidades, e executa `MERGE INTO cyber_risk.silver.cves` uma fatia por vez para evitar `ConcurrentAppendException`.
- **Gold unificada (`gold_risco_cves`):** recria as seis tabelas analíticas e operacionais (`cves_por_mes`, `cves_por_cwe`, `cves_por_vetor_ataque`, `cves_por_vendor`, `cves_cisa_kev_acao` e `pipeline_observabilidade`) e roda a conferência conjunta de soma contra a Silver com `ASSERT_TRUE`.
- **Extensão ML sob demanda (`ml_priorizacao_risco`):** usa `src/ml_day0_pipeline.py` com parâmetro `rodar_ml` (`nao` por padrão no Job para evitar custo de retreino desnecessário, `auto` para retreinar apenas quando a Silver foi atualizada e `sim` para forçar retreino completo com ablação, calibração e registro no Unity Catalog).
- **Modularização e testes sobre código real (`src/pipeline_rules.py`, `src/silver_transforms.py`, `src/ml_day0_pipeline.py`):** separa funções determinísticas, transformações PySpark e pipeline de ML dos notebooks orquestradores, mantendo 10 testes unitários sobre lógica compartilhada.

## Precedência de parâmetros

- **No nível do Job (`parameters`):** `ano = "2026"`, `extrair = "nao"`, `backfill_contrato = "nao"` e `rodar_ml = "nao"`. Mudam entre execuções e valem para todas as tasks juntas. O padrão `extrair = "nao"` e `rodar_ml = "nao"` protege o Job contra chamadas repetidas à API e contra retreino/sobrescrita de tabelas de ML quando nenhum dado novo chegou. Para baixar novos meses ou outro ano, basta rodar `databricks bundle run pipeline_risco_cibernetico -p dev --params ano=2026,extrair=sim,rodar_ml=auto`. Quando o contrato Silver evolui com colunas novas, `backfill_contrato = "sim"` permite o preenchimento controlado uma única vez sem abrir mão da leitura incremental em execuções normais.
- **No nível da task (`base_parameters`):** `severidade` (`CRITICAL`, `HIGH`, `MEDIUM`). Nunca vai para o nível do Job, pois parâmetros do Job sobrescrevem `base_parameters`.
- **No notebook (`dbutils.widgets`):** define os padrões para execução manual interativa.

## Segurança e conformidade com os Termos da NIST

- A chave da NVD fica exclusivamente no Databricks Secret Scope `cyber-risk` e nunca aparece em notebooks, YAML ou histórico do Git.
- O script `scripts/validate_repository.py` (rodado no GitHub Actions a cada push) bloqueia qualquer UUID literal em código, além de impedir `host` ou `profile` fixos no `databricks.yml`.
- A extração usa paginação completa (`resultsPerPage=2000`), pausa de 1,5 s entre requisições com chave (ou 20 s no modo público sem chave, mantendo as 3 tasks paralelas abaixo do limite público de 5 requisições / 30 s) e retry com backoff para respeitar os limites da NIST.
- Aviso obrigatório dos Termos de Uso: *This product uses the NVD API but is not endorsed or certified by the NVD.*
