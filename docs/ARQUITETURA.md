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
- **Silver encadeada (`silver_critical` -> `silver_high` -> `silver_medium`):** as três fatias executam `MERGE INTO cyber_risk.silver.cves`. Rodar uma por vez evita `ConcurrentAppendException` no Delta Lake.
- **Gold unificada (`gold_risco_cves`):** recria as seis tabelas analíticas e operacionais (`cves_por_mes`, `cves_por_cwe`, `cves_por_vetor_ataque`, `cves_por_vendor`, `cves_cisa_kev_acao` e `pipeline_observabilidade`) e roda a conferência conjunta de soma contra a Silver.
- **Extensão ML (`ml_priorizacao_risco`):** constrói a feature table estritamente de Dia 0 (auditada contra CVEs `Awaiting Analysis`/`Received`), aplica Bayesian Target Encoding out-of-fold sem leakage, roda estudo de ablação com 6 cenários, calibra probabilidades (`CalibratedClassifierCV`), calcula intervalos de confiança Bootstrap 95% e registra o modelo no Unity Catalog (`cyber_risk.gold.modelo_triagem_cve_dia0`) com assinatura via `mlflow.sklearn.log_model`.
- **Regras compartilhadas e testes sobre código real (`src/pipeline_rules.py`):** as funções determinísticas (extração de UUID, hash de snapshot imutável, seleção CVSS Primary/Secondary, CWE, CPE 2.3, Bayesian Target Encoding e Precision/Recall@K) vivem em módulo Python puro importado pelos notebooks e validado diretamente pelos 9 testes unitários.

## Precedência de parâmetros

- **No nível do Job (`parameters`):** `ano = "2026"`, `extrair = "nao"`, `backfill_contrato = "nao"` e `rodar_ml = "sim"`. Mudam entre execuções e valem para todas as tasks juntas. O padrão `extrair = "nao"` protege o Job contra chamadas repetidas e desnecessárias à API; para baixar novos meses ou outro ano, basta rodar `databricks bundle run pipeline_risco_cibernetico -p dev --params ano=2026,extrair=sim`. Quando o contrato Silver evolui com colunas novas, `backfill_contrato = "sim"` permite o preenchimento controlado uma única vez sem abrir mão da idempotência em execuções normais. Para rodar apenas o núcleo medalhão (Bronze, Silver e Gold) sem a extensão de ML, basta passar `--params rodar_ml=nao`.
- **No nível da task (`base_parameters`):** `severidade` (`CRITICAL`, `HIGH`, `MEDIUM`). Nunca vai para o nível do Job, pois parâmetros do Job sobrescrevem `base_parameters`.
- **No notebook (`dbutils.widgets`):** define os padrões para execução manual interativa.

## Segurança e conformidade com os Termos da NIST

- A chave da NVD fica exclusivamente no Databricks Secret Scope `cyber-risk` e nunca aparece em notebooks, YAML ou histórico do Git.
- O script `scripts/validate_repository.py` (rodado no GitHub Actions a cada push) bloqueia qualquer UUID literal em código, além de impedir `host` ou `profile` fixos no `databricks.yml`.
- A extração usa paginação completa (`resultsPerPage=2000`), pausa de 1,5 s entre requisições com chave (ou 20 s no modo público sem chave, mantendo as 3 tasks paralelas abaixo do limite público de 5 requisições / 30 s) e retry com backoff para respeitar os limites da NIST.
- Aviso obrigatório dos Termos de Uso: *This product uses the NVD API but is not endorsed or certified by the NVD.*
