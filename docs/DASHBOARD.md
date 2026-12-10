# Dashboard Databricks (versionado no DAB)

O painel `Cyber Risk Lakehouse: Panorama 2026 (NVD & MLflow)` está versionado em [dashboards/cyber_risk_dashboard.lvdash.json](../dashboards/cyber_risk_dashboard.lvdash.json) e implantado via DAB em [resources/cyber_risk_dashboard.dashboard.yml](../resources/cyber_risk_dashboard.dashboard.yml).

Como o Databricks Free Edition restringe o link publicado ao workspace autenticado, abaixo estão as 4 páginas renderizadas em 2800 px (também disponíveis com zoom interativo em [https://nayanearaujo.github.io/cyber-risk-lakehouse/](https://nayanearaujo.github.io/cyber-risk-lakehouse/)).

## Página 1: Panorama Executivo 2026
KPIs anuais, evolução mensal com marcador da fila CVSS da NIST, distribuição por severidade, curva CISA KEV, matriz de exposição operacional e Top 10 CWEs.

![Panorama Executivo 2026](images/01_panorama_executivo.png)

## Página 2: Priorização ML (MLflow)
Triagem calibrada no Dia 0 com filtro temporal, curva de ganho acumulado por decil, mix 100% empilhado por faixa ML, Top 50 CVEs clicáveis com explicabilidade local e estudo de ablação.

![Priorização ML (MLflow)](images/02_priorizacao_ml.png)

## Página 3: Operações e Threat Hunting
Superfície de ataque dos Top 10 fornecedores CPE 2.3, divisão `CRITICAL` vs `Ponto cego` e fila acionável das 80 falhas CISA KEV clicáveis para a NVD.

![Operações e Threat Hunting](images/03_threat_hunting.png)

## Página 4: Data Quality e Observabilidade
Funil de reconciliação Bronze -> Silver -> Gold (100% de retenção), cobertura CWE/CPE, auditoria das 6 regras de Data Quality e monitoramento de drift do modelo.

![Data Quality e Observabilidade](images/04_observabilidade.png)
