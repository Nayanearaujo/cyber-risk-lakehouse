"""Validação estática de segurança, bundle DAB e estrutura do repositório."""
import argparse
import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

try:
    import jsonschema
except ImportError:
    jsonschema = None

ROOT = Path(__file__).resolve().parents[1]

UUID_LITERAL_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
TEXT_EXTENSIONS = {".py", ".sql", ".yml", ".yaml", ".md", ".txt", ".json"}
IGNORE_DIRS = {".git", ".databricks", ".venv", "__pycache__"}

EXPECTED_TASKS = {
    "bronze_critical",
    "bronze_high",
    "bronze_medium",
    "silver_critical",
    "silver_high",
    "silver_medium",
    "gold_risco_cves",
    "ml_priorizacao_risco",
}


def iter_project_files():
    for path in ROOT.rglob("*"):
        if any(part in IGNORE_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in TEXT_EXTENSIONS:
            yield path


def check_no_secrets_or_personal_hosts():
    errors = []
    for path in iter_project_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        rel = path.relative_to(ROOT)
        if rel.suffix in {".py", ".sql", ".yml", ".yaml"} and rel.name != "test_pipeline_rules.py":
            if UUID_LITERAL_RE.search(text):
                errors.append(f"Possível chave UUID literal encontrada em {rel}")
        if rel.name == "databricks.yml":
            if "cloud.databricks.com" in text:
                errors.append("databricks.yml não deve fixar host de workspace (use o perfil CLI)")
            if "profile:" in text:
                errors.append("databricks.yml não deve fixar profile local (use -p <perfil>)")
        if re.search(r"dbc-[0-9a-f]{8}-[0-9a-f]{4}", text):
            errors.append(f"URL pessoal de workspace Databricks encontrada em {rel}")
    return errors


def check_bundle_and_job_dag():
    errors = []
    bundle_file = ROOT / "databricks.yml"
    job_file = ROOT / "resources" / "cyber_risk_pipeline.job.yml"

    if not bundle_file.exists():
        return ["databricks.yml não encontrado na raiz"]
    if not job_file.exists():
        return ["resources/cyber_risk_pipeline.job.yml não encontrado"]

    job_text = job_file.read_text(encoding="utf-8")
    bundle_text = bundle_file.read_text(encoding="utf-8")

    if yaml is not None:
        bundle = yaml.safe_load(bundle_text)
        if bundle.get("bundle", {}).get("name") != "cyber-risk-lakehouse":
            errors.append("bundle.name deve ser 'cyber-risk-lakehouse'")

        job_doc = yaml.safe_load(job_text)
        job = job_doc["resources"]["jobs"]["pipeline_risco_cibernetico"]

        if job.get("max_concurrent_runs") != 1:
            errors.append("max_concurrent_runs deve ser 1")

        param_names = {p["name"]: p["default"] for p in job.get("parameters", [])}
        if (
            param_names.get("ano") != "2026"
            or param_names.get("extrair") != "nao"
            or param_names.get("backfill_contrato") != "nao"
            or param_names.get("rodar_ml") != "sim"
        ):
            errors.append(
                "Parâmetros do Job devem declarar ano='2026', extrair='nao', backfill_contrato='nao' e rodar_ml='sim'"
            )
        if "severidade" in param_names:
            errors.append("severidade não pode ficar nos parâmetros do Job (sobrescreveria as tasks)")

        tasks = {t["task_key"]: t for t in job.get("tasks", [])}
        if set(tasks) != EXPECTED_TASKS:
            errors.append(f"Tasks esperadas: {sorted(EXPECTED_TASKS)}; encontradas: {sorted(tasks)}")

        for key, task in tasks.items():
            nb_rel = task["notebook_task"]["notebook_path"]
            nb_path = (job_file.parent / nb_rel).resolve()
            if not nb_path.exists():
                errors.append(f"Notebook da task {key} não existe: {nb_rel}")

        silver_high_deps = {d["task_key"] for d in tasks["silver_high"].get("depends_on", [])}
        silver_med_deps = {d["task_key"] for d in tasks["silver_medium"].get("depends_on", [])}
        if "silver_critical" not in silver_high_deps:
            errors.append("silver_high deve depender de silver_critical para evitar ConcurrentAppendException")
        if "silver_high" not in silver_med_deps:
            errors.append("silver_medium deve depender de silver_high para evitar ConcurrentAppendException")
    else:
        if "name: cyber-risk-lakehouse" not in bundle_text:
            errors.append("bundle.name deve ser 'cyber-risk-lakehouse'")
        found_tasks = set(re.findall(r"-\s+task_key:\s+(\S+)", job_text))
        if found_tasks != EXPECTED_TASKS:
            errors.append(f"Tasks esperadas: {sorted(EXPECTED_TASKS)}; encontradas: {sorted(found_tasks)}")
        for nb_rel in re.findall(r"notebook_path:\s+(\S+)", job_text):
            nb_path = (job_file.parent / nb_rel).resolve()
            if not nb_path.exists():
                errors.append(f"Notebook referenciado não existe: {nb_rel}")

    return errors


def check_dashboard_json():
    errors = []
    dash_file = ROOT / "dashboards" / "cyber_risk_dashboard.lvdash.json"
    if not dash_file.exists():
        return ["dashboards/cyber_risk_dashboard.lvdash.json não encontrado"]
    try:
        doc = json.loads(dash_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"JSON inválido no dashboard: {exc}"]

    if not doc.get("datasets") or not doc.get("pages"):
        errors.append("Dashboard deve declarar datasets e pages")
    canvas_pages = [p for p in doc.get("pages", []) if p.get("pageType") == "PAGE_TYPE_CANVAS"]
    if len(canvas_pages) < 4:
        errors.append(f"Dashboard deve conter 4 páginas analíticas (encontradas: {len(canvas_pages)})")
    for ds in doc.get("datasets", []):
        sql_text = "".join(ds.get("queryLines", []))
        if "cyber_risk." in sql_text:
            errors.append(f"Dataset {ds.get('name')} não deve fixar catálogo na query (use dataset_catalog/dataset_schema)")
    return errors


def _normalize_re2_patterns(node):
    """Traduz escapes RE2 (ex: \\p{...}) para expressão compatível com o módulo re do Python."""
    if isinstance(node, dict):
        cleaned = {}
        for k, v in node.items():
            if k == "pattern" and isinstance(v, str) and r"\p{" in v:
                v = re.sub(r"\\p\{[^}]+\}", r"\\w", v)
            cleaned[k] = _normalize_re2_patterns(v)
        return cleaned
    if isinstance(node, list):
        return [_normalize_re2_patterns(item) for item in node]
    return node


def check_dab_official_schema(schema_path):
    """Valida databricks.yml + resources/*.yml contra o schema oficial de `databricks bundle schema`."""
    if yaml is None or jsonschema is None:
        return ["PyYAML e jsonschema são obrigatórios para validar --dab-schema"]
    schema = _normalize_re2_patterns(json.loads(Path(schema_path).read_text(encoding="utf-8-sig")))
    merged = yaml.safe_load((ROOT / "databricks.yml").read_text(encoding="utf-8")) or {}
    merged.setdefault("resources", {})
    for res_file in sorted((ROOT / "resources").glob("*.yml")):
        doc = yaml.safe_load(res_file.read_text(encoding="utf-8")) or {}
        for kind, items in (doc.get("resources") or {}).items():
            merged["resources"].setdefault(kind, {}).update(items)

    validator = jsonschema.Draft202012Validator(schema)
    schema_errors = sorted(validator.iter_errors(merged), key=lambda e: list(e.path))
    return [f"DAB schema ({'.'.join(str(p) for p in err.path) or 'root'}): {err.message}" for err in schema_errors[:10]]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dab-schema", help="Caminho para JSON gerado por `databricks bundle schema`")
    args = parser.parse_args()

    errors = []
    errors.extend(check_no_secrets_or_personal_hosts())
    errors.extend(check_bundle_and_job_dag())
    errors.extend(check_dashboard_json())
    if args.dab_schema:
        errors.extend(check_dab_official_schema(args.dab_schema))

    if errors:
        print("Falhas na validação do repositório:")
        for err in errors:
            print(f" - {err}")
        sys.exit(1)

    extra = " + schema oficial DAB" if args.dab_schema else ""
    print(f"Validação estática OK: segurança, bundle DAB, DAG e notebooks conferidos{extra}.")


if __name__ == "__main__":
    main()
