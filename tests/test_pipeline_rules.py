"""Testes unitários locais das regras de Bronze imutável, Silver (CVSS/CPE/MERGE), Gold e ML."""
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def select_cvss_metric(metrics_list):
    """Espelha a regra determinística da Silver: Primary primeiro, fallback Secondary, trata ausência."""
    if not metrics_list:
        return None, None, True, False
    primary = [m for m in metrics_list if m.get("type") == "Primary"]
    chosen = primary[0] if primary else metrics_list[0]
    score = chosen.get("baseScore")
    mtype = chosen.get("type")
    sem_cvss = score is None or mtype is None
    apenas_sec = (mtype is not None) and (mtype != "Primary")
    return score, mtype, sem_cvss, apenas_sec


def parse_cpe_vendor_product(cpe_criteria):
    """Espelha a extração de vendor e produto do padrão CPE 2.3."""
    if not cpe_criteria:
        return "nao_informado", "nao_informado"
    parts = cpe_criteria.split(":")
    if len(parts) < 5:
        return "nao_informado", "nao_informado"
    vendor = parts[3].strip().lower()
    product = parts[4].strip().lower()
    vendor = vendor if vendor not in ("", "*") else "nao_informado"
    product = product if product not in ("", "*") else "nao_informado"
    return vendor, product


def write_immutable_month_snapshot(year_dir, month, payload_doc, rev_tag):
    """Espelha a regra de arquivos imutáveis da Bronze para permitir revisões no Auto Loader."""
    def doc_hash(d):
        return hashlib.sha256(
            json.dumps(d.get("vulnerabilities", []), sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()

    candidates = sorted(year_dir.glob(f"mes={month:02d}*.json"))
    latest = candidates[-1] if candidates else None
    if latest is None:
        target = year_dir / f"mes={month:02d}.json"
        target.write_text(json.dumps(payload_doc), encoding="utf-8")
        return target, "novo"
    old_doc = json.loads(latest.read_text(encoding="utf-8"))
    if doc_hash(old_doc) == doc_hash(payload_doc):
        return latest, "sem_alteracao"
    rev_target = year_dir / f"mes={month:02d}_rev={rev_tag}.json"
    rev_target.write_text(json.dumps(payload_doc), encoding="utf-8")
    return rev_target, "revisao"


class CyberRiskPipelineRulesTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.execute(
            """
            CREATE TABLE silver_cves (
                cve_id TEXT PRIMARY KEY,
                severidade_fatia TEXT NOT NULL,
                publicado_em TEXT NOT NULL,
                atualizado_em TEXT NOT NULL,
                vuln_status TEXT NOT NULL,
                cvss_score REAL,
                attack_vector TEXT,
                privileges_required TEXT,
                user_interaction TEXT,
                cwe_principal TEXT,
                vendor_principal TEXT,
                eh_explorada_cisa_kev INTEGER,
                dq_divulgacao_tardia INTEGER
            )
            """
        )

    def tearDown(self):
        self.db.close()

    def test_uuid_extraction_cleans_trailing_control_char(self):
        dirty = "12345678-1234-1234-1234-1234567890ab\x16"
        match = UUID_RE.search(dirty)
        self.assertIsNotNone(match)
        self.assertEqual(len(match.group(0)), 36)
        self.assertEqual(match.group(0), "12345678-1234-1234-1234-1234567890ab")

    def test_cvss_selection_prioritizes_primary_and_distinguishes_missing_from_secondary(self):
        score, mtype, sem, sec = select_cvss_metric(
            [{"type": "Secondary", "baseScore": 8.1}, {"type": "Primary", "baseScore": 9.8}]
        )
        self.assertEqual((score, mtype, sem, sec), (9.8, "Primary", False, False))

        score2, mtype2, sem2, sec2 = select_cvss_metric([{"type": "Secondary", "baseScore": 7.5}])
        self.assertEqual((score2, mtype2, sem2, sec2), (7.5, "Secondary", False, True))

        score3, mtype3, sem3, sec3 = select_cvss_metric([])
        self.assertEqual((score3, mtype3, sem3, sec3), (None, None, True, False))

    def test_cpe_parsing_extracts_vendor_and_product(self):
        self.assertEqual(
            parse_cpe_vendor_product("cpe:2.3:a:Microsoft:Exchange_Server:2019:*:*:*:*:*:*:*"),
            ("microsoft", "exchange_server"),
        )
        self.assertEqual(parse_cpe_vendor_product(None), ("nao_informado", "nao_informado"))
        self.assertEqual(parse_cpe_vendor_product("cpe:2.3:o:*:*:*:*:*:*:*:*:*:*"), ("nao_informado", "nao_informado"))

    def test_immutable_bronze_snapshot_creates_revision_only_on_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            year_dir = Path(tmp)
            doc_v1 = {"vulnerabilities": [{"cve": {"id": "CVE-2026-0001", "lastModified": "2026-01-10"}}]}
            doc_v2 = {"vulnerabilities": [{"cve": {"id": "CVE-2026-0001", "lastModified": "2026-02-01"}}]}

            p1, st1 = write_immutable_month_snapshot(year_dir, 1, doc_v1, "20260115T000000Z")
            self.assertEqual(st1, "novo")
            self.assertEqual(p1.name, "mes=01.json")

            p2, st2 = write_immutable_month_snapshot(year_dir, 1, doc_v1, "20260120T000000Z")
            self.assertEqual(st2, "sem_alteracao")
            self.assertEqual(p2.name, "mes=01.json")

            p3, st3 = write_immutable_month_snapshot(year_dir, 1, doc_v2, "20260205T000000Z")
            self.assertEqual(st3, "revisao")
            self.assertEqual(p3.name, "mes=01_rev=20260205T000000Z.json")
            self.assertEqual(len(list(year_dir.glob("mes=01*.json"))), 2)

    def test_versioned_merge_updates_only_newer_revision(self):
        self.db.execute(
            "INSERT INTO silver_cves VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("CVE-2026-0001", "HIGH", "2026-01-10", "2026-01-15T00:00:00", "Analyzed", 8.0, "NETWORK", "NONE", "NONE", "CWE-89", "apache", 0, 0),
        )
        # Simula 2a execução com mesma revisão (0 atualizações)
        cur = self.db.execute(
            "UPDATE silver_cves SET cvss_score = 9.8, atualizado_em = ? WHERE cve_id = ? AND ? > atualizado_em",
            ("2026-01-15T00:00:00", "CVE-2026-0001", "2026-01-15T00:00:00"),
        )
        self.assertEqual(cur.rowcount, 0)

        # Simula revisão mais nova (1 atualização)
        cur2 = self.db.execute(
            "UPDATE silver_cves SET cvss_score = 9.8, atualizado_em = ? WHERE cve_id = ? AND ? > atualizado_em",
            ("2026-02-01T00:00:00", "CVE-2026-0001", "2026-02-01T00:00:00"),
        )
        self.assertEqual(cur2.rowcount, 1)
        row = self.db.execute("SELECT cvss_score FROM silver_cves WHERE cve_id = 'CVE-2026-0001'").fetchone()
        self.assertEqual(row["cvss_score"], 9.8)

    def test_gold_scope_excludes_rejected_and_preserves_late_disclosure(self):
        rows = [
            ("CVE-2025-0001", "CRITICAL", "2026-01-10", "2026-01-15", "Analyzed", 9.8, "NETWORK", "NONE", "NONE", "CWE-89", "microsoft", 1, 1),
            ("CVE-2026-0002", "HIGH", "2026-02-10", "2026-02-11", "Deferred", 7.5, "NETWORK", "LOW", "NONE", "CWE-79", "apache", 0, 0),
            ("CVE-2026-0003", "MEDIUM", "2026-03-01", "2026-03-02", "Rejected", 5.3, "NETWORK", "NONE", "REQUIRED", "Sem CWE específico", "linux", 0, 0),
        ]
        self.db.executemany("INSERT INTO silver_cves VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)

        valid = self.db.execute(
            "SELECT COUNT(*) AS n FROM silver_cves WHERE vuln_status NOT IN ('Rejected', 'Disputed')"
        ).fetchone()["n"]
        self.assertEqual(valid, 2)

        late_kept = self.db.execute(
            "SELECT COUNT(*) AS n FROM silver_cves WHERE vuln_status NOT IN ('Rejected', 'Disputed') AND dq_divulgacao_tardia = 1"
        ).fetchone()["n"]
        self.assertEqual(late_kept, 1)

    def test_gold_aggregations_reconcile_to_same_total(self):
        rows = [
            ("CVE-2026-1001", "CRITICAL", "2026-01-05", "2026-01-06", "Analyzed", 9.8, "NETWORK", "NONE", "NONE", "CWE-89", "microsoft", 1, 0),
            ("CVE-2026-1002", "HIGH", "2026-01-20", "2026-01-21", "Modified", 8.1, "NETWORK", "NONE", "REQUIRED", "CWE-79", "apache", 0, 0),
            ("CVE-2026-1003", "MEDIUM", "2026-02-10", "2026-02-12", "Analyzed", 5.4, "LOCAL", "LOW", "NONE", "CWE-79", "linux", 0, 0),
        ]
        self.db.executemany("INSERT INTO silver_cves VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)

        by_month = self.db.execute(
            "SELECT SUM(n) FROM (SELECT substr(publicado_em, 1, 7) AS mes, severidade_fatia, COUNT(*) AS n FROM silver_cves WHERE vuln_status NOT IN ('Rejected','Disputed') GROUP BY 1, 2)"
        ).fetchone()[0]
        by_cwe = self.db.execute(
            "SELECT SUM(n) FROM (SELECT cwe_principal, COUNT(*) AS n FROM silver_cves WHERE vuln_status NOT IN ('Rejected','Disputed') GROUP BY 1)"
        ).fetchone()[0]
        by_vec = self.db.execute(
            "SELECT SUM(n) FROM (SELECT attack_vector, privileges_required, user_interaction, COUNT(*) AS n FROM silver_cves WHERE vuln_status NOT IN ('Rejected','Disputed') GROUP BY 1, 2, 3)"
        ).fetchone()[0]
        by_vendor = self.db.execute(
            "SELECT SUM(n) FROM (SELECT vendor_principal, COUNT(*) AS n FROM silver_cves WHERE vuln_status NOT IN ('Rejected','Disputed') GROUP BY 1)"
        ).fetchone()[0]

        self.assertEqual((by_month, by_cwe, by_vec, by_vendor), (3, 3, 3, 3))

    def test_cumulative_gains_monotonic_recall(self):
        scores = [(f"CVE-{i}", 1 if i < 3 else 0, 0.95 - i * 0.08) for i in range(10)]
        self.db.execute("CREATE TABLE ml_scores (cve_id TEXT, is_crit INTEGER, prob REAL)")
        self.db.executemany("INSERT INTO ml_scores VALUES (?,?,?)", scores)
        rows = self.db.execute(
            """
            WITH ranked AS (
                SELECT cve_id, is_crit, NTILE(5) OVER (ORDER BY prob DESC) AS quintil
                FROM ml_scores
            )
            SELECT quintil,
                   SUM(SUM(is_crit)) OVER (ORDER BY quintil) * 1.0 / (SELECT SUM(is_crit) FROM ml_scores) AS recall_acum
            FROM ranked
            GROUP BY quintil
            ORDER BY quintil
            """
        ).fetchall()
        recalls = [r["recall_acum"] for r in rows]
        self.assertEqual(recalls, sorted(recalls))
        self.assertAlmostEqual(recalls[-1], 1.0)

    def test_ml_notebook_has_no_cvss_feature_leakage(self):
        ml_code = (ROOT / "src" / "04_ml_risk_prioritization.py").read_text(encoding="utf-8")
        match = re.search(r"num_cols\s*=\s*\[(.*?)\]", ml_code, re.DOTALL)
        self.assertIsNotNone(match)
        block = match.group(1)
        for leaky in ("cvss_score", "attack_vector", "privileges_required", "impact_score", "exploitability_score"):
            self.assertNotIn(leaky, block)


if __name__ == "__main__":
    unittest.main()
