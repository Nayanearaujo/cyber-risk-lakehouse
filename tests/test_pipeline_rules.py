"""Testes unitários locais das regras de Data Quality, deduplicação e Gold em SQLite."""
from datetime import datetime, timezone
from pathlib import Path
import re
import sqlite3
import unittest

ROOT = Path(__file__).resolve().parents[1]
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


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

    def test_gold_scope_excludes_rejected_and_preserves_late_disclosure(self):
        rows = [
            ("CVE-2025-0001", "CRITICAL", "2026-01-10", "2026-01-15", "Analyzed", 9.8, "NETWORK", "NONE", "NONE", "CWE-89", 1, 1),
            ("CVE-2026-0002", "HIGH", "2026-02-10", "2026-02-11", "Deferred", 7.5, "NETWORK", "LOW", "NONE", "CWE-79", 0, 0),
            ("CVE-2026-0003", "MEDIUM", "2026-03-01", "2026-03-02", "Rejected", 5.3, "NETWORK", "NONE", "REQUIRED", "Sem CWE específico", 0, 0),
        ]
        self.db.executemany("INSERT INTO silver_cves VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)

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
            ("CVE-2026-1001", "CRITICAL", "2026-01-05", "2026-01-06", "Analyzed", 9.8, "NETWORK", "NONE", "NONE", "CWE-89", 1, 0),
            ("CVE-2026-1002", "HIGH", "2026-01-20", "2026-01-21", "Modified", 8.1, "NETWORK", "NONE", "REQUIRED", "CWE-79", 0, 0),
            ("CVE-2026-1003", "MEDIUM", "2026-02-10", "2026-02-12", "Analyzed", 5.4, "LOCAL", "LOW", "NONE", "CWE-79", 0, 0),
        ]
        self.db.executemany("INSERT INTO silver_cves VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)

        by_month = self.db.execute(
            "SELECT SUM(n) FROM (SELECT substr(publicado_em, 1, 7) AS mes, severidade_fatia, COUNT(*) AS n FROM silver_cves WHERE vuln_status NOT IN ('Rejected','Disputed') GROUP BY 1, 2)"
        ).fetchone()[0]
        by_cwe = self.db.execute(
            "SELECT SUM(n) FROM (SELECT cwe_principal, COUNT(*) AS n FROM silver_cves WHERE vuln_status NOT IN ('Rejected','Disputed') GROUP BY 1)"
        ).fetchone()[0]
        by_vec = self.db.execute(
            "SELECT SUM(n) FROM (SELECT attack_vector, privileges_required, user_interaction, COUNT(*) AS n FROM silver_cves WHERE vuln_status NOT IN ('Rejected','Disputed') GROUP BY 1, 2, 3)"
        ).fetchone()[0]

        self.assertEqual(by_month, 3)
        self.assertEqual(by_cwe, 3)
        self.assertEqual(by_vec, 3)

    def test_ml_notebook_has_no_cvss_feature_leakage(self):
        ml_code = (ROOT / "src" / "04_ml_risk_prioritization.py").read_text(encoding="utf-8")
        # Extrai o bloco num_cols e verifica que nenhuma coluna CVSS entra como feature
        match = re.search(r"num_cols\s*=\s*\[(.*?)\]", ml_code, re.DOTALL)
        self.assertIsNotNone(match)
        block = match.group(1)
        for leaky in ("cvss_score", "attack_vector", "privileges_required", "impact_score", "exploitability_score"):
            self.assertNotIn(leaky, block)


if __name__ == "__main__":
    unittest.main()
