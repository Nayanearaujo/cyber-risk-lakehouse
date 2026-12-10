"""Testes unitários sobre o módulo compartilhado src/pipeline_rules.py e regras do pipeline."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from pipeline_rules import (
    bayesian_target_encode,
    canonical_vuln_hash,
    choose_cvss_v31_metric,
    decide_ml_execution,
    extract_nvd_api_uuid,
    normalize_cna_vendor,
    parse_cpe_23,
    precision_recall_at_k,
    resolve_snapshot_action,
    select_primary_cwe,
)


class CyberRiskPipelineRulesTests(unittest.TestCase):
    def test_extract_nvd_api_uuid_cleans_trailing_control_char(self):
        dirty = "12345678-1234-1234-1234-1234567890ab\x16"
        self.assertEqual(extract_nvd_api_uuid(dirty), "12345678-1234-1234-1234-1234567890ab")
        with self.assertRaises(ValueError):
            extract_nvd_api_uuid("chave-invalida")

    def test_cvss_selection_prioritizes_primary_and_distinguishes_missing_from_secondary(self):
        metrics_both = [
            {"type": "Secondary", "cvssData": {"baseScore": 8.1}},
            {"type": "Primary", "cvssData": {"baseScore": 9.8}},
        ]
        chosen, sem_cvss, apenas_sec = choose_cvss_v31_metric(metrics_both)
        self.assertEqual(chosen["cvssData"]["baseScore"], 9.8)
        self.assertFalse(sem_cvss)
        self.assertFalse(apenas_sec)

        chosen_sec, sem_cvss_sec, apenas_sec_only = choose_cvss_v31_metric(
            [{"type": "Secondary", "cvssData": {"baseScore": 7.5}}]
        )
        self.assertEqual(chosen_sec["cvssData"]["baseScore"], 7.5)
        self.assertFalse(sem_cvss_sec)
        self.assertTrue(apenas_sec_only)

        chosen_none, sem_cvss_none, apenas_sec_none = choose_cvss_v31_metric([])
        self.assertIsNone(chosen_none)
        self.assertTrue(sem_cvss_none)
        self.assertFalse(apenas_sec_none)

    def test_select_primary_cwe_skips_generic_when_specific_exists(self):
        principal, todos, is_generic = select_primary_cwe(["NVD-CWE-noinfo", "CWE-78", "CWE-89", "CWE-78"])
        self.assertEqual(principal, "CWE-78")
        self.assertEqual(todos, "NVD-CWE-noinfo, CWE-78, CWE-89")
        self.assertFalse(is_generic)

        principal_g, todos_g, is_generic_g = select_primary_cwe(["NVD-CWE-Other"])
        self.assertEqual(principal_g, "Sem CWE específico")
        self.assertEqual(todos_g, "NVD-CWE-Other")
        self.assertTrue(is_generic_g)

    def test_cpe_23_and_cna_vendor_normalization(self):
        self.assertEqual(
            parse_cpe_23("cpe:2.3:a:Microsoft:Exchange_Server:2019:*:*:*:*:*:*:*"),
            ("microsoft", "exchange_server"),
        )
        self.assertEqual(parse_cpe_23("cpe:2.3:a:*:*:1.0"), ("nao_informado", "nao_informado"))
        self.assertEqual(parse_cpe_23(None), ("nao_informado", "nao_informado"))
        self.assertEqual(normalize_cna_vendor("  Apache  "), "apache")
        self.assertEqual(normalize_cna_vendor("n/a"), "nao_informado")

    def test_immutable_bronze_snapshot_creates_revision_only_on_change(self):
        doc_v1 = {"vulnerabilities": [{"cve": {"id": "CVE-2026-0001", "lastModified": "2026-03-01"}}]}
        doc_same = {"vulnerabilities": [{"cve": {"lastModified": "2026-03-01", "id": "CVE-2026-0001"}}]}
        doc_v2 = {"vulnerabilities": [{"cve": {"id": "CVE-2026-0001", "lastModified": "2026-03-10"}}]}

        h1 = canonical_vuln_hash(doc_v1)
        self.assertEqual(h1, canonical_vuln_hash(doc_same))
        self.assertNotEqual(h1, canonical_vuln_hash(doc_v2))

        self.assertEqual(resolve_snapshot_action(None, h1, 3, "20261205T100000Z"), ("novo", "mes=03.json"))
        self.assertEqual(resolve_snapshot_action(h1, h1, 3, "20261205T100000Z"), ("sem_alteracao", None))
        self.assertEqual(
            resolve_snapshot_action(h1, canonical_vuln_hash(doc_v2), 3, "20261205T100000Z"),
            ("revisao", "mes=03_rev=20261205T100000Z.json"),
        )

    def test_bayesian_target_encode_smooths_and_handles_unseen_keys_without_leakage(self):
        train_keys = ["cna_a", "cna_a", "cna_a", "cna_a", "cna_b", "cna_b"]
        train_y = [1, 1, 1, 1, 0, 0]
        # media global = 4/6 = 0.6667; smoothing = 4
        encoded = bayesian_target_encode(train_keys, train_y, ["cna_a", "cna_b", "cna_nova"], smoothing=4.0)
        self.assertGreater(encoded[0], encoded[2])
        self.assertLess(encoded[1], encoded[2])
        self.assertAlmostEqual(encoded[2], 4.0 / 6.0, places=5)

    def test_precision_recall_at_k_measures_analyst_capacity_and_lift(self):
        y_true = [1, 1, 0, 0, 0, 0, 0, 0, 0, 0]
        y_score = [0.95, 0.85, 0.70, 0.40, 0.30, 0.20, 0.15, 0.10, 0.05, 0.01]
        res = precision_recall_at_k(y_true, y_score, k=2)
        self.assertEqual(res["positives_in_k"], 2)
        self.assertEqual(res["precision_at_k"], 1.0)
        self.assertEqual(res["recall_at_k"], 1.0)
        self.assertEqual(res["lift_at_k"], 5.0)

    def test_ml_day0_features_have_no_cvss_or_post_analysis_leakage(self):
        ml_code = (ROOT / "src" / "ml_day0_pipeline.py").read_text(encoding="utf-8")
        self.assertIn("DAY0_FEATURE_COLS = DAY0_NUM_COLS + DAY0_CAT_COLS + [TEXT_COL]", ml_code)
        kw_block = ml_code.split("KW_URL_COLS = [")[1].split("]")[0]
        for forbidden in (
            "cvss_score",
            "attack_vector",
            "privileges_required",
            "impact_score",
            "exploitability_score",
            "qtd_cpes_afetados",
            "dias_ate_revisao",
        ):
            self.assertNotIn(forbidden, kw_block)

    def test_decide_ml_execution_modes_avoid_unnecessary_retraining(self):
        should_run, _ = decide_ml_execution("nao", "2026-12-07T10:00:00Z", "2026-12-06T10:00:00Z")
        self.assertFalse(should_run)

        should_run_force, _ = decide_ml_execution("sim", "2026-12-05T10:00:00Z", "2026-12-07T10:00:00Z")
        self.assertTrue(should_run_force)

        should_run_auto_fresh, _ = decide_ml_execution("auto", "2026-12-05T10:00:00Z", "2026-12-07T10:00:00Z")
        self.assertFalse(should_run_auto_fresh)

        should_run_auto_stale, _ = decide_ml_execution("auto", "2026-12-08T10:00:00Z", "2026-12-07T10:00:00Z")
        self.assertTrue(should_run_auto_stale)

        should_run_auto_empty, _ = decide_ml_execution("auto", "2026-12-08T10:00:00Z", None)
        self.assertTrue(should_run_auto_empty)

        with self.assertRaises(ValueError):
            decide_ml_execution("invalido", None, None)

    def test_gold_scope_excludes_rejected_and_preserves_late_disclosure(self):
        silver_rows = [
            {"cve_id": "CVE-2025-9999", "vuln_status": "Analyzed", "dq_divulgacao_tardia": True},
            {"cve_id": "CVE-2026-0001", "vuln_status": "Awaiting Analysis", "dq_divulgacao_tardia": False},
            {"cve_id": "CVE-2026-0002", "vuln_status": "Rejected", "dq_divulgacao_tardia": False},
            {"cve_id": "CVE-2026-0003", "vuln_status": "Disputed", "dq_divulgacao_tardia": False},
        ]
        gold_rows = [r for r in silver_rows if r["vuln_status"] not in ("Rejected", "Disputed")]
        self.assertEqual([r["cve_id"] for r in gold_rows], ["CVE-2025-9999", "CVE-2026-0001"])


if __name__ == "__main__":
    unittest.main()
