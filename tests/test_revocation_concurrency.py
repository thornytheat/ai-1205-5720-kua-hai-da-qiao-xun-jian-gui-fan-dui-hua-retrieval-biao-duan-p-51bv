"""Concurrency regression tests for revoke/withdrawal versus work-order sign-off."""

from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

from bridge_inspect_rag.core import StaleVersionError
from bridge_inspect_rag.pipeline import BridgeInspectionPipeline

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DATA = PROJECT_ROOT / "sample_data"
POLICY_CFG = PROJECT_ROOT / "configs" / "bridge_rag_policy.json"


class TestRevocationSignoffConcurrency(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.pipeline = BridgeInspectionPipeline(
            db_path=Path(self.tmp_dir.name) / "concurrency.sqlite3",
            config_path=POLICY_CFG,
            data_dir=SAMPLE_DATA,
        )
        self.eng = {
            "engineer_id": "ENG-CONC",
            "role": "senior_inspector",
            "assigned_sections": ["SEC-NORTH-TOWER"],
            "assigned_lots": ["LOT-A1"],
        }
        self.as_of = "2026-07-01T00:00:00Z"
        self.query = ["北塔斜拉索索力偏差14.2%，如何处置？"]

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_signoff_after_revocation_never_reuses_revoked_citation(self) -> None:
        # Deterministic ordering: revocation fully commits first, then a fresh sign-off runs.
        before = self.pipeline.ask_inspection(self.query, self.eng, self.as_of, trace_id="BEFORE-REVOKE")
        self.assertEqual(before.verdict, "ISSUED")
        self.assertIn(
            "MC-CABLE-TENSION-V2",
            [c["clause_id"] for c in before.work_order["grounded_citations"]],
        )

        snap = self.pipeline.ledger.snapshot_state()
        mut = self.pipeline.revoke_clause(
            expected_version=snap.manual_version,
            clause_id="MC-CABLE-TENSION-V2",
            effective_to="2026-06-15T00:00:00Z",
        )
        self.assertEqual(mut.new_version, snap.manual_version + 1)

        after = self.pipeline.ask_inspection(self.query, self.eng, self.as_of, trace_id="AFTER-REVOKE")
        after_cited = [c["clause_id"] for c in after.work_order.get("grounded_citations", [])]
        self.assertNotIn("MC-CABLE-TENSION-V2", after_cited)
        self.assertEqual(
            self.pipeline.receipts.reconcile_receipts().abolished_citation_leaks,
            [],
        )

        # The pre-revocation order is re-validated and loses the revoked citation.
        report = self.pipeline.revalidate_work_order(before.receipt_id, self.eng, self.as_of)
        self.assertIn("MC-CABLE-TENSION-V2", report.invalidated_citation_ids)
        self.assertNotIn("MC-CABLE-TENSION-V2", report.surviving_citation_ids)

    def test_optimistic_lock_serializes_competing_revocations(self) -> None:
        # Two threads racing on the same expected manual version: exactly one wins.
        snap = self.pipeline.ledger.snapshot_state()
        barrier = threading.Barrier(2)
        outcomes: dict[str, str] = {}

        def revoke_first() -> None:
            barrier.wait()
            try:
                self.pipeline.revoke_clause(
                    snap.manual_version, "MC-CABLE-TENSION-V2", "2026-06-15T00:00:00Z", actor="t1"
                )
                outcomes["t1"] = "committed"
            except StaleVersionError:
                outcomes["t1"] = "stale"

        def revoke_second() -> None:
            barrier.wait()
            try:
                self.pipeline.revoke_clause(
                    snap.manual_version, "MC-CABLE-SHEATH-V1", "2026-06-15T00:00:00Z", actor="t2"
                )
                outcomes["t2"] = "committed"
            except StaleVersionError:
                outcomes["t2"] = "stale"

        t1 = threading.Thread(target=revoke_first)
        t2 = threading.Thread(target=revoke_second)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        self.assertEqual(sorted(outcomes.values()), ["committed", "stale"])
        # The version advanced exactly once under the race.
        self.assertEqual(self.pipeline.ledger.snapshot_state().manual_version, snap.manual_version + 1)

    def test_acl_withdrawal_and_signoff_interleave_keeps_other_lot_issuable(self) -> None:
        # Withdraw (NORTH, A1) while an engineer also holds (MARINE, C3): the marine
        # combination must remain fully issuable before, during, and after the withdrawal.
        multi_eng = {
            "engineer_id": "ENG-MOVE",
            "role": "senior_inspector",
            "assigned_sections": ["SEC-NORTH-TOWER", "SEC-MARINE-PIER"],
            "assigned_lots": ["LOT-A1", "LOT-C3"],
        }
        marine_turns = [
            "⚠️海工深水墩台C3标段水下桩基冲刷深度1350㎜",
            "对应规程的抛石护底和处置要求是什么？",
        ]
        marine_before = self.pipeline.ask_inspection(marine_turns, multi_eng, self.as_of, trace_id="MBEFORE")
        self.assertEqual(marine_before.verdict, "ISSUED")

        snap = self.pipeline.ledger.snapshot_state()
        self.pipeline.update_acl(
            expected_version=snap.acl_version,
            rules=[
                {
                    "rule_id": "ACL-LOCK-NORTH",
                    "role": "senior_inspector",
                    "section_code": "SEC-NORTH-TOWER",
                    "contract_lot": "LOT-A1",
                    "effect": "DENY",
                    "priority_tier": 95,
                }
            ],
        )

        marine_after = self.pipeline.ask_inspection(marine_turns, multi_eng, self.as_of, trace_id="MAFTER")
        self.assertEqual(marine_after.verdict, "ISSUED")
        for cite in marine_after.work_order["grounded_citations"]:
            self.assertEqual((cite["section_code"], cite["contract_lot"]), ("SEC-MARINE-PIER", "LOT-C3"))

        north_after = self.pipeline.ask_inspection(self.query, multi_eng, self.as_of, trace_id="NAFTER")
        self.assertEqual(north_after.verdict, "REJECTED")
        self.assertEqual(north_after.reason_code, "ACL_DENIED")


if __name__ == "__main__":
    unittest.main()
