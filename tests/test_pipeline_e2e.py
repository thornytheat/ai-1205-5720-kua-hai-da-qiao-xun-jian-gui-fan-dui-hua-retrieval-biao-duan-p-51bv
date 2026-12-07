"""End-to-end integration tests across pipeline, CLI, HTTP dispatch, and sample_data."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bridge_inspect_rag.cli import main as cli_main
from bridge_inspect_rag.pipeline import BridgeInspectionPipeline
from bridge_inspect_rag.server import create_app

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DATA = PROJECT_ROOT / "sample_data"
POLICY_CFG = PROJECT_ROOT / "configs" / "bridge_rag_policy.json"


class TestPipelineEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "e2e.sqlite3"

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_demo_suite_passes_all_sample_data_cases_with_zero_leaks(self) -> None:
        pipeline = BridgeInspectionPipeline(
            db_path=self.db_path,
            config_path=POLICY_CFG,
            data_dir=SAMPLE_DATA,
        )
        summary = pipeline.run_demo_suite(SAMPLE_DATA)
        self.assertEqual(summary["cases_run"], 6)
        for item in summary["results"]:
            self.assertEqual(
                item["actual_verdict"],
                item["expected_verdict"],
                f"Case {item['case_id']} verdict mismatch: {item}",
            )
        # Ensure abolished V1 clauses were never cited
        all_cited = [cid for item in summary["results"] for cid in item["citations"]]
        self.assertNotIn("MC-CABLE-TENSION-V1", all_cited)
        self.assertNotIn("MC-PIER-SCOUR-V1", all_cited)
        self.assertEqual(summary["reconcile"]["abolished_citation_leaks"], [])

    def test_degraded_suite_verifies_all_safety_and_numerical_invariants(self) -> None:
        pipeline = BridgeInspectionPipeline(
            db_path=self.db_path,
            config_path=POLICY_CFG,
            data_dir=SAMPLE_DATA,
        )
        res = pipeline.run_degraded_suite()
        self.assertTrue(res["offset_alignment_ok"])
        self.assertTrue(res["stale_version_rejected"])
        self.assertTrue(res["bm25_100x_rank_invariant"])
        self.assertEqual(res["ood_verdict"], "REJECTED")
        self.assertEqual(res["ood_reason_code"], "OOD_REJECTED")
        self.assertGreaterEqual(res["extreme_softmax_sum"], 0.999)

    def test_http_app_dispatch_covers_health_ask_publish_conflict_and_reconcile(self) -> None:
        app = create_app(db_path=self.db_path, config_path=POLICY_CFG, data_dir=SAMPLE_DATA)
        status, health = app.dispatch("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")

        status_r, routes_body = app.dispatch("GET", "/routes")
        self.assertEqual(status_r, 200)
        self.assertGreaterEqual(len(routes_body["routes"]), 8)

        ask_status, ask_body = app.dispatch(
            "POST",
            "/api/v1/bridge/ask",
            {
                "turns": ["北塔斜拉索实测索力偏差15.8%"],
                "engineer": {
                    "engineer_id": "ENG-HTTP-1",
                    "role": "senior_inspector",
                    "assigned_sections": ["SEC-NORTH-TOWER"],
                    "assigned_lots": ["LOT-A1"],
                },
                "as_of_iso": "2026-07-01T08:00:00+08:00",
            },
        )
        self.assertEqual(ask_status, 200)
        self.assertEqual(ask_body["verdict"], "ISSUED")
        self.assertEqual(ask_body["work_order"]["severity"], "EMERGENCY_CLOSURE")

        # Stale version publish via HTTP returns 409 CONFLICT
        conflict_status, conflict_body = app.dispatch(
            "POST",
            "/api/v1/bridge/ledger/revoke",
            {
                "expected_version": 0,
                "clause_id": "MC-CABLE-TENSION-V2",
                "effective_to": "2026-08-01T00:00:00Z",
            },
        )
        self.assertEqual(conflict_status, 409)
        self.assertEqual(conflict_body["error"], "STALE_VERSION_CONFLICT")

    def test_live_revoke_and_acl_mutation_invalidate_and_block_subsequent_query(self) -> None:
        app = create_app(db_path=self.db_path, config_path=POLICY_CFG, data_dir=SAMPLE_DATA)
        eng = {
            "engineer_id": "ENG-A1",
            "role": "senior_inspector",
            "assigned_sections": ["SEC-NORTH-TOWER"],
            "assigned_lots": ["LOT-A1"],
        }
        s1, b1 = app.dispatch(
            "POST",
            "/api/v1/bridge/ask",
            {"turns": ["北塔斜拉索索力偏差11.0%"], "engineer": eng, "as_of_iso": "2026-07-01T00:00:00Z"},
        )
        self.assertEqual(s1, 200)
        self.assertEqual(b1["verdict"], "ISSUED")

        _, state_body = app.dispatch("GET", "/api/v1/bridge/state")
        acl_ver = state_body["state"]["acl_version"]
        s_mut, mut_body = app.dispatch(
            "POST",
            "/api/v1/bridge/acl/update",
            {
                "expected_version": acl_ver,
                "rules": [
                    {
                        "rule_id": "ACL-EMERGENCY-LOCK-A1",
                        "role": "senior_inspector",
                        "section_code": "SEC-NORTH-TOWER",
                        "contract_lot": "LOT-A1",
                        "effect": "DENY",
                        "priority_tier": 95,
                        "reason": "Temporary typhoon closure lock on A1",
                    }
                ],
            },
        )
        self.assertEqual(s_mut, 200)
        self.assertGreater(mut_body["invalidated_caches"]["bridge_section_acl"], 0)

        s2, b2 = app.dispatch(
            "POST",
            "/api/v1/bridge/ask",
            {"turns": ["北塔斜拉索索力偏差11.0%"], "engineer": eng, "as_of_iso": "2026-07-01T00:00:00Z"},
        )
        self.assertEqual(s2, 200)
        self.assertEqual(b2["verdict"], "REJECTED")
        self.assertEqual(b2["reason_code"], "ACL_DENIED")

    def test_cli_demo_and_inspect_commands_exit_zero(self) -> None:
        rc_demo = cli_main(
            [
                "--db-path",
                str(self.db_path),
                "--config",
                str(POLICY_CFG),
                "--data-dir",
                str(SAMPLE_DATA),
                "demo",
            ]
        )
        rc_inspect = cli_main(
            [
                "--db-path",
                str(self.db_path),
                "--config",
                str(POLICY_CFG),
                "--data-dir",
                str(SAMPLE_DATA),
                "inspect",
            ]
        )
        self.assertEqual(rc_demo, 0)
        self.assertEqual(rc_inspect, 0)

    def test_rerun_idempotence_same_query_produces_same_work_order_id(self) -> None:
        pipeline = BridgeInspectionPipeline(
            db_path=self.db_path,
            config_path=POLICY_CFG,
            data_dir=SAMPLE_DATA,
        )
        eng = {
            "engineer_id": "ENG-IDEM",
            "role": "senior_inspector",
            "assigned_sections": ["SEC-MARINE-PIER"],
            "assigned_lots": ["LOT-C3"],
        }
        r1 = pipeline.ask_inspection(["海工深水墩台C3标段桩基冲刷1400mm"], eng, "2026-07-01T00:00:00Z")
        r2 = pipeline.ask_inspection(["海工深水墩台C3标段桩基冲刷1400mm"], eng, "2026-07-01T00:00:00Z")
        self.assertEqual(r1.work_order["work_order_id"], r2.work_order["work_order_id"])
        self.assertTrue(r2.acl_summary["cache_hit"])
        self.assertTrue(r2.epoch_summary["cache_hit"])
        self.assertTrue(r2.retrieval_summary["cache_hit"])
        # Verify persisted JSON matches
        reconcile = pipeline.receipts.reconcile_receipts()
        self.assertEqual(reconcile.digest_tampered_ids, [])

    def test_revoked_cited_clause_revalidates_order_and_blocks_fresh_signoff(self) -> None:
        # Rule 2 (clause side): sign off, then revoke a cited clause; the order must be
        # re-validated, and any order signed after the revocation cannot reuse the citation.
        app = create_app(db_path=self.db_path, config_path=POLICY_CFG, data_dir=SAMPLE_DATA)
        pipeline = app.pipeline
        eng = {
            "engineer_id": "ENG-REV",
            "role": "senior_inspector",
            "assigned_sections": ["SEC-NORTH-TOWER"],
            "assigned_lots": ["LOT-A1"],
        }
        as_of = "2026-07-01T00:00:00Z"
        status, body = app.dispatch(
            "POST",
            "/api/v1/bridge/ask",
            {"turns": ["北塔斜拉索索力偏差14.2%，如何处置？"], "engineer": eng, "as_of_iso": as_of},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["verdict"], "ISSUED")
        cited = [c["clause_id"] for c in body["work_order"]["grounded_citations"]]
        self.assertIn("MC-CABLE-TENSION-V2", cited)
        receipt_id = body["receipt_id"]
        # Retrieval ranking captured separately from citations for later distinction.
        ranking_ids = body["retrieval_summary"]["ranking_clause_ids"]
        self.assertIn("MC-CABLE-TENSION-V2", ranking_ids)

        # Revoke the cited clause under optimistic locking.
        _, state = app.dispatch("GET", "/api/v1/bridge/state")
        manual_ver = state["state"]["manual_version"]
        rev_status, rev_body = app.dispatch(
            "POST",
            "/api/v1/bridge/ledger/revoke",
            {
                "expected_version": manual_ver,
                "clause_id": "MC-CABLE-TENSION-V2",
                "effective_to": "2026-06-15T00:00:00Z",
            },
        )
        self.assertEqual(rev_status, 200)
        self.assertIn("manual_epoch_pruner", rev_body["invalidated_caches"])

        # The signed order is re-validated: the revoked citation is invalidated, sheath citation may survive.
        rv_status, rv_body = app.dispatch(
            "POST",
            "/api/v1/bridge/work-order/revalidate",
            {"receipt_id": receipt_id, "engineer": eng, "as_of_iso": as_of},
        )
        self.assertEqual(rv_status, 200)
        self.assertIn("MC-CABLE-TENSION-V2", rv_body["invalidated_citation_ids"])
        self.assertNotIn("MC-CABLE-TENSION-V2", rv_body["surviving_citation_ids"])
        self.assertIn(rv_body["verdict"], {"DOWNGRADED", "WITHDRAWN", "SUSTAINED"})

        # A fresh sign-off after the effective revocation can never cite the abolished clause.
        _, fresh_body = app.dispatch(
            "POST",
            "/api/v1/bridge/ask",
            {"turns": ["北塔斜拉索索力偏差14.2%，如何处置？"], "engineer": eng, "as_of_iso": as_of},
        )
        fresh_cited = [c["clause_id"] for c in fresh_body["work_order"].get("grounded_citations", [])]
        self.assertNotIn("MC-CABLE-TENSION-V2", fresh_cited)
        self.assertEqual(
            pipeline.receipts.reconcile_receipts().abolished_citation_leaks,
            [],
        )

    def test_acl_withdrawal_revalidates_scope_while_other_lot_orders_still_issue(self) -> None:
        # Rule 2 (ACL side) + Rule 3: withdraw one (section, lot) pair; orders on other
        # authorized pairs keep issuing normally during the engineer's reassignment window.
        pipeline = BridgeInspectionPipeline(
            db_path=self.db_path,
            config_path=POLICY_CFG,
            data_dir=SAMPLE_DATA,
        )
        multi_eng = {
            "engineer_id": "ENG-MULTI",
            "role": "senior_inspector",
            "assigned_sections": ["SEC-NORTH-TOWER", "SEC-MARINE-PIER"],
            "assigned_lots": ["LOT-A1", "LOT-C3"],
        }
        as_of = "2026-07-01T00:00:00Z"
        north_turns = ["北塔斜拉索索力偏差14.2%，如何处置？"]
        marine_turns = [
            "⚠️海工深水墩台C3标段水下桩基冲刷深度1350㎜",
            "对应规程的抛石护底和处置要求是什么？",
        ]

        north = pipeline.ask_inspection(north_turns, multi_eng, as_of, trace_id="TRC-NORTH")
        self.assertEqual(north.verdict, "ISSUED")
        north_pairs = {(c["section_code"], c["contract_lot"]) for c in north.work_order["grounded_citations"]}
        self.assertEqual(north_pairs, {("SEC-NORTH-TOWER", "LOT-A1")})
        marine = pipeline.ask_inspection(marine_turns, multi_eng, as_of, trace_id="TRC-MARINE")
        self.assertEqual(marine.verdict, "ISSUED")
        self.assertIn(
            ("SEC-MARINE-PIER", "LOT-C3"),
            {(c["section_code"], c["contract_lot"]) for c in marine.work_order["grounded_citations"]},
        )

        # Withdraw only the (NORTH, A1) combination.
        snap = pipeline.ledger.snapshot_state()
        pipeline.update_acl(
            expected_version=snap.acl_version,
            rules=[
                {
                    "rule_id": "ACL-WITHDRAW-NORTH-A1",
                    "role": "senior_inspector",
                    "section_code": "SEC-NORTH-TOWER",
                    "contract_lot": "LOT-A1",
                    "effect": "DENY",
                    "priority_tier": 95,
                    "reason": "Engineer transferred out of north tower A1",
                }
            ],
        )

        # Re-validation of the north order flags a scope withdrawal on all its citations.
        rv_north = pipeline.revalidate_work_order(north.receipt_id, multi_eng, as_of)
        self.assertEqual(rv_north.verdict, "WITHDRAWN")
        self.assertEqual(rv_north.reason_code, "CITATION_SCOPE_WITHDRAWN")
        self.assertTrue(
            all(check.reason_code == "SCOPE_WITHDRAWN" for check in rv_north.citation_checks)
        )

        # The marine pier/C3 combination remains authorized: hazard orders still issue.
        marine_again = pipeline.ask_inspection(marine_turns, multi_eng, as_of, trace_id="TRC-MARINE-2")
        self.assertEqual(marine_again.verdict, "ISSUED")
        marine_cited = [c["clause_id"] for c in marine_again.work_order["grounded_citations"]]
        self.assertIn("MC-PIER-SCOUR-V2", marine_cited)
        self.assertTrue(
            all(
                (c["section_code"], c["contract_lot"]) == ("SEC-MARINE-PIER", "LOT-C3")
                for c in marine_again.work_order["grounded_citations"]
            )
        )

        # And a fresh north query is now rejected by pair-level ACL.
        north_blocked = pipeline.ask_inspection(
            north_turns, multi_eng, as_of, trace_id="TRC-NORTH-BLOCKED"
        )
        self.assertEqual(north_blocked.verdict, "REJECTED")
        self.assertEqual(north_blocked.reason_code, "ACL_DENIED")

    def test_cross_combination_acl_never_leaks_across_section_lot_pairs(self) -> None:
        # Rule 1: an engineer granted (NORTH, A1) + (MARINE, C3) must never retrieve
        # clauses bound to cross combinations such as (NORTH, C3) or (MARINE, A1).
        pipeline = BridgeInspectionPipeline(
            db_path=self.db_path,
            config_path=POLICY_CFG,
            data_dir=SAMPLE_DATA,
        )
        eng = {
            "engineer_id": "ENG-CROSS",
            "role": "senior_inspector",
            "assigned_sections": ["SEC-NORTH-TOWER", "SEC-MARINE-PIER"],
            "assigned_lots": ["LOT-A1", "LOT-C3"],
        }
        decision = pipeline.acl.evaluate_access(
            identity=eng,
            rules=pipeline.store.list_acl_rules(),
            candidate_targets=sorted(
                {
                    (str(c.get("section_code", "*")), str(c.get("contract_lot", "*")))
                    for c in pipeline.store.list_manual_clauses()
                }
            ),
            acl_epoch_hash=pipeline.ledger.snapshot_state().acl_epoch_hash,
            as_of_iso="2026-07-01T00:00:00Z",
        )
        self.assertTrue(decision.allows("SEC-NORTH-TOWER", "LOT-A1"))
        self.assertTrue(decision.allows("SEC-MARINE-PIER", "LOT-C3"))
        self.assertFalse(decision.allows("SEC-NORTH-TOWER", "LOT-C3"))
        self.assertFalse(decision.allows("SEC-MARINE-PIER", "LOT-A1"))

        # Every clause actually retrieved belongs to one of the explicitly granted pairs.
        receipt = pipeline.ask_inspection(
            ["⚠️海工深水墩台C3标段水下桩基冲刷深度1350㎜", "对应规程的抛石护底和处置要求是什么？"],
            eng, "2026-07-01T00:00:00Z",
            trace_id="TRC-CROSS",
        )
        granted = set(decision.allowed_pairs)
        for cite in receipt.work_order.get("grounded_citations", []):
            self.assertIn((cite["section_code"], cite["contract_lot"]), granted)

    def test_revalidate_recent_sweep_endpoint_reports_verdict_counts(self) -> None:
        app = create_app(db_path=self.db_path, config_path=POLICY_CFG, data_dir=SAMPLE_DATA)
        eng = {
            "engineer_id": "ENG-SWEEP",
            "role": "senior_inspector",
            "assigned_sections": ["SEC-MARINE-PIER"],
            "assigned_lots": ["LOT-C3"],
        }
        app.dispatch(
            "POST",
            "/api/v1/bridge/ask",
            {"turns": ["⚠️海工深水墩台C3标段水下桩基冲刷深度1350㎜", "对应规程的抛石护底和处置要求是什么？"],
             "engineer": eng, "as_of_iso": "2026-07-01T00:00:00Z"},
        )
        status, body = app.dispatch(
            "POST",
            "/api/v1/bridge/work-order/revalidate-recent",
            {"engineer": eng, "as_of_iso": "2026-07-01T00:00:00Z"},
        )
        self.assertEqual(status, 200)
        self.assertGreaterEqual(body["orders_checked"], 1)
        self.assertIn("SUSTAINED", body["verdict_counts"])


if __name__ == "__main__":
    unittest.main()
