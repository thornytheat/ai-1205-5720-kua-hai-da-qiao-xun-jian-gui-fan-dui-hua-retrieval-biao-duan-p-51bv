"""Unit tests for the work-order re-validation engine (post-revocation/withdrawal)."""

from __future__ import annotations

import unittest

from bridge_inspect_rag.bridge_section_acl.contracts import AclEvaluationDecision
from bridge_inspect_rag.core import ReasonCode
from bridge_inspect_rag.manual_epoch_pruner.contracts import EpochPruneReport, ManualClauseRecord
from bridge_inspect_rag.work_order_revalidation import (
    REVALIDATION_DOWNGRADED,
    REVALIDATION_SUSTAINED,
    REVALIDATION_WITHDRAWN,
    revalidate_work_order,
)
from bridge_inspect_rag.work_order_revalidation.contracts import (
    CITE_REASON_REVOKED,
    CITE_REASON_SCOPE_WITHDRAWN,
)

AS_OF = "2026-07-01T00:00:00Z"
AS_OF_UTC = 1782864000.0


def _clause(cid: str, section: str, lot: str, *, status: str = "ACTIVE", effective_to=None,
            thresholds=None, family: str = "FAM") -> ManualClauseRecord:
    return ManualClauseRecord(
        clause_id=cid,
        family_id=family,
        manual_version=1,
        title=f"规程 {cid}",
        text=f"{cid} 条文文本，偏差达到阈值时处置。",
        section_code=section,
        contract_lot=lot,
        effective_from="2026-01-01T00:00:00Z",
        effective_to=effective_to,
        status=status,
        thresholds=thresholds or {},
    )


def _receipt(citation_ids, severity="EMERGENCY_CLOSURE", assessments=None, verdict="ISSUED") -> dict:
    return {
        "receipt_id": "RCPT-T1",
        "verdict": verdict,
        "work_order": {
            "work_order_id": "WO-T1",
            "verdict": verdict,
            "severity": severity,
            "grounded_citations": [
                {
                    "clause_id": cid,
                    "section_code": "SEC-NORTH-TOWER",
                    "contract_lot": "LOT-A1",
                }
                for cid in citation_ids
            ],
            "threshold_assessments": assessments or [],
        },
    }


def _acl(pairs) -> AclEvaluationDecision:
    return AclEvaluationDecision(
        engineer_id="ENG-1",
        role="senior_inspector",
        acl_epoch_hash="acl-now",
        allowed_sections=sorted({p[0] for p in pairs}),
        allowed_lots=sorted({p[1] for p in pairs}),
        allowed_pairs=list(pairs),
    )


class TestRevalidateWorkOrder(unittest.TestCase):
    def test_revoked_cited_clause_with_remaining_support_sustains_on_survivors(self) -> None:
        # Rule 2/4: one cited clause revoked, another verifiable citation remains -> order stands on survivors.
        clauses = [
            _clause("MC-A", "SEC-NORTH-TOWER", "LOT-A1",
                    thresholds={"unit": "%", "warn": 10.0, "critical": 15.0}),
            _clause("MC-B", "SEC-NORTH-TOWER", "LOT-A1", status="ABOLISHED",
                    effective_to="2026-06-01T00:00:00Z"),
        ]
        epoch = EpochPruneReport(AS_OF, AS_OF_UTC, "man-now", active_clauses=[clauses[0]], active_count=1)
        receipt = _receipt(["MC-A", "MC-B"])
        report = revalidate_work_order(
            receipt=receipt,
            clauses=clauses,
            acl_decision=_acl([("SEC-NORTH-TOWER", "LOT-A1")]),
            epoch_report=epoch,
            current_manual_version=2,
        )
        self.assertEqual(report.verdict, REVALIDATION_SUSTAINED)
        self.assertEqual(report.invalidated_citation_ids, ["MC-B"])
        self.assertEqual(report.surviving_citation_ids, ["MC-A"])
        check_b = next(c for c in report.citation_checks if c.clause_id == "MC-B")
        self.assertFalse(check_b.still_verifiable)
        self.assertEqual(check_b.reason_code, CITE_REASON_REVOKED)

    def test_all_citations_revoked_forces_withdrawal(self) -> None:
        # Rule 2: every affected citation gone -> order cannot be reused; must be withdrawn/re-issued.
        clauses = [
            _clause("MC-A", "SEC-NORTH-TOWER", "LOT-A1", status="ABOLISHED",
                    effective_to="2026-06-01T00:00:00Z"),
        ]
        epoch = EpochPruneReport(AS_OF, AS_OF_UTC, "man-now", active_clauses=[], active_count=0)
        report = revalidate_work_order(
            receipt=_receipt(["MC-A"]),
            clauses=clauses,
            acl_decision=_acl([("SEC-NORTH-TOWER", "LOT-A1")]),
            epoch_report=epoch,
        )
        self.assertEqual(report.verdict, REVALIDATION_WITHDRAWN)
        self.assertEqual(report.reason_code, ReasonCode.CITATION_REVOKED_REISSUED.value)
        self.assertEqual(report.surviving_citation_ids, [])

    def test_scope_withdrawal_blocks_cited_pair_but_other_lot_still_granted(self) -> None:
        # Rule 3: withdrawal of (NORTH, A1) invalidates that citation; (MARINE, C3) grant still holds.
        clauses = [
            _clause("MC-A1", "SEC-NORTH-TOWER", "LOT-A1"),
            _clause("MC-C3", "SEC-MARINE-PIER", "LOT-C3"),
        ]
        epoch = EpochPruneReport(AS_OF, AS_OF_UTC, "man-now", active_clauses=clauses, active_count=2)
        receipt = _receipt(["MC-A1"])
        report = revalidate_work_order(
            receipt=receipt,
            clauses=clauses,
            # Engineer kept only the marine/C3 grant after the transfer/withdrawal.
            acl_decision=_acl([("SEC-MARINE-PIER", "LOT-C3")]),
            epoch_report=epoch,
        )
        self.assertEqual(report.verdict, REVALIDATION_WITHDRAWN)
        self.assertEqual(report.reason_code, ReasonCode.CITATION_SCOPE_WITHDRAWN.value)
        check = report.citation_checks[0]
        self.assertEqual(check.reason_code, CITE_REASON_SCOPE_WITHDRAWN)
        # And the surviving grant for another lot is independently usable.
        self.assertTrue(
            AclEvaluationDecision(
                engineer_id="ENG-1",
                role="senior_inspector",
                acl_epoch_hash="x",
                allowed_pairs=[("SEC-MARINE-PIER", "LOT-C3")],
            ).allows("SEC-MARINE-PIER", "LOT-C3")
        )

    def test_ranking_only_revoked_clause_not_in_citations_keeps_order_sustained(self) -> None:
        # Rule 4: revoked clause joined ranking but never entered citations -> order can still be used.
        clauses = [
            _clause("MC-CITED", "SEC-NORTH-TOWER", "LOT-A1",
                    thresholds={"unit": "%", "warn": 10.0, "critical": 15.0}),
            _clause("MC-RANK", "SEC-NORTH-TOWER", "LOT-A1", status="ABOLISHED",
                    effective_to="2026-06-01T00:00:00Z"),
        ]
        epoch = EpochPruneReport(AS_OF, AS_OF_UTC, "man-now", active_clauses=[clauses[0]], active_count=1)
        receipt = _receipt(["MC-CITED"])
        report = revalidate_work_order(
            receipt=receipt,
            clauses=clauses,
            acl_decision=_acl([("SEC-NORTH-TOWER", "LOT-A1")]),
            epoch_report=epoch,
            ranking_clause_ids=["MC-CITED", "MC-RANK"],
        )
        self.assertEqual(report.verdict, REVALIDATION_SUSTAINED)
        self.assertEqual(report.surviving_citation_ids, ["MC-CITED"])
        self.assertEqual(report.invalidated_citation_ids, [])
        self.assertEqual(report.ranking_only_clause_ids, ["MC-RANK"])

    def test_severity_regraded_against_remaining_clauses(self) -> None:
        # Rule 4: severity must survive review against the remaining clauses' thresholds.
        critical_clause = _clause(
            "MC-CRIT", "SEC-NORTH-TOWER", "LOT-A1",
            thresholds={"unit": "%", "warn": 10.0, "critical": 15.0},
            status="ABOLISHED", effective_to="2026-06-01T00:00:00Z",
        )
        mild_clause = _clause(
            "MC-MILD", "SEC-NORTH-TOWER", "LOT-A1",
            thresholds={"unit": "%", "warn": 10.0, "critical": 20.0},
        )
        epoch = EpochPruneReport(AS_OF, AS_OF_UTC, "man-now", active_clauses=[mild_clause], active_count=1)
        assessments = [
            {
                "metric_name": "stay_cable_tension_deviation",
                "observed_value": 16.0,
                "observed_unit": "%",
                "severity": "EMERGENCY_CLOSURE",
                "clause_id": "MC-CRIT",
            }
        ]
        receipt = _receipt(["MC-CRIT", "MC-MILD"], severity="EMERGENCY_CLOSURE", assessments=assessments)
        report = revalidate_work_order(
            receipt=receipt,
            clauses=[critical_clause, mild_clause],
            acl_decision=_acl([("SEC-NORTH-TOWER", "LOT-A1")]),
            epoch_report=epoch,
        )
        # 16% >= mild warn(10) but < mild critical(20) -> downgraded to SCHEDULED_REPAIR, order still issued.
        self.assertEqual(report.verdict, REVALIDATION_DOWNGRADED)
        self.assertEqual(report.revalidated_severity, "SCHEDULED_REPAIR")
        self.assertEqual(report.surviving_citation_ids, ["MC-MILD"])
        reassessment = report.severity_reassessments[0]
        self.assertTrue(reassessment.changed)
        self.assertEqual(reassessment.supporting_clause_id, "MC-MILD")

    def test_severity_holds_when_remaining_clause_still_critical(self) -> None:
        # Re-grade confirms EMERGENCY_CLOSURE remains justified by a surviving critical threshold.
        clause = _clause(
            "MC-KEEP", "SEC-NORTH-TOWER", "LOT-A1",
            thresholds={"unit": "%", "warn": 10.0, "critical": 15.0},
        )
        revoked = _clause("MC-GONE", "SEC-NORTH-TOWER", "LOT-A1", status="ABOLISHED",
                          effective_to="2026-06-01T00:00:00Z")
        epoch = EpochPruneReport(AS_OF, AS_OF_UTC, "man-now", active_clauses=[clause], active_count=1)
        assessments = [
            {
                "metric_name": "stay_cable_tension_deviation",
                "observed_value": 18.0,
                "observed_unit": "%",
                "severity": "EMERGENCY_CLOSURE",
                "clause_id": "MC-KEEP",
            }
        ]
        receipt = _receipt(["MC-KEEP", "MC-GONE"], severity="EMERGENCY_CLOSURE", assessments=assessments)
        report = revalidate_work_order(
            receipt=receipt,
            clauses=[clause, revoked],
            acl_decision=_acl([("SEC-NORTH-TOWER", "LOT-A1")]),
            epoch_report=epoch,
        )
        self.assertEqual(report.verdict, REVALIDATION_SUSTAINED)
        self.assertEqual(report.revalidated_severity, "EMERGENCY_CLOSURE")

    def test_non_issued_receipt_is_skipped(self) -> None:
        receipt = _receipt([], severity="BLOCKED", verdict="REJECTED")
        epoch = EpochPruneReport(AS_OF, AS_OF_UTC, "man-now", active_clauses=[], active_count=0)
        report = revalidate_work_order(
            receipt=receipt,
            clauses=[],
            acl_decision=_acl([]),
            epoch_report=epoch,
        )
        self.assertEqual(report.verdict, "SKIPPED")
        self.assertEqual(report.citation_checks, [])


if __name__ == "__main__":
    unittest.main()
