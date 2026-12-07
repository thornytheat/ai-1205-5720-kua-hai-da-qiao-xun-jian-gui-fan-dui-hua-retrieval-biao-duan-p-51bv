"""Re-validate signed/pending work-orders after clause revocation or scope withdrawal.

The re-validator is deliberately read-only with respect to the ledger: it never
mutates manual clauses or ACL rules. It answers whether a previously produced
disposition work-order can still be supported by the clauses that remain active
and within the engineer's currently authorized (section, lot) pairs.

Distinction enforced here:

* A revoked clause that appears in the work-order's *grounded citations* directly
  undermines the order and forces re-validation (re-grade or withdraw).
* A revoked clause that only participated in retrieval *ranking* but never made it
  into the citations cannot invalidate the order; it is reported separately as a
  ranking-only recall change so hazard handling is not delayed.
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence

from bridge_inspect_rag.bridge_section_acl.contracts import AclEvaluationDecision
from bridge_inspect_rag.core import ReasonCode, parse_utc_timestamp
from bridge_inspect_rag.manual_epoch_pruner.contracts import (
    EpochPruneReport,
    ManualClauseRecord,
)

from .contracts import (
    CITE_REASON_OUTSIDE_EPOCH,
    CITE_REASON_REVOKED,
    CITE_REASON_SCOPE_WITHDRAWN,
    REVALIDATION_DOWNGRADED,
    REVALIDATION_SKIPPED,
    REVALIDATION_SUSTAINED,
    REVALIDATION_WITHDRAWN,
    CitationRevalidation,
    SeverityReassessment,
    WorkOrderRevalidationReport,
)

_SEVERITY_RANK = {"ROUTINE_WATCH": 0, "SCHEDULED_REPAIR": 1, "EMERGENCY_CLOSURE": 2}


def _clause_is_active(clause: ManualClauseRecord, as_of_utc: float) -> tuple[bool, str]:
    """Half-open [effective_from, effective_to) plus status check at the re-validation time."""
    if clause.status.upper() in {"ABOLISHED", "REVOKED", "SUPERSEDED", "RETIRED"}:
        return False, CITE_REASON_REVOKED
    if as_of_utc < parse_utc_timestamp(clause.effective_from):
        return False, CITE_REASON_OUTSIDE_EPOCH
    if clause.effective_to is not None and as_of_utc >= parse_utc_timestamp(clause.effective_to):
        return False, CITE_REASON_OUTSIDE_EPOCH
    return True, ReasonCode.OK.value


def _regrade_severity(
    assessments: Sequence[dict[str, Any]],
    surviving_by_id: dict[str, ManualClauseRecord],
) -> list[SeverityReassessment]:
    """Re-apply every original threshold assessment against surviving clause limits."""
    results: list[SeverityReassessment] = []
    for assessment in assessments:
        metric_name = str(assessment.get("metric_name", ""))
        observed = float(assessment.get("observed_value", 0.0))
        unit = str(assessment.get("observed_unit", ""))
        original_sev = str(assessment.get("severity", "ROUTINE_WATCH"))
        clause_id = assessment.get("clause_id")

        supporting_id: str | None = None
        regraded = "ROUTINE_WATCH"
        best_rank = -1
        for cid, clause in surviving_by_id.items():
            th = clause.thresholds or {}
            if str(th.get("unit", "")).lower() != unit.lower():
                continue
            warn = float(th["warn"]) if th.get("warn") is not None else None
            critical = float(th["critical"]) if th.get("critical") is not None else None
            sev = "ROUTINE_WATCH"
            if critical is not None and observed >= critical:
                sev = "EMERGENCY_CLOSURE"
            elif warn is not None and observed >= warn:
                sev = "SCHEDULED_REPAIR"
            if _SEVERITY_RANK[sev] > best_rank:
                best_rank = _SEVERITY_RANK[sev]
                regraded = sev
                supporting_id = cid
        if best_rank < 0:
            # No surviving clause carries a comparable threshold: cannot substantiate any grade.
            regraded = "ROUTINE_WATCH"

        results.append(
            SeverityReassessment(
                metric_name=metric_name,
                observed_value=observed,
                observed_unit=unit,
                original_severity=original_sev,
                revalidated_severity=regraded,
                supporting_clause_id=supporting_id,
                changed=_SEVERITY_RANK[regraded] != _SEVERITY_RANK.get(original_sev, 0),
            )
        )
    return results


def revalidate_work_order(
    receipt: dict[str, Any],
    clauses: Sequence[ManualClauseRecord | dict[str, Any]],
    acl_decision: AclEvaluationDecision,
    epoch_report: EpochPruneReport,
    ranking_clause_ids: Iterable[str] = (),
    current_manual_version: int = 0,
    current_acl_version: int = 0,
) -> WorkOrderRevalidationReport:
    """Re-validate a persisted receipt against current epoch + ACL state.

    Parameters
    ----------
    receipt:
        Persisted pipeline audit receipt (``PipelineAuditReceipt.to_dict()``).
    clauses:
        Full current manual-clause set from the ledger.
    acl_decision:
        Freshly evaluated ACL decision for the engineer at the re-validation time.
    epoch_report:
        Fresh pruning report for the re-validation timestamp.
    ranking_clause_ids:
        Clause ids that participated in retrieval ranking at sign-off. Revoked
        members of this set that were never cited are reported as ranking-only.
    """
    receipt_id = str(receipt.get("receipt_id", "UNKNOWN"))
    work_order = dict(receipt.get("work_order") or {})
    work_order_id = str(work_order.get("work_order_id", ""))
    original_verdict = str(receipt.get("verdict", work_order.get("verdict", "")))
    original_severity = str(work_order.get("severity", "BLOCKED"))
    citations = list(work_order.get("grounded_citations") or [])
    assessments = list(work_order.get("threshold_assessments") or [])
    as_of_utc = float(epoch_report.as_of_utc)

    base = WorkOrderRevalidationReport(
        receipt_id=receipt_id,
        work_order_id=work_order_id,
        verdict=REVALIDATION_SKIPPED,
        reason_code=ReasonCode.OK.value,
        original_verdict=original_verdict,
        original_severity=original_severity,
        revalidated_severity=original_severity,
        current_manual_version=current_manual_version,
        current_acl_version=current_acl_version,
    )

    # Only issued orders carry citations that can be invalidated.
    if original_verdict != "ISSUED" or not citations:
        return WorkOrderRevalidationReport(
            receipt_id=receipt_id,
            work_order_id=work_order_id,
            verdict=REVALIDATION_SKIPPED,
            reason_code=ReasonCode.OK.value,
            original_verdict=original_verdict,
            original_severity=original_severity,
            revalidated_severity=original_severity,
            current_manual_version=current_manual_version,
            current_acl_version=current_acl_version,
            detail="Non-issued order or order without grounded citations; nothing to re-validate.",
        )

    clause_by_id: dict[str, ManualClauseRecord] = {}
    for item in clauses:
        if isinstance(item, ManualClauseRecord):
            clause_by_id[item.clause_id] = item
        else:
            clause_by_id[str(item["clause_id"])] = ManualClauseRecord(
                clause_id=str(item["clause_id"]),
                family_id=str(item.get("family_id", "")),
                manual_version=int(item.get("manual_version", 1)),
                title=str(item.get("title", "")),
                text=str(item.get("text", "")),
                section_code=str(item.get("section_code", "*")),
                contract_lot=str(item.get("contract_lot", "*")),
                effective_from=str(item["effective_from"]),
                effective_to=item.get("effective_to"),
                status=str(item.get("status", "ACTIVE")),
                component_type=str(item.get("component_type", "")),
                thresholds=dict(item.get("thresholds", {})),
                ips_propensity=float(item.get("ips_propensity", 1.0)),
            )

    active_ids = {c.clause_id for c in epoch_report.active_clauses}

    citation_checks: list[CitationRevalidation] = []
    surviving: list[str] = []
    invalidated: list[str] = []
    surviving_by_id: dict[str, ManualClauseRecord] = {}

    for cite in citations:
        cid = str(cite.get("clause_id", ""))
        sec = str(cite.get("section_code", "*"))
        lot = str(cite.get("contract_lot", "*"))
        clause = clause_by_id.get(cid)

        if clause is None or cid not in active_ids:
            reason = CITE_REASON_REVOKED if clause is None else CITE_REASON_OUTSIDE_EPOCH
            if clause is not None:
                ok, reason = _clause_is_active(clause, as_of_utc)
            citation_checks.append(
                CitationRevalidation(
                    clause_id=cid,
                    section_code=sec,
                    contract_lot=lot,
                    still_verifiable=False,
                    reason_code=reason,
                    detail="Clause no longer active at the re-validation epoch.",
                )
            )
            invalidated.append(cid)
            continue

        active_ok, active_reason = _clause_is_active(clause, as_of_utc)
        if not active_ok:
            citation_checks.append(
                CitationRevalidation(cid, sec, lot, False, active_reason, "Clause failed epoch pruning.")
            )
            invalidated.append(cid)
            continue

        if not acl_decision.allows(sec, lot):
            citation_checks.append(
                CitationRevalidation(
                    clause_id=cid,
                    section_code=sec,
                    contract_lot=lot,
                    still_verifiable=False,
                    reason_code=CITE_REASON_SCOPE_WITHDRAWN,
                    detail="Engineer's (section, lot) grant for this combination was withdrawn.",
                )
            )
            invalidated.append(cid)
            continue

        citation_checks.append(
            CitationRevalidation(cid, sec, lot, True, ReasonCode.OK.value, "Citation remains active and authorized.")
        )
        surviving.append(cid)
        surviving_by_id[cid] = clause

    # Ranking-only: revoked/withdrawn clauses that influenced ranking but were never cited.
    cited_ids = {str(c.get("clause_id", "")) for c in citations}
    ranking_only = sorted(
        {
            str(cid)
            for cid in ranking_clause_ids
            if str(cid) not in cited_ids and str(cid) not in active_ids
        }
    )

    reassessments = _regrade_severity(assessments, surviving_by_id)
    revalidated_severity = original_severity
    if reassessments:
        worst = max(
            (r.revalidated_severity for r in reassessments),
            key=lambda s: _SEVERITY_RANK.get(s, 0),
        )
        revalidated_severity = worst
    severity_changed = any(r.changed for r in reassessments)

    if not surviving:
        # Every citation is unusable. Distinguish a pure scope withdrawal from a
        # clause-level revocation so a transferred engineer's order is attributed correctly.
        if citation_checks and all(
            check.reason_code == CITE_REASON_SCOPE_WITHDRAWN for check in citation_checks
        ):
            verdict = REVALIDATION_WITHDRAWN
            reason_code = ReasonCode.CITATION_SCOPE_WITHDRAWN.value
        else:
            verdict = REVALIDATION_WITHDRAWN
            reason_code = ReasonCode.CITATION_REVOKED_REISSUED.value
        detail = (
            "No verifiable citation remains; the disposition order must be withdrawn and "
            "re-issued through a fresh authorized retrieval."
        )
    elif invalidated:
        if severity_changed and _SEVERITY_RANK.get(revalidated_severity, 0) < _SEVERITY_RANK.get(
            original_severity, 0
        ):
            verdict = REVALIDATION_DOWNGRADED
            reason_code = ReasonCode.CITATION_REVOKED_REISSUED.value
            detail = (
                "Affected citations were removed; severity was re-graded against remaining "
                "clauses and lowered. Hazard handling continues under the surviving citations."
            )
        else:
            verdict = REVALIDATION_DOWNGRADED if severity_changed else REVALIDATION_SUSTAINED
            reason_code = ReasonCode.CITATION_REVOKED_REISSUED.value
            detail = (
                "Affected citations were removed but remaining clauses still ground the order; "
                "the order is re-issued on surviving citations without delaying hazard handling."
            )
    else:
        verdict = REVALIDATION_SUSTAINED
        reason_code = ReasonCode.WORK_ORDER_REVALIDATED.value
        detail = (
            "All citations remain active and authorized; order and grading survive re-validation."
            if not ranking_only
            else "Citations intact; ranking-only recall changes do not affect this order."
        )

    return WorkOrderRevalidationReport(
        receipt_id=receipt_id,
        work_order_id=work_order_id,
        verdict=verdict,
        reason_code=reason_code,
        original_verdict=original_verdict,
        original_severity=original_severity,
        revalidated_severity=revalidated_severity,
        citation_checks=citation_checks,
        surviving_citation_ids=surviving,
        invalidated_citation_ids=invalidated,
        ranking_only_clause_ids=ranking_only,
        severity_reassessments=reassessments,
        current_manual_version=current_manual_version,
        current_acl_version=current_acl_version,
        detail=detail,
    )
