"""Data contracts for post-revocation / post-withdrawal work-order re-validation.

A re-validation answers one question after a manual-clause revocation or an ACL
scope withdrawal: can an already-signed (or pending) disposition work-order still
stand on the clauses that remain verifiable, and does its severity grading still
hold when re-checked against those remaining clauses?
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Verdict constants for the re-validation outcome.
REVALIDATION_SUSTAINED = "SUSTAINED"
REVALIDATION_DOWNGRADED = "DOWNGRADED"
REVALIDATION_WITHDRAWN = "WITHDRAWN"
REVALIDATION_SKIPPED = "SKIPPED"

# Why a particular citation of the original work-order is no longer usable.
CITE_REASON_REVOKED = "REVOKED"
CITE_REASON_OUTSIDE_EPOCH = "OUTSIDE_EPOCH"
CITE_REASON_SCOPE_WITHDRAWN = "SCOPE_WITHDRAWN"


@dataclass(frozen=True)
class CitationRevalidation:
    """Per-citation trace of the re-validation decision."""

    clause_id: str
    section_code: str
    contract_lot: str
    still_verifiable: bool
    reason_code: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "clause_id": self.clause_id,
            "section_code": self.section_code,
            "contract_lot": self.contract_lot,
            "still_verifiable": self.still_verifiable,
            "reason_code": self.reason_code,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class SeverityReassessment:
    """Result of re-grading the defect metric against the remaining clauses."""

    metric_name: str
    observed_value: float
    observed_unit: str
    original_severity: str
    revalidated_severity: str
    supporting_clause_id: str | None
    changed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "metric_name": self.metric_name,
            "observed_value": round(self.observed_value, 4),
            "observed_unit": self.observed_unit,
            "original_severity": self.original_severity,
            "revalidated_severity": self.revalidated_severity,
            "supporting_clause_id": self.supporting_clause_id,
            "changed": self.changed,
        }


@dataclass(frozen=True)
class WorkOrderRevalidationReport:
    """Full re-validation verdict for a single disposition work-order receipt."""

    receipt_id: str
    work_order_id: str
    verdict: str
    reason_code: str
    original_verdict: str
    original_severity: str
    revalidated_severity: str
    citation_checks: list[CitationRevalidation] = field(default_factory=list)
    surviving_citation_ids: list[str] = field(default_factory=list)
    invalidated_citation_ids: list[str] = field(default_factory=list)
    ranking_only_clause_ids: list[str] = field(default_factory=list)
    severity_reassessments: list[SeverityReassessment] = field(default_factory=list)
    current_manual_version: int = 0
    current_acl_version: int = 0
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "work_order_id": self.work_order_id,
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "original_verdict": self.original_verdict,
            "original_severity": self.original_severity,
            "revalidated_severity": self.revalidated_severity,
            "citation_checks": [c.to_dict() for c in self.citation_checks],
            "surviving_citation_ids": list(self.surviving_citation_ids),
            "invalidated_citation_ids": list(self.invalidated_citation_ids),
            "ranking_only_clause_ids": list(self.ranking_only_clause_ids),
            "severity_reassessments": [s.to_dict() for s in self.severity_reassessments],
            "current_manual_version": self.current_manual_version,
            "current_acl_version": self.current_acl_version,
            "detail": self.detail,
        }
