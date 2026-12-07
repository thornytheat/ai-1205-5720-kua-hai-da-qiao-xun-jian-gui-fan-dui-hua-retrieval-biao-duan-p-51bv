"""Service facade for work-order re-validation after ledger mutations."""

from __future__ import annotations

from typing import Any, Iterable, Sequence

from bridge_inspect_rag.bridge_doc_ledger.doc_epoch_wal import ACL_DOMAIN_KEY, MANUAL_DOMAIN_KEY
from bridge_inspect_rag.bridge_section_acl.service import BridgeSectionAclService
from bridge_inspect_rag.bridge_section_acl.contracts import EngineerIdentity
from bridge_inspect_rag.core import BridgeSQLiteStore
from bridge_inspect_rag.manual_epoch_pruner.service import ManualEpochPrunerService

from .contracts import WorkOrderRevalidationReport
from .revalidator import revalidate_work_order


class WorkOrderRevalidationService:
    """Orchestrates fresh ACL + epoch evaluation and delegates pair-level re-validation."""

    def __init__(
        self,
        store: BridgeSQLiteStore,
        acl_service: BridgeSectionAclService,
        pruner_service: ManualEpochPrunerService,
    ) -> None:
        self.store = store
        self.acl_service = acl_service
        self.pruner_service = pruner_service

    def revalidate_receipt(
        self,
        receipt: dict[str, Any],
        engineer: EngineerIdentity | dict[str, Any],
        as_of_iso: str,
        ranking_clause_ids: Iterable[str] = (),
    ) -> WorkOrderRevalidationReport:
        """Re-evaluate one receipt against the current ledger epoch and ACL policy."""
        raw_clauses = self.store.list_manual_clauses()
        raw_rules = self.store.list_acl_rules()
        candidate_targets = sorted(
            {(str(c.get("section_code", "*")), str(c.get("contract_lot", "*"))) for c in raw_clauses}
        )
        # Include the pairs originally cited so a withdrawal is visible even if the
        # clause was later removed from the clause table.
        for cite in (receipt.get("work_order") or {}).get("grounded_citations") or []:
            pair = (str(cite.get("section_code", "*")), str(cite.get("contract_lot", "*")))
            if pair not in candidate_targets:
                candidate_targets.append(pair)

        acl_hash = self.store.get_epoch_state(ACL_DOMAIN_KEY)["epoch_hash"]
        manual_hash = self.store.get_epoch_state(MANUAL_DOMAIN_KEY)["epoch_hash"]
        manual_version = self.store.get_epoch_state(MANUAL_DOMAIN_KEY)["version"]
        acl_version = self.store.get_epoch_state(ACL_DOMAIN_KEY)["version"]

        acl_decision = self.acl_service.evaluate_access(
            identity=engineer,
            rules=raw_rules,
            candidate_targets=candidate_targets,
            acl_epoch_hash=acl_hash,
            as_of_iso=as_of_iso,
        )
        epoch_report = self.pruner_service.prune_for_timestamp(
            clauses=raw_clauses,
            as_of_iso=as_of_iso,
            manual_epoch_hash=manual_hash,
        )
        return revalidate_work_order(
            receipt=receipt,
            clauses=raw_clauses,
            acl_decision=acl_decision,
            epoch_report=epoch_report,
            ranking_clause_ids=ranking_clause_ids,
            current_manual_version=manual_version,
            current_acl_version=acl_version,
        )

    def revalidate_receipt_by_id(
        self,
        receipt_id: str,
        engineer: EngineerIdentity | dict[str, Any],
        as_of_iso: str,
        ranking_clause_ids: Iterable[str] = (),
    ) -> WorkOrderRevalidationReport:
        receipt = self.store.get_receipt(receipt_id)
        if receipt is None:
            raise KeyError(f"Unknown receipt_id: {receipt_id}")
        return self.revalidate_receipt(
            receipt=receipt,
            engineer=engineer,
            as_of_iso=as_of_iso,
            ranking_clause_ids=ranking_clause_ids,
        )
