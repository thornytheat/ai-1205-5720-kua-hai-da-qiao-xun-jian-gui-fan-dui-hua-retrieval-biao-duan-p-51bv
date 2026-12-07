"""Data contracts for bridge-section and contract-lot ACL arbitration."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class AclRule:
    """Single bridge-section / contract-lot access control rule."""

    rule_id: str
    role: str
    section_code: str
    contract_lot: str
    effect: str  # "ALLOW" or "DENY"
    priority_tier: int = 10
    policy_version: int = 1
    valid_from: str | None = None
    valid_to: str | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "role": self.role,
            "section_code": self.section_code,
            "contract_lot": self.contract_lot,
            "effect": self.effect,
            "priority_tier": self.priority_tier,
            "policy_version": self.policy_version,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class EngineerIdentity:
    """Authenticated bridge maintenance engineer identity and assigned scope."""

    engineer_id: str
    role: str
    assigned_sections: list[str] = field(default_factory=list)
    assigned_lots: list[str] = field(default_factory=list)
    clearance_level: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "engineer_id": self.engineer_id,
            "role": self.role,
            "assigned_sections": list(self.assigned_sections),
            "assigned_lots": list(self.assigned_lots),
            "clearance_level": self.clearance_level,
        }


@dataclass(frozen=True)
class AclConflictRecord:
    """Trace of multiple matching ACL rules resolved by deny-overrides-allow priority."""

    section_code: str
    contract_lot: str
    winning_rule_id: str
    winning_effect: str
    overridden_rule_ids: list[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "section_code": self.section_code,
            "contract_lot": self.contract_lot,
            "winning_rule_id": self.winning_rule_id,
            "winning_effect": self.winning_effect,
            "overridden_rule_ids": list(self.overridden_rule_ids),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class AclEvaluationDecision:
    """Pre-retrieval bridge section & contract lot authorization snapshot.

    Authorization is always scoped to an explicit ``(section_code, contract_lot)``
    *pair*: holding grants for (S1, L1) and (S2, L2) never authorizes the cross
    combinations (S1, L2) or (S2, L1). The section/lot lists remain for reporting
    and backward compatibility; ``allowed_pairs`` / ``denied_pairs`` are the
    authoritative pair-level grants used by retrieval and re-validation.
    """

    engineer_id: str
    role: str
    acl_epoch_hash: str
    allowed_sections: list[str] = field(default_factory=list)
    allowed_lots: list[str] = field(default_factory=list)
    denied_sections: list[str] = field(default_factory=list)
    denied_lots: list[str] = field(default_factory=list)
    conflicts: list[AclConflictRecord] = field(default_factory=list)
    matched_rule_ids: list[str] = field(default_factory=list)
    reason_code: str = "OK"
    cache_hit: bool = False
    allowed_pairs: list[tuple[str, str]] = field(default_factory=list)
    denied_pairs: list[tuple[str, str]] = field(default_factory=list)

    def _effective_allowed_pairs(self) -> list[tuple[str, str]]:
        if self.allowed_pairs:
            return list(self.allowed_pairs)
        # Backward compatibility for decisions built without explicit pairs:
        # fall back to the cartesian product of the legacy section/lot lists.
        return [(sec, lot) for sec in self.allowed_sections for lot in self.allowed_lots]

    def allows(self, section_code: str, contract_lot: str) -> bool:
        """Check whether the exact (section, lot) combination is authorized.

        Wildcard sections/lots (``"*"``) are honored pair-wise, so a grant on
        ``("*", lot)`` authorizes ``(any_section, lot)`` without leaking across
        to a different lot. Cross combinations of two concrete grants never match.
        """
        allowed = self._effective_allowed_pairs()
        for granted_sec, granted_lot in allowed:
            sec_ok = granted_sec == "*" or granted_sec == section_code
            lot_ok = granted_lot == "*" or granted_lot == contract_lot
            if sec_ok and lot_ok:
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "engineer_id": self.engineer_id,
            "role": self.role,
            "acl_epoch_hash": self.acl_epoch_hash,
            "allowed_sections": list(self.allowed_sections),
            "allowed_lots": list(self.allowed_lots),
            "denied_sections": list(self.denied_sections),
            "denied_lots": list(self.denied_lots),
            "allowed_pairs": [list(pair) for pair in self.allowed_pairs],
            "denied_pairs": [list(pair) for pair in self.denied_pairs],
            "conflicts": [c.to_dict() for c in self.conflicts],
            "matched_rule_ids": list(self.matched_rule_ids),
            "reason_code": self.reason_code,
            "cache_hit": self.cache_hit,
        }
