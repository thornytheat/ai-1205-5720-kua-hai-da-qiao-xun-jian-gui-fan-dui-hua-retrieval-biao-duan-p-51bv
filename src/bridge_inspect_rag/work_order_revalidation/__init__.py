"""Public facade for the work-order re-validation engine (post-revocation/withdrawal)."""

from .contracts import (
    REVALIDATION_DOWNGRADED,
    REVALIDATION_SKIPPED,
    REVALIDATION_SUSTAINED,
    REVALIDATION_WITHDRAWN,
    CitationRevalidation,
    SeverityReassessment,
    WorkOrderRevalidationReport,
)
from .revalidator import revalidate_work_order
from .service import WorkOrderRevalidationService

__all__ = [
    "WorkOrderRevalidationService",
    "WorkOrderRevalidationReport",
    "CitationRevalidation",
    "SeverityReassessment",
    "revalidate_work_order",
    "REVALIDATION_SUSTAINED",
    "REVALIDATION_DOWNGRADED",
    "REVALIDATION_WITHDRAWN",
    "REVALIDATION_SKIPPED",
]
