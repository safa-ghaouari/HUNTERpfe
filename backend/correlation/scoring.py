"""Correlation scoring — re-exports from the canonical risk_scoring service.

All scoring logic lives in backend/services/risk_scoring.py so that both the
old correlation_engine and the new centralized engine share the same weights.
Import from here to decouple callers from the services/ path.
"""

from backend.services.risk_scoring import (
    SOURCE_RELIABILITY,
    build_explanation,
    build_recommendation,
    calculate_risk_score,
)

__all__ = [
    "SOURCE_RELIABILITY",
    "calculate_risk_score",
    "build_explanation",
    "build_recommendation",
]
