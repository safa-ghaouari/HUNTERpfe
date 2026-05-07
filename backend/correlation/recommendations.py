"""Recommendation generator — re-exports from the canonical risk_scoring service."""

from backend.services.risk_scoring import build_recommendation

__all__ = ["build_recommendation"]
