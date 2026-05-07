"""Field mapping helpers for generic connectors."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from backend.connectors.errors import ConnectorMappingError


def _path_parts(path: str) -> list[str]:
    normalized = path.strip()
    if normalized in {"", "$"}:
        return []
    if normalized.startswith("$."):
        normalized = normalized[2:]
    elif normalized.startswith("$"):
        normalized = normalized[1:].lstrip(".")
    return [part for part in normalized.replace("[", ".").replace("]", "").split(".") if part]


def extract_value(data: Any, path: str, default: Any = None) -> Any:
    """Extract nested values using dot notation or a simple JSONPath-like path."""
    current = data
    for part in _path_parts(path):
        if isinstance(current, dict):
            if part in current:
                current = current[part]
                continue
            return default
        if isinstance(current, list):
            try:
                current = current[int(part)]
                continue
            except (ValueError, IndexError):
                return default
        return default
    return current


def apply_transform(value: Any, transform_rule: Any) -> Any:
    if transform_rule in (None, ""):
        return value
    if isinstance(transform_rule, dict):
        return transform_rule.get(str(value), transform_rule.get(value, value))
    return value


def mapping_to_dict(mapping: Any) -> dict[str, Any]:
    if isinstance(mapping, dict):
        return mapping
    return {
        "source_field": mapping.source_field,
        "target_field": mapping.target_field,
        "transform_rule": mapping.transform_rule,
        "required": mapping.required,
    }


def apply_field_mappings(raw_record: dict[str, Any], mappings: Iterable[Any]) -> dict[str, Any]:
    """Apply connector field mappings and preserve the original raw record."""
    normalized: dict[str, Any] = {}
    for mapping in mappings:
        item = mapping_to_dict(mapping)
        source_field = item.get("source_field")
        target_field = item.get("target_field")
        if not source_field or not target_field:
            continue
        value = extract_value(raw_record, source_field)
        if value is None:
            if item.get("required"):
                raise ConnectorMappingError(f"Required field is missing: {source_field}")
            continue
        normalized[target_field] = apply_transform(value, item.get("transform_rule"))
    normalized["raw_event"] = raw_record
    return normalized
