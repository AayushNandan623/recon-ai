from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import structlog

log = structlog.get_logger()

_HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")


@dataclass(frozen=True)
class NormalizedAsset:
    """Normalized asset payload matching the existing Asset ingestion fields."""

    asset_type: str
    value: str
    sources: list[str]
    source_count: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "asset_type": self.asset_type,
            "value": self.value,
            "sources": self.sources,
            "source_count": self.source_count,
        }


def _clean_root_domain(value: str) -> str:
    return value.strip().lower().lstrip("*.").rstrip(".")


def normalize_subdomain(value: str | None, root_domains: list[str]) -> str | None:
    """
    Clean, validate, and scope-check a discovered hostname.

    Returns a lowercase FQDN without wildcard or trailing-dot artifacts, or None
    when the candidate is invalid, an IP address, or out of target scope.
    """
    if not value:
        return None

    candidate = str(value).strip().lower()
    if "://" in candidate:
        parsed = urlparse(candidate)
        candidate = parsed.hostname or ""

    candidate = candidate.lstrip("*.").rstrip(".")
    candidate = candidate.strip()
    if not candidate or "." not in candidate:
        return None

    try:
        ipaddress.ip_address(candidate)
        return None
    except ValueError:
        pass

    if len(candidate) > 253 or not _HOSTNAME_RE.fullmatch(candidate):
        return None

    labels = candidate.split(".")
    if any(
        not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
        for label in labels
    ):
        return None

    normalized_roots = [_clean_root_domain(root) for root in root_domains if root.strip()]
    in_scope = any(
        candidate == root or candidate.endswith(f".{root}") for root in normalized_roots
    )
    if not in_scope:
        return None

    return candidate


def deduplicate_subdomains(subdomains: Iterable[str], root_domains: list[str]) -> list[str]:
    """Normalize, scope-filter, and return a sorted unique subdomain list."""
    seen: set[str] = set()
    for subdomain in subdomains:
        normalized = normalize_subdomain(subdomain, root_domains)
        if normalized:
            seen.add(normalized)
    return sorted(seen)


def parse_jsonl_lines(raw: str, *, source: str = "unknown") -> list[dict[str, Any]]:
    """
    Fault-tolerant JSONL parser.

    Each line is parsed independently so one malformed tool line never discards
    the rest of the artifact.
    """
    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(raw.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            log.warning(
                "jsonl_line_invalid",
                source=source,
                line_no=line_no,
                error=str(exc),
            )
            continue
        if isinstance(record, dict):
            records.append(record)
        else:
            log.warning(
                "jsonl_line_ignored",
                source=source,
                line_no=line_no,
                reason="record is not an object",
            )
    return records


def extract_candidate_values(record: dict[str, Any]) -> list[str]:
    """Extract hostname-like values from common passive-source JSON records."""
    values: list[str] = []
    for key in ("host", "hostname", "domain", "name", "input"):
        value = record.get(key)
        if isinstance(value, str):
            values.append(value)

    name_value = record.get("name_value")
    if isinstance(name_value, str):
        values.extend(line.strip() for line in name_value.splitlines())

    return values


def build_source_map(
    source_results: dict[str, Iterable[str]],
    root_domains: list[str],
) -> dict[str, list[str]]:
    """Build subdomain -> sorted source names attribution map after normalization."""
    source_map: dict[str, set[str]] = {}
    for source_name, values in source_results.items():
        for value in values:
            normalized = normalize_subdomain(value, root_domains)
            if not normalized:
                continue
            source_map.setdefault(normalized, set()).add(source_name)
    return {subdomain: sorted(sources) for subdomain, sources in source_map.items()}


def normalize_subdomain_assets(
    source_results: dict[str, Iterable[str]],
    root_domains: list[str],
) -> list[NormalizedAsset]:
    """
    Normalize passive-source results into existing subdomain asset payloads.

    The returned records are deduplicated by normalized hostname and retain all
    source names that discovered each asset.
    """
    source_map = build_source_map(source_results, root_domains)
    return [
        NormalizedAsset(
            asset_type="subdomain",
            value=subdomain,
            sources=sources,
            source_count=len(sources),
        )
        for subdomain, sources in sorted(source_map.items())
    ]
