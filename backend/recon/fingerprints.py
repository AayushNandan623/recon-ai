from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Literal

import structlog

log = structlog.get_logger()

ProviderKind = Literal["cloud", "cdn", "hosting", "saas", "dns", "storage"]


@dataclass(frozen=True, slots=True)
class ProviderFingerprint:
    name: str
    kind: ProviderKind
    cname_patterns: tuple[str, ...] = ()
    ns_patterns: tuple[str, ...] = ()
    dangling_patterns: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ProviderMatch:
    provider: str
    kind: ProviderKind
    matched_on: str
    pattern: str
    value: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class TakeoverFingerprint:
    service: str
    cname_patterns: tuple[str, ...] = ()
    fingerprint: str = ""
    http_status: int | None = None
    nxdomain: bool = False
    vulnerable: bool = False
    status: str = ""
    discussion: str = ""
    documentation: str = ""
    cicd_pass: bool | None = None

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class TakeoverFingerprintMatch:
    service: str
    cname: str
    cname_pattern: str
    fingerprint: str
    http_status: int | None
    nxdomain: bool
    vulnerable: bool
    status: str
    discussion: str = ""
    documentation: str = ""

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


def normalize_dns_name(value: str | None) -> str:
    return (value or "").strip().lower().rstrip(".")


DEFAULT_TAKEOVER_FINGERPRINT_PATHS: tuple[Path, ...] = (
    Path("/app/data/fingerprints.json"),
    Path(__file__).resolve().parents[1] / "data" / "fingerprints.json",
    Path("backend/data/fingerprints.json"),
    Path("data/fingerprints.json"),
)


PROVIDER_FINGERPRINTS: tuple[ProviderFingerprint, ...] = (
    ProviderFingerprint(
        name="cloudfront",
        kind="cdn",
        cname_patterns=(".cloudfront.net",),
        dangling_patterns=(".cloudfront.net",),
    ),
    ProviderFingerprint(
        name="aws",
        kind="cloud",
        cname_patterns=(
            ".amazonaws.com",
            ".cloudfront.net",
            ".elb.amazonaws.com",
            ".execute-api.",
            ".awsglobalaccelerator.com",
        ),
        ns_patterns=(".awsdns-",),
        dangling_patterns=(
            ".s3.amazonaws.com",
            ".s3-website",
            ".cloudfront.net",
            ".elasticbeanstalk.com",
        ),
    ),
    ProviderFingerprint(
        name="azure",
        kind="cloud",
        cname_patterns=(
            ".azurewebsites.net",
            ".trafficmanager.net",
            ".cloudapp.net",
            ".azureedge.net",
            ".blob.core.windows.net",
        ),
        ns_patterns=(".azure-dns.",),
        dangling_patterns=(
            ".azurewebsites.net",
            ".trafficmanager.net",
            ".cloudapp.net",
            ".azureedge.net",
            ".blob.core.windows.net",
        ),
    ),
    ProviderFingerprint(
        name="gcp",
        kind="cloud",
        cname_patterns=(
            ".googlehosted.com",
            ".googleusercontent.com",
            ".appspot.com",
            ".run.app",
            ".storage.googleapis.com",
            ".ghs.googlehosted.com",
        ),
        ns_patterns=(".googledomains.com", ".google.com"),
        dangling_patterns=(
            ".appspot.com",
            ".run.app",
            ".storage.googleapis.com",
            ".ghs.googlehosted.com",
        ),
    ),
    ProviderFingerprint(
        name="cloudflare",
        kind="cdn",
        cname_patterns=(".cdn.cloudflare.net", ".cloudflare.net"),
        ns_patterns=(".cloudflare.com",),
    ),
    ProviderFingerprint(
        name="fastly",
        kind="cdn",
        cname_patterns=(".fastly.net", ".fastlylb.net", ".map.fastly.net"),
        ns_patterns=(".fastly.net",),
        dangling_patterns=(".fastly.net", ".fastlylb.net"),
    ),
    ProviderFingerprint(
        name="akamai",
        kind="cdn",
        cname_patterns=(".akamai.net", ".akamaiedge.net", ".edgesuite.net", ".edgekey.net"),
        ns_patterns=(".akam.net", ".akamai.net"),
    ),
    ProviderFingerprint(
        name="heroku",
        kind="hosting",
        cname_patterns=(".herokuapp.com", ".herokudns.com"),
        dangling_patterns=(".herokuapp.com", ".herokudns.com"),
    ),
    ProviderFingerprint(
        name="github-pages",
        kind="hosting",
        cname_patterns=(".github.io", ".github.com"),
        dangling_patterns=(".github.io",),
    ),
    ProviderFingerprint(
        name="netlify",
        kind="hosting",
        cname_patterns=(".netlify.app", ".netlify.com"),
        dangling_patterns=(".netlify.app", ".netlify.com"),
    ),
    ProviderFingerprint(
        name="vercel",
        kind="hosting",
        cname_patterns=(".vercel.app", ".vercel-dns.com", ".zeit.world"),
        dangling_patterns=(".vercel.app", ".vercel-dns.com", ".zeit.world"),
    ),
    ProviderFingerprint(
        name="shopify",
        kind="saas",
        cname_patterns=(".myshopify.com", ".shops.myshopify.com"),
        dangling_patterns=(".myshopify.com", ".shops.myshopify.com"),
    ),
    ProviderFingerprint(
        name="zendesk",
        kind="saas",
        cname_patterns=(".zendesk.com", ".zendesk.com.herokudns.com"),
        dangling_patterns=(".zendesk.com",),
    ),
    ProviderFingerprint(
        name="pantheon",
        kind="hosting",
        cname_patterns=(".pantheonsite.io", ".gotpantheon.com"),
        dangling_patterns=(".pantheonsite.io", ".gotpantheon.com"),
    ),
    ProviderFingerprint(
        name="acquia",
        kind="hosting",
        cname_patterns=(".acquia-sites.com", ".acquiaedge.net"),
        dangling_patterns=(".acquia-sites.com",),
    ),
    ProviderFingerprint(
        name="squarespace",
        kind="saas",
        cname_patterns=(".squarespace.com", ".sqspcdn.com"),
        dangling_patterns=(".squarespace.com",),
    ),
    ProviderFingerprint(
        name="help-scout",
        kind="saas",
        cname_patterns=(".helpscoutdocs.com",),
        dangling_patterns=(".helpscoutdocs.com",),
    ),
    ProviderFingerprint(
        name="unbounce",
        kind="saas",
        cname_patterns=(".unbouncepages.com",),
        dangling_patterns=(".unbouncepages.com",),
    ),
    ProviderFingerprint(
        name="tumblr",
        kind="saas",
        cname_patterns=(".tumblr.com",),
        dangling_patterns=(".tumblr.com",),
    ),
)


def _matches_pattern(value: str, pattern: str) -> bool:
    normalized_value = normalize_dns_name(value)
    normalized_pattern = normalize_dns_name(pattern)
    if not normalized_value or not normalized_pattern:
        return False
    return normalized_value == normalized_pattern.lstrip(".") or normalized_pattern in normalized_value


def _as_tuple(value: Any) -> tuple[str, ...]:
    if isinstance(value, list):
        return tuple(str(item).strip() for item in value if str(item).strip())
    if isinstance(value, str) and value.strip():
        return (value.strip(),)
    return ()


def _as_optional_int(value: Any) -> int | None:
    try:
        if value in (None, ""):
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def _fingerprint_from_record(record: dict[str, Any]) -> TakeoverFingerprint | None:
    service = str(record.get("service") or "").strip()
    if not service:
        return None
    return TakeoverFingerprint(
        service=service,
        cname_patterns=_as_tuple(record.get("cname")),
        fingerprint=str(record.get("fingerprint") or "").strip(),
        http_status=_as_optional_int(record.get("http_status")),
        nxdomain=bool(record.get("nxdomain")),
        vulnerable=bool(record.get("vulnerable")),
        status=str(record.get("status") or "").strip(),
        discussion=str(record.get("discussion") or "").strip(),
        documentation=str(record.get("documentation") or "").strip(),
        cicd_pass=record.get("cicd_pass")
        if isinstance(record.get("cicd_pass"), bool)
        else None,
    )


def _default_takeover_fingerprint_path() -> Path | None:
    for path in DEFAULT_TAKEOVER_FINGERPRINT_PATHS:
        if path.exists() and path.is_file() and path.stat().st_size > 0:
            return path
    return None


@lru_cache(maxsize=4)
def load_takeover_fingerprints(path: str | None = None) -> tuple[TakeoverFingerprint, ...]:
    source_path = Path(path) if path else _default_takeover_fingerprint_path()
    if source_path is None:
        log.warning("takeover_fingerprints_missing")
        return ()

    try:
        raw = json.loads(source_path.read_text(encoding="utf-8"))
    except Exception as exc:
        log.warning(
            "takeover_fingerprints_load_failed",
            path=str(source_path),
            error=str(exc),
            error_type=type(exc).__name__,
        )
        return ()

    if not isinstance(raw, list):
        log.warning("takeover_fingerprints_invalid", path=str(source_path), reason="not a list")
        return ()

    fingerprints = tuple(
        fingerprint
        for item in raw
        if isinstance(item, dict)
        if (fingerprint := _fingerprint_from_record(item)) is not None
    )
    log.info(
        "takeover_fingerprints_loaded",
        path=str(source_path),
        count=len(fingerprints),
        vulnerable=sum(1 for fingerprint in fingerprints if fingerprint.vulnerable),
    )
    return fingerprints


def _iter_matches(
    values: Iterable[str],
    patterns: Iterable[str],
    *,
    matched_on: str,
    fingerprint: ProviderFingerprint,
) -> list[ProviderMatch]:
    matches: list[ProviderMatch] = []
    for value in values:
        normalized_value = normalize_dns_name(value)
        for pattern in patterns:
            if _matches_pattern(normalized_value, pattern):
                matches.append(
                    ProviderMatch(
                        provider=fingerprint.name,
                        kind=fingerprint.kind,
                        matched_on=matched_on,
                        pattern=pattern,
                        value=normalized_value,
                    )
                )
                break
    return matches


def match_provider_fingerprints(
    *,
    cnames: Iterable[str] = (),
    nameservers: Iterable[str] = (),
    fingerprints: Iterable[ProviderFingerprint] = PROVIDER_FINGERPRINTS,
) -> list[ProviderMatch]:
    seen: set[tuple[str, str, str]] = set()
    matches: list[ProviderMatch] = []
    for fingerprint in fingerprints:
        candidates = [
            *_iter_matches(
                cnames,
                fingerprint.cname_patterns,
                matched_on="cname",
                fingerprint=fingerprint,
            ),
            *_iter_matches(
                nameservers,
                fingerprint.ns_patterns,
                matched_on="ns",
                fingerprint=fingerprint,
            ),
        ]
        for match in candidates:
            key = (match.provider, match.matched_on, match.value)
            if key in seen:
                continue
            seen.add(key)
            matches.append(match)
    return matches


def match_dangling_fingerprints(
    cnames: Iterable[str],
    fingerprints: Iterable[ProviderFingerprint] = PROVIDER_FINGERPRINTS,
) -> list[ProviderMatch]:
    matches: list[ProviderMatch] = []
    for fingerprint in fingerprints:
        matches.extend(
            _iter_matches(
                cnames,
                fingerprint.dangling_patterns,
                matched_on="cname",
                fingerprint=fingerprint,
            )
        )
    return matches


def match_takeover_fingerprints(
    cnames: Iterable[str],
    *,
    fingerprints: Iterable[TakeoverFingerprint] | None = None,
    vulnerable_only: bool = True,
) -> list[TakeoverFingerprintMatch]:
    selected = fingerprints if fingerprints is not None else load_takeover_fingerprints()
    matches: list[TakeoverFingerprintMatch] = []
    seen: set[tuple[str, str, str]] = set()
    for fingerprint in selected:
        if vulnerable_only and not fingerprint.vulnerable:
            continue
        for cname in cnames:
            normalized_cname = normalize_dns_name(cname)
            for pattern in fingerprint.cname_patterns:
                if not _matches_pattern(normalized_cname, pattern):
                    continue
                key = (fingerprint.service, normalized_cname, pattern)
                if key in seen:
                    continue
                seen.add(key)
                matches.append(
                    TakeoverFingerprintMatch(
                        service=fingerprint.service,
                        cname=normalized_cname,
                        cname_pattern=pattern,
                        fingerprint=fingerprint.fingerprint,
                        http_status=fingerprint.http_status,
                        nxdomain=fingerprint.nxdomain,
                        vulnerable=fingerprint.vulnerable,
                        status=fingerprint.status,
                        discussion=fingerprint.discussion,
                        documentation=fingerprint.documentation,
                    )
                )
                break
    return matches
