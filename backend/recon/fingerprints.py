from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Iterable, Literal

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


def normalize_dns_name(value: str | None) -> str:
    return (value or "").strip().lower().rstrip(".")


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
