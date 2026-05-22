import re


def deduplicate_subdomains(subdomains: list[str], root_domains: list[str]) -> list[str]:
    roots = tuple(d.lower().strip().rstrip(".") for d in root_domains)
    clean: set[str] = set()
    for raw in subdomains:
        value = raw.lower().strip().rstrip(".").lstrip("*.").strip()
        if not value or " " in value:
            continue
        if not re.match(r"^[a-z0-9][a-z0-9._-]*[a-z0-9]$", value):
            continue
        if any(value == root or value.endswith(f".{root}") for root in roots):
            clean.add(value)
    return sorted(clean)


def infer_tags(asset) -> list[str]:
    value = (asset.value or "").lower()
    title = ((asset.http_title or "") + " " + (asset.https_title or "")).lower()
    tags: set[str] = set(asset.tags or [])
    checks = {
        "admin": ["admin", "portal", "dashboard"],
        "staging": ["staging", "stage", "stg"],
        "dev": ["dev", "development", "sandbox"],
        "api": ["api", "rest", "graphql"],
        "auth": ["auth", "login", "sso", "oauth"],
        "legacy": ["backup", "old", "legacy"],
    }
    for tag, needles in checks.items():
        if any(needle in value or needle in title for needle in needles):
            tags.add(tag)
    if asset.is_takeover_candidate:
        tags.add("takeover")
    if any(t.lower() == "wordpress" for t in (asset.technologies or [])):
        tags.add("cms")
    return sorted(tags)
