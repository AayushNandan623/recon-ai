from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Iterable

from recon.fingerprints import (
    ProviderMatch,
    match_dangling_fingerprints,
    match_provider_fingerprints,
)


@dataclass(frozen=True, slots=True)
class CloudDetection:
    provider: str
    cdn: str
    matches: list[ProviderMatch]
    dangling_candidates: list[ProviderMatch]

    @property
    def is_takeover_candidate(self) -> bool:
        return bool(self.dangling_candidates)

    @property
    def takeover_service(self) -> str:
        return self.dangling_candidates[0].provider if self.dangling_candidates else ""

    def as_dict(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "cdn": self.cdn,
            "matches": [asdict(match) for match in self.matches],
            "dangling_candidates": [asdict(match) for match in self.dangling_candidates],
            "is_takeover_candidate": self.is_takeover_candidate,
            "takeover_service": self.takeover_service,
        }


def detect_provider(
    *,
    cnames: Iterable[str] = (),
    nameservers: Iterable[str] = (),
) -> CloudDetection:
    matches = match_provider_fingerprints(cnames=cnames, nameservers=nameservers)
    dangling_candidates = match_dangling_fingerprints(cnames)

    cloud_or_hosting = next(
        (
            match.provider
            for match in matches
            if match.kind in {"cloud", "hosting", "storage", "saas"}
        ),
        "",
    )
    cdn = next((match.provider for match in matches if match.kind == "cdn"), "")

    return CloudDetection(
        provider=cloud_or_hosting,
        cdn=cdn,
        matches=matches,
        dangling_candidates=dangling_candidates,
    )
