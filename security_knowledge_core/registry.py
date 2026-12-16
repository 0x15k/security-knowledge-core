"""Explicit offline reference routing; no cross-provider fallback."""
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from .attack import AttackProvider
from .capec import CapecProvider
from .contracts import KnowledgeProvider, ReferenceFound, ReferenceMiss, ReferenceQuery, ReferenceResult
from .cwe import CweSnapshotProvider
from .owasp import OwaspProvider


@dataclass(frozen=True)
class ReferenceConfig:
    cwe_snapshot: Path | None = None
    owasp_snapshot: Path | None = None
    capec_archive: Path | None = None
    attack_bundle: Path | None = None
    attack_revision: str | None = None


# Namespaces are reserved, including when a provider is not configured.
NAMESPACES = MappingProxyType({"CWE": "cwe", "MASVS": "owasp", "MASWE": "owasp",
                               "MASTG": "owasp", "CAPEC": "capec", "ATTACK": "attack"})


class ReferenceRegistry:
    def __init__(self, providers: Mapping[str, KnowledgeProvider]):
        if not set(providers) <= set(NAMESPACES.values()):
            raise ValueError("unknown reference provider")
        self._providers = MappingProxyType(dict(providers))

    def lookup(self, query: ReferenceQuery) -> ReferenceResult:
        namespace = query.identifier.split("-", 1)[0]
        provider = self._providers.get(NAMESPACES.get(namespace, ""))
        unavailable = ReferenceMiss(identifier=query.identifier, status="source_unavailable")
        if provider is None:
            return unavailable
        try:
            result = provider.lookup(query)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            return unavailable
        if isinstance(result, ReferenceFound):
            if result.record.identifier == query.identifier and result.record.scope == "public_reference":
                return result
        elif isinstance(result, ReferenceMiss) and result.identifier == query.identifier:
            return result
        return unavailable


def build_registry(config: ReferenceConfig | None = None) -> ReferenceRegistry:
    config = config or ReferenceConfig()
    providers: dict[str, KnowledgeProvider] = {
        "cwe": CweSnapshotProvider(config.cwe_snapshot),
        "owasp": OwaspProvider(config.owasp_snapshot),
    }
    if config.capec_archive is not None:
        providers["capec"] = CapecProvider(config.capec_archive)
    if config.attack_bundle is not None:
        providers["attack"] = AttackProvider(config.attack_bundle, revision=config.attack_revision)
    return ReferenceRegistry(providers)
