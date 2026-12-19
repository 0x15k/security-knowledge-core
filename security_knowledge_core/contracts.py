"""Transport-neutral contracts for reference lookups."""

from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator


class _Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ReferenceQuery(_Contract):
    schema_version: Literal["knowledge-reference-query/v1"] = "knowledge-reference-query/v1"
    identifier: str = Field(min_length=1, max_length=96, pattern=r"^[A-Z0-9]+(-[A-Z0-9]+)+$")

    @field_validator("identifier", mode="before")
    @classmethod
    def normalize_identifier(cls, value: object) -> object:
        return value.strip().upper() if isinstance(value, str) else value


class KnowledgeSource(_Contract):
    name: str
    uri: str | None = None
    revision: str | None = None
    snapshot_at: str | None = None
    archive_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


class KnowledgeRelation(_Contract):
    source_id: str
    target_id: str
    relation: str


class KnowledgeRecord(_Contract):
    identifier: str
    scope: Literal["public_reference", "mobile_domain"]
    kind: str
    title: str | None = None
    category: str | None = None
    platform: str | None = None
    platforms: tuple[str, ...] = ()
    statement: str | None = None
    uri: str | None = None
    mastg_id: str | None = None
    weakness: str | None = None
    lifecycle_status: str | None = None
    cwe_ids: tuple[str, ...] = ()
    # Additive, optional public facts (knowledge-reference/v1 stays compatible):
    # the upstream slug alias (MASWE/MASTG-BEST), the MITRE Common-Name alternate
    # term (CWE), MAS testing profiles, MASTG test types and the MASTG generation.
    alias: str | None = None
    common_name: str | None = None
    profiles: tuple[str, ...] = ()
    test_types: tuple[str, ...] = ()
    generation: str | None = None
    source: KnowledgeSource
    relationships: tuple[KnowledgeRelation, ...] = ()


class ReferenceFound(_Contract):
    schema_version: Literal["knowledge-reference/v1"] = "knowledge-reference/v1"
    status: Literal["found"] = "found"
    record: KnowledgeRecord


class ReferenceMiss(_Contract):
    schema_version: Literal["knowledge-reference/v1"] = "knowledge-reference/v1"
    status: Literal["not_found", "source_unavailable"]
    identifier: str


ReferenceResult = ReferenceFound | ReferenceMiss


class KnowledgeProvider(Protocol):
    def lookup(self, query: ReferenceQuery) -> ReferenceResult: ...
