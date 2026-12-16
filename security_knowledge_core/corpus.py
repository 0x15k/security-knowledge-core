"""Content identity for bounded public-reference corpora."""
from collections.abc import Iterable
from hashlib import sha256
import json

from .contracts import KnowledgeRecord

MAX_RECORDS = 10_000
MAX_BYTES = 64 * 1024 * 1024


class CorpusMismatchError(RuntimeError):
    """The retrieval branches cannot prove that their selected corpora agree."""


class CorpusBudgetExceeded(CorpusMismatchError):
    """The selected corpus exceeds strict verification limits."""


def corpus_manifest(records: Iterable[KnowledgeRecord]) -> dict:
    """Hash complete canonical records, independent of iteration order."""
    entries = {}
    total = 0
    for record in records:
        if record.scope != "public_reference" or record.identifier in entries:
            raise CorpusMismatchError("invalid or duplicate public reference")
        payload = json.dumps(record.model_dump(mode="json"), sort_keys=True,
                             ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()
        total += len(payload)
        if len(entries) >= MAX_RECORDS or total > MAX_BYTES:
            raise CorpusBudgetExceeded("corpus verification budget exceeded")
        entries[record.identifier] = sha256(payload).digest()
    digest = sha256(b"knowledge-corpus-manifest/v1\0")
    for identifier in sorted(entries):
        digest.update(entries[identifier])
    return {"schema_version": "knowledge-corpus-manifest/v1", "records": len(entries),
            "sha256": digest.hexdigest()}
