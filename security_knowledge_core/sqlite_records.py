"""Decode stored public references without losing row identity or source."""
from pydantic import ValidationError

from .contracts import KnowledgeRecord
from .corpus import CorpusMismatchError
from .registry import NAMESPACES


def decode_public_record(identifier: str, source_id: str, payload: str) -> KnowledgeRecord:
    try:
        record = KnowledgeRecord.model_validate_json(payload)
    except ValidationError as exc:
        raise CorpusMismatchError("invalid public reference payload") from exc
    if (record.identifier != identifier or record.scope != "public_reference" or
            NAMESPACES.get(identifier.split("-", 1)[0]) != source_id):
        raise CorpusMismatchError("public reference row does not match its payload or source")
    return record
