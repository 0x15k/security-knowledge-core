"""Opt-in semantic and hybrid retrieval for public defensive references."""
from dataclasses import dataclass
from hashlib import sha256
import json
from itertools import islice
from math import fsum, isfinite, sqrt
from typing import Iterable, Protocol, Sequence

from .contracts import KnowledgeRecord
from .corpus import CorpusMismatchError, corpus_manifest
from .embedding_cache import SQLiteEmbeddingCache
from .registry import NAMESPACES, ReferenceConfig
from .search import ReferenceSearch, match_expression

_SOURCES = frozenset(NAMESPACES.values())
_MAX_CELLS = 2_000_000
_BATCH_SIZE = 64


class EmbeddingProvider(Protocol):
    """Caller-supplied encoder; model_id identifies the model and preprocessing."""
    model_id: str
    dimensions: int

    def embed(self, texts: Sequence[str]) -> Iterable[Iterable[float]]: ...


@dataclass(frozen=True)
class _Document:
    source: str
    record: KnowledgeRecord
    vector: tuple[float, ...]


def _identity(provider):
    model, dimensions = provider.model_id, provider.dimensions
    if not isinstance(model, str) or not model.strip() or len(model) > 128:
        raise ValueError("invalid embedding model identity")
    if type(dimensions) is not int or not 1 <= dimensions <= 2048:
        raise ValueError("embedding dimensions must be between 1 and 2048")
    return model, dimensions


def _unit_vector(vector, dimensions):
    values = tuple(islice(vector, dimensions + 1))
    if len(values) != dimensions or any(type(x) not in (float, int) for x in values):
        raise ValueError("invalid embedding shape or numeric type")
    try:
        if not all(isfinite(x) for x in values):
            raise ValueError("embedding must be finite")
    except OverflowError as exc:
        raise ValueError("embedding must fit a finite float") from exc
    maximum = max(map(abs, values))
    if maximum == 0:
        raise ValueError("embedding cannot be zero")
    scaled = tuple(x / maximum for x in values)
    norm = sqrt(fsum(x * x for x in scaled))
    return tuple(x / norm for x in scaled)


def _validate(query, source_id, limit, *, sources=_SOURCES):
    if not isinstance(query, str) or not query.strip() or len(query) > 256:
        raise ValueError("search query must contain 1–256 characters")
    if source_id is not None and source_id not in sources:
        raise ValueError("unknown semantic reference source")
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("search limit must be between 1 and 100")


class SemanticReferenceSearch:
    """Immutable in-memory cosine index, built explicitly with an injected provider."""

    _namespaces = NAMESPACES

    def __init__(self, records: Iterable[KnowledgeRecord], provider: EmbeddingProvider, *,
                 max_records: int = 10_000, cache: SQLiteEmbeddingCache | None = None):
        if type(max_records) is not int or not 1 <= max_records <= 10_000:
            raise ValueError("max_records must be between 1 and 10000")
        self._provider = provider
        self._identity = _identity(provider)
        cap = min(max_records, _MAX_CELLS // self._identity[1])
        candidates = tuple(islice(records, cap + 1))
        if len(candidates) > cap:
            raise ValueError("semantic corpus exceeds its record or vector budget")
        self._source_ids = frozenset(self._namespaces.values())
        sources = []
        identifiers = set()
        for record in candidates:
            source = self._namespaces.get(record.identifier.split("-", 1)[0])
            if record.scope != "public_reference" or source is None:
                raise ValueError("only public records in a registered reference namespace are supported")
            if record.identifier in identifiers:
                raise ValueError("duplicate semantic reference identifier")
            identifiers.add(record.identifier)
            sources.append(source)
        self._manifests = {None: corpus_manifest(candidates)}
        for source_id in self._source_ids:
            self._manifests[source_id] = corpus_manifest(
                record for record, source in zip(candidates, sources) if source == source_id)
        documents = []
        for start in range(0, len(candidates), _BATCH_SIZE):
            batch = candidates[start:start + _BATCH_SIZE]
            texts = tuple(" | ".join(filter(None, (r.identifier, r.title, r.category)))[:1024]
                          for r in batch)
            vectors = self._document_vectors(texts, cache)
            documents.extend(_Document(sources[start + i], r, vectors[i]) for i, r in enumerate(batch))
        self._documents = tuple(documents)

    @classmethod
    def from_bundled(cls, provider: EmbeddingProvider, *, cache: SQLiteEmbeddingCache | None = None):
        """Use the same public reference projections as the SQLite ingest command."""
        return cls.from_config(provider, ReferenceConfig(), cache=cache)

    @classmethod
    def from_config(cls, provider: EmbeddingProvider, config: ReferenceConfig, *,
                    sources: Iterable[str] | None = None,
                    cache: SQLiteEmbeddingCache | None = None, max_records: int = 10_000):
        """Build from explicitly configured local projections, without fetching catalogs."""
        from itertools import chain
        from .ingest import reference_loaders
        loaders = reference_loaders(config, sources)
        return cls(chain.from_iterable(load() for load in loaders.values()), provider,
                   max_records=max_records, cache=cache)

    def _document_vectors(self, texts, cache):
        if cache is None:
            return self._embed(texts)
        if _identity(self._provider) != self._identity:
            raise ValueError("embedding model changed; rebuild the semantic index")
        keys = tuple(sha256(json.dumps(("document-projection/v1", *self._identity, text),
                                      ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()
                     for text in texts)
        available = cache.load(keys, self._identity[1])
        misses = {key: text for key, text in zip(keys, texts) if key not in available}
        if misses:
            generated = dict(zip(misses, self._embed(tuple(misses.values()))))
            cache.save(generated)
            available.update(generated)
        return tuple(available[key] for key in keys)

    def _embed(self, texts):
        if _identity(self._provider) != self._identity:
            raise ValueError("embedding model changed; rebuild the semantic index")
        vectors = tuple(islice(self._provider.embed(texts), len(texts) + 1))
        if len(vectors) != len(texts):
            raise ValueError("embedding provider returned the wrong number of vectors")
        result = tuple(_unit_vector(vector, self._identity[1]) for vector in vectors)
        if _identity(self._provider) != self._identity:
            raise ValueError("embedding model changed; rebuild the semantic index")
        return result

    def sources(self, source_id=None):
        return {d.record.identifier: d.record for d in self._documents
                if source_id is None or source_id == d.source}

    def manifest(self, source_id=None):
        return dict(self._manifests[source_id])

    def search(self, query, *, source_id=None, limit=20):
        _validate(query, source_id, limit, sources=self._source_ids)
        documents = [d for d in self._documents if source_id is None or source_id == d.source]
        ranked = []
        if documents:
            (needle,) = self._embed((query,))
            ranked = [(max(-1.0, min(1.0, fsum(x * y for x, y in zip(needle, d.vector)))), d.record)
                      for d in documents]
            ranked.sort(key=lambda item: (-item[0], item[1].identifier))
        return {"schema_version": "knowledge-semantic-search/v1", "query": query,
                "model_id": self._identity[0], "ranking": "cosine_higher_is_better",
                "truncated": len(ranked) > limit,
                "hits": [{"record": record.model_dump(mode="json"), "score": score}
                         for score, record in ranked[:limit]]}


class HybridReferenceSearch:
    """Fuse branch ranks rather than combining incompatible cosine and BM25 scores."""

    def __init__(self, lexical: ReferenceSearch, semantic: SemanticReferenceSearch,
                 *, candidate_limit: int = 100, strict: bool = True):
        if type(candidate_limit) is not int or not 1 <= candidate_limit <= 100:
            raise ValueError("candidate_limit must be between 1 and 100")
        if type(strict) is not bool:
            raise ValueError("strict must be a boolean")
        self.strict = strict
        self.lexical = lexical
        self.semantic = semantic
        self.candidate_limit = candidate_limit

    def search(self, query, *, source_id=None, limit=20):
        _validate(query, source_id, limit)
        if limit > self.candidate_limit:
            raise ValueError("result limit exceeds the hybrid candidate budget")
        match_expression(query)
        corpus = self.semantic.sources(source_id)
        if self.strict:
            search_snapshot = getattr(self.lexical, "search_with_manifest", None)
            if not callable(search_snapshot):
                raise CorpusMismatchError("lexical adapter does not support corpus verification")
            lexical = search_snapshot(query, source_id=source_id, limit=self.candidate_limit)
            if lexical.get("corpus_manifest") != self.semantic.manifest(source_id):
                raise CorpusMismatchError("lexical and semantic corpora differ; rebuild the semantic index")
        else:
            lexical = self.lexical.search(query, source_id=source_id, limit=self.candidate_limit)
        semantic = self.semantic.search(query, source_id=source_id, limit=self.candidate_limit)
        ranks = [{}, {}]
        mismatches = 0
        for branch, (result, table) in enumerate(zip((lexical, semantic), ranks)):
            for hit in result["hits"][:self.candidate_limit]:
                item = hit["record"]
                identifier = item["identifier"]
                canonical = corpus.get(identifier)
                if canonical is None:
                    continue
                if item != canonical.model_dump(mode="json"):
                    if branch == 0:
                        mismatches += 1
                    continue
                table.setdefault(identifier, len(table) + 1)
        hits = []
        for identifier in ranks[0].keys() | ranks[1].keys():
            word_rank, vector_rank = (table.get(identifier) for table in ranks)
            score = sum(1 / (60 + rank) for rank in (word_rank, vector_rank) if rank is not None)
            hits.append({"record": corpus[identifier].model_dump(mode="json"), "score": score,
                         "lexical_rank": word_rank, "semantic_rank": vector_rank})
        hits.sort(key=lambda hit: (-hit["score"], hit["record"]["identifier"]))
        return {"schema_version": "knowledge-hybrid-search/v1", "query": query,
                "model_id": semantic["model_id"], "ranking": "rrf_k60_higher_is_better",
                "candidate_limit": self.candidate_limit,
                "lexical_snapshot_mismatches": mismatches,
                "corpus_consistency": "verified" if self.strict else "candidate_only",
                "truncated": bool(lexical["truncated"] or semantic["truncated"] or len(hits) > limit),
                "hits": hits[:limit]}
