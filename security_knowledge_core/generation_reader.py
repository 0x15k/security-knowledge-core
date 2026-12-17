"""Read-only adoption of verified knowledge sync generations by live servers."""
from datetime import datetime, timezone
import json
from pathlib import Path
from threading import RLock

from .graph import SQLiteGraphReader
from .sync import GenerationInvalid, verify_generation
from .transport import SearchUnavailable, build_read_service


class GenerationReader:
    """Swap a service and Explorer together after a verified current-link change."""

    def __init__(self, root, *, embedding_provider=None, embedding_cache=None, observations=None):
        self.root = Path(root).expanduser().absolute()
        self._lock = RLock()
        self._service = None
        self._explorer = None
        self._generation = None
        self._error = None
        self._embedding_provider = embedding_provider
        self._embedding_cache = embedding_cache
        self._observations = observations
        self.snapshot()  # Require a verified generation at startup.

    def snapshot(self):
        with self._lock:
            try:
                target = (self.root / "current").resolve(strict=True)
                if target.parent != (self.root / "generations").resolve() or not target.is_dir():
                    raise GenerationInvalid("current link points outside generations")
                if target != self._generation:
                    verify_generation(target)
                    database = target / "knowledge.db"
                    service = build_read_service(database, embedding_provider=self._embedding_provider,
                                                 embedding_cache=self._embedding_cache)
                    from .explorer import Explorer
                    explorer = Explorer(SQLiteGraphReader(database), self._observations)
                    self._service, self._explorer, self._generation = service, explorer, target
                self._error = None
            except (OSError, ValueError, GenerationInvalid, SearchUnavailable) as exc:
                self._error = type(exc).__name__
                if self._service is None or self._generation is None or not self._generation.is_dir():
                    raise SearchUnavailable("no verified knowledge generation available") from exc
            return self._service, self._explorer

    @property
    def search_modes(self):
        return self.snapshot()[0].search_modes

    def lookup(self, identifier):
        return self.snapshot()[0].lookup(identifier)

    def search(self, query, **kwargs):
        return self.snapshot()[0].search(query, **kwargs)

    def health(self):
        with self._lock:
            self.snapshot()
            report = None
            try:
                report = json.loads((self.root / "state" / "last-run.json").read_text())
            except (OSError, ValueError):
                pass
            age_seconds = None
            if report and isinstance(report.get("finished_at"), str):
                try:
                    finished = datetime.fromisoformat(report["finished_at"].replace("Z", "+00:00"))
                    age_seconds = max(0, int((datetime.now(timezone.utc) - finished).total_seconds()))
                except ValueError:
                    pass
            return {"schema_version": "knowledge-generation-status/v1",
                    "generation": self._generation.name, "adoption_error": self._error,
                    "last_run_status": report.get("status") if report else None,
                    "last_run_age_seconds": age_seconds,
                    "sources": [{"source_id": item["source_id"], "status": item["status"]}
                                for item in report.get("sources", [])] if report else []}
