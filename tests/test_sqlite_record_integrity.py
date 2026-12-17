from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from security_knowledge_core.contracts import KnowledgeRecord, KnowledgeRelation, KnowledgeSource, ReferenceQuery
from security_knowledge_core.corpus import CorpusMismatchError
from security_knowledge_core.graph import SQLiteGraphReader, SQLiteGraphStore
from security_knowledge_core.search import SQLiteReferenceSearch
from security_knowledge_core.transport import SearchUnavailable, build_read_service


class SQLiteRecordIntegrityTests(unittest.TestCase):
    def test_inconsistent_record_is_not_returned_by_any_read_path(self):
        ref = KnowledgeRecord(identifier="CWE-79", scope="public_reference", kind="fixture",
                              title="snapshot reference", source=KnowledgeSource(name="Fixture"),
                              relationships=(KnowledgeRelation(source_id="CWE-79", target_id="CWE-1",
                                                                relation="fixture_edge"),))
        query = ReferenceQuery(identifier=ref.identifier)
        for change in ({"identifier": "CWE-1"}, {"scope": "mobile_domain"}, {"source_id": "capec"}):
            with self.subTest(change=change), TemporaryDirectory() as temp:
                path = Path(temp) / "graph.db"
                SQLiteGraphStore(path).replace_source("cwe", [ref])
                reader, lexical = SQLiteGraphReader(path), SQLiteReferenceSearch(path)
                service = build_read_service(path)
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute("UPDATE records SET payload=?, source_id=?", (
                        ref.model_copy(update={key: value for key, value in change.items()
                                               if key != "source_id"}).model_dump_json(),
                        change.get("source_id", "cwe"),
                    ))
                reads = (
                    lambda: reader.lookup(query),
                    reader.read_public_corpus,
                    lambda: reader.neighbors(query),
                    lambda: lexical.search("snapshot"),
                    lambda: lexical.search_with_manifest("snapshot"),
                )
                for index, read in enumerate(reads):
                    with self.subTest(path=index), self.assertRaises(CorpusMismatchError):
                        read()
                for read in (lambda: service.lookup("CWE-79"), lambda: service.search("snapshot")):
                    with self.assertRaises(SearchUnavailable):
                        read()
