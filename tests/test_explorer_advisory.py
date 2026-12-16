from contextlib import closing, redirect_stdout
from http.client import HTTPConnection
import json
import io
import sqlite3
from pathlib import Path
import tempfile
import threading
import unittest

from security_knowledge_core.contracts import KnowledgeRecord, KnowledgeSource
from security_knowledge_core.explorer import Explorer
from security_knowledge_core.graph import SQLiteGraphReader, SQLiteGraphStore
from security_knowledge_core.observations import SQLiteObservationReader, SQLiteObservationStore, main as observe
from security_knowledge_core.transport import build_read_service, make_http_server

ID = "CVE-2025-12345"


class AdvisoryExplorerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.path = root / "public.db"
        self.obs = root / "observations.db"
        graph = SQLiteGraphStore(self.path)
        graph.replace_source("cwe", [KnowledgeRecord(identifier="CWE-79", scope="public_reference",
            kind="weakness", title="Test reference", source=KnowledgeSource(name="fixture"))])
        store = SQLiteObservationStore(self.obs)
        profile = {"schema_version":"knowledge-vulnerability-profile/v1","identifier":ID,
                   **{key:{"status":"not_requested"} for key in ("cve","kev","nvd","epss","osv")}}
        profile["kev"] = {"schema_version":"knowledge-kev/v1","identifier":ID,"status":"listed",
            "source":{"sha256":"a"*64},"record":{"cveID":ID,"cwes":["CWE-79"]}}
        profile["epss"] = {"schema_version":"knowledge-epss/v1","identifier":ID,"status":"found",
            "source":{"sha256":"b"*64},"record":{"cve":ID,"date":"2025-01-01","epss":"0.2","percentile":"0.7"}}
        profile["osv"] = {"schema_version":"knowledge-osv-aliases/v1","identifier":ID,"status":"found",
            "source":{"sha256":"c"*64},"advisories":[{"id":"TEST-ADVISORY-1","aliases":[ID],"summary":"Fixture only"},
                                                  {"id":ID,"aliases":[ID]}]}
        profile["nvd"]={"schema_version":"knowledge-nvd/v1","identifier":ID,"status":"found",
            "source":{"sha256":"d"*64},"record":{"id":ID,"metrics":{"cvssMetricV31":[
                {"source":"fixture","cvssData":{"baseScore":4.2,"vectorString":"CVSS:3.1/fixture"}},
                {"source":"fixture","cvssData":{"baseScore":99,"vectorString":"invalid"}}]}}}
        store.ingest_profile(profile)
        self.profile=profile
        self.reader = SQLiteObservationReader(self.obs)
        self.explorer = Explorer(SQLiteGraphReader(self.path), self.reader)

    def test_native_context_keeps_attribution_and_read_only(self):
        before = self.obs.read_bytes()
        r = self.explorer.advisory_context(ID)
        nodes = {n["id"]:n for n in r["nodes"]}
        self.assertEqual(set(nodes),{ID,"CWE-79","OSV:TEST-ADVISORY-1"})
        self.assertEqual(r["consistency"],"independent_reads")
        self.assertEqual(nodes[ID]["native_details"]["EPSS score"],"0.2")
        self.assertEqual(nodes[ID]["native_details"]["CVE status"],"no_observation")
        self.assertEqual(nodes[ID]["native_details"]["NVD native CVSS"][0]["base_score"],4.2)
        self.assertEqual(len(nodes[ID]["native_details"]["NVD native CVSS"]),1)
        self.assertEqual({e["relation"] for e in r["edges"]},{"reported_weakness","documented_alias"})
        osv = next(e for e in r["edges"] if e["source_id"]=="osv")
        self.assertEqual(osv["observation_sha256"],nodes[ID]["inputs"]["osv"]["sha256"])
        self.assertEqual(nodes["OSV:TEST-ADVISORY-1"]["native_id"],"TEST-ADVISORY-1")
        self.assertTrue(self.explorer.advisory_context(ID,limit=1)["truncated"])
        self.assertEqual(len(self.explorer.advisory_context(ID,limit=1)["nodes"]),1)
        self.assertEqual(self.obs.read_bytes(),before)
        self.assertFalse(hasattr(self.reader,"ingest_profile"))
        missing = self.obs.with_name("missing.db")
        with self.assertRaises(sqlite3.OperationalError):
            SQLiteObservationReader(missing)
        self.assertFalse(missing.exists())
        with self.assertRaises(ValueError):
            SQLiteObservationReader(self.path)
        with self.assertRaises(ValueError):
            self.explorer.advisory_context(ID, depth=6)

    def test_explicit_profile_import_cli(self):
        profile=self.obs.with_name("profile.json")
        profile.write_text(json.dumps(self.profile))
        target=self.obs.with_name("imported.db")
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(observe(["--db",str(target),"--profile",str(profile)]),0)
        self.assertEqual(json.loads(output.getvalue())["identifier"],ID)
        self.assertEqual(SQLiteObservationReader(target).history(ID,"kev")["observations"][0]["result"]["status"],"listed")

    def test_opt_in_route(self):
        for observations in (None,self.reader):
            with make_http_server(build_read_service(self.path),port=0,
                     explorer=Explorer(SQLiteGraphReader(self.path),observations)) as server:
                thread=threading.Thread(target=server.serve_forever,daemon=True)
                thread.start()
                try:
                    with closing(HTTPConnection("127.0.0.1",server.server_port,timeout=5)) as client:
                        def request(path,code,method="GET"):
                            client.request(method,path)
                            r=client.getresponse()
                            self.assertEqual(r.status,code)
                            return json.loads(r.read())
                        self.assertEqual(request("/v1/explorer/capabilities",200)["advisory_context"], observations is not None)
                        result=request("/v1/explorer/advisory?identifier="+ID+"&depth=1",200 if observations else 503)
                        if observations:
                            self.assertEqual(result,self.explorer.advisory_context(ID,depth=1))
                            request("/v1/explorer/advisory?identifier="+ID+"&depth=6",400)
                            request("/v1/explorer/advisory?identifier=private",400)
                        request("/v1/explorer/advisory?identifier="+ID,405,"POST")
                finally:
                    server.shutdown()
                    thread.join(5)
