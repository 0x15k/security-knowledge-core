"""Synthetic bounded catalog graph scaling; not public-data acceptance."""
import argparse
import json
from pathlib import Path
import statistics
from tempfile import TemporaryDirectory
from time import perf_counter

from security_knowledge_core.contracts import KnowledgeRecord, KnowledgeRelation, KnowledgeSource
from security_knowledge_core.explorer import Explorer
from security_knowledge_core.graph import SQLiteGraphReader, SQLiteGraphStore


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=int, default=9000)
    parser.add_argument("--repeats", type=int, default=10)
    args = parser.parse_args()
    if not 2 <= args.records <= 10000 or not 1 <= args.repeats <= 50:
        parser.error("fixture size or repeats outside bound")
    source = KnowledgeSource(name="Synthetic test only", revision="fixture")
    def records():
        for number in range(1,args.records+1):
            key=f"CWE-{number}"
            other=f"CWE-{number+1}" if number<args.records else "CWE-1"
            yield KnowledgeRecord(identifier=key,scope="public_reference",kind="fixture",
                title="Synthetic reference",source=source,relationships=(
                    KnowledgeRelation(source_id=key,target_id=other,relation="fixture_edge"),))
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"fixture.db"
        t=perf_counter()
        SQLiteGraphStore(path).replace_source("cwe",records())
        ingest_ms=(perf_counter()-t)*1000
        explorer=Explorer(SQLiteGraphReader(path))
        cases={}
        for name,params in (("overview",{"limit":120}),("center_depth6",{"center":"CWE-1","depth":6,"limit":120})):
            spans=[]
            for _ in range(args.repeats):
                started=perf_counter()
                result=explorer.graph(**params)
                spans.append((perf_counter()-started)*1000)
            cases[name]={"nodes":len(result["nodes"]),"edges":len(result["edges"]),
                         "median_ms":round(statistics.median(spans),2),
                         "response_bytes":len(json.dumps(result,ensure_ascii=True,separators=(",",":")).encode())}
        print(json.dumps({"synthetic_records":args.records,"repeats":args.repeats,"ingest_ms":round(ingest_ms,2),
                          "cases":cases,"note":"Synthetic reference IDs/relations; no real advisory semantics."},indent=2))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
