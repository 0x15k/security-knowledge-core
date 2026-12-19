# Engineering handoff

## 2026-12-19 — MAS front-matter facts and CWE Common-Name terms (consumers stop vendoring)

- `owasp_mas.json` nodes now carry the public front-matter facts MASVS-Tool used to read from its own vendored graph: MASTG test `profiles`/`types`/`generation`, MASWE and MASTG-BEST `alias`, MASWE `profiles`, demo `test`/`code`/`demo_kind`, and the upstream `path`. Values were copied unchanged for the same 666 nodes from masvs-tool's `mas_graph.json` (`meta.source_graph`), which was built from the same pinned OWASP refs recorded in `meta.sources`; no node, edge or reference changed. Schema stays `owasp-mas-public/v1` (additive).
- `owasp.load_projection()` returns the validated public graph (upstream node shape) so engines compose their product overlay on top instead of shipping a copy. Malformed optional fields or any non-public node fail closed.
- `KnowledgeRecord` gains optional `alias`, `common_name`, `profiles`, `test_types`, `generation`; `knowledge-reference/v1` stays compatible.
- CWE snapshot is `cwe-name-snapshot/v2`: the same 5.0 archive digest plus the 42 MITRE `Common-Name` alternate terms (`common_names`). `sync_cwe` now emits v2; v1 snapshots still load.
- Not done here: `dev`'s official-archive builder (`owasp_official.py`, schema v2) does not yet emit these fields; it must before `dev` replaces `main`'s snapshot, or consumers lose profiles/types/aliases.
- 193 unittest tests pass (Linux, Python 3.13).

## 2026-12-16 — SQLite FTS5 and installed-wheel acceptance

- Runtime baseline: `3936fee54bf06ef14e95ed33d0770aef84cbee00`. Acceptance tests: `1cf7ee56b664f169d7d21607a5e0e6ffe28b5a0e`.
- Linux cloud, Python 3.12.16, SQLite 3.55.0 with FTS5, Pydantic 2.14.4. Reconstructed the source from the 52 changed paths and verified each Git blob hash; this was not an authenticated Git clone.
- 93 tests passed both against source and against the installed wheel from outside the checkout. The clean venv resolved dependencies from local wheels, and `pip check` reported no broken requirements.
- The bundled catalog ingestion loaded 984 CWE and 666 OWASP MAS records. Installed lookup and FTS5 returned the expected reference and provenance for CWE-79 and MASWE-0119. These counts describe this snapshot, not permanent acceptance thresholds.
- No runtime changes or regressions found in this verification. No claim of live upstream availability, cross-platform parity, consumer acceptance, or production performance.

## Reproduce

From a verified checkout, build a wheel and (in a fresh venv) install it with its declared dependencies. Copy the tests outside the checkout. From that external directory, run `python -m pip check`, `python -m unittest discover -s tests -q`, and `python -m security_knowledge_core.ingest --db public.db`. Make sure the active interpreter is the venv interpreter and the checkout is absent from PYTHONPATH.

## Next increment

Start with a local-first embedding provider interface for defensive public-reference lookup. Keep the FTS5 API unchanged and give vector results their own ranking metadata. Require a stable provider/model fingerprint, fixed dimension and finite vectors. No model/network calls by default. Then add hybrid retrieval with rank-based fusion, followed by optional read-only REST/MCP adapters, measured benchmarks with public data, and installed-package regression in consumers. Review current dev before starting: do not duplicate another agent's changes.

## 2026-12-16 — Semantic and hybrid search SDK

`EmbeddingProvider` is a caller-supplied local encoder contract (`model_id`, `dimensions`, `embed(texts)`); model identity includes revision and preprocessing. The package ships no model and performs no download. Documents use public CWE and OWASP reference identifiers, titles and categories. Semantic indexing is in memory, uses normalized cosine similarity, and bounds dimensions, corpus size and batch size. Rebuild after snapshot or encoder changes. Hybrid search takes the existing SQLite lexical adapter and uses reciprocal rank fusion; stale or out-of-corpus lexical hits do not get a fused score. Neither ranking is a severity or confidence estimate.

```python
from security_knowledge_core.search import SQLiteReferenceSearch
from security_knowledge_core.semantic import HybridReferenceSearch, SemanticReferenceSearch

# provider is a caller-supplied EmbeddingProvider instance using an approved local model.
semantic = SemanticReferenceSearch.from_bundled(provider)
hybrid = HybridReferenceSearch(SQLiteReferenceSearch(db_path), semantic)
results = hybrid.search("authorization policy", source_id="cwe", limit=10)
```

98 tests passed from source and from the installed wheel, including the bundled-corpus smoke test with a deterministic fixture encoder. This verifies retrieval plumbing, not model quality. Next: measure a real local encoder on labeled public queries, expose read-only REST/MCP adapters, and run consumer parity. Persistent vectors, remote providers and production-scale performance are not verified.

### Hybrid snapshot consistency
Hybrid search compares the complete serialized reference, not only its source identity. It drops stale lexical matches even if source and ID are unchanged, compacts eligible branch ranks and reports lexical_snapshot_mismatches within the bounded candidate window. It does not promise an atomic snapshot across two physically separate indices. The same-provenance/different-title regression is covered.

### Persistent embedding reuse
Opt in with `SemanticReferenceSearch.from_bundled(provider, cache=SQLiteEmbeddingCache(path))`. Use a dedicated local SQLite file. Keys include the document projection revision, model identity, dimensions and exact encoder input. Unchanged texts reuse vectors after restart; a changed encoder input or model causes a cache miss and re-encoding. Non-embedded metadata changes still rebuild the in-memory reference payload, without wasting an identical vector. Removed records are immediately absent from a rebuilt index; obsolete cache rows are not searchable and age out at the configured insertion-order limit. Query text, query vectors, and document text are never written. Cache entries include a byte checksum and are re-encoded if corrupted. Transactions bound writes; separate builders may redundantly encode the same cold row. No distributed or multi-host guarantee.

### Shared offline catalog selection
Semantic and lexical ingestion now use the same configured catalog projections. `from_config` accepts bundled CWE/OWASP and explicit local CAPEC/ATT&CK taxonomy snapshots; embedding input remains limited to identifiers, names and categories, not operational procedures. No catalog downloads or network requests are added. Native CVE/KEV/NVD/EPSS/OSV retain dedicated contracts; a native-advisory projection is still pending. Real CAPEC/ATT&CK catalog acceptance is distinct from the fixture test.

### Local read-only REST and MCP
Run `python -m security_knowledge_core.transport rest --db public.db` for loopback GET routes `/v1/references/CWE-79` and `/v1/search?q=input+validation`. Install the optional `[mcp]` extra and run `python -m security_knowledge_core.transport mcp --db public.db` for the official SDK stdio adapter. Both use ReferenceReadService. Direct SDK callers can inject semantic/hybrid searchers; the local launcher configures lexical search only and never chooses an encoder implicitly. Unconfigured modes return an explicit unavailable result. HTTP does not log queries, rejects foreign Host/Origin, and is not a production or public deployment. MCP exposes lookup/search only.

### Local-only validation handoff
Claude Code should run only the validations not covered by Linux cloud: macOS ARM64 Python/SQLite FTS5, installed-wheel smoke with approved Apple-native model/runtime if selected, and installed consumer parity for the exact local MASVS-Tool/ShellHunter revisions in environments that cannot be reproduced in cloud. Keep repo changes and scope separate; report platform, exact SHAs, model revision, commands and results. No need to repeat the cloud synthetic suite or use devices for the reference-only SDK.

### Reproducible first real-model benchmark

Use the benchmark extra and an explicitly provisioned, trusted local copy of [Qdrant's BGE-small ONNX](https://huggingface.co/Qdrant/bge-small-en-v1.5-onnx-Q/tree/aa8f8b060edb00e03bfdd08813a2949946c8ba55), revision `aa8f8b060edb00e03bfdd08813a2949946c8ba55`. Run `HF_HUB_OFFLINE=1 python -m security_knowledge_core.benchmark --model-dir MODEL_DIR --k 10 --repeats 3`. The benchmark launches no services and uses only public bundled data and local ONNX inference.

The [recorded run](benchmarks/2026-12-16-bge-small.json) includes snapshot/model hashes, platform, judgments, per-query ranks and timing. Linux CPU, 1,650 references; 10 editorial queries and 30 timed lookups per mode. Lexical / semantic / hybrid MRR@10: 0.300 / 0.383 / 0.483; median query times: 0.39 / 27.37 / 29.57 ms. Cold semantic build: 12.55 s; warm SQLite cache rebuild: 0.126 s. This is a small baseline, not evidence that hybrid always wins or proof of production scale. 108 tests passed against source and installed wheel with the MCP extra. macOS, concurrency/load and full consumer parity remain separate validation.

### Targeted cloud consumer parity

The published core wheel was installed outside its checkout. Exact consumer source blobs were independently hashed and tested in a minimal reconstruction, not as full products:
- MASVS-Tool `96d2007cf58283a29828757f3b464fc4b84ccdc5`: `backend/tests/test_cwe_core_migration.py` — 4 passed with the SDK (full bundled CWE names and source attribution, six wire records); 3 passed and one SDK-parity test skipped without it.
- ShellHunter `a361af7561dd0429f72d0b1f587026e9301f1308`: `tests/test_knowledge.py` — 5 passed with the SDK (public CWE parity); 4 passed and one SDK-parity test skipped without it.

No product repo was changed. Keep both providers opt-in. These tests do not verify live OSV, packaging of either complete product, or a device. The Linux result does not need local repetition. For Claude Code on the Mac: verify ARM64 Python/SQLite FTS5 and the installed local model; verify full-product opt-in only if its checked-out revisions, dependencies or local packaging differ from cloud. Do not run device workflows for this core validation. Record exact SHAs, model revision, commands and outcomes in the handoff.

### Read-only transport corpus consistency

Fixed a deployment composition gap: the REST/MCP launcher previously searched the configured graph DB while resolving identifiers against bundled snapshots. With --db, both now use that same database, through SQLiteGraphReader and SQLiteReferenceSearch. No database is created or migrated by the read-only launcher; no implicit bundled fallback. Without --db, bundled lookup remains available and lexical search is unconfigured. Independent requests can still observe different committed generations during refresh; this is not cross-request snapshot isolation.

Validation: 87 tests passed in 0.316 s in the reconstructed partial checkout (Python 3.13.5, SQLite 3.46.1, Pydantic 2.13.5), including four new tests for shared corpus, configured CAPEC lookup, replacement, missing DB, HTTP 503 and default composition. Current graph/search/transport source blobs were checked before modification; full installed-wheel, semantic/cache, optional MCP and benchmark regression were not rerun in this environment. Dot's earlier 108-test report remains separate evidence. Next: strict hybrid generation consistency, load/concurrency tests, broader native-advisory projections and full-product consumer acceptance.

### Strict hybrid corpus consistency

HybridReferenceSearch now defaults to strict=True. It requires the lexical adapter to provide search_with_manifest and compares the entire selected public record set against the immutable semantic corpus, including records outside the candidate window. SHA-256 manifests include all serialized record fields, are order-independent, and bound verification to 10,000 records and 64 MiB of canonical payload. FTS results and the lexical manifest are captured in one SQLite read transaction. Mismatches fail before query embedding, and the read service maps them to source unavailability. A concurrent committed refresh may leave an in-flight query on the previous coherent snapshot; subsequent strict queries reject stale semantic corpora until rebuilt. Explicit strict=False retains candidate-only fusion with a labeled weaker guarantee for legacy adapters. Normal lexical search keeps its existing wire response. The comparison assumes the graph's transactionally maintained FTS index has not been externally corrupted; it does not authenticate data sources or validate model quality.

Validation: 94 tests passed (0.386 s) in the partial reconstructed checkout, including seven new tests covering order independence, content changes outside the candidate window, additions/removals, filtering, a concurrent WAL writer, legacy mode and unavailable transport behavior. Exact base semantic/cache/graph/search/transport/contracts/registry blobs were verified; the new runtime and seven-test blobs are matched before publication. The two historical candidate-filter regression tests now explicitly request strict=False; those updated tests, the current full source/wheel suite, real-model benchmark and installed consumer parity were not rerun in this checkout. Strict per-query full-corpus hashing is an O(n) baseline; transactional manifest metadata and precomputed semantic manifests are the next performance increment. No new dependencies.

### Transactional manifest optimization (graph schema v3)

The SQLite writer now migrates v1/v2 graphs under a write transaction, rebuilds FTS5 and stores bounded full-corpus and per-source SHA-256 manifests. Source replacement updates the affected source and global manifests in the same transaction as graph records, edges and FTS. Record insert/delete/update triggers invalidate affected metadata; missing v3 manifests fail closed rather than silently rehash or serve stale content. Existing v2 read-only databases retain the bounded full-scan path until migrated by the writer. Semantic corpus manifests are precomputed at construction; strict hybrid checks compare stored manifests in the same read transaction as lexical hits. Large corpora outside the existing strict verification budget remain ingestible and lexically searchable but strict hybrid is unavailable. The manifest remains the existing v1 digest format. The whole-corpus manifest is still recomputed on writes; this is not distributed integrity or database tamper detection.

Validation: 100 tests passed in 0.963s in the reconstructed partial checkout (Python 3.13.5, SQLite 3.46.1, Pydantic 2.13.5). Six new tests plus the updated WAL concurrency test cover migration/rollback, manifest invalidation, no per-query rehash, over-budget behavior and missing metadata. A local synthetic performance comparison (1,650 fixture records, two-dimensional fixture encoder, 30 timed calls per mode, median) measured v2 versus v3 manifest+FTS at 22.617 versus 0.651 ms and hybrid at 40.011 versus 2.508 ms. This is not a real-model or production benchmark; the full installed wheel and bundled catalog suite, large-scale write costs and consumer regression remain pending. Next: bounded response budgets, native advisory projection and graph query transport, broader concurrent workload and real-model benchmarks.

### Shared REST/MCP response budget

The common read-service facade checks each lookup and search result against a 1 MiB compact ASCII JSON budget. SDK hosts can lower the limit with `max_response_bytes`. REST returns HTTP 503 with `response_budget_exceeded`; MCP returns a tool error. Results are rejected whole, so provenance and ranking are never silently truncated. This bounds the result, not the provider's working memory or the MCP protocol envelope. The regular SDK storage/search interfaces have not changed.

Linux x86_64, Python 3.12.16: 128 tests passed from source and from the installed wheel outside the checkout with MCP v1. `pip check` passed. Tests cover a UTF-8 multibyte input whose escaped JSON differs in size, the exact result limit, oversized lookups, and clean errors on HTTP and MCP. This is not macOS or production-load verification.

### One SQLite catalog for the three search modes

A custom REST or MCP host can call `build_read_service(db, embedding_provider=provider, embedding_cache=cache)` and pass the result to the existing server factory. The provider and cache are explicit; the command-line launcher remains lexical-only. The read service loads a bounded public-record snapshot in one SQLite read transaction and closes it before embedding. No graph writes, downloads, or default model are added. Strict hybrid search rejects a stale semantic snapshot after a committed graph change. Rebuild the service to update it; the cache reuses unchanged vectors. Semantic-only mode represents the service's startup snapshot. Native CVE/OSV contracts are not flattened into the catalog.

Linux x86_64/Python 3.12.16: 131 tests from source and the installed wheel with MCP v1; `pip check` clean. Fixture tests verify CAPEC records across all three modes, reuse without document re-encoding, refusal before embedding when the corpus exceeds its budget, and strict freshness after a graph refresh. This is not workload or model-quality verification. Claude Code's remaining local scope is macOS ARM64 SQLite FTS5 plus the installed wheel and, if selected, an approved Apple-native model runtime. Devices are not required for this SDK.

### Mixed read/write SQLite benchmark

After installing the wheel, run `python benchmarks/sqlite_concurrency.py` and `python benchmarks/sqlite_concurrency.py --readers 8 --reads 500 --writes 24`. The benchmark uses a disposable WAL database with 984 bundled CWE and 666 OWASP records and alternates between two CWE generations. Each read checks that the FTS hit's title belongs to the returned content manifest.

On Linux with SQLite 3.55.0, all 5,000 queries and 36 replacements passed. See the [recorded runs](benchmarks/2026-12-16-sqlite-concurrency.json): at 4 readers the FTS + manifest p95 was 2.57 ms (CWE replacement p95 477.70 ms); at 8 readers, 8.12 ms (replacement p95 1,314.96 ms). These are two local runs, not statistical production guarantees. The workload includes no model, HTTP/MCP, or vector writes, and uses WAL explicitly for the disposable test database only.

### Offline advisory metadata search (CVE and OSV)

Use `AdvisorySemanticSearch.from_snapshots(provider, cve=CveDirectoryProvider(root, revision=revision), cve_ids=ids, osv_files=paths, cache=cache)`. Both selections are explicit, and the caller supplies the encoder and optional existing SQLite cache. Searches return `knowledge-advisory-semantic-search/v1`, optionally filtered by `source_id="cve"` or `source_id="osv"`, with provenance and a record hash. CVE and OSV identities are separate. Embeddings include IDs, a category and bounded package identifiers only, not advisory prose, code, exploit references, ranges or client data. Native CVE lookup and native OSV package/version lookup are unchanged. Invalid, rejected or withdrawn input fails instead of silently producing a partial set. A similarity hit does not establish version applicability or local impact. No network, REST or MCP integration is added by this increment.

Linux x86_64/Python 3.12.16: 134 tests from source and from the installed wheel with MCP v1 plus `pip check`. New fixture tests cover provenance, source separation, exclusion of raw text, invalid inputs, cached reuse and re-encoding only the changed record. Full public snapshots, ranking with a real model for advisories, and consumer adoption remain unverified.

### CVE/OSV benchmark with BGE-small

Using the optional benchmark dependencies and the pinned [Qdrant model](https://huggingface.co/Qdrant/bge-small-en-v1.5-onnx-Q/tree/aa8f8b060edb00e03bfdd08813a2949946c8ba55), run `HF_HUB_OFFLINE=1 python benchmarks/advisory_bge.py --manifest benchmarks/advisory-bge-manifest.json --cve-root CVE_CVES --osv-dir OSV_JSON --model-dir LOCAL_MODEL`. The [manifest](benchmarks/advisory-bge-manifest.json) pins hashes for all records and model files, and lists the judgments. Source records come from [CVE List V5](https://github.com/CVEProject/cvelistV5) at the stated commit and [OSV's vulnerability-by-ID API](https://google.github.io/osv.dev/get-v1-vulns/). Store OSV samples as ID.json; the benchmark will reject changed bytes rather than silently refresh them.

On the eight-record sample with eight editorial queries, preserving multiword product labels recovered the Tomcat result. MRR@3 and recall@3 rose from 0.750 to 0.875 for both BGE and simple token overlap. The zlib record still misses because the selected source has no usable product name. No benefit over token overlap was established. The benchmark did not use descriptions, exploit narratives or customer data. This is local CPU acceptance, not general search-quality or production evidence. 135 tests passed from source and installed wheel on Linux; `pip check` passed.

### End-to-end local transport baseline

With the installed wheel and optional model/MCP dependencies, run `HF_HUB_OFFLINE=1 python benchmarks/transport_bge.py --model-dir LOCAL_MODEL`. The script builds a temporary graph over 1,650 bundled CWE/OWASP records. It compares every REST and MCP result to the direct SDK result; MCP uses a separate stdio subprocess. Only public local data are accessed. The model is the pinned BGE-small revision described above.

[Measured run](benchmarks/2026-12-16-transport-bge.json): all 48 hybrid REST requests matched across four concurrent clients (median 173.93 ms, p95 231.06 ms, 22.16 requests/s); all 12 MCP calls matched across lexical, semantic and hybrid. This is warm, loopback-only, with the current single-request HTTP server. It does not verify production throughput, live providers or latency on macOS.

### Latest consumer acceptance (Linux)

Revisions: Core `8d76a30e4283bb300dac809640d9d2cd46655d09` (same runtime as the benchmark commit it follows), MASVS-Tool `96d2007cf58283a29828757f3b464fc4b84ccdc5`, ShellHunter `c1cebd73523adc3d698adbbc33802b14dbadbf63`. The Core wheel was built and installed in Linux x86_64/Python 3.12.16; consumer source blobs were fetched at their exact SHAs and their Git hashes verified. No consumer repository was modified.

- **ShellHunter:** built and installed its wheel; five knowledge tests passed. The installed `shellhunter knowledge` entry point returned deduplicated public CWE identifiers with SHA-256 provenance and excluded the private marker in the test input.
- **MASVS-Tool:** thirteen CWE/OSV migration tests passed. The actual knowledge CLI adapter with `MASVS_CWE_PROVIDER=core` returned a public CWE record with provenance. The actual SCA provider adapter with `MASVS_OSV_PROVIDER=core` sent only the public sample coordinates `urllib3 / 1.24.1 / PyPI` to [OSV](https://api.osv.dev/v1/query) and returned 26 native records in this run. Advisory counts can change. No workspace dependency metadata was sent. This was a bounded reconstruction of the relevant source, not installation or full-app validation of MASVS-Tool.
- `pip check` passed. The acceptance scope is the existing public lookups, not full-app regression, enabling the optional provider by default, or adoption of the new semantic advisory SDK in the products.

### macOS ARM64 exit check (Claude Code)

From an authorized clean checkout, report the exact Core and consumer SHAs. On the Mac, record `uname -m`, `python3 --version` and the SQLite version. Build Core with `python3 -m pip wheel . --no-deps --wheel-dir WHEEL_DIR`, install that wheel into a clean virtual environment and copy the test directory outside the checkout. From there run `python -m pip check`, `python -m unittest discover -s tests -q` and `python -m security_knowledge_core.ingest --db public.db`. If an approved local model is available, run the transport benchmark with the pinned model files and offline mode. Only validate the existing public consumer paths in local installations when their packaging or revisions differ from the Linux run. Do not run device or offensive workflows for this handoff; no pushes are needed for validation. Record commands, pass/skip counts, model hashes if used, and anything not verified.

### Real CAPEC and ATT&CK catalog acceptance

Supply the [official CAPEC archive](https://capec.mitre.org/data/downloads.html), [Enterprise ATT&CK 19.1 STIX snapshot](https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack-19.1.json), and the pinned local BGE-small artifacts. Verify input SHA-256 values against the [recorded run](benchmarks/2026-12-16-catalog-acceptance.json), then run `HF_HUB_OFFLINE=1 python benchmarks/taxonomy_acceptance.py --capec CAPEC_ZIP --attack ATTACK_JSON --attack-revision enterprise-19.1 --model-dir LOCAL_MODEL`.

The Linux installed wheel loaded 3,123 projected records: 615 from the CAPEC archive, 858 from the ATT&CK bundle, 984 from CWE and 666 from OWASP. The counts describe the local projection, not just active entries and not a publisher catalog total. In each source, lexical, semantic and strict hybrid hits agreed with exact lookup, including provenance. The CAPEC/ATT&CK projection retained taxonomy metadata without statement text. BGE-small built in 21.65 s cold and rebuilt in 0.34 s from the cache. These are acceptance checks, not ranking judgments or production throughput.

### Bounded loopback REST workers

REST defaults to one worker. For the lexical launcher, opt in with `--http-workers 4`; in a custom host, call `make_http_server(service, max_workers=4)` only if its injected providers support parallel calls. The factory admits 1–8 workers. When all slots are busy, the server waits rather than creating unlimited threads; the OS manages pending connections. The socket idle timeout still applies, but this is not a provider execution deadline or a production server. Nothing changes for MCP.

Run the existing BGE transport benchmark twice with `--clients 4 --requests 64`, once each with `--workers 1` and `--workers 4`. In the [recorded Linux run](benchmarks/2026-12-16-rest-workers.json), all 128 hybrid REST responses and both 12-call MCP passes matched the direct SDK. p95 was 258.34 versus 257.13 ms, throughput 19.99 versus 21.95 requests/s. This single comparison does not justify changing the default. Source and installed wheel each passed 137 tests with MCP v1; `pip check` passed.

### Shared offline advisory command

Install the Core wheel with the benchmark extra and provision the pinned local model. Example: `security-advisory-search "Python YAML parser" --model-dir LOCAL_MODEL --osv-json OSV_RECORD.json`. A CVE can be selected with `--cve-root CVE_CVES --cve-id CVE_ID`; both can be used together. No data is loaded from consumer reports or sent externally. A failed command returns 2 without printing partial results. The output ranks public metadata and does not establish applicability. This kept the native CVE/OSV APIs and previous commands unchanged.

Linux acceptance: 140 tests passed from source and from the wheel installed outside the checkout; `pip check` passed. The installed command loaded the local BGE model and returned public CVE and OSV entries from a two-record real sample.

### Cloud release acceptance, 16 December 2026

- **Sustained load:** `HF_HUB_OFFLINE=1 python benchmarks/transport_bge.py --model-dir LOCAL_MODEL --workers 4 --clients 8 --requests 1800`. The [recorded run](benchmarks/2026-12-16-rest-sustained.json) verified all 1,800 REST responses against the SDK over 79.23 seconds, 22.72 requests/s and p95 409.80 ms. All 12 separate MCP stdio queries matched. This was loopback Linux, not production or a soak test.
- **Advisory relevance:** the [expanded manifest](benchmarks/advisory-bge-expanded-manifest.json) pins 15 CVE/OSV records and 15 editorial queries, with the original eight input hashes unchanged. The [recorded run](benchmarks/2026-12-16-advisory-bge-expanded.json) retrieved 14/15 targets in the top three with both BGE and token overlap. MRR@3 was 0.867 versus 0.933 for token overlap. This does not justify switching to embeddings by default. zlib remains unreturned because of missing structured product metadata; no free-form narrative is indexed to fill it. The sample is labeled with one target per query; same-package records may be plausible alternatives.
- **Consumer opt-in search:** ShellHunter `e4206b296e685fef43b1dbb6b29f34f1c72e8a75` exposes `shellhunter advisory-search` from its installed wheel. MASVS-Tool `6ec2df9e493cc7e25a74cb15013e1546bc593c3c` exposes `python -m app.assessment.cli_advisory` in the configured backend. The latter avoids the shared packaging file being changed by an existing PR. Both delegated a real, two-record CVE/OSV query to the installed Core wheel with BGE-small and emitted byte-identical CLI JSON with public source hashes. Both exited 2 with no stdout when Core was absent. The existing five ShellHunter knowledge tests still passed. MASVS verification is the bounded reference module, not a whole-app install or full app regression. Native affected-version adjudication, scanner behavior and defaults remain unchanged.
- **Core:** 140 tests passed on Linux from source and from the installed wheel; `pip check` clean. Use the remote HEAD of this handoff for the macOS validation below only after confirming the agreed SHA.

### Claude Code: exact checkout for the Mac

Before running the earlier macOS exit check, inspect the repository and working tree without editing them. Fetch `origin dev`, confirm the verified commit supplied in chat, and only fast-forward a clean local `dev` if the supplied commit is its descendant. Use that exact SHA; do not substitute a newer remote head. If local `dev` has diverged or has uncommitted work, use a separate detached temporary worktree at the supplied SHA rather than moving or overwriting the branch. Do not edit `main`, discard local changes, or push from the validation. Return the exact SHA, architecture, Python and SQLite versions, FTS5 result, test/skip counts, and any failure. The reference SDK does not require devices.

### Final macOS ARM64 Core acceptance, 16 December 2026

Validated the exact `dev` base `381623e5fe989f926ff4433f38474290e8571b46` on an Apple M4 Pro (`arm64`, macOS 27.2.1). The working tree was clean, and `git fetch origin dev` left the same HEAD. Python 3.13.13 uses SQLite 3.54.1; creating and querying an FTS5 virtual table succeeded. Pydantic was 2.14.4. The wheel was built, installed with `[mcp,benchmark]` in a fresh venv, and exercised from outside the checkout with the copied tests. `pip check` was clean; **140 passed, 0 skipped, 0 failed**. Bundled ingestion loaded 984 CWE and 666 OWASP records.

The seven files of Qdrant BGE-small revision `aa8f8b060edb00e03bfdd08813a2949946c8ba55` matched all SHA-256 values in the recorded run. `fastembed` 0.10.0 and ONNX Runtime 1.32.0 produced the same model ID and lexical/semantic/hybrid MRR@10 as Linux: 0.300/0.383/0.483. Cold versus cached rebuild was 5.291 s versus 0.086 s. Real CAPEC 3.9 and Enterprise ATT&CK 19.1 input hashes also matched; all 12 cross-mode lookup/provenance checks passed over 3,123 projected records, with a 9.171 s cold and 0.189 s cached build. All 15 pinned CVE/OSV sample hashes matched; the original eight-query and expanded fifteen-query advisory benchmarks reproduced their recorded relevance scores.

REST returned 48/48 SDK-identical responses in the baseline, 64/64 at one worker, 64/64 at four workers, and 1,800/1,800 in the sustained four-worker run (p95 190.322 ms, 44.17 requests/s). A separate MCP stdio process returned 12/12 SDK-identical responses in each run. A disposable WAL database completed 5,000 consistent FTS/manifest reads across 36 source replacements. The installed suite also covers the transport launcher, strict hybrid freshness, embedding-cache reuse and failure behavior. No runtime defect was reproduced; no functional runtime code changed. Python 3.13 exposed five unclosed SQLite connections in two test files. Those test fixtures now commit and close explicitly, and the 140-test installed-wheel suite passed again with `ResourceWarning` enabled and no such warnings. These measurements describe this Mac and workload, not production throughput or model-quality guarantees. Full results are in [the macOS acceptance record](benchmarks/2026-12-16-macos-arm64-acceptance.json).

Reproduction from a clean checkout, with all run data outside it:

```sh
VALIDATION_DIR=$(mktemp -d /tmp/skc-accept.XXXXXX)
python3 -m pip wheel . --no-deps --wheel-dir "$VALIDATION_DIR/wheels"
python3 -m venv "$VALIDATION_DIR/venv"
"$VALIDATION_DIR/venv/bin/python" -m pip install "$VALIDATION_DIR"/wheels/security_knowledge_core-0.1.0-py3-none-any.whl'[mcp,benchmark]'
cp -R tests "$VALIDATION_DIR/tests"
cp benchmarks/*.py "$VALIDATION_DIR/"
cd "$VALIDATION_DIR"
"$VALIDATION_DIR/venv/bin/python" -m pip check
"$VALIDATION_DIR/venv/bin/python" -m unittest discover -s tests -q
"$VALIDATION_DIR/venv/bin/python" -m security_knowledge_core.ingest --db public.db
HF_HUB_OFFLINE=1 "$VALIDATION_DIR/venv/bin/python" -m security_knowledge_core.benchmark --model-dir "$VALIDATION_DIR/model" --k 10 --repeats 3
HF_HUB_OFFLINE=1 "$VALIDATION_DIR/venv/bin/python" transport_bge.py --model-dir "$VALIDATION_DIR/model" --workers 4 --clients 8 --requests 1800
```

Provision the model in `$VALIDATION_DIR/model` from the pinned revision and compare all seven hashes with `benchmarks/2026-12-16-bge-small.json` before running inference. The taxonomy and advisory scripts additionally require the hash-pinned public inputs described above; the SQLite script uses only bundled data. This completes the scoped Core 0.1.0 macOS release acceptance; future product integrations, public hosting, larger relevance studies and production load remain separate work.

## v0.2.0.dev0 — first optional Knowledge Explorer slice

Added a separate local launcher and packaged offline HTML/CSS/JS assets. The
graph endpoint derives only explicit assertions from a single bounded public
SQLite corpus read, retains asserting-record attribution, omits unresolved
endpoints, and applies the existing response budget. The default REST/MCP
launchers remain unchanged. The UI uses Canvas perspective projection, not
Three.js/WebGL; it offers orbit, pan, zoom, 2D/3D, source filters, lexical
search, reference inspection, neighborhood focus, and JSON export. Existing
semantic/hybrid modes are available only with an explicitly provisioned local
model; no semantic similarity is drawn as a documented graph relation.

Linux source suite: 143 tests, including new bounded view, attribution,
read-only/opt-in HTTP and budget regressions. The bundled catalog ingested
984 CWE and 666 OWASP records; the 80-node overview returned 207 assertions,
MASWE-0006 returned 255, CWE-312 returned 277. JS syntax was checked. Chromium
launch in this cloud environment failed because the browser executable was not
installed (the wrapper points to a missing binary); visual interaction and FPS
have not been verified. Optional real-model UI runs are also pending. No changes
to other repositories or main were made. This is a development preview, not a
v0.2.0 release.

The v0.2.0.dev0 wheel includes all three UI assets. Installed-wheel regression
from an external directory also passed all 143 tests using a virtual environment
with the cloud's preinstalled third-party dependencies (not a fully isolated
dependency resolution). The existing MCP/Pydantic warning remains in this
environment.

## Explorer navigation increment

The read-only graph API now supports optional depth 0–6 (requires center) and
family overview (mutually exclusive with center). Catalog inventory and
balanced samples come from the same snapshot. Existing callers without depth
retain bounded breadth-first behavior. The UI adds cluster view, catalog
family navigation, depth selector, minimap, fit-to-view and paused idle
rendering. Clusters are display-only family summaries; JSON exports the
underlying explicit records and assertions, never synthetic cluster edges.

Cloud checks in Linux: 144 Python tests and 4 Node tests (geometry, cluster
assertion counts and mocked DOM wiring) passed. On the existing 1,650-reference
bundled graph, 10 direct SDK reads per case had median times of 25.00 ms
(80 nodes/172 assertions overview), 22.44 ms (MASWE-0006 depth 1,
16 nodes/47 assertions), 24.12 ms (depth 2, 48 nodes/168 assertions) and 24.06 ms
(CWE family, 80 nodes/no internal assertions). These are process-level
measurements, not HTTP or graphics timings. The browser binary remains
unavailable; mocked DOM tests do not replace real visual interaction or FPS
testing. No native advisory graph integration or GPU engine has been added.

The development wheel was rebuilt and all 144 Python tests also passed outside
the checkout with the environment-provided dependencies. The four Node tests
are source-level checks.

## Explorer GPU renderer increment

Pinned Three.js 0.187.0 and esbuild 0.28.2 with npm integrity lock and local
bundle plus MIT license. The renderer uses true perspective 3D world geometry,
batched instanced glow nodes/particles and vertex-colored line segments, while
selection, labels, minimap and controls remain independent of graphics backend.
Auto avoids identifiable emulated WebGPU adapters, then prefers WebGL 2;
context errors recover to the next supported backend and Canvas remains
available. ES module fetch is permitted only for the exact same loopback
origin and path; reference APIs retain the stricter Origin rejection.
Existing source and installed-package tests cover read-only routes.

Chromium 158.0.8127.0 ran with a provisioned software renderer. Actual browser
acceptance passed WebGL 2, clustering, search, neighborhood depth, 2D/3D and
JSON export, with zero page errors, then switched to Canvas. One short
animation sample of 35 browser frames recorded median 16.7 ms / p95 133.4 ms;
this is not representative hardware FPS. An emulated WebGPU attempt initialized
but lost its context/pipeline; a physical Mac or other GPU host must validate
WebGPU before release. See the benchmark JSON and screenshot.

The rebuilt wheel with the GPU module and license also passed all 144 Python
tests outside the checkout using the environment-provided dependencies. Four
Node source/UI-wiring tests passed.

## Explorer advisory and bounded scale increment

Optional existing observation database is opened read-only (validated database
identity). The explicit public-profile import command remains independent from
the Explorer. CVE context reuses the original independent-read traversal and
preserves reported weakness/source attribution. Only explicit OSV aliases
become additional nodes; KEV, NVD and EPSS observations stay native, with
independent source statuses, dates, scores/vectors and digests. Nothing infers
affected-version applicability. Missing observations remain distinguishable.
The full-catalog summary counts resolved attributed assertions in the same
bounded graph snapshot; the interactive scene remains at most 120 nodes.

Actual pinned CVE-2024-56337 bytes matched the existing advisory benchmark
digest, and the real browser displayed CWE-367 (2 nodes/1 documented
assertion). The 1,650-reference bundled catalog yielded 2,886 resolved
assertions. The actual browser smoke also selected 120 and 80 node limits,
displayed the full cluster summary, navigated depth and exported a 16-node
subgraph, with zero page errors on software WebGL 2. Native OSV and EPSS/NVD
metadata tests use fixtures, not live feeds. Synthetic 9,000-record overview:
120 nodes, 116 assertions, direct SDK median 105.44 ms / 34,702 bytes; depth 6:
13 nodes / 12 assertions, median 117.65 ms. No production-scale inference.

Hardware WebGPU on Apple Silicon is the remaining local release gate. The
cloud software WebGPU attempt was not stable; software WebGL 2 and Canvas
are verified. Do not tag v0.2.0 until the physical host and representative
graphics load have been validated.

Final cloud regression for this increment: 147 Python tests pass from source
and from the installed wheel outside the checkout (environment-provided
dependencies); four Node tests pass. The actual installed-wheel Chromium
browser smoke (software WebGL 2) also passed catalog-wide clusters, 120 nodes,
CVE context, search, depth, 2D/3D and export with zero page errors. A short
34-frame sample had median 16.7 ms / p95 133.3 ms, which is not hardware FPS.

### Physical WebGPU gate

From the repository root with the Core and Playwright installed and Chromium available:

```sh
PYTHONPATH=. python benchmarks/explorer_browser.py --require-webgpu --frame-nodes 120 --frame-ms 30000 --screenshots /tmp/explorer-webgpu
```

Use a physical GPU and do not add `--software`. The command rejects conflicting renderer
options and fails if the active renderer is not WebGPU. The JSON records backend, browser,
page errors, requested and measured frame window, node count and timing. The frame metrics
measure intervals during automatic rotation; the rest of the script separately checks UI
interactions. Review the timings against the intended hardware and workload before release.

Cloud validation of the harness: three source tests passed. Chromium 151 software
WebGL 2 passed the interaction smoke with 120 nodes and 77 frame intervals over
5.10 seconds, and the strict gate failed as expected on that backend. Neither result
validates hardware WebGPU; that release gate remains open.

### SQLite public-reference row integrity

Exact lookup, neighbors, graph snapshots, FTS hits and manifest scans share one
decoder. A stored payload must agree with the row identifier, the public scope
and the source for its namespace. Inconsistent rows are rejected instead of
returning a mismatched reference or provenance. The read service maps the error
to its existing unavailable response. This does not repair databases or verify
authenticity of otherwise consistent content. Existing schema and result formats
are unchanged.

Linux regression: 151 tests passed from source and separately from the installed
wheel outside the checkout, with environment-provided dependencies; pip check
passed. The new fixture covers identity, scope and source mismatches across the
read paths, including the service response. The physical Explorer WebGPU gate
remains separate.

The subsequent [four-source audit](benchmarks/2026-12-16-sqlite-public-records.json)
used the same hash-pinned assemblies and queried all 3,123 imported records.
Every exact lookup matched its SQLite corpus record; each returned FTS result
matched its exact lookup, four scoped manifests matched recomputed hashes, and
neighbor queries exercised 9,242 returned assertions. Token-based FTS ranked
the exact identifier in the top five for 3,115 of 3,123 identifier queries.
The other eight were ATT&CK parents ranked below sub-techniques. Use exact
lookup when identity, not relevance, is the contract. No ranking defaults,
embedding behavior or physical WebGPU acceptance changed.

### Exact reference navigation in Explorer

Submitting a recognized catalog identifier opens that record's existing
neighborhood route and inspector directly. Free text still uses the selected
search mode and CVEs keep their native context route. When a catalog identifier
is absent, the Explorer explicitly reports that it is not in the local catalog.
No changes to API schemas, lexical scoring or providers.

Four Node tests passed. Chromium 151 software WebGL 2 verified free text,
exact navigation, a missing ID and the existing interaction/export sequence,
with zero page errors. A separate run on the hash-pinned 858-record ATT&CK
projection opened a parent that previously ranked outside its lexical top
five; the browser did not call lexical search for that identifier. Physical
WebGPU acceptance remains separate.

### v0.2.0 physical Explorer acceptance on Apple M4 Pro

The final dev validation ran at `ab14374eb3523af1d77a75ac4a5cc850089e0ca6`
on macOS 27.3 arm64 with Python 3.13.13. The package version is now 0.2.0.
The frontend lockfile rebuilt with Three.js 0.187.0 and the installed wheel
passed `pip check`, 151 Python tests and 4 Node tests from outside the checkout.

Chrome 158 was launched without SwiftShader or software graphics flags. The
strict browser benchmark obtained a WebGPU adapter with `vendor=apple`,
`architecture=metal-3`, `fallback=false`, created a GPUDevice, and rendered
the 120-node scene for 5 seconds with no page errors (301 samples, p50/p95
16.7/16.8 ms). The same installed-wheel flow passed forced WebGL 2 and Canvas
with 120 nodes, no page errors and the same frame sample. Automatic fallback,
node limits, cluster inventory, minimap, depth navigation, 2D/3D switching,
subgraph export and disposal all passed the browser smoke. The real local
profile for CVE-2024-56337 displayed its structured CWE-367 relationship.

The 9,000-record synthetic scale run completed ten repeats with 120 visible
nodes; overview median API time was 41.56 ms and depth-6 median was 40.39 ms.
The real bundled snapshot contains 1,650 references and 2,886 resolved
assertions. Safari was not automated because the browser-control helper was
unavailable. This is an explicit unverified platform result, not evidence of
failure. Chrome is the validated physical-WebGPU browser for v0.2.0.

The Explorer stays optional and local-first: graph and observation databases
are read-only, profile import is explicit, REST is loopback-only with Host and
Origin validation and response limits, there is no telemetry or implicit
network access, and semantic/hybrid modes remain opt-in. Full evidence is in
[the Mac Explorer acceptance record](benchmarks/2026-12-16-explorer-macos-arm64.json).

### Knowledge sync macOS acceptance after the v0.2.0 release

The sync increment was validated from a clean installed wheel on macOS 27.3
arm64 with Python 3.13.13. The external-wheel suite passed 181 tests with
`pip check` clean; four tests were skipped only because the copied external
test directory intentionally omitted the browser benchmark and deploy template
files. The source suite covers those paths.

The live first run returned `ok` and activated a verified generation containing
ATT&CK Enterprise 20.1 (867 records), CAPEC 3.9 (615), CWE 4.22 (985), CISA
KEV 2026.12.16 (1,850), and bundled OWASP MAS (666). The second run returned
`ok` with all sources unchanged and no new generation. `sync status --verify`
passed, and the generated launchd plist passed `plutil -lint`. The sync's
REST/MCP and atomic-generation behaviors are covered by the full test suite.

During final validation, a macOS `/var` symlink exposed a real rollback/previous
generation bug: relative links were calculated from an unresolved root and
could resolve to `/private/private/...`. The link target calculation now uses
the resolved parent directory; post-activation restore, rollback and pruning
pass on the Mac. CVE, OSV, NVD and EPSS remain explicitly unsupported for
offline bulk sync until dedicated snapshot providers exist.

### Opt-in knowledge sync (after v0.2.0)

Baseline: v0.2.0 at `a8157dc9cf41d3f5c1fe25f2f678956054ee4158`. This adds
`security-knowledge sync run|status|rollback|schedule`. It also adds guarded
official refreshers for CAPEC (`capec_latest.zip`) and ATT&CK (MITRE's
`index.json`, pinned collection ids) to the existing `refresh once` registry,
and builds immutable generations under `ROOT/generations`, with atomic
`current`/`previous` links. Every generation is a new SQLite/FTS5 database.
Counts, corpus manifests, digests, integrity, FTS and lookups are verified
before activation, and again through the live link. Fallback is per source,
there is a 10% shrink guard, and a rollback holds back the rolled-back
content. CVE, OSV, NVD and EPSS are reported as unsupported, because Core has
no compatible offline snapshot provider for them. OWASP comes from the bundled
snapshot. No models, no telemetry, no daemon. The design and steps are in
[docs/knowledge-sync.md](docs/knowledge-sync.md).

Cloud validation on Linux with Python 3.13:

- Source tree: 181 tests passed.
- Installed wheel in a fresh venv with `[mcp]`, tests copied outside the checkout: `pip check` clean, 181 tests, 4 skipped (three need the source benchmark, one the deploy templates).
- Live ATT&CK refresh from the official GitHub index and bundles: Enterprise 20.1 had 867 techniques, Mobile 20.1 had 190.
- Live `sync run` from the installed console script: the proxy refused `cwe-api.mitre.org`, `capec.mitre.org` and `www.cisa.gov`. The run returned `partial`, activated a verified generation with ATT&CK 867, CWE 984 (bundled) and OWASP 666, and kept serving it. The second run was `ok` and unchanged, with no new generation. `status --verify` passed, the launchd plist parsed, and REST served `ATTACK-T1059-001` and lexical search from `ROOT/current/knowledge.db`.

The subsequent macOS acceptance above completed the live CWE, CAPEC and KEV
downloads, a full `ok` run with all five sources, and `plutil -lint`.
This sync increment is released as v0.3.0. The v0.2.0 tag and wheel remain
the earlier Explorer release and do not contain the sync command.

### v0.3.0 installed release and local scheduling

On macOS ARM64, the v0.3.0 wheel installed into a clean Python 3.13 virtual
environment with the MCP extra. The 181 copied tests passed with no skips or
failures, and `pip check` found no broken requirements. A persistent root
completed a live `sync run` with ATT&CK Enterprise 20.1 (867), CAPEC 3.9
(615), CWE 4.22 (985), CISA KEV 2026.12.16 (1,850), and bundled OWASP MAS
(666). `sync status --verify` passed. The generated daily launchd job passed
`plutil -lint` and was bootstrapped for the user session. An operator may use
`launchctl kickstart` to exercise the installed command before the first
scheduled interval; that check completed with exit code 0, `ok`, and no new
generation because all inputs were unchanged. Browser and real-model benchmarks from v0.2.0 were not
repeated because this release changes sync packaging and scheduling only.

### Live generation adoption (v0.4.0)

REST and Explorer accept `--sync-root ROOT`; MCP accepts it through the
transport launcher. The reader checks `current` between requests, verifies a
new generation, and builds lookup, search and graph readers over the same
immutable database. Failed adoption retains the previous usable generation
and reports an error through the loopback `/v1/knowledge/status` endpoint.
A CLI health check can reject failed or old runs with
`--require-ok --max-age-hours`.

Mac validation: 184 tests passed from source and from an installed wheel
outside the checkout, with zero skips and `pip check` clean. A regression
exercised a live REST and Explorer server across two generation changes and
a rejected candidate. Notification delivery remains an operator integration.

### Explorer live consumer (v0.5.0)

An Explorer tab served by `--sync-root` now checks generation status every
15 seconds while visible, reloads the graph when the verified generation
changes, and keeps filters, cluster mode and selection when applicable.
It never writes or starts a sync. Chrome 158 on macOS ARM64 observed an open
tab update between two synthetic generations with zero page errors. The
JavaScript UI tests cover polling and refresh wiring. This does not claim
updated public content from the synthetic browser fixture.

The v0.5.0 installed wheel passed 184 Python tests, four JavaScript tests and
`pip check`. Chrome 158 loaded that wheel's Explorer with a physical Apple
WebGPU backend, observed the generation change in one open tab, and reported
zero page errors. No new model or source provider was introduced.

### Explorer navigation and evidence trail (v0.6.0)

The Explorer sidebar now provides Show all and Hide all. Show all returns a
focused family or reference view to the overview; the empty graph also has a
recovery button. Auto remains the default graphics mode, with WebGPU preferred
on a suitable adapter. WebGL 2 and Canvas are compatibility fallbacks available
under Graphics for diagnosis. Canvas remains the overlay for labels and input.

The inspector explains how to interpret nodes and assertions. Each documented
link exposes its meaning, source, revision and assertion identity when present.
The optional two-step Evidence trail chooses an actual visible assertion and
guides the user through its endpoints. No inferred or synthetic edge is added,
and completion does not claim product impact. This is a bounded educational UI
feature, not a change to the Core graph or source contracts.

Mac acceptance used ARM64 Python 3.13.13 and SQLite 3.54.1 with FTS5. Source
and installed-wheel suites each passed 184 Python tests; the JavaScript suite
passed four tests, all with zero failures or skips. `pip check` was clean. A
real Chrome 159 session against the installed wheel exercised hide and restore,
family-to-overview recovery, relation provenance, a CAPEC-1 → CWE-285 trail,
and WebGPU → WebGL 2 → Canvas → WebGPU with zero page errors. The example trail
used the current public catalog, not a synthetic fixture. The browser result
is functional evidence, not a new FPS benchmark.

### Family counter clarification (v0.6.1)

The overview samples up to 80 references by default. A counter such as
`ATTACK 14 shown / 867 indexed` means 14 ATT&CK references are in that graph
sample and 867 are indexed from the current imported snapshot. It is not an
ingestion gap of 853 records, nor a claim of complete upstream coverage.
ATTACK-T1059, absent from the initial sample, was retrieved successfully by
exact reference lookup. The sidebar labels and help text now make this
distinction explicit.

On macOS ARM64, Python 3.13.13 and SQLite 3.54.1 with FTS5, the source and
installed-wheel suites each passed 184 Python tests; four JavaScript tests
passed and `pip check` was clean. Chrome 159 loaded the installed wheel,
displayed the clarified counters and completed the existing Explorer smoke
path on WebGPU with zero page errors.

### Official-source provenance correction (v0.7.0 candidate)

The v0.6.0 wheel and untagged v0.6.1 commit contain an OWASP graph exported
from MASVS-Tool with pre-v1 MASWE IDs. They are historical for OWASP data:
`MASWE-0069` changed meaning at the official MASWE v1 release. The tracked
[SOURCE_POLICY.md](SOURCE_POLICY.md) now governs all knowledge families and
forbids downstream product exports as upstream data. It distinguishes current
bulk sync support from native advisory query/observation contracts.

The candidate v0.7.0 OWASP bundle is produced from the official MASVS v2.1.0
commit `8e133d09f4140518ed04cc254b18be9ff4990ffc`, MASWE v1.0.0 commit
`308b82b4bbe29166934fb5a621b40471cfea61db`, and MASTG commit
`da1333837c23fa3b3d334d5d18b446426c53f754`. It contains 630 references
and 905 explicit directional edges. Archive SHA-256, license, record URL,
source revision and generation time are in the snapshot. The opt-in `[sync]`
extra installs PyYAML for local parsing; lookup never downloads sources. Live
OWASP sync updated a verified generation and a second run skipped unchanged
archives. An Explorer check exposed a duplicate, falsely attributed graph
edge; ingestion now publishes only the declaring source endpoint. MASWE-0069
has one `maps_to_control` assertion to MASVS-PRIVACY-2, attributed to
OWASP/maswe.

On Apple M4 Pro arm64, macOS 27.3, Python 3.13.13 and SQLite 3.54.1/FTS5,
the source and clean installed wheel each passed **187 Python tests** with
zero skips or failures; four JavaScript tests and `pip check` passed. Chrome
159 used an Apple `metal-3` WebGPU adapter, showed the stable MASWE-0069 title
and one properly attributed control link with zero page errors. See the
[acceptance record](benchmarks/2026-12-17-official-owasp-provenance.json) and
[real browser screenshot](docs/images/owasp-official-explorer-macos.png).
This is dev candidate evidence, not a claim that CVE, OSV, NVD or EPSS bulk
sync is complete, or that the historical release was corrected in place.
The next provider work is specified source by source, with feed selection,
incremental rules, failure cases and acceptance gates, in
[ROADMAP.md](ROADMAP.md#pending-native-bulk-sources). Keep the native contracts
separate and keep reporting those four bulk sources as `unsupported` until
their own official-feed tests pass.

### Consolidating the public metadata changes into the official projection

The merge preserves the dev 0.7.0 package version and the pinned official
OWASP v2 archives. It carries profiles, types and aliases from those archives,
not from the earlier downstream snapshot. Legacy v1 still loads. The public
reader now preserves CWE IDs already stored with the CWE- prefix. No version
pins in consumers were changed. The archive hashes, 630 nodes and 905
upstream relation assertions were all checked before merging.

Linux: external installed wheel, pip check passed; 196 Python tests ran (195
passed, one skipped). Four Node checks passed. Building the wheel and running
outside the checkout is necessary for the packaging test. The candidate does
not certify consumer integration or the Mac hardware rendering gate.
