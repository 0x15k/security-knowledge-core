# Security Knowledge Core roadmap

Keep public reference retrieval independent of consumer products. Reuse existing ports and schemas before adding storage engines or transports.

| Order | Increment | Exit evidence |
|---|---|---|
| 1 | SQLite FTS5 and bundled wheel acceptance | 93 tests passed on Linux from source and installed wheel; see [HANDOFF](HANDOFF.md). No claim for other platforms. |
| 2 | Interchangeable embedding providers for public defensive references | Explicit local opt-in, validated vector shape and model identity, bounded queries, deterministic fake-provider tests. SDK verified; first BGE-small evaluation recorded. No remote calls by default. |
| 2b | Persistent embedding cache and incremental rebuild | SQLite reuse across restarts; changes to the embedding input or model re-encode only affected entries. Verified with fixture provider. |
| 3 | Hybrid Search | Fusion over lexical and semantic ranks; deterministic ties, consistent filters, no silent fallback, stable legacy lexical API. SDK verified with fixture encoder; full-record compatibility is enforced across branches. |
| 3b | Shared offline catalog selection | CWE/OWASP defaults; configured local CAPEC/ATT&CK use the same lexical and semantic projections. Native advisories remain separate. |
| 4 | Optional read-only REST and MCP | Same SDK semantics; local REST and optional MCP stdio verified. Launcher lookup and lexical retrieval now share the configured database; no silent fallback. Public deployment and authentication are separate work. |
| 5 | Benchmarks | Initial BGE-small CPU baseline recorded for lexical/semantic/hybrid relevance and latency; broader judgments, memory and concurrency still pending. |
| 6 | Consumer integration | Targeted CWE parity verified with/without the installed SDK in both consumers. Full-product packaging and other providers remain pending; do not remove duplicate implementations before parity and rollback. |
| 7 | Consistency and scale hardening | Strict hybrid corpus-generation agreement implemented and tested with concurrent WAL refresh. Transactional manifests and precomputed semantic manifests implemented in graph schema v3; synthetic query latency comparison recorded. Remaining: bounded response budgets, larger write/read workloads, native-advisory projections and representative load measurements. |

REST and MCP now apply the same 1 MiB compact-JSON budget to a reference result. Oversized results fail explicitly and are never silently truncated. The limit does not include the MCP envelope or constrain memory inside a provider.

The read-service composition now accepts an explicit embedding provider and optional cache over the configured SQLite graph. Lookup, FTS, semantic and strict hybrid search use the same catalog source. The CLI still defaults to lexical-only with no model download; native advisory providers preserve their separate contracts.

The first [mixed SQLite load check](benchmarks/2026-12-16-sqlite-concurrency.json) verified 5,000 FTS reads against concurrent catalog replacements with no mixed generations. This tests SQLite/FTS and manifest reads, not model inference, service throughput or production scale.

A first offline CVE/OSV advisory semantic SDK indexes explicit local samples by identifier and package metadata under a separate contract. Remaining: representative public snapshot acceptance, retrieval-quality measurement, and consumer adoption. Native affected-version queries remain definitive for applicability; similarity is not a finding.

The first [real advisory BGE benchmark](benchmarks/2026-12-16-advisory-bge.json) tested eight public CVE/OSV records and eight labeled queries. Preserving bounded multiword CVE product labels improved MRR@3 from 0.750 to 0.875; the token-overlap baseline tied both results. The metadata-only projection still misses some advisories when publisher product metadata is empty. Full-snapshot scaling, broader judgments and downstream adoption remain open.

The [loopback transport baseline](benchmarks/2026-12-16-transport-bge.json) exercises REST with real BGE hybrid queries and a separate MCP stdio process. Production hosting, multi-process scaling, and continuous load remain separate.

Cloud acceptance for the existing public consumer paths was refreshed against the latest Core wheel: ShellHunter's installed CLI and MASVS-Tool's CWE lookup adapter plus its native OSV switch passed. Full-product regression and making advisory semantic search a consumer feature are distinct from accepting the existing public contracts.

Real catalog acceptance now covers CAPEC 3.9 and Enterprise ATT&CK 19.1 alongside bundled CWE/OWASP. The [recorded run](benchmarks/2026-12-16-catalog-acceptance.json) verifies 3,123 projected records and cross-mode provenance, not taxonomy-wide ranking quality.

Local REST now offers a bounded opt-in worker count (default one). The [comparison](benchmarks/2026-12-16-rest-workers.json) showed near-identical p95 and modestly higher throughput for four workers on this hybrid workload. No change to production hosting or default concurrency.

The offline advisory SDK has an installed command, `security-advisory-search`, as the single opt-in entry point for public CVE/OSV metadata. Consumer commands may delegate to it without reimplementing parsing, embedding or ranking.

Cloud release acceptance: 140 tests from source and wheel; real-model sustained loopback REST and MCP parity; expanded public advisory benchmark; offline advisory search entry points in both consumers with byte-for-byte output parity. The default and affected-version behavior remain unchanged. macOS ARM64 is a separate host check. Production scaling and whole-product MASVS regression are outside this Core acceptance.
