# Architecture

Target: Capability-Driven Composable Architecture, local-first and distribution-optional.

The core owns public references and their provenance. It must not import MASVS-Tool, ShellHunter, device engines, private project stores or model clients. Public standards can be reused without centralizing product-specific policy or evidence.

The tracked [source and provenance policy](SOURCE_POLICY.md) is the gate for
publisher identity, snapshot metadata, relationship semantics and release
claims. A downstream consumer's export is not a source of public knowledge.

## Existing implementation

`contracts` defines the unchanged versioned reference schema (including mobile-domain wire compatibility). `cwe` implements the public reference provider and snapshot validation. `sync_cwe` adapts the existing archive builder and rollback implementation. `cli` is a thin composition boundary. The core also exposes offline OWASP MAS, CAPEC and ATT&CK reference providers, native CVE and KEV records, explicit online OSV, NVD and EPSS providers, and a composed vulnerability profile. `owasp_official` projects pinned primary OWASP archives; `refresh_owasp` discovers and stages them without making network access part of lookup. Product-specific mobile overlays remain owned by MASVS-Tool.

## Source lineage

- `contracts.py`: MASVS-Tool backend/app/knowledge/contracts.py, blob fb859eee0e4f79680f9136c6b71b51e1e975e3bc.
- `data/cwe_names.json`: MASVS-Tool backend/data/cwe_names.json, blob 22a9eb28623ebd1d45d01d0dfcb0675048ffc13a.
- `sync_cwe.py`: adapted from MASVS-Tool scripts/build_cwe_names.py, blob b8a09cce344905374de2237382b72ab082b50e1c.
- Source revision: bddeaf832dc701a7047eefdbf96431fb26865844.

These bullets describe the initial code migration. The v0.7.0 OWASP bundled
data instead comes from the three official archives identified in
[SOURCE_POLICY.md](SOURCE_POLICY.md); each record carries an exact publisher
file URL and each source archive has a digest in the projection metadata.

## Migration gate

1. Verify independent installation and package data.
2. Prove reference parity for six ShellHunter CWE identifiers and the full existing catalog.
3. Migrate MASVS-Tool CWE provider via its existing capability port; preserve its graph and API contract.
4. Add a ShellHunter consumer of the independent contract, not of MASVS-Tool.
5. Remove duplicate implementations only after both consumers pass regression tests and rollback is available.

No API server is necessary for local use. HTTP/MCP can be optional adapters after the SDK is stable. Automated source refresh must validate and stage snapshots before publication and never replace a valid snapshot on fetch failure. Shared public references are not confirmation of vulnerabilities.

## Refresh orchestration

`refresh` is a one-shot composition boundary over registered source refresh functions. The external scheduler owns timing and process lifetime; each provider owns its publication, version semantics and recovery. No daemon, network service or second storage engine is introduced. CWE, CAPEC, ATT&CK, KEV and official OWASP MAS are registered; failure isolation across multiple sources is tested with synthetic providers. The local publication lock does not imply distributed scheduling or exactly-once execution. Native CVE, OSV, NVD and EPSS bulk synchronization is not registered.

## Reference routing

The registry maps reserved namespaces to explicit KnowledgeProvider instances and preserves the existing versioned public-reference contract. It is distinct from source refresh orchestration. Native vulnerability/advisory result schemas remain separate and are composed by profile, not flattened into generic reference records. Registry configuration is local and explicit; unavailable providers cannot silently fall back to others. CLI now consumes the registry; later transports should use the same SDK boundary. An initial persistent reference graph storage port is available; unified search and complete installed-package validation remain pending.

## Persistent reference graph

GraphStore is the storage boundary for reference records and explicit incident assertions. SQLiteGraphStore provides transactional per-source replacement, indexed endpoint queries and a versioned local schema. It preserves assertion provenance and permits unresolved public endpoints instead of fabricating nodes. The public reference namespace and scope checks exclude product-specific VULN records. The caller supplies complete trusted source projections; this is not a general-purpose private-data classifier. No vendor-specific graph dependency is exposed to consumers. Full import orchestration, native CVE/advisory projections, snapshot freshness policy, search and multi-hop graph traversal are separate increments. SQLite is the local adapter, not a mandate for the distributed deployment.

## Ingestion composition

The ingest module composes the existing local source loaders with GraphStore. Selection is explicit, no network is invoked, and failures are isolated per source. OWASP CWE mappings are materialized as explicit attributed graph assertions. Cross-source replacement is not globally atomic; successful source commits remain valid when another source fails. Native vulnerability/advisory projections, freshness controls, graph traversal and distributed adapters remain separate increments.

## Native vulnerability observation storage

ObservationStore is a distinct storage port for versioned native vulnerability-source envelopes. Its local SQLite adapter uses a dedicated database with explicit application identity and transactional, content-addressed append-only ingestion. Source unavailability cannot replace prior records. Insertion order is deliberately not interpreted as source chronology, and no aggregate risk verdict is stored. This preserves the specialized source contracts instead of coercing CVE/advisory data into the reference graph schema. Cross-store graph projections and freshness policies remain separate future increments. This boundary assumes trusted public source inputs and is not a general-purpose private-data classifier.

## Cross-store traversal

The context_graph module composes GraphStore and ObservationStore without joining their physical databases or mutating either store. It reuses structured weakness extraction and follows explicit incident edges with bounded breadth-first traversal. Source assertions retain attribution and original direction. The result identifies selected observations and labels the consistency model as independent reads; it does not assert source freshness or global snapshot consistency. Native OSV and EPSS observations remain in the separate history port and are not projected into this traversal. Freshness selection, snapshot-consistent read sessions and semantic search are future increments.

## Lexical search

ReferenceSearch separates retrieval from graph storage. The local FTS5 adapter queries a transactionally maintained derived index in the graph database (schema v2). Migration backfills v1 reference records. Search is bounded, read-only and does not interpret caller-supplied FTS operators. Semantic retrieval and distributed search are not implemented.

## Read-only transport composition

SQLiteGraphReader shares lookup and neighbor implementations with SQLiteGraphStore but opens an existing file in read-only mode and never initializes or migrates it. A configured REST/MCP database is authoritative for both identifier lookup and lexical search; bundled lookup is only selected when no database is configured. Unavailable database operations are reported explicitly. This avoids mixing bundled and refreshed catalog content, but does not guarantee consistency between separate requests during a refresh.

## Strict hybrid snapshot agreement

A content manifest covers every public reference in the selected corpus, independent of row order. SQLiteReferenceSearch.search_with_manifest captures both the manifest and FTS candidates in a single read transaction. HybridReferenceSearch defaults to strict agreement and rejects mismatch before encoding the query, including changes outside the candidate window. Explicit strict=False retains candidate-only legacy behavior and labels the weaker guarantee. This is content equality between trusted retrieval snapshots, not upstream freshness, FTS tamper detection or distributed snapshot isolation. The initial bounded full scan is intentionally correctness-first; optimize by maintaining manifests transactionally with source replacement.

## Transactional corpus manifests (graph schema v3)

The local graph writer maintains full and per-source content manifests in the same source replacement transaction as records and FTS5. SQL triggers invalidate affected metadata for record mutations. Strict search reads the manifest with FTS hits, rejects missing or over-budget v3 metadata, and compares it to the semantic index's precomputed digest. This removes per-query full-corpus hashing while preserving the v1 manifest format. Read-only v2 compatibility scans records; initialization of a v1/v2 writer migrates atomically and rebuilds the lexical index. The global digest still requires a full scan on writes, and the database must be trusted. No claim is made about distributed generation coordination, external metadata tampering or large-scale performance.

## Current retrieval composition

The earlier sections record the sequence of implementation; semantic retrieval is now implemented. A caller-supplied local `EmbeddingProvider` builds a bounded in-memory semantic index from public reference projections. An optional dedicated SQLite cache reuses vectors keyed by model identity, dimensions, projection revision and encoder input. The SQLite FTS5 adapter remains the lexical port. Strict hybrid search compares the complete semantic corpus manifest with the lexical transaction's manifest before fusing ranks, and refuses stale or mismatched snapshots. Native CVE/OSV advisory embeddings use a separate metadata-only contract and do not replace affected-version lookup.

The read service composes lookup, lexical, semantic and hybrid retrieval over one configured SQLite catalog. The REST and MCP adapters expose that same read service with a bounded result budget; the command-line launcher remains lexical-only unless a host explicitly supplies an embedding provider. No model download, remote inference, consumer dependency or device workflow is part of the default Core package. The Core 0.1.0 installed-wheel acceptance on macOS ARM64 is recorded in [HANDOFF](HANDOFF.md).

## Explorer rendering boundary

The optional Explorer is a consumer of the read-only transport and never a
dependency of the knowledge engine. It bundles Three.js 0.187.0 locally and
keeps graph state, selection, search, provenance and export independent of the
renderer. Auto selection requests a high-performance WebGPU adapter, rejects
fallback or recognizably software adapters, then falls back to WebGL 2 and
Canvas. Renderer loss disposes GPU resources and restores a usable fallback;
the graph and observation databases remain read-only. The v0.2.0 Mac acceptance
verified a physical Apple Metal adapter in Chrome and separately exercised WebGL
2 and Canvas. Safari acceptance remains unclaimed when browser automation is
unavailable.

## Knowledge sync generations

`sync.py` composes existing primitives rather than adding a service. It uses
`refresh.run_refresh` (refresh once) to publish official snapshots under
`ROOT/sources`, with the per-file `.previous` floors provided by
`snapshot_io.publish_locked`. Then it builds an immutable generation directory:
copied inputs, a new graph database written by `ingest.ingest` and a
`knowledge-sync-generation/v1` manifest. The manifest records input digests,
revisions, record counts, per-source corpus manifests and the database digest.
Activation is a pair of atomic symlink replacements (`previous`, then
`current`) after full verification. A second verification runs through the
live path, and a failure restores the old target. Source isolation happens
during input selection. Each source falls back independently to its last
verified input, so one bad upstream never blocks or erases another. A rollback
records the rejected fingerprint, so the next scheduled run does not
reactivate the same content. Running readers resolve the database path when
they start and keep their generation until restarted.

The optional v0.4.0 generation reader checks `current` between requests. It
verifies a candidate before constructing a new read service and Explorer over
the same immutable database. A failed adoption retains the previous usable
service. This composes with REST and MCP without changing reference contracts.
