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
| 5 | Benchmarks | BGE-small relevance and latency, mixed SQLite read/write, REST/MCP parity and sustained loopback load recorded on Linux and macOS ARM64. Broader judgments and production workloads remain separate. |
| 6 | Consumer integration | Targeted CWE parity verified with/without the installed SDK in both consumers. Full-product packaging and other providers remain pending; do not remove duplicate implementations before parity and rollback. |
| 7 | Consistency and scale hardening | Strict hybrid corpus agreement, transactional v3 manifests and a shared REST/MCP response budget implemented. Mixed WAL reads/writes and representative loopback load measured on Linux and macOS ARM64. Production scaling and native-advisory graph projections remain separate. |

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

## Core 0.1.0 release acceptance on macOS ARM64

The remaining Core host check is complete at base commit `381623e5fe989f926ff4433f38474290e8571b46`. On an Apple M4 Pro, the installed wheel passed all 140 tests with the MCP and benchmark extras, `pip check`, SQLite FTS5 and bundled ingestion. Hash-pinned BGE-small reproduced the lexical, semantic and strict hybrid relevance baseline; persistent embeddings rebuilt from cache. Real CAPEC/ATT&CK catalogs passed cross-mode checks, REST and MCP matched direct SDK results, and the 1,800-request loopback run plus 5,000 concurrent SQLite reads completed without mismatches. See [the acceptance record](benchmarks/2026-12-16-macos-arm64-acceptance.json) and [HANDOFF](HANDOFF.md) for versions, hashes, commands and limits.

Core 0.1.0 is accepted as a local-first, opt-in public-reference SDK on the tested macOS ARM64 and Linux hosts. Future consumer adoption, production hosting and wider search-quality evaluation remain independent roadmap work; this acceptance does not change provider defaults or native advisory applicability rules.

## Core and Explorer 0.2.0 final acceptance

The Explorer release gate is closed on the Apple M4 Pro at commit
`ab14374eb3523af1d77a75ac4a5cc850089e0ca6`. Chrome selected a physical Apple
Metal 3 WebGPU adapter, created a GPU device and rendered the 120-node scene;
WebGL 2 and Canvas passed as explicit fallbacks. The wheel and frontend rebuilt
from their locked dependencies, 151 Python tests and 4 JavaScript tests passed,
the real CVE-2024-56337 to CWE-367 context was displayed, and the 9,000-record
bounded scale run completed. Safari remains unverified because its automation
helper was unavailable; the release makes no Safari claim. See the dedicated
[Explorer acceptance record](benchmarks/2026-12-16-explorer-macos-arm64.json).

## v0.2.0 development — Knowledge Explorer

Initial optional loopback UI: bounded reference graph read from one SQLite
snapshot, graph overview and neighborhoods, existing lexical lookup/search,
optional existing local embedding modes, source filters, Canvas perspective
rendering, 2D/3D camera and JSON subgraph export. It does not change the v0.1.0
default transports. Next: physical-browser acceptance and measured performance,
richer clustering and graph navigation, scalable WebGL rendering if justified,
native advisory graph projections and larger-corpus validation.

Explorer navigation increment: catalog-wide family inventory, balanced bounded
overview, family browsing, configurable one-to-six-step neighborhoods, cluster
summaries, minimap recentering and fit-to-view implemented. Cluster links
aggregate only underlying displayed assertions; exports preserve original data.
Pure JS and mocked-DOM wiring tests now run locally with Node. A physical browser
run, GPU/WebGL renderer and FPS/memory measurements remain open.

Modern rendering increment: pinned Three.js WebGPURenderer, automatic WebGPU /
WebGL 2 / Canvas selection and recovery, locally bundled assets, batched
3D geometry and overlap-aware labels. Real Chromium software WebGL 2 and
Canvas navigation/export verified; hardware WebGPU and representative
large-graph performance remain pending. Emulated WebGPU context failure
is not evidence of a hardware regression. See browser acceptance record.

Explorer advisory and full-catalog increment: explicit read-only CVE observation
context, documented CWE relations and OSV aliases, native source statuses and
scores, exact CVE navigation, separate explicit profile import, whole-catalog
cluster summaries and configurable 40/80/120-node scenes. Real public CVE
context and 120-node WebGL browser navigation passed. Synthetic 9,000-record
bounded API measured. Remaining release gate: physical GPU WebGPU/Metal
acceptance on macOS ARM64 and representative graphics FPS/memory checks.
Global native advisory indexing and larger unbounded visualization are future
scope, not represented as completed capabilities.

## Knowledge sync acceptance

The opt-in `security-knowledge sync` runner is accepted on macOS ARM64 at the
verified `dev` fix commit. It refreshes and validates ATT&CK, CAPEC, CWE and
CISA KEV, combines them with bundled OWASP, builds a new SQLite/FTS5 generation,
and switches `current` atomically with rollback. A live run loaded 867 ATT&CK,
615 CAPEC, 985 CWE, 1,850 KEV and 666 OWASP records; the second run was
unchanged, verification passed, and the launchd output parsed with `plutil`.
Future work is limited to offline bulk providers for CVE, OSV, NVD and EPSS.

The sync increment is packaged as v0.3.0. Installing the package does not
install a background job; an operator enables the generated scheduler.

Version 0.4.0 adds live REST/MCP/Explorer adoption of
verified generations and a last-run freshness health check. Notification
delivery and broader advisory-source synchronization remain separate work.

Version 0.5.0 completes the first in-repository consumer: Explorer detects a
new generation in an open tab and refreshes its current view. Chrome 158 on
macOS ARM64 observed a two-generation transition with zero page errors using
synthetic fixtures. External product adoption remains separate.

Version 0.6.0 improves Explorer navigation and interpretation. Show all now
recovers an empty graph and returns focused views to the overview. The inspector
explains documented assertions and provenance, and an optional Evidence trail
walks through a real link in the bounded graph. Auto keeps WebGPU as the preferred
backend while retaining WebGL 2 and Canvas for compatibility.

Version 0.6.1 clarifies family counters as references shown in the current
bounded graph versus references indexed in the local source snapshot.

## Official publisher provenance (v0.7.0 candidate)

The OWASP MAS snapshot is now built directly from pinned MASVS, stable MASWE
v1 and MASTG publisher archives. Live sync discovers new official revisions,
downloads one archive per changed source, validates identity and explicit
links, and keeps the previous verified generation on failure. The bundled
candidate has 630 references and 905 source edges. Graph ingestion preserves
one directional assertion per publisher link; an installed Explorer browser
check confirmed the source and revision on MASWE-0069. See
[SOURCE_POLICY.md](SOURCE_POLICY.md) and the
[macOS acceptance record](benchmarks/2026-12-17-official-owasp-provenance.json).

### Pending native bulk sources

These four families have native lookup or observation contracts, but **none is
currently refreshed by `security-knowledge sync`**. The work below must not
flatten them into the public reference graph or interpret an unqueried source
as a negative result. Implement each as an independent, bounded provider and
activate only a fully verified generation.

| Family | Publisher input and update path | Required implementation and acceptance |
| --- | --- | --- |
| CVE | [CVE Program cvelistV5](https://github.com/CVEProject/cvelistV5): pinned baseline archive or repository commit, followed by documented deltas | Stream and validate CVE JSON 5 records, canonical path and ID, state and CNA container. Track baseline and delta position; detect gaps and rebuild from a new baseline. Preserve CVE Program and ADP assertions separately. Test changed, rejected, malformed and missing records; an incomplete mirror must never answer `not_in_snapshot` as authoritative absence. |
| OSV | [OSV per-ecosystem dumps and `modified_id.csv`](https://google.github.io/osv.dev/data/) | Stage one selected ecosystem or bounded set, validate each OSV record, ecosystem, aliases and withdrawn state, and apply changes/deletions without stale advisories. Track the source ecosystem and its license; OSV aggregates publishers with different licenses. Test full import, incremental replay, alias collisions, withdrawal and rollback. |
| NVD | [NVD JSON 2.0 year feeds, modified feed and `.meta`](https://nvd.nist.gov/vuln/data-feeds) | Verify `.meta` size and SHA-256 against decompressed bytes. Import the year baseline, then apply the modified feed within its published window; detect missed windows and require a baseline rebuild. Keep NVD CVSS/CPE analysis as attributed observations, separate from CNA CVE claims. Test changed, rejected and absent entries, feed integrity, replay and rollback. |
| EPSS | [FIRST daily complete CSV](https://www.first.org/epss/data) | Download the daily bulk file, parse the model/date comment and all bounded rows, validate CVE IDs, probability and percentile, then atomically replace that day's score set. Retain score date and model version; distinguish an unscored CVE from unavailable or stale data. Test duplicate IDs, truncated CSV, bad scores, date changes and rollback. The lookup API is not the bulk source. |

For each provider, the exit gate is a clean wheel installed outside the
checkout; source and installed-wheel tests; a successful first official-feed
import; an unchanged or incremental second run; a failed-update rollback; a
verified manifest with publisher URL, revision/date, source digest and count;
and a native lookup that exposes the same attribution. Measure memory, disk
and import time on the Mac with real feeds before selecting default size
budgets. Until then, the sync report must continue to say `unsupported`.

After these four, expand the publisher inventory beyond mobile only by
evaluating primary sources for web, API, infrastructure and cloud testing.
Each candidate needs a source owner, license, stable identity, versioning and
explicit relationship semantics before adding it to the Core. No future
catalog is claimed as implemented by this roadmap item.
