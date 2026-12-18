# Security Knowledge Core

Independent, local-first provider of public security references. MASVS-Tool and ShellHunter are consumers, never dependencies.

**Source rule:** knowledge comes from the primary publishers, never from a
consumer's graph or database. The tracked [source and provenance policy](SOURCE_POLICY.md)
lists every family, its current ingestion mode, required metadata, relationship
semantics and release gate. Historical sections below describe the revision at
which they were written; use that policy and [HANDOFF](HANDOFF.md) for current status.

## Historical Core 0.1.0 status

The SDK provides versioned public-reference lookup, bundled CWE/OWASP catalogs, explicit local CAPEC/ATT&CK ingestion, SQLite FTS5 search, opt-in local semantic and strict hybrid search with an optional persistent embedding cache, and read-only REST/MCP adapters. Native CVE, KEV, OSV, NVD and EPSS contracts remain separate from the reference catalog. Model inference and online source queries require explicit caller configuration; the default lookup does neither. The sections below record successive implementation increments and their original validation scope.

The installed wheel passed the complete 140-test suite on Linux and macOS ARM64. The Mac acceptance used hash-pinned BGE-small and real public catalog inputs for search, cache, REST/MCP and concurrency checks. See [HANDOFF](HANDOFF.md), [ROADMAP](ROADMAP.md) and the [macOS acceptance record](benchmarks/2026-12-16-macos-arm64-acceptance.json) for exact evidence and limits.

## Initial slice

- Versioned `knowledge-reference/v1` query/result contracts from MASVS-Tool.
- Bundled MITRE CWE 5.0 names, source attribution and archive digest.
- Offline lookup through a Python provider and CLI.
- Explicit snapshot update from a local official XML archive, atomic publication and one previous copy for rollback. Cooperating local POSIX writers are serialized with a persistent lock file; corrupt active bytes cannot overwrite a valid rollback copy. Publication and rollback are supported on macOS/Linux local filesystems; distributed storage, Windows publication and host power-loss recovery are not verified.
- No network access during lookup, no project evidence or private memory, no execution of external code.

```sh
python -m pip install -e .
security-knowledge CWE-79
security-knowledge --schema
python -m unittest discover -s tests -v
```

To update an operator-managed snapshot, acquire the official version-specific archive separately and run:

```sh
python -m security_knowledge_core.sync_cwe ARCHIVE --source-uri OFFICIAL_URL --out /path/to/cwe.json
security-knowledge CWE-79 --snapshot /path/to/cwe.json
python -m security_knowledge_core.sync_cwe --rollback --out /path/to/cwe.json
```

Long-lived providers represent an immutable snapshot; replace the provider to observe updates. Only CWE is supported in this slice; other identifiers return `source_unavailable`.

## Provenance and migration

The initial contract and CWE snapshot were extracted from [MASVS-Tool bddeaf83](https://github.com/0x15k/masvs-tool/tree/bddeaf832dc701a7047eefdbf96431fb26865844); this is historical code lineage, not an ongoing knowledge feed. The archive builder is adapted for independent publication. See [architecture](ARCHITECTURE.md).

CWE data retains MITRE attribution and [terms of use](https://cwe.mitre.org/about/termsofuse.html). A digest records archive bytes, not a signature or independent proof of origin.

ShellHunter and MASVS-Tool have opt-in consumers; full installed-product regression remains pending. No source is removed from MASVS-Tool before installed-package compatibility and regression tests. Future work: source sync scheduling, OSV/CVE and other public sources, SDK compatibility, optional service transports, freshness and failure handling.

## Explicit online refresh

```sh
python -m security_knowledge_core.refresh_cwe 5.0 --out /path/to/cwe.json
```

The refresh command downloads an explicitly selected release from the fixed official MITRE HTTPS archive endpoint, rejects redirects, bounds archive size, validates the internal version and publishes through the same local writer lock. It refuses downgrades relative to valid active and previous snapshots and conflicting content under the same release. Use `--sha256` with an independently obtained digest when available. A recorded hash alone is not upstream authentication. The command emits a versioned JSON result and exits 2 on failure. A scheduler can invoke it, but periodic scheduling is not yet configured. Live HTTP verification remains pending; tests use synthetic archives and a mocked transport.

## Discover and refresh the latest release

```sh
python -m security_knowledge_core.discover_cwe --out /path/to/cwe.json
```

Uses the official [CWE REST API version endpoint](https://cwe-api.mitre.org/api/v1/cwe/version), documented in the [OpenAPI specification](https://github.com/CWE-CAPEC/REST-API-wg/blob/main/openapi.json). Validates ContentVersion, skips an already installed valid release without downloading its archive again, and delegates new releases to the existing guarded refresher. The previous valid snapshot remains a version floor. A same-version check does not reauthenticate local bytes; use the explicit refresh command with an independently acquired digest for that purpose. No periodic job is installed by this command. Live upstream access remains unverified; discovery, refresh and recovery tests use mocked responses and synthetic archives.

## Shared refresh runner

Run all registered public sources once, or select specific providers:

```sh
python -m security_knowledge_core.refresh --root /path/to/snapshots --source cwe
security-knowledge CWE-79 --snapshot /path/to/snapshots/cwe.json
```

The runner uses an explicit provider registry (CWE, KEV, CAPEC and one ATT&CK domain, selected with `--attack-domain`), orders and deduplicates source selections, and emits a `knowledge-refresh-run/v1` JSON report. Exit 0 means every selected source succeeded or was unchanged; exit 2 indicates a partial or complete failure. Failures are isolated by provider. The report identifies exception classes without including private paths or response bodies. It does not replace the provider's publication and version guards.

Example cron entry (replace paths with your installed environment and private snapshot directory):

```cron
15 3 * * * /path/to/venv/bin/python -m security_knowledge_core.refresh --root /path/to/snapshots --source cwe >> /path/to/refresh.log 2>&1
```

Use an external scheduler and configure log rotation, failure monitoring and execution deadlines at deployment. No job is installed automatically. Only local POSIX publication has been tested; live upstream access, deployment and scheduler behavior remain pending. Future sources should implement the same refresh-result envelope and retain source-specific validation, not introduce separate schedulers.

## Opt-in knowledge sync

These commands are included in v0.3.0 and later. The v0.2.0 release wheel
predates this feature.

In v0.4.0, REST, MCP and Explorer launchers can use
`--sync-root ROOT` to adopt each newly verified generation between requests.
If adoption fails, the last usable generation remains active. REST and
Explorer expose `/v1/knowledge/status`; an external monitor can use
`security-knowledge sync status --root ROOT --verify --require-ok --max-age-hours 48`
and treat exit code 2 as an alert. These options do not install notifications.

In v0.5.0, an Explorer tab launched with `--sync-root` checks the served
generation while visible. A new verified generation refreshes the current
graph without restarting the server or tab. The header shows partial sync
or failed adoption, while the previous usable data remains available.

```sh
security-knowledge-explorer --sync-root /path/to/knowledge
```

```sh
security-knowledge sync run --root /path/to/knowledge
security-knowledge sync status --root /path/to/knowledge --verify
security-knowledge sync rollback --root /path/to/knowledge
security-knowledge sync schedule launchd --root /path/to/knowledge   # prints a plist; installs nothing
security-knowledge sync schedule cron --root /path/to/knowledge      # prints a crontab line
```

`sync run` is one finite run for an external scheduler, not a daemon. It calls the
shared refresh runner above for the official CWE, KEV, CAPEC and ATT&CK snapshots,
then selects one validated input per source. A fresh snapshot is used only if it
passes schema, identity, version-floor and shrink checks (more than 10% fewer
records is refused unless `--allow-shrink`). Otherwise the source keeps its last
verified input. The selected inputs are ingested into a brand-new SQLite/FTS5
database in a staging directory. Per-source counts, corpus manifests, SHA-256
digests, `PRAGMA integrity_check`, the FTS index and a lookup per source are
verified before `current` is switched atomically. `previous` keeps the
rollback generation.

Readers use `ROOT/current/knowledge.db` (and `ROOT/current/inputs/kev.json` for
KEV). Each source reports `updated`, `unchanged` or `failed`, or `unavailable`
when it has never been obtained. A failure in one source never removes the
valid data of another. OWASP MAS comes from the snapshot bundled with the
installed wheel, because there is no official upstream builder for it yet. CVE,
OSV, NVD and EPSS are listed as unsupported: Core only has online
per-identifier clients for them, not a compatible offline snapshot provider.
The sync never downloads models, never infers vulnerabilities by similarity
and sends no telemetry. The design, file layout and macOS acceptance steps are
in [docs/knowledge-sync.md](docs/knowledge-sync.md).

The sync was validated on macOS ARM64 from the installed wheel: 181 tests
passed, `pip check` was clean, a live run activated verified ATT&CK, CAPEC, CWE
and KEV snapshots alongside bundled OWASP, a second run was unchanged, and
`status --verify` plus launchd plist validation passed. Readers must restart to
pick up a newly activated generation. CVE, OSV, NVD and EPSS are reported as
unsupported for offline bulk synchronization.

## OSV advisory queries (explicit online opt-in)

```python
from security_knowledge_core.osv import query_package
result = query_package("jinja2", "2.4.1", "PyPI")
```

Adapted from MASVS-Tool's existing OSV provider (blob e4f5de8a4f41c77ae173a07119132c6db8e30afb). The SDK uses the [official OSV query protocol](https://google.github.io/osv.dev/post-v1-query/), preserves native advisory records, and handles bounded pagination. The envelope contains response-page digests, not archived raw responses or proof of origin. It returns an empty list only for a successful complete query; incomplete, conflicting or invalid responses raise AdvisoryUnavailable. The compatibility facade OSVProvider retains the existing get_vulnerabilities(package_name, version, ecosystem) signature. The package coordinates are sent to OSV only on explicit invocation: never call it for private dependencies without operator consent. A matched advisory is not proof of reachability or exploitability. No offline advisory cache, batch lookup, periodic OSV feed is implemented yet; MASVS-Tool has an opt-in OSV adapter. Tests exercise synthetic pages; live API transport remains unverified.

## CISA KEV

```sh
python -m security_knowledge_core.refresh --root /path/to/snapshots --source kev
```

```python
from security_knowledge_core.kev import KevProvider
result = KevProvider("/path/to/snapshots/kev.json").lookup("CVE-2025-12345")
```

KEV retains the original public catalog bytes, release timestamp, version and SHA-256; membership is separate from CVE existence or local exploitability. The provider validates core catalog fields and count against the [official schema](https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json), rejects duplicate CVE identities, and reuses the extracted local publication primitives. This is core-field validation, not full JSON Schema validation. Results are listed, not_listed or source_unavailable. A missing entry only means it is not listed in that snapshot. KEV is not bundled. Live HTTPS, real catalog ingestion, full suite and installed CLI runner regression remain pending; four KEV and four CWE publication tests passed with synthetic snapshots. The previous valid bytes are retained; no KEV rollback command is exposed yet.

## Offline CVE references

The CVE directory provider reads native CVE JSON 5 records directly from the `cves/` directory of an operator-provisioned [official cvelistV5 mirror](https://github.com/CVEProject/cvelistV5). It performs bounded reads, checks record identity, major schema version and publication state, and preserves native record content and SHA-256. The caller supplies a mirror revision; that label is not independently authenticated. This is core-field validation, not full CVE JSON Schema validation.

```sh
python -m security_knowledge_core.cve CVE-2024-3094 --cve-root /path/to/cvelistV5/cves --revision REVIEWED_COMMIT --kev /path/to/snapshots/kev.json
```

The optional KEV join preserves independent source statuses, including disagreements. Missing CVE files mean not_in_snapshot, not global nonexistence; invalid records or absent mirror mean source_unavailable. Published and rejected records are distinct. No network access or mirror mutation occurs during lookup. Mirror provisioning, authenticated revision pinning, bulk synchronization, full-schema validation and real-catalog acceptance remain pending. Five CVE tests and eight KEV/CWE recovery regressions passed against synthetic local data.

## NVD enrichment (explicit online lookup)

```python
from security_knowledge_core.nvd import lookup
result = lookup("CVE-2024-3094")
```

Uses the [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) cveIds parameter for a single public identifier. Native CVSS metrics, configurations and references remain unmodified. The response envelope distinguishes found, not_found (a valid complete empty response), and source_unavailable. HTTP errors, malformed or incomplete responses, mismatched record IDs and oversized payloads do not become successful empty results. The hash identifies response bytes, not a signature; raw responses are not persisted. This is core-field validation rather than full JSON Schema validation. No automatic severity choice, local exploitability claim, batch sync, API key handling or rate-limit retry policy is provided. Five focused NVD tests and thirteen existing CVE/KEV/publication tests passed on an isolated Python checkout using synthetic data. Live API and full installed-package regression remain pending.

## FIRST EPSS (explicit online lookup)

```python
from security_knowledge_core.epss import lookup
result = lookup("CVE-2024-3094", on_date="2026-01-01")
```

Uses the [official FIRST EPSS API](https://api.first.org/epss/) for an exact public CVE identifier, optionally for a specific historical date. Preserves original decimal probability and percentile strings, score date and SHA-256 of the response. Scores and percentiles are bounded to [0, 1]. Missing scores are not_scored, not zero; network, invalid and incomplete responses are source_unavailable. A probability is a prediction for exploitation activity over the next 30 days, not CVSS severity or KEV membership. API version is not EPSS model version. No bulk download or local score cache is implemented; use the official daily feed for future bulk synchronization. Five EPSS tests and eighteen existing CVE, KEV, NVD and publication tests passed in an isolated Python 3.13.5 checkout with simulated responses. Live HTTPS and full installed-package validation remain pending.

## Composed vulnerability profile

```sh
python -m security_knowledge_core.profile CVE-2024-3094 --cve-root /path/to/cvelistV5/cves --kev /path/to/snapshots/kev.json
```

Add `--online` to explicitly query NVD and FIRST EPSS with the public CVE identifier. Without that option neither online provider is invoked. The versioned profile preserves native CVE, KEV, NVD and EPSS responses independently, extracts structured CWE relationships with source attribution, and resolves each distinct CWE once through the existing provider. Unavailable sources are not replaced with negative results. No composite risk score or inferred vulnerability confirmation is generated. OSV package lookup remains separate; an optional local record set can now enrich the profile with explicit CVE aliases. Three profile tests and twenty-three previous tests passed in an isolated Python checkout with synthetic records and mocked CWE/online lookups. Full-package and real-source acceptance remain pending.

## Scoped OSV alias lookup

Add `--osv-records /path/to/public-osv-records.json` to the profile command. The file is an operator-provided JSON array of native public OSV records, limited to 32 MiB and 10,000 records. It is not an official global OSV feed. The provider indexes explicit CVE IDs and aliases, preserves withdrawn advisories and original record fields, deduplicates identical records, rejects conflicting identities, and never interprets related as alias. It records the supplied bytes' SHA-256 and record count, but does not attest upstream origin. The result distinguishes found, not_in_snapshot, source_unavailable and, when not selected, not_requested. A missing alias is not global absence. No private package coordinates are retained or transmitted by this provider. Bulk official-feed ingestion, persistent indexing and full-schema validation remain pending. Four new tests and 26 previous regression tests passed in the isolated checkout using synthetic inputs.

## CAPEC reference provider

```python
from security_knowledge_core.capec import CapecProvider
from security_knowledge_core.contracts import ReferenceQuery
provider = CapecProvider("/path/to/capec_latest.zip")
pattern = provider.lookup(ReferenceQuery(identifier="CAPEC-1"))
related = provider.related_patterns("CWE-79")
```

Uses the operator-provisioned [MITRE CAPEC XML archive](https://capec.mitre.org/data/downloads.html) and existing reference contracts. Reads one bounded UTF-8 XML document without extracting ZIP members, rejects DTD/entity declarations and duplicate identifiers, retains archive SHA-256 and catalog revision/date, and builds a reverse index from explicit Related_Weakness/CWE_ID fields. Deprecated patterns remain visible with their original lifecycle status. Categories and views are not treated as attack patterns. A relation is a documented association, not a local exploitability verdict. This is a core-field projection, not complete XSD validation or full CAPEC content ingestion. The provider does not install a scheduler, fetch automatically, or authenticate operator-supplied archive origin. Four CAPEC tests plus thirty existing tests passed in the isolated checkout using synthetic inputs. Official archive download was attempted but unavailable in the test environment; real-catalog acceptance and full-package regression are pending.

## MITRE ATT&CK technique references

```python
from security_knowledge_core.attack import AttackProvider, reference_id
from security_knowledge_core.contracts import ReferenceQuery
provider = AttackProvider("/path/to/mobile-attack.json", revision="REVIEWED_RELEASE")
result = provider.lookup(ReferenceQuery(identifier=reference_id("T1059.001")))
```

Reads a selected local [ATT&CK STIX 2.1 bundle](https://github.com/mitre-attack/attack-stix-data), projects technique titles, platforms, lifecycle status, and explicit subtechnique-of edges, and hashes the original bundle. The reversible ATTACK-T1059-001 representation preserves the existing reference query schema. CAPEC now projects explicit ATTACK taxonomy mappings as taxonomy_mapping edges, not equivalence. Mapping fit is not yet projected. Only techniques from one selected bundle are loaded; tactics, mitigations, procedures, multi-domain merge, full STIX schema validation, authenticating the supplied revision, CLI routing and official-bundle acceptance are pending. Four new tests and 34 available regression tests passed in an isolated Python checkout using synthetic bundles. No live download is required for lookup.

## OWASP MAS public references

The in-development v0.7.0 bundle contains 630 public nodes and 905 explicit
edges projected directly from pinned official [MASVS](https://github.com/OWASP/masvs),
[MASWE](https://github.com/OWASP/maswe) and [MASTG](https://github.com/OWASP/mastg)
archives. It uses stable MASWE v1 IDs. The projection records each source
commit, archive digest, license, generation time and exact record URL. Older
v0.6.x artifacts contained a 666-node export from MASVS-Tool with pre-v1
MASWE IDs; do not combine their identifiers with the new snapshot by string
equality. The [source policy](SOURCE_POLICY.md) records exact pinned commits.
Product findings and inferred relations remain outside the Core.

![Official OWASP MASWE reference and sourced control relation in the installed Explorer](docs/images/owasp-official-explorer-macos.png)

The screenshot is from the installed v0.7.0 candidate wheel on macOS ARM64;
the [acceptance record](benchmarks/2026-12-17-official-owasp-provenance.json)
contains the exact validation scope.

```python
from security_knowledge_core.owasp import OwaspProvider
from security_knowledge_core.contracts import ReferenceQuery
result = OwaspProvider().lookup(ReferenceQuery(identifier="MASWE-0069"))
```

Run `security-knowledge sync run --root ROOT --source owasp` with the optional
`[sync]` extra to discover official release/commit revisions and refresh the
snapshot. Identical revisions avoid archive downloads. Publication validates
source identities and relationship endpoints and preserves the prior valid
snapshot on failure. The base SDK performs no automatic network access.

## Unified offline reference registry

```sh
security-knowledge CWE-79
security-knowledge MASWE-0069
security-knowledge CAPEC-1 --capec-archive /path/to/capec.zip
security-knowledge ATTACK-T1059-001 --attack-bundle /path/to/enterprise-attack.json
```

The SDK's registry.ReferenceRegistry routes reserved reference namespaces to explicit providers; build_registry composes bundled CWE and OWASP, and optional local CAPEC and ATT&CK sources. It rejects private scope, mismatched response identifiers, and silent fallback. The existing --snapshot CWE option, --schema and reference response contract remain compatible. CVE, KEV, NVD, EPSS and OSV retain their native result contracts and profile composition; they are not coerced into a generic reference record. No network request occurs through the default registry. Six new registry tests and sixty available existing tests passed together in a reconstructed local checkout (66 total); test_cwe.py requires the bundled snapshot and was not run. Bundled dataset installation and complete regression are still pending. No distribution/license claim is made.

## Persistent reference graph (initial storage port)

```python
from pathlib import Path
from security_knowledge_core.capec import load_catalog
from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.contracts import ReferenceQuery
records, _, _ = load_catalog("/path/to/capec.zip")
store = SQLiteGraphStore(Path("public-knowledge.db"))
store.replace_source("capec", records.values())
result = store.neighbors(ReferenceQuery(identifier="CWE-79"))
```

Use a dedicated trusted local database path. GraphStore is the storage port; SQLiteGraphStore is the first implementation, with schema version 1 and no new runtime dependency. Source replacement is a transaction over an explicitly supplied complete reference projection. It rejects empty replacements, unknown namespaces, private-scope records and relationships outside reserved reference namespaces. Explicit incident assertions retain their originating record and provenance, including when an endpoint has not yet been loaded. Multiple assertions are preserved; neighbor queries are bounded. A missing record in a loaded source means absent from that supplied projection, not proof of global absence. The store is a rebuildable index, not an evidence repository. Automated imports for all reference sources, CVE/profile graph projections, freshness/version policy, multi-hop traversal, search, and distributed adapters remain pending. Five graph tests and 66 existing tests passed together in a reconstructed checkout (71 total, 0.148 seconds). The CAPEC loader round-trip used a synthetic archive; bundled catalog acceptance remains pending.

## Offline reference graph ingestion

```sh
python -m security_knowledge_core.ingest --db public-knowledge.db
python -m security_knowledge_core.ingest --db public-knowledge.db --source capec --capec-archive /path/to/capec.zip
```

The default selection imports CWE and OWASP from bundled snapshots or explicit overrides, plus CAPEC and ATT&CK if their local files are configured. Repeat --source to restrict the selection. Existing source loaders are reused; OWASP structured CWE mappings become attributed maps_to_cwe assertions in the graph projection. Each source replacement is independently transactional. The report distinguishes ok, partial and failed, and exits 2 on partial or complete failure. This is explicit offline ingestion, not scheduled synchronization, and does not check version monotonicity or freshness. Native CVE and advisory projections remain outside this initial reference graph. Four new tests plus 71 existing tests passed in the reconstructed checkout (75 tests, 0.240s); all four loaders were exercised with synthetic inputs. Full bundled-catalog acceptance remains pending.

## Public vulnerability observation history

```python
from pathlib import Path
from security_knowledge_core.observations import SQLiteObservationStore
store = SQLiteObservationStore(Path("public-observations.db"))
# profile is an existing vulnerability_profile(...) result from trusted public sources
receipt = store.ingest_profile(profile)
history = store.history(profile["identifier"], "epss", limit=10)
```

The separate ObservationStore port retains attributed native CVE, KEV, NVD, EPSS and scoped OSV alias responses. Accepted source envelopes are validated and written in one transaction, with canonical JSON digests for deduplication, independent of the original source digest. Unavailable and unrequested sources are reported without replacing stored observations. Unattributed CVE absence is skipped. History uses insertion-order cursor pagination, not source release chronology; no latest/current-data claim is made. The application ID guards against opening an unrelated existing database. Inputs must be trusted public provider results; digest format checks do not authenticate upstream content. The store is append-only through its API, not tamper-proof storage. Four new integration tests and 75 existing tests passed in the reconstructed checkout (79 total, 0.239 seconds), using synthetic sources. This does not persist raw upstream bytes, bulk-import entire catalogs, build CVE graph edges, or implement freshness selection. Full package acceptance and production scale, retention, aggregate response byte limits and consumer integration remain pending.

## Cross-store vulnerability context

```python
from pathlib import Path
from security_knowledge_core.context_graph import vulnerability_context
from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.observations import SQLiteObservationStore
context = vulnerability_context("CVE-2024-3094",
    graph=SQLiteGraphStore(Path("public-knowledge.db")),
    observations=SQLiteObservationStore(Path("public-observations.db")), depth=3)
```

The read-only composition uses the most recently received stored CVE, KEV and NVD observations to extract structured CWE assertions, then follows incident public reference edges breadth-first. It retains original direction, assertion provenance, input observation sequences and digests, and unresolved endpoint status. The CVE root denotes a query, not verified CVE existence. Limits bound depth (1–5), nodes (1–500), assertions (1–1000) and per-node neighbors (1–100). Truncated indicates a node, edge or neighbor budget was exceeded; depth_limit separately defines the intentional traversal boundary. The result describes independent reads, not an atomic cross-store snapshot. Most recently received does not mean newest source release; stale inputs, rejected CVEs and conflicting source assertions must not be interpreted as confirmed local applicability. No inference of exploitability, transitive equivalence or attack sequence is made. Four new tests and 79 existing available tests passed together in the reconstructed checkout (83 tests, 0.329 seconds). Full bundled-data acceptance, explicit as-of selection, consistency under concurrent refresh, aggregate byte limits and public CLI/API exposure remain pending.

## Indexed lexical reference search

The SQLite graph schema v2 adds an FTS5 index over reference identifiers, titles, statements and categories. Migration backfills existing records; insert/delete triggers maintain index consistency in the same source replacement transaction. SQLite must support FTS5 and JSON functions. Search uses read-only connections, literal token conjunctions, bounded inputs and optional source filtering. BM25 scores are lexical ranks (lower is better), not confidence or severity. The ReferenceSearch port leaves other index implementations possible. Semantic retrieval, hybrid ranking, CVE/advisory search and benchmark evaluation remain pending. Tests cover migration, rollback, literal query syntax and read-only behavior; run the suite before production use.

```python
from pathlib import Path
from security_knowledge_core.search import SQLiteReferenceSearch
results = SQLiteReferenceSearch(Path("public-knowledge.db")).search("SQL injection", limit=10)
```

## Optional local Knowledge Explorer (development preview)

Open a bounded, interactive reference graph without a separate Node build or CDN.
Install the development wheel, ingest an explicit local graph, then launch:

```sh
python -m security_knowledge_core.ingest --db public.db
security-knowledge-explorer --db public.db
```

Open http://127.0.0.1:8765/. The launcher opens the graph read-only. Search is
lexical by default; use an approved local BGE model explicitly for semantic and
hybrid modes (install the existing benchmark extra):

```sh
HF_HUB_OFFLINE=1 security-knowledge-explorer --db public.db --model-dir LOCAL_MODEL --embedding-cache vectors.db
```

The cache is a separate, optional writable file. Graph views are bounded to 120
nodes and 300 documented assertions; the UI initially asks for 80 nodes. The
overview samples connected references; use search to open other references.
The neighborhood is a bounded breadth-first view. Unresolved endpoints and
native advisory data outside the reference graph are not fabricated. The
inspector uses the existing lookup contract. Search results are not inferred
graph edges. Node positions and animated particles are for navigation, not
severity, semantic distance, or live attack telemetry.

The Explorer projects three-dimensional positions and renders the graph using
WebGPU when the browser provides a suitable adapter. WebGL 2 and Canvas remain
automatic compatibility fallbacks. Rotate, pan, zoom, switch 2D/3D, filter
visible families, inspect nodes and export the visible subgraph. No automatic
model download is required. The ordinary REST and MCP launchers do not expose
Explorer.

### Explorer catalog navigation

The overview samples reference families round-robin, prioritizing connected
references within each family. The sidebar shows shown/indexed counts from
the same SQLite snapshot. Select a family to browse it, or open any reference
and choose a neighborhood depth (1–6). The graph endpoint also accepts depth 0
for a single reference. The minimap lets you recenter a zoomed or panned view;
Fit graph returns all visible nodes to the viewport.

Since v0.6.1, each family counter spells out references shown in the current
bounded graph and references indexed in the current local snapshot. For example,
`14 shown · 867 indexed` does not mean 853 records are missing. The indexed
number is not a claim that every upstream object is imported. Search and family
navigation can access references outside the overview sample.

Show all restores hidden families; from a focused family or reference it returns
to the full overview. When every family is hidden, the graph offers a visible
recovery button. The inspector explains each source assertion and exposes its
source and revision. An optional two-step Evidence trail selects an actual link
in the current bounded view and guides the user through both references. It
does not create relationships, risk scores or conclusions about product impact.

Cluster view collapses visible references by their identifier family. Cluster
lines count documented assertions in the displayed subgraph; they are not
new knowledge relationships, and JSON export always contains original nodes
and assertions. Family views can have no edges (for example the bundled CWE
names alone); expanding individual references can reveal cross-family links.
Animation can be paused; a paused idle scene does not redraw. No additional
frontend dependencies were introduced.

### Modern GPU renderer

The distribution includes a local Three.js 0.187.0 module using WebGPURenderer.
Auto prefers WebGPU on a suitable non-emulated adapter, then WebGL 2, then
Canvas. Manual backend controls are under Graphics for diagnosis. The graph uses
the selected backend for nodes, connections and particles, with a Canvas overlay
for labels and interaction. The view state, selection, minimap and exported references
remain independent of the graphics backend. Assets and third-party license
are bundled in the wheel; the browser needs no CDN. Only maintainers rebuilding
the bundle need Node and npm:

```sh
npm ci --prefix explorer_frontend
npm run build --prefix explorer_frontend
```

The exact dependency versions and integrity hashes are locked. Browser smoke
can be reproduced with optional Playwright and a provisioned Chromium:

```sh
python -m benchmarks.explorer_browser --mode auto
```

See [browser acceptance](benchmarks/2026-12-16-explorer-browser.json) and
[actual WebGL screenshot](benchmarks/explorer-webgl-preview.jpg).
Hardware WebGPU acceptance and larger graph measurements remain distinct
from the software-renderer smoke test.

### v0.2.0 macOS ARM64 acceptance

The Explorer's final Mac acceptance is recorded in
[`benchmarks/2026-12-16-explorer-macos-arm64.json`](benchmarks/2026-12-16-explorer-macos-arm64.json).
Chrome 158 on Apple M4 Pro selected WebGPU with an Apple Metal 3 adapter
(`fallback=false`), created a real `GPUDevice`, and rendered the bounded 120-node
scene with no page errors. Forced WebGL 2 and Canvas also passed the same
interaction, export and navigation checks. The real CVE-2024-56337 context
preserved its documented CWE-367 relation. The installed wheel passed 151 Python
tests, 4 JavaScript tests and `pip check`; the frontend bundle rebuilt from the
lockfile. Safari was not automated because the local browser-control helper was
unavailable, so no Safari result is claimed.

### Advisory context and whole catalog view

Cluster mode in the unfiltered overview now summarizes all catalog families
and their attributed assertions with resolved endpoints, even though the
interactive reference scene remains bounded to 40/80/120 nodes. Cluster
connections are aggregate counts; the export button explicitly exports the
reference sample, not a synthetic graph of new relationships.

To explore a native CVE context, explicitly import a public profile already
produced by the existing profile SDK and configure the separate observation
database:

```sh
security-knowledge-observe --db observations.db --profile public-profile.json
security-knowledge-explorer --db public.db --observations-db observations.db
```

Search an exact CVE identifier. The context uses the existing cross-store
traversal (independent reads, most recently received per source, not source
freshness). It preserves reported CWE relations and explicit OSV aliases,
and shows native source status, provenance, NVD CVSS vectors/scores, KEV
dates and EPSS values where recorded. No observations means no_observation;
it does not imply nonexistence or non-exploitability. No new network calls,
private project reports, inferred edges or version applicability decisions
are introduced. Both graph and observation databases are read-only in the
Explorer; profile import is a distinct explicit write operation.

For a synthetic scale check (not public-data acceptance):

```sh
python -m benchmarks.explorer_scale --records 9000 --repeats 10
```

See [advisory acceptance](benchmarks/2026-12-16-explorer-advisory.json) and
[scale report](benchmarks/2026-12-16-explorer-scale.json). Full native-feed
ingestion and global native advisory search are separate from this bounded
CVE context.
