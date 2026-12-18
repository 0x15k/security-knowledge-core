# Source and provenance policy

Security Knowledge Core consumes public records from their primary publishers.
Its own databases and snapshots are caches of those records. Exports from a
downstream product, including MASVS-Tool, are never an upstream knowledge source.

## Required evidence for every imported snapshot

Each new bulk importer must record the publisher, canonical URL, exact release
or commit, retrieval time, source-byte SHA-256, record count, and validation
result. The current OWASP projection records these fields for its three source
archives; older adapters may have narrower metadata and must not be described
as meeting this gate without inspection. A new generation is published only
after source-specific identity and schema checks,
reference integrity checks, database integrity checks, and rollback protection.
On failure, the previous verified generation remains available and the failed
source is reported. A prior snapshot must not be presented as current upstream
content. Reused identifiers across releases require a documented migration;
records from incompatible revisions must not be joined by identifier alone.

The graph stores only relationships asserted by a cited source. A path through
two explicit edges may be displayed as a path, never promoted to a direct
assertion. Semantic similarity, CVSS classification, EPSS probability, KEV
membership, aliases, and evidence of product impact remain distinct concepts.
An unqueried or unavailable advisory source is not evidence of absence.

## Publisher inventory

| Family | Primary publication | Core mode | Required boundary |
| --- | --- | --- | --- |
| CWE | [MITRE CWE XML](https://cwe.mitre.org/data/downloads.html) | Versioned local taxonomy snapshot | Names, IDs, explicit CWE relationships only |
| CAPEC | [MITRE CAPEC archive](https://capec.mitre.org/data/downloads.html) | Versioned local taxonomy snapshot | CAPEC assertions retain source revision |
| ATT&CK | [MITRE ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data) | One selected domain and release | Technique IDs and explicit STIX relationships only |
| MASVS | [OWASP MASVS](https://github.com/OWASP/masvs) | Official release archive | Controls retain release and source hash |
| MASWE | [OWASP MASWE](https://github.com/OWASP/maswe) | Official release archive | Stable v1 IDs must never be joined to beta IDs by string equality |
| MASTG | [OWASP MASTG](https://github.com/OWASP/mastg) | Official commit archive | Tests, demos and best practices use their source metadata |
| CVE | [CVE List JSON 5](https://github.com/CVEProject/cvelistV5) | Native CVE input; bulk sync pending | CNA assertions stay distinct from NVD analysis |
| OSV | [OSV data dumps](https://google.github.io/osv.dev/data/) | Native advisory query; bulk sync pending | Ecosystem scope and withdrawn state preserved |
| NVD | [NVD JSON 2.0 feeds](https://nvd.nist.gov/vuln/data-feeds) | Native observation query; bulk sync pending | CVSS and CPE are attributed NVD statements |
| CISA KEV | [CISA KEV feed](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Versioned local feed | Membership is a sourced observation, not inferred exploitation |
| EPSS | [FIRST EPSS data](https://www.first.org/epss/data) | Dated probability query; bulk sync pending | Score date and model provenance retained |

## How to establish provenance before making a claim

1. Name the exact record ID, publisher, release/commit or score date, and
   canonical record URL. For OWASP, inspect the node in
   `security_knowledge_core/data/owasp_mas.json` and its repository entry in
   `meta.sources`; the archive SHA-256 refers to the downloaded archive bytes.
2. For a graph relationship, cite its direction, relation type, declaring
   record (`asserted_by` in GraphStore), and that record's source revision.
   Navigation exposes incoming links too; their presence on a target node
   does not mean the target publisher independently asserted them.
3. State whether a count is **shown in the bounded Explorer view**,
   **indexed in the local snapshot**, or **published upstream**. None of
   these counts can be substituted for another. An old local snapshot must
   be labeled by its actual revision.
4. For CVE/advisory context, state which sources were queried successfully.
   Preserve `source_unavailable`, `not_requested`, `not_in_snapshot` and
   source-specific empty results as different states. Do not turn an OSV
   alias or a semantic hit into a vulnerability finding.

To refresh the implemented local bulk sources, install the optional sync
dependencies, run a one-shot sync, then verify the active generation:

```sh
python3 -m pip install 'security-knowledge-core[sync]'
security-knowledge sync run --root "$ROOT"
security-knowledge sync status --root "$ROOT" --verify
```

`ROOT` is an operator-selected data directory. Scheduling is a separate,
explicit choice; see [knowledge sync](docs/knowledge-sync.md). A sync result
reports each source as updated, unchanged, failed or unavailable and lists
unsupported bulk families. Check those statuses and the active generation's
source revisions before describing the knowledge as current. The optional
Explorer is read-only and never initiates a refresh.

## Release gate

The published v0.6.0 wheel and the v0.6.1 commit contain an OWASP projection
exported from MASVS-Tool using pre-v1 MASWE. `MASWE-0069` has a different
meaning in the official v1 catalog. Those artifacts are historical for OWASP
data. The in-development v0.7.0 projection is built only from pinned official
MASVS, MASWE and MASTG archives. It cannot be called accepted until the clean
installed wheel, live sync, source-link checks and browser consumer pass.

The current v0.7.0 bundle pins MASVS v2.1.0 at
`8e133d09f4140518ed04cc254b18be9ff4990ffc`, MASWE v1.0.0 at
`308b82b4bbe29166934fb5a621b40471cfea61db`, and MASTG at
`da1333837c23fa3b3d334d5d18b446426c53f754`. Their archive hashes,
exact per-record source links, and projection time are in
`security_knowledge_core/data/owasp_mas.json`. The official release/commit
archive is downloaded once per changed revision; local parsing projects only
documented controls, weaknesses, tests, demos, best practices and explicit
links. There is no page-by-page scraping, downstream graph export, model
generated relationship, or inferred reverse edge. The test cases
`MASTG-TEST-0250 → MASWE-0034`, `MASWE-0069 → MASVS-PRIVACY-2`, and
`MASTG-TEST-0017 → MASVS-AUTH-2` guard revision coherence and legacy direct
control mappings. The CC BY-SA 4.0 attribution is present in the pinned
MASVS `README.md` and `Document/02-Frontispiece.md`, MASWE `README.md`, and
MASTG `README.md`. The projection is derived from those documents and keeps
their attribution and license URI. Graph ingestion attributes each directed
edge only to its declaring source record, even though lookup exposes the
same incident edge at both endpoints for navigation.

The remaining advisory families have native query or observation contracts.
Bulk synchronization for a family is claimed only after its official feed,
incremental update rules, size bounds, and source-specific verification are
implemented and tested. A successful taxonomy sync does not imply that every
advisory family was refreshed.

The per-family implementation work and acceptance tests for CVE, OSV, NVD
and EPSS are listed in [ROADMAP.md](ROADMAP.md#pending-native-bulk-sources).
Their publisher feeds have different update and licensing rules; they are
not one generic JSON download task. New knowledge families outside the
current inventory must pass the same publisher, license, identity, revision
and relationship review before being described as supported.
