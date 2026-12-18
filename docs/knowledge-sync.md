# Opt-in knowledge sync

`security-knowledge sync` keeps a local copy of the public reference knowledge
up to date from official sources. It is opt-in and runs once per invocation.
An external scheduler (launchd or cron) decides when it runs. The SDK stays a
library: importing it never starts a background process, and
`python -m security_knowledge_core.refresh` (refresh once) remains the base API
that the sync builds on.

## Sources

| Source | Official origin | How the sync treats it |
| --- | --- | --- |
| CWE | `cwe-api.mitre.org` version endpoint, then `cwe.mitre.org/data/xml/cwec_v{version}.xml.zip` | Refreshed by the existing discover/refresh pair |
| CAPEC | `https://capec.mitre.org/data/archive/capec_latest.zip` | New guarded refresher (`refresh_taxonomy.refresh_capec`) |
| ATT&CK | `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json`, then the exact release URL it lists | New guarded refresher (`refresh_taxonomy.refresh_attack`); one domain per root (`enterprise` by default) |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Existing refresher; copied into each generation as `inputs/kev.json` |
| OWASP MAS | Official MASVS/MASWE releases and MASTG commit archives | Refreshed as one validated, revision-coherent projection; requires the `[sync]` extra |
| CVE, OSV, NVD, EPSS | Official bulk feeds are listed in [source policy](../SOURCE_POLICY.md) | Reported as `unsupported` for bulk sync until their independent native importers are implemented; existing query/observation contracts remain available |

Every download goes to one fixed HTTPS URL, rejects redirects and has a size
limit. The only request header that identifies the client is
`User-Agent: security-knowledge-core/<version>`. No model files are ever
downloaded, and nothing is sent anywhere else.

## Validation before anything is published

- **CAPEC:** a single bounded XML file inside the zip, with no DTD or entities. The root must be `Attack_Pattern_Catalog` in the `http://capec.mitre.org/capec-3` namespace with `Name="CAPEC"`, and `Version` must be numeric. Every attack pattern is parsed by the same loader the reader uses. The sync refuses an older version than the active or previous snapshot, and different XML under the same version. Byte-different zips with identical XML count as unchanged.
- **ATT&CK:** the release is selected from MITRE's index for the pinned collection id of the chosen domain (`enterprise`, `mobile` or `ics`). Pre-release versions such as `11.2-beta` are skipped, and the release URL must be exactly the expected path. The bundle must contain exactly one `x-mitre-collection` object with the pinned id, STIX 2.1, and an `x_mitre_version` equal to the index version. Downgrades and changed bytes under the same version are refused.
- **CWE and KEV:** existing validators, version floors and conflict checks.
- **OWASP MAS:** discover stable MASVS and MASWE release tags and the MASTG website-source commit; pin each to a 40-character commit. Parse bounded official archives locally, validate IDs and all edge endpoints, reject a MASWE beta revision or an older release, and publish only a coherent projection. Identical revisions skip archive downloads. The snapshot records archive digests, exact source links, revisions and licensing. It does not import MASVS-Tool data.

Each refresher validates the download in a temporary directory beside its
destination before publishing it atomically. It keeps the previous valid file
as `<file>.previous`.

## Generation build

```
ROOT/
  sources/            official snapshots (+ .previous) written by refresh once
  generations/<id>/   immutable: inputs/, knowledge.db, manifest.json (read-only files)
  current  -> generations/<id>
  previous -> generations/<id>
  state/last-run.json, state/rollback-hold.json
  sync.lock
```

1. Take the root lock without waiting. If another run holds it, report `busy` and exit 3.
2. Run the refresh providers. A provider failure is recorded and does not stop the others.
3. Choose an input for each source, in this order: the fresh snapshot, the input of the current verified generation, the `.previous` copy, then the bundled snapshot (CWE and OWASP only). A fresh snapshot is rejected and the source is marked `failed` when it is invalid, older than the active input, or has more than 10% fewer records than the active input (`--allow-shrink` lifts the last check).
4. If the inputs, the builder version, the graph schema and the ATT&CK domain all match the active generation, nothing is built and every source reports `unchanged`.
5. Otherwise, copy the inputs into a staging directory and ingest them into a **new** SQLite/FTS5 database. Then check:
   - each source's ingest count matches its validated count;
   - per-source and whole-corpus manifests are present;
   - `PRAGMA integrity_check` and `foreign_key_check` pass;
   - the FTS row count equals the record count;
   - a lookup and an FTS query succeed for one record per source;
   - CAPEC and ATT&CK provenance digests equal the input digests.
6. Write `manifest.json` (`knowledge-sync-generation/v1`), rename the staging directory into `generations/`, then replace `previous` and `current` atomically. The generation is verified again through `current`; if that fails, `current` is restored.
7. Prune old generations, always keeping `current`, `previous` and the newest `--keep` generations (3 by default).

Each source then reports `updated`, `unchanged` or `failed`. A source that has
never been obtained reports `unavailable`, for example CAPEC on an offline
first run. The run status is `ok`, `partial` (some source failed but valid
data is served), `failed` (no new generation could be activated, and the
previous one stays in place), `held` or `busy`. The exit code is 0 for `ok`, 3
for `busy` and 2 otherwise.

## Rollback

`security-knowledge sync rollback --root ROOT` verifies the previous
generation, then swaps `current` and `previous`. It records the fingerprint
of the content it rolled back. Later runs report `held` and keep serving the
rolled-back-to generation until upstream publishes different content.

## Readers

Point readers at `ROOT/current/knowledge.db`, for example:

```sh
security-knowledge-explorer --db ROOT/current/knowledge.db
python -m security_knowledge_core.transport rest --db ROOT/current/knowledge.db
```

Readers resolve the path when they start and keep using that generation.
Restart them after a sync to pick up new data. Do not leave a reader running
for longer than `--keep` syncs, because pruning can remove its generation.

Version 0.4.0 adds `--sync-root ROOT` to REST and Explorer.
The live reader verifies each new generation and switches lookup, search and
graph readers together. MCP adopts a new generation between tool calls.
An invalid candidate leaves the last usable generation active. The loopback
`/v1/knowledge/status` route reports the served generation, adoption error,
last sync result and elapsed seconds. An external monitor may run
`security-knowledge sync status --root ROOT --verify --require-ok --max-age-hours 48`;
it exits 2 on unavailable, failed or stale state. It sends no notification.

With v0.5.0, an Explorer tab launched using `--sync-root ROOT` polls this
status while visible and reloads its current graph view when the served
generation changes. The browser never starts a sync or writes data. Source
filters, cluster view and selection are kept when still applicable.

## Scheduling (printed, never installed)

The v0.3.0 wheel includes this command. Run one sync first so `ROOT/state`
exists before launchd opens its log paths. Install the wheel in a durable
virtual environment; a job generated from a temporary environment will stop
working when that environment is removed.

```sh
python3 -m pip install 'security-knowledge-core[sync]'
security-knowledge sync schedule launchd --root ~/Library/Application\ Support/security-knowledge > ~/Library/LaunchAgents/local.security-knowledge.sync.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.security-knowledge.sync.plist

security-knowledge sync schedule cron --root /srv/security-knowledge   # add the printed line with crontab -e
```

The command uses the absolute path of the interpreter that printed it. The
launchd job runs at low priority once per `--interval` seconds (default one
day, minimum one hour). It does not run at load and has no KeepAlive. Static
examples with placeholders are in `deploy/launchd/` and `deploy/cron/`.

## What was verified where

The cloud session that wrote this feature could reach GitHub but not
`cwe-api.mitre.org`, `capec.mitre.org` or `www.cisa.gov`. It verified:

- the ATT&CK refresher live against MITRE's index and the official Enterprise
  20.1 (867 techniques) and Mobile 20.1 (190 techniques) bundles;
- a full sync that served bundled CWE and OWASP while CWE, CAPEC and KEV
  downloads failed (`partial`, with data kept).

CAPEC, CWE and KEV downloads are covered by tests with official-format
fixtures and mocked transports.

### macOS acceptance for a local agent

Run on the Mac from a clean checkout of `dev`. Record every command and result.

```sh
python3 -m pip wheel . --no-deps --wheel-dir "$W"
python3 -m venv "$V" && "$V/bin/pip" install "$W"/security_knowledge_core-*.whl'[sync]'
mkdir -p "$T" && cp -R tests "$T/" && cd "$T"
"$V/bin/python" -m pip check
"$V/bin/python" -m unittest discover -s tests -q
R=$(mktemp -d)/knowledge
"$V/bin/security-knowledge" sync run --root "$R"          # expect ok if all configured publisher feeds are reachable
"$V/bin/security-knowledge" sync run --root "$R"          # expect ok: all unchanged, no new generation
"$V/bin/security-knowledge" sync status --root "$R" --verify
"$V/bin/security-knowledge" sync schedule launchd --root "$R" | plutil -lint -
"$V/bin/python" -m security_knowledge_core.transport rest --db "$R/current/knowledge.db" --port 8799 &
curl -s http://127.0.0.1:8799/v1/references/CAPEC-66; kill %1
```

Counts depend on the publisher releases retrieved. The v0.7.0 bundled OWASP
projection contains 630 references from stable MASWE v1. Check the exact
source revisions and per-family counts in the generation manifest; do not
use historical counts as permanent acceptance thresholds.
If python.org Python fails TLS on macOS, run its `Install Certificates.command`.
Do not disable verification. Installing the launchd job is optional and is the
operator's decision; the acceptance only needs `plutil -lint` to pass.
