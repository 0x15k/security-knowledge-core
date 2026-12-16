# Architecture

Target: Capability-Driven Composable Architecture, local-first and distribution-optional.

The core owns public references and their provenance. It must not import MASVS-Tool, ShellHunter, device engines, private project stores or model clients. Public standards can be reused without centralizing product-specific policy or evidence.

## Existing implementation

`contracts` defines the unchanged versioned reference schema (including mobile-domain wire compatibility). `cwe` implements the public reference provider and snapshot validation. `sync_cwe` adapts the existing archive builder and rollback implementation. `cli` is a thin composition boundary. Only CWE lookups are implemented. Existing MASVS mobile overlays remain owned by that product.

## Source lineage

- `contracts.py`: MASVS-Tool backend/app/knowledge/contracts.py, blob fb859eee0e4f79680f9136c6b71b51e1e975e3bc.
- `data/cwe_names.json`: MASVS-Tool backend/data/cwe_names.json, blob 22a9eb28623ebd1d45d01d0dfcb0675048ffc13a.
- `sync_cwe.py`: adapted from MASVS-Tool scripts/build_cwe_names.py, blob b8a09cce344905374de2237382b72ab082b50e1c.
- Source revision: bddeaf832dc701a7047eefdbf96431fb26865844.

## Migration gate

1. Verify independent installation and package data.
2. Prove reference parity for six ShellHunter CWE identifiers and the full existing catalog.
3. Migrate MASVS-Tool CWE provider via its existing capability port; preserve its graph and API contract.
4. Add a ShellHunter consumer of the independent contract, not of MASVS-Tool.
5. Remove duplicate implementations only after both consumers pass regression tests and rollback is available.

No API server is necessary for local use. HTTP/MCP can be optional adapters after the SDK is stable. Automated source refresh must validate and stage snapshots before publication and never replace a valid snapshot on fetch failure. Shared public references are not confirmation of vulnerabilities.

## Refresh orchestration

`refresh` is a one-shot composition boundary over registered source refresh functions. The external scheduler owns timing and process lifetime; each provider owns its publication, version semantics and recovery. No daemon, network service or second storage engine is introduced. Currently only CWE is registered; failure isolation across multiple sources is tested with synthetic providers. The local publication lock does not imply distributed scheduling or exactly-once execution.
