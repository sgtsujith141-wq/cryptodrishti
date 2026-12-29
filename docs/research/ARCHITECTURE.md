# Architecture

This describes the code as it is on the `research/hardening` branch. Every
box in the diagrams below is a real module or function; file and line
references are in CODE_WALKTHROUGH.md, generated from the source.

## 1. One pipeline, three front doors

CryptoDrishti has three entry points: the web console (`app/api.py`), the
command line (`app/cli.py`, installed as `cryptodrishti`) and the demo
launcher (`run.py`). Before this branch the CLI ran the source sensor on its
own and skipped everything after it (audit A-01). All three now call the same
functions in `app/orchestrator.py`, so a scan from any of them produces the
same inventory (`tests/test_cli_parity.py`). Two further entry functions,
`scan_github()` and `scan_endpoints()`, serve the GitHub-repository and
live-endpoint target kinds from the console and API; the first acquires one
commit into a temporary directory and then calls `scan_target()` itself
(REMOTE_AND_ENDPOINT_TARGETS.md).

```mermaid
flowchart LR
    UI["Web console<br/>app/web/*"] -->|POST /api/scan| API["app/api.py"]
    CLI["cryptodrishti scan<br/>app/cli.py"] --> ORCH
    RUN["run.py --seed"] --> ORCH
    API --> ORCH["orchestrator.scan_target()<br/>orchestrator.scan_image()<br/>orchestrator.scan_github() → scan_target()<br/>orchestrator.scan_endpoints()"]
    ORCH --> STORE[("SQLite<br/>app/store.py")]
    STORE --> API
    STORE --> CBOM["CycloneDX CBOM 1.6 / 1.7<br/>app/cbom.py"]
    STORE --> REPORT["HTML report<br/>app/report.py"]
    STORE --> DIFF["Differential scan<br/>app/diff.py"]
```

## 2. Inside a scan

```mermaid
flowchart TD
    REQ["requested sensors<br/>validate_sensors()"] -->|unknown name| ERR["InvalidSensor<br/>(HTTP 400 / exit 2)"]
    REQ --> FS["FsPolicy: root, entry budget,<br/>deadline, symlink and secret-store rules<br/>app/fspolicy.py"]
    FS --> S1["source<br/>scanners/source.py"]
    FS --> S2["dependency<br/>scanners/deps.py"]
    FS --> S3["certificate<br/>scanners/certs.py"]
    FS --> S4["config<br/>scanners/configs.py"]
    FS --> S5["binary<br/>scanners/binary.py"]
    EP["authorised endpoints"] --> NP["NetPolicy: vet + resolve once<br/>app/netpolicy.py"] --> S6["network (TLS)<br/>scanners/network.py"]
    S1 & S2 & S3 & S4 & S5 & S6 --> RAW["raw findings + per-sensor stats<br/>(coverage, caps, errors)"]
    RAW --> N["normalize.normalize()<br/>merge hits into assets"]
    N --> C["correlate.correlate()<br/>link evidence; changes no score"]
    C --> R["assessment.rescore()<br/>score_finding() + recommend() + enrich()<br/>with operator overrides"]
    R --> CMP["completeness.apply()<br/>COMPLETE / PARTIAL / FAILED"]
    CMP --> OUT["ScanResult"]
```

A public GitHub repository takes this path in full. `app/remote.py`
resolves the requested revision to a commit SHA, downloads that commit's
archive from an allowlisted host over a pinned, policy-vetted HTTPS
connection, and extracts regular files and directories into a private
temporary directory. That directory is the scan root. Afterwards the result
gets the repository URL and commit, temporary paths are scrubbed, and the
directory is deleted. A standalone endpoint scan runs only the `network`
branch.

Every finding is labelled with its **evidence domain**: `repository` (the
file sensors), `runtime` (the network sensor) or `image` (the container
sensor). Network findings also say whether each fact was `observed`,
`inferred` or `undetermined`. When endpoints are associated with a directory or
repository scan, the association is recorded as operator-asserted. Correlation
links the two domains only on an identical certificate public key
(`Evidence.artefact`, the SHA-256 of the SubjectPublicKeyInfo).

A container image takes the same path from `normalize` onwards. Only the
front differs: `scan_image()` reads the archive through `app/container.py`
(bounded tar streaming, whiteouts, gzip and optional zstd layers) and hands
each layer file to the same `source`, `deps`, `configs`, `certs` and `binary`
analysers that a directory scan uses (`scanners/container.py`).

## 3. Design rules the code enforces

**One rescoring function.** `assessment.rescore()` is the only place scores
and recommendations are computed: in a scan, after a Q-Day change, on the
console's first paint, when an override is saved against a scan, and in the
experiments. Before this branch three of those callers had their own partial
copies, which is how the console showed one number and the export another
(A-08, A-09, A-34).

**Completeness has one definition.** Sensors count what they could not
inspect into a per-sensor coverage record. `completeness.assess()` turns that,
plus sensor errors, skipped and unavailable sensors, caps, refused or
unreachable endpoints and refused archive members, into one state:

| State | Meaning |
|---|---|
| COMPLETE | Every requested sensor ran over its whole declared scope. Not a claim that every use of cryptography in the organisation was found. |
| PARTIAL | At least one requested sensor ran, and something in scope was not inspected. Each reason is listed. |
| FAILED | No requested sensor produced a result. |

Exclusions that are policy, not failures (credential stores, synthetic
filesystems, symlinks leaving the root), are listed but do not make a scan
PARTIAL. The CLI, API, CBOM (`scan:completeness`) and report all read the
state through `completeness.state_of()`.

**Nothing is treated as safe by default.** An unknown algorithm keeps the
urgent exposure model, an unresolved purpose is not discounted in the score
and gets no migration target, and an incomplete scan says so.

**Boundaries.**

| Boundary | Where | What it does |
|---|---|---|
| Filesystem | `fspolicy.FsPolicy`, `fspolicy.open_checked()` | root confinement, entry budget, deadline, secret-store and symlink rules; reads re-check the resolved path and file identity at open (A-23) |
| Network | `netpolicy.vet()`, `netpolicy.connect()` | only operator-named endpoints; ports and private ranges by policy; each name resolved once and connected by address |
| Archive | `container.member_refusal()`, `ArchiveLimits` | path traversal, links out of the image, device files, member, total and layer budgets, nesting depth, zstd window and output caps |
| Access | `auth.check_binding()` | refuses a non-loopback bind without `CD_TOKEN` |

## 4. Data model

```mermaid
classDiagram
    class ScanResult {
        id
        target: ScanTarget
        findings: list~Finding~
        stats: dict  "coverage, completeness, profile, scan_request"
    }
    class Finding {
        id
        algorithm  "registry key"
        asset_type, scanner, rule_id
        key_size, mode, padding
        purpose, purpose_evidence
        assurance  "capability | declared | used | observed"
        risk_score, exposure_years
        recommendation: dict
        extra  "asset_key, mosca, risk_inputs, assessment, factors"
    }
    class Evidence {
        location, line, symbol
        technique, confidence
        assurance, context
    }
    class AssetOverride {
        asset_key  "v3 identity"
        shelf_life_years, migration_years
        criticality, sensitivity
        constraints, note
    }
    ScanResult "1" --> "*" Finding
    Finding "1" --> "*" Evidence
    AssetOverride ..> Finding : matched by asset_key (v3, or an older key that is still one asset)
```

`Finding.algorithm` is always a key of the registry in
`app/knowledge/algorithms.py`. The registry is the single source of quantum
class, classical and preimage strength, NIST category, transition dates,
sizes and the standard each value comes from (ALGORITHM_REGISTRY_SOURCES.md).

## 5. Persistence

SQLite, one file (`CD_DB`, default `data/scans.sqlite3` in a checkout or a
per-user directory when installed). `PRAGMA user_version` holds the schema
version; `store.init()` applies ordered, additive migrations and never drops
data. Version 2 added `asset_overrides.key_version`. Connections are opened
per operation and always closed. Reads are untruncated; interactive views
page with `offset`/`limit` and report `total_findings` (A-06).

## 6. What runs offline

Everything except a scan with endpoints and a GitHub-repository scan. The
latter contacts only `api.github.com` and `codeload.github.com`, through the
same destination vetting as the TLS probe, with the private-network
relaxation disabled. Directory scans, image scans, CBOM
generation, reports and the console make no outbound connection: the Phase E
script disables sockets while running them (`experiments/verify_release.py`).
The demo self-test no longer contacts a third-party host (A-33).
