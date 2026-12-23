# Remote repositories and live endpoints

This note describes two target kinds added on `research/hardening`: a public
GitHub repository and a list of live TLS endpoints. It covers what each one
does, how repository evidence is kept apart from runtime evidence, the
security controls and their limits, how the work was verified, and what it
does not claim.

**Accuracy.** No detection-accuracy figure in RESULTS.md or EXPERIMENTS.md
changes because of this work, and none is claimed for it. The new target kinds
feed the same detectors. No new accuracy experiment was run on remote
repositories or live endpoints.

## 1. Target kinds

| Kind (`target_kind`) | Input | What runs | Stored as |
|---|---|---|---|
| `directory` | a local path | the five file sensors, plus `network` when endpoints are associated | `repository` |
| `github` | `https://github.com/<owner>/<repo>` plus an optional branch, tag or commit | acquisition (`app/remote.py`), then exactly the `directory` pipeline on the snapshot | `github` |
| `endpoint` | HTTPS URLs or `host:port`, one or more | the `network` sensor alone | `endpoint` |
| `image` | a local image archive | the container sensor (unchanged) | `image` |

The console offers the four kinds as *Local Directory*, *GitHub Repository*,
*Live Website / Endpoint* and *Container Image*. The API takes them as
`POST /api/scan` with `target_kind` and, for a repository, `repo_url` and
`repo_ref`.

```bash
# A repository at a tag, with an endpoint the operator associates with it
curl -X POST localhost:8000/api/scan -H 'Content-Type: application/json' -d '{
  "target_kind": "github",
  "repo_url": "https://github.com/owner/repo",
  "repo_ref": "v1.2.0",
  "endpoints": ["https://service.example"]
}'

# Endpoints on their own
curl -X POST localhost:8000/api/scan -H 'Content-Type: application/json' -d '{
  "target_kind": "endpoint",
  "endpoints": ["https://service.example", "mail.example:993"]
}'
```

## 2. One pipeline, not a second scanner

`orchestrator.scan_github()` turns a repository into an ordinary directory
and calls `orchestrator.scan_target()` on it with the requested sensors. The
whole pipeline runs on the snapshot: the source, dependency, certificate,
config and binary sensors, then normalisation, correlation, scoring,
recommendation and completeness. Nothing is source-only.
`tests/test_remote.py::test_remote_and_local_scans_of_the_same_tree_agree`
asserts that a remote snapshot and a local copy of the same files produce the
same inventory (algorithm, sensor, rule and location for every asset).

```mermaid
flowchart LR
    U["repo URL + ref"] --> V["parse_repo_url()<br/>github.com, https, no credentials"]
    V --> R["resolve()<br/>api.github.com → 40-char commit SHA"]
    R --> D["download<br/>codeload.github.com/…/tar.gz/&lt;SHA&gt;<br/>size-capped, SHA-256 recorded"]
    D --> X["extract()<br/>regular files + dirs only<br/>into a private temp dir"]
    X --> S["scan_target(snapshot)<br/>unchanged pipeline"]
    S --> P["provenance + path scrub<br/>temp dir deleted"]
```

## 3. Provenance

A remote scan records these, and they travel into scan history, the API
payload (`provenance.repository`), the HTML report and the CBOM:

| Field | Where in the CBOM |
|---|---|
| repository URL | `metadata.properties` `repository:url`; each component `provenance:repository` |
| resolved commit SHA (40 hex) | `repository:commit`; each component `provenance:commit`; `metadata.component.description` |
| requested ref and its type (default branch / branch or tag / commit) | `repository:requestedRef`, `repository:refType` |
| SHA-256 and size of the downloaded archive | `repository:archiveSha256` |
| files extracted, exclusions, truncation | `repository:filesExtracted`; completeness block |
| that no repository code ran | `repository:executedCode = false` |

Evidence locations are repository-relative (`src/app.py`), because the
archive's top-level directory is stripped and the snapshot root *is* the
repository root. Every string in the stored stats that contained the
temporary directory is rewritten to `<url>@<commit>`, and the directory is
deleted when the scan ends, whether it succeeded or failed. The scan
target's `value` is the canonical repository URL rather than URL plus commit,
so two scans of different commits of one repository count as the same target
for `diff`. The commit is in the stats.

## 4. Repository evidence and runtime evidence

These are different claims. A repository finding says what files *contain*.
A runtime finding says what a live endpoint *negotiated with this probe*.
Every finding now carries `extra.evidence_domain`:

| Domain | Produced by | Meaning |
|---|---|---|
| `repository` | source, dependency, certificate, config, binary sensors | static evidence from files in the scanned tree (local or remote) |
| `runtime` | network sensor | what a live TLS handshake with a named endpoint showed |
| `image` | container sensor | static evidence from image layers |

The domain appears on each CBOM component (`evidence:domain`), in the
report's *Scan integrity and coverage* table, in the console's verdict panel
and in the asset drawer's *Evidence source* section. Scan stats carry
`evidence_domains` (assets per domain).

### Observed, inferred and undetermined

Each network finding also states what it rests on, in `extra.observation`
(CBOM `evidence:basis`):

| Basis | Used for |
|---|---|
| `observed` | a protocol version that completed a handshake; the negotiated cipher suite and, for TLS 1.2 and earlier, the key exchange and authentication it names; a hybrid group the server accepted; a group read from the handshake (OpenSSL 3.5+); the served certificate, its key, size, signature algorithm and expiry; trust, when a verifying handshake was attempted |
| `inferred` | "key exchange is classical", concluded because every hybrid group offered was declined while the actual group was not observed |
| `undetermined` | hybrid support when no hybrid group could be offered (no OpenSSL 3.5+); certificate trust when verification could not be attempted |

`stats.endpoint_summaries` holds one record per probed endpoint with
`observed`, `inferred` and `undetermined` kept in separate fields and a
`scope` note: the facts describe what this probe negotiated, not what other
clients would get or anything behind the endpoint. These labels were added to
an unchanged probe. The sensor still makes the same connections and records
the same facts.

### Associating an endpoint with a repository

A directory or repository scan may name endpoints. They are probed in the same
scan, and the scan records `stats.endpoint_association`:

```json
{"basis": "operator-asserted", "verified_deployment": false,
 "key_matches": 0, "endpoints": ["service.example:443"], "note": "…"}
```

The association is the operator's statement. The tool does not assume the
repository is what the endpoint runs: repository and runtime findings stay
separate assets, and a warning on the scan says so. Correlation links the two
domains in exactly one case, when a certificate in the tree and the
certificate served share the same public key (SHA-256 of the
SubjectPublicKeyInfo, recorded as `Evidence.artefact`). That is an observed
equality of bytes, and like every correlation link it changes no finding's
assurance, confidence or score. `key_matches` counts such links. A
repository whose certificates do not match the endpoint is linked to nothing.

## 5. Security controls

### Repository acquisition (`app/remote.py`)

| Threat | Control |
|---|---|
| Fetching from an arbitrary host (SSRF) | input must be `https://github.com/<owner>/<repo>` (or `www.`); owner, repository and ref are checked against strict patterns before they are put into a request path; requests may go only to `api.github.com` and `codeload.github.com` on port 443 |
| DNS rebinding, internal addresses | each request host goes through `netpolicy.vet()`: resolved once, every address checked, a mixed public/internal answer refused, the connection made to the vetted literal address. `CD_ALLOW_PRIVATE_TARGETS` is **not** honoured on this path |
| Unsafe redirects | redirects are returned to the caller, not followed by the HTTP client; each hop must be HTTPS to an allowlisted host on 443 with no credentials, at most 3 hops |
| TLS interception | verifying context against the system store with hostname checking, TLS 1.2 minimum |
| Credentials | URLs with userinfo are refused (and the value is not echoed); no `Authorization` header is ever sent; `GITHUB_TOKEN` and similar are never read. Only public repositories are reachable, and a private flag in the metadata is refused |
| Path traversal | absolute paths, drive letters, `..`, backslashes, NUL bytes, or entries outside the single top-level directory **abort the whole extraction** |
| Links and special files | symlinks, hard links, devices and FIFOs are never written; they are counted as exclusions. A later file "through" a symlinked directory lands in a real directory inside the snapshot |
| Overwrites | files are created with `O_CREAT | O_EXCL | O_NOFOLLOW`, mode 0644 (no execute bit); a duplicate or case-colliding name is skipped and counted |
| Archive and decompression bombs | caps on download bytes, total uncompressed bytes, file count, entries walked, per-file size, path length and depth, and wall clock |
| Resource exhaustion | at most `CD_REMOTE_MAX_CONCURRENT` acquisitions at once, inside the existing scan-concurrency limit |
| Executing repository content | nothing in the snapshot is run, imported, installed or built; submodules are not followed (GitHub archives do not include them; declared ones are counted) |
| Leaking host paths | temporary paths are scrubbed from stored results; the directory is removed in a `finally` block |

| Variable | Default |
|---|---|
| `CD_REMOTE_MAX_DOWNLOAD_MB` | 100 |
| `CD_REMOTE_MAX_UNCOMPRESSED_MB` | 512 |
| `CD_REMOTE_MAX_FILES` | 50000 |
| `CD_REMOTE_TIMEOUT` (seconds, whole acquisition) | 180 |
| `CD_REMOTE_MAX_CONCURRENT` | 2 |
| per-file limit | `config.MAX_BINARY_BYTES` (64 MB) |

A download over the size cap is refused. A limit reached *during extraction*
(file count, uncompressed size, time) ends extraction cleanly and records
`repository_incomplete`, so the scan is PARTIAL. Exclusions by design (links,
special entries, submodules) are reported but do not make a scan partial,
following the existing completeness rules. A file that could not be written
(oversized, duplicate name, unrepresentable path) is counted as not inspected
and does make it partial.

Failures are operator-facing refusals with a stable `error_kind`:
`invalid`, `not_found` (also used for private repositories), `rate_limited`,
`too_large`, `unsafe_archive`, `unsafe_redirect`, `network`, `timeout`,
`busy`, `upstream`. A refused acquisition saves no scan record.

### Endpoints

The standalone endpoint target reuses `app/netpolicy.py` and the network
sensor unchanged: port allowlist, optional host allowlist
(`CD_ALLOWED_HOSTS`), denial of loopback, private, link-local, metadata and
other non-global addresses, rebinding refusal, 16 endpoints per scan. Only
`https://` (and `tls://`) URLs or `host:port` are accepted. A URL's path and
query are ignored, so nothing is crawled and no page is requested: the probe
consists of TLS handshakes to the named port. A refused endpoint is reported
with its reason and does not discard the others. An endpoint that does not
complete a handshake is reported as unreachable, and a scan in which no
endpoint could be probed is FAILED.

### Offline operation

Directory and image scans make no outbound connection, as before.
`tests/test_endpoint_target.py::test_local_scan_without_endpoints_opens_no_socket`
replaces `socket.connect`, `create_connection` and `getaddrinfo` with
failures and runs a local scan. Only the `github` and `endpoint` target
kinds, and a scan with associated endpoints, go to the network.

## 6. Verification

### Automated (deterministic, no network)

| File | Tests | Covers |
|---|---|---|
| `tests/test_remote.py` | 105 | URL and ref validation (valid forms, other hosts, HTTP, SSH, credentials, ports, queries, encoded traversal); resolution to a SHA, default branch, tags, short SHAs; unavailable and private repositories; rate limits; non-SHA answers; redirect allowlisting, downgrade and loops; extraction of a GitHub-shaped archive; cleanup on success and on failure; oversized downloads; traversal, absolute, foreign-prefix and backslash entries; symlinks, hard links, FIFOs; the symlink-then-write attack; conflicting file and directory names; file-count, uncompressed-size (decompression bomb) and per-file limits; corrupt and truncated archives; the concurrency limit; the production transport's address vetting (with the private relaxation set, which must not apply), pinned address, absence of credentials, size enforcement, unfollowed redirects and connection failures; the full pipeline with provenance into the CBOM and report; stability across runs; remote/local parity; truncation to PARTIAL; non-execution |
| `tests/test_endpoint_target.py` | 33 | endpoint list validation; refusal of loopback, metadata, private, rebinding and unlisted ports **before any connection**; host allowlist; a failed TLS connection reported as unreachable and FAILED; partial results when one endpoint is refused; observed/inferred/undetermined labelling for each hybrid-group outcome; CBOM and report; no crawling; operator association with no false links; a public-key match linking repository and runtime evidence; offline local scans |
| `tests/test_api_targets.py` | 18 | synchronous 400s for bad repository and endpoint inputs; an empty local path refused; a full GitHub scan through the API with provenance in the payload, CBOM, validation and report; earlier scan records kept; unavailable repositories and unsafe archives reported as refusals with nothing saved; endpoint scans through the API; a refused endpoint saved as FAILED with the reason |

GitHub is replaced by `tests/remotelab.FakeTransport`, which answers only
registered URLs and fails on any other request. Archives are built in memory.
TLS probes are replaced with functions returning fixed handshake results.

Suite: **1021 passed** (865 before this work), Python 3.12.16, macOS.

### Live checks, run once by hand on 2026-12-23

These were run against a separate console instance with its own temporary
database, so the operator's scan history was not touched. They are recorded
as observations, not as tests: they depend on the network and on third-party
state, and they are not part of the suite.

| Check | Result |
|---|---|
| Console, GitHub target, `https://github.com/octocat/Hello-World`, default branch | resolved to `7fd1a60b01f91b314f59955a4e4d4e80d8edf11d` (branch `master`); scan COMPLETE, 0 assets; history shows kind and commit; reopen restores the panel |
| API, `https://github.com/pyca/bcrypt` at tag `4.1.2`, plus associated endpoint `127.0.0.1:8443` | resolved to `b9223e61e2aec6f2d4841e3fa1f8e5d1ab7e4b61`; 28,438-byte archive, 25 files extracted; all six sensors ran; 2 repository and 5 runtime assets; association `operator-asserted`, 0 key matches; no temporary path in the result; no `cryptodrishti-remote-*` directory left behind |
| Console, credentials in a repository URL | refused before any request, with the reason shown |
| Console, endpoint target `127.0.0.1:8443, 127.0.0.1:9999` against a local self-signed ECDSA P-256 lab server, with `CD_ALLOW_PRIVATE_TARGETS=1` on the throwaway instance | 8443 probed (TLS versions, suite, certificate, trust failure as *observed*); 9999 refused by the port policy; scan PARTIAL with the refusal stated |

No third-party TLS endpoint was probed. Probing an endpoint is something to do
only with authorisation, and every live endpoint check above used a local
server.

The browser checks were driven with Playwright against both the operator's
console (read-only: the existing dashboard and the four target kinds) and the
throwaway instance. The existing assessment, inventory and history rendered
as before. At a 390 px viewport the page scrolls horizontally because of the
remediation table. That also happens on the commit before this work, so it is
not caused by it.

## 7. Limitations

- **GitHub only, public only, HTTPS only.** No GitLab, Bitbucket, self-hosted
  Git or `git://`/SSH; no private repositories and no way to supply
  credentials. This is deliberate scope, not a missing configuration.
- **Unauthenticated API rate limit.** GitHub allows about 60 unauthenticated
  API requests an hour per IP address, and a scan uses two. When the limit is
  hit, the scan is refused with the reset time.
- **No proxy support.** Connections are made directly to the vetted address.
  Environments that require an HTTP proxy cannot use the GitHub target.
- **What GitHub's archive omits is not scanned**: submodule contents, Git LFS
  objects (the archive holds pointer files), and history. Only one commit's
  tree is read.
- **Symlinks are not followed.** A file reachable only through a symlink is
  not read. A symlink to a file elsewhere in the repository costs nothing,
  because that file is read at its real path.
- **Case-insensitive filesystems** (the macOS default) cannot hold two paths
  that differ only by case. The second is skipped and counted, and the scan is
  PARTIAL.
- **Endpoint facts are per probe.** They describe what this client
  negotiated. Server preference for other clients, configuration behind a load
  balancer, SNI-dependent certificates other than the one requested, and the
  systems behind the endpoint are not assessed. Hybrid-group detection still
  needs OpenSSL 3.5+ locally, and without it the result is *undetermined*.
- **Association is not verification.** Nothing establishes that the scanned
  code is what an endpoint runs. The only cross-domain link is an identical
  public key.
- **The command-line interface does not expose the new target kinds.** They
  are reachable from the console and the API.
- **No experiment measures accuracy on remote repositories or endpoints.**
  The parity test shows the pipeline treats a remote snapshot the same as a
  local tree. It says nothing about detection quality on real repositories.

## 8. Reproducing

```bash
./.venv/bin/python -m pytest tests/test_remote.py tests/test_endpoint_target.py \
    tests/test_api_targets.py            # deterministic; no network

# A live check against a throwaway database, leaving real history alone:
CD_DB=/tmp/cd-live/scans.sqlite3 CD_DATA_DIR=/tmp/cd-live \
    ./.venv/bin/python run.py --port 8010
# then choose "GitHub Repository" in the console, or POST as in section 1.
```
