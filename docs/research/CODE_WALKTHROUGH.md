# Code walkthrough

For a reader who knows Python but not this codebase. Part 1 follows one scan
from the moment it is requested to the moment its CBOM is exported, in the
order the code runs. Part 2 is a reference to every function and class,
generated from the source by `tools/code_index.py`, so its line numbers match
this commit. If you change the code, regenerate Part 2 rather than editing it.

Line ranges in Part 1 are from the same commit as Part 2.

---

## Part 1 — one scan, in execution order

### Step 0. Start-up: `app/api.py:46-55` `_lifespan`, `app/store.py:125-135` `init`

**Inputs:** none. **Does:** creates the data directory and brings the SQLite
schema up to date. `init()` reads `PRAGMA user_version` and applies each
pending migration in order (`_migrate_to_2`, `store.py:82-90`, adds
`asset_overrides.key_version`). **Outputs:** the schema version.
**Why it matters:** a database created by an older version is upgraded in
place without losing scans or overrides. **Security:** migrations are
additive; none drops a table or column. **Tests:**
`test_v1_database_migrates_without_loss`,
`test_app_startup_and_shutdown_run_migrations`.

### Step 1. The request: `app/api.py:299-368` `start_scan`, or `app/cli.py:17-100` `cmd_scan`

**Inputs:** a path, an optional sensor list, optional endpoints, a profile, a
time budget. **Does:** validates the profile and the sensor names
(`orchestrator.validate_sensors`, `orchestrator.py:47-63`); an unknown sensor
is an error (HTTP 400, CLI exit 2), never silently dropped (A-03). The API
runs the scan in a background job and reports progress; the CLI runs it in the
foreground and prints the completeness state. **Outputs:** a `ScanResult`
(CLI) or a job id (API).

### Step 2. Policy: `app/fspolicy.py:59-103` `FsPolicy`

**Does:** fixes the scan root, an entry budget, the deadline, and the rules
for what may be read: no credential stores, no synthetic filesystems
(`/proc`, `/sys`), no symlink that leaves the root. Every sensor walks the
tree through `filter_dirnames` (`fspolicy.py:181-204`) and checks each file
with `readable` (`fspolicy.py:156-178`). **Security:** this is the
filesystem boundary. A refusal is recorded with its reason so it can appear in
the completeness block.

### Step 3. Sensors: `app/orchestrator.py:188-315` `scan_target`

For each requested sensor, in order, `scan_target` checks the deadline, calls
the sensor's `scan(root, policy=..., max_files=..., on_progress=...)` and
merges its statistics (`_merge_stats`, `orchestrator.py:66-72`). A sensor
that raises is recorded in `sensor_errors`; one whose dependency is missing
(the certificate sensor without `cryptography`) is recorded in
`sensors_unavailable`. Neither counts as having run.

The source sensor (`scanners/source.py`) is the largest:

* `iter_source_files` (`source.py:52-98`) walks the tree, counts files it
  cannot stat or that are too large as *not inspected*, and marks the scan
  capped only if a supported file exists beyond the cap.
* `scan` (`source.py:519-633`) runs files through a thread pool with at most
  `2 × workers` futures in flight. It checks the deadline before each
  submission, and each task checks it again when it starts, so no file starts
  after the deadline (A-07).
* `scan_file` (`source.py:498-516`) reads through `fspolicy.open_checked`
  (`fspolicy.py:224-257`), which opens with `O_NOFOLLOW` and confirms the
  opened file is the one that was checked (A-23).
* `analyse_text` (`source.py:474-495`) runs two passes. For Python, an AST
  pass (`_scan_python_ast`, `source.py:207-396`) understands calls such as
  `rsa.generate_private_key(key_size=1024)`. For every language, a pattern
  pass (`_scan_patterns`, `source.py:403-471`) applies the rules in
  `knowledge/rules_source.py`.

A **rule** is a compiled regular expression and a **resolver** that turns a
match into an algorithm key and whatever parameters the match settles: mode,
padding, key size and, where the API settles it, purpose.
`Cipher.getInstance("AES/ECB/PKCS5Padding")` resolves to `aes`, mode `ecb`,
padding `pkcs5padding`, purpose `encryption`. A resolver may also decline a
match: `RSA/ECB/...` is not an ECB defect (A-31).

**Purpose** comes from, in order: what the resolver read at the call site, what
the rule's API is for, or what the algorithm can only be for. RSA key
generation reaches none of these and stays `unknown`; so does a bare EC curve
object, which is explicitly marked as unresolvable (A-32).

The binary sensor (`scanners/binary.py:500-536`) reads ELF, Mach-O
(`_macho_symbols`, `binary.py:253-259`) and PE (`_pe_symbols`,
`binary.py:284-353`) symbol tables, matches algorithm constants and library
version banners (`analyse_bytes`, `binary.py:390-497`). If no symbol table can
be read it falls back to printable strings at reduced confidence and says so.

The network sensor (`scanners/network.py:711-762`) only contacts endpoints the
operator named, after `netpolicy.vet` (`netpolicy.py:312-375`) has checked
and resolved them. An endpoint that does not complete a handshake is counted
as unreachable, not probed (A-02).

### Step 4. Normalise: `app/engine/normalize.py:116-178` `normalize`

**Inputs:** every raw hit. **Does:** merges hits that are the same
cryptographic asset. "The same" is `group_key` (`normalize.py:71-86`):
algorithm, asset type, parameters and purpose, plus whether a container file is
effective or historical (`_container_state`, `normalize.py:89-100`) and which
endpoint a network conclusion is about (`_endpoint_scope`,
`normalize.py:110-113`), so neither merges across those lines (A-13, A-14).
**Outputs:** one `Finding` per asset, with all its evidence.

### Step 5. Correlate: `app/engine/correlate.py:206-322` `correlate`

**Does:** links findings from different sensors that are evidence about one
logical asset: a dependency that declares a library and a call site that uses
it, for example. It records the link and the reason and changes nothing it
links: no assurance is promoted and no confidence is raised
(`test_correlation_never_promotes_capability_to_observed`).

### Step 6. Score and recommend: `app/assessment.py:241-282` `rescore`

The one function every scoring path uses. For each finding it:

1. computes the asset's identity, `asset_key` (`assessment.py:174-209`), and
   finds the operator's override for it (`match_overrides`,
   `assessment.py:212-238`): the version-2 key, or the old version-1 key
   only when exactly one finding has it;
2. scores it (`risk.score_finding`, `engine/risk.py:653-760`; see
   METHODOLOGY.md §4 for the formula and every weight);
3. chooses a migration target (`recommend.recommend`,
   `engine/recommend.py:265-359`) from the resolved purpose
   (`resolve_purpose`, `recommend.py:174-205`), or explains why it will not
   (`_unresolved_purpose`, `recommend.py:208-262`);
4. grounds the target in this asset's evidence and constraints
   (`enrich`, `recommend.py:817-833`): size deltas, library support, effort.

**Outputs:** the findings, sorted by score, and how many overrides applied.

### Step 7. Completeness: `app/completeness.py:85-172` `assess`

**Inputs:** the scan's statistics and the sensors that were requested.
**Does:** collects every reason the scan did not cover its scope and decides
COMPLETE, PARTIAL or FAILED (ARCHITECTURE.md §3). **Outputs:** a block with
the state, its meaning, the reasons, the policy exclusions, and the requested
and completed sensors, written into `stats` by `apply`
(`completeness.py:175-184`).

### Step 8. Persist: `app/store.py:160-176` `save_scan`

Writes the scan and every finding. Reading back is never truncated
(`get_findings`, `store.py:217-231`); the console pages with
`get_findings_page` (`store.py:240-251`).

### Step 9. Read, rescore, export

* The console's first page (`api.index`, `api.py:1046-1088`) inlines the latest
  scan, rescored at the default Q-Day with the operator's overrides
  (`scan_payload`, `api.py:411-487`), so the first frame is populated and
  agrees with the controls.
* Moving the Q-Day slider calls `recompute_qday` (`api.py:504-580`), which
  rescores and, on release, persists.
* Saving an override with the scan on screen rescores and saves that scan
  (`_apply_overrides_to_scan`, `api.py:628-647`; A-34).
* `cbom.build` (`cbom.py:849-897`) produces a CycloneDX 1.6 or 1.7 document,
  validated against the vendored schemas; `report.build` (`report.py:348-745`)
  produces the HTML report.
* `diff.compare` (`app/diff.py`) compares two scans of one target and keeps
  estate changes apart from assumption changes.

---

## Part 2 — reference (generated)

Every module under `app/`, every top-level function and class and every
method, with its line range, its signature (inputs, and the return type where
annotated) and the first line of its docstring. Rows with no purpose text have
no docstring; read the code.

Generated by `python tools/code_index.py` at the commit this document was
committed with.

| Module | Lines | Symbol | Purpose (docstring) |
|---|---|---|---|
| `app/api.py` | 46-55 | `_lifespan(_app)` | Create directories and bring the database schema up to date. |
| `app/api.py` | 76-92 | `_require_token(request, call_next)` | Gate every API route when an access token is configured. |
| `app/api.py` | 99-118 | class `ScanRequest` |  |
| `app/api.py` | 121-131 | class `QDayRequest` |  |
| `app/api.py` | 138-147 | `_set_job(scan_id, **fields) -> None` |  |
| `app/api.py` | 150-224 | `_run_scan(scan_id, req) -> None` |  |
| `app/api.py` | 227-243 | `_container_summary(stats) -> dict[str, Any]` | Image provenance for the console, or {} for a directory scan. |
| `app/api.py` | 246-265 | `_provenance_summary(stats) -> dict[str, Any]` | Where the evidence came from: repository revision, endpoints, domains. |
| `app/api.py` | 268-295 | `_scan_warnings(stats) -> list[str]` | Everything the operator must know before trusting this inventory. |
| `app/api.py` | 299-368 | `start_scan(req) -> dict[str, Any]` |  |
| `app/api.py` | 372-387 | `inspect_container(path) -> dict[str, Any]` | Describe a local image archive without reading a single layer. |
| `app/api.py` | 391-399 | `scan_status(scan_id) -> dict[str, Any]` |  |
| `app/api.py` | 407-408 | `list_scans() -> dict[str, Any]` |  |
| `app/api.py` | 411-487 | `scan_payload(scan_id, min_score, quantum_class, scanner, context, q, rescore_default, offset, limit) -> dict[str, Any]` | Build the console's view of a scan. |
| `app/api.py` | 491-500 | `get_scan(scan_id, min_score, quantum_class, scanner, context, q, offset, limit) -> dict[str, Any]` |  |
| `app/api.py` | 504-580 | `recompute_qday(req) -> dict[str, Any]` | Re-score an existing scan under a different Q-Day assumption. |
| `app/api.py` | 592-598 | class `OverrideRequest` |  |
| `app/api.py` | 601-610 | class `PreviewRequest` | A what-if for one asset. Never touches disk. |
| `app/api.py` | 614-620 | `assessment_inputs() -> dict[str, Any]` | The editable inputs, their bounds and what each provenance state means. |
| `app/api.py` | 624-625 | `list_asset_overrides() -> dict[str, Any]` |  |
| `app/api.py` | 628-647 | `_apply_overrides_to_scan(scan_id) -> int` | Re-score one stored scan under its own persisted scenario and save it. |
| `app/api.py` | 651-672 | `put_asset_override(asset_key, req, scan_id) -> dict[str, Any]` | Save one asset's inputs. This is the explicit write. |
| `app/api.py` | 676-687 | `clear_asset_override(asset_key, scan_id) -> dict[str, Any]` | Reset one asset to derived and default inputs. |
| `app/api.py` | 691-743 | `preview_assessment(req) -> dict[str, Any]` | Score one asset under proposed inputs without saving anything. |
| `app/api.py` | 746-758 | `_asset_view(f) -> dict[str, Any]` | The assessed state of one finding, for a preview comparison. |
| `app/api.py` | 766-778 | `diff_scans(base, head, allow_different_targets) -> dict[str, Any]` | Compare two stored scans. Read-only; see app/diff.py for semantics. |
| `app/api.py` | 786-801 | `get_cbom(scan_id, download, spec_version) -> Response` |  |
| `app/api.py` | 805-816 | `get_report(scan_id, download) -> Response` | Executive report: the deliverable for a human decision maker. |
| `app/api.py` | 820-859 | `validate_cbom(scan_id, spec_version) -> dict[str, Any]` | Validate an exported CBOM, structurally and against the official schema. |
| `app/api.py` | 883-900 | `_describe(d) -> dict[str, Any]` | Label a directory by probing for a handful of marker files. |
| `app/api.py` | 904-948 | `browse(path) -> dict[str, Any]` | List the directories inside `path`, for the console's folder picker. |
| `app/api.py` | 952-969 | `knowledge_algorithms() -> dict[str, Any]` |  |
| `app/api.py` | 973-1012 | `meta() -> dict[str, Any]` |  |
| `app/api.py` | 1015-1031 | `_suggested_targets() -> list[dict[str, str]]` | One-click scan targets: cloned repositories plus real system libraries. |
| `app/api.py` | 1039-1042 | `healthz() -> dict[str, Any]` | Liveness only. Carries no estate data, so it stays open. |
| `app/api.py` | 1046-1088 | `index(token) -> HTMLResponse` | Serve the console with the latest scan already inlined. |
| `app/assessment.py` | 71-82 | class `RiskInput` | One value, and an honest account of where it came from. |
| `app/assessment.py` | 78-82 | `RiskInput.to_dict(self) -> dict[str, Any]` |  |
| `app/assessment.py` | 85-86 | class `InvalidOverride` | An operator-supplied value was out of range or malformed. |
| `app/assessment.py` | 122-133 | `_check_number(name, value) -> float` |  |
| `app/assessment.py` | 147-152 | `_container_state(finding) -> str` |  |
| `app/assessment.py` | 155-171 | `legacy_asset_key(finding) -> str` | Version 1 identity: algorithm, asset type, purpose, scanner, location. |
| `app/assessment.py` | 174-209 | `asset_key(finding) -> str` | A stable identity for an asset across rescans of the same estate. |
| `app/assessment.py` | 212-238 | `match_overrides(findings, overrides) -> dict[int, tuple[str, 'AssetOverride']]` | Which saved override applies to each finding, by position. |
| `app/assessment.py` | 241-282 | `rescore(findings, qday, overrides, profile, sensitivity) -> int` | Score and recommend every finding under one scenario, in place. |
| `app/assessment.py` | 290-360 | class `AssetOverride` | Operator-supplied inputs for one asset. Any field may be unset. |
| `app/assessment.py` | 303-307 | `AssetOverride.is_empty(self) -> bool` |  |
| `app/assessment.py` | 309-310 | `AssetOverride.to_dict(self) -> dict[str, Any]` |  |
| `app/assessment.py` | 313-360 | `AssetOverride.parse(cls, key, payload) -> 'AssetOverride'` | Build an override from untrusted input, refusing bad values. |
| `app/assessment.py` | 363-374 | `describe_inputs() -> dict[str, Any]` | The editable inputs and their bounds, for the console to render. |
| `app/auth.py` | 43-45 | `configured_token() -> Optional[str]` |  |
| `app/auth.py` | 48-56 | `is_loopback(host) -> bool` | Whether a bind address only accepts connections from this machine. |
| `app/auth.py` | 59-60 | class `InsecureBinding` | Raised when the server would be exposed without an access control. |
| `app/auth.py` | 63-75 | `check_binding(host) -> None` | Refuse a non-loopback bind with no token. Called before the server starts. |
| `app/auth.py` | 78-79 | `generate_token() -> str` |  |
| `app/auth.py` | 82-89 | `token_matches(supplied) -> bool` | Constant-time comparison against the configured token. |
| `app/auth.py` | 92-93 | `path_is_open(path) -> bool` |  |
| `app/auth.py` | 96-108 | `token_from_request(headers, cookies, query) -> Optional[str]` | Pull a token from the bearer header, the custom header, or the cookie. |
| `app/cbom.py` | 141-152 | `_cdx_mode(mode) -> Optional[str]` | Map a detected mode onto the CycloneDX enum, or `other`. |
| `app/cbom.py` | 155-170 | `_cdx_padding(padding) -> Optional[str]` | Map a detected padding scheme onto the CycloneDX enum, or `other`. |
| `app/cbom.py` | 201-203 | `_cdx_protocol(value) -> str` |  |
| `app/cbom.py` | 206-208 | `_cdx_material(value) -> str` |  |
| `app/cbom.py` | 211-232 | `_as_date_time(value) -> Optional[str]` | Coerce a recorded date to an RFC 3339 date-time, or drop it. |
| `app/cbom.py` | 235-237 | `_signature_ref_key(f) -> str` | Index key for the algorithm that signed this certificate. |
| `app/cbom.py` | 250-251 | `_curve_name(alg) -> Optional[str]` |  |
| `app/cbom.py` | 254-264 | `_execution_environment(f) -> str` | Where this asset executes, when that was actually established. |
| `app/cbom.py` | 267-268 | `_bom_ref(f) -> str` |  |
| `app/cbom.py` | 271-278 | `_cdx17_family(alg, purpose) -> Optional[str]` | The 1.7 algorithm family, or None when no enum member is truthful. |
| `app/cbom.py` | 281-397 | `_crypto_properties(f, refs, spec_version) -> dict[str, Any]` |  |
| `app/cbom.py` | 426-440 | `redact(text) -> str` | Strip anything that looks like key material from exported evidence. |
| `app/cbom.py` | 443-447 | `_safe_symbol(f, e) -> str` | The matched symbol, with sensitive material removed. |
| `app/cbom.py` | 450-459 | `_safe_context(f, e) -> str` | The evidence context, with sensitive material removed. |
| `app/cbom.py` | 462-490 | `_evidence(f) -> dict[str, Any]` |  |
| `app/cbom.py` | 493-507 | `_reference_index(findings) -> dict[str, str]` | bom-refs that other components may legitimately point at. |
| `app/cbom.py` | 510-533 | `_add_container_properties(comp, f) -> None` | Image and layer provenance, for whichever component kind carries it. |
| `app/cbom.py` | 536-547 | `_is_library_component(f) -> bool` | Whether this finding describes a software library, not a crypto asset. |
| `app/cbom.py` | 550-572 | `_add_provenance_properties(comp, f) -> None` | Which kind of claim this component is, and where it came from. |
| `app/cbom.py` | 575-605 | `_library_component(f) -> dict[str, Any]` | A CycloneDX `library` component, which is what these actually are. |
| `app/cbom.py` | 608-739 | `component_for(f, refs, spec_version) -> dict[str, Any]` |  |
| `app/cbom.py` | 742-839 | `_metadata_properties(result, findings) -> list[dict[str, str]]` | Document-level facts, including which image this BOM describes. |
| `app/cbom.py` | 842-846 | `_target_description(result) -> str` |  |
| `app/cbom.py` | 849-897 | `build(result, findings, spec_version) -> dict[str, Any]` | Produce a complete CycloneDX CBOM document. |
| `app/cbom.py` | 900-902 | `to_json(result, findings, indent, spec_version) -> str` |  |
| `app/cbom.py` | 928-1031 | `validate(doc) -> tuple[bool, list[str]]` | Structural conformance check against the CycloneDX 1.6 CBOM shape. |
| `app/cli.py` | 17-100 | `cmd_scan(args) -> int` | Run the same validated pipeline the API runs (audit A-01). |
| `app/cli.py` | 103-109 | `cmd_scans(args) -> int` |  |
| `app/cli.py` | 112-145 | `cmd_diff(args) -> int` |  |
| `app/cli.py` | 148-149 | `args_top(args) -> int` |  |
| `app/cli.py` | 152-165 | `cmd_serve(args) -> int` | Serve the console. Refuses a non-loopback bind without CD_TOKEN. |
| `app/cli.py` | 168-215 | `main(argv) -> int` |  |
| `app/cli.py` | 222-224 | `_entry() -> None` | Console-script entry point installed as `cryptodrishti`. |
| `app/completeness.py` | 71-73 | `new_coverage() -> dict[str, dict[str, int]]` | A per-sensor coverage record. Sensors count into it as they walk. |
| `app/completeness.py` | 76-82 | `count(cov, kind, reason, n) -> None` | Add to a coverage record; tolerate ``None`` so callers need no guard. |
| `app/completeness.py` | 85-172 | `assess(stats, requested) -> dict[str, Any]` | Build the completeness block from a scan's stats. |
| `app/completeness.py` | 175-184 | `apply(stats, requested) -> dict[str, Any]` | Write the block into ``stats``, keeping the legacy fields in step. |
| `app/completeness.py` | 187-196 | `state_of(stats) -> str` | The state of a stored scan, including scans saved before this module. |
| `app/config.py` | 116-121 | `ensure_dirs() -> None` | Create the writable directories the app needs. Safe to call repeatedly. |
| `app/container.py` | 78-79 | class `ContainerError` | An image archive could not be read. The message is operator-facing. |
| `app/container.py` | 82-83 | class `ArchiveRefused` | An archive member violated policy. Never raised for the whole archive. |
| `app/container.py` | 106-107 | class `DecompressionBudgetExceeded` | A layer decompressed past the archive's uncompressed-size budget. |
| `app/container.py` | 110-120 | `_zstd_backend() -> str` |  |
| `app/container.py` | 123-150 | class `_BoundedReader` | Counts bytes read from a decompressor and stops at a hard cap. |
| `app/container.py` | 129-130 | `_BoundedReader.readable(self) -> bool` |  |
| `app/container.py` | 132-144 | `_BoundedReader.readinto(self, b) -> int` |  |
| `app/container.py` | 146-150 | `_BoundedReader.close(self) -> None` |  |
| `app/container.py` | 153-167 | `open_zstd(handle, cap)` | Wrap a compressed blob handle in a bounded zstd decoder. |
| `app/container.py` | 175-188 | class `ArchiveLimits` | Bounds for reading one image. Every one of these has stopped something. |
| `app/container.py` | 187-188 | `ArchiveLimits.expired(self) -> bool` |  |
| `app/container.py` | 192-228 | class `ArchiveStats` | What the reader did and what it refused. Reported, never discarded. |
| `app/container.py` | 204-207 | `ArchiveStats.refuse(self, reason, name) -> None` |  |
| `app/container.py` | 209-211 | `ArchiveStats.note(self, text) -> None` |  |
| `app/container.py` | 213-228 | `ArchiveStats.to_dict(self) -> dict[str, Any]` |  |
| `app/container.py` | 235-288 | `member_refusal(member, limits) -> Optional[str]` | Why this member must not be read, or None if it may be. |
| `app/container.py` | 292-299 | class `ArchiveMember` | One vetted regular file from inside an image. |
| `app/container.py` | 302-303 | `_normalise(name) -> str` |  |
| `app/container.py` | 306-387 | `iter_tar_members(fileobj, limits, stats, layer_digest, layer_index, depth) -> Iterator[ArchiveMember]` | Stream regular files out of a tar, applying policy to every member. |
| `app/container.py` | 398-426 | class `BlobSource` | Read-only access to an image's blobs. Never writes anything. |
| `app/container.py` | 405-406 | `BlobSource.open(self, digest)` |  |
| `app/container.py` | 408-417 | `BlobSource.read_small(self, digest, cap) -> bytes` | Read a metadata blob. Capped, because a manifest is never large. |
| `app/container.py` | 419-423 | `BlobSource.read_json(self, digest) -> dict` |  |
| `app/container.py` | 425-426 | `BlobSource.close(self) -> None` |  |
| `app/container.py` | 429-431 | `_blob_relpath(digest) -> str` |  |
| `app/container.py` | 434-458 | class `DirectoryBlobSource` | Blobs as files under an unpacked OCI layout. |
| `app/container.py` | 441-458 | `DirectoryBlobSource.open(self, digest)` |  |
| `app/container.py` | 461-519 | class `TarBlobSource` | Blobs as members of a tar archive, addressed by name. |
| `app/container.py` | 490-491 | `TarBlobSource.has(self, name) -> bool` |  |
| `app/container.py` | 493-504 | `TarBlobSource.open_name(self, name)` |  |
| `app/container.py` | 506-513 | `TarBlobSource.open(self, digest)` |  |
| `app/container.py` | 515-519 | `TarBlobSource.close(self) -> None` |  |
| `app/container.py` | 527-551 | class `ImageRef` | One image inside an archive that could be scanned. |
| `app/container.py` | 540-546 | `ImageRef.name(self) -> str` | A stable selector the operator can pass back in. |
| `app/container.py` | 548-551 | `ImageRef.to_dict(self) -> dict[str, Any]` |  |
| `app/container.py` | 555-575 | class `ImageArchive` | A validated, openable image archive. Nothing has been read yet. |
| `app/container.py` | 564-570 | `ImageArchive.to_dict(self) -> dict[str, Any]` |  |
| `app/container.py` | 572-575 | `ImageArchive.close(self) -> None` |  |
| `app/container.py` | 578-584 | `_platform_string(node) -> str` |  |
| `app/container.py` | 587-610 | `detect_format(path) -> str` | Name the archive format, or refuse with what was actually found. |
| `app/container.py` | 613-662 | `open_archive(path, limits) -> ImageArchive` | Validate an archive and enumerate the images inside it. |
| `app/container.py` | 665-713 | `_images_from_oci_index(index, source, stats) -> list[ImageRef]` | Flatten an OCI index, descending one level into nested indexes. |
| `app/container.py` | 716-736 | `_images_from_docker_manifest(manifest, stats) -> list[ImageRef]` |  |
| `app/container.py` | 739-772 | `select_image(archive, selector) -> ImageRef` | Choose which image to scan, refusing to guess when it is ambiguous. |
| `app/container.py` | 797-811 | class `LayerFile` | One file read out of one layer, with its final visibility resolved. |
| `app/container.py` | 808-811 | `LayerFile.state(self) -> str` |  |
| `app/container.py` | 814-822 | `_whiteout_target(path) -> tuple[str, bool]` | Return (target path, is_opaque) for a whiteout marker, else ("", False). |
| `app/container.py` | 825-842 | `layer_digests(archive, image, source) -> list[tuple[str, str]]` | Ordered (layer id, media type) pairs for one image. |
| `app/container.py` | 845-860 | `image_config(archive, image, source) -> dict` | The image config blob: entrypoint, env, history, labels. |
| `app/container.py` | 863-960 | `read_layers(archive, image, limits, stats, on_layer) -> list[LayerFile]` | Read every layer in order and resolve each file's final visibility. |
| `app/container.py` | 963-975 | `inspect(path, limits) -> dict[str, Any]` | Describe an archive without reading a single layer. |
| `app/diff.py` | 37-38 | class `IncomparableScans` | The two scans do not share a declared target. Operator-facing. |
| `app/diff.py` | 41-43 | `_site(f) -> tuple` | Where an asset lives, ignoring what it is. Used to pair changed assets. |
| `app/diff.py` | 46-48 | `scenario_of(result) -> risk.QDayModel` | The Q-Day scenario a stored scan was last scored under. |
| `app/diff.py` | 51-60 | `_scenario_of(result) -> risk.QDayModel` |  |
| `app/diff.py` | 63-74 | `_describe(f) -> dict[str, Any]` |  |
| `app/diff.py` | 77-82 | `_param_changes(a, b) -> dict[str, list]` |  |
| `app/diff.py` | 85-248 | `compare(base, head, overrides, allow_different_targets) -> dict[str, Any]` | Compare two scans. ``base`` is the earlier one. |
| `app/engine/correlate.py` | 63-81 | class `LogicalAsset` | Findings that the evidence says describe one thing. |
| `app/engine/correlate.py` | 80-81 | `LogicalAsset.to_dict(self) -> dict[str, Any]` |  |
| `app/engine/correlate.py` | 84-93 | `detector_of(f) -> str` | Which detector produced this finding. |
| `app/engine/correlate.py` | 96-107 | `_norm_location(location) -> str` | Compare paths by their in-image or in-tree form. |
| `app/engine/correlate.py` | 110-135 | `_component_map(findings) -> dict[str, str]` | Which software component each *file* is, where a detector established it. |
| `app/engine/correlate.py` | 138-176 | `artefact_keys(f, components) -> set[str]` | The concrete things this finding is attached to. |
| `app/engine/correlate.py` | 179-203 | `_conflicts(members) -> list[str]` | Disagreements between linked findings, recorded rather than resolved. |
| `app/engine/correlate.py` | 206-322 | `correlate(findings) -> list[LogicalAsset]` | Link findings into logical assets, mutating none of them. |
| `app/engine/correlate.py` | 325-333 | `summary(assets) -> dict[str, Any]` | Estate-level roll-up of what correlation established. |
| `app/engine/correlate.py` | 336-342 | `_basis_counts(assets) -> dict[str, int]` |  |
| `app/engine/normalize.py` | 38-45 | `path_class(location) -> str` | Classify a path as production, test or vendored code. |
| `app/engine/normalize.py` | 56-68 | `criticality_for(f) -> float` | Weight a finding by where its evidence actually lives. |
| `app/engine/normalize.py` | 71-86 | `group_key(f) -> tuple` | What makes two hits the same cryptographic asset. |
| `app/engine/normalize.py` | 89-100 | `_container_state(f) -> str` | Effective and historical image content are different assets. |
| `app/engine/normalize.py` | 110-113 | `_endpoint_scope(f) -> str` |  |
| `app/engine/normalize.py` | 116-178 | `normalize(findings) -> list[Finding]` | Merge detector hits into distinct cryptographic assets. |
| `app/engine/recommend.py` | 51-93 | class `Recommendation` |  |
| `app/engine/recommend.py` | 92-93 | `Recommendation.to_dict(self) -> dict[str, Any]` |  |
| `app/engine/recommend.py` | 108-111 | `_unfinalised(standard) -> bool` | True when a standard is a draft, pending or unpublished. |
| `app/engine/recommend.py` | 114-131 | `_kem_delta(from_key, to_key) -> tuple[Optional[int], str]` | Bytes on the wire for one key establishment, classical versus target. |
| `app/engine/recommend.py` | 134-146 | `_is_tls_context(f) -> bool` | Whether this finding is a TLS configuration or a live TLS observation. |
| `app/engine/recommend.py` | 149-155 | `_sig_delta(from_key, to_key) -> Optional[int]` |  |
| `app/engine/recommend.py` | 158-171 | `_size_note(delta, profile) -> str` |  |
| `app/engine/recommend.py` | 174-205 | `resolve_purpose(f) -> tuple[str, str]` | Work out what this finding is for, and record how we know. |
| `app/engine/recommend.py` | 208-262 | `_unresolved_purpose(f, alg) -> Recommendation` | No target, because naming one would be a coin toss. |
| `app/engine/recommend.py` | 265-359 | `recommend(f, profile) -> Optional[Recommendation]` | Choose a migration target for one finding, based on its purpose. |
| `app/engine/recommend.py` | 369-429 | `_recommend_key_establishment(alg, profile, f) -> Recommendation` | Key agreement or key transport, replaced by a KEM. |
| `app/engine/recommend.py` | 432-470 | `_recommend_signature(alg, profile) -> Recommendation` |  |
| `app/engine/recommend.py` | 473-491 | `_recommend_symmetric(alg) -> Recommendation` |  |
| `app/engine/recommend.py` | 494-544 | `_recommend_hash(alg, profile, purpose) -> Recommendation` | A hash replacement whose rationale matches how the hash is used. |
| `app/engine/recommend.py` | 547-555 | `_recommend_rng() -> Recommendation` |  |
| `app/engine/recommend.py` | 558-605 | `_recommend_protocol(alg) -> Recommendation` |  |
| `app/engine/recommend.py` | 609-619 | `recommend_all(findings, profile, overrides) -> list[Finding]` |  |
| `app/engine/recommend.py` | 650-660 | `_evidence_summary(f) -> str` | One sentence a reader can check against the evidence list. |
| `app/engine/recommend.py` | 663-693 | `_exposure_explanation(f) -> str` | Why this asset is exposed, in the terms of its own exposure model. |
| `app/engine/recommend.py` | 696-729 | `_compatibility(alg, target_key, f) -> list[str]` | Concrete things that break, drawn from registry data rather than prose. |
| `app/engine/recommend.py` | 732-755 | `_validation_steps(alg, target_key, f) -> list[str]` | What to confirm before acting. Deliberately not automated. |
| `app/engine/recommend.py` | 758-780 | `_unknowns(f, rec) -> list[str]` | What is genuinely not known. Listing it is the point. |
| `app/engine/recommend.py` | 783-814 | `_apply_constraints(rec, constraints) -> None` | Warn where an operator-declared constraint fights the recommendation. |
| `app/engine/recommend.py` | 817-833 | `enrich(f, rec, constraints) -> Recommendation` | Ground a chosen target in this asset's own evidence and constraints. |
| `app/engine/risk.py` | 48-60 | `assessment_date() -> dt.date` | The date this assessment is made against. |
| `app/engine/risk.py` | 63-67 | `_year_fraction(when) -> float` | A date as a fractional year, so mid-year assessments are not rounded. |
| `app/engine/risk.py` | 70-93 | `triangular_cdf(x, a, c, b) -> float` | CDF of the triangular distribution with minimum a, mode c, maximum b. |
| `app/engine/risk.py` | 97-178 | class `QDayModel` | An operator-chosen scenario for when a CRQC arrives. |
| `app/engine/risk.py` | 130-132 | `QDayModel.mode_year(self) -> float` | The peak of the distribution: the single most likely year. |
| `app/engine/risk.py` | 135-148 | `QDayModel.median_year(self) -> float` | The year by which the scenario puts the arrival at even odds. |
| `app/engine/risk.py` | 150-151 | `QDayModel.basis_year(self) -> float` |  |
| `app/engine/risk.py` | 153-155 | `QDayModel.years_from(self, now_year) -> float` | Z: years from the assessment date to the chosen point of the scenario. |
| `app/engine/risk.py` | 157-158 | `QDayModel.sample(self, rng) -> float` |  |
| `app/engine/risk.py` | 160-163 | `QDayModel.cdf(self, year) -> float` | P(arrival <= year) under this scenario. Exact; see triangular_cdf. |
| `app/engine/risk.py` | 165-178 | `QDayModel.to_dict(self) -> dict` |  |
| `app/engine/risk.py` | 218-227 | class `ExposureModel` |  |
| `app/engine/risk.py` | 226-227 | `ExposureModel.to_dict(self) -> dict` |  |
| `app/engine/risk.py` | 316-331 | `exposure_model_for(purpose, algorithm_key) -> ExposureModel` | Which exposure model applies, from the finding's resolved purpose. |
| `app/engine/risk.py` | 335-354 | class `MoscaResult` |  |
| `app/engine/risk.py` | 353-354 | `MoscaResult.to_dict(self) -> dict` |  |
| `app/engine/risk.py` | 357-430 | `mosca(shelf_life, migration_years, qday, now_year, trials, seed, model) -> MoscaResult` | Evaluate Mosca's inequality under one Q-Day scenario. |
| `app/engine/risk.py` | 433-443 | `mosca_sampled(shelf_life, migration_years, qday, now_year, trials, seed) -> float` | The Monte Carlo estimate earlier versions reported, kept for comparison. |
| `app/engine/risk.py` | 520-530 | `_by_scanner(table, scanner, default) -> float` | Look up a per-sensor weight, tolerating a qualified scanner name. |
| `app/engine/risk.py` | 533-537 | `_sensitivity_shelf_life(sensitivity) -> float` |  |
| `app/engine/risk.py` | 569-625 | `resolve_inputs(f, criticality, override) -> dict[str, A.RiskInput]` | Work out X, Y, sensitivity and criticality, and where each came from. |
| `app/engine/risk.py` | 628-650 | `_container_state(f) -> tuple[str, float, str]` | Deployment state of a container finding, and what it does to the score. |
| `app/engine/risk.py` | 653-760 | `score_finding(f, qday, now_year, criticality, override) -> Finding` | Classify and score one finding in place, and return it. |
| `app/engine/risk.py` | 763-770 | `severity(score) -> str` |  |
| `app/engine/risk.py` | 773-797 | `score_all(findings, qday, now_year, overrides) -> list[Finding]` | Score every finding, weighting each by where its evidence lives. |
| `app/engine/risk.py` | 800-841 | `portfolio_summary(findings) -> dict` | Estate-level roll-up for the dashboard tiles. |
| `app/fspolicy.py` | 54-55 | class `PathRefused` | A path was rejected by policy. The message is operator-facing. |
| `app/fspolicy.py` | 59-103 | class `FsPolicy` | Boundaries and bounds for one scan. |
| `app/fspolicy.py` | 72-75 | `FsPolicy.note(self, reason, path) -> None` |  |
| `app/fspolicy.py` | 79-80 | `FsPolicy.expired(self) -> bool` |  |
| `app/fspolicy.py` | 82-88 | `FsPolicy.count_entry(self) -> bool` | Count one visited entry. False once the entry budget is spent. |
| `app/fspolicy.py` | 90-91 | `FsPolicy.exhausted(self) -> bool` |  |
| `app/fspolicy.py` | 95-103 | `FsPolicy.report(self) -> dict` |  |
| `app/fspolicy.py` | 106-126 | `resolve_root(path) -> Path` | Resolve a scan root, or refuse it. |
| `app/fspolicy.py` | 129-135 | `should_traverse(dirpath) -> bool` | Whether a directory encountered mid-walk may be descended into. |
| `app/fspolicy.py` | 138-153 | `escapes(path, root) -> bool` | True when ``path`` resolves outside ``root``. |
| `app/fspolicy.py` | 156-178 | `readable(path, root, policy) -> bool` | Whether a sensor may open this file. Records the reason when it may not. |
| `app/fspolicy.py` | 181-204 | `filter_dirnames(dirpath, dirnames, skip, root, policy) -> None` | Prune a walk's ``dirnames`` in place. |
| `app/fspolicy.py` | 224-257 | `open_checked(path, root, max_bytes) -> bytes` | Read ``path`` only if it still resolves inside ``root``. |
| `app/fspolicy.py` | 260-262 | `read_text_checked(path, root, max_bytes) -> str` |  |
| `app/knowledge/algorithms.py` | 104-146 | class `Algorithm` | One cryptographic algorithm at a specific parameter set. |
| `app/knowledge/algorithms.py` | 144-146 | `Algorithm.purpose_is_implied(self) -> bool` | True when the algorithm name alone settles what it is used for. |
| `app/knowledge/algorithms.py` | 149-150 | `_a(**kw) -> Algorithm` |  |
| `app/knowledge/algorithms.py` | 160-162 | `_register(alg) -> Algorithm` |  |
| `app/knowledge/algorithms.py` | 656-674 | `get(key) -> Algorithm` | Resolve an algorithm key, falling back to the family form then unknown. |
| `app/knowledge/algorithms.py` | 677-686 | `default_purpose(key) -> str` | The purpose implied by the algorithm name alone, or ``unknown``. |
| `app/knowledge/algorithms.py` | 689-691 | `purposes_for(key) -> tuple[str, ...]` | Every purpose this algorithm can serve. |
| `app/knowledge/algorithms.py` | 694-695 | `classify(key) -> str` |  |
| `app/knowledge/algorithms.py` | 698-699 | `is_quantum_vulnerable(key) -> bool` |  |
| `app/knowledge/algorithms.py` | 702-703 | `by_class(quantum_class) -> list[Algorithm]` |  |
| `app/knowledge/algorithms.py` | 706-710 | `summary() -> dict[str, int]` |  |
| `app/knowledge/purposes.py` | 102-107 | `normalise(value) -> str` | Coerce anything to a known purpose, defaulting to unknown. |
| `app/knowledge/rules_binary.py` | 28-33 | class `ConstantSignature` |  |
| `app/knowledge/rules_binary.py` | 124-139 | `_purpose_from_name(name, algorithm) -> str` | Read the operation off the symbol name, or return an empty string. |
| `app/knowledge/rules_binary.py` | 142-147 | `_syms(names, algorithm, label, conf) -> None` |  |
| `app/knowledge/rules_binary.py` | 220-224 | `version_note(library, version) -> str` |  |
| `app/knowledge/rules_source.py` | 101-138 | `_norm_alg(raw) -> str` | Map a source-level algorithm name onto a registry key. |
| `app/knowledge/rules_source.py` | 149-173 | `resolve_java_transform(m) -> dict` | ``AES/ECB/PKCS5Padding`` -> algorithm, mode, padding. |
| `app/knowledge/rules_source.py` | 186-215 | `resolve_java_signature(m) -> dict` | ``SHA1withRSA`` -> the *signing* algorithm, noting the digest. |
| `app/knowledge/rules_source.py` | 218-239 | `resolve_ecb(m) -> dict` | Resolve the cipher an ECB match actually applies to. |
| `app/knowledge/rules_source.py` | 242-246 | `resolve_named(alg) -> Callable[[re.Match], dict]` | A rule whose algorithm is fixed regardless of what matched. |
| `app/knowledge/rules_source.py` | 249-252 | `resolve_capture(m) -> dict` | Take the algorithm name straight from the first named/first group. |
| `app/knowledge/rules_source.py` | 255-267 | `resolve_openssl_evp(m) -> dict` | ``EVP_aes_128_cbc`` -> aes-128 + cbc. |
| `app/knowledge/rules_source.py` | 270-276 | `resolve_node_cipher(m) -> dict` | ``aes-128-cbc`` -> aes-128 + cbc. |
| `app/knowledge/rules_source.py` | 279-288 | `resolve_keysize(alg) -> Callable[[re.Match], dict]` | A generator call with an explicit key size, e.g. ``initialize(1024)``. |
| `app/knowledge/rules_source.py` | 296-322 | class `SourceRule` |  |
| `app/knowledge/rules_source.py` | 316-319 | `SourceRule.compiled(self) -> re.Pattern` |  |
| `app/knowledge/rules_source.py` | 321-322 | `SourceRule.applies_to(self, lang) -> bool` |  |
| `app/knowledge/rules_source.py` | 329-330 | `_add(*rules) -> None` |  |
| `app/knowledge/rules_source.py` | 460-463 | `_tls_key(raw) -> str` |  |
| `app/knowledge/rules_source.py` | 726-730 | `_resolve_rust_aes(m) -> dict` |  |
| `app/knowledge/rules_source.py` | 733-736 | `_resolve_suffix_size(prefix) -> Callable[[re.Match], dict]` |  |
| `app/knowledge/rules_source.py` | 746-756 | `_resolve_ring(table, padding) -> Callable[[re.Match], dict]` |  |
| `app/knowledge/rules_source.py` | 759-760 | `_resolve_rust_openssl_cipher(m) -> dict` |  |
| `app/knowledge/rules_source.py` | 974-977 | `rules_for(lang) -> list[SourceRule]` |  |
| `app/knowledge/rules_source.py` | 980-984 | `language_for(path) -> Optional[str]` |  |
| `app/models.py` | 99-105 | `strongest_assurance(values) -> str` | The highest assurance in a set, defaulting to capability when empty. |
| `app/models.py` | 109-130 | class `Evidence` | Where and how a finding was observed. |
| `app/models.py` | 129-130 | `Evidence.to_dict(self) -> dict[str, Any]` |  |
| `app/models.py` | 134-249 | class `Finding` | One cryptographic artefact, with all the places it was observed. |
| `app/models.py` | 185-188 | `Finding.refresh_assurance(self) -> None` | Set the finding's assurance from its evidence. |
| `app/models.py` | 191-196 | `Finding.assurance_breakdown(self) -> dict[str, int]` | How many evidence items sit at each assurance state. |
| `app/models.py` | 199-201 | `Finding.proves_use(self) -> bool` | Whether anything here shows the algorithm is actually reached. |
| `app/models.py` | 203-211 | `Finding.fingerprint(self) -> str` | Stable id, so the same artefact merges across detectors and scans. |
| `app/models.py` | 214-215 | `Finding.occurrences(self) -> int` |  |
| `app/models.py` | 218-219 | `Finding.primary_location(self) -> str` |  |
| `app/models.py` | 221-240 | `Finding.merge(self, other) -> None` | Absorb another finding for the same artefact. |
| `app/models.py` | 242-249 | `Finding.to_dict(self) -> dict[str, Any]` |  |
| `app/models.py` | 253-261 | class `ScanTarget` | What we were asked to scan. |
| `app/models.py` | 260-261 | `ScanTarget.to_dict(self) -> dict[str, Any]` |  |
| `app/models.py` | 265-306 | class `ScanResult` | One complete scan. |
| `app/models.py` | 276-277 | `ScanResult.duration(self) -> float` |  |
| `app/models.py` | 279-280 | `ScanResult.add(self, finding) -> None` |  |
| `app/models.py` | 282-286 | `ScanResult.counts_by_class(self) -> dict[str, int]` |  |
| `app/models.py` | 288-292 | `ScanResult.counts_by_scanner(self) -> dict[str, int]` |  |
| `app/models.py` | 294-306 | `ScanResult.to_dict(self) -> dict[str, Any]` |  |
| `app/netpolicy.py` | 98-99 | class `DestinationRefused` | A destination was rejected by policy. The message is operator-facing. |
| `app/netpolicy.py` | 103-138 | class `NetPolicy` | What the network sensor is permitted to reach. |
| `app/netpolicy.py` | 116-129 | `NetPolicy.from_env(cls) -> 'NetPolicy'` |  |
| `app/netpolicy.py` | 131-138 | `NetPolicy.describe(self) -> dict` | Policy as data, so a scan can record the rules it ran under. |
| `app/netpolicy.py` | 141-142 | `_truthy(value) -> bool` |  |
| `app/netpolicy.py` | 146-157 | class `Destination` | A destination that has passed policy and been resolved to addresses. |
| `app/netpolicy.py` | 156-157 | `Destination.label(self) -> str` |  |
| `app/netpolicy.py` | 164-220 | `parse_destination(raw) -> tuple[str, int]` | Split an operator-supplied destination into (host, port). |
| `app/netpolicy.py` | 223-229 | `_port_or_refuse(text, whole) -> int` |  |
| `app/netpolicy.py` | 236-271 | `address_refusal(addr) -> Optional[str]` | Why this address must not be probed, or None if it may be. |
| `app/netpolicy.py` | 274-284 | `_unwrap(addr) -> list[ipaddress._BaseAddress]` | Addresses embedded inside this one (IPv4-mapped, 6to4, Teredo). |
| `app/netpolicy.py` | 287-309 | `_resolve(host, port, timeout) -> list[tuple[int, str]]` | Resolve to (family, address) pairs, or refuse. |
| `app/netpolicy.py` | 312-375 | `vet(raw, policy) -> Destination` | Turn an operator-supplied destination into one that may be connected to. |
| `app/netpolicy.py` | 378-409 | `vet_all(raws, policy) -> tuple[list[Destination], list[dict[str, str]]]` | Vet a list of destinations. Returns (accepted, refusals). |
| `app/netpolicy.py` | 412-433 | `connect(dest, timeout) -> socket.socket` | Open a TCP connection to a vetted address of ``dest``. |
| `app/orchestrator.py` | 43-44 | class `InvalidSensor` | A requested sensor name is not one this tool has. Operator-facing. |
| `app/orchestrator.py` | 47-63 | `validate_sensors(sensors) -> list[str]` | Return the requested sensors, or raise naming every unknown one. |
| `app/orchestrator.py` | 66-72 | `_merge_stats(stats, sstats) -> None` | Fold one sensor's stats in without overwriting the shared blocks. |
| `app/orchestrator.py` | 75-120 | `_finish(raw, result, stats, profile, qday, progress) -> list[Finding]` | The half of a scan that is the same whatever produced the findings. |
| `app/orchestrator.py` | 148-156 | `_tag_evidence_domain(assets) -> None` |  |
| `app/orchestrator.py` | 159-164 | `_domain_counts(assets) -> dict[str, int]` |  |
| `app/orchestrator.py` | 167-185 | `_association(endpoints, stats) -> dict[str, Any]` | Record that the operator put repository and endpoint evidence together. |
| `app/orchestrator.py` | 188-315 | `scan_target(path, label, endpoints, sensors, profile, qday, max_files, progress, time_budget, net_policy) -> ScanResult` | Run the selected sensors over one target and return a scored result. |
| `app/orchestrator.py` | 327-342 | `_scrub(obj, prefixes, replacement) -> Any` | Replace a temporary root in every string of a stats tree. |
| `app/orchestrator.py` | 345-442 | `scan_github(url, ref, label, endpoints, sensors, profile, qday, max_files, progress, time_budget, net_policy, transport, limits) -> ScanResult` | Scan one exact commit of a public GitHub repository. |
| `app/orchestrator.py` | 449-450 | class `EndpointTargetError` | The endpoint list cannot be scanned as given. Operator-facing. |
| `app/orchestrator.py` | 453-474 | `validate_endpoints(endpoints) -> list[str]` | Check the syntax of an endpoint list without resolving anything. |
| `app/orchestrator.py` | 477-538 | `scan_endpoints(endpoints, label, profile, qday, progress, net_policy) -> ScanResult` | Inspect explicitly named TLS endpoints, with no directory involved. |
| `app/orchestrator.py` | 552-555 | `inspect_image(archive_path) -> dict[str, Any]` | Describe an archive without scanning it, for the console's picker. |
| `app/orchestrator.py` | 558-640 | `scan_image(archive_path, image, label, profile, qday, progress, time_budget, limits) -> ScanResult` | Scan one image inside one local container archive. |
| `app/preflight.py` | 31-53 | class `Report` |  |
| `app/preflight.py` | 35-36 | `Report.add(self, status, name, detail) -> None` |  |
| `app/preflight.py` | 39-40 | `Report.failures(self) -> int` |  |
| `app/preflight.py` | 43-44 | `Report.warnings(self) -> int` |  |
| `app/preflight.py` | 46-53 | `Report.render(self) -> None` |  |
| `app/preflight.py` | 56-58 | `_get(url, timeout)` |  |
| `app/preflight.py` | 61-66 | `_post(url, payload, timeout)` |  |
| `app/preflight.py` | 69-134 | `check_demo(rep) -> None` | Everything the demonstration depends on, checked before it is needed. |
| `app/preflight.py` | 137-296 | `run(base, demo_only) -> int` |  |
| `app/remote.py` | 100-104 | `_env_int(name, default) -> int` |  |
| `app/remote.py` | 108-137 | class `RemoteLimits` | Bounds on one remote acquisition. All are enforced, none are advisory. |
| `app/remote.py` | 128-137 | `RemoteLimits.describe(self) -> dict[str, Any]` |  |
| `app/remote.py` | 144-154 | class `RemoteError` | A remote acquisition failed or was refused. The message is operator-facing. |
| `app/remote.py` | 162-175 | class `RepoRef` | A validated public GitHub repository and an optional requested revision. |
| `app/remote.py` | 170-171 | `RepoRef.full_name(self) -> str` |  |
| `app/remote.py` | 174-175 | `RepoRef.url(self) -> str` |  |
| `app/remote.py` | 178-191 | `validate_ref(ref) -> str` | Return ``ref`` stripped, or raise. Empty means the default branch. |
| `app/remote.py` | 194-261 | `parse_repo_url(url, ref) -> RepoRef` | Validate an operator-supplied repository URL. Refuses anything unusual. |
| `app/remote.py` | 272-275 | class `Response` |  |
| `app/remote.py` | 278-280 | class `Transport` |  |
| `app/remote.py` | 279-280 | `Transport.get(self, url, accept, max_bytes, deadline, sink) -> Response` |  |
| `app/remote.py` | 283-302 | `_check_url(url) -> tuple[str, str]` | (host, path-with-query) for a URL this module may request, or raise. |
| `app/remote.py` | 309-331 | class `_PinnedHTTPSConnection` | An HTTPS connection to an address that has already passed policy. |
| `app/remote.py` | 325-331 | `_PinnedHTTPSConnection.connect(self) -> None` |  |
| `app/remote.py` | 334-404 | class `HttpsTransport` | The production transport. Every request is vetted and pinned. |
| `app/remote.py` | 341-404 | `HttpsTransport.get(self, url, accept, max_bytes, deadline, sink) -> Response` |  |
| `app/remote.py` | 407-422 | `_get(transport, url, accept, max_bytes, deadline, max_redirects, sink) -> Response` | GET with redirects re-vetted at every hop. |
| `app/remote.py` | 425-444 | `_api_error(resp, what) -> RemoteError` |  |
| `app/remote.py` | 452-462 | class `Resolution` |  |
| `app/remote.py` | 461-462 | `Resolution.url(self) -> str` |  |
| `app/remote.py` | 465-521 | `resolve(ref, transport, limits, deadline) -> Resolution` | Resolve a repository and revision to one exact commit SHA. |
| `app/remote.py` | 542-560 | class `ExtractStats` |  |
| `app/remote.py` | 551-552 | `ExtractStats._bump(self, bucket, reason) -> None` |  |
| `app/remote.py` | 554-560 | `ExtractStats.to_dict(self) -> dict[str, Any]` |  |
| `app/remote.py` | 563-564 | `_unsafe(msg) -> RemoteError` |  |
| `app/remote.py` | 567-580 | `_member_parts(name) -> list[str]` | Split a member path, refusing every escape form. |
| `app/remote.py` | 583-721 | `extract(archive, dest, limits, deadline, on_progress) -> ExtractStats` | Extract a GitHub tarball into ``dest`` under the allowlist policy. |
| `app/remote.py` | 729-761 | class `Snapshot` | One exact commit, on disk, with everything needed to cite it. |
| `app/remote.py` | 741-761 | `Snapshot.provenance(self) -> dict[str, Any]` |  |
| `app/remote.py` | 768-850 | `checkout(ref, transport, limits, progress, workdir) -> Iterator[Snapshot]` | Fetch one commit into a private temporary directory; always clean up. |
| `app/report.py` | 47-48 | `_e(v) -> str` |  |
| `app/report.py` | 51-57 | `_bar(count, total, colour) -> str` |  |
| `app/report.py` | 60-65 | `_optional_row(label, value) -> str` | A table row, or nothing at all when there is nothing to say. |
| `app/report.py` | 68-84 | `_status_cell(stats) -> str` | Complete or partial, and why. Never silently complete. |
| `app/report.py` | 94-146 | `_provenance_rows(stats) -> str` | Where the evidence came from, and which kind of claim each part is. |
| `app/report.py` | 149-156 | `_sensor_error_rows(stats) -> str` |  |
| `app/report.py` | 159-182 | `_refusal_rows(stats) -> str` | Policy refusals: endpoints, filesystem paths and archive members. |
| `app/report.py` | 185-206 | `_coverage_rows(stats) -> str` | What the scan could and could not read, stated rather than implied. |
| `app/report.py` | 209-237 | `_correlation_section(findings, stats) -> str` | Logical assets the evidence linked, and where linked evidence disagrees. |
| `app/report.py` | 240-339 | `_chain_block(f) -> str` | One asset's complete chain: evidence to action, nothing skipped. |
| `app/report.py` | 342-345 | `_full_inventory(findings) -> str` |  |
| `app/report.py` | 348-745 | `build(result, summary) -> str` |  |
| `app/scanners/binary.py` | 61-70 | `file_kind(head, path) -> Optional[str]` |  |
| `app/scanners/binary.py` | 73-109 | `iter_binaries(root, max_files, policy, coverage, state) -> Iterator[tuple[Path, str]]` |  |
| `app/scanners/binary.py` | 116-174 | `_elf_string_sections(data) -> list[tuple[str, bytes]]` | Return the (name, bytes) of an ELF's string tables. |
| `app/scanners/binary.py` | 177-178 | `_symbols_from_strtab(blob) -> set[str]` |  |
| `app/scanners/binary.py` | 196-223 | `_macho_thin_strtab(data, base, end) -> Optional[bytes]` |  |
| `app/scanners/binary.py` | 226-250 | `_macho_string_tables(data) -> list[bytes]` |  |
| `app/scanners/binary.py` | 253-259 | `_macho_symbols(data) -> set[str]` |  |
| `app/scanners/binary.py` | 275-281 | `_cstr(data, off, cap) -> str` |  |
| `app/scanners/binary.py` | 284-353 | `_pe_symbols(data) -> set[str]` |  |
| `app/scanners/binary.py` | 356-367 | `_symbol_table_names(data, kind) -> tuple[set[str], str]` | Names from the format's real symbol tables, and where they came from. |
| `app/scanners/binary.py` | 374-387 | `scan_binary(path, root, kind, coverage) -> list[Finding]` |  |
| `app/scanners/binary.py` | 390-497 | `analyse_bytes(data, rel, kind) -> list[Finding]` | Run all three techniques over a binary held in memory. |
| `app/scanners/binary.py` | 500-536 | `scan(root, max_files, on_progress, policy) -> tuple[list[Finding], dict]` | Scan every recognised binary under ``root``. |
| `app/scanners/certs.py` | 58-70 | `_import_x509()` | Import lazily so the rest of the tool works without the dependency. |
| `app/scanners/certs.py` | 73-108 | `iter_cert_files(root, max_files, policy, coverage, state) -> Iterator[Path]` |  |
| `app/scanners/certs.py` | 130-135 | `oid_to_algorithm(oid) -> Optional[tuple[str, str]]` |  |
| `app/scanners/certs.py` | 138-187 | `key_usage_purpose(cert) -> tuple[str, str]` | Resolve what a certificate's subject key is for, from its KeyUsage. |
| `app/scanners/certs.py` | 190-203 | `_key_details(pubkey, rsa, ec, dsa, ed25519) -> tuple[str, Optional[int]]` | Resolve a public key object to (algorithm key, size in bits). |
| `app/scanners/certs.py` | 206-238 | `_safe_key_details(cert, mods) -> tuple[str, Optional[int], str]` | Resolve the subject key, tolerating algorithms the library cannot load. |
| `app/scanners/certs.py` | 241-258 | `spki_sha256(cert) -> str` | ``spki-sha256:<hex>`` for a certificate's public key, or "". |
| `app/scanners/certs.py` | 261-423 | `_parse_certificate(der_or_pem, rel, mods) -> list[Finding]` |  |
| `app/scanners/certs.py` | 426-472 | `scan_file(path, root, mods, coverage) -> list[Finding]` |  |
| `app/scanners/certs.py` | 475-498 | `scan(root, max_files, policy) -> tuple[list[Finding], dict]` |  |
| `app/scanners/configs.py` | 97-130 | `iter_config_files(root, max_files, policy, coverage, state) -> Iterator[tuple[Path, str]]` |  |
| `app/scanners/configs.py` | 133-144 | `scan_file(path, root, kind, coverage) -> list[Finding]` |  |
| `app/scanners/configs.py` | 147-152 | `config_kind(filename) -> Optional[str]` | Which configuration dialect a filename implies, if any. |
| `app/scanners/configs.py` | 155-232 | `analyse_text(text, rel, kind) -> list[Finding]` | Parse configuration held in memory, for callers without a file. |
| `app/scanners/configs.py` | 235-249 | `scan(root, max_files, policy) -> tuple[list[Finding], dict]` |  |
| `app/scanners/container.py` | 55-56 | `_skip(path) -> bool` |  |
| `app/scanners/container.py` | 59-74 | `_provenance(image, lf, archive_path) -> dict[str, Any]` | The container-specific evidence every finding from an image carries. |
| `app/scanners/container.py` | 77-79 | `_location(image, lf) -> str` | A readable, unambiguous location for one file inside one image. |
| `app/scanners/container.py` | 82-88 | `_historical_note(lf) -> str` |  |
| `app/scanners/container.py` | 91-128 | `_decorate(findings, image, lf, archive_path, technique_ran, analyser) -> list[Finding]` | Attach container provenance without altering what the analyser decided. |
| `app/scanners/container.py` | 131-193 | `_analyse_file(lf, image, archive_path, cert_mods) -> list[Finding]` | Route one layer file to whichever existing analyser handles it. |
| `app/scanners/container.py` | 196-235 | `_metadata_findings(config, image, archive_path) -> list[Finding]` | Cryptographically relevant image metadata. |
| `app/scanners/container.py` | 238-310 | `scan(archive_path, image, limits, policy, on_progress) -> tuple[list[Finding], dict[str, Any]]` | Scan one image inside one local archive. |
| `app/scanners/deps.py` | 85-106 | `iter_manifests(root, max_files, policy, state) -> Iterator[tuple[Path, str]]` |  |
| `app/scanners/deps.py` | 109-133 | `_extract(text, kind, path) -> list[tuple[str, str]]` | Return (package, version) pairs from a manifest. |
| `app/scanners/deps.py` | 136-138 | `_version_tuple(v) -> tuple[int, ...]` |  |
| `app/scanners/deps.py` | 141-167 | `scan(root, max_files, policy) -> tuple[list[Finding], dict]` |  |
| `app/scanners/deps.py` | 170-172 | `manifest_kind(filename) -> Optional[str]` | Which ecosystem a manifest filename belongs to, if any. |
| `app/scanners/deps.py` | 175-247 | `analyse_manifest(text, kind, rel) -> list[Finding]` | Read a manifest held in memory, for callers without a file. |
| `app/scanners/network.py` | 108-161 | `parse_cipher_suite(name, tls_version) -> dict` | Decompose a negotiated cipher suite into its independent parts. |
| `app/scanners/network.py` | 164-168 | `_base_context() -> ssl.SSLContext` |  |
| `app/scanners/network.py` | 171-195 | `_probe_version(dest, version, timeout) -> Optional[dict]` | Try to complete a handshake pinned to one TLS version. |
| `app/scanners/network.py` | 198-220 | `_find_openssl() -> Optional[str]` | Locate an OpenSSL CLI new enough to offer hybrid PQC groups (3.5+). |
| `app/scanners/network.py` | 227-232 | `openssl_bin() -> Optional[str]` |  |
| `app/scanners/network.py` | 235-286 | `_probe_pq_group(dest, timeout) -> tuple[Optional[bool], str]` | Does this endpoint negotiate a hybrid post-quantum key exchange? |
| `app/scanners/network.py` | 302-336 | `_observe_negotiated_group(dest, timeout) -> tuple[Optional[str], str]` | Read the key-exchange group the server actually chose, if we can. |
| `app/scanners/network.py` | 339-366 | `_verify_trust(dest, timeout) -> tuple[Optional[bool], str]` | Attempt a *verifying* handshake, separately from the inspecting one. |
| `app/scanners/network.py` | 369-429 | `_cert_findings(der, endpoint, trust) -> list[Finding]` |  |
| `app/scanners/network.py` | 432-436 | `_name(cert, which) -> str` |  |
| `app/scanners/network.py` | 439-648 | `scan_endpoint(dest, timeout) -> list[Finding]` | Probe one vetted destination. |
| `app/scanners/network.py` | 651-708 | `summarise_endpoint(label, findings) -> dict` | One endpoint's facts in one place, each tagged with what it rests on. |
| `app/scanners/network.py` | 711-762 | `scan(targets, timeout, policy, on_progress) -> tuple[list[Finding], dict]` | Probe a list of operator-supplied destinations. |
| `app/scanners/source.py` | 45-49 | `_is_comment(line) -> bool` |  |
| `app/scanners/source.py` | 52-98 | `iter_source_files(root, max_files, policy, coverage, state) -> Iterator[Path]` | Walk a tree, yielding files we know how to read. |
| `app/scanners/source.py` | 189-198 | `_dotted(node) -> str` | Render ``a.b.c`` from an Attribute/Name chain. |
| `app/scanners/source.py` | 201-204 | `_const_int(node) -> Optional[int]` |  |
| `app/scanners/source.py` | 207-396 | `_scan_python_ast(path, text, rel) -> list[Finding]` |  |
| `app/scanners/source.py` | 403-471 | `_scan_patterns(text, lang, rel, skip_lines, problems) -> list[Finding]` |  |
| `app/scanners/source.py` | 474-495 | `analyse_text(text, rel, filename, problems) -> list[Finding]` | Run both passes over source held in memory. |
| `app/scanners/source.py` | 498-516 | `scan_file(path, root, problems) -> list[Finding]` | Scan one file. A read failure is appended to ``problems`` if given. |
| `app/scanners/source.py` | 519-633 | `scan(root, max_files, workers, on_progress, policy, scan_one) -> tuple[list[Finding], dict]` | Scan a directory tree. Returns (findings, stats). |
| `app/schema_validation.py` | 47-48 | class `SchemaUnavailable` | Official validation could not run. Never silently treated as a pass. |
| `app/schema_validation.py` | 51-62 | `provenance() -> dict[str, Any]` | Where the schemas came from, for anything that reports a result. |
| `app/schema_validation.py` | 65-72 | `available() -> bool` | Whether official validation can run in this environment. |
| `app/schema_validation.py` | 75-86 | `unavailable_reason() -> str` |  |
| `app/schema_validation.py` | 89-115 | `verify_checksums() -> list[str]` | Confirm the vendored schemas are the ones that were pinned. |
| `app/schema_validation.py` | 119-140 | `_validator(version)` | Build and cache a validator for one spec version. |
| `app/schema_validation.py` | 143-166 | `validate(doc, version) -> tuple[bool, list[str]]` | Validate against the official schema. Raises if it cannot run. |
| `app/schema_validation.py` | 169-194 | `report(doc, version) -> dict[str, Any]` | A result structure safe to serve over HTTP or print in CI. |
| `app/store.py` | 78-79 | `_columns(conn, table) -> set[str]` |  |
| `app/store.py` | 82-90 | `_migrate_to_2(conn) -> None` | Record which asset-identity version each override was saved under. |
| `app/store.py` | 96-102 | `_open() -> sqlite3.Connection` |  |
| `app/store.py` | 106-117 | `connect() -> Iterator[sqlite3.Connection]` | A connection that commits on success, rolls back on error, and closes. |
| `app/store.py` | 120-122 | `schema_version() -> int` |  |
| `app/store.py` | 125-135 | `init() -> int` | Create missing tables and apply pending migrations. Returns the version. |
| `app/store.py` | 142-143 | `_finding_to_row(f) -> str` |  |
| `app/store.py` | 146-153 | `_row_to_finding(payload) -> Finding` |  |
| `app/store.py` | 160-176 | `save_scan(result, summary) -> str` |  |
| `app/store.py` | 179-181 | `delete_scan(scan_id) -> None` |  |
| `app/store.py` | 188-202 | `list_scans(limit) -> list[dict[str, Any]]` |  |
| `app/store.py` | 205-214 | `get_scan(scan_id) -> Optional[dict[str, Any]]` |  |
| `app/store.py` | 217-231 | `get_findings(scan_id) -> list[Finding]` | Every finding of a scan, highest risk first. Never truncated. |
| `app/store.py` | 234-237 | `count_findings(scan_id) -> int` |  |
| `app/store.py` | 240-251 | `get_findings_page(scan_id, offset, limit) -> tuple[list[Finding], int]` | One page of findings and the total, for interactive views only. |
| `app/store.py` | 254-267 | `load_result(scan_id) -> Optional[ScanResult]` |  |
| `app/store.py` | 270-272 | `latest_scan_id() -> Optional[str]` |  |
| `app/store.py` | 283-300 | `save_override(override) -> AssetOverride` | Persist one asset's operator inputs. An empty override deletes the row. |
| `app/store.py` | 303-306 | `delete_override(asset_key) -> None` | Reset one asset to derived and default inputs. |
| `app/store.py` | 309-314 | `get_override(asset_key) -> Optional[AssetOverride]` |  |
| `app/store.py` | 317-321 | `list_overrides() -> dict[str, AssetOverride]` | Every override, keyed by asset. Loaded once per scoring pass. |
| `app/store.py` | 324-338 | `_row_to_override(row) -> AssetOverride` |  |
