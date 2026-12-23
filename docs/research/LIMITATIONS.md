# Limitations

What the tool does not do, does approximately, or does with a known gap.
Grouped by what a reader would rely on. Audit references are to AUDIT.md.

## Evidence and evaluation

- **No real-world accuracy figure exists.** The benchmark corpus is synthetic
  and was labelled by the project's authors; several detector fixes were made
  against it, most recently A-31 and A-32. Its perfect scores measure that
  corpus. The held-out evaluation (Experiment 2) and the comparison with
  another tool (Experiment 5) have not been run.
- **Rust and Swift rules** are tested only by unit tests written alongside
  them. The benchmark has no Rust or Swift cases.
- **Score weights are the authors' judgement**, not fitted to data. Experiment
  4 varies the inputs, not the weights.

## Detection

- **Pattern and structure only.** No type resolution or data flow. A key
  created in one function and used in another is two findings. A purpose
  settled by the using code is not carried back to where the key was created.
  An algorithm chosen at run time from configuration the scanner did not read
  is not found.
- **Bare EC curve objects** (`ec.SECP256R1()`) are recorded under the ECDSA
  registry entry for the curve, although the curve may serve ECDH. The
  purpose is left unresolved and no target is named (A-32). The algorithm name
  still says more than the evidence does. Keeping it preserves comparability
  with the benchmark labels.
- **Binary analysis** reads ELF symbol string tables, the Mach-O LC_SYMTAB
  string table (thin and universal) and PE import and export name tables. It
  does not read PE delay-load imports, Mach-O chained fixups, or symbols of
  stripped binaries that keep only dynamic imports. Constant matching on short
  signatures is down-weighted without corroboration.
- **Network** results depend on the local OpenSSL build. Without OpenSSL 3.5
  or later, post-quantum group support is reported as not determined.
- **Containers.** gzip, uncompressed and (with `zstandard` or Python 3.14)
  zstd layers. Bomb protection is strongest for zstd: its decoder counts every
  decompressed byte. For gzip layers, the tar reader's budgets count the members
  it keeps. Bytes skipped inside refused members are bounded by the time budget
  rather than a byte count.

## Assessment

- **Exposure probabilities are conditional** on the operator's Q-Day scenario,
  which is not a forecast. Experiment 4 shows severity bands and probabilities
  move substantially with the inputs; the ordering does not.
- **The default inputs are assumptions** (shelf life by sensitivity tier,
  migration time by sensor) and are labelled `default` until an operator
  reviews them.
- **Asset identity** (`asset_key`) includes the primary location. If a new
  call site sorts earlier than the old primary one, the key changes and a
  saved override stops matching (A-16). Overrides saved under the version-1
  key apply only where that key is unique.
- **Overrides apply to the viewed scan immediately**, and to other stored scans
  only at their next rescore (A-34). Historical scans are not rewritten.
- **The console opens at the default Q-Day scenario**, not the one the scan was
  last saved under. Exports use the saved scenario. The two can differ until
  the operator moves the control (A-12).

## Security

The threat model is a single local operator scanning code they are
authorised to read, with the console bound to loopback or protected by a token.

- **Parent-directory swap.** `open_checked` defeats a file being replaced by a
  symlink between check and open. It does not defeat a parent directory being
  replaced on a hostile local filesystem (A-23).
- **Deadline overrun.** No file starts after the deadline. Files already being
  read finish, and the binary sensor checks the deadline between binaries, so
  one large binary can overrun by its read time. Python threads cannot be
  killed (A-07).
- **Shared entry budget.** The five filesystem sensors each walk the tree.
  The entry budget and refusal counts are cumulative across those walks (A-28).
- **Token in the query string** is accepted on API routes, so it can reach
  access logs. The console uses it once, to obtain a strict same-site cookie
  (A-27).
- **Not a sandbox.** Archives and binaries are parsed in-process, by
  pure-Python parsers with bounded counts and offsets. Fuzzing was limited to
  seeded mutation of synthetic inputs.

## Remote repositories and live endpoints

Full list and rationale: REMOTE_AND_ENDPOINT_TARGETS.md §7.

- **Public GitHub over HTTPS only.** No other Git host, no private
  repositories, no credentials and no HTTP proxy. GitHub's unauthenticated
  API rate limit (about 60 requests an hour) applies, and each scan uses two.
- **One commit's tree, as GitHub archives it.** No submodule contents, no Git
  LFS objects (pointer files only), no history. Symlinks are not extracted.
  On a case-insensitive filesystem, paths that differ only by case collide,
  and the second is skipped, making the scan PARTIAL.
- **An endpoint fact describes one probe's handshake.** Other clients may
  negotiate differently, and nothing behind the endpoint is assessed.
- **Associating an endpoint with a repository verifies nothing.** The two are
  linked only where an identical public key appears in both.
- **No accuracy measurement** exists for remote repositories or live
  endpoints. Detection on a remote snapshot is the same code as on a local
  tree, and its accuracy on real repositories is as unmeasured as before.

## Scope

Not built, by design or for time: key-management systems, HSMs, Kubernetes,
enterprise identity, runtime instrumentation, a full parser rewrite, and any
AI or LLM component. FEATURE_STATUS.md lists the status of every capability.
