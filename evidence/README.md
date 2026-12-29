# Evidence: source detection measured on real projects

This directory checks the source sensor against lines of 24 real open-source
projects. Any accuracy figure quoted for source detection comes from here.
`benchmark/` is a synthetic regression corpus written by the tool's authors;
its precision and recall describe that corpus and must not be quoted as
accuracy.

## Read this before quoting a number

- **AI agents made the labels, not a human expert.** Two Claude agents read the
  source and wrote 893 labels. A third Claude agent re-read every one of them
  against the source line and corrected them. Agents of the same kind can share
  the same mistakes. No cryptographer has checked this set.
- **The sample is purposive.** Lines were picked to cover the variety of
  cryptographic APIs in each project. They are neither random nor exhaustive, so
  "found 18.9%" means 18.9% *of these labels*, never of a project's cryptography.
- **It is a development set.** Rules are being written with these labels in
  view. A better score here shows that known gaps were closed. It is not
  held-out evidence; `HELDOUT.md` says what would be.
- **Labels come from reading, but not wholly blind to the tool.** The first
  auditor's stated rule left test code out, yet 9 of the labels are in test or
  benchmark code, and the base tool found 8 of those 9, against 159 of 873 in
  production code. Those lines were most likely noticed in the tool's output.
  They are kept, marked `test`, and left out of the production figures; quote
  those. The second auditor resolved doubtful cases in the tool's favour.

## Use

    python evidence/fetch.py   --targets DIR              # check out the locked commits
    python evidence/measure.py --targets DIR --json new.json
    python evidence/measure.py --compare evidence/results/baseline-97777e9.json new.json
    python evidence/measure.py --unjudged new.json -n 25  # random findings to review
    python evidence/controls.py --targets DIR --from new.json

`fetch.py` runs nothing from a project. `measure.py` needs no network, checks
every commit and every labelled line before it scores, takes `--project` to do
one at a time and `--tool` to measure another checkout. All 24 projects take
about a minute and a half, half of it Django.

## Files

| File | Content |
|---|---|
| `targets.lock.json` | name, URL, commit, tree, licence as found in the checkout, languages |
| `labels/*.json` | the labels; no source text, only the SHA-256 of the stripped line |
| `labels-changelog.json` | every change made to the auditors' labels, with the reason |
| `reviewed/*.json` | verdicts on findings the base code reported |
| `results/` | the base-code result, the phase 1 result and the harness controls |

## Labelling rule

A label is a line that calls, implements, configures or selects an algorithm:
calls, key generation, algorithm tables, accepted-algorithm lists, type aliases
that fix an algorithm, method names in protocol tables. Not labelled: imports,
types of parameters, comments, documentation, operating-system random sources,
and code that only inspects the type of a key or cipher that already exists.

- `algorithm` is a registry key. `unregistered:<name>` marks one the registry
  does not have; a key registered later under that name matches as it is.
  `unknown` means the code decides at run time or names only a block mode, so
  "unknown" is the right answer.
- `accept` lists other names that are equally right, such as the digest in an
  HMAC table row.
- `purpose` is what the usage is for. A digest inside an HMAC is
  authentication, a block cipher inside a key wrap is key establishment.
  `unknown` means the code does not settle it, and claiming one is wrong.
- `quantum_vulnerable` follows the registry's Shor-broken class. TLS version
  constants are not flagged, because they name no public-key algorithm. The
  classical half of a hybrid is flagged; the hybrid itself is not.
- `checked` says how the label was re-verified: `context` (142) with the
  surrounding code open, `line` (740) from the line and its enclosing
  definition. Every label had at least the latter. Lines that do not name their
  algorithm were all checked with context.

## Scoring

The header of `measure.py` is the definition. In short: exact file and line,
source-sensor findings only, one finding for one label. A hit on another line
of the same multi-line call is reported as `nearby` and never counted as found.
A purpose is judged over everything claimed for the usage, so claiming several
at once is wrong.

Precision is a range. Its lower end treats each unjudged finding as wrong, its
upper end treats it as right. `unresolved` findings (algorithm "unknown", which
includes bare Java imports) stay in the total and count as neither. A finding
judged once is only reused for the same line, algorithm and purpose.

In the reviewed files, `test-code` marks test material shown as production and
`not-security` a random number nothing depends on. Both are true findings and
both are noise. Projects with up to 50 production findings were judged in full;
c-openssl, c-libssh2 and java-springsec by a seeded random draw of 60, 40 and
45 of the findings that no label explains.

## Baseline

`results/baseline-97777e9.json`, measured on tree `19f5f97` (the owner's commit
`97777e9`; the measured working copy calls the same tree `a594362`).

| Labels | Total | Found | Purpose right / unknown / wrong | Unresolved | Wrong algorithm | Missed |
|---|---|---|---|---|---|---|
| All | 882 | 167 (18.9%) | 142 / 18 / 7 | 9 | 12 | 694 |
| Production code | 873 | 159 (18.2%) | 134 / 18 / 7 | 9 | 12 | 693 |
| Quantum-vulnerable | 290 | 61 (21.0%) | 47 / 14 / 0 | 2 | 6 | 221 |

Of 1,418 findings placed in production code, 343 were judged true, 149 false,
117 unresolved, and 809 are unjudged: precision is between 24.2% and 81.2%.

### Against the auditors' totals

| | Auditors | Here | Difference |
|---|---|---|---|
| 1-A labels | 473 | 472 | 1 dropped |
| 1-A found | 79 | 79 | none |
| 1-A missed | 394 | 393 | the dropped label was a miss |
| 1-B labels | 420 | 410 | 10 dropped |
| 1-B found, all correct | 84 | 77 | 6 dropped; 1 purpose corrected, the tool's "unknown" is now "unknown" and not right |
| 1-B wrong purpose | 6 | 6 | none |
| 1-B wrong algorithm | 12 | 12 | none |
| 1-B unresolved | 13 | 9 | 4 are chosen at run time: "unknown" is the right algorithm, so they are found with purpose unknown |
| 1-B missed | 305 | 301 | 4 dropped |

So 1-B found is 77 + 1 + 4 + 6 = 88, and 79 + 88 = 167.

### Corrections to the labels

| Kind | Count | Example |
|---|---|---|
| dropped | 11 | `new Sha256Hash()` in Shiro, an empty object later filled with a decoded digest; an import line; a tag-size constant |
| wrong algorithm | 4 | ML-KEM-768 + P-256 and ML-KEM-1024 + P-384 hybrids labelled as plain ML-KEM; XChaCha20 labelled ChaCha20 |
| wrong purpose | 20 | RSA key generation in an SSH signing class was "unknown"; AES inside a CMAC was "encryption" |
| test, not production | 9 | certbot's integration-test harness |
| made more specific | 50 | AES to AES-256 where the table row says so; ChaCha20 to ChaCha20-Poly1305 |
| other right answers added | 24 | HMAC as well as SHA-1 for an `hmac-sha1` row |
| several answers reduced to one | 24 | `hmac,sha256` to HMAC, accepting SHA-256 |

No exact duplicates were found. Near repeats (a table and the calls it feeds,
the same list under two names) are separate lines and were kept.

### Does the harness react?

`results/controls.json` measures detectors whose quality is known in advance.

| Detector | Found of 882 | Purpose right | Precision, lower end |
|---|---|---|---|
| reads the labels | 882 | 882 | 98.8% (11 labels are "unknown") |
| reports nothing | 0 | 0 | - |
| RSA signature on every line | 93 | 61 | under 0.1% |
| "unknown" on every line | 11 | 0 | 0% |
| every algorithm on every labelled line | 882 | 16 | 1.5% |
| right algorithm, four purposes at once | 882 | 0 | 19.2% |
| the tool without its source sensor | 0 | 0 | - |
| the tool's findings moved down one line | 7 | 7 | 2.5% |

The fifth row is the reason the found share is never to be quoted without the
precision range: reporting everything finds every label.

## Known limits

- 1.2% of the labels are "unknown", which an indiscriminate detector gets.
- `also_on_line` lists second algorithms on a line only for digests, HMAC and
  RSA. If a detector names another algorithm that really is there while missing
  the label, it is called wrong until that field or a review is added.
- 14 Cython labels (`.pyx`) are a language of their own here; the base tool
  does not open those files.
- `java-shiro` was checked out with one file whose line endings differ from
  the index; no label is in it.
