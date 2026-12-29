# Held-out evaluation: protocol

The labels in `labels/` are a development set. Rules are written while looking
at them, so a score on them shows that known gaps were closed and nothing
more. A statement about code the tool has not seen needs the evaluation below.

This file deliberately names no project, no language mix beyond the general
rule, and no candidate list. Do not add any before the freeze in step 4.

## Roles

- **Selector and labeller**: has not written, reviewed or tuned a detection
  rule, and does not read `app/knowledge/` or `app/scanners/` until the end.
  Preferably a person who knows cryptographic code. If an AI agent does this
  work, say so beside every number that results from it.
- **Second labeller**: labels a random fifth of the same files without seeing
  the first set. Report how often the two agree; settle differences by reading
  the code together, before any scan.
- **Rule author**: learns the project names only after step 5.

## Steps

1. **Freeze the tool first.** Record the commit and tree. No detection change
   may enter the measured version after step 2 begins.
2. **Choose projects.** None from `targets.lock.json`, none mentioned in an
   audit, issue, test, fixture, demo or the documentation, and none that a
   rule author has looked at for this work. Write down the selection rule
   (for example: a public list, a date, a size range, a random seed) before
   applying it, and keep every project it yields. Dropping one afterwards
   needs a stated reason that does not depend on a scan. At least two projects
   per language that a result will be quoted for.
3. **Choose files, then label everything in them.** Recall means something
   only if the labeller lists every usage in a fixed scope.
   - List all source files of the project, test code included but marked.
   - Split them into two groups with a broad search that owes nothing to this
     tool's rules: files that mention any cryptographic library, algorithm or
     protocol name, and files that do not.
   - Draw files at random with a recorded seed: at least 20 from the first
     group (all, if there are fewer) and at least 20 from the second. The
     second group is what catches usages the search itself missed.
   - Read each drawn file from top to bottom and label **every** usage by the
     labelling rule in `README.md`. A file with none is recorded as empty:
     findings there are false, which makes precision measurable as well.
   - Never open a scan result, a finding or a rule while labelling.
   - Because the two groups are drawn at different rates, weight each file by
     the inverse of its chance of being drawn when estimating for a project.
4. **Freeze by hash.** Commit the lock file, the file list with seed, the
   labels and the empty files. Publish the SHA-256 of each and the commit that
   contains them. Keep the contents away from rule authors until step 5; the
   hashes can be published at once.
5. **Scan once** with the frozen tool and the unchanged harness. Save the full
   result, whatever it says.
6. **Judge every finding in the drawn files** that no label explains. If it is
   a real usage the labeller missed, record it as a labelling error, add the
   label, and report the score both before and after.
7. **Report** found, purpose and algorithm results, per language and for
   quantum-vulnerable usages, with counts beside every percentage and a 95%
   interval computed over projects or files, not over single lines, since lines
   from one file are not independent. Report failures as prominently as
   successes, and any departure from this protocol.

## Afterwards

The set is used up the moment a rule is changed because of it. Move it to the
development set, say so, and draw a new one for the next claim.
