# Vault Guard: Threat Model

This document states what Vault Guard is designed to defend against, what it is
explicitly **not** designed to defend against, and the trust boundaries of each
component. Publishing it honestly is itself a defence; security tools that
overstate their scope create a false sense of safety that is worse than no
tool at all.

For the per-flag security justification of `vault-guard proxy`, see
[`SECURITY.md`](../SECURITY.md). For local telemetry data flow, see
[`PRIVACY.md`](./PRIVACY.md).

---

## In scope

Vault Guard is a **regex- and entropy-based detection layer**. It is meant to
catch the high-frequency, low-sophistication leakage modes that account for
the majority of real-world incidents:

1. **Secret leakage in commits.** A pre-commit hook (`vault-guard scan
   --staged`) that blocks commits containing recognised credential shapes
   (API keys, database URLs, JWTs, SSH private keys, etc.).
2. **Secret leakage in CI.** SARIF output uploadable to GitHub Code Scanning,
   so detections appear inline on PRs without re-scanning.
3. **Secret leakage in editor / AI prompts.** Optional MCP server exposes
   `scan_text`, `scan_file`, and `scan_workspace` so an LLM client can
   pre-scan content before sending or applying it.
4. **Pre-commit hook reliability across managers.** Native git hooks, husky,
   lefthook, and `pre-commit` framework integrations are tested and
   first-class.
5. **Local-first telemetry.** Token usage and model-suggestion data live in a
   local SQLite database; nothing is uploaded.

## Out of scope

Vault Guard does not, and will not, claim to defend against:

- **Static application security testing (SAST).** Use CodeQL, Semgrep, or a
  language-specific SAST tool. We integrate (CodeQL runs in our own CI) but
  we do not reimplement.
- **Runtime exfiltration.** A malicious dependency that ships a credential to
  an attacker server at runtime is invisible to a pre-commit scanner.
- **Malicious dependencies that pass naïve checks.** A planned cooling-off
  feature (`vault-guard supply-chain --min-age 7d`) raises the bar but is not
  a substitute for code review.
- **Determined ReDoS authors.** The `extra_patterns` ReDoS guard is a
  conservative static heuristic (length cap, quantifier-density cap, nested-
  and alternation-quantifier shape detection). It catches the academic
  pathological shapes; it does not catch every pattern an attacker can
  construct. Real execution-time bounds require a regex engine like `re2`
  (planned). The **built-in** patterns are a separate matter. In 1.6.0 all 59
  were swept against adversarial input and timed at two input sizes to compare
  growth. The six that grew quadratically (`gcp-oauth`, `jwt-token`, and the
  four DSN rules) were bounded, `ssh-private-key`'s ambiguous repeat was
  rewritten, and every remaining rule measured linear. The claim is exactly
  that and no more: **measured linear on the adversarial inputs we
  constructed**, not a proof of linearity for all inputs. A future pattern edit
  can reintroduce the shape, which is why each bound carries a timing test (with
  one documented exception: the `jwt-token` segment bound is guarded
  structurally, because with its token-boundary lookbehind in place the bound is
  a constant factor rather than an asymptotic one and no practical input makes
  it cross a time budget). The sweep is a maintained, checked-in harness with a
  recorded baseline and a self-test that must detect the six
  historically-quadratic forms. It is a manual pre-release check rather than a
  CI gate, because timing on shared runners is noisy and a flaky security gate
  gets disabled. See [`REDOS_SWEEP.md`](./REDOS_SWEEP.md).

  The per-file budget is **not** an execution-time bound, and must not be read
  as one. Node's regex engine is **synchronous** and cannot be interrupted, so
  the budget is a **post-hoc** detector: it compares the CPU time of the scan
  (the scanning thread's where Node provides it, otherwise the smaller of
  process CPU and wall time) *after* the scan of a file has already returned,
  and a file over it is scanned once more from the same text before it is
  called untrusted. It cannot abandon, preempt, or otherwise
  time-bound a runaway scan; a catastrophic pattern still runs to completion and
  still blocks the process for as long as it takes. What the budget does is
  refuse to call that result trustworthy, turning an over-budget file into a
  fail-closed verdict on the staged path and a diagnostic on a directory scan.
  **The regex bounds are what bound time.**
- **Generic regex false positives.** Report as a normal issue. Improving
  signal/noise is product work, not security work.
- **Third-party dependency vulnerabilities.** Report to the upstream
  maintainer. We welcome a coordinated notification.

## Trust boundaries

### `vault-guard scan` (CLI)

| Input source            | Threat                                              | Mitigation                                                                   |
|-------------------------|-----------------------------------------------------|------------------------------------------------------------------------------|
| Files on disk           | Pathological filenames, symlink loops               | `realpathSync` for symlink resolution; `seen` set; binary-file skip.          |
| File names, in every mode | A text file renamed to a binary extension (`credentials.png`, `dump.bin`) to be skipped unread | A binary skip needs the extension AND the copy's own first 4096 bytes to agree (the format's signature plus non-text evidence; for `.bin`, a control byte that text does not use). Anything else is scanned as text and listed in `run.binary_type_mismatch`. The family table is a constant; no config key, attribute or file in the tree changes it. |
| `.vault-guard.json`     | ReDoS via `extra_patterns`                          | `validateRegexSafety` (length cap 256, quantifier-density cap, shape check). |
| File contents (built-in)| ReDoS via a catastrophic built-in pattern shape     | Every built-in repeat is bounded; all 59 rules measured linear on adversarial input (1.6.0 sweep), each bound guarded by a timing test. The per-file budget does **not** bound time: Node regexes are synchronous, so it is a **post-hoc** check that turns an over-budget file into a fail-closed verdict (exit 2) on every scan: staged, directory and pull-request. |
| `.vault-guard.json`     | Cross-trust load from a parent directory            | `loadConfig` walks only between `startDir` and the nearest `.git` root.       |
| `.vault-guard.json`     | Silent default fallback on parse error              | `loadConfig` throws `ConfigError`; CLI exits non-zero with the parser message. |
| `.vault-guard.json`     | A schema-invalid key silently dropped               | The schema check that used to run only in `config validate` runs on every load, on every path (CLI, MCP, editor extension). |
| Control inputs, on a pull request | A pull request mutes the scanner in the same commit that carries the secret: `ignore: ["**"]`, `severity_overrides` off, `fail_on: none`, a head-added `.vault-guard.local.json`, a rewritten baseline, a `.gitignore` over the committed file, or the key under a `vendor/` directory | `--trust-base <ref>`: config and baseline read from the base ref, head tree scanned, tracked-file set instead of the gitignore tester, vendored names anchored to the scan root. A changed control input is reported and not applied. Unresolvable ref, a ref equal to HEAD's commit, and a ref carrying HEAD's tree are all exit 2. |
| `.gitattributes`, on a pull request | A head-side `working-tree-encoding` (or `eol`, `filter`, `ident`) rewrites a committed key on checkout, for example into BOM-less UTF-16 the scanner would read as UTF-8 | Tracked content is read from the git blob by object id (the HEAD tree under `--trust-base`, the index in a plain scan), never only from the checkout. Any `.gitattributes` change between the base ref and HEAD is reported as a proposal. |
| Control files on disk   | A committed symlink at `.vault-guard.baseline.json`, `.vault-guard.json` or `.vault-guard.local.json` makes the reader echo, or `baseline --write` overwrite, a file outside the repository | Opened with `O_NOFOLLOW` and refused unless a regular file (a dangling link included); exit 2 before scanning. `baseline --write` writes by temporary file and rename. JSON parse messages are never echoed. The hook installer applies the same rules to the hook files it writes. |
| Git environment in a hook | A hook's `GIT_INDEX_FILE` or `GIT_DIR` makes a plain scan list a submodule, or another repository, through the wrong index | Plain and pull-request git calls run with git's local-repository variables removed; `--staged` keeps them, because the hook's index is what will be committed. |
| The workflow file itself | A pull request edits or deletes the job that runs the gate | Not solvable inside the tool: on a same-repo `pull_request` event GitHub runs the workflow from the head. Required-check branch protection, or a reusable workflow on a protected ref. Documented in the README and `GITHUB_ACTION.md`. |
| Repository git config   | `diff.relative` shrinks the staged file list        | Config forced off per invocation (`git -c diff.relative=false ...`); staged paths resolved against the worktree root, never the caller's cwd. |
| Git index, files on disk | A file the scanner cannot read, one over the 32 MiB limit, a tracked file missing on disk | Counted in `run.unscannable_files`; staged, directory and pull-request scans exit **2** and print no success line (see "Fail-closed behaviour"). |
| File contents (matched) | Token-leak surface on output                        | `maskValue` reduces to 4-char prefix + length tag; SARIF message omits value. |
| File contents (encoded media) | A demotion as a hiding place: a key planted inside a fake image payload to be lowered | A demotion needs every character of the match in the base64 alphabet, the match strictly inside a run of at least 1024 characters, and the run decoding to a binary format header (the declared one for a data: URI, otherwise PNG or JPEG only). It lowers to low, never removes, records the reason, and --fail-on low blocks on it. Nothing in the tree configures it. |

#### What the binary skip guarantees, and its boundary

No extension, by itself, ever removes text content from the scan: renaming
`credentials.txt` to `credentials.mov` changes no byte and is not enough to
be skipped. Changing the bytes is a different thing. A file whose first bytes
are a valid binary header followed by text is skipped, and so is a POSIX tar
with the `ustar` magic, although its members are stored uncompressed. That is
a change to the content, the same class as encoding or base64-wrapping a
secret, which no pattern scanner detects in any mode. `.bin` has no format
signature and is the weakest row: a text file that holds a control byte
outside the text set (ISO-2022-KR text, which uses SO and SI, is the known
case) and is named `.bin` with no declared `working-tree-encoding` is skipped.
Design: `docs/design/2026-10-17-media-skip-budget-retime-upgrade-note.md`,
section 2.

#### What the content demotion guarantees, and its boundary

A finding is lowered only on the bytes around it, never on a file name, a
path or a value from the scanned tree, and it is lowered, never removed. A
key that stands alone or is delimited keeps its severity wherever it sits.
The boundary: an author who builds a fake binary header around a key inside
a long base64 run gets that key reported at low instead of at its rule's
severity. That is a deliberate change to the content, the same class as
base64-encoding the key, which hides it from every pattern scanner
completely and costs less; the demoted finding is still reported with its
reason and still blocks under --fail-on low. Grouping changes no severity
and no verdict; accepting a group into the baseline accepts each member,
and a reviewer cannot tell a real member from a decoy by its shape.
Design: docs/design/2026-10-17-data-file-false-positives.md, section 2.

#### Fail-closed behaviour

A staged, directory or pull-request scan that did not scan a file it should
have is **incomplete**, not clean. The causes are a file that could not be
read, a file over the 32 MiB whole-file limit, a file whose scan exceeded the
per-file CPU-time budget on two passes, a tracked file missing on disk (pull-request mode, as a
sparse checkout produces), and a path named to the `check` command (which
takes several) that does not exist. An incomplete run has:

- exit code **2** (the same "cannot vouch for this result" code used when
  `git diff --cached` itself fails), never 0, and in preference to the
  exit 1 that findings alone would have produced;
- no `✅ SUCCESS` line in text output;
- `run.unscannable_files` and `run.unscannable` in JSON, `unscannable_files`
  in the SARIF run properties with the invocation marked
  `executionSuccessful: false` and one error-level notification per file, and
  an error-severity diagnostic naming the file and the reason;
- on stderr, in every output format, each file, the reason, and the exact
  `ignore.paths` entry that would declare it;
- the installed pre-commit hooks report exit 2 as an incomplete scan rather
  than a detection, and name no bypass: the check did not run, so bypassing
  it is not the remedy. For a real finding they name the recorded remedies
  (an inline directive, `ignore.paths`, the baseline), not a bypass flag.

A staged **submodule** pointer is not an unreadable file. Its index entry is
a gitlink with no blob behind it, so `--ignore-submodules=all` excludes it
from the staged listing; the submodule's own contents are that repository's
own gate to run.

#### A staged run is anchored at the repository root

A staged run resolves **everything** from the repository root, not from the
directory it was invoked in: the `.vault-guard.json` it loads, the
`.vault-guard.baseline.json` it consults, the `ignore` patterns it matches,
the fingerprints it computes, and every path it prints or serializes. Two
consequences follow, and both are intended:

- The same index gives the same verdict from any directory. A hook invoked
  from a subdirectory cannot publish absolute machine paths, cannot apply an
  `ignore` rule the root-level run would not have applied, and cannot
  produce a baseline fingerprint that only matches on one machine's layout.
- **A config or baseline that lives only in a subdirectory is not consulted
  on a staged run.** Only the repository root and above are searched. This
  is deliberate: the staged file set is repository-wide, so the rules
  applied to it must be repository-wide too. A per-directory config cannot
  govern files outside its own directory, and loading one that then matched
  against the root would make `ignore.paths: ["fixtures/**"]` mean
  `<root>/fixtures/` to the matcher and `sub/fixtures/` to whoever wrote it,
  silently exempting staged files nobody exempted.

A **directory** scan is unaffected and still loads its config from the
directory it was pointed at, which is also the tree it walks.

A **directory** scan fails closed on the same conditions. Until 1.9.1 it did
not, on the theory that unreadable entries in a walked tree are ordinary on a
developer's machine; that is false of the tree a CI gate is judging, where a
tracked file nobody could read is exactly the file nobody checked. The way out
is deliberate, never silent: fix the file, or declare it in `ignore.paths` in
`.vault-guard.json`. A declared file is never opened, the run exits on its
findings alone, and the number is reported as `config_ignored_files`. On a
pull-request run the config, and so the entry, is read from the base ref; a
pull request that adds its own exclude only proposes it.

### `vault-guard install-hook`

| Input source     | Threat                                                | Mitigation                                                  |
|------------------|-------------------------------------------------------|-------------------------------------------------------------|
| Existing hook    | Overwriting a user's existing pre-commit              | Detect existing hooks and merge an idempotent snippet.       |
| Repo discovery   | Operating outside a git work tree                     | `isInsideGitWorkTree` short-circuit before any FS write.     |

### `vault-guard proxy`

| Threat                                       | Default behaviour                                        | Opt-in escape hatch         |
|----------------------------------------------|----------------------------------------------------------|------------------------------|
| Confused-deputy via env-key fallback         | `401 missing_api_key` if caller omits `x-api-key`        | `--allow-env-fallback`       |
| Network exposure via non-loopback bind       | Refuses to start on anything other than loopback         | `--allow-public`             |
| OOM via non-streaming response buffering     | Wire is piped; usage tee capped at 1 MB; overflow drops | (none; this is the policy)  |
| Inbound payload DoS                          | Request body capped at 32 MB                             | (none; this is the policy)  |
| Lifecycle leak (DB rows lost on signal)      | `SIGINT`/`SIGTERM` runs `wal_checkpoint(TRUNCATE)`       | (none; this is the policy)  |
| Open-proxy abuse                             | Hostname pinned to `api.anthropic.com`; no path rewrite  | (none; this is the policy)  |

### `vault-guard mcp` (MCP server)

The MCP server runs as a stdio child of the editor / agent host. The trust
boundary is the editor process.

| Input source       | Threat                                                | Mitigation                                                       |
|--------------------|-------------------------------------------------------|------------------------------------------------------------------|
| Tool arguments     | Path traversal via `scan_file` / `scan_workspace`     | Resolved against the project root; refuses traversal and symlink escapes. |
| Tool arguments     | Path walks via `report_token_usage`                   | Each requested path is workspace-bounded before traversal.        |
| Tool arguments     | Arbitrary regex via `scan_text` (none today)          | No user-supplied regex on this surface; only the built-in set.    |
| `report_token_usage`| Untrusted token counts inflate local SQLite           | Counts are local-only and not used for any access-control choice. |

### Local telemetry (SQLite)

| Threat                                                | Mitigation                                                          |
|-------------------------------------------------------|---------------------------------------------------------------------|
| Sensitive context in `cwd` column (PII)               | HMAC-SHA256 digest with local salt; see [`PRIVACY.md`](./PRIVACY.md). |
| Unbounded growth                                      | 90-day retention by default (`VG_TELEMETRY_RETENTION_DAYS`).          |
| Loss of recent rows on crash                          | WAL mode; `closeAndCheckpoint()` runs on SIGINT/SIGTERM.             |

## Known limits

- **Regex-based detection ≠ semantic.** A novel credential format with no
  vendor prefix and entropy below the threshold will not be caught.
- **Pre-commit hooks can be bypassed** with `git commit --no-verify`. CI
  scanning is the second layer.
- **Entropy thresholds are tuned conservatively** to keep false positives
  manageable. Lowering them in `.vault-guard.json` (`entropy_threshold`) is
  supported but will increase noise.
- **Git history is not scanned.** Use `git-secrets`, `gitleaks`, or
  `trufflehog` for retro scans of `.git/objects/`.
- **BOM-less UTF-16 in an untracked file is not detected.** Untracked files
  have no blob, so they are read from disk with the BOM-only decoder. This is
  not a pull-request vector: everything a pull request carries is tracked and
  read from git.

## Reporting

See [`SECURITY.md`](../SECURITY.md). Vulnerability reports go to
**security@vaultcompass.io**, not the public issue tracker.
