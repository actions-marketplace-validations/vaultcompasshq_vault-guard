# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- The Windows `pre-commit.cmd` companion could run a file from the repository in place of the scanner (issue 316). cmd.exe looks for a command named without a path in the current directory before PATH, and the script runs at the repository root, so a committed `vault-guard.cmd`, `vault-guard.bat` or `vault-guard.exe` ran instead of the installed scanner, and one that exits 0 let the commit through. A `where.cmd` there stood in for the check before the scan, and a `node.cmd` for the `node` that npm's own `vault-guard.cmd` shim starts. The script now sets `NoDefaultCurrentDirectoryInExePath`, which turns that search off for it and for what it calls, before it runs anything, and looks for vault-guard with `where "$PATH:vault-guard"`, which searches PATH alone. A PATH that itself names the current directory is not changed. Only clients that run `pre-commit.cmd` directly are affected: Git for Windows runs the extensionless `pre-commit` hook through sh and never runs the `.cmd` file, and no affected client is known. The POSIX scripts are unchanged. The `test (windows)` CI job runs these cases with cmd.exe against the 1.15.5 file and the new one, and now also runs the hook through npm's shim for statuses 0, 1, 2, 3 and -1073741819.
- **Windows users whose client runs `pre-commit.cmd` must run `vault-guard install-hook` again in each repository.** Upgrading the package does not replace a `pre-commit.cmd` that is already installed. The command replaces the old file even though it reports `Hook already installed (POSIX + Windows .cmd companion)`, except when it refuses the install because the `pre-commit` beside it was edited after install: remove the edits, or pass `--force` to discard them, and run it again.

### Changed

- The text report says how to record a reviewed test value (issue 314). A provider-format rule such as `gcp-api-key` keeps its severity in a test path, so a made-up key in a redaction test blocks. When at least one such finding blocks, one line under the findings gives their count, says to first confirm the value is not a live key (and to rotate, not record, one that ever was), then gives the command (`vault-guard baseline <file> --write --include-critical`), the file it writes (`.vault-guard.baseline.json`), and that a pull-request run reads that file from the base ref only. The line is printed once per report, never for a finding outside a test path, a generic rule, a rule from `extra_patterns` or a finding that does not block. JSON, SARIF, severities and exit codes are unchanged.
- The CI gate pin and the vault-guard devDependency move to vault-guard 1.15.5, and the Action examples in README.md and docs/GITHUB_ACTION.md pin the v1.15.5 commit. The conductor, dep-guard and intent-guard pins are unchanged.

### Fixed

- `fingerprint.cap_exceeded` no longer counts a file whose finding a baseline entry in the old plain SHA-256 `file_digest` form suppressed (issue 284). Such an entry needs no slow digest, yet past the derivation cap its file was counted in `file_digests` as one that got none. The number is now the files a baseline entry needed a digest of and did not get one for, and the diagnostic and the text line say so. A finding that an old-form entry still suppresses does not by itself count its file; an old-form entry whose file has changed since suppresses nothing, and past the cap its file is still counted. The old form is also compared first, so a file whose findings are all matched in that form costs one read and two fast hashes of its bytes, however many findings it has, and no slow derivation; it still takes its place in the 10,000 per run. Findings, severities, fingerprints, what a baseline suppresses and exit codes are unchanged.

## [1.15.5] - 2026-12-22

A patch release, and a security release, with one fix (issue 283). The Windows
`pre-commit.cmd` companion hook read the scanner's exit status with
`if errorlevel`, which is true for that number or greater, so a negative
status, which is how Windows reports a crashed scanner, passed both tests and
the commit went through with no finished scan. It now lets a commit through
only when the status is exactly 0; any other status blocks it, and one that is
not 1 or 2 is reported as a scan that could not run. The file is also plain
ASCII with CRLF line ends now. Only clients that run `pre-commit.cmd` directly
are affected: Git for Windows runs the extensionless `pre-commit` hook through
sh and never runs the `.cmd` file, and no affected client is known.
Upgrading the package does not change a `pre-commit.cmd` that is already
installed. To replace it, run `vault-guard install-hook` again in each
repository that has one. When the `pre-commit` beside it is the vault-guard
hook as installed, the command replaces the old `pre-commit.cmd`, even though
it reports `Hook already installed (POSIX + Windows .cmd companion)`. When
that `pre-commit` was edited after install, the command refuses and leaves the
old `pre-commit.cmd` in place: remove the edits, or pass `--force` to discard
them, which replaces both files. A `pre-commit.cmd` that does not hold both
`vault-guard` and `scan --staged` is taken as somebody else's and is left
alone. Nothing changes on macOS or Linux: the POSIX hook text is byte-identical
to 1.15.4. No exit status, JSON key or config key changes. Still open, and not
fixed here: in the `.cmd` hook, a file named like the scanner
(`vault-guard.cmd`, `.bat` or `.exe`) at the repository root can run in
place of the scanner, because cmd.exe looks in the current directory first
(issue 316); it reaches the same clients, and no affected client is known. The
rest is CI pins, development dependencies and documentation.

### Security

- The Windows `pre-commit.cmd` companion let a commit through when the scanner crashed (issue 283). It tested `if errorlevel 2`, then `if errorlevel 1`, and cmd reads those as "N or greater", so a negative status, which is how Windows reports a crashed process (0xC0000005 is -1073741819), passed both tests and reached `no secrets in staged files` and `exit /b 0`: the commit went through with no finished scan. A status of 3 or more (9009, "not recognized") blocked, but as a scan that "could not complete". The script now reads the status once, on the line after the scan, and tests exact values as the POSIX templates do: 0 passes, 1 is findings, 2 could not complete, and any other value, negative or 3 and above, blocks the commit with `COMMIT BLOCKED: vault-guard could not run` and `vault-guard: the scan could not run (exit status N), so nothing was checked.` An environment variable named `ERRORLEVEL`, which would hide the real status from the script, is cleared first. The `test (windows)` CI job now runs the installed script with cmd.exe, under three code pages, against a stub scanner that ends with 0, 1, 2, 3, 9009 and -1073741819. Only the `.cmd` file is affected: `git.exe` runs the POSIX `pre-commit` through sh, and the POSIX scripts already blocked on any status they do not know and are unchanged.
- The same file is now plain ASCII with CRLF line ends, so its lines no longer open with an emoji. Through 1.15.4 it was UTF-8 with LF line ends, and on the Windows CI runner cmd.exe lost its place in it: it ran fragments of lines (`'errorlevel' is not recognized as an internal or external command`), never reached the scan, and blocked every commit, a clean one included.
- **Windows users must run `vault-guard install-hook` again in each repository.** Upgrading the package does not change a hook that is already installed. The command replaces an old `pre-commit.cmd` even though it reports `Hook already installed (POSIX + Windows .cmd companion)`. It does not replace it when it refuses the install, which it does when the `pre-commit` beside it is a vault-guard hook that was edited after install: remove the edits, or pass `--force` to discard them, and run it again. A `pre-commit.cmd` that does not hold both `vault-guard` and `scan --staged` is taken as somebody else's and is left alone.

### Changed

- The CI gate pin and the vault-guard devDependency move to vault-guard 1.15.4, and the Action examples in README.md and docs/GITHUB_ACTION.md pin the v1.15.4 commit.
- The guardrails job in CI runs the conductor Action at v1.3.1 (from v1.2.0), and the other family devDependencies move to what that release defaults to: conductor 1.3.1, dep-guard 0.23.1 and intent-guard 1.13.1. Nothing shipped in the package changes.

## [1.15.4] - 2026-12-20

A patch release, and a security release. A private key folded narrower than
40 columns and written as quoted string lines, behind a `#` or `//` comment
leader, or with a trailing ` +` continuation, was declined as documentation
and not reported in some shapes (issue 304); explicit-parameter EC keys were
hit hardest. Those shapes are now reported. Measured against the published
1.15.3 on 233,280 generated cases: no case 1.15.3 reports was lost, and an
independent run of 34,848 cases also lost none. The 1 MB input that made the
reverted change scan in quadratic time is a timing case and scans in linear
time, as do the long-run inputs that reach the new readings. That is what was
measured, not a proof that no key is missed. Still missed, and not addressed here: a `//` comment
leader with no space before the body, a key written out by `echo "..." >>`
lines, a few quoted folds whose last line is one character, `/* * */` blocks
and `&#10;`-joined bodies without an END footer, and a rare explicit EC shape
whose last line is a lone `+` after a line of only `/`. No exit status, JSON
key or config key changes. The rest is tests (the second path's cost cases
count its work instead of timing it against 1.13.4, pull request 308, with an
internal counter that is not exported), CI pins and documentation.

### Fixed

- Security (issue 304): a private key folded narrower than 40 columns and written as quoted string lines, behind a `#` or `//` comment leader, or with a trailing ` +` continuation, was declined as documentation and not reported in three shapes: a quoted line that opens with `//` (`"//8AAAA...`) lost its slashes, because the second PEM path peeled them as a comment leader; a token of only `/` and `+` that opens with `//` (`"////////`, or `////////` after `# ` or `// `, an explicit EC key's `ffffffff` folded at 8 or 9 columns) was peeled to nothing; and a trailing ` +` after the last body line was read as a base64 `+`. Explicit-parameter EC keys were hit hardest, because the 6-gram waiver from issue 299 needs the body to decode exactly; other key types lost a character in the same shapes. The second path now reads the region again only where its first reading had to guess: a second reading keeps those slashes as base64, and a third, used only when the last line is only `+` or `/`, also reads that line as syntax. A header is declined only when every reading declines it, so a key 1.15.3 reports is reported by construction; the readings after the first classify again only the lines they read differently, and run only when the region holds such a line. This re-lands the work of pull request 305, which was reverted before 1.15.3 because it stopped reporting some keys 1.15.2 reported and peeled a quote run in quadratic time; this version does neither. Measured against the published 1.15.3 on 180 keys made by openssl and ssh-keygen (RSA, EC on named and explicit curves, Ed25519, X25519, Ed448, OpenSSH), widths 8 to 40, 48, 64 and 76, 18 forms, with and without a footer: 233,280 cases, 168,956 reported by 1.15.3, 207,222 by this change, none lost and 38,266 newly reported. The input the revert named (1 MB of headers, each followed by `x `, 8,100 quotes and `x`) is a timing case, with four more that reach the new readings. Still missed: a quoted fold whose last line is a single `b`, `r`, `u` or `f` (a literal's prefix to the token peeling) on an explicit EC key, 14 of those cases; and a quoted or continued fold whose last line is a lone `+` or `/` (an Ed25519 key at 9 or 21 columns), as in 1.15.3. That is what was measured, not a proof that no key is missed.

### Changed

- The CI gate pin and the vault-guard devDependency move to vault-guard 1.15.3, and the Action examples in README.md and docs/GITHUB_ACTION.md pin the v1.15.3 commit. The conductor, dep-guard and intent-guard pins are unchanged.

## [1.15.3] - 2026-12-18

A patch release, and a security release. An EC private key written with
explicit curve parameters and folded narrower than 40 columns was declined as
documentation and not reported (issue 299, the residual 1.15.2 stated). A body
that is a complete EC key with explicit parameters, and whose private scalar is
not filler, is now reported. That was measured on generated keys at the narrow
widths and pinned by tests; it is not a proof that no key is missed. Still
missed, and not addressed here: the same keys written as quoted or
concatenated string lines (issue 304), and a body folded under 14 columns with
no END footer. A change for the quoted and concatenated forms was merged and
then reverted before this release, because it stopped reporting some keys
1.15.2 reports and made one input shape scan in quadratic time; it was never
published. No exit status, JSON key or config key changes. The rest is pins, a
development-only dependency update and npm keywords on the CLI package.

### Fixed

- Security (issue 299): an EC private key written with explicit curve parameters (`openssl ecparam -genkey -param_enc explicit`, not a named curve) was declined as documentation and never reported when folded narrower than 40 columns, with no placeholder marker in it; 1.15.2 stated this residual. The declining check was the second path's 6-gram variety test (`looksLikeKeyMaterial`): the curve's public constants (the P-256 prime is `ffffffff00000001` followed by zeros and `ff` bytes, the secp256k1 coefficient `a` is 32 zero bytes) repeat in the base64, so more than 0.15 of the 6-grams of the first 128 characters after the first line repeated. On some P-521 and secp256k1 keys at 16 to 18 columns the same constants also fill whole lines with `/` or `A`, and the mixed-line test (more than half of the first 24 lines of 16 or more characters must be mixed case) declined them too. Those two tests are now waived, and only those two, for a body that is a complete key structure as 1.15.2 defines it and, in addition, an EC key with explicit parameters: under `EC PRIVATE KEY` (SEC1) its `[0]` holds an X9.62 `ECParameters` SEQUENCE (INTEGER version 1 to 3, a field SEQUENCE opening with an OBJECT IDENTIFIER, a curve SEQUENCE, the base point OCTET STRING, the order INTEGER and an optional cofactor INTEGER); under `PRIVATE KEY` (PKCS8) its algorithm is id-ecPublicKey with such a SEQUENCE as its parameter and its inner key is SEC1. Its private scalar must be 16 or more bytes with at least half of them distinct, so a structure filled with zero or repeated bytes keeps the decline. The structure is read only when a body fails one of those two tests. A second cause at 8 and 9 columns: a line of only `/` (the base64 of `ff` bytes) was peeled as a comment leader and left empty, so the body lost those characters; a line of 8 or more `/` and `+` that opens with `//` is now kept as base64. The tests pin fixed keys on P-256, secp256k1, P-384 and P-521, SEC1 and PKCS8, byte for byte what openssl writes for the same scalar, at every width from 8 to 39 with a footer, 14 to 39 without one, and an uneven fold, plus the seeds the mixed-line test declined. Measured: seeds 1 to 150 of each of those eight key types at every width from 8 to 39 with a footer, none missed (31 missed before the mixed-line waiver, all at 16 to 18 columns); 358 keys freshly generated by openssl on seven curves (adding P-224, P-192 and brainpoolP256r1), at widths 8 to 64, none missed. That is what was measured, not a proof that no key is missed. A named-curve key, a truncated or lengthened explicit key, an explicit key under a label that does not match it, and an explicit key whose scalar is filler keep their verdict. A body folded under 14 columns without an END footer is still missed by design.

### Changed

- The CI gate pin and the vault-guard devDependency move to vault-guard 1.15.2, and the Action examples in README.md and docs/GITHUB_ACTION.md pin the v1.15.2 commit. The conductor, dep-guard and intent-guard pins are unchanged.
- `@vaultcompass/vault-guard` on npm lists six more keywords, the terms the repository's topics already use: `secrets-detection`, `sarif`, `github-actions`, `guardrails`, `ai-coding`, `mcp`. Nothing in the package's behaviour changes.

### Security

- Development-only dependency update: semver moves to 7.8.6 in the lockfile (GHSA-rfgr-cjwv-66j6, moderate); 7.8.5, which only @changesets/cli still resolved, is gone. It is not a runtime dependency of the published packages.

## [1.15.2] - 2026-12-15

A patch release, and a security release. A private key folded narrower than
40 columns whose base64 body happened to spell a placeholder marker was
declined as documentation and not reported (issue 293). A body that decodes to
a complete private-key structure for its PEM label is no longer declined for a
marker. That was measured on Ed25519 and RSA 2048 keys at the narrow widths,
with the other labels pinned by tests; it is not a proof that no key is missed.
Two misses remain and are not addressed here: an EC key with explicit curve
parameters folded under 40 columns (issue 299), and a body folded under 14
columns with no END footer. No exit status, JSON key or config key changes.
The rest is tests (the false-positive corpus uses fixed keys, and the
cost-ratio cases are timed in long batches on the thread's CPU clock), CI pins
and documentation.

### Fixed

- Security (issue 293): a private key folded narrower than 40 columns, or unevenly, was declined as documentation when its base64 body happened to spell a placeholder marker (`fake`, `sample`, or a standard one such as `example`) in its first or last 128 characters. 1.13.6 stated this residual. Measured with 1.15.1's rule at the six narrow shapes (widths 8, 12, 16 and 32 with a footer, 16 without one, an uneven fold), 11 of 200,000 random Ed25519 PKCS8 keys were missed (about 1 in 18,000), 11 of 50,000 RSA 2048 PKCS8 keys whose integers were replaced at random in a real key's structure (about 1 in 4,500), and 2 of 5,000 freshly generated RSA 2048 keys. A body that base64-decodes to a complete, consistent private-key structure for its PEM label is no longer declined for a marker: the same runs missed none of these keys, and the tests pin Ed25519, Ed448, EC P-256 and P-521 (PKCS8 and SEC1), RSA 2048 (PKCS8 and PKCS1), DSA, encrypted PKCS8 and OpenSSH keys with a marker in them. That is what was measured, not a proof that no key is missed. Complete means: the whole body is base64 and decodes (up to two `=` at the very end only, which may be short or missing, since a lone `=` folded onto its own line is padding and is not part of the joined body); for a DER label the outer element is a SEQUENCE of definite length that ends on the last byte, and its elements are, with no others: for `PRIVATE KEY` (PKCS8) INTEGER 0 or 1, an algorithm SEQUENCE holding an OBJECT IDENTIFIER, an OCTET STRING holding exactly one element, then only `[0]` and `[1]` in that order; for `RSA PRIVATE KEY` version 0 and nine INTEGERs, or version 1, nine INTEGERs and a SEQUENCE; for `EC PRIVATE KEY` INTEGER 1, a non-empty OCTET STRING, then only `[0]` and `[1]`; for `DSA PRIVATE KEY` six INTEGERs, the first 0; for `ENCRYPTED PRIVATE KEY` an algorithm SEQUENCE and a non-empty OCTET STRING. For `OPENSSH PRIVATE KEY` the blob is `openssh-key-v1`, three length-prefixed strings, a key count of 1 to 16, that many public keys and a private section of a non-empty multiple of 8 bytes that ends the blob (or is followed by exactly the 16-byte tag of an `@openssh.com` AEAD cipher); with cipher `none` the KDF is `none` and the two check numbers match. The structure is read only when a marker is found, and it only lifts the marker decline: every other test of the second path still applies, and a key 1.13.4's rule reports is reported as before. Two misses found in review are not addressed by this change: an EC key with explicit curve parameters (no marker needed) is missed at every width under 40, and a body folded under 14 columns without an END footer is missed by design, as 1.13.6 stated.
- What newly reports: a complete key whose base64 spells a marker by chance, and a real key with a marker written over some of its characters (`FAKE` or `EXAMPLEKEY` over part of the key material keeps the length, so the structure still adds up). The second is the accepted cost: such a key still leaks the rest of its material. What is still declined: a body that is not a complete structure and holds a marker, which covers every documentation fixture in the corpus tests (none changes its verdict, `FAKE in the first line` and `FAKEKEY in the middle of a token` included: random base64 with a marker inserted is not a structure); a truncated key, or one with characters added or removed, that holds a marker; each piece of a key cut by an omission line, judged alone as before; a structure that does not match its label (an Ed25519 PKCS8 body under `RSA PRIVATE KEY`); and every label not listed above (`PGP PRIVATE KEY BLOCK`, a legacy `Proc-Type: 4,ENCRYPTED` RSA key, whose body is ciphertext, and unknown labels), which keep the marker decline.
- Tests: the false-positive corpus test generated new keys on every run and so failed about once in 33,000 runs (issue 293). Its RSA 2048, EC P-256 and Ed25519 keys are now fixed, made from seeds through the SHA-256 chain the tests already use (the RSA primes are searched from the chain, so each is a working key), plus a fixed Ed25519 key whose base64 holds `FAKE`, all at every width the test covers.

### Changed

- The CI gate pin and the vault-guard devDependency move to vault-guard 1.15.1, and the Action examples in README.md and docs/GITHUB_ACTION.md pin the v1.15.1 commit. The conductor, dep-guard and intent-guard pins are unchanged.
- vault-guard init now writes the github/codeql-action upload-sarif pin at v4.39.6 (was v4.39.1), matching the repository's own workflows.

## [1.15.1] - 2026-12-13

A patch release, wording only. The pre-commit hook no longer offers
`git commit --no-verify` when it blocks a commit on findings and names the
recorded remedies instead; a plain `vault-guard scan` that fails no longer
says a commit was blocked; the warning count points to `--format json`, not
the nonexistent `--json`; and `vault-guard fix` no longer prints
`All files clean!` after a path it could not find, and says how many files it
checked and how many were not found. No exit status, JSON key or config key
changes. These are correctness fixes to what the tool tells a user, which is
what the patch rule in CONTRIBUTING.md allows a patch for. An installed hook
keeps its old text until it is removed and reinstalled with `vault-guard
install-hook`. The rest is CI pins and documentation.

### Fixed

- The pre-commit hook no longer offers `git commit --no-verify` when it blocks a commit on findings (audit 2026-12-09, item 4e). The exit-1 line of the native script, the husky script, the stanza merged into a foreign hook and the Windows `pre-commit.cmd` companion now reads `Remove the secret or unstage the file, then commit again. If a finding is not a secret, record that where a reviewer can see it: a vault-guard: ignore-line comment on the line, the path in ignore.paths in .vault-guard.json, or a baseline written with vault-guard baseline --write, adding --include-critical for a critical finding.` Exit statuses are unchanged. A hook written by 1.15.0 is still recognised as vault-guard's (its script and stanza are added to the released tables), so `install-hook` reports it as installed and leaves it as it is, and uninstall still removes it; remove it and run `vault-guard install-hook` again to get the new text. The `.cmd` companion is rewritten on every install and takes the new text then.
- `vault-guard scan` on a directory or a file no longer ends with `Commit blocked -- remove secrets before pushing`, since no commit is involved (audit 2026-12-09, item 4a). A plain scan that fails now ends with `BLOCKED: Scan failed -- remove the secrets listed above, then scan again`. `scan --staged`, the scan the hook runs, keeps the commit wording. Exit statuses are unchanged.
- The text-mode warning count said `run with --json for details`, but `scan` has no `--json` option and rejects it as unknown (audit 2026-12-09, item 4b). It now says `run with --format json for details`.
- `vault-guard fix` with a path that does not exist printed `File not found` and then `All files clean!` (audit 2026-12-09, item 4c). It no longer prints the success line over a file it did not read: when nothing named exists it says nothing was checked, and when some paths are missing it says how many files were checked and how many were not found. The exit status is unchanged (0 when no secret was found, 1 when one was).

### Documentation

- `summary.files` in JSON output is the number of files with at least one finding (the length of `results`), not the number of files scanned, which is `run.files_scanned`; a clean run has `summary.files` 0 (audit 2026-12-09, item 4d, which read the two as inconsistent). Both values are correct and unchanged; the README and docs/PRODUCT_SCOPE.md now say what each counts, and a test pins them on a run where they differ.
- README, docs/THREAT_MODEL.md and docs/INVARIANTS.md no longer quote the bypass hint as the hook's advice, and INVARIANTS.md has a section for the hook's findings message.

### Changed

- SECURITY.md: the supported version is the latest published minor (1.15.x), as in the sibling repositories; it used to say all of 1.x. Earlier minors are not patched.
- The CI `guardrails` job no longer sets up pnpm, restores a dependency cache or runs `pnpm install` before the conductor action, so no code from the pull request runs in that job before the gates (the 2026-12-09 audit's M2). The action installs the gates itself; dependencies are installed in the test, lint and bench jobs, which this job does not share a runner with. A workflow test now fails if a step that is not a checkout, a setup-node with no cache, or the co-author trailer check comes before the conductor action in any job.
- The CI conductor action pin and the @vaultcompass/conductor devDependency move to 1.0.0, and the gate devDependencies move to dep-guard 0.22.1, vault-guard 1.15.0 and intent-guard 1.11.0, the versions conductor 1.0.0 installs by default.
- The CI gate pin and the vault-guard devDependency move to vault-guard 1.15.0. The conductor, dep-guard and intent-guard pins are unchanged.
- The CI conductor action pin and the @vaultcompass/conductor devDependency move to 1.2.0. The dep-guard, intent-guard and vault-guard pins are unchanged.
- Documentation only, from the 2026-12-09 docs audit (no behaviour change). Added docs/release/stability-policy.md, which writes down what a version of vault-guard promises, and linked it from the README. The README's workflow example pins the Action by full commit SHA with the tag as a comment, as conductor's README advises.

## [1.15.0] - 2026-12-08

A minor release, and a security release. The `file_digest` that a committed
baseline holds for a marker-only entry (`ssh-private-key`,
`gcp-service-account` and every `extra_patterns` rule) is now `vg-fd-v2`, a
slow scrypt digest, where 1.14.0 and earlier wrote the plain SHA-256 of the
file, which let a low-entropy secret in a short file be guessed at hash speed.
Regenerate baselines with `vault-guard baseline --write`, but only once every
runner that reads the baseline (CI, hooks, laptops, an umbrella's pinned gate)
is on 1.15.0: a 1.14.x scanner cannot match the new digests and reports those
findings again. Both old forms, `vg-fp-v2` content fingerprints and the plain
SHA-256 `file_digest`, are honoured throughout 1.15.x with a
`baseline.outdated` warning and dropped no earlier than 1.16.0; this corrects
the 1.14.0 notes, which said `vg-fp-v2` would stop matching in this release. If
a baseline holding a plain digest of a short file was ever public, rotate the
secret. The pre-commit hook no longer says secrets were detected, or suggests
`--no-verify`, when the scan could not run (node not on the PATH, exit 127 and
the like); it still blocks and says nothing was checked. An installed hook
keeps its old text until it is removed and reinstalled with `vault-guard
install-hook`. API users: `fileDigest` is deprecated, not removed, and new
exports are listed under Security.

### Security

- A committed baseline no longer carries a plain SHA-256 of a file that holds a secret (audit 2026-12-08, M2). An entry for a rule that matches only a fixed marker (`ssh-private-key`, `gcp-service-account`, and every rule added with `extra_patterns`, which is always marker-only) is bound to the whole file by `file_digest`, and through 1.14.0 that was `sha256(file bytes)`. For a short file, such as a one-line env file matched by a user pattern, anyone holding the baseline who could guess the rest of the file could test values for the secret at hash speed: the exposure 1.14.0 closed for content fingerprints, left open here. `file_digest` is now `vg-fd-v2`, `scrypt(file bytes, salt = "vg-fd-v2" NUL path)` with the `vg-fp-v3` parameters (N = 2^12, r = 8, p = 1), under its own salt label so it is never the content fingerprint of the same bytes. Every `file_digest` changes; findings, severities and the positional key of those entries do not. A file digest is one derivation per baselined file, not per finding, and counts against the same 10,000 derivations per run as the content keys: a scan derives one only for a file that a marker-only entry of the baseline names at the finding's own position (under `--trust-base` that list is the base branch's, so a pull request cannot add to it), and `baseline --write` derives one per tracked file with an accepted marker-only finding. Past the cap the entry cannot match and the finding is reported, with the files counted in `fingerprint.cap_exceeded` (`ctx.file_digests`); `baseline --write` writes nothing and exits 2.
- Baselines holding the plain digest still match, like `vg-fp-v2` entries, throughout 1.15.x, and both old forms are dropped no earlier than 1.16.0: such an entry suppresses its finding under the same count and severity rules, the plain digest is computed in-process only to compare and is never written, and the run says the baseline is outdated (the `Baseline outdated:` text line, and the `baseline.outdated` diagnostic, whose `legacy_format` is `sha256 file_digest`, or `vg-fp-v2 and sha256 file_digest` when both kinds matched, with the new `file_digest_matches` count). Regenerate with `vault-guard baseline --write` from the repository root and commit it through review; the writer reports those entries as converted. Regenerate only when every runner that reads the file (CI, hooks, laptops, an umbrella's pinned gate) is on a release that reads the new form: an older scanner compares a `vg-fd-v2` digest with a SHA-256, never matches, and every regenerated marker-only entry blocks there. The same holds for `vg-fp-v3` keys and scanners older than 1.14.0, which the 1.14.0 notes did not say.
- Files this release writes carry `"file_digest_format": "vg-fd-v2"` at the top level, beside `content_fingerprint_format`; older readers ignore the field. A scoped `baseline --write <path>` refuses, writing nothing, while the file lacks that marker and holds an entry with a `file_digest` outside the path, because it would write a plain digest out again; run a full `vault-guard baseline --write` first. Under `--trust-base` the baseline is the base branch's, so a head cannot supply an entry in the old form for its own file.
- This is a minor release (1.15.0), not a patch: a baseline it writes holds `vg-fd-v2` digests that a 1.14.0 runner cannot match, so a team whose runners are on mixed versions sees suppressed findings reappear on the older ones. Correction to the 1.14.0 notes, which said baselines holding `vg-fp-v2` entries match "for this one minor release" and that "the minor release after the one that ships this matches `vg-fp-v3` only", which would have been this release: both old forms, `vg-fp-v2` content keys and the plain SHA-256 `file_digest`, are honoured throughout 1.15.x and dropped no earlier than 1.16.0. The `baseline.outdated` detail text now says so, where it said entries in the old format are accepted "until the next minor release only".
- Rotate, do not only regenerate. A plain `file_digest` already committed (in a baseline, in git history) stays guessable at hash speed. If a baseline that held one for a short file with a low-entropy secret was ever public, rotate that secret.
- API: `fileDigest(file, readBytes)` in `@vaultcompass/vault-guard-core` is deprecated, not removed: it still returns the plain SHA-256 of the bytes (null when they cannot be read), exactly as before, but that is no longer the `file_digest` a baseline holds and vault-guard no longer calls it or writes its output anywhere; use the baseline writer (`vault-guard baseline --write`). New exports: `fileDigestV2(relPath, bytes)`, `FILE_DIGEST_TAG`, `BASELINE_FILE_DIGEST_FORMAT`, `legacyFileDigestSha256(bytes)` (read-side compatibility only), `ContentKeyRun.fileDigest`, `ContentKeyRun.overCapFileDigests` and `ContentKeyRun.capExceeded`. `applyBaseline` also returns `legacyFileDigestSuppressed`, the part of `legacySuppressed` that matched a plain file digest, and `parseBaselineText` returns `fileDigestFormat`.

### Fixed

- The pre-commit hook no longer reports "secrets detected", with a `--no-verify` hint, when the scanner could not start (audit 2026-12-08, M1). With `vault-guard` on the PATH and `node` not on it, which is the ordinary state of a GUI git client or a coding agent's shell when node comes from a version manager, the shell's status is 127, and the native script, the husky script and the stanza merged into a foreign hook all treated every status but 0 and 2 as findings: a commit with nothing secret in it was blocked with a false verdict and the bypass as its last line. Status 1, and only 1, is now findings (the scanner's contract: 0 clean, 1 findings, 2 could not complete). Any other status (126, 127, a signal) still blocks the commit, with `COMMIT BLOCKED: vault-guard could not run` and a last line of the form `vault-guard: the scan could not run (exit status 127), so nothing was checked. Likely fix: make sure node and vault-guard are on the PATH of the shell that ran git, then commit again.` It never says secrets were detected and never mentions `--no-verify`. The branch for `vault-guard` missing from the PATH ends the same way: `vault-guard: the scan could not run (vault-guard is not on the PATH of the shell that ran git), so nothing was checked. Likely fix: install it (npm i -g @vaultcompass/vault-guard) or put it on that PATH, then commit again.` Exit 2 keeps its message. A hook written by an earlier release is left as it is by `install-hook` (it reports it as already installed), so remove the hook file, or the marked stanza, and run `vault-guard install-hook` again to get the new text. The Windows `pre-commit.cmd` companion is unchanged.
- `baseline.outdated` and `baseline.invalid` carried the baseline's absolute path in `ctx.path` on a plain scan, which put the home directory, so a username, into JSON output (and into any wrapper that prints a diagnostic's context). It is now the path from the repository root with forward slashes, as it already was under `--trust-base`.
- The text line and the diagnostic for the derivation cap said no baseline entry could suppress a finding past the cap. The code, by design, still honours an entry in an old form there (it costs one SHA-256, not a slow derivation, and comes from the same baseline as every other entry), so the wording now says what is true: no `vg-fp-v3` entry (and no `vg-fd-v2` file digest) can. No behaviour change; a test pins the combination.

### Changed

- The CI gate pin and the vault-guard devDependency move to vault-guard 1.14.0. The conductor, dep-guard and intent-guard pins are unchanged.

### Documentation

- The README says what the hook prints for each exit status, and that husky 9 runs no hook at all in a fresh `git worktree` or clone until the package manager's install has created `.husky/_` there: git finds no hook, nothing is scanned and nothing is said. That is husky's design; the native hook is not affected.
- The time a run at the derivation cap takes is no longer stated as a bound. The source comment gave "roughly half a minute to two minutes"; a full cap of 10,000 derivations took 7 min 45 s on a CPU-starved machine. Both figures are now given as measurements with their conditions, in the README and beside `CONTENT_KEY_DERIVATION_CAP`, and neither is a promise.
- README: every `extra_patterns` rule is marker-only and its baseline entry carries a `file_digest` (only the two built-in rules were named); `run.baseline_suppressed` is omitted when zero; the baseline example shows both format markers and a marker-only entry. docs/INVARIANTS.md: the MCP tool is `scan_workspace`, not `scan_directory` (the 1.14.0 entry below has the same slip); "Exit 1 means findings only" counts nine returns of the constant, not seven; the backward-pin entry cites the test by its current title; three new sections (the file digest, the baseline path in diagnostics, the hook's statuses) and the cap section says an old-form entry still matches past the cap. The 1.13.6 entry below said an empty-user URL is declined when its password is the scheme's own default port; for redis that list is 6379 and 6380.
- New tests for properties 1.14.0 had code for and no test at the level claimed: the CLI acting on the derivation cap (the `fingerprint.cap_exceeded` diagnostic, the text line, `baseline --write` refusing), and the MCP tools returning no in-process value digest.
- `run.placeholder_skips` is now listed with the other stable JSON fields in the README and in docs/PRODUCT_SCOPE.md. The field itself is unchanged since 1.13.4: a number on every run, zero included, in JSON and in SARIF (`runs[0].properties.vault_guard_run.placeholder_skips`), carrying no value, file or line. A wrapper that runs `scan --staged -f json` and prints its own summary does not show the `Skipped as placeholder: N` text line, so it has to read this field (issue 276). A test now pins the count on a staged JSON and SARIF scan, the command a pre-commit wrapper runs. No scanner or output change.

## [1.14.0] - 2026-12-07

A minor release, and a security release. The content fingerprint published in
JSON, SARIF and committed baselines is now `vg-fp-v3`, a scrypt digest, so it
no longer lets a low-entropy secret be guessed at SHA-256 speed (CodeQL
js/insufficient-password-hash). Every content fingerprint changes. Baselines
holding `vg-fp-v2` entries still match for this one minor release, with a
`baseline.outdated` warning; regenerate them with `vault-guard baseline
--write`. Fingerprints already published in the v2 form stay guessable: if a
low-entropy secret was ever flagged in a repository whose baseline or SARIF was
public, rotate it. GitHub code scanning may reopen dismissed alerts once, and
`SecretMatch.valueDigest` and `contentFingerprint` change for API users. The
details are under Security.

### Security

- A published content fingerprint no longer lets a secret be guessed at hash speed. The content key carried in JSON (`content_fingerprint`), SARIF and baseline `entries` was `sha256("vg-fp-v2" NUL path NUL rule NUL sha256(matched text))`: with the path and rule known, anyone holding a public SARIF upload or a committed baseline could test guesses for a low-entropy value such as a database password at billions per second. It is now `vg-fp-v3`, `scrypt(matched text, salt = "vg-fp-v3" NUL path NUL rule)` with N = 2^12, r = 8, p = 1 (4 MiB per derivation): the same on every machine, since the salt is fixed and public, but each guess costs a memory-hard derivation for one (path, rule) pair. The salt has no repository component, so a dictionary precomputed for a common pair (a `.env` file and the `database-url` rule, say) is reusable across repositories; none was added because the only stable repository identity is its root commit, which a shallow CI checkout cannot see, and CI and a laptop would then disagree. A value from a short guess list can still be found; the change removes the hash-speed shortcut, not the need to rotate. Every content fingerprint changes, the SARIF partial fingerprint key moves from `vault-guard/v2` to `vault-guard/v3`, and the `contentFingerprint(path, rule, value)` export now takes the raw matched text rather than a digest of it. Inside the process the per-match value digest (`SecretMatch.valueDigest`) is an HMAC-SHA256 under a random key drawn once per process, used only to compare and deduplicate; it is never written out, and the MCP `scan_directory` tool no longer includes it in its `results` (it carried the SHA-256 of the matched text before). Findings, severities and deduplication are unchanged. A scan with JSON or SARIF output, or with a baseline that has entries, pays one derivation per distinct finding, run four at a time; a text scan without a baseline pays nothing. The work is bounded at 10,000 distinct derivations per run (one scan, one baseline write, one MCP tool call), because the number of findings is chosen by the content scanned, a fork's pull request included: past it a finding is still reported and still counts toward the exit, but publishes only its positional fingerprint (`fingerprint`, SARIF `vault-guard/v1`), no v3 baseline entry can suppress it in that run, and a `fingerprint.cap_exceeded` warning diagnostic (and a text line) says how many. `baseline --write` refuses, writing nothing, when it would exceed the cap (CodeQL js/insufficient-password-hash).
- Baselines written by 1.13.x and earlier still match for one minor release: an entry in the `vg-fp-v2` form suppresses its finding under the same count and severity rules, computed in-process and never written out, and the run says the baseline is outdated (a `Baseline outdated:` line in text mode, a `baseline.outdated` warning diagnostic in JSON and SARIF). Regenerate it with `vault-guard baseline --write` from the repository root and commit it through review; the writer reports those entries as converted and writes `vg-fp-v3` only. The minor release after the one that ships this matches `vg-fp-v3` only.
- A scoped `baseline --write <path>` refuses, writing nothing, while the file still holds entries outside that path that may be `vg-fp-v2` keys (any file not yet written by this release), and asks for a full `vault-guard baseline --write` first. Files this release writes carry `"content_fingerprint_format": "vg-fp-v3"` at the top level; older readers ignore the field.
- Rotate, do not only regenerate. Content fingerprints already published in the `vg-fp-v2` form (in committed baselines, in git history, in SARIF uploads to code scanning, in saved JSON reports) stay guessable at hash speed, and no code change can recall them. If a low-entropy secret (a database password, a short API secret) was ever flagged in a repository whose baseline or SARIF was public, rotate that secret; regenerating the baseline only stops new exposure.
- GitHub code scanning: the content partial fingerprint key moves from `vault-guard/v2` to `vault-guard/v3` and every value changes, so code scanning may treat value-bearing findings as new alerts once after the upgrade, reopening ones that were dismissed. Dismiss them again after the first upload.
- API: `SecretMatch.valueDigest` is now an HMAC-SHA256 under a random key drawn once per process, not the SHA-256 of the match: compare it only within one process, never across runs or store it. The matched text now travels on the match under a symbol (`MatchValue` holder); a match that loses it (`structuredClone`, `postMessage` to a worker, a JSON round-trip) while keeping `valueDigest` makes `contentFingerprintForMatch`, `formatJson`, `formatSarif` and `applyBaseline` throw an error that says so. Pass the scanner's own match objects (object spreads keep the value), or delete `valueDigest` from a rebuilt match. `contentFingerprint(relPath, rule, value)` now takes the raw matched text. New exports: `ContentKeyRun`, `CONTENT_KEY_DERIVATION_CAP`, `primeContentFingerprints`, `contentKeyCapDiagnostic`, `legacyContentFingerprintForMatch`, `CONTENT_FINGERPRINT_TAG`, `CONTENT_FINGERPRINT_SCRYPT`.
- Development-only dependency override: glob moves to 14.0.6 (GHSA-c6wh-w8c3-cv3g and GHSA-qxr8-q827-836c, moderate). It is not a runtime dependency of the published packages.

### Changed

- The CI conductor action pin and the @vaultcompass/conductor devDependency move to 0.19.2, and the CI gate pin and the gate devDependencies move to dep-guard 0.21.0 and vault-guard 1.13.6, the versions conductor 0.19.2 installs by default.

## [1.13.6] - 2026-12-05

A patch release with detection fixes that apply to every scan mode. A private
key whose body is folded narrower than 40 columns or at uneven widths, and a
connection string with an empty user (`redis://:password@host`), were never
reported; both are now. Every private key 1.13.4 reported is still reported. One
runtime dependency of the MCP server, cross-spawn, moves past a critical
Windows advisory. Two declines have a cost, stated under Fixed.

### Fixed

- Security: a private key whose base64 body is folded narrower than 40 columns, or at uneven widths, was dropped as a "header without a body" and never reported (`openssl` reads such a key just the same). A key 1.13.4 reported is still reported (its rule runs unchanged: any line of the region that is a base64 token of 40 or more characters, mixed-case with a digit, `+` or `/`); in addition, a second path reports a run of single-token base64 lines of 64 or more characters in all (the size of an Ed25519 key), mixed-case with a digit, `+` or `/`, that is not the base64 alphabet (in steps of 1 or 2), and whose lines after the first look like key material: no placeholder marker, not one or two characters repeated, at least 0.85 of 6-grams distinct (0.6 for an unencrypted OpenSSH key, whose constant preamble does not count), fewer than 0.7 of its characters in English-looking words (0.85 when the rest is under 48 characters), most lines mixed-case. The shape tests (alphabet, repeated phrase, words) read the first 128 characters after the first line, the placeholder-marker check reads the first and last 128 characters of the whole body (so `EXAMPLE` or `FAKE` in the first line, or `FAKEKEY` in the middle of a token, is caught), the line vote reads up to 24 lines, and a body that base64-decodes to 85% or more printable ASCII (an encoded sentence) is declined. With an END footer the run is the span between the armor lines at any widths; without one it starts on the line directly after the header (the header must end its line), blank syntax lines such as the `\n" +` of a concatenation are skipped, an empty line ends it, and its lines are of one width of 14 or more columns. Only `Proc-Type:`, `DEK-Info:` and `Comment:` lines (case-sensitive, also inside a quoted literal) may be non-base64. A `=` or `==` is accepted only as the last line and adds no length, and a last line of only `+` or `/` counts as base64. A line that marks an omission (`...`, `. . .`, the ellipsis character, `[...]`, `<snip>`, `etc.`, `(truncated)`, a lone word such as `omitted` or `TRUNCATED`, or a token that ends in dots) splits the run, with or without a footer, and each piece must be 128 characters to count, so a truncated example is declined at any width. The cost: a real key of 64 to 127 characters with a stray omission line is reported only if one line has 40 or more characters. Measured on 280,800 Ed25519, X25519, EC P-256 and RSA 2048 narrow folds with a footer, none was declined (without a footer, folds under 14 columns are declined by design). A random body can still contain a marker such as `fake` or `sample` by chance; at about 1 in 18,000 narrow-folded Ed25519 keys and about 1 in 4,000 RSA keys such a key is declined. 1.13.4 declined those keys too.
- Security: a connection string with an empty user, `redis://:password@host` (the usual Redis form) or `postgres://:password@host/db`, matched none of the four URL rules, so its password was never reported. An empty user is now allowed. A placeholder password (`changeme`, `${VAR}`, `<password>`), a masked one (`**`), a `%VAR%` reference and a quoted string concatenation (`'+os.environ['PW']+'`, with or without spaces) are declined. With an empty user, the following are also declined: `xxx`, dots, `%2A%2A%2A`, bullets, `%s`, `%v`, Python `%(name)s`, `#{ENV['X']}`, `null`, `undefined`, `none`, `nil`, `-`, `?`, and the scheme's own default port (`redis://:6379@host`, a typo of `host:port`; for redis and rediss also 6380). With a user the 1.13.4 verdict stands for those (`postgres://app:none@host/app` is reported). An empty password is still not a credential. Any other number is reported as a password.
- A connection string with an empty user and a placeholder password, such as `postgres://:${PW}@db/app?x=postgres://admin:...@db2/app`, no longer hides a second URL written in its path or query: the postgres and mysql path capture stops before a `scheme://`. The masked (`****`), `%VAR%` and `'+x+'` declines apply only to an empty user, a form 1.13.4 did not match at all. One decline is new for a URL with a user: a quoted concatenation whose inside is an expression, a lowercase name or an UPPER/snake name, such as `os.environ['PW']` or `DB_PASS`, is declined; 1.13.4 reported those. A real password that is itself wrapped in quote and plus signs is therefore no longer reported.
- A header followed by code, prose or a long run of whitespace costs the second path a line or two, not the whole 8192-character region.
- The expressions that peel quotes, commas and plus signs from a PEM body line took time quadratic in the length of a long run of those characters (8000 of them took 0.5 to 0.8 s per line); they are now linear.

### Changed

- The CI conductor action pin and the @vaultcompass/conductor devDependency move to 0.19.1, and the vault-guard devDependency moves to 1.13.5 where the repository carries one. conductor 0.19.1 installs vault-guard 1.13.5 by default.
- The CI gate pin and the vault-guard devDependency move to vault-guard 1.13.5. The conductor, dep-guard and intent-guard pins are unchanged.
- The @vaultcompass/vault-guard package declares its license (MIT) in package.json, so npm shows it. The repository and the other packages were already MIT.

### Security

- Dependency overrides: cross-spawn moves to 7.1.2 (GHSA-ghv9-86vm-4v8m critical, GHSA-m6qr-m48x-3xhh and GHSA-w3gc-668g-rf8f high: command injection on Windows when a batch file is spawned) and minimatch to 11.0.10 (GHSA-cf2h-pxjq-68xw high, two moderate). cross-spawn reaches @vaultcompass/vault-guard-mcp at runtime through @modelcontextprotocol/sdk; minimatch is development-only. glob is left where it is: its three moderate advisories are in development-only paths under jest, and the fix crosses majors.

## [1.13.5] - 2026-11-16

A patch release with one security fix: a tracked file whose path starts with
two dots, such as `..env` or `..cfg/creds.txt`, was treated as outside the
repository and skipped without a word in every scan mode, so a secret in it
was missed. Such files are scanned again. The CI gate pins, the gate
devDependencies and two development-only dependency overrides move as well.

### Fixed

- Security: a tracked file whose path starts with two dots, such as `..env` or `..cfg/creds.txt`, is scanned again. Every check for "this path is outside the root" tested whether the relative path began with `..`, which also matches a first segment that merely starts with two dots, so in a plain scan, under `--trust-base` and under `--staged` such a file was dropped without a word and a key in it was never reported; `--trust-base` also refused a target named `..env` as outside the repository. The check is now the `..` segment itself (`climbsOut`), at every site in core, the CLI and the MCP server.

### Changed

- The CI conductor action pin and the @vaultcompass/conductor devDependency move to 0.19.0, and the CI gate pin and the gate devDependencies move to dep-guard 0.20.1, vault-guard 1.13.4 and intent-guard 1.10.6, the versions conductor 0.19.0 expects.

### Security

- A pnpm override moves the development-only `minimatch` copies (9.0.9 and 10.2.6, through jest and eslint) to 11.0.5, closing Dependabot alert 66 (GHSA-g3hv-75wg-m249). It is not in any published package.
- The repository's pinned `hono` override moves from 4.13.13 to 4.13.17, closing five Dependabot alerts (67 to 71) on the lockfile. hono reaches the MCP package through `@modelcontextprotocol/sdk` and is not bundled into any published package, so an installed vault-guard resolves hono on its own and was not held at the old version by this pin.

## [1.13.4] - 2026-11-15

A patch release with two fixes: a value the scanner declines as a placeholder
is now counted, in the text summary when the count is above zero and in JSON
and SARIF as `run.placeholder_skips` on every run, without changing which
values are skipped; and the release smoke test waits for the core and
telemetry packages at the published version to be visible on npm before
installing the CLI, which failed with ETARGET on 1.13.3. The CI gate pin and
the guardrail gate devDependencies move as well.

### Changed

- The CI gate pin and the vault-guard devDependency move to vault-guard 1.13.3. The conductor, dep-guard and intent-guard pins are unchanged.
- The CI conductor action pin and the @vaultcompass/conductor devDependency move to 0.18.1, and the dep-guard and intent-guard devDependencies move to 0.20.0 and 1.10.6, the versions conductor 0.18.1 expects on a push run.

### Fixed

- A value declined as a placeholder is counted. The text summary prints `Skipped as placeholder: N` only when N is above zero. JSON and SARIF carry `run.placeholder_skips` on every run, including zero. `--verbose` lists the file and line when the count is above zero and does not print the value. The count is a match declined by `isPlaceholderSecret` and a connection string declined by `isNonSecretConnectionString`. `Suppressed` is unchanged: it is still only baseline entries and inline ignore directives. Which values are skipped is unchanged.
- The release smoke test waits until `@vaultcompass/vault-guard-core` and `@vaultcompass/vault-guard-telemetry` at the published version are visible on npm before installing the CLI. On 1.13.3 the install failed with ETARGET while those packages were still propagating.

## [1.13.3] - 2026-11-09

A patch release with the fixes from the 2026-11-08 re-grade: the postgres,
mysql, mongodb and redis URL rules report a DSN with a single quote in the
password again, match the scheme in any case and report a redis URL without a
port; `init --revert` and the uninstaller no longer remove a stanza the user
edited or report as uninstalled a hook that still runs vault-guard; and
`install-hook` and `init` no longer report as installed a native hook git will
not run for want of the execute bit.

### Fixed

- The postgres, mysql, mongodb and redis URL rules report a DSN whose password holds a single quote again, as 1.13.1 did; 1.13.2 stopped reporting it. A single quote is legal unencoded in a URL password. docs/RULES.md now lists false negatives the rules still accept. They include a raw double quote or backtick in the password, a slash or any quote in the user part, an empty user part (`redis://:password@host:6379`), a userinfo with no colon, and a password that begins with `//`.
- `vault-guard init --revert` and the uninstaller remove the vault-guard stanza from a merged hook only when the lines between its markers are a stanza vault-guard released (CRLF and trailing whitespace aside). A stanza with a line added, removed or changed inside it, or a hook with more than one stanza, is refused with exit 1, the hook is named and nothing is changed, on the native and the husky path; before, the whole marked block was removed with any line the user had put inside it, and revert said the hook was uninstalled.
- `vault-guard init --revert` no longer says "uninstalled hook" while the hook still runs vault-guard. When the stanza comes off a hook whose own lines still run `vault-guard scan` (for example a hook vault-guard wrote whose scan line gained a flag or a second space, or whose header line was deleted), the hook is given back as it was before install and revert says it left the hook in place.
- `vault-guard install-hook` and `init` no longer report a native pre-commit hook as installed when git will not run it for want of the execute bit, so a staged secret no longer passes after a "successful" install (closes 232). A hook vault-guard wrote whole is made executable again and the message says so; a hook with somebody else's lines in it, merged or not, is refused with exit 1, named and left unchanged, with a note to run chmod +x on it, since that would also start running those lines. Windows and the husky 9 tracked hook, which husky runs through sh, are unaffected.
- The postgres, mysql, mongodb and redis URL rules now match the scheme in any case (`POSTGRES://` was not reported), and the redis rule reports a URL without a port. A credential-less redis URL in a single-quoted value followed on the same line by a single-quoted value with an at sign can now be reported, as the other three rules already could. Shapes docs/RULES.md lists as still not reported include an IPv6 host in brackets, a JDBC URL with the credential in its query string, and a scheme-relative URL.

### Changed

- Release workflow tests now fail a publish step or job marked continue-on-error, a publish from a package directory instead of the packed tarball, and a skip of an already-published version that does not return before publishing. The workflow itself is unchanged.

## [1.13.2] - 2026-11-07

A patch release with the fixes from the 2026-11-06 audit: the postgres,
mysql, mongodb and redis rules judge only the URL that holds the credential,
`install-hook`, `init --revert` and the uninstaller never delete or rewrite a
hook vault-guard did not write whole, and a refused `install-hook` exits 1.
It also moves the ignore library to 7, which changes what a config ignore
pattern with a negated character class excludes; read the note under Changed
before upgrading if `.vault-guard.json` has one.

### Changed

- The CI conductor action pin and the @vaultcompass/conductor devDependency move to 0.18.0, and the @vaultcompass/dep-guard devDependency moves to 0.18.2, the version conductor 0.18.0 expects on a push run.
- vault-guard init now writes the github/codeql-action upload-sarif pin at v4.39.1.
- vault-guard init now writes the actions/checkout pin at v7.0.1 (was v4.2.2).
- The ignore library moves from 5 to 7. Config ignore patterns, and .gitignore matching when scanning a directory outside a git repository, now follow git for negated character classes such as [!a], runs of three or more asterisks, and backslash escapes. Inside a git repository, .gitignore matching is unchanged; config ignore patterns change there too.
- A negated character class in `.vault-guard.json` `ignore.paths` or `ignore.patterns` now excludes the files git would: `[!a].cfg` skips `b.cfg` and `c.cfg` and scans `a.cfg`, inside and outside a git repository, where every release before 1.13.2 skipped `a.cfg` and scanned the other two. Outside a git repository a `.gitignore` pattern such as `[!a].txt` changes the same way. A pattern written for the old meaning now drops files out of the scan that it used to keep in, and scans the one it was written to skip; check every `[!` pattern in `ignore.paths` and `ignore.patterns` when upgrading and rewrite it for the git meaning.
- The release workflow now creates the GitHub Release in a job of its own,
  which holds `contents: write` and nothing else. The npm publish job keeps
  `id-token: write` and now only reads, so a failed Release page can be
  re-run on its own without re-publishing (issue 235). This does not touch a
  published package.

### Fixed

- `vault-guard install-hook` exited 0 whenever installation was refused, so a
  caller could not tell a refusal from a success. Those refusals now exit 1.
  A successful install still exits 0, and a usage error still exits 2.
- The postgres, mysql, mongodb and redis URL rules now start the match at the URL that holds the credential: the matched URL cannot begin before the credential's own scheme (the user part stops at a slash or quote, the password part at a quote or `://`, and a password may not begin with `//`), so only that URL is judged by the sample-value check. A password that begins with `//` is no longer matched.
- `vault-guard init --revert` and the uninstaller delete a pre-commit hook only when its bytes are a script vault-guard wrote (CRLF and trailing whitespace aside), remove exactly the vault-guard stanza from a hook it was merged into, and otherwise keep the hook, exit 1 and say what to remove by hand; that includes a merged hook whose remainder is still a vault-guard script with edits. `init --revert` removes the hook first and, when the hook is refused, removes no other file. A hook whose own line runs vault-guard is left in place, `init --revert` says so and removes the other init files, and `init --revert --dry-run` now predicts that, or a refusal, instead of saying it would uninstall the hook. `install-hook` and `init` report the hook as installed only for such a script or a complete stanza; a hook that only carries the vault-guard header line gets the stanza.
- `install-hook` and `init` refuse, with exit 1, a hook vault-guard wrote that was edited after install (it still holds, in order, the header line and the scan line of a script vault-guard wrote, whether lines were added, inserted, removed or put before the shebang), name the file and say to remove the edits or pass the new `--force` flag, which rewrites the hook from the template and says the edits were discarded. The uninstallers refuse such a hook too, so `init --revert` stops on it. A hook with the header line but no such scan line still gets the stanza.
- `install-hook` on a husky `.husky/pre-commit` adds the same marked stanza as a native merge, right after the shebang line, and takes the hook as already installed only for a script vault-guard wrote or a complete stanza, not for a mention of vault-guard.

### Security

- A dependency build script runs only when that package is named in
  `pnpm.onlyBuiltDependencies`. Nothing is named there. The native
  dependencies ship an optional platform package, and the suite passes
  without running their install scripts.
- Workflow wiring tests now fail a top-level permission grant, in any
  workflow, past `contents: read` or the write-free `read-all` (a workflow
  that uploads SARIF may also grant `security-events: write`), a publish job that is not in the
  `npm-publish` environment, an action reference that is not a
  40-character commit SHA, or a checkout that does not set
  `persist-credentials: false` (a commented-out key does not count).

## [1.13.1] - 2026-11-01

A patch release. This is a security release from the 2026-11-01 cohesion
audit: the postgres and mysql URL check now ends at the first delimiter so a
marker later on the line cannot hide a credential, `install-hook` merges into
a foreign hook instead of overwriting it and never takes a mention of the
command for an installation, and the mcp `zod` floor is raised.

### Security

- A postgres or mysql URL match ran to the next whitespace, so the text after
  the URL on the same line was part of it, and the sample-value check (which
  skips a URL carrying a marker such as `example`, `dummy` or `placeholder`)
  read that text too. A real URL followed by `"docs":"https://example.com/..."`
  in minified JSON, by `;LEGACY=dummy` in an env line, or by any other
  neighbour holding a marker, was skipped. The match now ends at the first
  quote, backtick, comma, semicolon, closing brace, bracket or paren,
  less-than, greater-than or pipe sign, backslash, or whitespace, so only the
  URL is judged. A marker inside the URL itself (user, password, host,
  database, query or fragment) still skips it, as
  `docs/RULES.md` says. A query string is cut at a comma or semicolon; the
  credential before the cut is still reported. The mongodb and redis rules
  are unchanged. Found by an independent audit on 2026-11-01.
- `vault-guard install-hook` (native manager) wrote its own script over any
  existing pre-commit hook that did not contain both `vault-guard` and
  `scan --staged` anywhere in its text, so a team's own hook was replaced with
  a success message, and a hook that only mentioned both in a comment was taken
  for vault-guard's and left alone while no scan ever ran. A hook is now
  vault-guard's only when a whole line is the vault-guard header or the
  stanza begin marker. For any other non-empty shell hook, `install-hook`
  adds a marked stanza right after the shebang line and leaves every other
  byte as it was; the stanza runs `vault-guard scan --staged` and blocks the
  commit on a non-zero exit, and the rest of the hook runs as before. It is
  idempotent. A hook that is not a shell script is refused with a message and
  left untouched. Ownership and idempotency are by the header and the stanza
  marker only: a mention of the command anywhere else, in a comment, a quoted
  string, a heredoc, a multi-line string, an `|| true` or a live line, does
  not count, and the stanza is added. A hook that already mentions
  `vault-guard scan --staged` therefore gets the stanza too (a second scan),
  and install says "already mentions vault-guard scan --staged; vault-guard
  cannot verify that line blocks, so its own stanza was added as well". The
  uninstaller removes exactly the stanza from a merged hook (and refuses,
  changing nothing, including leaving `pre-commit.cmd` in place, when the
  stanza's end marker is missing) and removes the file only when vault-guard
  wrote all of it; `vault-guard init` applies the same test, so it now also
  refuses a hook that merely mentions vault-guard in a comment or a quoted
  string, and still reports no conflict for a hook that mentions the command
  on a live line. Found by an independent audit on 2026-11-01.
- The `@vaultcompass/vault-guard-mcp` dependency range for `zod` is raised from
  `^4.6.5` to `^4.6.6`, matching the repository override, so a fresh install can
  no longer resolve the advisory version. The `@modelcontextprotocol/sdk`
  range is unchanged.

### Changed

- The release workflow now sets `permissions: contents: read` at the top
  level. `prepare` and `release` already declared their own grants;
  `smoke-published`, which had no block, is now limited to read.
- This repository's own `.guardrails.yaml` passes `require-frozen: false` to
  the intent gate, since no intent contract is frozen here yet. The gate
  stays enabled. Neither change touches a published package.

## [1.13.0] - 2026-10-28

A minor release. This is a security release that closes gaps found in the
2026-10-27 and 2026-10-28 audits.

### Changed

- Under --trust-base, the config proposal line now names every top-level
  setting the head changed. It used to name only added ignore patterns, a
  lowered fail_on, added severity overrides and added extra patterns, so a
  head that raised entropy_threshold printed a summary a reviewer would read
  as complete. It now also names entropy_threshold (with both values),
  extra_patterns_unsafe, removals and a raised fail_on, says whether a
  changed severity override was lowered or raised, says when the head's
  entropy_threshold is not a number, falls back to naming a key as changed,
  counts unrecognised keys without echoing them, and names both paths when
  the head config is a different file from the base one.
  None of this was ever applied; the change is in what the report shows.
  Found by an independent audit on 2026-10-27.
- Under --trust-base, every other .vault-guard.json, .vault-guard.local.json
  or .vault-guard.baseline.json the head added, removed, modified or retyped,
  at any depth (a local config the committed one shadows, a nested config or
  baseline), is now reported as "other control files changed in this pull
  request" with up to three paths. It never changes the exit code.
- Paths in --trust-base proposal lines are now quoted with C1 control and
  bidi characters written as escapes, not only C0 controls, so a directory
  name cannot reorder or hide part of the line.

## [1.12.1] - 2026-10-18

A patch release.

### Security

- Under --trust-base, a file the head tree records as a regular file whose
  working-tree copy had been replaced by a symlink (or a directory) was left
  out of the scan and counted nowhere, so a key in it could pass with exit 0.
  The trigger is a change to the working tree after checkout, such as an
  earlier CI step or a local edit; the head commit's content cannot cause it.
  The same file named on the command line (scan --trust-base or check
  --trust-base with file arguments) was read through the link, or, when the
  link pointed at a directory, dropped. The HEAD blob is now scanned in both
  cases, the working-tree entry is never read or followed, and the run adds
  a symlink.not_followed warning naming the file. When no HEAD blob is
  available the file is counted as unscannable and the run exits 2. Found
  by an independent audit on 2026-10-18.
- A content fingerprint (the key of a baseline entry) was built from the
  file's path with every symlink resolved, the file's own entry included. A
  head file whose working copy was swapped for a link to a baselined file
  was keyed on that other file's path and suppressed by its entry, so a
  copied key passed with exit 0. The key now resolves links in the parent
  directories only and keeps the file's own name: a file reached through a
  linked directory keys as before, and a file whose own entry is a link
  keys on its own path. The keys this moves are those of a symlink named on
  the command line, which was keyed on its target's path and is now keyed
  on the link's; a baseline entry written for such a file by 1.10.0 to
  1.12.0 no longer suppresses it (the run fails closed). baseline --write
  cannot accept a named link's target content: it reports that finding as
  a working-tree finding and does not accept it. Scan or baseline the
  target's own path instead. On a case-insensitive file system, a file
  target typed in the wrong case is no longer case-normalised by resolving
  the leaf, so its key moves too (the run fails closed); name it in its
  committed case. baseline --write scoped to a link now scopes the write
  to the link's own path, so the target's entry is kept. A write scoped to
  a link to a directory no longer deletes the entries under the directory
  it points at; 1.12.0 did, and the next scan blocked on them. Found by the
  independent review of the fix above.

### Known limits

- A plain scan (no --trust-base) still drops a tracked file whose disk entry
  was replaced by a symlink, including one named on the command line,
  without counting it as missing, as noted under 1.10.0. Pull-request mode no longer does (above), and scan --staged reads
  the staged blob.

## [1.12.0] - 2026-10-17

A minor release. A key-shaped match that is a slice of an embedded
image, font or recording is reported at low with the reason, instead of at its
rule's severity, and many matches of one rule in one column of a data file
are shown as one grouped finding. Under the default gate (medium) and under
--fail-on high or critical, a finding demoted this way no longer blocks. No
finding is removed, no fingerprint changes, and --fail-on low still blocks on
every demoted finding.

### Changed

- A match whose every character is base64, that sits strictly inside a run
  of at least 1024 base64 characters, and whose run decodes to the header of
  a known binary format is lowered to low. For a data: URI the decoded bytes
  must be the format its declared media type names (image/png, font/woff2,
  audio/mpeg and the others in the design); for a run with no data: prefix
  they must be a PNG or JPEG header, and nothing else. Until now such a
  match was reported at its rule's severity: one coincidental AIza run
  inside an embedded PNG was a critical gcp-api-key finding. What can newly
  stop blocking: those findings, under --fail-on medium (the default), high
  and critical. Under --fail-on low they block as before. A key that stands
  alone, is delimited on either side, sits at either end of a payload, or
  sits in a payload that decodes to text or to random bytes keeps its full
  severity. The decision reads only the bytes around the match, never a file
  name or a path, and no config key, flag or file in the tree changes it.
  The boundary: a key deliberately spliced inside a crafted image payload is
  reported at low, with its reason, rather than at its rule's severity.
- In a file whose content is a delimited table (at least 20 lines, 90
  percent of them with the same number of fields) or on lines of 64 Ki
  characters or more, five or more matches of one rule in the same column
  (or on such lines) are shown as one finding in the text output, with the
  count, the number of distinct values and the first five lines. Every match
  is still reported in JSON and SARIF, still counts toward
  run.blocking_matches, and still decides the exit code. A group's members
  share one severity and are either all demoted or none, so a stronger
  match in the same column is always shown on its own line. The baseline
  still works per match: a new value in a baselined column is reported.
- baseline --write treats a demoted match by its severity before demotion
  when deciding whether --include-critical is needed, and leaves demoted
  matches out of the top-level fingerprints list that 1.9.x runners read,
  so an older runner can never suppress the full-severity finding. The
  intended cost: a runner older than 1.12.0 (1.9.x through that list, 1.10
  and 1.11 through their baseline severity rule) reports a demoted match at
  its full old severity and blocks on it. Upgrade every runner that reads
  the baseline.
- When one value is found in more than one copy of a file (the committed
  blob, the working-tree copy, or the two sides of a conflict), the copy
  reported is now the one with the higher severity; equal severities keep
  the blob's copy, as before. The same key bytes can be demoted in one copy
  and not in another, and a value that is critical in any copy is reported
  critical, from that copy.
- The re-time check for a file whose first scan went over the budget now
  also compares each match's severity and demotion reason between the two
  passes. The demotion reads only the text, so the passes agree; a pass that
  did not would make the file untrusted rather than be reported at the
  first pass's severity.
- JSON `results[].file` is now relative to the scan root, with forward
  slashes, in every mode. Scanning a directory outside the current directory
  (`vault-guard scan /work/app` from somewhere else) used to put the absolute
  machine path in the JSON document, which published the home directory and
  user name to whoever read it; it now gives `src/config.ts`, as SARIF
  already did. Text output prints the same path. The MCP `scan_workspace`
  tool's raw `results`, `over_budget` and `not_scanned` fields, and
  `scan_file`'s `over_budget`, now use relative paths too. Baselines are
  unaffected: fingerprints (`fingerprint`, `content_fingerprint`, the SARIF
  `partialFingerprints`) are computed exactly as before and never from the
  displayed path, so a baseline written by an earlier release still matches.
  A consumer that joined the old absolute value with something will now see a
  relative value; one that read the field as a repository path is unaffected.
  A scan of a parent directory (for example `vault-guard scan ..`) now
  reports JSON and text paths relative to that parent (`sub/x.ts`) instead of
  relative to the current directory (`../sub/x.ts`), matching SARIF.
- The `--trust-base` refusals that name a repository now say which one: the
  scan target is outside the repository the base ref was read from, the ref
  does not resolve, HEAD does not resolve, or the start directory is not in a
  git worktree. The message gives that repository relative to the current
  directory (`"."` for the current directory itself) together with the ref
  that was tried, and no longer prints its absolute path. It prints nothing
  from the repository's contents. No exit code or trust-base decision changes.

### Added

- JSON: a demotion record on each demoted match (from, reason, family,
  format, media_type, run_length); group_id on each grouped match;
  results[].groups; and run.demoted_matches, run.demoted_by_reason,
  run.match_groups and run.grouped_matches, always present. The same counts
  in SARIF run properties, and the demotion and group as result properties.
- MCP: demoted_matches and match_groups in the tool summaries.

Unchanged: summary.secrets, run.blocking_matches as a count of matches,
every fingerprint, the baseline format and the reader's rules, the exit
codes, the SARIF result count.

## [1.11.0] - 2026-10-17

A minor release. Video, audio and font files are no longer
read as text, every binary skip now needs the file's own bytes to agree with
its extension, and a file that goes over the scan time budget is scanned once
more before the run refuses to trust it. A run that was green on 1.10.0 can be
red on this release: a text file named like an image, an archive or a native
library used to be skipped on its name alone and is now scanned. Design:
`docs/design/2026-10-17-media-skip-budget-retime-upgrade-note.md`.

### Security

- The release workflow now installs, builds, tests and packs in a job that
  has no npm publish token, then publishes the packed tarballs from a
  separate job that holds the token and does not install this repository's
  dependencies. The scope is the token only: the tarballs are still built
  where dependency install scripts run, so the split keeps those scripts
  away from the token and does not by itself guarantee the integrity of
  what was built.
- A text file with a binary extension was skipped unread in every mode:
  plain directory scans, pull-request mode (--trust-base), --staged, a file
  named on the command line, and the MCP scan_workspace tool, which has
  carried its own copy of the same name-only list since 1.0.0. The
  affected names were .png, .jpg, .jpeg, .gif, .ico, .pdf, .zip, .tar and
  .gz (dropped by the file-set type filter, in lowercase), the same in any
  case, and .exe, .dll, .so, .dylib and .bin (skipped at scan time). A key
  saved as credentials.png or in an env dump named dump.bin therefore
  passed the gate, including in a pull request, with only a skip count to
  show for it (and no count at all from scan_workspace). This has been the
  behaviour of every release up to and including 1.10.0. From 1.11.0 such
  a file is scanned as text, reported under binary_type_mismatch, and can
  fail the run. A file is skipped only when its own first bytes carry the
  format's signature and are not text, or, for .bin, which has no
  signature, when its first bytes hold a control byte that text does not
  use. Two known limits remain: a file whose first bytes are a valid binary
  header followed by text is still skipped (a change to the content, like
  encoding a secret), and ISO-2022-KR text, which uses the SO and SI control
  bytes, is still skipped when named .bin with no declared
  working-tree-encoding. See docs/THREAT_MODEL.md, "What the binary skip
  guarantees, and its boundary".

### Added

- Video (.mp4, .mov, .m4v, .webm, .mkv, .avi, .ogv, .flv, .wmv, .mpg and
  others), audio (.mp3, .wav, .ogg, .opus, .flac, .m4a, .aac, .aiff, .mid
  and others) and font files (.woff, .woff2, .ttf, .otf, .ttc, .eot) are
  recognised as binary and skipped when their bytes carry the format's
  signature. Until 1.10.0 they were read as text, and one large video could
  go over the per-file time budget and make the run exit 2.
- `run.binary_files_skipped_by_family`, `run.binary_worktree_copies_skipped`,
  `run.binary_type_mismatch_scanned`, `run.binary_type_mismatch` and
  `run.scan_budget_retimed` in JSON, the same counts in SARIF run
  properties, and text lines for each when it is not zero. The MCP
  scan_workspace tool reports the same counts.
- A `file.type_mismatch` warning for a file whose extension names a binary
  type but whose content is text.

### Changed

- A file is skipped as binary only when its extension and its first bytes
  agree. This applies to the existing image, PDF, archive and library
  extensions as well as the new ones, in every mode, including
  `--trust-base` and `--staged`. A file whose bytes do not agree is scanned
  as text and listed. Content alone never causes a skip: a text file with a
  NUL byte is still scanned. A .bin file, which has no format signature, is
  skipped only when its first bytes hold a control byte that text does not
  use; NUL bytes and non-UTF-8 bytes never count, so NUL-separated text
  (an env -0 dump) and text in a legacy codepage (a Windows set > dump.bin)
  are scanned. Formats whose signature is plain ASCII (Ogg, PDF, BMP, MP4
  and QuickTime atoms, and others) also need a NUL or control byte, so text
  in any codepage that happens to start with such letters is scanned. A
  working-tree copy with a declared working-tree-encoding that decodes
  cleanly in that encoding is always treated as text.
- Images, PDFs and archives are now counted under `binary_files_skipped`
  rather than `type_filtered_files`, and pass through the config `ignore`
  list like any other file. A binary file whose bytes agree is skipped at
  any size; the 32 MiB limit applies to everything scanned as text.
- The per-file scan budget measures CPU time instead of wall time, and a
  file over it is scanned a second time from the same content. Only a file
  over the budget on both passes (or over twice the budget on the first) is
  reported as not trusted, with exit 2 as before. A busy machine no longer
  makes the result change from run to run.
- On a run that exits 2 with an INCOMPLETE report and stderr not a
  terminal, the INCOMPLETE line is the first line on stderr, in every
  format, and it names the first file. Warnings that used to come first (a
  rejected extra_pattern, per-file scan errors, a baseline parse warning,
  the warning summary) now follow it.
- On a complete text run, a rejected extra_pattern and the walk's
  "Cannot read directory" and "Cannot access" warnings are printed after
  the scan instead of before or during it. Nothing is dropped, and their
  order among themselves is unchanged.
- The progress indicator (Scanning... N%) is no longer written when stderr
  is not a terminal. It used to fill piped output and CI logs with
  carriage-return updates, and it put the INCOMPLETE line on the same line
  as itself. On a terminal its line now ends with a newline.
- The 1.4.0 upgrade note is no longer printed on a run that exits 2.

### Fixed

- A committed video could make a run exit 2 at random under machine load.
- A wrapper that quotes the first stderr line of a run that could not
  complete quoted the upgrade note instead of the reason.

Unchanged: the 32 MiB whole-file limit for anything scanned as text, the
exit code rules, and the name-based skips of .lock, .log and .map files,
lockfiles and minified bundles.

## [1.10.0] - 2026-10-14

**Minor.** Plain scans inside git take their file set from git, and a new
`vault-guard baseline` command writes the baseline. A plain run that was green
on 1.9.1 can be red on this release.

**A plain scan inside a git repository now scans tracked files that
`.gitignore` matches, so a green run can turn red.** Until 1.9.1 a
directory scan skipped any file `.gitignore` matched, even one already
committed, while pull-request mode (`--trust-base`) scanned it. A committed
`.env` was therefore clean on push and blocking on pull requests. Both modes
now agree. Inside git the file set is the tracked files plus untracked files
that are not ignored. Tracked files under a nested `vendor`, `build`, `dist`,
`__pycache__` or similar directory are now scanned too, as pull-request mode
already did. The run states how many of each it scanned. Outside git
nothing changes. To clear a new finding, do one of three things:

- rotate the secret and `git rm --cached` the file;
- declare the path in `ignore.paths`, which is counted on every run;
- accept the finding with the new `vault-guard baseline --write`. It prints
  every finding it accepts and refuses critical findings unless
  `--include-critical` is passed.

Commit the baseline through review. Under `--trust-base` its own pull
request stays red, because a pull request cannot accept its own findings.
Land it while the gate is advisory, or merge it knowingly. Run
`baseline --write` from the repository root; it refuses anywhere else.
Baselines written by this release keep working on 1.9.x, which reads the
positional list stored in the same file but applies neither the
per-entry count nor the severity bound. Inline `ignore-line` directives
are still honoured in pull requests; they are counted in every report.

Also in this release:

- A plain scan inside git exits 2, quoting git, when git fails after a `.git`
  entry was found, and when a tracked file cannot be examined and is not
  missing from the working tree. It never falls back to walking the directory.
- Pull-request mode (`--trust-base`) gains one exit-2 route: to report
  `tracked_ignored_files_scanned` it now reads the index with
  `git ls-files --cached --ignored`, which 1.9.1 pull-request mode never did,
  and a failure of that command is exit 2 rather than a count it did not
  establish.
- The MCP `scan_workspace` tool can now fail with a git error inside a git
  repository (a missing git, a `safe.directory` refusal, a corrupt `.git`)
  instead of quietly walking the directory, and reports a tracked file it
  cannot examine as not scanned.
- New JSON `run` fields: `file_set`, `tracked_ignored_files_scanned`,
  `tracked_nested_vendored_scanned`, `tracked_files_missing` and
  `baseline_entries`; `vendored_dirs_skipped` is now stated on plain runs inside
  git. New `matches[].content_fingerprint`, and SARIF
  `partialFingerprints["vault-guard/v2"]`. All additive.
- The MCP `scan_workspace` tool uses the same file set as the CLI.

**Tracked files are read from git, not from the checkout.** A key in a
committed file is found whatever `.gitattributes` says about encoding, line
endings or filters. A pull request can no longer hide a key by adding a
`working-tree-encoding` line.

**A staged secret is found by a plain scan even if the file on disk no
longer has it.** A plain scan inside git now reads the staged version of
each tracked file and, when the file on disk is different, the disk version
too. Findings that exist only in uncommitted edits say so.

**Files with a non-UTF-8 `working-tree-encoding` may show findings for the
first time.**

**On a checkout that converts line endings** (Windows with
`core.autocrlf=true`, or `eol=crlf`), positions in findings describe the
committed file. A positional baseline entry stores an absolute offset into
the file, so every positional entry that 1.9.x made on such a checkout, for
a finding after line 1, stops matching. Run `vault-guard baseline --write`
once to replace them with content entries, which do not depend on positions.
Baselines made on Linux or macOS checkouts are unaffected.

**New ways to exit 2**, each naming the file or the git error: a tracked
file whose committed content is missing from the local repository; a
failure of `git cat-file`, `git status` or `git check-attr`; and under
`--trust-base`, a failure of `git ls-tree` or of the `git diff-tree` that
looks for `.gitattributes` changes (previously an `ls-tree` failure was
caught only by the zero-files check).

**A pull-request run that finds its repository only through `GIT_DIR`** (no
`.git` in the checkout) now exits 2 with "not inside a git worktree".
Pull-request mode needs a real checkout; an Action checkout always has one.

**Skip-worktree and assume-unchanged files are scanned from disk too.** A
tracked config template marked `git update-index --skip-worktree` (or
`--assume-unchanged`) so real local credentials can sit in it unseen by git
is scanned from the committed template and from the file on disk, so those
credentials are still found by a plain scan.

**A tracked symlink named on the command line** (`scan link.txt`) is scanned
twice: the link text git stores, and the file it points to when that file
is inside the repository. A link that points outside the repository, or
nowhere, is no longer followed: the run prints a warning naming the link and
the reason and carries on (a dangling named link used to be exit 2).
Directory scans skip symlinks, as before.

**A tracked file staged and then deleted from disk** is now scanned from the
staged version, and still counted as missing, but only when the staged
version differs from the last commit (`git status` shows `AD` or `MD`). A
committed file you removed with `rm` and have not staged yet (` D`) is only
counted, not scanned, so a plain-scan hook on `git commit -a` never blocks
the commit that removes an accidentally committed secret file.

**A symlinked `.vault-guard.baseline.json`, `.vault-guard.json` or
`.vault-guard.local.json` is refused with exit 2**, including a link that
points nowhere (it no longer lets a parent directory's file take over).
`vault-guard config validate` refuses it too, with its usual exit 1. The VS
Code extension shows its existing "ignoring broken config" warning for a
symlinked config and scans with the built-in rules. Replace the link with
the file. `baseline --write` never writes through a link, and replaces the
file by rename. `vault-guard init` and `install-hook` never write a hook
file through a link either: a linked hook file is reported and left alone.

**Two-letter file names are no longer treated as translation files.**
`db.ts`, `ci.yml`, `sa.json`, `pg.js` and similar get full severity, so a
DSN, key, JWT or password in them now blocks.

**Inside `locales/`, `i18n/`, `lang/` and similar directories, connection
strings, private keys and JWTs are no longer downgraded.** Generic password,
API key, secret and bearer findings still are.

**A translation file outside those directories** (`src/en.json`,
`messages/de.json`) is judged like any other file, so a translated label
such as `tfa_secret: ...` can now block. Declare such files in
`ignore.paths`.

**A plain scan run from a pre-commit hook** no longer reads the hook's
index: with submodules it no longer fails with "index file open failed",
`git commit -a` no longer produces bogus "tracked files missing" counts,
and a hook that scans a different repository lists that repository's own
files. `scan --staged` still reads exactly what the commit will contain,
including in a repository reached through `GIT_DIR`.

Also in this release:

- Git LFS and other filtered files are still scanned from disk, as before,
  and their pointer files are scanned from git as well.
- Text output gains labels only when a tracked file's disk copy differs:
  findings are suffixed `(index)`, `(head commit)`, `(working tree, not in
  the index)`, `(working tree, not committed)`, or `(index, ours)` and
  `(index, theirs)` during a merge conflict, and a line `Tracked files whose
  working-tree copy differs, both scanned: N` appears. On a clean tree the
  output is unchanged.
- An edited file whose `working-tree-encoding` vault-guard cannot decode
  (UTF-32, or an unusual label) is scanned as UTF-8 and named in a coverage
  line, `Working-tree copies in an encoding vault-guard cannot decode,
  scanned as UTF-8: N`. The committed version is still read from git. The
  exit code does not change.
- A pull request that changes any `.gitattributes` shows `Proposed, not
  applied: .gitattributes changed in this pull request` with the file
  names. The exit code does not change. conductor shows the line with the
  other proposals.
- A malformed baseline no longer quotes its content in warnings, JSON or
  SARIF. A malformed config, in `scan` and in `config validate`, gives the
  line and column, not the text.
- New output fields, all additive: `matches[].source`, `run.content_source`,
  `run.worktree_copies_scanned`, `run.worktree_undecodable`, and in
  pull-request runs `trustBase.attributesChanged` and
  `trustBase.attributesPaths`; SARIF results carry `vault-guard/source`.
- `baseline --write` lists findings in uncommitted edits as not accepted,
  beside the existing untracked-file line.

### Security

- A head-side `.gitattributes` line (`working-tree-encoding`) could make the
  checkout write a committed key as BOM-less UTF-16, which the scanner read
  as UTF-8 and passed, in pull-request and plain mode. Tracked content is now
  read from git. Found by an independent audit on 2026-10-12.
- `vault-guard baseline --write` followed a committed symlink at the
  baseline path and overwrote a file outside the repository, and the reader
  echoed the start of the link's target in a parse warning. Control files
  are now never read or written through a link. Found by an independent
  audit on 2026-10-12.

### Known limits

- A plain scan drops a tracked file whose disk entry was replaced by a
  symlink (a typechange, `git status` `MT` or ` T`) without counting it as
  missing. This predates this release; `scan --staged` still reads the
  staged blob. Follow-up work.

## [1.9.1] - 2026-10-03

**Patch bump on all four packages.** `@vaultcompass/vault-guard`,
`@vaultcompass/vault-guard-core`, `@vaultcompass/vault-guard-mcp` and
`@vaultcompass/vault-guard-telemetry` move from 1.9.0 to 1.9.1 on npm. The
Action's `version` default moves with them, to `1.9.1`, and the tag this
release creates is `v1.9.1`. The telemetry package has no change of its own; it
moves with the fixed group.

**This patch release contains breaking changes.** They close ways a run could
pass without having scanned everything, so they ship now rather than wait for
a minor version. A run that was green on 1.9.0 can be red on 1.9.1.

What can newly turn a green run red, and how to clear each:

- **Unscanned files exit 2 in directory and pull-request mode**, as they
  already did for `--staged`. A file that could not be read, a file whose scan
  took longer than the per-file time budget (5000 ms), and a target named on
  the command line that does not exist (the `check` command takes several
  paths, as in `check a.ts missing.ts`) used to leave
  the run at exit 0 with "No secrets found". Clear it by fixing the file, by
  declaring it in `ignore.paths`, or, for a missing target, by checking the path.
- **Files over 32 MiB exit 2.** Files are now scanned whole up to 32 MiB, in
  every mode; a larger file is not scanned and the run exits 2. Declare it in
  `ignore.paths`.
- **A tracked file missing on disk exits 2 in pull-request mode**, as a sparse
  checkout produces, and so does a tracked file under a directory that cannot
  be entered (in a plain directory scan, a directory that cannot be entered is
  reported as a diagnostic and does not exit 2). Check out the file, or declare
  it in `ignore.paths`.
- **Declaring a skip.** stderr names each file, the reason and the exact entry
  to add, as a JSON string ready to paste into `.vault-guard.json`, for example
  `{ "ignore": { "paths": ["/data/large-export.json"] } }`. The entry is
  relative to the scanned directory and anchored with a leading slash. On a
  pull-request run the config is read from the base ref, so land the entry on
  the base branch first; a pull request that adds its own exclude only proposes
  it. A declared file is never opened and is counted, not hidden.
- **On a pull request the Action refuses a `version` input older than the
  scanner its own tag ships.** A workflow that moves to the `v1.9.1` tag while
  keeping `version: 1.9.0` is refused before any scan. Remove the `version`
  input (or set it to `1.9.1`). Workflows still on the `v1.9.0` tag, and push
  runs, are unaffected.
- **Update an existing SARIF upload step.** Newly generated workflows skip the
  upload when the scan step's exit code is 2. A workflow written earlier that
  only checks that the results file is set uploads the partial document on an
  incomplete run. Add the clause the docs recommend:
  `if: always() && steps.vg.outputs.results-file != '' && steps.vg.outputs.exit-code != '2'`
  (see docs/GITHUB_ACTION.md).

Also changed:

- **PEM private key detection is broader.** The check that a `-----BEGIN ...
  PRIVATE KEY-----` header is followed by key material now judges the text
  between the header and its END marker, and finds keys pasted commented out,
  quoted and concatenated across lines, as a YAML or TOML list, flattened onto
  one line, with markup or escaped line breaks, and behind long armor headers.
  This also fixes a 1.9.0 regression for Python bytes literals. Prose and public
  keys beside a mention of the header are still not reported.
- **New run counts.** JSON and SARIF state `config_ignored_files` and
  `binary_files_skipped` on every run, and `type_filtered_files` on a plain
  directory run as well as in pull-request mode, even at zero. When a file was
  not scanned, JSON carries `run.unscannable_files` and `run.unscannable` (file,
  kind, and the exclude when there is one). Text mode prints the non-zero counts.
- **Library API (core), breaking.** The `maxLineUtf16Units` option of
  `scanTextFileAsync` and `scanTextFileSync` is removed, and both functions now
  throw `FileTooLargeError` above 32 MiB instead of scanning part of the file.
  `MAX_SCAN_FILE_BYTES` and `FileTooLargeError` are exported.
- The CLI's internal `scanFileListAsync` (not exported from any package index)
  no longer defaults its context root to the process working directory.
- A short `dckr_pat_` example value in API reference docs is no longer reported
  by the generic secret rule. The Action's install and audit text checks are
  judged per line.

Fixed in the release branch:

- SARIF from an incomplete run marks its invocation `executionSuccessful: false`
  and lists each unscanned file as an error-level tool execution notification,
  in every mode that writes SARIF. It used to say the execution succeeded.
- The MCP `scan_workspace` tool carries `unscannable_files` and `unscannable`
  into the JSON document it returns, and `unscannable_files` plus one
  notification per file into the SARIF, not only into its summary.
- A staged blob over 32 MiB is reported with the same too-large message and
  exclude entry as a file on disk (still exit 2), not as a raw git buffer error.
- The init scaffold's SARIF upload step, and the documented upload guard, skip
  exit 2: an incomplete run's document covers only the files it scanned.
- README, THREAT_MODEL, PRODUCT_SCOPE, GITHUB_ACTION, action.yml and
  INVARIANTS describe the rule above; they still described the old one.

## [1.9.0] - 2026-09-30

**Minor bump on all four packages.** `@vaultcompass/vault-guard`,
`@vaultcompass/vault-guard-core`, `@vaultcompass/vault-guard-mcp` and
`@vaultcompass/vault-guard-telemetry` move from 1.8.0 to 1.9.0 on npm. The
Action's `version` default moves with them, to `1.9.0`, and the tag this
release creates is `v1.9.0`, so tag and scanner are the same number. The
telemetry package has no change of its own; it moves with the fixed group.

What consumers will see:

- **Example keys in docs will now be flagged.** Vendor-anchored keys and
  full-body PEM private keys are no longer downgraded in docs or markdown, so a
  documentation example shaped like a real key now blocks.
- **Path context is judged from the git repository root**, not from the
  absolute path, so a checkout under a directory named `docs` or `loadtest` no
  longer downgrades findings.
- **Staged NUL-bearing blobs are scanned**, and BOM-marked UTF-16 files are
  decoded and scanned instead of read as garbage.
- **Exit 1 means findings only.** A config error, a usage error, an unknown
  `--format` and a fatal error now exit 2. `init --manager` with an unknown
  value still exits 1.
- **JSON file paths use forward slashes on Windows too.**

- **Minor release (changeset `silent-passes-close-out`).** Ways the scanner reported clean over things it had not checked are closed: path context (docs, tests, examples) is judged relative to the git work tree containing the target, or the target directory when there is none, instead of the absolute path, so a checkout under `docs/` or `loadtest/` no longer downgrades findings, including when the scan runs from an ancestor directory or targets a file; a BOM-marked UTF-16LE or UTF-16BE file is decoded and scanned instead of read as garbage (BOM-less UTF-16 remains a known gap); `--staged` scans a NUL-bearing blob as text, as directory mode does, instead of skipping it in silence; exit 1 now means findings only, so an invalid config, an invalid `--fail-on`, an unknown `--format`, a Commander usage error, `--staged` outside a git repository and a fatal error exit 2 (`--help` and `--version` stay 0; `init` with an unknown `--manager` still exits 1); JSON file paths use forward slashes on Windows too; `fix` judges path context like `scan`; and README states correctly when JSON and SARIF are written on exit 2. **Example keys in docs will now be flagged:** vendor-anchored rules (Anthropic, OpenAI, Stripe, AWS, GitHub, Slack and others) keep their normal severity in markdown and docs directories, so a live key in `CLAUDE.md` or a docs page blocks, and a PEM private key is no longer downgraded on documentation paths (still downgraded under tests and fixtures); a header counts as a key only when a following line is 40+ characters of mixed-case base64 with a digit, `+` or `/`, so prose naming the header is not flagged. Generic low-precision patterns are still downgraded in docs. `docs/INVARIANTS.md` gains a scanner-core section naming the code and tests behind each.

- The action hardening drift check pins the npm 10.5.2 floor comparisons, the version-shape regex and its occurrence count, `npm install` with `--ignore-scripts`, and the `npm audit signatures` statement. Each pin was proven by deleting the real line while comment copies survived: the test went red, the line was restored, and the test went green. The hygiene guard now names dep-guard, vault-guard, intent-guard, and conductor, and it fails a tracked em dash or en dash. README states the npm floor and the Node 20.13.0 remediation beside the action section, and links FINDINGS.md as the adopter feedback route.

## [1.8.1] - 2026-09-20

- The Validate inputs step now declares GITHUB_BASE_REF from the event
  payload in its env mapping, so the pull-request test cannot come from the
  workflow file even if the platform no-overwrite guarantee failed. The
  version-default drift tests now read that default from the version input
  block, not from whichever default sits above path.

## [1.8.0] - 2026-09-19

**Minor bump on all four packages.** `@vaultcompass/vault-guard`,
`@vaultcompass/vault-guard-core`, `@vaultcompass/vault-guard-mcp` and
`@vaultcompass/vault-guard-telemetry` move from 1.7.0 to 1.8.0 on npm. The
Action's `version` default moves with them, to `1.8.0`, and the tag this
release creates is `v1.8.0` -- tag and scanner are the same number again after
1.7.1 through 1.7.4 moved the tag alone. A behaviour change in the fail-closed
direction is why this is a minor rather than a patch.

### Security

- **A whole-tree or target scan that examines zero files now exits 2
  (could-not-run) instead of reporting a clean pass.** A plain `vault-guard
  scan <path>` and a `--trust-base` (pull-request mode) scan both walk a
  directory that is expected to hold content; if that walk resolves to no
  files at all, the run has established nothing about the tree, and "No
  secrets found" over nothing is a worse signal than no gate at all. Found in
  the wild: a check script whose scan root resolved relative to its own
  (relocated) location, rather than to the repository, scanned zero files
  and sat green in a required check for two days before anyone noticed.
  This guard catches the zero-file case specifically; a mis-resolved root
  that still holds a stray scannable file (a README, a LICENSE) is not
  caught here, so running the Action at the repository root, and its own
  root canonicalization, remain the primary protection.

  `--staged` is unaffected: an empty git index is an explicit empty scope
  (the caller asked for "what's staged" and got a true "nothing"), and stays
  a clean exit 0, same as before.

  This also closes a second, narrower form of the config-mutation muting that
  pull-request mode (`--trust-base`) already defends against: a config that
  ignores literally everything (`"ignore": {"paths": ["**"]}}`) now makes an
  ordinary local scan hit this same could-not-run, rather than silently
  reporting clean, even without `--trust-base`.

## [1.7.4] - 2026-09-18

**An action-only release. The tag moves; the npm packages do not.** Nothing in
the scanner changed, so `@vaultcompass/vault-guard` and the other three packages
stay at 1.7.0 on npm, and the Action's `version` default stays `1.7.0`.
`vaultcompasshq/vault-guard@v1.7.4` installs `@vaultcompass/vault-guard@1.7.0`.

### Security

- **A pull request can no longer pin the Action to an older scanner than the tag
  ships.** On a same-repo `pull_request` event GitHub runs the workflow file
  from the head, so the `version:` input is written by the pull request being
  judged. The existing floor does not close that: it is a FLAG-COMPATIBILITY
  floor (1.7.0 is when `--trust-base` arrived) and admits everything at or above
  it. It has been shut by coincidence -- exactly one published version satisfies
  it -- rather than by design.

  On pull-request events the step now refuses a `version` below the scanner this
  Action tag ships, naming both numbers and pointing at the fix, which is to
  remove the input. Pinning **forward** is still accepted there, on an
  assumption the rule does not enforce: that a newer scanner is at least as
  strict. Forward pins are not bounded.

  **Where it fires** is exactly where `GITHUB_BASE_REF` is set, which is
  `pull_request` and `pull_request_target`. Push runs are out of scope and the
  flag floor stays their only version gate. That is a scope statement, not a
  safety argument: a push run on an unprotected feature branch runs that
  branch's own workflow file, written by the same author, and is as
  author-controlled as a pull request. It is not covered.

  **This costs consumers nothing today.** The tag scanner equals the only
  published scanner, `1.7.0`, so every workflow that clears the old floor on a
  pull request clears this one too, and a workflow with no `version:` input was
  never affected. It starts costing something the first time two versions exist:
  after a 1.8.0 scanner ships, a workflow that pins `version: 1.7.0` will fail
  its own pull-request runs with a message telling it to remove the input, while
  its push runs keep working.

  The constant it compares against, `VG_TAG_SCANNER_*`, is deliberately separate
  from the flag floor's `VG_MIN_*` even though both read 1.7.0 today: one is the
  oldest scanner this tag can drive, the other is the tested scanner it ships,
  and a single constant is how raising one silently raises the other.

  **What this does not cover:** forks, where the base repository's workflow file
  runs, so a fork author never writes the `version:` that judges them (the rule
  still fires on a fork pull request and judges the base workflow's own pin, so
  a deliberate backward pin there refuses every fork run); and a pull request
  that deletes the step or moves the `uses:` pin, for which branch protection
  with required review on `.github/workflows/**` remains the control.

## [1.7.3] - 2026-09-18

**An action-only release. The tag moves; the npm packages do not.** Nothing in
the scanner changed, so `@vaultcompass/vault-guard` and the other three packages
stay at 1.7.0 on npm, and the Action's `version` default stays `1.7.0`.
`vaultcompasshq/vault-guard@v1.7.3` installs `@vaultcompass/vault-guard@1.7.0`.

### Fixed

- **A floor on the npm client, so the Action cannot report a clean install as
  tampered with.** `npm audit signatures`, added below, is not version-stable:
  below npm **10.5.2** it fails on an untampered install of these very
  packages, because the client's own bundled keys and TUF root are stale. On
  10.5.0 it reports *"Someone might have tampered with these packages since
  they were published on the registry!"*, naming ours; on 10.2.4 it is
  `EEXPIREDSIGNATUREKEY`.

  Bisected against a real install with a **cold cache and a fresh HOME**, so no
  newer client could have primed the TUF root or the key set: 8.19.4, 9.9.4,
  10.2.4, 10.5.0 and 10.5.1 fail; **10.5.2** and every later version pass, and
  10.5.2 verifies the same package and attestation counts as current npm rather
  than a reduced set.

  The Action now refuses up front and names the npm it found, so a stale client
  is reported as a stale client rather than as a supply-chain incident.

  **`node-version: '22'` is not on its own sufficient**, which is why this
  Action carries the floor despite installing its own Node. It is a major-only
  spec and **Node 22.0.0 ships npm 10.5.1**, one patch below the floor;
  `setup-node` satisfies a major from the runner's tool cache when it can. Node
  20.13.0 and later, and 22.1.0 and later, carry a usable npm.

  The comparison is written as *accept only if provably at or above the floor*
  rather than *refuse if below it*. `[` returns 2 on a malformed comparison and
  an `if` reads 2 as false, so a refuse-if-bad shape turns any arithmetic error
  into permission to proceed. That is how the first two versions of this guard
  failed open.

### Security

- **The Action no longer runs install scripts, and verifies what it installed.**
  The install step ran `npm install -g` with no `--ignore-scripts`, on a runner
  holding the job's token, so every package in the resolved tree had arbitrary
  code execution there on every run. It now passes `--ignore-scripts`, which
  costs nothing here: the only native dependency is `better-sqlite3`, it is an
  optional dependency of the telemetry package, and the store degrades when its
  bindings are missing.

  Separately, the packages publish SLSA provenance attestations through the OIDC
  trusted-publisher path, and nothing checked them. The step now runs
  `npm audit signatures` over the installed tree, under `set -eu`, so a scanner
  that cannot be verified fails the step rather than going on to render a
  verdict.

  What the verification proves, stated narrowly because the obvious summary is
  wrong: it asks the registry for each name and version in the tree, the scanner
  included, and checks the signature served back, so an unpublished, replaced or
  unsigned package fails the step. It does **not** read the installed files, so
  a tampered install is invisible to it; it does **not** defeat a compromised
  registry, which signs what it serves; and a **missing** attestation is not a
  failure, so it does not require provenance despite these packages publishing
  it.

  **This step needs a registry that serves `/-/npm/v1/keys`.** A runner pointed
  at a mirror or proxy that does not, or a sigstore outage, installs fine and
  then fails here with `EMISSINGSIGNATUREKEY`. It fails closed on purpose. Pin
  to `@v1.7.2` if that blocks you; see `docs/GITHUB_ACTION.md`.

  Reported by a consumer, which declined to add a second guard to its required
  checks until this was closed.

## [1.7.2] - 2026-09-16

**An action-only release. The tag moves; the npm packages do not.** Nothing
in the scanner changed, so `@vaultcompass/vault-guard` and the other three
packages stay at 1.7.0 on npm, and the Action's `version` default stays
`1.7.0`. `vaultcompasshq/vault-guard@v1.7.2` installs
`@vaultcompass/vault-guard@1.7.0`.

### Fixed

- **A scan that never ran is no longer reported as findings.** The run step
  mapped exit 1 straight to "vault-guard found secrets at or above the gate".
  Commander, the CLI's argument parser, also exits 1 on an unknown option and
  writes the message to stderr, so a repository whose scan failed at argument
  parsing was told it was carrying secrets by a scanner that never scanned
  anything. Found from a real gate run: an action pinned at v1.7.1 driving a
  scanner pinned at 1.4.1, which predates `--trust-base`.

  The step now requires a REPORT before it reads the exit code as a verdict.
  Exit 1 with nothing written is could-not-run (exit 2), because findings would
  have produced findings. The same guard closes the arm that failed OPEN: exit 0
  with nothing written was reported as a clean scan, and it is a scan that did
  not happen. A report with findings in it is still reported as findings.

  This failed closed and was never a way past the gate. What it cost was trust
  in the gate's own message, which is the faster way to teach a team to wave a
  required check through.

- **The `version` input is now checked against the flags this tag passes.** It
  was validated for semver shape only, and the run step then passed
  `--trust-base` regardless of which scanner it had just installed. Since the
  input exists so a consumer can pin a scanner other than the one the tag
  shipped with, version skew is a supported configuration that produced an
  unsupported argument vector. The action declares the oldest scanner it can
  drive, currently 1.7.0 because of `--trust-base`, and refuses anything below
  it with a message naming both numbers and the flag.

  A workflow pinning `version:` below 1.7.0 now fails at input validation with
  an explanation instead of failing at the scan with an accusation. The fix in
  nearly every case is to DELETE the input: the default is the scanner the tag
  shipped with, and a `version:` that Dependabot does not move is a second pin
  in a place no automation looks.

## [1.7.1] - 2026-09-13

**An action-only release. The tag moves; the npm packages do not.** Nothing in
the scanner changed, so `@vaultcompass/vault-guard` and the other three packages
stay at 1.7.0 on npm, and the Action's `version` default stays `1.7.0`, which is
the scanner this Action tag installs and was tested against.

That makes the Action tag and the scanner version two different numbers for the
first time, and it is deliberate rather than an oversight:
`vaultcompasshq/vault-guard@v1.7.1` installs
`@vaultcompass/vault-guard@1.7.0`. Publishing an identical scanner as 1.8.0 so
the two strings matched would burn a version number on a change that touches no
scanning code, through a trusted-publisher path that is a one-way door.

**Pinning `vaultcompasshq/vault-guard@v1.7.0` gets the OLD Action**, the one
that installs the scanner from inside the checkout. Move to `@v1.7.1`.

### Upgrading

1. **Delete `version: latest` from your workflow.** The input takes an exact
   version now and a dist-tag is refused, with a message saying to remove the
   input. The default is the scanner this tag shipped with, which is the pin you
   want. `vault-guard init` no longer scaffolds the input at all.
2. **Guard a chained `upload-sarif` on the `results-file` output being
   non-empty.** It is empty now when the scan wrote no document, which is what
   exit 2 looks like. Previously the output named a zero-byte file and the
   upload failed with a SARIF parse error sitting on top of the real message.

### Security

- **The Action installs the scanner from outside the tree it scans.** It ran
  `npx --yes "@vaultcompass/vault-guard@${VG_VERSION}"` from inside the
  checkout, which put the choice of program inside the tree under judgment by
  two routes. An `.npmrc` committed by the head repoints the registry npx
  fetches from. A copy of the package already in the head's `node_modules`,
  from the workflow's own earlier install step, is what npx runs, with the
  version pin acting only as a satisfaction check on a package the head wrote.
  Either one lets a pull request choose the program that scans it, and the
  second needs no registry at all. On a `pull_request` run that checkout is the
  untrusted head, so this was the gate reading its config from the base branch
  and then running a binary the head chose. The package is now installed
  globally into a prefix under the runner temp, with npm started from the
  runner temp rather than from the workspace, and called by absolute path.

  Both routes are exercised against real npm by `bench/action-install.cjs`,
  which runs the Action's own steps with two local registries, and records the
  pre-fix Action from tag `v1.7.0` as a negative control: the attack has to be
  visible there or the harness is not measuring anything.

- **The scan path is absolute and resolved.** The step no longer starts inside
  the checkout, so the scan root is built from `GITHUB_WORKSPACE` and passed
  whole. It is resolved with `pwd -P`, because vault-guard resolves the
  pull-request file set against its own process cwd: a logical path against a
  resolved cwd puts every file in the head tree outside the scan target, and
  the run scans zero files and reports a clean result over nothing. A `path`
  input that resolves outside the workspace through a symlink is refused.

### Changed

- **`version` takes an exact version only, and defaults to the scanner version
  the Action shipped with.** It accepted dist-tags and defaulted to `latest`. A
  tag hands the choice of scanner to the registry on the morning of the run.
  The old `[0-9A-Za-z.+-]{1,64}` charset also accepted values npm reads as a
  PATH rather than a version, `.`, `..` and `payload.tgz` among them, and
  values that are not semver at all such as `01.7.0`, which npm falls back to
  treating as a dist-tag. **A workflow relying on the old `latest` default must
  remove the input.**
- **Only 0, 1 and 2 are verdicts.** Any other exit code from the run step,
  including the 126 and 127 the shell produces when a binary is missing or not
  executable, is reported as could-not-run and re-raised as 2 rather than
  passed through as if the scanner had produced it.
- **`results-file` is published only when the run wrote something**, and a new
  `exit-code` output carries vault-guard's own code.
- **Input validation.** No value may begin with a dash, rather than only the
  ref: a path or a ref starting with `-` is read as an option by whichever
  command it reaches. `trust-base: off` is refused in any capitalisation, so an
  opt-out with a shift key in front of it is not an opt-out either.
- **`sarif-output` may not resolve under `.github/`**, which holds the workflow
  file and the CODEOWNERS entry that decide how this gate runs. Compared after
  normalising `./` segments, doubled slashes and case to a fixed point, so
  `./.github/x` and `.GitHub/x` are refused too. A `./` prefix stays legal on
  every input.
- **`sarif-output` may not resolve through a symlink**, at the file or at any
  directory on the way to it, checked before the containing directories are
  created rather than after. The head controls those, and a symlink there sends
  the write outside the workspace.
- **`sarif-output` must name a file.** A value that normalises to nothing or to
  a single dot (`.`, `./`) is a directory, and is refused with the input's name
  rather than left to fail as a shell redirect error deep in the run step. A
  trailing slash is normalised away everywhere, because `test -L` follows a
  symlink when the path ends in one, so `out.sarif/` walked past the symlink
  guard that `out.sarif` does not.
- **`vault-guard init` scaffolds `@v1.7.1`, no `version` input, and the guarded
  upload shape** -- the scan step carries an `id`, and the `upload-sarif` step is
  gated on its `results-file` output being non-empty and pinned to a full commit
  SHA rather than the mutable `v3` tag. The template's Action pin used to be
  derived from the CLI package version, which would have scaffolded the pre-fix
  Action into every repository initialised after this release.

## [1.7.0] - 2026-09-06

Minor bump on all four packages. **The rule: on a pull-request run, every
control input comes from the base ref and the head tree is the thing scanned.**
A new flag, new report lines and a new JSON field, so this is a minor rather
than a patch.

### Upgrading

Two things can turn a green run red on upgrade, and neither is a secret the
scanner found.

1. **An unknown top-level key in `.vault-guard.json` now fails the run.** The
   schema check used to run only in `vault-guard config validate`, an opt-in
   command, so through 1.6.0 an unrecognised key was silently dropped and the
   scan carried on. `$schema`, `comment` and `version` are realistic keys that
   were tolerated and are now refused, with the validation message and exit 1
   on a plain `scan`. Run `vault-guard config validate` once after upgrading
   and delete or rename whatever it names. This is deliberate: a check the gate
   does not run is documentation, not a control, and a config whose
   `severity_overrides` were quietly dropped is a gate nobody knew was open.
2. **A `pull_request` workflow needs `fetch-depth: 0` on `actions/checkout`.**
   The Action now passes `--trust-base origin/$GITHUB_BASE_REF` on pull-request
   events by default, and the base branch has to exist locally for that ref to
   resolve. A shallow clone exits 2 with a message naming the ref, rather than
   falling back to trusting the pull request. There is deliberately no input
   that turns pull-request mode off: on a same-repo `pull_request` event GitHub
   runs the workflow file from the pull request head, so an off switch would be
   settable by the pull request it judges. If you are not ready to change the
   checkout, stay pinned to `vaultcompasshq/vault-guard@v1.6.0` until you are.
   That is a decision a maintainer makes on a protected branch, which is what a
   switch in a PR-controlled file is not.

### Added

- **`--trust-base <ref>` on `scan` and `check`.** Pull-request mode.
  `.vault-guard.json`, `.vault-guard.local.json` (at every level between the
  scan directory and the repository root) and `.vault-guard.baseline.json` are
  read from `<ref>` with `git ls-tree` and `git show`, and the head tree is what
  gets scanned. A control input the head changed never takes effect for the run
  and is reported on one line: `config changed in this pull request`, or
  `baseline changed in this pull request`, with a short parenthetical when it is
  cheap to compute (`2 patterns added to ignore, fail_on lowered`,
  `1 baseline entry added`). A control input that exists only in the head is
  `config added in this pull request`, and the run uses the defaults it would
  have used with no config at all. Reads only: no checkout switch, no worktree,
  and nothing written into the repository. Fails closed, exit 2, when the ref
  will not resolve; a missing base is never a reason to fall back to trusting
  the head. A pre-commit hook never passes it.
- **A `trust-base` input on the composite Action**, defaulting to `auto`, which
  passes `--trust-base origin/$GITHUB_BASE_REF` on exactly the pull-request
  events. The ref reaches the CLI through the step's `env` block and a bash
  array, never through a `${{ }}` expression substituted into a `run` body. Any
  other value is used as the ref. There is deliberately no value that turns
  pull-request mode off, and `off` is refused by name: base-ref judging is the
  floor rather than a knob, and on a same-repo `pull_request` event the workflow
  file runs from the pull request head, so an off switch on this input would sit
  on the untrusted side of the boundary it disables. The only change this input
  accepts is a tightening.
- **A `trustBase` block in the JSON output**, naming the ref, every proposed
  control-input change, and how the head changed each control file's type or
  mode. SARIF carries one `toolExecutionNotification` per proposal, because a
  proposal is a statement about the run's configuration rather than a finding
  with a file to point at.
- **A distinct count for an inline ignore directive that hid a critical
  vendor-anchored finding**, beside the existing total, in text (when non-zero)
  and in JSON as `run.inline_suppressed_critical_vendor` (always). Inline
  directives are content rather than configuration, so they stay honoured; a
  directive over a generic fixture assignment and a directive on the same line
  as a provider-issued key are not the same event, and one total let the second
  hide inside the first.
- **`init`'s generated workflow now sets `fetch-depth: 0`** on `actions/checkout`,
  which pull-request mode requires. Template version 3.

### Security

- **A pull request could turn the scanner off in the same commit that carried
  what the scanner exists to catch.** Every control input was read from the tree
  under judgment. Measured on a scratch repository with a committed config and
  baseline on the base branch, each of the following, added in the same commit
  as a provider-shaped key, turned exit 1 into exit 0 with no line of output
  saying anything had been muted:
  `ignore: {"paths": ["**"]}` in `.vault-guard.json`; a `severity_overrides`
  entry setting the matching rule to `off`; `"fail_on": "none"`; a
  `.vault-guard.local.json` swapped in for the committed `.vault-guard.json`
  (the swap is what makes it bite: the two filenames are tried in order within a
  directory, so a local file added *beside* an existing `.vault-guard.json`
  never wins); a `.vault-guard.baseline.json` rewritten to carry the fingerprint
  of the finding being added; a `.gitignore` covering the file the key was
  committed in; and the key committed under a directory named `vendor`. All
  seven now report the change and block, verified before and after, and each
  has its old behaviour pinned by a test so it cannot come back unnoticed.
- **The pull-request file set is the HEAD tree, not the index.** It was
  `git ls-files`, which reports the index, and the index is the wrong side of
  the boundary in both directions: `git rm --cached src/leak.ts` dropped a
  committed key out of the scan while leaving the file on disk and in HEAD, and
  a staged but uncommitted file was scanned even though the pull request had not
  proposed it. It is now `git ls-tree -r HEAD`, whose records also carry the
  mode, so a symlink or a submodule gitlink never enters the list at all. In CI
  the index and HEAD agree; locally the first of those was a mute costing one
  command, with the file left exactly where it was.
- **Descendant `.gitignore` files cannot mute a committed file in pull-request
  mode.** The file set there is the HEAD tree filtered the way the walk filters,
  not a filesystem walk filtered by the gitignore tester. The tester is
  unchanged for untracked working-tree scans, which have no flag.
- **The vendored-directory names are anchored to the scan root in pull-request
  mode**, so a committed `src/vendor/` is scanned while a root `node_modules` is
  still skipped, and the run prints how many directories it skipped, in yellow
  when that number is not zero. Anchoring is safe there precisely because the
  set is the HEAD tree.
- **A pull-request run now says how many files it skipped by extension or name.**
  `.min.js`, `.bundle.js`, `.lock`, `.map`, `.log` and the lockfile names are
  skipped on the name alone, so a key committed as `src/leak.min.js` exited 0
  with no count and no line anywhere in the output. What is skipped is
  deliberately unchanged; the silence is not. The count prints beside the
  vendored-directory count and is carried in JSON as `run.type_filtered_files`.
- **A scan target outside the repository the base ref lives in is refused**,
  exit 2. Pull-request mode resolves the base from the run's anchor, which for a
  directory scan is the process cwd, so a target in another checkout had no
  files in common with it: the intersection that makes the mode safe
  became an intersection with nothing, and the run printed "no secrets found"
  over zero files scanned. Found by running the built CLI against another
  checkout by absolute path. Refused rather than re-anchored, because
  re-anchoring would move the config search, the output paths and the baseline
  fingerprints with it.
- **A trust base beginning with a dash is refused**, because git would read it
  as an option rather than as a revision.
- **A trust base that resolves to the commit being scanned is refused**, exit 2,
  even though it names a real commit. `--trust-base HEAD` would put the boundary
  back exactly where it started while the report said pull-request mode was on.
  The realistic way in is `--trust-base ${{ github.sha }}`, because on a
  `pull_request` event with the default `actions/checkout` that SHA is the merge
  commit, which is HEAD. The comparison is on resolved commits, so an alias, a
  tag or a raw SHA naming the head commit is refused alike.
- **A trust base whose TREE equals the head's is refused too**, exit 2, even
  when it is a different commit. What GitHub publishes as `refs/pull/N/merge` is
  a merge commit whose tree, when the base has not moved since the fork, *is*
  the head branch's tree. Merging the base into the branch changes the head's
  tree, so a pull request that does that is judged normally.
- **Both sides of the base-versus-head comparison are read through git**, so a
  config the head replaced with a symlink is compared as the link target string
  it is rather than as the file it points at. Without that, a link whose target
  held the base config's exact bytes read as no change at all, which is the
  first half of a two-step: land the link, then edit the link target in a later
  pull request where the config path never appears in the diff. Shape changes
  (symlink, not a regular file, removed, mode) are reported separately from
  content changes, and a control input that is not a regular file AT THE BASE
  is exit 2, because that is the state the run's decisions were supposed to rest
  on.

### Changed

- **Config schema validation now runs on every load**, not only in
  `vault-guard config validate`. An unknown top-level key was silently dropped
  and a mistyped `severity_overrides` value was carried into the scanner as-is,
  so a check the gate did not run was documentation rather than a control. This
  is a hardening OUTSIDE pull-request mode as well: a config that parsed as JSON
  but failed the schema used to scan and now exits 1 with the validation
  message, on every path that loads a config (the CLI, the MCP server, the
  editor extension). A base-ref config that fails validation is exit 2, because
  in that case nothing was scanned at all.
- **Exit 2 now also means an unreadable trust base**, in addition to a git
  failure and an unreadable staged file. It has always meant could-not-run.

### Documentation

- **The workflow that passes `--trust-base` has to be put on the protected side
  deliberately.** For a same-repo `pull_request` event GitHub runs the workflow
  file from the pull request head, so the job is as editable as any other file
  in the branch unless the check is required by name in branch protection or the
  gate lives in a reusable workflow on a protected ref. No flag can detect a job
  a pull request deleted. Both the README and the Action doc now say so.
- **Requiring a human to approve a config or baseline change is described as
  repository configuration, not as a feature**: a `CODEOWNERS` entry for those
  paths plus required code-owner review. There is deliberately no in-repo knob,
  because a knob that can relax the gate and lives in the file the pull request
  controls is the vulnerability wearing a settings label. Base-ref judgment is
  the floor; a human approval can only make the gate stricter.

## [1.6.0] - 2026-09-05

A security release. Every built-in pattern was swept for ReDoS and timed at two
input sizes (measured, not read off source); six that grew quadratically were
bounded. A post-hoc per-file scan budget was added, and the init default was
changed so test trees are scanned rather than ignored.

### Security

- **Six built-in patterns backtracked quadratically.** Each was measured before
  and after against an adversarial input. Doubling the input roughly quadrupled
  the time in every case, which is a real ReDoS reachable inside an ordinary
  file, not a theoretical shape. Measured at 200k characters, unbounded then
  bounded:

  | rule | cause | 200k before | 200k after |
  |---|---|---|---|
  | `gcp-oauth` | `[0-9]+` before `-`, one start per digit | 16,563 ms | 38 ms |
  | `jwt-token` | segment repeat before `.`, one start per `eyJ` | 7,083 ms | 0.33 ms |
  | `postgresql-url` | `[^@\s]+` contains the `:` that ends the previous class | 1,462 ms | 9.2 ms |
  | `mysql-url` | same shape | 2,217 ms | 10.6 ms |
  | `mongodb-url` | same shape | 1,848 ms | 8.5 ms |
  | `redis-url` | same shape | 2,289 ms | 10.1 ms |

  Fixes: `gcp-oauth`'s numeric prefix is bounded to `{1,64}`; each DSN component
  is bounded (user/password/host 256, port 8 digits, path 1024); each JWT
  segment is bounded to `{1,4096}` and the `eyJ` prefix is token-boundary
  anchored, since the bound alone still scales with the bound while the
  lookbehind removes the start offsets entirely. Detection is unchanged for a
  real client id, a real three-segment JWT (including one with a 1k+ char
  payload), and every DSN shape. The remaining 53 rules measured linear.
- **`ssh-private-key` had an ambiguous repeat.** The space that must follow the
  key-type words was also a member of the repeated class `[A-Z0-9 ]+`. This
  shape measured linear already, so this is hardening rather than a fix: the
  space is now lifted out of the class while the same headers still match
  (PKCS#8, RSA, EC, DSA, OPENSSH, ENCRYPTED).
- **Per-file scan budget (post-hoc, defense in depth).** This is **not** an
  execution-time bound. Node's regex engine is **synchronous** and cannot be
  interrupted, so the budget compares elapsed time *after* a file's scan has
  already returned: it cannot abandon or preempt a runaway scan, which still
  runs to completion. What it does is refuse to trust that result. An
  over-budget file is treated as unscannable, so on the staged path the run
  fails closed (exit 2, no success line) through the same incomplete-scan path
  an unreadable file uses, and on a directory scan it is reported with a
  `file.scan_timeout` diagnostic while scanning continues. The regex bounds are
  what bound time; this catches the case where a future edit reintroduces a
  runaway shape. Applied to the CLI directory and staged paths and to the MCP
  `scan_file` / `scan_workspace` tools.

### Added

- **A checked-in ReDoS timing sweep** (`pnpm redos:sweep`, see
  [`docs/REDOS_SWEEP.md`](docs/REDOS_SWEEP.md)). It times every built-in rule
  against adversarial input at two sizes, compares growth, and diffs a recorded
  baseline. Its `--self-test` replays the six pre-1.6.0 quadratic forms and
  requires the harness to flag all six, because a clean sweep is only meaningful
  if the harness can detect a dirty one. That self-test earned its place
  immediately: an early version of the sweep stopped parsing at the parenthesis
  in `postgres(?:ql)?` and reported three of the four DSN rules clean while they
  were quadratic. Deliberately **not** a CI gate, because timing on shared
  runners is noisy and a flaky security gate gets disabled. A pass means
  measured linear on the inputs the harness constructs, not a proof.

### Fixed

- **OpenPGP private key headers were never detected.** A real header ends
  `-----BEGIN PGP PRIVATE KEY BLOCK-----`, and the rule required
  `PRIVATE KEY-----`, so it matched neither the old nor the newly bounded form.
  The test that claimed coverage manufactured its own pass by deleting
  " BLOCK" from the header before scanning, so the gap was invisible. The rule
  now accepts the optional ` BLOCK` suffix (a fixed literal, measured to add no
  backtracking) and the test asserts the real header.

### Changed

- **`init` no longer ignores test trees.** The generated `.vault-guard.json`
  used to write `**/__tests__/**` into `ignore.patterns`, which is what let a
  vendor-anchored key committed to a test file slip past the hook entirely: an
  ignore is total, so the scanner never looked. Test trees are now scanned. The
  sequential-run and test-context downgrades keep the low-precision rules
  (generic assignments, DSNs, JWTs, PEM headers) at `low` in a test path, but
  **vendor-anchored patterns are not downgraded in test files at all**. The
  practical consequence, which is the point of the change and also its cost: a
  vendor-shaped value in a test blocks whether or not it is live, because the
  scanner cannot tell a real `sk-ant-`/`ghp_`/`AKIA` string from a convincing
  fabricated one. Fabricate test tokens as fragments joined at runtime, or use
  the documented placeholder words. `fixtures/**` and `bench/fixtures/**` stay
  ignored because those directories hold deliberately-planted, contiguous
  credential fixtures. This changes the default for new adopters only; existing
  users keep their committed config, and `init` now prints a one-line note
  saying so.

## [1.5.0] - 2026-09-05

A security and reporting release: three fail-closed hardening fixes and a new
suppression-visibility field. No detection severity changes.

### Security

- **`git show :<path>` could be steered onto a different blob.** git's
  `:<path>` revision syntax also accepts the `:<stage>:<path>` form, so a
  staged file whose repo-relative path began `0:`, `1:`, `2:` or `3:` was read
  as a stage reference to a different, shorter path. Staged beside a clean file
  of that shorter name, the scanner read the clean neighbour while recording
  the finding against the crafted name, letting a real staged secret through
  under a clean result. `readGitIndexFile` now resolves the staged blob by
  object id (`git ls-files -s`, then `git cat-file blob`), keeping
  attacker-controlled path text out of git's revision grammar entirely.
- **The MCP `report_token_usage` walk followed symlinks out of the
  workspace.** It walked with `fs.statSync`, which follows symlinks, skipped
  only `node_modules` and `.git`, and kept no visited set, so a symlinked
  directory inside the workspace pointing outside was followed out of it and a
  cycle could recurse without bound. The walk now mirrors the core walker:
  `lstat` every entry, never follow a symlink, and gate directory descent on a
  realpath visited-set.
- **MCP `scan_file` and `scan_text` had no input size cap.** Both now refuse an
  input larger than the same 10 MB bound `scan_workspace` already enforces per
  file, rather than reading an arbitrarily large blob into the host process.
- **The VS Code extension let a repository choose the binary it executes.**
  `vaultGuard.executable` is read from configuration and spawned, and the
  contributed property declared no scope, so a workspace `.vscode/settings.json`
  could set the executable path. The property is now `"scope": "machine"`, so a
  workspace cannot set it.

### Added

- **Suppression visibility.** A suppression is the user's decision and must be
  visible. The text summary now prints a `Suppressed:` line every run (even at
  zero), and JSON and SARIF carry `run.baseline_suppressed` and a new
  `run.inline_suppressed` field (emitted even at zero) counting findings hidden
  by inline `vault-guard: ignore-line` / `ignore-next-line` directives, with a
  `suppression.inline` diagnostic naming the suppressed line numbers. What is or
  is not suppressed is unchanged; only its visibility.

## [1.4.7] - 2026-09-05

Three false-positive classes found by scanning a public Rust monorepo.
That scan produced 30 findings, 20 of them blocking, and every one was a
test fixture, a hand-typed placeholder, or a Sentry DSN that is public by
design. The same scan now reports 23 findings, all at `low`, and exits 0.

### Fixed

- **Rust test files were not recognised as test files.**
  `TEST_FILE_PATTERNS` covered JS/TS, Go and Python but not Rust. Cargo
  has no separate directory for unit tests, so a crate keeps them beside
  its source as `src/auth/auth_tests.rs`, and every throwaway token in
  one kept its full severity even though the rules involved
  (`api-key-generic`, `jwt-token`, `bearer-token`, `ssh-private-key`)
  were already on the test-path downgrade list. `*_tests.rs` and
  `*_test.rs` now downgrade the same way `*_test.go` does.
- **Inline `#[cfg(test)]` modules were invisible.** Rust's dominant
  unit-test convention puts the tests in the same file as the production
  code, which no path heuristic can see. A new content-side signal
  locates in-file test regions and grants a match inside one the same
  downgrade a test path grants, for the same rule set. It is a
  line-based heuristic, not a parser. A column-0 `cfg` attribute opens a
  region when its predicate is true under `cargo test` and it introduces
  a `mod` or `fn`; the region runs to end of file, closing early at a
  negated-test attribute, at the next top-level item without such an
  attribute, or at a column-0 macro invocation such as
  `lazy_static! { … }`. The predicate is read structurally, not by
  substring: `test` counts only outside any `not(`, so
  `#[cfg(all(not(test), feature = "prod"))]` is a closer and never an
  opener, and string literals are skipped, so a feature named `test`,
  `test-utils` or `testing` is not the `test` predicate. The finder is a
  per-language registry; Rust is the only implementation.

  Three blind spots remain, and only the first is safe. An **indented**
  attribute is ignored, so a test item nested inside an `impl` keeps its
  full severity. A column-0 `#[cfg(test)]` written inside a raw string or
  a block comment opens a region that does not exist, and production code
  resuming in a shape not on the closer list leaves a region open over
  it. **Both of those demote real code**, and the fix for both is the
  same one this design does not attempt: parse Rust rather than scan
  lines.
- **Alphabet-run placeholders defeated the entropy gate.** Shannon
  entropy counts character frequencies and throws the order away, so a
  strict run such as `abcdefghijklmnopqrstuvwxyz0123456789` scores at
  the top of the range for its length and walked straight through. No
  threshold fixes that: order is the signal, and entropy does not look
  at order. A new check ahead of the entropy gate drops any value where
  at least 75% of its characters sit inside runs of three or more
  consecutive code points, ascending or descending. A value that is half
  run and half random scores 50% and survives, because a real credential
  can carry an incidental run. Values under 12 characters are never
  checked, since coverage says nothing at that length.

  **Rules whose value is human-chosen are exempt**, because for those a
  run is a *weak* secret and not a fake one, and suppressing it destroys
  the finding rather than demoting it. The exempt list is
  `password-in-code` plus the four connection-string rules
  (`postgresql-url`, `mysql-url`, `mongodb-url`, `redis-url`), whose
  secret is the password component of the DSN. `password-in-code`
  matters most: its minimum capture is 12 characters, the same as this
  check's minimum value length, so ordinary weak passwords sat exactly on
  the boundary.

### Changed

- The sequential-run check applies to vendor-anchored patterns as well,
  unlike the entropy gate, which those patterns never consult. That is
  where it earns its keep: `ghp_abcdefghij…` and `AKIAABCDEFGH…`
  are how a fake key gets typed by hand, and five of the eight criticals
  in that public-repo scan were exactly this. It is safe there for the
  same reason it is useful: a real provider key comes from a random
  source and cannot be the alphabet. **If your repository carries a
  counting or alphabet-run placeholder under a real vendor prefix, that
  finding now disappears rather than blocking.**
- Both test-context changes are severity downgrades, never suppressions,
  and neither touches vendor-anchored provider keys. A real provider key
  is a real key even in a test file.

### Notes

- `bench/README.md` records a limitation the corpus has always had: the
  harness counts a file as detected at any severity, so a false positive
  fixed by a *downgrade* cannot be guarded as a clean fixture there. A
  `maxSeverity` label is the way to close that and is deferred on cost.
  The two Rust classes are parked as TP fixtures that guard against the
  downgrade silently becoming a suppression, and the behaviour itself is
  covered by unit tests.

## [1.4.6] - 2026-09-03

### Fixed

- **Staged scan depended on repository config and working directory.**
  With git's `diff.relative` set, git prints staged paths relative to
  the process working directory and omits every staged path outside it.
  The gate assumed repository-root-relative paths and resolved them
  against the working directory instead. From a subdirectory that meant
  files staged above it were silently absent from the scan, with no
  error and no diagnostic. The staged diff now always runs at the
  worktree root with `diff.relative` and `core.quotePath` forced off.
- **An unreadable staged file no longer passes as a clean run.** A file
  the scanner could not read used to produce a warning while the run
  still reported success. It is now fatal: exit 2, every unreadable
  file named, and findings from the files that did read still shown.
  `run.unscannable_files` carries the list in JSON and SARIF. Directory
  scans are unchanged and keep diagnosing without failing, since a
  directory walk is open-ended discovery rather than a closed list git
  itself declared.
- **A staged submodule pointer no longer blocks a commit.** A submodule
  bump has no blob for the gate to read; it is now ignored at the diff
  instead of being treated as an unreadable file.
- **Paths in text, JSON and SARIF output are anchored at the repository
  root**, regardless of the directory a staged scan is run from.
- **The installed pre-commit and pre-push hooks now say the scan could
  not complete on exit 2**, and offer no bypass hint, rather than
  describing the failure as secrets detected.

### Changed

- A staged scan that finds a secret and also hits an unreadable file
  now exits 2 rather than 1. Gate on any non-zero exit code, not on 1
  alone.

Left for a follow-up: a scan run directly against an explicit,
unreadable file target still exits 0.

## [1.4.5] - 2026-09-03

### Fixed

- **SARIF output leaked local filesystem layout.** `artifactLocation.uri`
  was relativized against the working directory, so scanning a target
  outside it emitted absolute paths; it is now relativized against the
  scan root instead. Diagnostic notifications carried the same absolute
  paths into `tool.driver.notifications` and are sanitized the same way.
  In-checkout scans are unchanged.

## [1.4.4] - 2026-09-03

### Fixed

- **Husky-managed repositories.** husky 9 points `core.hooksPath` at
  `.husky/_`, a generated directory it rewrites on every install. Init
  wrote the hook there and reported success, and the next install
  removed it. When the hooks directory is named `_` under `.husky`,
  install, uninstall, and detection now use that `.husky` directory's
  own tracked hook, including a nested husky directory. husky 8 and
  repositories without husky are unchanged.
- **Uninstall reported success without removing anything.** A hook
  written whole from the husky template had no stanza marker to strip,
  so uninstall rewrote it unchanged and said it succeeded. The template
  now carries a header line; uninstall removes a whole-file hook, strips
  only an appended stanza, leaves anything else alone with an honest
  message, and reports success only when the hook is really gone. A hook
  written by an older release is left in place and named as such.

## [1.4.3] - 2026-09-02

### Fixed

- **Hook install location with a relative `core.hooksPath`.** The path
  was resolved against the `.git` directory; git resolves it against the
  working-tree root. With husky 9's `core.hooksPath=.husky/_`, init wrote
  the hook where git never looks and reported success, so the gate never
  ran. Found by running the umbrella installer against a real clone. The
  test now installs the hook and drives a real commit that must be
  refused.

## [1.4.2] - 2026-09-02

### Fixed

- **SARIF output.** Results now carry `partialFingerprints` (the same
  positional fingerprint the JSON output emits), and `artifactLocation.uri`
  is relative to the scan root with forward slashes for files under it.
  Uploads to code scanning no longer leak the local filesystem layout.
- **Init workflow template pin.** `vault-guard init` wrote a workflow
  pinned to `@v1.2.0` for three releases. The pin is now derived from the
  installed CLI version, and the README and Action docs were brought to
  the current release at the same time.
- **Windows install.** `better-sqlite3` is now an optional dependency of
  the telemetry package. When the native binding cannot be built or
  loaded, every command still runs; telemetry degrades to a no-op store,
  and the proxy and MCP server say once that usage is not being recorded.
- **Integrator guidance.** Tools consuming the JSON output should gate on
  `run.blocking_matches`, which honours the configured threshold, not on
  `summary.secrets`. The docs now say so.

### Security

- Overrides bumped for `fast-uri` (four advisories) and `qs` (two
  advisories) reached through the MCP SDK dependency chain.

## [1.4.1] - 2026-08-11

### Fixed

- **GitHub Action SARIF upload.** The composite action invoked
  `npx … -- scan …`. npx forwards that `--` into the CLI argv; Commander
  treats it as end-of-options and ignores `--format`, so `tee` wrote text
  banners (`🔍 Scanning…`) into the SARIF file and `upload-sarif` failed
  with invalid JSON. The action no longer inserts that separator, and the
  CLI drops a single leading `--` if a wrapper still passes one.

## [1.4.0] - 2026-08-11

Two things drove this release: the AI provider rules had quietly fallen two
years behind, and the commit gate blocked on findings the scanner itself had
already decided were not worth blocking. Both were found by pointing Vault
Guard at real code instead of its own fixtures.

### Fixed

- **GitHub Action path validation on macOS.** `validate_path` used bash
  `=~` with `{1,256}`, which fails to compile where `RE_DUP_MAX` is 255
  (macOS/BSD). Every path -- including the default `.` -- was rejected as
  invalid even with no secrets present. Charset is now checked with `+`
  plus an explicit length guard; CI runs the self-test on `macos-latest`.

- **Native pre-commit hook on dash.** Failed `exec </dev/tty` aborted the
  whole hook under Ubuntu `/bin/sh` (exit 2) even with `|| true`. Probe in a
  subshell before re-attaching stdin in the current shell.

### Changed

- The scan gate now defaults to `--fail-on medium`, where before any match at
  all exited 1. That old behaviour cancelled out the scanner's own severity
  downgrades: `path-severity.ts` drops generic findings to `low` inside
  `__tests__/`, `docs/` and `*.example` files, and then the commit was blocked
  anyway. Scanning three real-world repositories turned up 26 findings, every
  one we inspected a false positive, and all three exited non-zero.

  Findings under the threshold are still reported in text, JSON and SARIF.
  They just no longer break the build. Put back the old behaviour with
  `--fail-on low`, or `"fail_on": "low"` in `.vault-guard.json`.

  `scan` and `check` both take `--fail-on critical|high|medium|low|none`, and
  the JSON `run` block now carries `fail_on` and `blocking_matches`. If you
  gate a build on our output, read `blocking_matches` rather than
  `summary.secrets`.

- `better-sqlite3` moved to ^13.0.2. The 12.x line has no prebuild for Node 25
  and will not compile against its V8 headers, so telemetry, the `data`
  commands and `vault-guard proxy` were all broken there despite `engines`
  claiming `>=22`.

- CI runs Node 22, 24 and 25 instead of 22 alone. Nothing exercised the upper
  half of our own supported range, which is why the breakage above went
  unnoticed.

### Added

Rules for the AI providers people actually wire up today: Groq, OpenRouter,
xAI, Perplexity, Mistral, DeepSeek, Together, Fireworks and LangSmith. The AI
set had not moved past Anthropic, OpenAI, HuggingFace and Replicate, which is
an awkward gap for a tool that pitches itself at AI-assisted coding.

Also added, since agents wire these up constantly: Supabase (personal access
token and secret key), Vercel Blob, PlanetScale, Doppler, Databricks,
Cloudflare API tokens, Notion, Airtable and Figma.

Sentry DSNs are detected at `low`. A DSN is meant to ship inside a client
bundle, so it is worth surfacing but not worth failing a build over, same call
we already made for GCP OAuth client IDs.

### Fixed

- **PKCS#8 private keys were never detected.** The rule required an algorithm
  name between `BEGIN` and `PRIVATE KEY`, so `-----BEGIN PRIVATE KEY-----`
  slipped straight through. That is the default OpenSSL output and the form
  embedded in GCP service-account JSON, and the CLI would happily print
  "No secrets found" over a file that was nothing but a private key. Found by
  scanning a public repo that gitleaks flagged and we did not.

- Hyphenated placeholders. `your_api_key` was suppressed but
  `your-anthropic-api-key` fired as `api-key-generic` at `high`, which shows up
  all over `.env.example` files and READMEs.

- Unquoted variable references. The generic assignment rules capture whatever
  follows `:` or `=`, so `'x-api-key': scheduledIngestApiKey` was reported as a
  leaked key. Unquoted values that break into word-shaped segments are now read
  as code references. Quoted literals and every vendor-anchored rule are
  untouched.

- Password hashes. bcrypt, argon2, sha-crypt and Django/Passlib digests no
  longer count as `password-in-code`. A hash is the safe-at-rest form of a
  credential, and seed data is full of them. This was the single largest source
  of noise in the dogfood run.

- Bare PEM headers. UI code keeps `-----BEGIN RSA PRIVATE KEY-----` around as a
  label or an input placeholder. A header with no base64 body after it cannot
  leak key material, so it no longer fires. Note this is a small deliberate
  reduction in recall.

- Translation catalogues. A key like `tfa_secret` puts a translated label where
  the generic rules expect a value, so a German 2FA label read as a
  29-character secret. Files under `locales/`, `i18n/`, `lang/` and friends now
  get the same downgrade as docs and tests.

- `test-data` and `test_data` directories are recognised alongside `testdata`.

- Upgrading users get a one-time heads-up about the new default. When a run
  passes only because the implicit `medium` gate spared findings that earlier
  versions would have blocked, a note on stderr says so and points at
  `fail_on`. Choosing any threshold explicitly, via flag or config, silences
  it permanently.

- Text output contradicted itself once the gate had a threshold. A run whose
  findings all sat below it printed "BLOCKED: Found 1 secret", listed the
  finding, printed "Commit blocked", and then exited 0. The headline now
  reflects whether the run actually fails. Low-severity findings are also no
  longer marked with a green checkmark, which read as "this file is clean".

- Every known advisory in the dependency tree is resolved. `pnpm audit` went
  from 5 high and 4 moderate to zero, via overrides on `fast-uri`,
  `brace-expansion`, `hono` and `@hono/node-server`. The `pnpm audit
  --audit-level high` CI gate was already failing on `main` before this
  release.

- The pre-commit hook printed `/dev/tty: Device not configured` on every commit
  made without a controlling terminal. A failed `exec <` is reported by the
  shell itself, so a `2>/dev/null` on the redirect never suppressed it. The
  redirect now sits inside a group whose stderr is discarded. Testing
  `[ -r /dev/tty ]` first is not a fix: the device node passes the permission
  check and the open still fails with ENXIO.

- **A benchmark fixture was passing on the wrong rule.** The Groq fixture
  carried a 48-character key where the real format is 52, so the `groq` rule
  never fired and `api-key-generic` matched the surrounding assignment instead.
  The corpus reported a clean 100% while the rule under test did nothing. Every
  positive fixture now pins the rule id it must fire, and the harness fails the
  run if a different rule matches. Caught by driving the MCP server directly
  rather than trusting the corpus.

- **The benchmark scored gitleaks at a flat 0% recall, and that was our bug.**
  `bench/run.cjs` passed `--report-format json` with no `--report-path`.
  Gitleaks writes its report to a file, so stdout held only the banner,
  `JSON.parse` failed, and every file recorded zero findings. Run properly it
  scores 91.7% precision and 57.9% recall on this corpus. The harness and
  `bench/README.md` now also state outright that the corpus is a regression
  suite grown from our own fixed false positives, that its score is not a
  generalization metric, and that any cross-tool comparison on it is played at
  home.

### Dogfood

Scanned roughly 82,000 files across sixteen public repositories. Findings that
would block a commit at the new default dropped from 267 to 30, and the 30 that
remain are genuine by shape: committed `.env` files, PEM key files, a
service-account blob in a README, and JWT signing secrets in compose files.

### Documentation

`README.md` covers the gate and the wider rule set. It also now says plainly
that Clerk secret keys get reported under the `stripe` rule id, because both
vendors use `sk_live_` / `sk_test_` and nothing in the key body separates them.
The id stays as it is since baseline fingerprints include it.

## [1.2.3] - 2026-07-16

### Fixed

- **Nested `.gitignore` files are now honored when scanning from an ancestor
  directory.** `vault-guard scan .` previously only merged `.gitignore` rules
  found by walking *up* from the scan root to the git root, so a `.gitignore`
  nested below the scan root (a common pattern in monorepos, e.g. a
  per-package `target/` or `dist/` ignore) was silently skipped. On one real
  repo this meant scanning 9,186 files / 1.7GB of compiled build artifacts
  instead of the 469 files git actually tracks, producing 9 critical false
  positives on binary artifacts. Fixed by discovering `.gitignore` files
  below the scan root as well as above it.
- **`gcp-oauth` downgraded from critical to low severity.** The pattern
  matches GCP OAuth 2.0 client IDs, which are public identifiers safe for
  client-side embedding (only the paired client secret is sensitive). This
  is consistent with the project's existing policy of not treating public
  identifiers as secrets.

## [1.1.2] - 2026-07-07

### Fixed

- **Structured output flush.** Large `scan --format json` and `scan --format sarif`
  runs no longer truncate stdout when findings force a non-zero exit. CLI commands
  set `process.exitCode` instead of calling `process.exit(1)` immediately, so
  Node can drain stdout before the process ends.

## [1.1.1] - 2026-07-06

### Changed

- **MCP workspace sandboxing.** `scan_file`, `scan_workspace`, and
  `report_token_usage` now reject paths outside the MCP server workspace,
  including traversal and symlink escapes. `scan_workspace` also honors
  `.vault-guard.json` ignore paths/patterns.
- **Accurate reported locations.** Scanner matches now separate line-relative
  `column` from absolute `offset`, so CLI text, SARIF, and editor diagnostics
  point at the correct column on multi-line files. Existing baselines remain
  compatible because fingerprints continue to use the absolute position.
  JSON integrators should treat `matches[].column` as a 0-based line-relative
  column and `matches[].offset` as the 0-based absolute UTF-16 offset.
- **`vault-guard check` parity.** `check` now delegates to the normal scan path,
  so config, baselines, and diagnostics apply consistently with
  `vault-guard scan`.
- **GitHub Action reliability.** The composite action now runs Node 22 and
  emits `results-file` even when the scanner exits non-zero due to findings.
- Document OpenAI pattern trade-off: pre-watermark bare `sk-<N>` keys intentionally
  not matched (comment in `secret-scanner.ts`; rides next release train).

### Fixed

- Pin MCP's transitive `hono` dependency to a patched version so
  `pnpm audit --audit-level high` passes.
- Harden `scripts/check-pack.cjs` to use a temporary npm cache and show the real
  npm error when pack fails.

### Removed

- Removed the tracked internal `docs/plans/` audit-remediation note; local plans
  should stay out of the public repo.

## [1.1.0] - 2026-06-11

### Fixed

- **Streaming proxy telemetry records real tokens and cost.** The stream path now
  tees a bounded copy of the Anthropic SSE body (1 MB cap) and parses
  `message_start` / `message_delta` usage events via `proxy-sse.ts`. Cost is
  auto-computed by `TelemetryStore` when `estCostUsd` is omitted. Overflow uses
  source `proxy-stream-overflow`. Fixes the High-severity audit finding where
  streaming always logged `inputTokens: 0, outputTokens: 0`.
- **OpenAI key detection broadened for current formats.** Replaced fixed
  `sk-[48]` with `T3BlbkFJ` watermark rules: `openai-project`, `openai-svcacct`,
  `openai-admin`, and legacy `openai` (token-boundary + watermark). Recall tests
  and bench fixtures added; corpus 25 → 29 files, precision/recall 100%.

### Added

- **Release train:** `@changesets/cli`, lockstep versioning for all four published
  packages, `pnpm version-packages` / `pnpm release:next`, `CONTRIBUTING.md`
  cadence policy (one minor every 2-4 weeks).
- `.vault-guard.json` -- ignore `fixtures/**`, `bench/fixtures/**`, `**/__tests__/**`
  for pre-commit scans.

## [1.0.6] - 2026-06-11

### Fixed (publish hygiene)

- **Source maps no longer ship to npm.** `sourceMap` and `declarationMap` are now
  `false` in the published tsconfigs (`core`, `cli`, `telemetry`); `declaration`
  (`.d.ts`) is kept. This removes ~half the files from each tarball (e.g. CLI
  74 -> 34, core 94 -> 48) and stops shipping `.map` artifacts from a tool whose
  own docs warn about source-map leaks. (The maps did not embed source text, but
  shipping them at all is sloppy and pure bloat.)
- **Test code no longer ships in the CLI tarball.** `proxy-test-helpers.ts` was
  not named `*.test.ts`, so the old `exclude` missed it and it landed in
  `dist/__tests__/`. The build now excludes `**/__tests__/**` entirely; tests
  still run via `ts-jest` independently of the build.

### Added

- **`scripts/check-pack.cjs` publish-hygiene gate.** Runs `npm pack --dry-run`
  for every publishable package and fails if any source map, `__tests__`
  directory, test helper, or test file would be published. Wired into CI and as
  a required gate in the release workflow before publish (`pnpm check:pack`).

## [1.0.5] - 2026-06-11

### Fixed (false positives)

- **`resend-api` no longer matches `re_<identifier>` substrings.** A long Go test
  name (e.g. `...stateStore_reconfigureLeadingToMigrationOfLocalState`) produced a
  `re_<camelCase>` run that satisfied the old `re_[a-zA-Z0-9]{32,}` rule and was
  flagged `critical`. The rule is now anchored to a token boundary and
  entropy-gated (`minEntropy: 3.5`), so only standalone high-entropy `re_` tokens
  match. Surfaced by the OSS corpus scan against terraform.

### Added

- Bench fixtures locking the fix: a standalone Resend key (TP) and a Go test-name
  false-positive guard (FP).

## [1.0.4] - 2026-06-11

### Fixed

- **MCP server no longer crashes when `better-sqlite3` is unavailable.** Telemetry
  is now lazily constructed and degrades gracefully: if the native binding cannot
  load (common under `npx`, `--ignore-scripts`, or a Node ABI mismatch), the
  `scan_workspace`/`scan_file`/`scan_text` tools stay fully functional and only
  `record_session_event` returns `{ ok: false, telemetry: "unavailable" }`.

### Added

- MCP integration tests (in-memory client/server) covering tool registration,
  `scan_text` detection, telemetry-unavailable degradation, and session recording.

## [1.0.3] - 2026-06-11

### Added

- Package READMEs for `@vaultcompass/vault-guard`, `@vaultcompass/vault-guard-core`,
  `@vaultcompass/vault-guard-mcp`, and `@vaultcompass/vault-guard-telemetry` (npm
  getting-started docs).

## [1.0.2] - 2026-06-07

### Fixed (false positives)

- **`.env.<env>.example` templates** (e.g. `.env.production.example`, `.env.staging.example`)
  are now treated as fixture paths; fixes false positives on multi-env `.example` templates.
- **All markdown documentation** (`README.md`, `CLAUDE.md`, `*GUIDE*.md`, any `.md`/`.mdx`)
  is recognized as a documentation path; generic patterns downgrade to `low`, vendor
  patterns in docs downgrade to `low`, and common placeholders are suppressed.
- **Template-redacted keys** (`sk-XXXX…`, `replace-with-*`) suppressed globally.
- **`secret:ENV_VAR_NAME` in CI workflows**: ALL_CAPS env-var names no longer match
  `secret-generic`.
- **Python triple-quoted docstring examples** (Ansible `EXAMPLES = r"""…"""`) suppress
  generic assignment patterns such as `password-in-code`.
- **CodeQL ReDoS findings in `doc-context.ts`**: removed polynomial filename regex
  (redundant with all-`.md` detection) and replaced `your_*_key` placeholder matching
  with a bounded string scan.
- **`scripts/gen-rules-doc.cjs`**: escape backslashes in generated `docs/RULES.md` table
  cells (CodeQL incomplete-sanitization alert).

### Added

- Bench fixtures for `.env.production.example` templates and README placeholder keys.

### Changed

- Consolidated path parsing and severity downgrade ID lists into shared utils.
- Removed tracked `todos-local.md`; use gitignored `TODO.local.md` for private notes.
- **`docs/GITHUB_BRANCH_PROTECTION.md`**: required checks now `test (22.x)`, `lint`, and
  `CodeQL` (drop obsolete `test (20.x)`).

## [1.0.1] - 2026-06-02

### Fixed (false positives)

- **Expanded test/fixture path detection for path-aware severity downgrades.** Go
  `*_test.go`, Python `test_*.py` / `*_test.py`, `examples/` (and
  `example`/`samples`/`sample`), Celery-style `t/unit/` and `t/integration/`
  trees, directory segments ending in `test` (`caddytest/`, `integrationtest/`
 ; excluding `contest/` and `latest/`), and `.env.example` / `.env.sample`
  templates are now treated as test/fixture paths. Generic patterns, DSNs, and
  SSH/JWT shapes downgrade to `low` instead of `high`/`critical` in these
  locations. Addresses OSS sweep noise on Terraform, Celery, Caddy, Strapi, and
  Gatsby example configs.
- **Documentation-site false positives.** Algolia search-only keys (32-char hex)
  and similar `api-key-generic` matches in `docs/`, `website/`, and doc config
  files (`algolia.js`, `docusaurus.config.js`) are suppressed. Generic patterns
  in documentation paths downgrade to `low` severity.
- **Docstring demo passwords.** Pydantic-style documentation literals such as
  `password='IAmSensitive'` are suppressed via the aggressive placeholder tier.

### Added

- Bench fixtures for Algolia docs config and docstring demo passwords.
- CLI startup warning when Node.js is below 22.

## [1.0.0] - 2026-06-05

### Fixed

- **`config.ignore.paths` / `config.ignore.patterns` now actually work.** These
  fields were declared in the config schema and type but were never consumed by
  the scan pipeline; a silent no-op since the feature was first added. Both
  fields now accept gitignore-style glob patterns and are applied uniformly to
  directory scans (`vault-guard scan <path>`) and staged-file scans
  (`vault-guard scan --staged`). Patterns are matched relative to the scanned
  root so that e.g. `packages/**/__tests__/**` works as expected from the repo
  root. `buildConfigIgnoreFilter` is exported from
  `@vaultcompass/vault-guard-core` for use in custom tooling.
- Added repo-root `.vault-guard.json` so `vault-guard` dogfoods its own ignore
  config on this repo (excludes `packages/**/__tests__/**` and `fixtures/**`
  from scans, preventing the pre-commit hook from blocking on synthetic test
  fixtures).

### Fixed (false positives)

- **Placeholder / example-value suppression.** Matched values that are obvious
  documentation samples or test fixtures are now dropped. A *standard* tier
  (markers such as `EXAMPLE`, `changeme`, `your_token_here`, plus pure
  character-repetition padding) applies to every pattern; this suppresses
  AWS's documented `AKIAIOSFODNN7EXAMPLE` key, for example. An *aggressive* tier
  (`test`, `sample`, `password`, …) applies only to the low-precision generic /
  password-assignment patterns so vendor-anchored keys keep full recall.
  Exposed as `isPlaceholderSecret()` from `@vaultcompass/vault-guard-core`.
- **Vendored / generated trees skipped by default.** File discovery now ignores
  `.yarn`, `vendor`, `.venv`/`venv`, `__pycache__`, `.mypy_cache`,
  `.pytest_cache`, `.gradle`, and `.svelte-kit` directories, plus minified /
  bundled single-file artifacts (`*.min.{js,mjs,cjs,css}`, `*.bundle.{js,mjs,cjs}`,
  `*.map`, `.pnp.cjs`, `.pnp.loader.mjs`). These are never hand-authored and were
  a major false-positive source (broad key shapes occur by chance inside large
  minified blobs). On a real `strapi` checkout this cut findings from 72 to 20
  with no loss of true positives.
- **Local / dev / example connection strings no longer flagged.** Database and
  Redis DSN patterns (`postgresql-url`, `mysql-url`, `mongodb-url`, `redis-url`)
  now suppress matches whose host is local/non-routable (`localhost`,
  `127.0.0.1`, a bare docker-compose service name like `mysql`, or a reserved
  TLD such as `.local`/`.test`), or whose password is an obvious
  placeholder/default (`pass`, `PASSWORD`, `root:root`, `${DB_PASSWORD}`, …).
  A real remote host with a real password is still flagged. This was the single
  largest real-world FP source: on a `prisma` checkout it cut findings from
  **147 (146 critical)** to **4**, all `low`. Exposed as
  `isNonSecretConnectionString()`.
- **Canonical jwt.io sample token suppressed.** The ubiquitous RFC 7519 / jwt.io
  example JWT (decodes to `sub: "1234567890"`, `name: "John Doe"`,
  `iat: 1516239022`) that appears in countless API docs is no longer reported.
  Real JWTs are unaffected. Exposed as `isSampleJwt()`.
- **Path-aware severity for credential-shaped strings in test/fixture paths.**
  Findings from generic-assignment, connection-string, and key/token patterns
  (`password-in-code`, `postgresql-url`, `ssh-private-key`, `jwt-token`, …) are
  downgraded to `low` severity (not suppressed) when the file lives in a test
  or fixture path (`__tests__/`, `tests/`, `*.test.ts`, `fixtures/`, `spec/`,
  …). Hard vendor-anchored API-key patterns (Anthropic, AWS, Stripe, GitHub, …)
  keep full severity everywhere. Previously this only applied to files over
  10 MB; it now applies on the normal scan path too. Exposed as
  `applyPathAwareSeverity()` / `isTestFilePath()`.
- **`password-in-code` no longer fires on compound identifiers.** A negative
  lookbehind prevents matching when `password` is the suffix of a larger key
  name (e.g. `email-reset-password: "…"` in i18n files). Only standalone
  `password = …` / `password: …` assignments match.
- **Generic-assignment patterns no longer flag function-call results.** The
  generic assignment patterns (`secret-generic`, `api-key-generic`,
  `password-in-code`) stop their value capture at `(`, so an unquoted value
  immediately followed by `(` is a callee identifier, not a literal secret.
  These are now suppressed (e.g. Django's
  `csrf_secret = _add_new_csrf_cookie(request)` was reported as a `high`
  hardcoded secret. The heuristic is scoped to those three patterns only;
  vendor- and context-anchored detectors (including the critical
  `aws-secret-context`) are explicitly excluded and keep full recall. Verified
  on Django/Flask/Gin/Caddy checkouts: cleared all remaining Python
  `secret-generic` false positives with no loss of recall.

### Added

- **`bench/` precision/recall harness.** A labeled fixture corpus (real-world
  true positives + false-positive candidates) plus `node bench/run.cjs`
  (`pnpm bench`) reporting Precision / Recall / F1 / Grade, with an optional
  `--gitleaks` side-by-side. Current score on the corpus: **100% / 100% / A**.

### Changed (BREAKING)

- **`engines.node` raised to `>=20.0.0`** on all publishable packages and the
  workspace root. CI matrix narrowed to Node **20.x / 22.x**. Reason:
  `better-sqlite3@12` (telemetry store) stopped shipping prebuilt binaries for
  Node 18 on Linux x64, leaving CI / installs broken without a build toolchain.

### Fixed

- **CI green again.** `pnpm/action-setup@v6` errors when both `with: version`
  and `package.json` `packageManager` are set; dropped `with.version: 9` from
  every workflow step. Also corrected a malformed
  `softprops/action-gh-release` SHA comment in `release.yml`.

### Added

- **`engines.npm` / `engines.pnpm`** (`>=9`) on all publishable packages
  (`@vaultcompass/vault-guard-core`, `@vaultcompass/vault-guard`,
  `@vaultcompass/vault-guard-mcp`, `@vaultcompass/vault-guard-telemetry`)
  alongside existing `engines.node` (`>=18`).
- **Release workflow smoke job**: after a tag publish, installs
  `@vaultcompass/vault-guard@<version>` from the public registry (with retry),
  runs `vault-guard scan` on `fixtures/release-smoke/`, and asserts a non-zero
  exit and `summary.secrets > 0` in JSON output.
- **Telemetry `cwd` privacy**: `usage_events.cwd` and `session_events.cwd`
  now store **HMAC-SHA256** digests (hex) using a per-machine key in
  `~/.vault-guard/salt` (mode `0600`). One-time migration rewrites legacy
  plaintext paths when the SQLite `user_version` pragma is below `2`.
- **Telemetry retention**: deletes rows older than **`VG_TELEMETRY_RETENTION_DAYS`**
  (default **90**; set to **`0`** to disable). Purge is throttled to at most
  once per hour per process; tests can set **`VG_TELEMETRY_RETENTION_TEST_NO_THROTTLE=1`**
  to disable the throttle.
- **`ignore` (npm) for `.gitignore` handling** in `@vaultcompass/vault-guard-core`
 ; replaces the hand-rolled regex compiler in `file-utils.ts`. Nested
  ignore files are merged relative to the Git work tree (or filesystem root
  when no `.git/` is present). Cache entries are LRU-bounded and invalidated
  when any contributing `.gitignore` mtime changes; `clearGitignoreCache()` is
  exported for tests and long-lived hosts.
- **`scanTextFileAsync` / `scanTextFileSync`**: async scans stream UTF-8
  line-by-line when a file exceeds the size threshold so multi‑MB text files
  are not fully buffered (multi-line secrets may be missed in streaming mode).
  CLI and MCP use the async helper; sync returns empty matches for oversized
  files with a `file.too_large` diagnostic.
- **`SecretScanner.mergeChunkedMatches`**: dedupe helper for streamed scans.
- **`vault-guard data` command group** for managing the local telemetry
  database at `~/.vault-guard/usage.sqlite`:
  - `data status`; privacy-respecting summary (file path/size, row counts,
    distinct-value *counts*; never raw `cwd` strings). `--json` for
    machine-readable output.
  - `data reset`; deletes the SQLite database and its WAL/SHM/journal
    sidecars. Interactive `y/N` prompt by default; `--yes` for
    non-interactive use; `--dry-run` to preview. Refuses to proceed when
    stdin is not a TTY and `--yes` was not passed.
  - `data export`; dumps `usage_events` and `session_events` to a JSON or
    JSONL file with mode `0o600` (user-only).
- **Scan run metadata**: JSON and SARIF include optional `run` (`duration_ms`,
  `files_scanned`, `bytes_scanned`, `patterns_active`, `diagnostics_count`,
  optional `baseline_suppressed`); SARIF mirrors this under
  `runs[0].properties.vault_guard_run`. MCP scan tools emit the same fields.
- **`SecretScanner#getActivePatternCount()`**: reports how many built-in +
  extra patterns are active after `severity_overrides` / rejections.
- **Baseline file**: optional `.vault-guard.baseline.json` (version `1`,
  `fingerprints[]`) discovered with the same directory walk as config; JSON
  output includes a per-match **`fingerprint`** (SHA-256 of path + rule +
  span; no raw secret) for populating the baseline.
- **`vault-guard config validate`**: structural validation plus
  `SecretScanner` construction (fails if any `extra_patterns` are rejected).
- **`schemas/vault-guard-config.json`**: JSON Schema for `.vault-guard.json`.
- **`docs/PRODUCT_SCOPE.md`**: in-scope vs out-of-scope; README links and
  “compose with Gitleaks / TruffleHog” guidance.
- **`vault-guard proxy --max-rpm`**: optional rolling 60s cap; returns HTTP 429
  when exceeded.
- **CLI integration tests (`json-output`)**: contract coverage for `--format json`:
  invoking the built `packages/cli/dist/cli-entry.js`, stdout must be a single
  parseable JSON object for `fixtures/release-smoke/` (findings) and for a clean
  temporary directory (no findings).

### Documentation

- **README**: scripting / CI: stable JSON via `node packages/cli/dist/cli-entry.js`,
  `pnpm exec` variant, avoiding mixed global vs workspace CLI versions, and
  guidance when many matches remain after manual audits (baseline / ignore).

### Security

- **`action.yml` input validation.** All four GitHub Action inputs
  (`version`, `path`, `format`, `sarif-output`) are now passed through
  `env:` (which the shell expands at runtime) instead of `${{ ... }}`
  template substitution (which happens before the shell parses, defeating
  any amount of quoting). A dedicated validation step regex-checks each
  value before the `npx` invocation, rejects path-traversal (`..`) and
  absolute paths, and `--` separates `npx`'s flags from package args.
  Tracked threat: shell injection / npm dist-tag injection via attacker-
  controlled workflow inputs.
- **`DiagnosticBus`**: every previously silent `catch {}` in the scanner, file
  walker, git helpers, and config loader now emits a typed diagnostic
  (`config.parse_error`, `file.too_large`, `fs.permission_denied`,
  `git.staged_files_failed`, `pattern.redos_unsafe`, …). Diagnostics surface in
  JSON output (`diagnostics[]`) and SARIF (tool/driver `notifications`), so a
  swallowed permission error or a corrupt `.vault-guard.json` no longer
  produces a misleading "✅ no secrets found".
- **Heuristic ReDoS gate on user-supplied `extra_patterns`**: length cap,
  quantifier-density cap, and shape checks for `(…[*+]…)[*+]` and
  `(.|.)[*+]`. Rejected patterns surface as `pattern.redos_unsafe` /
  `pattern.too_long` diagnostics rather than being silently dropped.
  `extra_patterns_unsafe: true` opts out of the heuristic; the length cap
  always applies as a memory-use backstop. Tracked threat: catastrophic
  backtracking from a malicious in-repo `.vault-guard.json`.
- **Pre-commit fails closed on git failure.** `getGitStagedFilePaths` now
  throws `GitError` instead of returning `[]` when `git diff --cached` fails.
  The pre-commit path catches it, exits **2**, and prints the failing command
  so a broken git environment can't masquerade as a clean commit.
- **Telemetry native bindings load lazily and degrade gracefully.**
  `better-sqlite3` is loaded with `createRequire` on first use; missing or
  ABI-mismatched bindings throw `TelemetryUnavailableError`. `statusline` and
  `suggest-model` catch this and exit cleanly; `proxy` lets it propagate
  (it is the primary writer and should fail loudly).
- **WAL checkpoint on proxy shutdown.** SIGINT/SIGTERM now triggers
  `wal_checkpoint(TRUNCATE)` before closing the SQLite handle, so usage rows
  written just before shutdown survive without WAL recovery surprises.

- **Tighter secret redaction in all output formats.** Matched values are now redacted
  to a 4-character prefix + length tag (e.g. `sk-a…(37c)`) instead of a 12-character
  prefix. The longer prefix could leak meaningful entropy for some vendor formats.
- **SARIF output no longer embeds the redacted value in the rule message.** The
  `region` (line, startColumn, endColumn) plus `ruleId` are sufficient for reviewers,
  and removing the value shrinks the leak surface when SARIF is uploaded to GitHub
  Code Scanning, attached to PRs, or shared in support tickets.
- **JSON and SARIF outputs now emit cwd-relative file paths** (paths outside the
  scan root remain absolute). Avoids leaking the developer's home directory and OS
  username when output is shared.
- Text output reformatted as `path:line:col` so editors auto-link to the exact
  location (iTerm2, Windows Terminal, VS Code, JetBrains all recognise this form).

### Added

- **`docs/RULES.md`**: generated from `BUILTIN_PATTERNS` via
  `scripts/gen-rules-doc.cjs`. CI fails if the file drifts from the source.
- **`docs/PRIVACY.md`** and **`docs/THREAT_MODEL.md`**: what
  `~/.vault-guard/usage.sqlite` actually stores, and the per-component
  threat model for CLI / proxy / MCP boundaries.
- `.github/dependabot.yml`; weekly npm + GitHub Actions updates, grouped
  by `@types/*`, eslint, and jest.
- `.gitattributes`; repo-wide `text=auto eol=lf` to keep Windows
  contributors from accidentally committing CRLF source files.
- Coverage thresholds in every package's `jest.config.js`, with
  `pnpm test:coverage` wired through `--workspace-concurrency=1` (proxy
  integration tests bind real ports).

- `@vaultcompass/vault-guard-mcp`; stdio MCP server (`scan_workspace`, `scan_file`, `scan_text`, `report_token_usage`, `record_session_event`); plus **`vault-guard statusline`** and VS Code extension package **`vault-guard-vscode`** (inline diagnostics, status bar, allow-list snippet command). See **`docs/MCP.md`**.
- `@vaultcompass/vault-guard-telemetry`; local `~/.vault-guard/usage.sqlite` store, **`vault-guard suggest-model`** heuristic, and **`vault-guard proxy --listen`** (Anthropic `/v1/messages` forwarder MVP with `usage` logging for non-stream JSON).
- `SecretScanner.scanContent()` and shared **`formatJson` / `formatSarif`** in `@vaultcompass/vault-guard-core`.
- **`vault-guard scan --staged`**: scans only git-indexed (staged) files.
- Pre-commit hook respects `core.hooksPath` (local + global), installs `vault-guard scan --staged` with `set -e`, TTY re-attach, and `--no-verify` hint; optional **`--manager`** `native` | `husky` | `lefthook` | `precommit`.
- Git utilities in core: `getGitStagedFilePaths`, `isInsideGitWorkTree`.
- Repo hygiene: `LICENSE`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, Dependabot, CodeQL and OpenSSF Scorecard workflows, issue + PR templates.
- Distribution: root **`action.yml`** composite action, **`docker/`** image recipe, **`packaging/homebrew/README.md`**, **`docs/GITHUB_ACTION.md`**.

### Removed

- **`vault-guard monitor`** subcommand. The implementation was a stub that
  printed placeholder text; it has been removed from the CLI surface,
  command index, and tests rather than left as a misleading entry point.
  `vault-guard statusline --json` covers the live-status use case.

### Changed

- **CI / release:** `pnpm` **9** in workflows (matches lockfile v9); `pnpm/action-setup`, CodeQL, Scorecard, and `action-gh-release` pinned to commit SHAs; release job grants **`id-token: write`** for npm provenance; CI has **`workflow_dispatch`** and default **`permissions: contents: read`**.
- Root **`packageManager`**: `pnpm@9.15.9`; engines require **`pnpm >= 9`**.
- **`vault-guard proxy`:** max request/response buffer sizes; stderr warning when bind host is not loopback; **SECURITY.md** documents proxy threat model.
- Workspace root package renamed to `@vaultcompass/vault-guard-monorepo` (avoids clashing with the published CLI package name).
- CI builds before tests; lint failures fail the job; `pnpm audit` uses `--audit-level high`.
- GitHub Releases use `softprops/action-gh-release` with generated notes.
- CI / release workflows pin **`actions/checkout`**, **`actions/setup-node`**, and **`pnpm/action-setup`** to full commit SHAs. npm publish sets **`NPM_CONFIG_PROVENANCE=true`**.
- CLI `--version` reads from `packages/cli/package.json`.
- npm publish metadata: `files`, `publishConfig.access`, `repository`, `engines` on publishable packages.

### Fixed

- Tests build Stripe/Twilio-shaped strings via **template concatenation** so GitHub push protection does not block commits that contained contiguous `sk_live_*` / `sk_test_*` / `AC…` literals in fixtures.
- Jest resolves `@vaultcompass/vault-guard-core` from source in the CLI package so tests run without a prior `core` build.

## [0.1.0] - 2026-04-11

Initial development baseline (secret scan, pre-commit hook, token helpers).
