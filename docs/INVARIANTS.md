# Invariants

Cross-cutting properties this repository is supposed to hold, with the reason
each one exists and the thing that enforces it. An audit reads this file instead
of re-deriving a list from memory, and every new architectural decision appends
to it.

**This file is a claim, not a fact.** It was started during the 1.7.1
action-only release and covers the composite Action, the two version numbers
around it, and (in the final section) a set of scanner-core properties; it is not
yet a complete list of this repository's invariants, and saying so is more useful than implying coverage it does not
have. Every entry below names what enforces it, so a reader can check the claim
against the code rather than trusting the prose. An entry written in the same
change as the fix it describes deserves the most scrutiny, and these were.

---

## The scanner is itself a control input, and comes from outside the tree

Pull-request mode draws a line between a SUBJECT (the head tree) and a CONTROL
INPUT (`.vault-guard.json`, `.vault-guard.local.json`, the baseline), and reads
the control inputs from the base ref. That list was incomplete, and the missing
entry is the largest one: **the program doing the scanning**. A gate that reads
its config from the base branch and then runs a binary the head chose has moved
the decision, not removed it.

Through `@v1.7.0` the Action ran `npx --yes "@vaultcompass/vault-guard@${VG_VERSION}"`
with the checkout as its working directory. Two routes followed from that, and
both are decisions real npm makes about files the head controls:

- **A committed `.npmrc` repoints the registry.** npx in non-global mode reads
  project config from its cwd, and `--yes` means no prompt. A pull request
  adding one root file chooses which registry the scanner is fetched from.
  Both the global `registry=` key and the scope-specific
  `@vaultcompass:registry=` key do it; the second is quieter, because every
  other install in the workflow keeps working normally.
- **An installed copy wins outright.** `npx pkg@version` run in a tree whose
  `node_modules` already satisfies that spec runs the local copy and never
  contacts a registry. The version pin degrades from a choice of program to a
  satisfaction check on a package the head wrote, and any workflow with an
  install step before the gate hands that over.

**The rule: install the scanner from the registry into a prefix under the runner
temp, start npm from the runner temp, and call the result by absolute path.**
Not "install outside and run wherever": a composite step with no
`working-directory` runs at the workspace root, so npm would still start with
the head's `.npmrc`, manifest and lockfile under its cwd. Global mode is
documented not to read project config, which is a property of a version of npm
rather than of this repository, and is not what the boundary should rest on.

**Enforced by:** `packages/cli/src/__tests__/action/action-run-script.test.ts`
(runs both steps with npm stubbed, recording npm's argv, cwd and prefix),
`packages/cli/src/__tests__/action/action-path-validation.test.ts` (the steps
exist at all, and neither runs npx), and `bench/action-install.cjs` (real npm,
two local registries, both routes mounted). `bench/action-install.cjs` is NOT
run by any workflow: it is a manual harness, and its checked-in baseline
(`bench/baseline.action-install.json`) still records scanner 1.7.0. Treat its
results as evidence from the day somebody last ran it, not as a standing gate.

`scripts/test-action-path-validation.sh` also runs on a macOS runner, where the
jest suites do not, and what it carries is two different things. Its grep guards
read the real `action.yml`, and its per-step checks ask the real file through
`scripts/extract-action-step.cjs`, so neither can drift. Its `validate_path`,
`validate_version` and `validate_trust_base` functions are **hand copies** of
the ones in `action.yml`, kept there because the point is to run those idioms
under bash 3.2, and a copy can drift from its original: read a green run of that
file as "these idioms are portable", not as "action.yml still contains them".
The grep guards beside them are what keep the second claim true.

**What this does NOT cover**, and the comment in `action.yml` says so: a pull
request can edit the workflow file, because a `pull_request` run uses the
workflow as it is in the merge commit. Branch protection on the base branch with
review required for `.github/workflows/**` is the control for that, and nothing
the action does substitutes for it. The absolute binary path is likewise not
total: the shim starts with `#!/usr/bin/env node`, so the interpreter is still a
PATH lookup a cooperating workflow can influence.

## The scanner is installed without scripts, and verified before it is trusted

Two properties of the same step, and both follow from the scanner being a
CONTROL INPUT rather than an ordinary dependency.

`--ignore-scripts`, because this step runs on a runner holding the job's token.
Without it every package in the resolved tree gets arbitrary code execution
there on every run, which is a strange amount of trust to extend from the tool
whose job is deciding whether this repository can be trusted. It costs nothing
here: the only native dependency is `better-sqlite3`, it is an OPTIONAL
dependency of the telemetry package, and the store degrades when its bindings
are missing.

`npm audit signatures` after the install. **Read the next paragraphs before
relying on it**, because the obvious summary of this command is wrong and the
first version of this entry asserted three things it does not do.

WHAT IT DOES. It asks the registry for each name and version in the tree and
checks the registry signature served back. Every name and version, the scanner
included, has to be one npmjs currently serves with a valid signature. That
catches an unpublished, replaced or unsigned package at the moment of install,
and it fails closed under `set -eu`.

WHAT IT DOES NOT DO, each measured rather than reasoned. It does not read the
installed files: `pacote` refetches the manifest instead of hashing anything on
disk, so a tampered install is invisible -- appending a payload to the installed
binary and re-running the command exits 0. It does not defeat a compromised
registry, which signs what it serves. And a MISSING attestation is not a
failure, only a missing or invalid signature is, so it does not require
provenance despite these packages publishing it.

THE ROOT MANIFEST IS LOAD-BEARING. `npm audit signatures` audits the tree's
EDGES OUT, and a global install leaves `<prefix>/lib` with a `node_modules` and
no manifest, so the root declares nothing and the installed package sits on the
far end of no edge. Without a manifest the audit covers the dependencies and
SKIPS THE SCANNER, the one package the check exists for. Measured: 13 packages
installed, 12 audited without it, 13 audited and 5 attestations with it. The
first version of this step shipped without the manifest and recorded that 12 as
evidence the check worked -- the numbers disproved the claim in the same sentence
that made it, which is the failure this file exists to catch.

KNOWN CONSEQUENCE OF FAILING CLOSED: a consumer whose runner points npm at a
mirror or proxy that does not serve `/-/npm/v1/keys` installs fine and then
fails here with `EMISSINGSIGNATUREKEY`, and a sigstore or TUF outage does the
same to everyone at once. Written down in `docs/GITHUB_ACTION.md` rather than
left to be discovered from a red required check.

**Enforced by:** `action-run-script.test.ts` (the argv carries the flag, the
manifest is written declaring the version being installed, the audit is
recorded, and the audit comes after the install), the text guards in
`action-path-validation.test.ts`, and `scripts/test-action-path-validation.sh`,
which refuses any executable line that spells an install the way this file
spells installs (`install`, `i`, `add`, `ci`) without the flag, judged per line
with comments excluded. These are drift checks, not a parser: they catch the
spellings used in the file and the obvious variants, and a new spelling of an
install would need the pattern extended. The jest
suites run against a STUBBED npm, so they prove the action ASKS and say nothing
about what a real npm does when asked -- and that gap is precisely what hid the
missing manifest, since the stub laid down an empty `lib` where the real command
would have reported 12 of 13. Verified by hand against the registry at 1.7.0:
two global installs of `@vaultcompass/vault-guard@1.7.0`, one with
`--ignore-scripts` and one without, scanning the same clean tree, produce
byte-identical output apart from the `scannedAt` timestamp, both exiting 0. An
earlier version of this paragraph cited a byte count without naming the tree or
the flags, which nobody could reproduce.

## The scan path is absolute AND resolved, and that is one decision with two halves

The run step starts in the runner temp, so the scan root is built from
`GITHUB_WORKSPACE` rather than passed as a relative `.`.

It is then resolved with `pwd -P` before being handed over, because vault-guard
anchors a directory scan at its own process cwd: node reports that cwd with
symlinks resolved, while bash's `cd` keeps the logical path. Hand the scanner a
logical `/var/...` target while its cwd reads as that path under `/private`, and
every file in the head tree falls outside the target by `path.relative`, so the run scans
**zero files and reports a clean result over nothing**. That is a green check
that scanned nothing, which is the worst failure shape a gate has.

It would be silent on a Linux runner, whose workspace path is canonical already.
It was found by `bench/action-install.cjs` on a macOS temp directory, where
`/var` is a symlink, before the release shipped.

The step then chdirs into that scan root, which is deliberate and separate from
where npm ran: vault-guard loads its config, resolves the trust base and
computes every reported path from its cwd, so a scanner left in the runner temp
would fail to resolve `origin/<base>` and exit 2 on every pull-request run,
blaming a `fetch-depth` the caller already set.

**Enforced by:** the `SCAN_ROOT` guards in
`packages/cli/src/__tests__/action/action-path-validation.test.ts` and
`scripts/test-action-path-validation.sh`, and by the `filesScanned` field
recorded per case in `bench/baseline.action-install.json` -- a run that scans
nothing shows up there as a number, not as a passing test.

## The output path is checked as a path, not as a string

`sarif-output` names a file the action WRITES, into a tree the head controls, so
the string rules are not the whole check. It may not resolve under `.github/`,
which holds the workflow file and the CODEOWNERS entry that decide how this gate
runs, and it may not resolve through a symlink at the file or at any directory
on the way to it -- checked before `mkdir -p`, so a refused run has not already
created directories through the link.

Every guard here compares strings, so every SECOND NAME for the same file has to
be normalised away first, to a fixed point: a `./` prefix, an interior `/./`, a
doubled slash, a different case (macOS filesystems are case-insensitive), and a
**trailing slash**. That last one is not only cosmetic: `test -L` FOLLOWS a
symlink when the path it is given ends in a slash, so `out.sarif/` and
`out.sarif` name the same file and only the first walked past the symlink guard,
after which `dirname` returned the workspace and the loop ended having checked
nothing. A value that normalises to nothing or to a single dot names a
directory, and is refused with the input's name rather than left to fail as a
shell redirect error deep in the run step.

**Enforced by:** the `.github/` and directory cases in
`action-path-validation.test.ts` only, and the behavioural symlink case (a real
link planted, asserting nothing was written through it) in
`action-run-script.test.ts` only, including the trailing-slash spellings.

## Only 0, 1 and 2 are verdicts, in the step's exit AND in its output

126 and 127 are what the SHELL produces when a binary is missing or not
executable, which is exactly what a failed install looks like from the run step.
They are re-raised as 2, could-not-run, because reporting them as 1 would invent
findings nobody found.

The `exit-code` OUTPUT carries the mapped code too, not the raw status. A caller
reads that output precisely to tell a verdict from a failure to reach one, and
publishing a 127 the documented contract says cannot happen is the same bug one
layer out. `results-file` is published only when the run wrote something, so a
chained `upload-sarif` can be guarded on one expression instead of failing on an
empty file with a parse error that buries the real message.

**Enforced by:** the exit-code cases in `action-run-script.test.ts`, including
one that never installs the binary at all and asserts the output reads 2.

## A verdict requires a report, and the exit code alone is not one

The status says what the scanner decided. Whether it wrote anything says whether
it got far enough to decide. When the report is empty the status must not be
read as a verdict at all, and both arms of reading it anyway are wrong, in
opposite directions.

Exit 1 with no report is not findings. Commander exits 1 on an unknown option
and writes the message to STDERR, so the teed report stays empty, and 1 is also
the findings code. That is a live failure rather than a theoretical one: a
consumer pinning a `version` older than the flags this tag passes had a
repository told it was carrying secrets by a scanner that never parsed its own
argv. Findings would have produced findings.

Exit 0 with no report is not a clean scan. Same inference on the arm that fails
OPEN: a clean scan prints its report, so nothing written means the scan did not
happen, and calling that clean passes a pull request nothing looked at.

Both are re-raised as 2 with a message that says no report was written and names
the version skew as the usual cause. This is deliberately keyed on the REPORT
and not on a list of known-bad exit codes: the failure that produced this rule
landed on 1, the most ordinary code there is, which is why the wildcard arm that
had exactly the right words for it never fired.

**Enforced by:** `action-run-script.test.ts`, which drives a stub that writes to
stderr only and exits 0 and 1 in turn, alongside a case asserting a report WITH
findings in it is still reported as findings.

Verified against the real binary at scanner 1.7.0: a clean scan writes 627 bytes
and exits 0, the `fixtures/release-smoke` leak writes 1830 bytes and exits 1,
and an UNKNOWN OPTION writes zero bytes to stdout, its message to stderr, and
exits 1. That last one is a stand-in for the reported failure rather than a
reproduction of it: it runs a made-up flag against a current scanner, not
`--trust-base` against an old one, which is a different way into the same
Commander code path at `lib/command.js:1829` (commander 12.1.0), where `error()` computes
`config.exitCode || 1`. Nobody has run an old scanner here, and this entry
should not be read as saying otherwise.

## The `version` input takes an exact version only

It defaults to the SCANNER version the Action tag shipped with, which is a
different number from the tag whenever an action-only release happens.

A dist-tag hands the choice of program to the registry on the morning of the
run. A charset check is not enough on its own: npm's specifier parser reads a
value beginning with `.` or ending in `.tgz` as a local path, so `.`, `..` and
`payload.tgz` resolve against a directory instead of the registry, and a value
that is not valid semver at all -- `01.7.0`, `1.7.00` -- falls back to being
treated as a dist-tag. The refusal message names the migration (`REMOVE the
input`), because `latest` used to be the default and a refusal with no
alternative in it is a wall.

**Enforced by:** the version cases in `action-path-validation.test.ts` (not in
`action-run-script.test.ts`, whose version cases are about the argv), and the SHAPE half
of the contract in `scripts/test-action-path-validation.sh`. That script checks
a hand-copied regex rather than the step itself, so it can run on the macOS
runner's bash 3.2. The copy has already cost once: it kept asserting `0.0.0` was
accepted, and stayed green, after the action started refusing it.

## The `version` input is checked for CAPABILITY, not only for shape

Passing the semver pattern proves the input names a version. It says nothing
about whether that version understands the arguments this tag is about to hand
it, and the input exists precisely so a consumer can pin a scanner OTHER than
the one the tag shipped with. Version skew is therefore a supported
configuration that can produce an unsupported argument vector.

The step declares the oldest scanner this tag can drive and refuses anything
below it, naming both numbers and the flag that set the floor. The floor is a
property of THE FLAGS THIS TAG PASSES rather than of the tag number: raise it in
the same commit that starts passing a newer flag. Today it is 1.7.0, set by
`--trust-base`.

The comparison is component by component and never textual, because `1.10.0`
sorts below `1.7.0` as a string and above it as a version, so a lexicographic
check would refuse the newer scanner the floor exists to keep.

**Enforced by:** the floor cases in `action-path-validation.test.ts`, which
include `1.10.0` on the accepted side and `1.6.9` on the refused side, plus a
case asserting the action never defaults to a version it would itself refuse.

## On a pull request, `version` may not pin BACKWARD

The floor above is flag compatibility, and it is not the control for version
choice: it admits everything at or above 1.7.0. On a same-repo `pull_request`
event GitHub runs the workflow file from the HEAD, so `version:` is written by
the pull request being judged. Once a second version exists, that is a bypass
with an innocent shape -- deleting a security step reads as deleting a security
step, while `version: 1.7.0` reads as version management.

So on a pull-request event the step refuses a version BELOW the scanner this
action tag ships, and accepts anything at or above it. Pinning FORWARD stays
allowed, which is the direction the input exists for. That rests on an
ASSUMPTION the rule does not enforce: that a newer scanner is at least as
strict. Nothing bounds a forward pin, so a version ahead of the tag scanner is
accepted whatever its rules turn out to be.

Four properties, each load-bearing:

- `VG_TAG_SCANNER_*` is a SEPARATE constant from `VG_MIN_*`. They hold different
  numbers (`VG_MIN` is 1.7.0 and `VG_TAG_SCANNER` is 1.15.5 in `action.yml`; they
  were equal when this entry was written, and the claim that they stay equal is
  false) and mean different things: the floor is the oldest scanner that
  understands this tag's flags, this is the tested scanner the tag ships. One
  constant serving both is how raising one silently raises the other.
- The comparison is against that hardcoded constant, never against anything
  derived from an input. `inputs.version` looks identical whether a consumer
  pinned the current version or the default supplied it, so the step cannot tell
  a pin from a default; the constant is the only source of truth. It is
  trustworthy because `action.yml` comes from the ref the consumer's workflow
  names, not from the pull request's tree.
- The event test is `GITHUB_BASE_REF` being non-empty, the same one the run step
  uses to decide whether to pass `--trust-base` under `auto`, rather than a
  second detector to keep in step. It rests on a PLATFORM GUARANTEE worth
  recording, because a same-repo pull request's author writes the workflow file
  and the obvious bypass is therefore `env: GITHUB_BASE_REF: ""` at job level:
  GitHub documents that the default `GITHUB_*` and `RUNNER_*` variables cannot
  be overwritten and that such an assignment is ignored
  (https://docs.github.com/en/actions/reference/workflows-and-actions/variables).
  The Validate inputs step DECLARES `GITHUB_BASE_REF: ${{ github.base_ref }}`
  in its own `env:` mapping (`action.yml`, the Validate step) and uses it to
  decide whether the run is a pull request. A step-level entry wins over a
  job-level one, and `github.base_ref` is read out of the event payload rather
  than out of anything a workflow author writes. The platform no-overwrite
  guarantee above is a second, separate line of defence, and neither is depended
  on as the sole control.
- Written accept-only-if, not refuse-if, for the same reason as the npm floor:
  `[` returns 2 on a malformed comparison and an `if` reads 2 as false, so a
  refuse-if shape turns an arithmetic error into permission.

**What this does NOT cover, stated because the obvious summary is wider than the
rule.** It closes pinning backward on a SAME-REPO pull request, and nothing
else.

- Not forks, and on forks the rule costs something rather than merely doing
  nothing. A fork's `pull_request` run uses the BASE repository's workflow file,
  so a fork author never writes the `version:` that judges them and there is no
  hole there to close. But `GITHUB_BASE_REF` IS set on a fork pull request, so
  the check fires anyway and judges the base repository's own trusted workflow
  file. Once a newer scanner ships, a maintainer's deliberate backward pin in
  that base workflow fails EVERY fork pull-request run: a pure false refusal, on
  a pin nobody untrusted wrote. The remedy is the same as for any consumer,
  which is to remove the `version:` input.
- Not a pull request that deletes the step, moves the `uses:` pin to an older
  action tag, or edits the job away. Those are workflow-file edits, and the
  control is branch protection with required review on `.github/workflows/**`.
  Nothing in `action.yml` can substitute for it.
- Not push events. The rule fires exactly where `GITHUB_BASE_REF` is set, which
  is `pull_request` and `pull_request_target`; push runs are out of scope and
  the flag floor remains their only version gate. Read that as scope, not as
  safety: a push to an UNPROTECTED feature branch runs that branch's own
  workflow file, written by the same author, with `GITHUB_BASE_REF` empty, so it
  is as author-controlled as a pull request and the rule does not cover it.
- It costs consumers something now. The tag scanner is 1.15.5 and older
  versions are published, so a `version:` input of 1.7.x, 1.8.x, 1.9.x, 1.10.0, 1.11.0, 1.12.0, 1.12.1, 1.13.0, 1.13.1, 1.13.2, 1.13.3, 1.13.4, 1.13.5, 1.13.6, 1.14.0, 1.15.0, 1.15.1, 1.15.2, 1.15.3 or 1.15.4 is refused on
  every pull request (and, per the fork bullet above, on forks too). The entry
  once said it cost nothing; that stopped being true when 1.8.0 shipped.

**Enforced by:** the `pinning the scanner backward on a pull request` cases in
`action-path-validation.test.ts`. The behavioural cases drive the real step text
with the tag-scanner constant advanced one minor version and assert the
replacement matched, so deleting the constant turns them red; that advanced
copy is a synthetic future, not the file as shipped. The unmodified file is
covered by the case `refuses a 1.8.x, 1.9.x, 1.10.0, 1.11.0, 1.12.x, 1.13.0,
1.13.1, 1.13.2, 1.13.3, 1.13.4, 1.13.5, 1.13.6, 1.14.0, 1.15.0, 1.15.1, 1.15.2,
1.15.3 or 1.15.4 pin on a pull request against the file as shipped`, which pins
today's real gap between the two floors, the same-minor-lower-patch arm included
(1.15.4 against 1.15.5).
The case `refuses a pull request pinned to a lower patch at the same
major.minor`, written when the shipped patch was 0 and that arm had no
published version to refuse, drives it on a copy with the patch constant raised
by 2, asserting the replacement matched. Plus a drift case tying
`VG_TAG_SCANNER_*`, the `version` input's default and
`packages/cli/package.json` to one number, a case proving the flag floor answers
first for a version below BOTH, and the bash 3.2 mirror in
`scripts/test-action-path-validation.sh`, which also asserts every constant it
hand-copied still equals the one in `action.yml`.

## The Action tag and the scanner version are two numbers, and both get bumped

1.7.1 is the first release where they came apart: the tag moved, the four npm
packages stayed at 1.7.0. They are allowed to differ, and an action-only release
is the normal reason -- publishing an identical scanner purely to keep two
strings matching burns a version through a one-way trusted-publisher path. What
is not allowed is a document telling a reader to pin one number while an example
next to it pins the other.

**The rule: when either number moves, grep for BOTH.** The places that carry one
or the other, as of 1.7.1:

- `action.yml`, the `version` input's `default:` -- the SCANNER version
- `action.yml`, `VG_TAG_SCANNER_MAJOR/MINOR/PATCH` -- the SCANNER version again,
  as the constant the pull-request rule above compares against. It moves with
  the published packages, unlike `VG_MIN_*` next to it, which moves only when
  this tag starts passing a newer flag
- `scripts/test-action-path-validation.sh`, `TAG_SCANNER_*` and `MIN_*` -- the
  bash 3.2 hand copy of both, which that script now checks against `action.yml`
  rather than trusting
- `action.yml`, the `version` input's description, which names an example
- `packages/*/package.json` (four packages) -- the scanner version
- `docs/GITHUB_ACTION.md`, the inputs table's `version` default -- the scanner
- `README.md`, the `uses: vaultcompasshq/vault-guard@vX.Y.Z` example -- the TAG
- `README.md`, the prose about which scanner a tag installs -- both numbers
- `docs/GITHUB_ACTION.md`, every `uses:` example -- the tag
- `packages/cli/src/init/templates.ts`, `ACTION_TAG` -- the tag that
  `vault-guard init` scaffolds into a generated workflow
- `CHANGELOG.md`, the release heading and any migration line naming a tag
- `bench/action-install.cjs`, `PRE_FIX_REF` -- the tag the negative control reads
  its vulnerable `action.yml` out of, which must stay the release BEFORE the fix
- `packages/cli/src/init/templates.ts`, `UPLOAD_SARIF_SHA` and
  `.github/workflows/ci.yml`'s `upload-sarif@` pin -- one decision about which
  third-party commit this project trusts, spelled in two files: the scaffold
  hands it to every consumer's repository, where it runs with that repository's
  `security-events: write`. `init.test.ts` reads the workflow and asserts the
  constant matches, so bumping one and not the other goes red rather than
  shipping a consumer a commit nobody here chose
- `bench/baseline.action-install.json`, `scannerVersion` and the case ids  -- 
  the recorded run embeds both numbers, so a scanner bump or a new `PRE_FIX_REF`
  makes the baseline stale and `--compare` says so rather than a human noticing

The init template's pin used to be `v${readCliVersion()}`, derived from the CLI
package version. An action-only release is exactly where that breaks: it would
have scaffolded `@v1.7.0`, the pre-fix Action, into every repository
initialised after the release. It is a constant now.

**Enforced by:** `init.test.ts`, which asserts three things about that constant:
the generated workflow pins it rather than anything derived from the package
version; it is not BEHIND the package version by semver ordering (equal is legal
 --  a package release moves both numbers together); and it equals `v` plus the
newest `## [X.Y.Z]` heading in `CHANGELOG.md`, which is what catches a second
action-only release that moved the tag and the changelog and forgot the
scaffold. Plus the `defaults to the scanner version this repository publishes`
case in `action-path-validation.test.ts`, which ties the `version` input's
default to `packages/cli/package.json`. The rest of the list is a grep, not a
gate.

## Testing the Action derives every step's environment and cwd from action.yml

A harness with its own table of environment variables, or its own idea of a
step's working directory, asserts a property of the harness. The two lines that
carry the whole install boundary are "which directory is npm started in" and
"which prefix does it install under", and a harness that supplies those cannot
see them go missing.

The jest suites, `bench/action-install.cjs` and the shell script's own per-step
checks (through `scripts/extract-action-step.cjs`) all read the step script, the
step's `env:` mapping and its `working-directory:` out of `action.yml` through
one shared parser, `scripts/lib/action-steps.cjs`. A second copy of that parser
would drift, and the drift would be invisible: every caller would keep passing,
each against its own idea of what the file says.

That extends to values a harness might be tempted to know for itself. The
dogfood harness reads the install PREFIX out of the install step's `env:`
mapping rather than rebuilding `<runner temp>/vault-guard-action`: hardcoded,
the record would go on reporting an install under the runner prefix even after
`action.yml` moved it into the workspace, which is the one claim that record
exists to carry.

`VG_ACTION_FILE` points both suites at a mutated copy, so any of this can be
made to fail on demand. Both files honour it; one of them not honouring it would
produce a green run against a weakened file. Verified in this change by deleting
the install step from a copy of `action.yml` (8 tests red) and by removing
`working-directory` from the run step (2 tests red). Those counts were measured
when the entry was written and have not been re-measured since the suites
changed; treat them as the shape of the check, not as a current number.

## action.yml must parse and behave on bash 3.2

macOS ships bash 3.2, and GitHub's macOS runners do too. Two bug classes here are
invisible from Linux, where the broken spelling works:

- a `=~` pattern with `{1,256}` fails to COMPILE on the BSD regex engine
  (`RE_DUP_MAX` is 255), and a pattern that fails to compile does not match, so
  every path input including the default `.` was rejected;
- `${x,,}` and `${x^^}` are bash 4.0 case expansions and are a SYNTAX ERROR on
  3.2, so a step using one fails to parse entirely. The `.github/` comparison
  needs case folding precisely because macOS filesystems are case-insensitive,
  which is what makes this the likeliest place to reach for one. `tr` instead.

**Enforced by:** `scripts/test-action-path-validation.sh`, which the
`action-path-validation` CI job runs on `macos-latest` as well as
`ubuntu-latest`. It extracts each step's run script through
`scripts/extract-action-step.cjs` and runs `"${BASH}" -n` over it, so on the
macOS runner the whole file is parsed by the bash version the claim is about.

`"${BASH}"`, never a bare `bash`. A bare name is a PATH lookup, and on a machine
with Homebrew bash ahead of `/bin` the check ran under bash 5 while the script
itself ran under 3.2 -- the one guard against bash 4 syntax performed by a bash
that accepts it. A review demonstrated it with a `;&` case fallthrough, which is
legal in 4.0, a syntax error in 3.2, and passed the gate. That is
the enforcement; the textual guards against `${x,,}` and `${x^^}` here and in
`action-path-validation.test.ts` are a faster, narrower net that only ever
catches the idioms already on the list, and they name the bug when they fire.

---

# Scanner core

The entries above cover the composite Action. The entries below cover what the
scanner itself reports. The first four were written in the change that fixed the
audit finding each one describes, and the rest in 1.9.1, so weigh them
accordingly: verify the named code and test against this text before relying on
it. In the tests named below,
`silent-passes.test.ts` is `packages/cli/src/__tests__/silent-passes.test.ts` and
`path-severity.test.ts` is `packages/core/src/utils/__tests__/path-severity.test.ts`.

## Path context is judged relative to the scan root, never on the absolute path

Test, documentation and locale context (`docs`, `doc`, `website`, `tests`,
`examples`, `fixtures`, anything ending in `test`, `*.md`) lowers a finding's
severity. The Action scans an absolute `SCAN_ROOT` and `--staged` hands the
scanner absolute paths, so a checkout that lives under a directory called
`docs` (a GitHub runner checks a repository of that name out at `work/docs/docs`
under its home directory) or `loadtest` (`/tmp/loadtest/repo`) made every file
in it a docs or test file, and a vendor-shaped key or a PEM private key in
`src/config.ts` was downgraded to `low` and exited 0. Scanning `.` did not show
it, which is why it survived.

**The rule:** context is judged on the file's path relative to a root, and the
root is, for one scan target, the git work tree containing the target
(`git rev-parse --show-toplevel` run from the target, or from its directory for
a file target). A target that is not in a git work tree uses the target
directory itself (its parent for a file target). `--staged` uses the repository
root. A file outside its root contributes only its basename. So the directories
above the git work tree, or above the target directory when there is no work
tree, never count. Directories BETWEEN the root and the file do count, which is
the point: `tests/` inside the repo is still a test directory. Consequently a
scan aimed at a subdirectory of a git repository (`scan repo/docs`) is judged
from the repo root, and `docs` counts; a scan of a plain directory is judged
from that directory, so `scan docs` outside git does not count `docs`.

**Enforced by:** `contextPathFor` in `packages/core/src/utils/path-parts.ts`
(symlinks resolved on both sides), called from `applyPathAwareSeverity`
(`path-severity.ts`) and from the doc-context suppression in
`SecretScanner.scanContent`. The CLI root is `resolveContextRoot` in
`packages/cli/src/utils/scan-utils.ts`, used per target by `scanFilesAsync` and
`scanFiles` and by `fix`; `scanCommand` passes the repository root explicitly for
`--staged`; the MCP workspace scan passes the workspace root. `resolveScanRoot`
is unrelated and only picks SARIF `%SRCROOT%`; it returns the cwd for an
in-tree target and must not be used for context. Tests, in
`silent-passes.test.ts`: `directory mode, absolute target: a PEM in
src/config.ts blocks under docs/ and loadtest/`, `ancestor cwd, relative target:
scan loadtest/docs/repo from the ancestor blocks`, `ancestor cwd, git repo
target: scan loadtest/docs/repo from the ancestor blocks`, `cwd is the
filesystem root, absolute target blocks`, `a file target from an ancestor cwd
blocks`, `check with an absolute file from an ancestor cwd blocks`, `directory
mode, cwd elsewhere: an absolute target outside cwd is judged from the target`,
`--staged: a PEM private key in src/config.ts blocks when the repo path contains
docs/ and loadtest/`, `fix passes the scanner the file's own root, not the
absolute path (fix prints no severity, so the call is pinned)`, and the
counter-case `a real test directory INSIDE the scan root still downgrades a PEM
fixture`. The PEM is the discriminating rule: a vendor key would pass these with
the root logic removed, because vendor rules are no longer downgraded in any
context path. Unit level, in `path-severity.test.ts`: `does not downgrade in
src/config.ts when the ROOT path contains docs and loadtest`, `still downgrades
a real tests/ directory inside the root`, `uses only the basename for a file
outside the root`.

**Scope:** the rule applies whenever a root is passed, which the CLI and MCP
always do. Library callers of `applyPathAwareSeverity` or `SecretScanner.scan`
should pass one too.

`scanFileListAsync` used to default its root to the process cwd, which is the
same ancestor bug for any caller that omitted `pathRoot`. From 1.9.1 an omitted
root is each file's own git work tree (memoised per directory), through
`resolveContextRoot`; `scan-file-list-path-root.test.ts` (`judges context from
the repository, not from an ancestor cwd`) pins it. `scanFiles` (sync) has no
production caller.

## A binary skip needs the extension and the bytes to agree

History. `--staged` reads each blob from the index. A blob containing a NUL
byte was skipped with a bare `return`: nothing recorded, nothing raised, so a
`.ts` file holding a key and one NUL byte printed "No secrets found" and
exited 0. Refusing such blobs (exit 2) was tried and rejected, because it broke
ordinary commits of fonts, images and lockfiles whose extension is not on the
binary list. Until 1.10.0 the skip that replaced it was by extension only, so
a text file named `credentials.png` or `dump.bin` was skipped unread in every
mode (design 2026-10-17, section 1.3). Until 1.9.1 it was also silent; from
1.9.1 it was counted (`run.binary_files_skipped`, and `run.type_filtered_files`
for the walk's type filter on a plain directory run).

The rule: a copy of a file (an untracked file, a blob, a disk copy) is
skipped as binary only when its lowercased extension is in the family table
in packages/core/src/utils/binary-type.ts, its first 4096 bytes carry one of
that extension's signatures, and those bytes do not start with a byte order
mark and carry non-text evidence. A control byte below means a C0 byte
outside the text set NUL, BEL, BS, tab, LF, VT, FF, CR, SUB and ESC. For a
binary signature (one
with a byte outside printable ASCII), the evidence is a NUL, a control byte
or invalid UTF-8. For a printable signature (OggS, %PDF-, BM, ftyp and the
other atoms at offset 4, and the rest listed in the design), a NUL or a
control byte; invalid UTF-8 does not count. For a row with no signature
(.bin), a control byte only; neither NUL nor invalid UTF-8 counts. A copy
with a declared working-tree-encoding whose head decodes in that encoding
with fatal, streaming decoding (a UTF-16 label with no BOM decoded as
UTF-16, big-endian then little-endian), or whose label is outside the label
map, is never confirmed. Content never causes a skip on its own: a NUL byte in a .ts
file is scanned, as the V2 fix required, and NUL-separated text or
legacy-codepage text named .bin is scanned.
A copy with a binary extension that fails the check is scanned as text,
under the size limit and the budget, and counted in
run.binary_type_mismatch, except a Git LFS pointer, which is scanned and not
counted. Every mode applies the same classifier: plain, --trust-base,
--staged, a named target, and the MCP workspace scan. The table is a
constant; no config key, flag, environment variable or file in the scanned
tree changes it.

Boundary: a file whose first bytes are a valid binary header followed by
text is skipped. That is a change to the content, the same class as
encoding a secret, which no pattern scanner detects. What the rule
guarantees is that a name alone never removes text from the scan. Known
limits beside it: a POSIX tar with the ustar magic is skipped although its
members are stored uncompressed, which is the behaviour of every earlier
release; and .bin, having no signature, is the weakest row: ISO-2022-KR
text, which uses SO and SI (0E, 0F), named .bin with no declared
working-tree-encoding is skipped, and so is any text file with another
control byte outside the text set. ELF and EBML heads get no evidence
from their signature bytes and are confirmed only by the bytes after them.

Enforced by: binary-type.ts and the per-copy check in scanFileContent and
scanTrackedCopies (content-source.ts); `isBinaryFile` and `BINARY_EXTENSIONS`
are deleted, and `shouldIgnoreFile` (file-utils.ts) no longer lists any binary
extension. Tests: `binary-type.test.ts` (U1 `%s signature %i: the minimal
valid header confirms` and `... its first signature byte flipped does not
confirm`, U2 `the excluded set is never a candidate`, U15 `R4 per signature
kind`, U3 `the window edge in the declared-label decode`);
`binary-content-agreement.test.ts`, one `describe` per fixture of the
2026-10-17 design's section 11.1, by their titles: `A1: config/credentials.mov
holding a key is scanned in every mode`, `A2: credentials.png holding a key is
scanned`, `A3: the extension is compared case-insensitively`, `A4: dump.bin of
UTF-8 text with no NUL is scanned`, `A21: dump.bin of NUL-separated records
(the env -0 shape) is scanned`, `A24: dump.bin in Windows-1252 (the set >
dump.bin shape) is scanned`, `A25: a printable signature with only invalid
UTF-8 after it is scanned`, `A22: a declared working-tree-encoding that
decodes means text`, `A5: a UTF-16LE notes.bin with a BOM is scanned`, `A6:
song.ogg of OggS followed by ASCII text is scanned`, `A7: the documented
boundaries, pinned`, `A8: a 40 MiB real-header .mp4 is skipped at any size`,
`A9: anything scanned as text over 32 MiB is exit 2, and the first stderr line
names it`, `A10: the LFS shape, with a local filter driver`, `A11: copies are
classified per copy`, `A12: no attribute is consulted by the classifier`, `U12:
a tracked image missing from the working tree`, `U17: skipBinary false scans
every file as text, with no classification` and `U18: named tracked symlinks,
each copy judged by the name of the bytes it holds`; `blob-head-read.test.ts` (U5); the U1 call-count test in
`blob-content-source.test.ts` (U6, with images and videos); `hook-environment.test.ts`
(`U14 (design 2026-10-17): --staged head reads in a commit -a hook use the hook's
index`); in `silent-passes.test.ts`, `a staged .ts file with a key and one NUL
byte exits 1 (a finding), not 0`, `a staged .woff2 containing a NUL does not exit
2` (now also asserting the font count), `a staged .png too short for the 8-byte
PNG signature is a mismatch, scanned as text, and still exits 0` and `a staged
.png with the full signature is skipped` (U11); and, for the MCP workspace scan,
`binary-and-budget.test.ts` in packages/mcp (U10, U16).

**Text is decoded in one place, and a BOM is honoured.** Skipping nothing on
content only helps if the content is read as what it is. Read as UTF-8, a UTF-16
file (PowerShell 5 `>` redirection writes UTF-16LE with a BOM) is garbage with a
NUL between every character, so a key in it never matched and the run passed. Every
path that turns bytes into scanned text now goes through `decodeTextBuffer` and
`packages/core/src/utils/text-decode.ts`: `SecretScanner.scan`
(directory and pull-request mode), `scanTextFileAsync` and `scanTextFileSync`,
and `readGitIndexFile` (`--staged`). `FF FE` decodes as UTF-16LE, `FE FF` as UTF-16BE,
`EF BB BF` is stripped, and the BOM is always removed so line and column numbers
describe the decoded text. Tests: `text-decode.test.ts` (`decodes UTF-16LE with a
BOM and drops the BOM`, `decodes UTF-16BE with a BOM and drops the BOM`, `strips a
UTF-8 BOM`, `SecretScanner.scan finds it in %s and reports line 2`, `scanTextFileSync
finds it in %s`, `scanTextFileAsync finds it in %s at line 2`)
and, in `silent-passes.test.ts`, `directory mode finds a key in a UTF-16LE
notes.txt` and its UTF-16BE, `src/a.ts` and `--staged` variants.

**Scope: supported encodings.** The decoder handles UTF-8 and UTF-16 with a BOM.
Tracked files inside a git repository are read from their blobs, so
`working-tree-encoding` cannot turn one into BOM-less UTF-16. The BOM-only
rule still governs untracked files and files outside git. The disk copy of
a tracked file that is scanned in addition to its blob is decoded by its
BOM first, then by its declared `working-tree-encoding` through an explicit
label map; an encoding outside the map is scanned as UTF-8 and reported as
a coverage line.
Text in any other encoding is read as UTF-8. Legacy encodings such as Latin-1 and
Shift-JIS keep ASCII key material intact, so key-shaped strings in them are still
matched. UTF-16 is recognised by its BOM only: guessing it from NUL density would
also fire on real binary blobs, so that is deliberately not done. The vscode
extension scans the text VS Code already decoded and does not use the shared
decoder.

## Vendor-anchored rules are not downgraded in docs or markdown

`DOCS_VENDOR_DOWNGRADE_IDS` used to drop Anthropic, OpenAI, Stripe, AWS, GitHub,
Slack and other vendor rules to `low` in any `.md`, `.mdx` or docs directory. A
live key pasted into `CLAUDE.md` or `AGENTS.md` (the files people paste into)
passed the gate. Operator ruling: a live provider key is a live key wherever it
sits.

**The rule:** docs and test paths downgrade only
`LOW_PRECISION_PATH_DOWNGRADE_IDS` (`password-in-code`, `api-key-generic`,
`secret-generic`, `bearer-token`, the four connection-string rules,
`ssh-private-key`, `jwt-token`). There is no vendor list to downgrade from. One
further ruling: `ssh-private-key` is downgraded on test and fixture paths
(throwaway PEMs live there) but NOT on documentation, markdown or locale paths.
A locale path is one with a `locales`, `locale`, `translations`, `translation`,
`i18n`, `lang` or `langs` directory on it; a two-letter file name alone is not.
On a locale path only `password-in-code`, `api-key-generic`, `secret-generic`
and `bearer-token` are downgraded; the connection-string rules,
`ssh-private-key` and `jwt-token` keep their severity. That ruling is only as good as the body check that
decides a hit is a key rather than prose naming the header
(`isPemHeaderWithoutBody`, `packages/core/src/utils/placeholder.ts`). The rule
reports a hit only when, in the text between the header and the END marker that
closes it (or the next BEGIN, or 8192 characters when neither exists), some line
qualifies. A line qualifies when, after each whitespace-separated token has the
surrounding comment, string-literal and list syntax peeled off by
`cleanPemToken` (same file; that function is the complete list), EVERY token
is base64 characters (with optional `=` padding), at least one token is 40
or more characters with a lowercase letter, an uppercase letter and a digit or
`+` or `/`, and those qualifying tokens are at least 85 percent of the line's
characters. Newlines written as `\n`, `\r\n`, XML character references
(`&#xA;`, `&#10;`, `&#13;`), `<br>` tags or `\u000a` / `\u000d` split lines. The END marker is not required.

This is a rule about path context. The one content step that lowers a
vendor-anchored rule is the encoded-payload demotion (see 'A content
demotion lowers a finding, never removes it, and says why'), which reads
only the bytes around the match and never the path.

This is a heuristic, not a proof. The earlier text here ("a real key body line
essentially always passes") was not true of the previous rule, and the rewrite
replaced it, with the shapes it now handles pinned as tests. The corpus that pins
both halves, the shapes that must be found and the
look-alikes that must not (a header beside prose, an ssh public key line, a
certificate block that follows a mention, a hex dump), is
`pem-body-corpus.test.ts` (core). A change to the heuristic has to keep both
halves green. A documentation line that is itself a lone 40+ character
mixed-case base64-looking token right after a header counts as a body.

**The explicit-parameter check reads shape only, by decision** (issue 313). A
body folded under 40 columns that repeats itself is declined as filler, except
an EC key written with explicit curve parameters, whose public constants repeat
(`isExplicitEcKey`, `packages/core/src/utils/pem-structure.ts`). That exception
asks for the DER shape of such a key and a private scalar that is not filler. It
does not compare the field OID, the curve, the base point or the order with any
real curve, so a body of the right shape with any field OID, an empty curve
SEQUENCE, or a base point and an order of one byte is reported, as the 40-column
rule reports it at 64 columns. Asking for one of the two X9.62 field OIDs would
stop reporting bodies that are reported today, so it is not asked for. What the
exception does not cover keeps its decline: a named-curve key, a `[0]` or an
algorithm parameter that is not an `ECParameters` SEQUENCE, a PKCS8 key whose
inner key is not SEC1, and a scalar shorter than 16 bytes or with fewer than
half its bytes distinct.

Known limit: the 16-byte minimum also covers real keys on the two WTLS curves
of 112 and 113 bits, whose scalars are 14 bytes (wtls1) and 15 (wtls8). With
explicit parameters such a key is reported at 40 columns and wider and not
under 40.

**Enforced by:** `pem-body-ec-shape.test.ts` (core): `issue 313: the 6-gram
waiver is for explicit curve parameters only`, `issue 313: the parameter check
reads shape only, so a body of the right shape is reported`, `issue 313: known
limit, an explicit-parameter key on a 112 or 113 bit curve`, and `issue 313: 1 MB
of bodies that reach the explicit-parameter check is scanned in seconds`.

**Enforced by:** `packages/core/src/utils/path-downgrade-ids.ts` no longer
exports a docs vendor set and defines `LOCALE_PATH_DOWNGRADE_IDS`, the
four rules a locale path may downgrade; `applyPathAwareSeverity`
downgrades a match when any context the path is in allows its rule: the
low-precision set on a test path, that set without `ssh-private-key`
(`DOCS_EXEMPT_IDS`) on a documentation path, and
`LOCALE_PATH_DOWNGRADE_IDS` on a locale path. Tests:
`silent-passes.test.ts` `a vendor key in NOTES.md still blocks`, `a vendor key in
CLAUDE.md still blocks`, `a vendor key in docs/x.md still blocks`, `a full-body
PEM private key in CLAUDE.md still blocks`, `a full-body PEM private key in
docs/runbook.md still blocks`, and the counter-cases `a PEM under tests/fixtures
still downgrades` and `a generic password assignment in docs still downgrades to
low`; `path-severity.test.ts` `keeps an anthropic key at critical in NOTES.md`
(and the CLAUDE.md, docs/x.md and website/page.mdx variants), `keeps a full-body
PEM private key at critical in CLAUDE.md` (and docs/runbook.md), `still
downgrades a PEM under a tests/ fixture directory` and `still downgrades a
generic api-key match in docs` (its "full-body PEM" cases use a synthetic match
with no body, so they pin the severity rule and not the body check); and, in
`pem-body-prose.test.ts` (core),
`prose that merely names the header in docs/setup.md is not critical` (and the
README.md and CLAUDE.md variants), `a copy of the CHANGELOG paragraph about the
PGP header is not critical`, `a real full-body PEM in docs/runbook.md still
blocks` (and CLAUDE.md), `a key embedded in JSON with escaped newlines still
blocks`, `a lowercase-only or letters-only 40+ run is not a body`, `a
whitespace-separated sentence is not a body`; `path-severity.test.ts` (`U14:
two-letter basenames outside a locale directory keep full severity`, `U14:
DSN, PEM and JWT rules are never downgraded on a locale path`, `U14: a PEM
under docs/locales is not downgraded`) and `dogfood-fp.test.ts` (`does not
treat src/en.json as a locale path`).

## Exit 1 means findings only

`scan` returned 1 for an invalid config, a missing git repository, an invalid
`--fail-on`, and an unexpected fatal error. Wrappers read 1 as "secrets found"
and 2 as "could not run"; a bad flag reported as a leak sends someone hunting
for a secret that is not there.

**The rule:** exit 1 is "the scan ran and found something at or above the gate".
Anything that is not a verdict on the tree is exit 2 (`COULD_NOT_RUN_EXIT`).

**Enforced by:** `COULD_NOT_RUN_EXIT` at the former `return 1` sites in
`scanCommand` (`packages/cli/src/commands/scan.ts`; there are nine returns of
the constant now, plus the literal 2 for a git failure and the shared
`INCOMPLETE_SCAN_EXIT`, all of them 2). Commander usage errors and
escaped throws are covered by `exitOverride` and `handleFatalError` in
`packages/cli/src/cli.ts`, which `cli-entry.ts` uses as its catch handler, and
an unknown `--format` value is rejected before scanning. Tests, in
`silent-passes.test.ts`: `an invalid config exits 2`, `--staged outside a git
repository exits 2`, `an invalid --fail-on exits 2`, `a fatal error exits 2`; in
`packages/cli/src/__tests__/integration/exit-codes-usage.test.ts`: `scan .
--bogus exits 2`, `an unknown --format value exits 2 instead of falling back to
text`, `a thrown non-ConfigError exits 2`, and the boundaries `scan --help exits
0`, `--version exits 0` and `-h, --help and the help subcommand exit 0 and print
usage`.

**Known gap:** the `init` command still sets exit 1 for an unknown `--manager`.
It is not a scan verdict, but it does not follow the rule either. `install-hook`
and the proxy's `--max-rpm` validation and errors also exit 1. The
`exit-codes-usage` suite needs a built `dist` and is skipped on Windows.

## Directory and pull-request mode fail closed, with a declared way out

Through 1.9.0 only `--staged` exited 2 over a file it could not read or whose
scan blew the budget. A directory or pull-request run exited 0 and printed
"No secrets found" over it, and `check a.ts missing.ts` exited 0 on the strength
of the one file that existed (only the all-missing case exited 2).

**The rule:** on every path (staged, directory, pull-request), a file that was
selected for scanning and could not be read or examined on disk (in pull-request
mode that includes a tracked file under a directory that cannot be entered, or
missing from the checkout), a file over the size limit, a scan that exceeded the
per-file budget, and (for the `check` command, which takes several paths) a
named path that does not exist each make the run exit 2,
with the output still emitted. In every output format (text, JSON, SARIF) the
message goes to stderr and names the file or target and the reason. For a file
selected from a directory or pull-request scan it also gives the `ignore.paths`
entry that would exclude it, printed as a JSON string that can be pasted into
the config as written (an entry containing a question mark carries a sentence
saying the question mark matches any single character there, so it may also
exclude a similarly named file); on a pull-request run it says the entry must be
on the base ref, because a change in the pull request is only a proposal. For a
file named explicitly on the command line, which the ignore list never filters,
it says to check the path or stop passing it. The same holds when nothing else
was scanned: the run still prints this message and a valid JSON or SARIF
document. The JSON run object carries the same facts in `run.unscannable` (file,
kind, and the exclude when there is one). In SARIF the run's invocation has
`executionSuccessful: false` and one error-level tool execution notification per
file, and the run properties carry the count as `unscannable_files` (the
per-file detail is in the notifications); a complete run never carries a failed
invocation. The MCP `scan_workspace` tool returns the same: JSON with
`unscannable_files` and `unscannable`, SARIF with `unscannable_files` and the
notifications. A file excluded through the config's `ignore` list is a DECLARED skip:
it is never opened, the run exits on the findings alone, and the number is
stated (`run.config_ignored_files` in JSON and SARIF; `Excluded by config
ignore: N` in text when N is not zero).

**The limits.** A file is read and scanned whole up to 32 MiB
(`MAX_SCAN_FILE_BYTES` in core, the one constant shared by directory mode, the
MCP scan and `--staged`, where it is applied to the raw blob size in the index
through the `git cat-file` output limit, which `readGitIndexFile` turns into the
same `FileTooLargeError` a file on disk produces). Above it the file is
unscannable: exit 2 with the same wording and exclude entry in every mode, never
partly scanned. `scanTextFileAsync` and
`scanTextFileSync` throw above it. `DEFAULT_SCAN_BUDGET_MS` is 5000 ms of CPU
time per copy, checked after the scan returns; a copy over it is scanned once
more from the same text and is untrusted only when the second pass is over
too, or the first was over twice the budget (the regex engine cannot be
interrupted), so it refuses to TRUST a slow result rather than bounding time.
There is no total-run budget. A copy confirmed binary and the walk's name
filter are removed before either number applies; a binary extension whose
bytes are text is subject to both.

**Where the exclude is read from.** `ignore.paths` and `ignore.patterns` in
`.vault-guard.json`, merged in `scanCommand` and matched with gitignore syntax
relative to the scanned directory (to the repository root for `--staged`). On a
pull-request run (`--trust-base`) the config comes from the BASE ref, so a pull
request cannot add its own exclude; in plain directory mode and `--staged` it is
the config of the tree being scanned, which is the user's own. An explicit file
target is never filtered by it.

**Enforced by:** `INCOMPLETE_SCAN_EXIT`, `scanIncomplete` and `reportIncomplete`
in `scanCommand`, `recordUnusableTarget` and `recordTooLarge` in
`scan-utils.ts`, the `unreadable` list of `getPullRequestFilesToScan`,
`excludePatternFor` and `formatExcludeEntry`; `directory-pr-fail-closed.test.ts`
(several targets with one missing, an unreadable file in directory and
pull-request mode, a tracked file under a directory that cannot be entered, a
head-tree file missing on disk, a scan that blows the budget through a mocked
clock, the declared exclude as a counted exit-0 skip, stderr in JSON and SARIF,
`run.unscannable`, SARIF `executionSuccessful` false in directory and
pull-request mode and absent on a complete run, a file target after a directory
target not recording the directory's missing file twice);
`oversized-files.test.ts` (a key at the top of an 11 MiB file,
a secret on a line over 1 MiB, a 33 MiB file refused with the hint, the same
file declared, an oversized file as the only candidate in text, JSON and SARIF,
a UTF-16 blob under the limit scanned when staged, and a staged 33 MiB blob
reported as too large with the exclude, in JSON and SARIF); `exclude-hint.test.ts`
(the printed entry, pasted as written, excludes the named file and not an
unrelated sibling for names with spaces, brackets, star, backslash, hash and
bang; a star entry does not exclude a sibling an unescaped star would match;
for a question mark the test states that a decoy differing at that
position is excluded too, and that the note says so); `directory-scan-unreadable.test.ts` (flipped from
exit 0 to exit 2); the MCP `server.test.ts` (`scan_workspace carries files it
did not scan into the embedded json and sarif documents`).

## JSON and SARIF file paths use forward slashes on every OS

A `file` value in JSON output and a SARIF artifact uri are POSIX-style on
Windows too (`src/a.ts`, never `src\a.ts`), because consumers match them against
repository paths and baselines fingerprint them. A POSIX filename that really
contains a backslash is rewritten to a different path by this conversion, which
is a known cost.

**Enforced by:** `toForwardSlashes` in `packages/core/src/scan-output.ts`, called
from the path relativiser; `packages/core/src/scanners/__tests__/scan-output.test.ts`
(the forward-slash cases; the comment beside them that says "platform-native" is
stale). `silent-passes.test.ts` reads findings from JSON for the same reason.

## `results[].file` is repository-relative, and a fingerprint never reads the displayed path

JSON `results[].file`, the SARIF artifact uri and the text output's path are
all relative to the scan root (the scan target when it sits outside the cwd,
the repository root for `--staged`, else the cwd), forward slashes on every OS.
The display root only chooses how a path is SPELLED; `fingerprintForMatch` and
`contentFingerprintForMatch` still receive the original path and the unchanged
cwd and content root, so moving the display root cannot move a fingerprint.
Known and unchanged: for a scan target outside the cwd, the positional
`fingerprint` (and, outside git, the content key) is keyed on the absolute
path, as before; that is a property of those fingerprints, not of this field.
For a target spelled `..`, the positional key uses the `../` spelling relative
to the cwd, not the absolute path.

**Enforced by:** `normalizeFilePath` in `packages/core/src/scan-output.ts` and
`displayRoot` in `packages/cli/src/commands/scan.ts`; `scan-output.test.ts`
(`formatJson relativizes a file outside cwd but inside the scan root, like
SARIF`, `formatJson fingerprints do not change with the scan root`);
`relative-paths.test.ts` (every mode, and `the positional fingerprint is the
published formula over the cwd-relative path`); the MCP `server.test.ts`
(`scan_workspace and scan_file name findings relative to the scan root, never
by absolute path`).

## Tracked files are scanned whatever `.gitignore` says, in every mode

Through 1.9.1 a plain directory scan dropped any file `.gitignore` matched, even
one already committed, while pull-request mode scanned it: a committed `.env`
was clean on push and blocking on a pull request. `.gitignore` governs what git
will add and says nothing about a file already committed.

**The rule:** inside a git work tree a plain directory scan's file set is the
tracked files plus untracked files that `.gitignore` does not exclude. The
tracked half is built by `getPullRequestFilesToScan`, the same function
pull-request mode uses, so vendored names are anchored to the scan root for
tracked files in both modes. Whether the target is inside git is decided by a
`.git` entry at or above it, never by asking git; once one is found, any git
failure is exit 2 quoting git, never a fall back to the walk. A tracked path
that `lstat` cannot examine is counted as missing only when git lists it as
deleted or skip-worktree AND the errno is ENOENT or ENOTDIR; anything else is
exit 2. `--staged` reads the index and pull-request mode the HEAD tree, and
neither consults `.gitignore`. Outside git the walk and the gitignore tester run
as before.

**Enforced by:** `getFilesToScanAsync`, `getGitFilesToScan` and `collectGitPaths`
in `packages/core/src/utils/file-utils.ts`; the `GitError` branch at the end of
`scanCommand`; `packages/cli/src/__tests__/integration/plain-git-file-set.test.ts`
(`T1: a tracked, gitignored .env is scanned and counted`, `T3: plain and
--trust-base scan the same path set over one committed tree`, `T9a/b: a .git is
present and git refuses: exit 2, git quoted`, `T18a: a tracked file under a
directory that cannot be entered exits 2`, and the rest of that file); the two
flipped before-state cases in `trust-base.test.ts` (`without the flag a
head-added .gitignore no longer mutes a tracked file`, `without the flag a
committed src/vendor is scanned`). Each named test was run against its
mutation and went red (design doc, section 8).

**Known gap:** the MCP `scan_workspace` tool gets the same file set, but no
test drives it inside a git repository.

## A path that starts with two dots is inside the root

"Is this relative path outside its root?" is asked as `climbsOut(rel)`: the
result is `..` or begins with the `..` segment and a separator (either
separator for a Windows-style path), plus `isAbsolute` where the site already
checked it. Never `rel.startsWith('..')`, which also matched `..env` and
`..cfg/creds.txt`, so in a plain scan, under `--trust-base` and under
`--staged` such a tracked file was dropped without a word and a key in it was
never reported. Not covered: the MCP server's site uses the same helper, but
no test drives it with such a path.

**Enforced by:** `utils/dot-dot.ts` (`climbsOut`), used at every such site in
core, the CLI and the MCP server; core `dot-dot.test.ts` (`is true only for
the .. segment, never for a name that starts with two dots`); CLI
`dot-dot-paths.test.ts` (`plain scan: ..env and ..cfg/creds.txt are
scanned`, `--trust-base: ..env and ..cfg/creds.txt in the head tree are
scanned`, `--trust-base: a target named ..env is not refused as outside the
repository`, `--staged: staged ..env and ..cfg/creds.txt are scanned`, `a
target named ..cfg is scanned as a directory inside the repository`), each
red with `climbsOut` reverted to the old prefix test.

## A pull-request run never takes its baseline from the head

Under `--trust-base` the baseline, like the config, comes from the base ref,
including its `entries` list. A head that adds an entry for its own new finding
produces the proposal line `baseline changed in this pull request (1 baseline
entry added)` and the finding still blocks.

**Enforced by:** `loadTrustedControls` in `packages/core/src/trust-base.ts`
(`baseline` and `baselineEntries` come from the base side only, and
`summariseBaselineChange` counts entries when present); the `controls` branch of
`baselineLoad` in `scanCommand`; `baseline-writer.test.ts` (`T11: a pull request
cannot baseline its own new finding`, red when the head baseline is read);
`baseline-entries.test.ts` (the `--trust-base` halves of T12 and T14, red when
the base-ref path is left on the positional set; `--trust-base: a head cannot
supply an entry for its own file, in the old form or the new`, for a
header-only entry and its `file_digest`).

## Only `vault-guard baseline --write` writes the baseline

`scan`, `check`, `init`, the pre-commit hook and the Action never write
`.vault-guard.baseline.json`. The writer accepts only findings that would block,
in files the OUTER repository's own index tracks (never a file of a submodule
or of an untracked nested repository, which are scanned but are another
repository's history), refuses critical findings without `--include-critical`,
writes at the root of the repository the target is in and refuses from any
other cwd, keeps entries outside a scoped path untouched, and writes nothing
when the scan was incomplete.

**Enforced by:** `baselineCommand` in `packages/cli/src/commands/baseline.ts`
(the only `writeFileSync` of the baseline in the CLI); `outerTracked` in
`collectGitPaths` (`packages/core/src/utils/file-utils.ts`), which is what
fills `PlainFileSetInfo.trackedFiles`; `baseline-writer.test.ts` (`T10b: scan
never creates the baseline file`, `T16`, `T20`, `T24: an untracked file is never
written into the baseline`, `T24: files tracked only by an untracked nested
repository are never written`, `N1`, `N2: a scoped --write keeps entries
outside the scanned path`); `init.test.ts` (`prints a one-line baseline hint and
never writes a baseline`). T10b is mutation-tested: an independent reviewer
called the writer at the top of `scanCommand` and `T10b: scan never creates the
baseline file` went red. The nested-repository T24 case went red when every
listed tracked path was put back into `trackedFiles`.

## Pull-request mode does not scan submodule contents

A plain scan inside git recurses into a checked-out submodule and applies the
same rule there. Pull-request mode scans the HEAD tree only, where a submodule is
a gitlink with no content, so a key inside a submodule is not scanned under
`--trust-base`. Left as is on purpose (design question 6): scanning a submodule
in pull-request mode raises its own question of which base ref applies.

**Enforced by:** `listHeadTreeFiles` in `packages/core/src/trust-base.ts`
(gitlinks never enter the list); `plain-git-file-set.test.ts` (`T7a: a key
inside a checked-out submodule is found`) for the plain side. No test pins the
pull-request side.

## Tracked content comes from git, never through a checkout transform

Inside a git repository a tracked file's content is read from its blob by
object id: the HEAD tree entry under `--trust-base`, the index (stage 0)
entry in a plain scan and under `--staged`. `.gitattributes` transforms
(`working-tree-encoding`, `eol`, `filter`, `ident`) therefore cannot change
what is judged. The disk copy of a tracked file is scanned as well when
`git status` says it differs from that blob, when the file has a `filter`
attribute, or, in a plain scan, when the index marks it assume-unchanged
or skip-worktree and it is present on disk; it can add findings and never
removes one. A disk copy's BOM always decides its encoding; otherwise a
declared `working-tree-encoding` is used only through an explicit label
map, and an unsupported one is a reported coverage gap on that copy, not
a failure. Untracked files have no blob and are read from disk, so
BOM-less UTF-16 in an untracked file is still not detected. Blob reads use
at most two `git cat-file` processes per repository, and a blob's bytes are
released once the last path that reads it has been scanned, so memory is
bounded by the read window, not by the total tracked size. A git failure while
reading tracked content, or a blob missing from the object store, is exit
2 naming the file or quoting git; there is no fall back to the disk copy
alone.

**Enforced by:** `blob-reader.ts` and the content source in
`scan-utils.ts`; `blob-content-source.test.ts` (`F1: a head-side
working-tree-encoding does not hide a key under --trust-base`, `F2: the same
attribute does not hide a key in a plain scan`, `F6: a staged key whose
working copy was reverted is found by a plain scan`, `F5: an unstaged edit
that adds a key is found and labelled worktree`, `F5: under --trust-base a
disk copy edited after checkout is scanned and labelled worktree`, `F7: a
key behind a filter
driver is found from the working-tree copy`, `F8: a missing blob is exit 2
naming the file`, `F9: a failing cat-file is exit 2 quoting git`, `F18: a
key in a skip-worktree or assume-unchanged file is found from disk`, `F21:
an unsupported working-tree encoding is a coverage line, not exit 2`, `U1:
blob reads use at most two cat-file processes per repository`, `U21: a BOM
decides a disk copy's encoding before its declared label`);
`blob-reader.test.ts` (`holds no more blobs than the read window at once,
and none after the run`).

## Under `--trust-base` a head-tree file is scanned from its blob, whatever its disk entry is

The head tree decides the file set and the file's type; the disk entry does
not. When the head tree records a regular file (100644 or 100755) and the
working-tree entry at that path is a symlink, a directory or anything else
that is not a regular file, the HEAD blob is scanned, the disk entry's
content is never read, and the run adds a `symlink.not_followed` warning
naming the file. This holds for a directory target and for a file named on
the command line (`scan --trust-base` or `check --trust-base` with file
arguments), where the decision is made on `lstat` before any `stat` that
would follow the link. This needs a change to the working tree after
checkout (an earlier CI step, a local edit); head content cannot cause it.
When the run has no head blob for such a file it records the file as
unscannable with the reason "the working-tree entry is a symlink (or a
directory, or something other than a file, a directory or a symlink), not
a regular file", so the run exits 2; it is never dropped uncounted. Until
this rule (audit 2026-10-18, N1) the file set `continue`d past such an
entry and counted it nowhere, and a named target was read through the link
or, linked to a directory, dropped.

The finding is keyed on the file's own path, not the link's target.
`contentRelPath` resolves links in the root and in the file's parent
directory and never in the leaf, so a file reached through a linked
directory keys on its physical path and a file whose own entry is a link
keys on its own name. Both fingerprints of the head blob's finding are the
same with and without the swap, and a link to a baselined file cannot
borrow that file's entry: a copy into another file stays a new key. The
scope of `baseline <path> --write` is resolved by the same rule for a file
and a directory target alike, so naming a link, to a file or to a
directory, scopes the write to the link itself and never drops the
entries of what it points at; enforced by `writeScope` in
`packages/cli/src/commands/baseline.ts` and
`packages/cli/src/__tests__/integration/baseline-scope-link.test.ts` (`keeps
the target's entry, accepts nothing for the link, and the next scan still
passes`, `leaves every entry in place, and the next scan still passes`),
both red when the scope goes back to the fully resolved path.

Plain mode is deliberately unchanged and keeps its known limit: a plain
scan still drops a tracked file whose disk entry was replaced by a symlink,
including one named on the command line, uncounted (CHANGELOG 1.10.0,
Known limits). `getPullRequestFilesToScan`
records the entry in `diskNotRegular` in both modes; only the pull-request
caller in `scan-utils.ts` acts on it.

**Enforced by:** `getPullRequestFilesToScan` in
`packages/core/src/utils/file-utils.ts` (records `diskNotRegular`);
`contentRelPath` in `packages/core/src/match-fingerprint.ts` (leaf never
resolved); in `packages/cli/src/utils/scan-utils.ts`, the named-target
`lstat` branch and the directory-target `diskNotRegular` loop of
`scanFilesAsync` (read the blob, clear `worktreeAlso`, or record the file
unscannable). Tests:
`packages/cli/src/__tests__/integration/trust-base-disk-swap.test.ts`
(`still blocks on the key in the head blob, and never exits 0`, `never
reads through the link: a key in the link target outside the repository is
not reported`, `text output blocks too and never prints the all-clear`,
`A9: the swap moves neither fingerprint of the head blob's finding`, `two
named targets, one swapped for a link to a directory in the repository:
blocks on the head blob`, `check --trust-base with the same two named
targets blocks too`, `a single named target swapped for a link to a file
blocks on the head blob, not the target`, `A13: after swapping new.ts for a
link to accepted.ts the key still blocks, reported on src/new.ts`, `plain
mode keeps its documented known limit: the swapped file is dropped`);
`packages/cli/src/__tests__/integration/trust-base-disk-swap-no-blob.test.ts`
(`records the file as unscannable with the reason, and exits 2`);
`packages/core/src/__tests__/pull-request-file-set.test.ts` (`records a
head-tree file whose disk entry became a symlink, and leaves it out of the
set`); `packages/core/src/__tests__/content-rel-path.test.ts` (`keys a file
whose own entry is a link on its own name, never on the target`, `keys a
file reached through a linked parent directory on its physical path`).

Mutations, each shown red: restoring the silent drop (no `diskNotRegular`
record) fails six of the twelve cases in the two CLI files and the core
file-set case; keeping `worktreeAlso` on the re-added entry, so the disk
copy is read through the link, fails the outside-target case with an extra
`worktree` match; restoring the leaf realpath in `contentRelPath` fails A9
and A13 (A13 exits 0) and the core leaf case; removing the named-target
`lstat` branch fails the two-target, `check` and single-target cases;
dropping the no-blob unreadable record turns that case's exit 2 into 0.

## The root `pnpm test` builds before it tests

Tests that spawn the CLI run `packages/cli/dist/`, not `src/`. Through
1.12.0 the root `test` script was `pnpm -r test` alone, so a local run after
a source-only change tested the previous build and could pass over a
regression: the 2026-10-18 audit's mutations M14 and M17, applied to `src/`,
survived `hook-environment.test.ts` and `incomplete-first-line.test.ts`
(N6). The root script is now `pnpm build && pnpm -r test`, matching CI's
test job, which already builds first. A single package's `jest` run does
not build, and CONTRIBUTING.md says so.

**Enforced by:** the `test` script in the root `package.json`. Shown, not
pinned by a test: with M17 applied to `src/` and `dist/` stale,
`incomplete-first-line.test.ts` alone passes 12 of 12; the root
`pnpm test` fails `A23: progress on a pipe` and nothing else.

## Reading the blob does not move a fingerprint for an untransformed file

For a tracked file whose checkout applies no transform, the positional
fingerprint, the content fingerprint and the header-only `file_digest` are
the same whether computed from the blob or from the disk copy. Where a
transform applies, the baseline writer and reader both take `file_digest`
from the bytes kept from the scan, keyed by path and source, never from a
fresh read.

**Enforced by:** `blob-content-source.test.ts` (`U9: fingerprints from the
blob equal fingerprints from disk for an untransformed tree`, `U10: a
header-only entry written on a CRLF checkout matches on the next scan`);
`bench/real-repos/2026-10-12-1.10.0.json` (fingerprint sets per
repository).

## `.gitattributes` is a pull-request control file

Under `--trust-base` any added, removed, modified or retyped
`.gitattributes`, at any depth, between the base ref and HEAD is reported
as `Proposed, not applied: .gitattributes changed in this pull request`
with up to three paths, in text, JSON `trustBase.proposals` and SARIF
notifications. It never changes the exit code. Content is read from blobs,
so the head's attributes cannot change what was scanned.

**Enforced by:** `trust-base.ts` (the attributes diff-tree);
`trust-base.test.ts` (`F1: a head-side .gitattributes change is reported as
a proposal`, `F3: a nested .gitattributes change is reported`, `U13: a
symlinked .gitattributes at the head is reported as a shape change`, `U13:
an attributes proposal does not change the exit code`).

## Every head-side control change the base-rules run ignores is named

Under `--trust-base` the config proposal line names every top-level config
key whose value differs between the base and the head: `ignore`, `fail_on`
and `extra_patterns` with a count or a direction in both directions,
`severity_overrides` as added, removed, lowered (toward `off`), raised or
changed per rule id, `entropy_threshold` with both values (or as not a
number at the head, with the value the base rules use),
`extra_patterns_unsafe` turned on or off, any of them as `<key> changed` when no specific phrase
fits, and unrecognised keys as a count (their names are head-controlled text
and are never echoed). When the head config is a different file from the
base one it names both paths. Separately, every `.vault-guard.json`,
`.vault-guard.local.json` and `.vault-guard.baseline.json` at any depth that
the head added, removed, modified or retyped, other than the config and
baseline the run compared, is reported as `other control files changed in
this pull request` with up to three paths and a count (audit 2026-10-27 NB2:
a raised `entropy_threshold`, a shadowed local config and a nested config
were all ignored, correctly, and none was named). An echoed path holding a
C0 or C1 control, DEL or a bidi control is printed JSON-quoted, with those
characters as \u escapes. None of this changes the exit code. The phrases
are a reading aid, not a diff: they say which keys moved and roughly how,
not every value, and reordering a key's entries is reported as a change.
Not covered: the baseline line counts fingerprints added and removed, so a
raised entry `count` or a duplicate entry for an existing fingerprint shows
as `baseline changed in this pull request` with no parenthetical.

**Enforced by:** `trust-base.ts` (`summariseConfigChange`,
`keyChangePhrases`, `controlFileChanges`); core `trust-base.test.ts`
(`names a raised entropy_threshold with both values`, `names
extra_patterns_unsafe being turned on`, `says which way a changed severity
override moved`, `says an entropy_threshold that is not a number is not a
number, not a move to the default`, `escapes C1 control and bidi characters
in an echoed path`, `names a changed extra pattern whose
count did not move`, `counts unrecognised top-level keys without echoing
their names`, `names the path when the head config is a different file from
the base one`, `lists a head-added nested config and a nested baseline by
path`, `reproduces the audit case: every lever named, none applied`); CLI
`trust-base.test.ts` (`audit 2026-10-27 NB2: entropy_threshold and local and
nested configs are named, none applied`).

## Control files on disk are never read or written through a link

`.vault-guard.baseline.json`, `.vault-guard.json` and
`.vault-guard.local.json` are opened without following a symlink and must
be regular files; anything else, a dangling link included, is refused
naming the path: exit 2 from `scan` and `baseline` before any file is
scanned, exit 1 from `config validate`. No existence check runs first, so
a refused link stops the search walk instead of letting a parent
directory's file take over. `baseline --write` refuses a non-regular file
at its output path and writes by temporary file and rename, so it never
writes through a link. No `JSON.parse` message reaches a warning, JSON,
SARIF or `config validate` output; a baseline parse failure says `could
not be parsed as JSON` and the path, a config parse failure adds only a
line and column.

**Enforced by:** `readRegularFileNoFollow` in core; `baseline-writer.test.ts`
(`F10: baseline --write refuses a symlinked baseline and leaves the target
untouched`, `F10b: baseline --write replaces a link planted before the
rename instead of writing through it`, `F12: baseline --write refuses a
dangling symlink`); `baseline-symlink.test.ts` (`F11: scan refuses a
symlinked baseline with exit 2 and prints none of the target`, `F13: scan
refuses a symlinked config with exit 2`, `F14: a baseline parse error never
echoes file content`, `F19: a dangling config or baseline link is refused,
not treated as absent`); `config-validate.test.ts` (`F20: config validate
refuses a symlinked config and echoes none of it`); `read-no-follow.test.ts`
(`U15: a symlink fails at open, not at a separate lstat`).

## The hook installer never writes through a link

Every read of a hook file the installer may write (`.husky/pre-commit`, the
native `pre-commit` and `pre-commit.cmd`, `lefthook-local.yml`,
`.pre-commit-config.yaml`), in the installer and in `init`'s plan alike,
goes through the no-follow reader, and every write, create or append, goes
through the temporary-file-and-rename writer, keeping the file mode. A
link, a dangling one included, or a hook directory that is itself a link,
fails that installer step with a message naming the path and changes
nothing; `init` reports it as a `linked_hook` conflict and writes nothing.

**Enforced by:** `readHookFile` and `writeFileAtomically` in
`packages/core/src/scanners/pre-commit-hook.ts`, and `foreignHookConflict`
in `packages/cli/src/commands/init.ts`;
`pre-commit-hook-symlink.test.ts` (one link-to-an-outside-file case and one
dangling-link case per write site, and `a husky directory that is itself a
link is refused`); `init.test.ts` (a dangling and an outside link per
manager, for example `a dangling link at .husky/pre-commit is a linked_hook
conflict and nothing is written through it`).

## File-set git calls run with a clean git environment; `--staged` does not

Every git call that builds the plain or pull-request file set or reads its
content, for the outer repository as well as any submodule or nested
repository, runs with git's local-repository variables removed
(`GIT_INDEX_FILE`, `GIT_DIR`, `GIT_WORK_TREE` and the rest of `git rev-parse
--local-env-vars`, except `GIT_CONFIG_PARAMETERS` and `GIT_CONFIG_COUNT`,
which carry configuration such as `safe.directory`) and
`GIT_OPTIONAL_LOCKS=0`, and with `GIT_NO_REPLACE_OBJECTS=1` so a
`refs/replace` substitute never stands in for a listed object. `--staged`
keeps the inherited environment for
every git call, `cat-file` included, because in a hook the inherited index
is what will be committed and a repository reached through `GIT_DIR` is
only reachable that way.

**Enforced by:** `cleanGitEnv` in core, and the blob reader's `env`
parameter; `hook-environment.test.ts` (`F16: a plain scan from a pre-commit
hook reads a submodule's own index`, `F17: a hook in one repository that
scans another lists the other repository through its own index`, which
pins the outer-listing rule with no submodule involved, `U17: --staged in
a commit -a hook still reads the hook's index`, `U20: --staged in a
GIT_DIR-only repository reads blobs through GIT_DIR`); `git-env.test.ts`
(`U16: the stripped list covers git rev-parse --local-env-vars except the
two config variables`).

## On a run that cannot complete, the reason is the first thing said

The rule: when stderr is not a TTY, in every format (text, JSON, SARIF),
on a run that exits 2 through the INCOMPLETE path, the INCOMPLETE line is
the first line on stderr, and it names the first unscannable file, in
sorted order, right after the label. Every other line (a rejected
extra_pattern, walk and scan errors, a baseline parse warning, the warning
summary) is collected and printed after the INCOMPLETE block. A rejected
extra_pattern is a warning and the run carries on; the exit 2 comes from
the unscannable file, so that file is the reason to state first.
Progress output is not written when stderr is not a TTY, so no carriage
return can join another line to INCOMPLETE. The 1.4.0 upgrade note is
never printed on a run that exits 2: it describes a verdict, and such a
run has none. Wrappers quote the first stderr line as the gate's reason,
so anything printed before it becomes the reason.

Scope: this covers vault-guard's own output. Two kinds of line can still
precede it and are outside the rule: the unsupported-Node warning
cli-entry.ts prints before anything runs (the run is on an unsupported
runtime, and that is the more important thing to say), and warnings Node
itself writes for the process (deprecations, MaxListeners). vault-guard
does not install a process warning listener to defer them, because that
would hide a runtime's own diagnostics from every other reader. One
source is closed instead of scoped: process.threadCpuUsage is used only
when it exists and process.versions.node is in a recorded range where it
is stable, a static rule that never probes the clock; every other line
takes the process-CPU fallback. Tests: the decision driven by a stubbed
version string, and a process warning spy asserting a scan emits no
warning on each supported CI Node line.

Enforced by: scanCommand in packages/cli/src/commands/scan.ts, and the
collector the walk and scan paths write text-format lines to (`warn` in
`ScanOptions`, and the `warn` parameter of `getFilesToScanAsync`). Tests, in
`incomplete-first-line.test.ts`: `A18: the upgrade note is dropped on exit 2,
and every advisory line follows INCOMPLETE`, `A19: the control, with nothing
unscannable`, `A20 (a): an exit 2 reached after the scan with findings in hand
prints no note`, `A23: progress on a pipe`, `A23b: progress on a terminal`,
`A26: walk-time warnings outside git follow the INCOMPLETE block` and `A27:
path-not-found and invalid-path lines follow the INCOMPLETE block`; in
`scan-budget-retime.test.ts`, `A20 (b): the baseline readBytes seam throwing
after the scan prints no note, exit 2`; `report-incomplete.test.ts` (U9); and
`scan-clock.test.ts` in core (`the scan clock decision`, `a scan emits no
process warning`). Each asserts on stderr after the same
control-character and non-ASCII stripping the umbrella applies, so the
red-cross prefix does not matter; the first line then begins with
INCOMPLETE: after optional whitespace.

## The scan budget is CPU time, re-timed once

The rule: the per-file budget is measured in CPU time of the scan of one
decoded copy, not wall time: the scanning thread's CPU time where Node
provides it, otherwise the smaller of process CPU time and wall time, so
the measure is never larger than the wall time 1.10.0 used. A copy over it is scanned a second time from
the same text, with the second pass's inline tally discarded; it is trusted
only if the second pass is within the budget and its matches equal the
first pass's. A first pass over twice the budget is untrusted without a
second pass. An untrusted copy is INCOMPLETE and exit 2. Both passes scan
the whole content, so the re-time changes a decision, never coverage.

The per-thread clock is used on the Node lines recorded in
`THREAD_CPU_STABLE_NODE` (packages/core/src/utils/scan-clock.ts): 22.19.0 and
later on 22, 23.9.0 and later on 23, and every release of 24, 25 and 26, from
the Node API documentation of `process.threadCpuUsage` ("Added in: v23.9.0,
v22.19.0", no stability marking). Node 22.0.0 to 22.18.x, the low end of
`engines`, takes the fallback.

Enforced by: scanFileContent in content-source.ts and its clock seam
(scan-clock.ts); the CLI and MCP read the decision from the outcome and
compare nothing themselves. Tests: `scan-budget-retime.test.ts` in core and in
the CLI (`A13: 6000 then 100 is trusted on its findings, re-timed, no
INCOMPLETE`, `A14: 6000 then 6000 is exit 2, the reason says twice, first_ms
6000`, `A15: 12000 on the first pass is exit 2 with the scanner called once for
that copy`, `A16: a second pass with one extra match is exit 2, results
differed`, `A17a: per-thread, wall 10 s and CPU 50 ms: exit 0 on findings, no
re-time`, `A17b: fallback, process CPU 12 s and wall 10 s twice: exit 2,
elapsed_ms 10000, never 12000`, `U13: an ignore-line directive during a
re-time is counted once`), and the MCP `binary-and-budget.test.ts` (`the
budget re-time applies through the same seam`). "Its matches equal" compares
each match's rule, line, offset, length and value digest, and from 1.12.0 its
severity and demotion reason (CLI `data-file-retime.test.ts`, `A23: a
re-timed copy keeps its demotion`).

## A content demotion lowers a finding, never removes it, and says why

The rule: a match is lowered to low only when every character of it is in
the base64 alphabet (A-Z, a-z, 0-9, +, /, -, _; not =), it sits strictly
inside a run of such characters at least 1024 long (at least one run
character on each side), and the run's first 4096 decoded bytes confirm a
binary format: for a data: URI, the row its declared media type maps to in
MEDIA_TYPE_ROWS, through confirmsBinary; for a run with no data: prefix, one
of the two headers in BARE_RUN_SIGNATURES (PNG's 8 bytes, or JPEG's FF D8 FF
with an E0, E1, DB or EE marker), never another row. The check is on the
full match, and a match already at low is not demoted and carries no
record. The match keeps every fingerprint and carries a demotion record
(from, reason, family, format, media_type, run_length). The gate is applied
to the demoted severity: --fail-on low blocks on it, medium, high and
critical do not. The step runs in SecretScanner.scanContent after the
in-file test step, so every caller gets it and dedupe still ranks declared
severities. Nothing reads a file name, a path, a config key, a flag, an
environment variable or a file in the tree; the thresholds and tables are
constants. A displaced overlapping match that would not itself be demoted
is restored when the dedupe winner is demoted, unless it overlaps a match
dedupe kept that was not demoted: the kept match always wins, so every match
dedupe kept is still reported. mergeCopies keeps the higher-severity copy of
a value. A demotion cannot be laundered through the
baseline: an entries record written at low never suppresses the same match
at a higher severity; baseline --write leaves demoted matches out of the
legacy top-level fingerprints list, which has no severity rule; and its
--include-critical refusal reads demotion.from.

Boundary: a key planted inside a crafted binary payload is reported at low.
That is a deliberate content change, the same class as encoding the key,
which no pattern scanner detects.

Enforced by: packages/core/src/utils/data-shape.ts and the call in
scanContent (applyContentDemotion in secret-scanner.ts); BARE_RUN_SIGNATURES
and confirmsBareRun in binary-type.ts; mergeCopies in content-source.ts; the
two writer lines in packages/cli/src/commands/baseline.ts. Tests, by their
titles: in the CLI `data-file-false-positives.test.ts`, `A1: one
gcp-api-key in one cell of a 1000-row, 8-column CSV is critical, not
demoted, not grouped`, `A3: a demoted group never hides a critical key in
the same column`, `A4: the F17 shape, a one-line 800 KB SVG with an AIza run
in its PNG payload`, `A5: a key in a plaintext data:text/html URI keeps
critical`, `A6: a key pasted raw into a data:application/json;base64 payload
keeps critical`, `A7: data:image/png declared over a payload that decodes to
ASCII text keeps critical`, `A8: a data:image/svg+xml;base64 payload is never
demoted`, `A9: a key flush against the end of a PNG payload keeps critical`,
`A10: a notebook-shaped bare PNG run is demoted under any name`, `A11: a bare
run of seeded random bytes keeps critical`, `A11b: bare runs with two-byte
media signatures keep critical`, `A12: printable signatures confirm only
under a declared type`, `A13: the run length boundary`, `A14: a run mixing +
and _ is not decoded`, `A16: a demotion cannot be laundered through the
baseline`, `A17: --trust-base, head control files cannot steer the
demotion`, `A21: a no-op demotion is not recorded, and the path changes
nothing`, `A22: every CLI mode gives the same severity and record on A4 and
A10`, `A24: an inline directive on a payload line tallies the rule
severity`, `A26: a JPEG under a declared image/png type keeps critical`,
`A28: data: URIs with parameters and in upper case` and `U14: the merge keeps
the copy that holds the value at the higher severity`; `data-file-retime.test.ts`
(`A23: a re-timed copy keeps its demotion`); in the MCP
`data-file-false-positives.test.ts`, `A22 (MCP): every tool gives the same
severity and record`; in core, `binary-type-bare-run.test.ts` (`U4:
confirmsBareRun tests only BARE_RUN_SIGNATURES`), `data-shape.test.ts` (`U1:
runAround on boundaries`, `U2: the head decode window`, `U3:
MEDIA_TYPE_ROWS`), `content-demotion.test.ts` (`demotion in scanContent`,
`U12: dedupe then demote restores a displaced match that would not be
demoted`, `U13: run starts are found by one lazy linear sweep per copy`) and
`merge-copies.test.ts` (`U14: mergeCopies keeps the higher-severity copy`).

## Grouping is presentation: every member is a finding

The rule: five or more reported matches of one rule in one copy, in the same
column of the regular lines of a delimited copy or on lines of 65536
characters or more, that share one effective severity and one demotion
status, are shown as one group. The data-file shape is decided on content
only; a line with exactly two fields and an empty last one is never
regular, and under the tab delimiter only, neither is a line with an empty
first field. Every member stays an entry in JSON
results[].matches[] and a SARIF result, counts toward run.blocking_matches
and summary.secrets, and decides the exit code as before; a group never
mixes severities, so its listed locations stand for every member. Groups
are formed after the baseline, from what it left.
A group id is never a baseline key: the reader looks up each match by its
own key, and baseline --write writes one entry per member.

Enforced by: formGroups in packages/core/src/scan-output.ts, used by every
formatter, by displayScanResults and by the MCP summaries; dataShape and
groupSlot in packages/core/src/utils/data-shape.ts; applyBaseline unchanged.
Tests, by their titles: in the CLI `data-file-false-positives.test.ts`, `A2:
a CSV column of 500 distinct JWTs is one grouped line, 500 matches, 500
blocking` (with its U7, U8 and U9 cases), `A3: a demoted group never hides a
critical key in the same column`, `A15: a baselined column reports a new
value on its own` (with `A15b: a group_id hand-added to entries suppresses
nothing`), `A18: the data-file trigger is content, never the name`, `A19: one
200 KB minified JSON line with 30 JWTs is one long-line group`, `A20: quoted
CSV fields with embedded commas and doubled quotes`, `A27: code that looks
delimited is not a data file`, `A29: an empty first field is ordinary data
under the comma` and `U6: group_id does not move with the display root`; in
core `scan-output-groups.test.ts` (`formGroups`, `JSON and SARIF fields`),
`data-shape.test.ts` (`U5: dataShape thresholds`, `groupSlot`) and
`content-demotion.test.ts` (`U11: the data-file classifier costs a clean copy
nothing`); in the MCP `data-file-false-positives.test.ts` (`U10: MCP
summaries count matches, and state groups and demotions beside them`).

## A postgres or mysql URL match ends at the first URL delimiter

The sample-value check on a connection string reads the regex match, so the
match must be the URL and nothing after it, and nothing before it: the
matched URL cannot begin before the credential's own scheme. In all four
rules (`postgresql-url`, `mysql-url`, `mongodb-url`, `redis-url`) the user
part cannot hold a slash, double quote, single quote or backtick (nor a
colon, at sign or whitespace), and the password part cannot hold a double
quote or backtick (nor an at sign or whitespace), may not begin
with `//`, and no position in it may start `://` (a per-character negative
lookahead, so each character is still consumed once). The user part has no
slash, so the user/password colon cannot be another URL's `://` (the
password would then begin with `//`), and the password cannot hold one. The
only `://` between the start of the match and its at sign is therefore the
one right after the matched scheme, so a credential-less URL earlier on the
line (host only, or with a port, path or quotes) cannot become the start of
the match, and a standard marker in it cannot skip the real URL after it. A
raw slash, colon, bracket or single quote in a password (a single quote is a
sub-delimiter, legal unencoded in URL userinfo), a colon followed by one
slash, or an at sign before the last one, still matches. The false negatives
these classes accept, each a DSN holding a real credential that is not
reported: a raw double quote or backtick in the password, a slash, single
quote, double quote or backtick in the user part, an empty user part
(`redis://:pw@host:6379`, `postgres://:pw@host/db`) or a userinfo with no
colon (`redis://pw@host:6379`), both because the user class is `{1,256}` and
the user/password colon is required, and a password that itself begins with
`//`. Because the password may hold a single quote, a
single-quoted credential-less URL can be joined to an at sign in a later
single-quoted value on the same line and reported (a false positive this rule
accepts, also for redis now that its port is optional:
`{'url':'redis://cache:6379','owner':'ops@host'}`; listed in `docs/RULES.md`); the user part still stops at a single quote, so a single-quoted
value cannot become the password of a URL whose user part runs into it. The
`postgresql-url` and
`mysql-url` path capture stops at the first double quote, single quote,
backtick, comma, semicolon, closing brace, closing bracket, closing paren,
less-than sign, greater-than sign, pipe, backslash or whitespace character,
capped at 1024 characters. Several of these (the single quote, comma,
semicolon and parens) are legal unencoded in a URL path; a path holding one is
cut short there and the credential before the cut is still reported. A standard marker
(`example`, `dummy`, `placeholder` and the rest of `STANDARD_MARKERS`) in the
next JSON key or the next env entry therefore cannot skip a real URL; a
marker inside the URL (user, password, host, database, query, fragment) still does,
which is what `docs/RULES.md` says. A query string is cut at a comma or
semicolon, and the credential before the cut is still reported. The
mongodb and redis rules end at the host or port. All four rules carry the
`i` flag, so the scheme matches in any case (`POSTGRES://`, `MongoDB+SRV://`);
every other part of the four regexes is a negated class or a digit run, which
the flag does not change. The redis port is optional, and the redis host
stops at the same delimiters as the postgres path (and at a colon, slash or
whitespace), so without a port a standard marker in the next value or env
entry still cannot skip the URL. Not matched, documented in `docs/RULES.md`:
an IPv6 host in brackets (the host class and the local-host check in
`isNonSecretConnectionString` would both have to change), a JDBC URL with
the credential in its query string, and a scheme-relative `//user:pw@host`.

**Enforced by:** the two regexes at
`packages/core/src/scanners/secret-scanner.ts:177` and `:178`, and the user
and password classes of those two and of the mongodb and redis regexes at
`:179` and `:180`; the check
that reads the match is in the same file, `isNonSecretConnectionString(fullMatch)`.
Tests, in `packages/core/src/scanners/__tests__/secret-scanner.test.ts`:
`reports a URL followed by a JSON sibling holding a standard marker`,
`reports a mysql URL followed by a JSON sibling holding a standard marker`,
`reports a URL followed by a semicolon-joined env entry holding a standard
marker`, `ends the URL at %j so a standard marker after it cannot skip the
URL`, `still skips a URL with a standard marker inside its %s`, `cuts a query
string at a comma or semicolon but still reports the credential before the
cut`, `ends the URL at an escaped newline (backslash n) between two lines of a
string`, `ends a mysql URL at %j so a standard marker after it cannot skip the
URL`, `reports a %s after a credential-less URL with a standard marker earlier
on the line (%s)` (JSON and env spellings for each of the four rules, env
with a port on the earlier URL for each, and redis without one),
`reports a %s after a host-only credential-less URL earlier on the line (%s),
matched from its own scheme` (env and Markdown-pair spellings for each of the
four rules, and a comma list; each asserts the match starts at the real
URL's own scheme), `ends a %s password at a double quote, so it is not joined
to an at sign in a later value` (each of the four rules),
`still reports a %s whose password holds a raw %s` (slash, colon, bracket and
at sign for each of the four rules), `still reports a %s whose password
holds a colon and slashes that do not spell the scheme separator`,
`reports a %s whose password holds a single quote` (each of the four rules,
env and JSON spellings), `reports a postgres DSN whose password holds both a
slash and a single quote` and `ends a %s user part at a single quote, so a
later single-quoted value is not read as its password` (each of the four
rules). Mutations, 2026-11-08: putting the single quote back into the four
password classes turned the 5 single-quote cases red; removing the quotes
from the postgres user class turned its user-part case red. Scheme case
and the redis port, 2026-11-08: `reports a %s whose scheme is not lower case
(%s)` (each of the four rules), `still skips a DSN with an upper-case scheme
and a standard marker in it`, `reports a redis-url without a port (%s)` (env,
rediss, a database path, JSON), `ends a redis host without a port at %j, so a
standard marker after it cannot skip the URL` (the twelve non-whitespace
delimiters) and `still skips a redis URL without a port on a local or bare
host`. Mutations, 2026-11-08: the `i` flag removed from the postgres regex
turned its 2 upper-case cases red; the redis host class put back to
`[^:\s/]` turned the 12 delimiter cases red. Measured the same day with the
audit's 48-line DSN corpus: 39 matches on 38 lines before, 41 on 40 after
(the upper-case and the redis-without-port lines added, every earlier row at
its earlier column); the three public-repository baselines (detect-secrets,
gitleaks, urllib3) gave the audit's row hashes unchanged. Mutations,
2026-11-07: removing the `(?!\/\/)` after the user/password colon from the
postgres regex turned its 3 host-only cases red (env, Markdown pair, comma
list); removing the double quote from the postgres password class turned 1
red. Mutations, 2026-11-06: the mysql path class reduced to whitespace, double quote, comma
and semicolon turned 9 of the mysql delimiter cases red; with the first eight
leading-URL cases (no port), the four user and password classes put back to
the 1.13.1 ones turned all 8 red, and the redis regex alone put back turned
its 2 red; before the `://` lookahead the four env-with-a-port cases were red
(measured on postgres, mysql, mongodb and redis), and removing the lookahead
from the redis regex alone turned its env-with-a-port case red. Mutation, 2026-11-01: both regexes widened back to `\S{1,1024}`
turned 16 of those tests red: the three audit lines, the twelve delimiter
cases that are not whitespace (double quote, single quote, backtick, comma,
semicolon, closing brace, bracket, paren, less-than, greater-than, pipe,
backslash) and the escaped-newline case. Removing only the less-than,
greater-than and pipe signs turned 3 red, one per character; removing only
the backslash from the postgres regex turned 2 red. The audit corpus run on published 1.13.0 and on this change: lines
1, 3 and 5 of the corpus are newly reported, the controls and the
marker-inside-the-URL lines are unchanged, and three public repositories scan
identically. A second corpus of 14 shapes (XML, HTML, a pipe, angle brackets,
escaped JSON, a markdown link, a YAML flow map) reports XML, HTML, pipe and
angle-bracket lines that the version without those three characters missed.

## The native pre-commit hook has one ownership test, and a foreign hook is merged into, never replaced

A native or husky `pre-commit` file is vault-guard's whole (`owned`) only
when its bytes, with CRLF read as LF and all trailing whitespace dropped, are a
script vault-guard writes: the current native or husky template, or one a
released version wrote (the 1.0.x template included), held as SHA-256 hashes.
It is `merged` when a whole line is the stanza begin marker
`# --- vault-guard ---` and a later whole line is the end marker. A begin
marker with no end marker after it is `damaged`. A file that carries the
vault-guard header line (the current one or the 1.0.x one) but is neither is
`claimed`: lines were added to a script vault-guard wrote, or a foreign hook
copied the line. Only `owned` and `merged` are installed. Ownership and
idempotency are by those bytes and that complete stanza only. The header line
alone, or a mention of `vault-guard` or `scan --staged` anywhere else, in a
comment, a quoted string, a heredoc, a multi-line string, a command
substitution, an `|| true`, dead code or a live line, is not ownership and
does not stop the stanza being added. The classification is one function,
`classifyPreCommitHook`, used by the native and husky installers,
`isInstalled` (native and husky), both uninstallers and
`foreignHookConflict` in `init`, so they never disagree. A further reading,
`wired`, is a hook where, with quoted strings and any trailing comment removed
from a line, the command sits at a command start. It is read per line (a
heredoc body or a line inside a multi-line string is read as code) and it
decides only the install message ("already mentions ... cannot verify that
line blocks, so its own stanza was added as well"), that `init` reports no
conflict (init then calls install, which merges), and that the uninstaller,
with no stanza to remove, changes nothing and reports the hook as kept (not
vault-guard's to remove).

A hook that is not `owned` and not a complete stanza, but holds, in order and
as whole lines (surrounding whitespace and CRLF aside), the signature lines of
a script vault-guard writes or wrote, is a hook vault-guard wrote and somebody
edited after install: lines added at the end, inserted in the middle, removed,
or put before the shebang. The signature lines are the header line and that
script's scan command line (`vault-guard scan --staged || status=$?` for the
1.4.6 and later scripts, `if vault-guard scan --staged; then` for native 1.0.0
to 1.4.5, `vault-guard scan --staged || {` for husky 1.4.4 to 1.4.5, and
`vault-guard scan` under the 1.0.x header); the 1.0.0 to 1.4.3 husky script
has no header line, so its pair is `vault-guard scan --staged || {` followed
by its success line `echo "✅ vault-guard: no secrets in staged files"`. Such a
hook is usually `claimed`; the edited headerless husky script reads `wired`.
`install-hook` and `init` refuse it with exit 1, name the file, say it was
edited after install, and say to remove the edits or pass `--force`; nothing
is changed. `--force` rewrites it from the current template and says the
edits were discarded. Both uninstallers refuse it (never report it as kept),
so `init --revert` stops on it. A hook that carries the header line but none
of those scan lines (a foreign hook that copied the header line, or one that
runs the scan some other way, such as `npx vault-guard scan --staged`) keeps
getting the stanza, with or without `--force`. An edit that removes the
header line or the scan line itself is not detected; the hook then reads as
`wired` or `foreign` and is treated as one.

For any other non-empty hook that is not installed (wired, claimed, damaged and
foreign alike), `install-hook` inserts a marked stanza (begin and end markers)
right after the shebang line, so a trailing `exit` or `exec` in the hook
cannot skip it, and writes it with the file's own mode. A hand-wired hook
therefore scans twice, which is noise and fast; a hook that claims to run the
scan but does not (a heredoc, an `|| true`, a header line over somebody
else's commands) cannot pass as installed. A second run adds nothing (the
complete stanza is the test). The husky path (`--manager husky`, and native
install under a husky-generated hooks directory) uses the same
classification and the same `mergeStanza` for `.husky/pre-commit`: it adopts
only an owned script or a complete stanza, and a comment that mentions
vault-guard is merged into, not adopted. A hook whose shebang is not a POSIX
shell is refused and left untouched, on both paths. The uninstallers follow
one three-way rule: an `owned` file is deleted; a `merged` file loses exactly
the stanza (the husky uninstaller also removes the old stanza earlier versions
appended, when the file ends with exactly those bytes), and is deleted only
when nothing but whitespace remains, otherwise written back with its mode,
unless what remains still holds the signature lines of a vault-guard script (it would
keep running vault-guard's own scan), which is refused like the next case; a
`claimed` or `damaged` file is refused with a message that names the file and
says what to remove by hand, and nothing is changed. The marked block of a
`merged` file is removed only when it is a stanza vault-guard released: the
text from the begin marker line to the end marker line, with CRLF read as LF
and trailing whitespace dropped from every line, must hash to one of the
released stanza hashes (the stanza 1.13.1 to 1.14.0 merged, held as a SHA-256
literal, plus the current stanza), and the file must hold exactly one begin
marker line and one end marker line (after the husky uninstaller has taken
off the old appended stanza). A block with a line added, removed or changed
between its markers is refused with a message that names the file and says
the stanza was edited after install; a file with more than one begin or end
marker is refused with a message that names the file and says it holds more
than one stanza; in both cases nothing is changed, on the native and the
husky path, and a dry run gives the same answer. When the stanza comes off and
what remains still runs `vault-guard scan` on a line of its own (read as code,
at a command start, with or without a package runner and with any flags: a
vault-guard script whose scan line gained a flag or a second space, or whose
header line was deleted, all of which install merges into), the remainder is
written back, so the hook is exactly what it was before install, and the
uninstaller reports the hook as kept (`kept`, not success, the same as a
`wired` hook), never as uninstalled; `init --revert` then says it left the
hook in place, exits 0 and removes the other init files. The `.cmd`
companion stays, as for a `wired` hook. A native hook git runs directly (not
the tracked `.husky/pre-commit` under a husky-generated hooks directory,
which husky 9 runs through `sh`) is not installed without an execute bit, on
any platform but Windows: `isInstalled` is false for it, so `init` calls
install. Install then sets the execute bit on an `owned` file (a script
vault-guard wrote whole) and says it did; for any other non-empty hook
without the bit (`merged`, `claimed`, `wired`, `damaged` or `foreign`, except
an edited vault-guard script, which keeps its own refusal and `--force`
rewrite) it refuses with exit 1 before writing anything, names the file and
says to `chmod +x` it, because setting the bit would also start running
somebody else's lines. `install-hook` and `init` never report such a hook as
installed. Uninstall has no `--force`:
the install-only `--force` rewrites a hook from the template, and nothing
lets uninstall discard the lines a user put inside the stanza. Known limits,
not covered by these rules (2026-11-08 review): the execute-bit rule is on the
native path only, so with husky 8 (git runs `.husky/pre-commit` directly)
and `--manager husky`, a non-executable hook is still reported installed while
git skips it (the default native manager on the same repository refuses it);
the bit test reads any of the three execute bits, not whether the running
user may execute the file, so a hook at mode 0610 owned by that user counts
as executable; install still reports a merged hook whose stanza was edited
as already installed, while uninstall refuses that same hook as edited; and a
hook that is only a shebang with no final newline comes back from uninstall
with a newline added after the shebang (mergeStanza inserts one). `init --revert` runs the
uninstaller before it removes any other init file, and on a refusal exits 1
with the uninstaller's message and removes nothing, so the manifest is still
there to revert again. A `wired` hook (the user's own line runs vault-guard)
does not stop revert: the hook is left in place, revert says so, and the
other init files and the manifest are removed. `init --revert --dry-run` asks
the same uninstaller with its dry-run flag, which classifies and changes
nothing, so it predicts the refusal (exit 1) or the leave-in-place rather
than saying it would uninstall the hook. This is the "detect existing hooks and merge an
idempotent snippet" row of `docs/THREAT_MODEL.md`. `init` still refuses a
`foreign` hook rather than merging; for a `wired`, `claimed` or `damaged` hook
it reports no conflict and calls install, which merges.

**Enforced by:** `classifyPreCommitHook`
(`packages/core/src/scanners/pre-commit-hook.ts:230`) with the released-script
hashes at `:76`, `normalizeScript` at `:100`, `isReleasedHookScript` at
`:111` and the current templates added at `:585`; the signature lines at
`:124` read by `isEditedWrittenScript` (`:146`), `editedRefusal` (`:155`),
`editedUninstallRefusal` (`:163`) and `remainderRefusal` (`:177`); `codeOnly`
(`:260`), `mergeStanza` (`:317`), the released-stanza hashes at `:333` with
`normalizeStanza` (`:343`), the current stanza added at `:359`,
`isReleasedHookStanza` (`:362`), `stripReleasedStanza` (`:384`),
`editedStanzaRefusal` (`:398`), `stillRunsScan` (`:413`), `keptRemainder`
(`:419`), `lacksExecuteBit` (`:432`), `notExecutableRefusal` (`:437`),
`multipleStanzaRefusal` (`:447`) and `claimedRefusal` (`:455`), called from
`isInstalled` (`:860`; the execute bit at `:866`), `installNative` (the
not-executable refusal at `:959`, the owned or merged check at `:962`, the
execute bit set at `:965`; the edited-hook refusal and `--force` rewrite at
`:981`), `uninstallNative` (the edited-hook refusal at `:1089`, the wired
hook kept at `:1096`, the claimed refusal at `:1104`, the damaged-stanza
message at `:1114`, the `stripReleasedStanza` call at `:1127` with its two
refusals at `:1128` and `:1129`, the remainder refusal at `:1131` and the
kept remainder at `:1140`), `installHusky` (`:1206`; the edited-hook refusal
at `:1211`) and `uninstallHusky` (the old appended stanza at `:1299`, the
`stripReleasedStanza` call at `:1303`, the remainder refusal at `:1315`, the
kept remainder at `:1320`, the edited-hook refusal at `:1329`, the claimed
refusal at `:1334`, the kept mention at `:1355`), from `foreignHookConflict`
(`packages/cli/src/commands/init.ts:175`), `--force` passed by `applyInit`
(`packages/cli/src/commands/init.ts:467`), and the revert order and the kept
hook in `revertInit` (`packages/cli/src/commands/init.ts:614` and `:619`). The
released-script hashes were computed from the template literals at every
`v1.*` tag; the 1.0.x header one is pinned by a test below, and the seven
others by checked-in fixture bytes of hooks rendered by install-hook from the
published packages (1.0.0, 1.3.0, 1.4.0, 1.4.4, 1.4.6, 1.9.0, 1.12.0, native
and husky), in `packages/core/src/scanners/__tests__/fixtures/released-hook-scripts.json`.
Tests, in `packages/core/src/scanners/__tests__/released-hook-scripts.test.ts`:
`has every released native and husky template`, `the %s fixture is the
published bytes`, `the %s script is in the released table and classifies as
owned`, `the %s script stays owned with CRLF line ends, no final newline, or
extra trailing blank lines and spaces` and `the %s script with a line added is
not owned`.
Tests, in `packages/core/src/scanners/__tests__/pre-commit-hook.test.ts`:
`uninstall deletes a hook equal to the current script, also with CRLF line
ends or no final newline`, `uninstall deletes a hook equal to the 1.0.x
script`, `uninstall refuses a vault-guard script with lines added to it,
names the file, and changes nothing`, `isInstalled is false for a vault-guard
script with lines added to it, and install refuses it, names the file, and
changes nothing`, `install refuses a released vault-guard script with lines
added to it, and a hook whose CRLF copy of the script has lines added`,
`install --force rewrites a vault-guard script with lines added to it and
says the edits were discarded`, `install --force still merges into a foreign
hook that only carries the header line`, `uninstall refuses a merged hook
whose remainder is still a vault-guard script with edits, and changes
nothing`, `uninstall deletes a vault-guard script with extra trailing blank
lines`, `uninstall leaves a hook that only runs vault-guard on a line of its
own in place, and says it was kept`, `uninstall with dryRun changes nothing
and gives the same answer as the real run`, `husky install merges into a hook
with %s rather than adopting it, the staged secret is blocked, and uninstall
gives the bytes back` (the header line alone; the header line and exit 0),
`husky install refuses a vault-guard script with lines added to it, names the
file, and --force rewrites it`, `husky install refuses the 1.0.0 husky script,
which has no header line, with lines added to it`, `husky uninstall refuses a
merged hook whose remainder is still a vault-guard script with edits`, `husky
uninstall marks a hook that only mentions the command as kept`, `merges into a
foreign hook that only carries the header line, the merged hook blocks a
staged secret, and uninstall gives it back byte for byte`, `install merges
rather than adopts a hook whose stanza lost its end marker`, `husky install
merges into a hook that only mentions vault-guard in a comment, rather than
adopting it`, `husky uninstall after a merge gives the hook back byte for
byte`, `husky uninstall refuses a vault-guard script with lines added to it,
names the file, and changes nothing`, `husky uninstall still removes the
stanza earlier versions appended at the end of a hook`, `puts the stanza
before a trailing exit 0 in .husky/pre-commit, so a staged secret is
blocked`, `merges into a .husky/pre-commit that only mentions vault-guard in a
comment, so a staged secret is blocked`; in the CLI `init.test.ts`, `revert
refuses with exit 1 when lines were added to the hook init wrote, names the
hook, and removes nothing`, `merges into a hook that only carries the
vault-guard header line, and revert gives it back byte for byte` and `bare
init does not take a .husky/pre-commit that only runs vault-guard on a plain
line for installed`; end to end in `install-hook-merge.test.ts`, `a foreign
hook that only carries the vault-guard header line is merged, blocks a staged
secret, and init --revert gives it back byte for byte`, `init --revert
refuses with exit 1 and keeps the hook when lines were added to the hook init
wrote`, `N2: a husky hook that %s gets the stanza after the shebang, and a
staged secret is blocked` (ends in exit 0; only mentions vault-guard in a
comment), `%s refuses with exit 1 a hook vault-guard wrote that was edited
after install, and --force rewrites it and says the edits were discarded`
(install-hook and init), `init --revert leaves a hook the user rewired to run
vault-guard themselves, says so, and removes the other init files` and `init
--revert --dry-run predicts the refusal for a hook vault-guard did not write
all of, and removes nothing`, `install-hook and init --revert both refuse a
hook init wrote with %s, and change nothing` (a line inserted at line 3; a
template line deleted in the middle) and `init --revert --dry-run leaves a
hook that is %s byte for byte` (owned; merged). In the core file also
`install refuses %s with %s, uninstall refuses it, and --force rewrites it`
style cases under `a vault-guard script edited anywhere, not only at the end,
is still vault-guard's` (the current native script, the 1.4.6 native script,
the 1.0.0 native script, the current husky script, the 1.4.4 husky script and
the headerless 1.0.0 husky script, each with a line inserted at line 3, a
template line deleted in the middle and a line prepended before the shebang,
plus a merged hook whose remainder is each of them with a line inserted),
`a %s hook with the header line but no scan line of a vault-guard script
still gets the stanza` and `a husky dry-run uninstall of a hook that is %s
changes no byte` (owned; merged); in the CLI `init.test.ts`, `revert dry-run
leaves a %s hook that is %s, the manifest and the config byte for byte`
(native and husky, owned and merged). The released-stanza rule, 2026-11-08:
in `released-hook-scripts.test.ts`, `has every released stanza`, `the %s
stanza fixture is the released bytes`, `the %s stanza is in the released
stanza table, also with CRLF line ends or trailing spaces` and `the %s stanza
with a line added inside its markers, or a line changed, is not a released
stanza`; in `pre-commit-hook.test.ts`, under `uninstall strips a marked block
only when it is a stanza vault-guard released`, `%s uninstall refuses a
merged hook with %s, names the file, and changes no byte` (native and husky,
each with a user line inside the markers, a user line replacing a stanza
line, a CRLF stanza with a user line inside the markers, and two stanzas;
each compares the hook's SHA-256 before and after, and a dry run's answer
with the real run's), `%s uninstall still strips an unmodified stanza, also
with CRLF line ends` and `%s uninstall strips the stanza 1.13.1 and 1.13.2
merged`; end to end in `install-hook-merge.test.ts`, `init --revert refuses
with exit 1 and changes nothing when a line was added inside the merged
stanza` and `init --revert refuses with exit 1 and changes nothing when a
line was added inside the husky stanza`. Mutations, 2026-11-08: the
released-stanza comparison disabled turned 6 red; the one-begin-one-end
marker count disabled turned 2 red (the two-stanza cases); a wrong literal
for the 1.13.1 stanza hash turned 1 red in `released-hook-scripts.test.ts`
(the current stanza has the same bytes, so only the table test sees it);
the comparison disabled in a rebuilt CLI turned both end-to-end stanza tests
red. The kept remainder, 2026-11-08: in `pre-commit-hook.test.ts`, under
`uninstall reports a hook whose remainder still runs vault-guard as kept, not
uninstalled`, `%s uninstall strips the stanza from a vault-guard script with
%s, keeps the hook, and says so` (native and husky, each with a double space
in the scan line, a flag added to the scan line, and the header line deleted;
each checks the message, the file bytes and that a dry run gives the same
answer and changes nothing), and `a %s hook with the header line but no scan
line of a vault-guard script still gets the stanza` (its `npx vault-guard
scan --staged` case is now kept); end to end, `init --revert says the hook
was left in place, not uninstalled, for a hook init wrote with %s` (the same
three shapes) and `init --revert refuses with exit 1, not uninstalled, a
merged hook holding two stanzas`. Mutation, 2026-11-08: the still-runs check
always false turned 7 red in the core file and 3 red end to end. The execute
bit (issue 232), 2026-11-08: in `pre-commit-hook.test.ts`, `refuses to merge
into a hook that is not executable, names it, and changes no byte or mode
(issue 232)`, `refuses a merged hook that lost its execute bit instead of
saying it is already installed (issue 232)` and `makes a hook vault-guard
wrote whole executable again, says so, and the hook then blocks a staged
secret (issue 232)`; end to end, `issue 232: install-hook refuses with exit 1
a foreign hook that is not executable, and changes nothing`, `issue 232: %s
refuses with exit 1 a merged hook that lost its execute bit, never says
installed` and `issue 232: %s makes a hook vault-guard wrote executable
again, and a staged secret is then blocked` (install-hook and init; each
first commits a staged secret through the non-executable hook as the
control). Mutation, 2026-11-08: the execute-bit check always false turned 3
red in the core file and 5 red end to end.
Mutations, 2026-11-07: the husky
installer adopting a `claimed` hook (K7) turned 3 red in the core file;
dropping the 1.9.0 to 1.14.0 native hash (labelled 1.9.0 to 1.13.1 then) from
the released table (K2a)
turned 1 red and dropping the 1.4.6 to 1.8.1 one (K2b) turned 2 red in
`released-hook-scripts.test.ts`; `normalizeScript` back to dropping one
final newline turned 8 red across the two core files; `revertInit` treating
a kept hook as a refusal turned 1 red end to end. Second round: before the
signature test (with only the earlier whole-script-prefix test) the 24 edited
cases were red; `isEditedWrittenScript` always false turned 31 red in the
core file; dropping the headerless husky signature turned 5 red; dropping the
husky uninstaller's edited-hook refusal turned 3 red (the headerless edits,
which were then reported as kept); the husky dry-run guard removed before the
owned unlink turned 1 red, and before the merged write-back 1 red;
`revertInit` passing `dryRun: false` to the uninstaller turned 6 red (4 in
`init.test.ts`, 2 end to end). Mutations, 2026-11-06, each
against the core file alone unless named: a header line counted as owned again turned 4 red; `.husky/pre-commit`
merged by appending the stanza at the end turned 3 red; a husky hook that
mentions vault-guard adopted again turned 2 red; the husky uninstaller
deleting a claimed file turned 1 red; the not-executable note dropped
(`notExecutable = false`) turned 1 red; `revertInit` ignoring a refusal from
the uninstaller turned 1 red in the CLI `init.test.ts`.
Earlier tests, in the same core file:
`keeps every foreign line byte for byte, adds the marked stanza, and keeps
the executable bit`, `merges rather than adopts a foreign hook whose comment
mentions vault-guard and scan --staged (NB5)`, `leaves an own hook unchanged
and says it is already installed`, `writes the full script over an empty or
whitespace-only hook`, `appends nothing the second time (idempotent)`,
`refuses to merge into a hook that is not a shell script, and changes nothing`,
`puts the stanza before a trailing exit 0, so the scan cannot be skipped`,
`blocks a real commit when the scan exits 1, and lets the foreign hook run and
the commit through on 0`, `uninstall after a merge gives the foreign hook back
byte for byte`, `uninstall leaves a foreign hook that only mentions
vault-guard in a comment alone`, `uninstall of an owned hook removes the whole
file`; in the CLI `init.test.ts`, `conflicts on a foreign hook whose comment
only mentions vault-guard and scan --staged (NB5)` and `does not conflict on a
hook that install-hook merged into, or on a hand-wired live invocation`; end
to end through the built CLI and a real `git commit`, in
`packages/cli/src/__tests__/integration/install-hook-merge.test.ts`, `a foreign
three-line hook is merged, keeps running, and the merged hook blocks a staged
secret`, `NB5: a foreign hook that only mentions vault-guard in a comment is
merged, not adopted` and `install-hook twice appends nothing, and a trailing
exit 0 in the foreign hook does not skip the scan`, and `M1: a foreign hook
that mentions the command in %s is merged, and the merged hook blocks a staged
secret` (a trailing comment, an echoed string, a heredoc body, a multi-line
string, an `|| true`). Also in the core file: `merges rather than adopts a
hook that mentions the command in %s, and the merged hook blocks a staged
secret`, `adds its own stanza to a hook that already runs vault-guard scan
--staged on a live line, and says so` (pins the exact message), `adds its own
stanza to a hook that mentions the command in %s, blocks a staged secret, and
adds one stanza on a second install` (a heredoc body, a multi-line string, a
command substitution, an `|| true`, dead code after `exit`), `isInstalled is
false for a hook that only mentions the command, so init calls install`,
`still classifies vault-guard scan --staged after && on a code line as wired
(the message names it)`, `uninstall of a hook that only mentions the command
refuses, and leaves it and pre-commit.cmd in place` and `refuses to uninstall
a merged hook whose stanza lost its end marker, and changes nothing` (which
also checks pre-commit.cmd is still there). Mutations, 2026-11-01:
classification put back to the two substrings turned 3 tests red (the NB5
install test and both uninstall tests); overwrite instead of merge turned 3
red (the byte-for-byte merge, the NB5 install test and the uninstall round
trip); the wired test put back to a whole-line comment check turned 2 red
(the trailing-comment and the double-quoted-string cases); treating a wired
hook as installed again (the previous behaviour, written as a cast so it
compiles) turned 7 red in the core file (the live-line message test, the five
mentions-the-command cases and the wired-after-and-and case).

## A failed npm publish is never announced, and only the packed tarball is published

In `.github/workflows/release.yml`, the publish job and the github-release
job carry no `continue-on-error`, so a failed "Publish to npm" fails the
publish job and github-release, which takes the default `success()`, does
not cut a Release page for it. "Publish to npm" runs under `set -euo
pipefail` and publishes each package with exactly `npm publish
"./${tarball}" --access public`, where the tarball is the one file `find`
returns in that package's downloaded `pack-out` directory (the tarball
prepare checked against its package.json) and `test -n` stops the step when
there is none; it never publishes from a package directory. A version
already on the registry is skipped: the `npm view` check echoes the skip and
returns before the publish, so a failed mid-release can be re-run.

**Enforced by:** tests in `scripts/tests/release-kind.test.mjs`, under
`.github/workflows/release.yml wiring`: `lets no publish failure pass: no
continue-on-error in the publish job or the Release job`, `publishes each
package from its packed tarball, never from a directory` and `skips a version
already on the registry and returns before publishing it`, beside `gives the
GitHub Release job no job-level if, so it runs only after a successful
publish`. Mutations, 2026-11-08, each made to release.yml in place and
restored: `continue-on-error: true` on "Publish to npm" turned 1 red;
publishing `"./${dir}"` instead of the tarball turned 1 red; the skip
without its `return 0` turned 1 red.

## A published content fingerprint is a slow KDF, and the fast digest never leaves the process

Every content fingerprint that is written out (JSON `content_fingerprint`,
SARIF `partialFingerprints["vault-guard/v3"]`, a group's `members_digest`,
a baseline entry) is `vg-fp-v3`: `scrypt(matched text, salt = "vg-fp-v3"
NUL relpath NUL rule)`, with the parameters in
`CONTENT_FINGERPRINT_SCRYPT`. The salt is fixed and public because CI and a
laptop must agree and baselines are committed; no per-machine or stored key
is used for anything published. `SecretMatch.valueDigest` is an
HMAC-SHA256 under a random key drawn once per process, used only to compare
and deduplicate matches; no output carries it. The raw matched text rides
on the match under a symbol, inside a holder that JSON and `util.inspect`
do not show. The `vg-fp-v2` form is computed only by the baseline reader
and the baseline writer's report, in-process, for compatibility throughout
1.15.x (dropped no earlier than 1.16.0), and is never written. Each run (`ContentKeyRun`) owns its
memo and derives at most `CONTENT_KEY_DERIVATION_CAP` keys; a finding past
it publishes no content key at all (only the positional one), never a
faster form, and the run raises `fingerprint.cap_exceeded`.

The cap bounds scrypt work, so what it stops is a match against an entry in
a slow form: past it no `vg-fp-v3` entry (and no `vg-fd-v2` file digest, below)
can suppress a finding. An entry in an old form is matched with one SHA-256,
so for the compatibility release it still suppresses a finding the cap
refused a slow key. That is intended, not a gap: the entry comes from the
same baseline as every other (the base ref's under `--trust-base`), so a head
gains nothing by it, and refusing it would turn a repository's accepted
findings red only because a large data file was added beside them. The text
line and the diagnostic say "no vg-fp-v3 baseline entry", not "no baseline
entry" (audit 2026-12-08, L2: the code was right and the text was wider).

The cap bounds work, not time. No duration is promised anywhere: the
documented figures are two measurements with their conditions (a loaded
8-core laptop, a CPU-starved machine), not a bound.

**Enforced by:** `packages/core/src/__tests__/value-digest.test.ts`
(`is the scrypt of the value under the fixed, versioned, public salt`,
`is stable within the process and is not the SHA-256 of the value`,
`a v2 entry suppresses the finding and is counted as legacy`, `past the cap
a finding gets no content key, is still reported, and the output says so`,
`a vg-fp-v2 content entry suppresses a finding the cap refused a v3 key`);
`scan-output.test.ts` (`adds the content fingerprint as vault-guard/v3 and
in JSON, keyed on the content root`, which also checks that neither format
contains the raw value or the in-process digest); `value-bearing.test.ts`.
The CLI's wiring of the cap, in
`packages/cli/src/__tests__/integration/content-key-cap-wiring.test.ts`, which
lowers the default cap to 3 by replacing the class the commands construct
and changes nothing else: `scan -f json: findings past the cap are reported
without a content fingerprint, and the run raises fingerprint.cap_exceeded`,
`text mode with a baseline prints the capped line, and a v3 entry for a
finding past the cap does not hide it`, `baseline --write refuses, writing
nothing and exiting 2, when the content keys would exceed the cap`. The MCP
tools: `packages/mcp/src/__tests__/server.test.ts` (`no scan tool returns the
in-process value digest, the raw value or a fast hash of it`; red when
`scan_workspace` returns its matches whole). Not covered: that no future
output path serializes a match whole; the MCP `scan_workspace` results strip
`valueDigest` by hand, and that one test is what watches it.

## A header-only entry's file digest is the same slow KDF, never a plain hash of the file

A rule that matches only a fixed marker gets no content key: its match text
is the same for every secret. That is two built-in rules
(`ssh-private-key`, `gcp-service-account`) and every `extra_patterns` rule,
which is registered as not value-bearing whatever its regex captures. Its
baseline entry is keyed on the root-relative positional fingerprint and
bound to the whole file by `file_digest`. What reads that field is one
decision, in `applyBaseline`: a header-only entry suppresses its finding
only while the digest of the bytes that were scanned equals the entry's, so
a new secret behind the same marker, or any other byte change, re-surfaces
it. An entry without the field suppresses nothing. The field is written in
one place, the entry builder of `baseline --write`.

Through 1.14.0 that digest was the plain SHA-256 of the file. For a one-line
env file matched by a user pattern, the committed baseline then let anyone
who could guess the rest of the file test values for the secret at hash
speed: the exposure `vg-fp-v3` closed for content keys, left open here
(audit 2026-12-08, M2).

**The rule:** `file_digest` is `vg-fd-v2`: `scrypt(file bytes, salt =
"vg-fd-v2" NUL relpath)` with the parameters of `CONTENT_FINGERPRINT_SCRYPT`.
The salt label is its own, so a file digest is never the content
fingerprint of the same bytes; the path is in it and the rule is not, since
the digest is of the file and shared by every entry in it. Nothing writes
the plain SHA-256: the writer derives the slow form and refuses rather than
fall back.

What bounds the work: a file digest is one derivation per file copy, not
per finding, and it is counted against the same per-run cap as the content
keys (`ContentKeyRun.fileDigest`, one shared count). The reader derives one
only for a file that a header-only entry of the baseline names at the
finding's exact position with a count and a severity that would let it
match, so the number is bounded by the baseline's own header-only entries,
and under `--trust-base` those are the base ref's: a head cannot add files
to that list. The writer derives one per tracked file with an accepted
header-only finding. Past the cap the reader gets no digest, the entry
cannot match, the finding is reported, and `fingerprint.cap_exceeded`
counts the files (`ctx.file_digests`); the writer writes nothing and exits
2.

The reader compares the old form (one SHA-256, see the next paragraph)
first. When every entry that could suppress the finding holds it, nothing
slow is derived, but the file still takes its place in the cap
(`ContentKeyRun.reserveFileDigest`): giving the place back would let a later
file get a digest it was refused before, so which findings are suppressed
would depend on the form of other files' entries. When entries of both forms
match one finding, the new one is used up first, as before. A finding that
an old-form entry still suppresses does not by itself count its file in
`ctx.file_digests` (issue 284). An old-form entry whose file has changed
since it was written matches neither form: the slow digest is asked for, and
past the cap that file is counted. The reader asks for the place, the old
digest and the slow one at most once each per file copy, however many
findings the file has.

Compatibility is the `vg-fp-v2` treatment, for the same window (throughout
1.15.x, dropped no earlier than 1.16.0):
an entry holding the plain SHA-256 still suppresses its finding under the
same count and severity rules, the plain digest is computed in-process only
to compare, and the run raises `baseline.outdated` (its `legacy_format`
says `sha256 file_digest`, and `file_digest_matches` counts them).
`baseline --write` reports such an entry as converted and writes the slow
form. Files it writes carry `"file_digest_format": "vg-fd-v2"`; a scoped
write refuses, writing nothing, while the file lacks that marker and holds
an entry with a `file_digest` outside the scoped path, because it would
copy a plain digest forward. Under `--trust-base` the baseline is the base
ref's, so a head cannot supply an entry in the old form (or the new) for
its own file.

An older scanner reads a `vg-fd-v2` digest as a SHA-256 that does not
match, so a regenerated header-only entry blocks there: regenerate when
every runner is on a release that reads the new form.

**Enforced by:** `packages/core/src/__tests__/value-digest.test.ts` (`is the
scrypt of the file bytes under its own versioned salt label and the path`,
`the digest of a short file is not its SHA-256, and differs by path and from
a content key over the same bytes`, `an entry in the new form suppresses the
finding without a legacy count`, `an entry holding the old plain SHA-256
still suppresses, and is counted as legacy`, `either form stops matching
when a byte of the file changes, and the old form keeps the severity bound
and the count`, `is one derivation per baselined file, not per finding,
counted against the run cap`, `past the cap an entry in the new form cannot
suppress, the finding is still reported, and the diagnostic counts the
file`, `a plain SHA-256 file_digest entry suppresses a finding whose file
the cap refused a slow digest`);
`packages/core/src/__tests__/baseline-file-digest-forms.test.ts`
(`suppresses the recorded findings`, a table of old, new, stale and mixed
entries at caps below, at and above the number of files, whose values were
recorded from the reader that derived the new form first; `uses up the
recorded entry when both forms match`; `counts only files left without a
digest they needed`; `one file takes one place in the cap`; `reads a file
once, however many of its findings the baseline names`; `derives nothing for
a file whose entries all hold the old form`);
`packages/cli/src/__tests__/integration/baseline-entries.test.ts` (`baseline
--write writes the slow form, never the SHA-256 of the file, and the next
scan matches it`, `an entry holding the old plain digest still suppresses,
and raises baseline.outdated naming the command`, `baseline --write converts
the old digest, reports it as converted, and does not write it again`, `a
scoped --write refuses while old file digests sit outside its path, then
works after a full write`, `--trust-base: a head cannot supply an entry for
its own file, in the old form or the new`, `--trust-base: an old-form entry
on the base still suppresses, with the notice`);
`content-key-cap-wiring.test.ts` (`baseline --write refuses the same way
when the file digests of marker-only findings would exceed the cap`, `a
baseline of old-form file digests past the cap suppresses them all and
raises no fingerprint.cap_exceeded`, `in a mixed baseline the capped line
and the diagnostic count only the files that needed a digest`);
`blob-content-source.test.ts` (U9 and U10, which now expect the slow digest
over the blob's bytes). Mutations, 2026-12-08: `ContentKeyRun.fileDigest`
returning the plain SHA-256 turned 4 red in `value-digest.test.ts`; the
old-form lookup removed from `applyBaseline` turned 3 red there. Not
covered: the scoped-write check trusts the top-level marker, as the
`vg-fp-v3` one does, so a file marked `vg-fd-v2` by a merge that brought in
plain digests from a branch on an older release passes it; the next scan
still says `baseline.outdated`.

## Baseline diagnostics name the baseline by a repository-relative path

`baseline.invalid` and `baseline.outdated` carry the baseline's path in
`ctx.path`. On a plain scan that was the absolute path, which puts the home
directory, so a username, into JSON that is shared and that a wrapper may
print whole. It is the path from the repository root (the run's anchor
outside git), with forward slashes, in every mode; pull-request mode already
named it that way. The text-mode `Baseline file invalid:` line on stderr
still shows the absolute path.

**Enforced by:** `baselineDiagnosticPath` in `scanCommand`;
`baseline-entries.test.ts` (`baseline.outdated on a plain scan, from the root
and from a subdirectory`, `baseline.invalid on a plain scan`, both of which
also assert the whole JSON document does not contain the repository's
absolute path). Mutation, 2026-12-08: returning the source path unchanged
turned both red.

## The pre-commit hook says findings only for status 1, and "could not run" for anything it does not know

The scanner's contract is 0 clean, 1 findings, 2 could not complete (see
"Exit 1 means findings only"). A hook sees more statuses than those: 127
when `vault-guard` is on the PATH and the `node` its shebang names is not
(the ordinary state of a GUI git client or an agent's shell when node comes
from a version manager), 126 when the file cannot be executed, 128 + n when
it died on a signal. The three POSIX templates (the native script, the husky
script and the stanza merged into a foreign hook) treated every status but 0
and 2 as findings: a clean commit was blocked with "secrets detected" and a
`--no-verify` hint as the last line (audit 2026-12-08, M1).

**The rule:** status 1, and only 1, is findings. 0 passes. 2 keeps its
message. Any other status blocks the commit (it fails closed) with a
different message whose last line says the scan could not run and nothing
was checked, gives the status, and names the likely fix, node or vault-guard
missing from the PATH of the shell that ran git. That message never says
secrets were detected and never mentions `--no-verify`. The branch for
`vault-guard` not being on the PATH at all ends with a line of the same
shape. The last line is the one a person or an agent acts on.

**Enforced by:** `COULD_NOT_RUN_NOT_FOUND` and `couldNotRunStatus` in
`packages/core/src/scanners/pre-commit-hook.ts`, used by all three
templates; `pre-commit-hook.test.ts`, the `%s template, when the scanner
could not run at all` block, which drives a real commit of a clean file
through each generated hook with a PATH that holds git, sh, dirname and a
stub `vault-guard` and no node: `vault-guard on PATH but no node (status
127): blocks a clean commit and says the scan could not run` (a stub whose
shebang is `#!/usr/bin/env node`, so the 127 is the shell's own), `status
%i (%s): blocks and says the scan could not run, with the status` (126, 3
and a SIGTERM, 143), `status 1 is still findings, with the supported
remedies and no bypass hint`, `status 2 keeps its meaning: the scan could not complete, and no
bypass hint`, `status 0 lets the commit through`, `vault-guard not on PATH:
blocks, and the last line has the same shape and no bypass hint`. The
five could-not-run cases of each template (15 in all) were red against the
1.14.0 templates, and the status 0, 1 and 2 cases green.

**The Windows `pre-commit.cmd` companion follows the same rule** (issue 283).
Through 1.15.4 it tested `if errorlevel 2` and then `if errorlevel 1`, which
cmd reads as "N or greater": a negative status, how Windows reports a crashed
process, passed both and reached the success branch, so the commit went
through with nothing scanned. It now captures `%ERRORLEVEL%` on the line after
the scan and compares it with 0, 2 and 1 exactly; the end of the script, which
every other value reaches, blocks with the POSIX templates' could-not-run
line. `exit /b 0` stands in one place, the status 0 block. An inherited
variable named `ERRORLEVEL` hides cmd's own, so the script clears it before
the scan. The file is plain ASCII with CRLF line ends: through 1.15.4 it was
UTF-8 with LF line ends, and on the Windows CI runner cmd.exe lost its place
in it, ran fragments of lines, never reached the scan and blocked every
commit. Reading the text could not show that; running it did. Enforced by `NATIVE_HOOK_CMD` and `couldNotRunStatus`;
`pre-commit-hook.test.ts`, the `Windows .cmd companion: the text of the status
tests` block (every platform); and `windows-cmd-hook.test.ts`, which the
`test (windows)` CI job runs: cmd.exe runs the installed script against a stub
`vault-guard.cmd` that ends with 0, 1, 2, 3, 9009 and -1073741819, under the
job's own code page, 437 and 65001, and runs the 1.15.4 commands in a readable
form, which must still show the defect there. That file's cmd.exe
cases are skipped on any other platform, and its name must not hold
`pre-commit-hook`, which `pnpm test:windows` ignores.

**The companion runs no file from the repository root in place of a command it
names** (issue 316). cmd.exe looks for a command named without a path in the
current directory, there the repository root, before PATH. Through 1.15.5 a
committed `vault-guard.cmd`, `.bat` or `.exe` ran instead of the scanner, a
`where.cmd` instead of the check before it, and a `node.cmd` instead of the
node that a package manager's shim names, and exit 0 from any of them let the
commit through. The script sets `NoDefaultCurrentDirectoryInExePath` on the
line after `setlocal`, before any command that is looked up, and what it calls
inherits it. where.exe has a search of its own, which starts in the current
directory, so it is given PATH alone (`where "$PATH:vault-guard"`). Enforced by
`NATIVE_HOOK_CMD`; in `pre-commit-hook.test.ts`, `turns off the
current-directory search right after setlocal, before any command is looked up
(issue 316)` and `names vault-guard as a command in two places: where, given
PATH alone, and the scan (issue 316)` (every platform); and in
`windows-cmd-hook.test.ts`, the issue 316 cases, which plant each file at the
root and run the current text and the published 1.15.5 bytes, which must still
show the defect. The shim there is the text npm's cmd-shim 8.0.0 writes
(`fixtures/npm-cmd-shim-8.0.0.json`).

**Known limits.** A PATH that itself names the current directory puts it back
in the companion's search; the hook does not edit PATH. No case runs pnpm's
shim, whose text differs from npm's. The branch of `pre-commit.cmd` for `vault-guard` not being
on the PATH blocks but keeps its older, shorter line. Whether LF or the emoji
lost cmd.exe its place was not separated; both are gone. The companion is
rewritten by every `install-hook` that succeeds, and an install that is
refused (an edited vault-guard `pre-commit` without `--force`) leaves the old
one in place. A POSIX hook
written by an earlier release is `owned` and `install-hook` leaves it as it
is, so the new text reaches a repository only when the hook is removed and
installed again. Under husky the last line a person sees is husky's own
`husky - pre-commit script failed`, printed after the hook's. And husky 9
runs no hook at all in a fresh `git worktree` (or clone) until the package
manager's install has created `.husky/_` there: git finds no hook, nothing
is scanned and nothing is said. That is husky's design, and it is stated in
the README; the native hook lives in the common git directory and runs in
every worktree.


## The hook's findings message names the recorded remedies, never a bypass flag

Through 1.15.0 the exit-1 line of every hook template ended with an
"emergency bypass (discouraged)" pointer to `git commit --no-verify` (audit
2026-12-09, item 4e). A bypass skips the check for every file in the commit
and leaves no trace of why.

**The rule:** on status 1 the native script, the husky script, the stanza
merged into a foreign hook and the Windows `pre-commit.cmd` companion all
print the same next step, `FINDINGS_NEXT_STEP`: remove the secret or
unstage the file, or, for a finding that is not a secret, record that where
a reviewer can see it (a `vault-guard: ignore-line` comment, an
`ignore.paths` entry in `.vault-guard.json`, or a baseline written with
`vault-guard baseline --write`, with `--include-critical` for a critical
finding). No template text names `--no-verify`.

A hook already installed is a file in the user's repository. The 1.15.0
native and husky scripts and the 1.15.0 stanza are in the released tables
(`RELEASED_SCRIPT_SHA256`, `RELEASED_STANZA_SHA256`), so such a hook is
still `owned` or `merged`: `install-hook` reports it as installed and
changes no byte, and the uninstallers still remove it. The `.cmd`
companion is rewritten on every install, so it takes the new text then.

**Enforced by:** `FINDINGS_NEXT_STEP` in
`packages/core/src/scanners/pre-commit-hook.ts`; `pre-commit-hook.test.ts`,
`the %s text names no bypass flag and names the inline directive,
ignore.paths and the baseline` (native, husky, stanza, `.cmd`), the status-1
cases of both commit-driving blocks, and the block `a hook written by 1.15.0
is still vault-guard's after the exit-1 text changed`;
`released-hook-scripts.test.ts`, which reads the 1.15.0 bytes, rendered by
`install-hook` from the published 1.15.0 package, from
`fixtures/released-hook-scripts.json`.

**Known limits.** A hook written by 1.15.0 or earlier keeps its old text
until it is removed and installed again, as for the 1.15.0 change above.

## A provider key that blocks in a test path comes with the baseline command, in text only

A built-in rule outside `LOW_PRECISION_PATH_DOWNGRADE_IDS` keeps its severity
in a test path, so a made-up key in a test blocks (issue 314).

**The rule:** when at least one such finding blocks, the text report prints
one line, once, with the number of them, the command that records a reviewed
value (`vault-guard baseline <file> --write --include-critical`) and the file
it writes. Before the command it says to confirm the value is not a live key,
and to rotate one that ever was instead of recording it. The text is fixed: `<file>` is literal and nothing from the
repository is in it. It is not printed for a finding outside a test path
(judged against the scan root), a rule in that list, a rule from
`extra_patterns` whatever its id, or a finding the command would not accept
because only `--fail-on`, not the config, makes it block. It names the
baseline and not the inline directive because a directive a pull request adds
is honoured on its own run, and a baseline it adds is not. No JSON or SARIF
field carries it, and no severity or exit code depends on it.

**Enforced by:** `reviewedTestValueHint` and `displayScanResults` in
`packages/cli/src/utils/scan-utils.ts`; `testPathProviderKeys` in
`scanCommand`; `isProviderFormatRule` in
`packages/core/src/scanners/secret-scanner.ts`; `isTestContextPath` in
`packages/core/src/utils/path-severity.ts`; `messages-audit.test.ts`, the
block `a blocking provider-key finding in a test path says how to record a
reviewed test value`, which runs the command as printed and scans again.

**Known limits.** The command accepts every blocking finding in the file, not
one value, and the line says so. "Test path" is the path rule alone: a Rust
`#[cfg(test)]` block in a source file does not count. The MCP server and the
editor extension do not print the line.
