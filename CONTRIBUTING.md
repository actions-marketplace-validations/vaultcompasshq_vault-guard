# Contributing to vault-guard

## Public repository hygiene

This repo is **public**. Never commit names, paths, or context from other Vault &
Compass products, private monorepos, or internal portfolio work.

**Do not put in committed files** (including tests, fixtures, changelogs, comments):

- Other product or venture codenames (e.g. internal app/repo names)
- Paths like `/Users/.../Projects/<private-app>/` or workspace scan notes
- Session handoffs, AVS control state, or internal venture-tracker metadata (private)
- References to "portfolio" fixes tied to a specific private repo

**Use instead:** generic placeholders (`example-app/`, `my-service/`, `acme-corp/`)
and describe the *pattern* (e.g. "multi-env `.example` templates"), not the source repo.

Local-only notes belong in gitignored paths: `TODO.local.md`, `.local/`, `audit.md`,
`docs/sessions/`, `docs/plans/`.

Before opening a PR, search the diff for private product names and internal paths.

`pnpm check:private-names` runs `scripts/check-private-names.cjs` over every
tracked file. It is not part of `pnpm lint`, which is ESLint and scans for none
of this. The check fails on four things:

- a token whose SHA-256 matches an entry in the blocklist. The blocklist
  holds hashes only. The plaintext it stands for is never written down in
  this repository: a plaintext blocklist leaks exactly the names it exists to
  hide.
- an absolute home-directory path that runs through a `projects` directory,
  which is a local machine layout and has no business in a public tree.
- any other absolute path rooted somewhere per-machine: a home directory on
  either platform (`/Users`, `/home`), or a temporary directory
  (`/var/folders`, `/private`). Every one of the four roots takes the same
  rule: two or more segments under the root is a finding, one is not, so
  naming a root in prose is fine. The path is found only when a start of
  line, whitespace, an equals sign, a quote, an opening `[` or `(`, or a
  colon comes before the leading slash, or when it follows the `file://` of a
  file URL with an empty host, as in a Node stack trace. So an ordinary URL
  path is not a finding, because its slash follows a host name or a port, but
  a home-style path after `=`, `:`, `(` or `[` inside a URL is flagged;
  reword it. A Markdown link to a site path that begins with one of the four
  roots counts too; write the whole URL instead. Not found: a path whose
  first directory or user name under the root contains `:`, `)` or `]`.
- an em dash or an en dash. Prose and commit messages here are plain ASCII.

A name written as two or three words is found from one entry, its words
joined with nothing: an entry for `madeup` finds "Made Up", `made-up`,
`made_up`, `madeUp` and `theMadeUpClient`. Not found: a name split across
two lines, a name of four or more words, one whose words are joined by an
escape (`Made%20Up`), one with other letters or digits fused to either side
where no change of case parts them, uppercase included (`MadeUp2`,
`madeups`, `xmadeup`, `XMadeUp`, `MADEUPX`; a capital after a lowercase
letter or a digit does part them, so `xMadeUp` is found), a name with inner
capitals buried in a longer camel-case identifier when the split breaks it
into more words than a run joins (an entry for `madeupco` misses
`theMaDeUpCoClient`), a one-word name that starts with a digit, and anything
in a file that is not UTF-8 or ASCII text. Two ordinary words that happen to
join into a blocked name are a finding too; reword or rename them.

A tracked symbolic link is read as its target path. A tracked file that
cannot be read (deleted in the working tree but still in the index, for
example) is an error, exit 2: a commit would still publish it.

To add a blocklist entry, hash the lowercased token with SHA-256 and paste
the digest into `BANNED_HASHES`; for a name of two or three words, hash the
words joined with nothing. Add it to every repository in the family
in the same change: a blocklist that differs per repository protects the
intersection and advertises the difference, which is the same as not
protecting it at all.

The blocklist is not a secret. Each entry is a plain SHA-256 of a short
name, with nothing added to it, so anyone can hash a list of likely names
and see which ones match. What the hashes do is keep the names themselves
out of the text, so that reading or searching the repository does not show
them. Do not count on a hash to hide a name from someone who is guessing,
and do not write down anywhere public what an entry stands for.

A commit message and a pull request description are as public as a file, and
neither is a tracked file. Two more modes hold them to the same rules:

```bash
pnpm lint:commits                                       # commits on this branch that your origin/main does not have
node scripts/check-private-names.cjs --commits <range>  # any git range; a single ref means all its history
node scripts/check-private-names.cjs --text <file>      # any text file
```

`--commits` reads each commit's message and the name and address of its
author and committer. In a finding, line 1 is the author, line 2 the
committer, and the message starts at line 3. `pnpm lint:commits` is not part
of `pnpm lint` or `pnpm check:private-names`. Before you push, run
`git fetch` and then `pnpm lint:commits`, and reword a flagged commit before
it is pushed, because a pushed commit stays readable after it is replaced.
Branch names, tag messages and the message GitHub writes for a squash merge
are not read by any mode.

Write a pull request's title to one file and its description to another, run
`--text` on both before you open the pull request, and pass the description
with `gh pr create --body-file <file>`. A description is checked before it
is posted because an edited description keeps its earlier revisions. Do not
name a repository, an organisation or a product that is not public in
either, whether or not the blocklist knows it: the blocklist is a net, not
the rule.

Each command exits 0 when clean and 1 on a finding. It exits 2 when its
arguments, the range or the file cannot be read, and when a range names no
commits, so `pnpm lint:commits` exits 2 on a branch that adds nothing to
`origin/main`.

CI runs `pnpm check:private-names` in the `lint` job, on every push to `main`
or `develop` and every pull request into `main` or a release candidate branch,
and again before a release is published. The guard's own tests run in the
`test` job through `pnpm test:release-kind`. CI does not run the commit or
text mode: those are yours to run.

Two files are allowlisted from the path checks (an internal workspace path, a
machine-specific absolute path), this one and the guard script itself, because
both have to show example paths. The allowlist does not cover the blocked-token
scan or the dash rule: those run on every tracked file, this one included, and a
file's name is scanned too, since a file path is visible on a public tree
whether or not its contents are scanned.

## Release train

All four published packages (`@vaultcompass/vault-guard`, `-core`, `-mcp`,
`-telemetry`) are versioned in lockstep via [changesets](https://github.com/changesets/changesets).

### Rules

- One **minor** release every 2-4 weeks.
- **Patches** only for security fixes or correctness regressions -- not features.
- No ad-hoc edits to `version` in `package.json`. Use the train.
- **Do not reset to 0.x.** Stability comes from cadence, not renumbering.

### Every change needs a changeset

```bash
pnpm changeset   # interactive; picks minor/patch + writes a .changeset/*.md
```

Use Conventional Commit-style summaries: `fix(proxy): ...`, `feat(core): ...`.

### Cutting a release

Nothing lands on `main` directly, a release commit included. The version bump
goes through a pull request like any other change, and the tag is cut only
after `main`'s own CI is green on the merged result.

```bash
# 1. Accumulate changesets from all merged work, then branch off main:
git checkout main && git pull
git checkout -b release/vX.Y.Z

# 2. Bump all 4 packages + write CHANGELOG entries, and commit on the branch:
pnpm version-packages
git add -A && git commit -m "chore(release): vX.Y.Z"
git push -u origin release/vX.Y.Z
```

Two things changed in changesets 3 (the repository is on `@changesets/cli`
3.0.3) that affect that step:

- `pnpm version-packages` now exits 1 when no changeset is queued, printing
  `No unreleased changesets found.`, where 2.x exited 0 and did nothing. A
  release branch cut without a changeset therefore fails at step 2 instead
  of producing an empty bump; add the changeset, do not retry the command.
- Changelog formatting is controlled by a `format` key in
  `.changeset/config.json` (`"auto"`, `"prettier"`, `"oxfmt"`, `"deno"`,
  `"dprint"` or `false`); the old `prettier` key is gone. The config has no
  `format` key, so the default `"auto"` applies, and since no formatter is
  installed here nothing gets reformatted. If a `version-packages` run ever
  starts rewriting CHANGELOG files it did not otherwise touch, a formatter
  has appeared in the tree: set `"format": false` rather than accept the
  noise in the release diff.

```bash

# 3. Open a PR, get it reviewed, and merge it.
gh pr create --base main --title "release: X.Y.Z"
```

Then, once the PR has merged and the CI run on `main` is green:

```bash
git checkout main && git pull
git tag -a vX.Y.Z -m "vX.Y.Z: <one-line summary>"
git push origin vX.Y.Z
# The release.yml workflow publishes @latest automatically.
```

Wait for `main`'s CI before tagging, not just the PR's. A registry `@latest`
publish cannot be undone, so the tag should only ever point at a commit that
has been validated in the state it will actually ship from.

### Soaking risky work on @next

```bash
pnpm release:next   # publishes to @next dist-tag; does not touch @latest
```

Promote to `@latest` by tagging once the soak passes.

## Maintainer dogfood

Before tagging a release, install on a ship machine and smoke the real paths: the MCP server, the pre-commit hook, optional telemetry, and `pnpm bench` / `node bench/run.cjs --assert`.

## Pre-commit hook

The project installs a `vault-guard` pre-commit hook that scans staged files.
It requires the global `vault-guard` binary:

```bash
npm i -g @vaultcompass/vault-guard
```

If a clean rebuild drops the exec bit, run:

```bash
chmod +x packages/cli/dist/cli-entry.js
```

Never bypass with `--no-verify`.

## CI gates (must pass before merge)

- `test (22.x)` -- full test suite + coverage
- `lint` -- ESLint
- `bench` -- precision/recall regression gate (`node bench/run.cjs --assert`)
- `check:pack` -- no source maps or test artifacts in any tarball

Run the full suite locally before pushing:

```bash
pnpm install && pnpm build && pnpm check:pack
node scripts/gen-rules-doc.cjs && git diff --exit-code docs/RULES.md
pnpm lint && pnpm test && node bench/run.cjs --assert
```

The root `pnpm test` runs `pnpm build` first. Some tests spawn the built CLI
from `packages/cli/dist/`, so without a build they test whatever was built
last and can pass after a source-only regression; CI's test job builds
before it tests for the same reason. A single package's tests run on their
own (`pnpm --filter @vaultcompass/vault-guard test`) do not build: run
`pnpm build` first when a test you are relying on spawns the CLI.

## Out of scope (separate plans)

`vault-guard init` is **shipped** (see README Quickstart §0).

Do not start these without a dedicated plan signed off by the repo owner:

- Git history scanning
- Active AI-key verification (`--verify`)
- MCP deny-gate
- `.claude/` `.cursor/` artifact detection rule
- GitHub Action Marketplace listing
- TypeScript 6 upgrade

## Findings log

[FINDINGS.md](./FINDINGS.md) is a durable, append-by-PR record of what
vault-guard actually did when run against real code, including runs that
caught nothing. Open a PR to append a row after you run it against real
code, your own or someone else's.

## Audit exceptions

CI runs `pnpm audit --audit-level high`. An advisory is ignored only through
`pnpm.auditConfig.ignoreGhsas` in the root `package.json`, one id at a time,
and each entry is recorded here with its date, its reason and when it goes.

- `GHSA-fc5q-39xc-vjpf` (picomatch, slow pattern matching), added 2026-11-17.
  The advisory covers every released version and names no patched one.
  picomatch reaches this repository only through development tooling (jest,
  eslint, changesets); no published package depends on it, and the patterns
  it is given are written in this repository. Remove the entry as soon as a
  patched picomatch is published and the lockfile can move to it.
