# Stability policy

**Effective:** 1.x
**Packages:** `@vaultcompass/vault-guard`, `@vaultcompass/vault-guard-core`,
`@vaultcompass/vault-guard-mcp`, `@vaultcompass/vault-guard-telemetry`, and the
composite Action at the root of this repository.

This file says what a version of vault-guard promises. It states only what is
already true and written down elsewhere in this repository: where a promise is
made by a document, the line below names it. Back to the
[README](../../README.md).

## Version numbers

The four published packages are versioned in lockstep, through changesets, and
their versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
as the CHANGELOG header says. The line does not go back to 0.x
([CONTRIBUTING.md](../../CONTRIBUTING.md), "Release train").

The Action tag and the scanner version are two numbers, and they do not have to
match. A package release moves both. An action-only release moves the tag and
leaves the packages where they are, and the Action's `version` input default
says which scanner a tag installs. See
[the README](../../README.md#ci-github-action) and
[GitHub Action](../GITHUB_ACTION.md).

## Release cadence and what a patch is

One minor release every 2 to 4 weeks. A patch is for a security fix or a
correctness regression, not for a feature
([CONTRIBUTING.md](../../CONTRIBUTING.md), "Release train").

## What counts as the public surface

- **Exit codes.** 0 is clean, 1 means findings at or above the `--fail-on`
  threshold and nothing else, and 2 means the scan could not complete and the
  result is not called clean. See "What fails the build" in the
  [README](../../README.md#what-fails-the-build).
- **JSON output.** `--format json` is the scripting interface, described in
  the [README](../../README.md#scripting--ci-stable-json-output) and
  [PRODUCT_SCOPE.md](../PRODUCT_SCOPE.md). Fields have been added in minors
  and each addition is documented as additive; a gate reads
  `run.blocking_matches`, which is what sets the exit code, and not
  `summary.secrets`.
- **Configuration.** The keys of `.vault-guard.json`, declared in
  `schemas/vault-guard-config.json`. The schema is checked on every load, and
  since 1.7.0 an unrecognised top-level key fails the run.
- **Baseline files.** The formats `.vault-guard.baseline.json` is written in
  (`vg-fp-v3` content fingerprints, `vg-fd-v2` file digests). A format is
  replaced with a compatibility window stated in the release that introduces
  the new one: 1.15.0 reads the older forms throughout 1.15.x and drops them no
  earlier than 1.16.0, and the run says so with a `Baseline outdated:` line and
  a `baseline.outdated` diagnostic.
- **Action inputs and outputs.** The inputs and outputs declared in
  `action.yml`, as described in [GitHub Action](../GITHUB_ACTION.md).

## What may change in a minor or a patch

- **Verdicts.** A new release can add or tighten built-in patterns, so a scan
  that passed can newly find something. The patterns and their severities are
  listed in [RULES.md](../RULES.md), which is generated from the code.
- **New things.** A minor may add commands, flags, configuration keys, JSON
  and SARIF fields, and Action inputs.

## The Action's version pins

The Action refuses a `version` input below the oldest scanner it can drive
(the floor tracks the flags the tag passes), and on a `pull_request` run it
refuses a `version` below the one the tag ships, because the workflow file on
such a run is written by the pull request being judged. The fix in both cases
is to remove the input; the default is the right pin. See
[GitHub Action](../GITHUB_ACTION.md), "A `version` below 1.7.0 is refused too"
and "On a pull request, `version` may not pin backward".

## Support

See [SECURITY.md](../../SECURITY.md) for which versions receive security fixes.
