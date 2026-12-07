# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repository is

Centralized, reusable security tooling consumed by **other** Centreon repositories. There is no application code, build, or test suite here — the deliverables are:

- **Reusable GitHub Actions workflows** (`workflow_call`) that downstream repos invoke.
- **A pre-commit hook** (`.githooks/pre-commit`) that runs gitleaks secret scanning.
- **Blocklists of compromised packages**, one per ecosystem (`blacklist/compromised-packages-npm.txt`, `blacklist/compromised-packages-pypi.txt`), served raw over HTTP and fetched at scan time.

Because consumers pin to `@main`, changes to workflows and the blocklists take effect immediately across all Centreon repositories that reference them. Treat `main` as production.

## Architecture

### Reusable workflows (`.github/workflows/`)

- `security-checks.yml` — the **orchestrator**. Runs on PRs to `main` and on demand. It calls the two `workflow_call` workflows below. This is also the pattern downstream repos copy: `uses: centreon/security-tools/.github/workflows/<file>.yml@main`.
- `dependency-analysis.yml` — `workflow_call` + runs on PR. Two responsibilities:
  1. **Lockfile compliance** — for npm, enforces PNPM only (rejects `yarn.lock` / `package-lock.json`), requires a lockfile, and enforces a minimum `lockfileVersion` (`8.9.9`). For Python, a `pyproject.toml` that declares dependencies (`dependencies =`, `[dependency-groups]`, `[project.optional-dependencies]`) requires a `uv.lock` next to it or in a parent directory (uv workspace root); a `pyproject.toml` holding only tool settings is skipped. Python coverage is uv only: `poetry.lock`, `Pipfile.lock` and `requirements*.txt` are neither required nor scanned (a `Pipfile.lock` exists in `centreon-pulse`, so rejecting them would fail its PRs).
  2. **Blocklist scan** — per ecosystem, and only when that ecosystem has a lockfile in the repository: downloads `compromised-packages-npm.txt` from `main` and greps every `pnpm-lock.yaml` for `name@version` matches; downloads `compromised-packages-pypi.txt` and rebuilds the `name:version` pairs of every `uv.lock` with `awk` (names PEP 503 normalised). The lazy download also keeps this repository's own PR runs green when a PR adds a list: there are no lockfiles here, so nothing is fetched from `main` before the list exists there. Lists, intermediate files and `error_log.txt` live in `$RUNNER_TEMP`, out of the PR's reach (a committed file of the same name would otherwise replace them). Lockfiles are scanned through symlinks, `*.py.lock` (uv's PEP 723 script lock) included, but a lockfile must resolve to a regular file inside the checkout. The scan fails closed: a blocklist hit whatever the enforcement date, a failed download, an empty list, a malformed PyPI list line, a lockfile resolving elsewhere, or a `find`/`awk`/`grep` error all fail the job. The uv.lock parser reads the TOML layouts uv writes and common hand edits (quotes, spacing, CRLF, trailing comments), not every valid TOML form.
- `gitleaks-analysis.yml` — `workflow_call`, supporting `pull_request` and `workflow_dispatch` only (org repos call it on both; `workflow_dispatch` is mostly for debugging the pipeline). Resolves the gitleaks version like the `centreon-ubuntu-26.04` runner images (`centreon-images`, `runners/base-ubuntu-26.04/Dockerfile`): `GITLEAKS_VERSION: latest` is the newest stable release published at least 4 days before the run (read from the public releases feed, `releases.atom`, without any token), falling back to `GITLEAKS_FALLBACK_VERSION` with a `gitleaks-version-fallback` warning when the feed cannot be resolved; set a version to pin it. On the `centreon-ubuntu-26.04-*` runners (private and internal `centreon` repositories), it uses the gitleaks the image ships without checking its version (the runner image team owns it) and fails closed if it is missing; elsewhere (public runners, and `quanta-security` until it ships gitleaks, MON-212266) it keeps a gitleaks on PATH when `gitleaks version` matches, and otherwise installs that release for the runner's architecture, verified against the release's checksums file. The repository is checked out with plain `git` instead of `actions/checkout`, so the job downloads no action at "Set up job" (where concurrent self-hosted jobs got rate limited by `codeload.github.com`). On a PR it scans `base..head`: every non-merge commit not already on the destination branch (whatever it is called, and whether or not the commits are on other branches), so it never fails on secrets already on the base and fails on a secret in one of the PR's commits. On `workflow_dispatch` it scans the ref's whole history. Pull requests are checked out shallow (`fetch-depth` = PR commits + 2): the scan deepens the base side until the range holds no parentless commit (a shallow boundary would be read as a root and its whole tree scanned). Event SHAs missing from the clone are re-fetched with the job token. Fails closed: leaks, gitleaks errors, unresolvable ranges and unsupported events (push, schedule, …) all fail the job. `pull_request_target` always fails (not compliant with the security posture), from a first step that runs before checkout.

**Warn-then-enforce gating** (in `dependency-analysis.yml`): findings are reported as `[WARNING]` until a deadline, after which they become `[ERROR]` and fail the build. Controlled by two repository-level GitHub variables:

- `OVERRIDE_DEPENDENCY_ENFORCEMENT_DATE` — the date enforcement begins.
- `OVERRIDE_DEPENDENCY_SCAN` — set to `"true"` to bypass the scan entirely.

Findings accumulate in `error_log.txt`, which is posted back to the PR as a sticky comment via `marocchino/sticky-pull-request-comment`. The job only fails if `fail_the_build=true` (set when enforcement is active and findings exist).

**Self-hosted runner selection**: jobs use a conditional `runs-on` that picks a per-org self-hosted runner only for **non-public** (private or internal) repos, and falls back to `ubuntu-26.04` for public repos or any other owner. For the `centreon` org: `centreon-ubuntu-26.04-slim` for `dependency-analysis.yml` and for pull request scans of `gitleaks-analysis.yml`, `centreon-ubuntu-26.04-small` for its full-history scans (`workflow_dispatch`); for the `quanta-computing` org: `quanta-security`. Keep the two expressions consistent when editing.

### The blocklists (`blacklist/compromised-packages-{npm,pypi}.txt`)

- Format: one `package_name:version` per line; `#` lines are comments. PyPI names are compared PEP 503 normalised, versions exactly as `uv.lock` writes them; a PyPI line that is not `name:version` (a trailing comment, `==`) fails the scan.
- Consumed by URL: `https://raw.githubusercontent.com/centreon/security-tools/main/blacklist/compromised-packages-npm.txt` and `…/compromised-packages-pypi.txt`. Adding a line here arms it everywhere on the next scan — keep the `name:version` format exact. Rename a list and the workflow line that fetches it in the same PR: consumers read both from `main`.
- Each file header documents the advisory sources to check when updating. The PyPI list only holds versions an OSV or GHSA advisory lists, with the advisory named above each entry.

## Conventions

- **GitHub Actions are pinned by full commit SHA** with a trailing `# vX.Y.Z` comment, not by tag. Keep this when bumping (Dependabot/Renovate do this automatically). Never replace a SHA pin with a floating tag.
- **Commit messages** follow Conventional Commits with project scopes seen in history: `ci(secu):`, `pipeline(secu):`, `chore(SECU):`, `fix(dependency-analysis):`, `build(deps):`.
- **CODEOWNERS** splits ownership: `@centreon/owners-pipelines` owns `.github/**`; `@centreon/owners-security` owns `.gitleaks*`, the pre-commit hook, and any `**/secu-*.yml`. Security-owned files need security-team review.

## Local secret scanning

The pre-commit hook requires `gitleaks` on PATH and runs `gitleaks detect --no-git`. Enable it with:

```sh
git config core.hooksPath .githooks
```

(Per the user's global rules: never bypass this hook with `--no-verify`.)
