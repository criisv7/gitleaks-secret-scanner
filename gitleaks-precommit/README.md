# gitleaks-secret-scanner

[![npm](https://img.shields.io/npm/v/gitleaks-secret-scanner.svg)](https://www.npmjs.com/package/gitleaks-secret-scanner)
[![npm downloads](https://img.shields.io/npm/dm/gitleaks-secret-scanner.svg)](https://www.npmjs.com/package/gitleaks-secret-scanner)
[![CI](https://github.com/criisv7/gitleaks-secret-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/criisv7/gitleaks-secret-scanner/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/gitleaks-secret-scanner.svg)](LICENSE)

Stop secrets before they reach git: pre-commit and pre-push hooks, pull request scans in any CI, and a guard for AI coding agents, all powered by the [Gitleaks](https://github.com/gitleaks/gitleaks) engine.

- **No install scripts, no runtime dependencies.** The gitleaks binary comes from a per-platform npm package or a one-time download, checked against SHA-256 checksums bundled in this package.
- **Scans what changed.** Staged lines for commits, the commits being pushed, or the final state of a pull request's files in CI. Base and head are detected on GitHub, GitLab, Bitbucket, Azure and Jenkins.
- **Reports for every tool.** SARIF, GitLab Secret Detection, JUnit, CSV, JSON and a self-contained HTML report. Secrets are redacted by default.
- **No telemetry, no silent network calls.** See [Network and privacy](#network-and-privacy).
- **Works where you do:** git hooks (husky, plain git, the pre-commit framework), a GitHub Action, a GitLab CI component, a guard for AI coding agents, and a [VS Code extension](https://github.com/criisv7/gitleaks-secret-scanner/tree/main/vscode-extension).

How it works under the hood, with diagrams: [docs/HOW-IT-WORKS.md](https://github.com/criisv7/gitleaks-secret-scanner/blob/main/docs/HOW-IT-WORKS.md).

> **3.0 is in beta.** Install it with `npm i -D gitleaks-secret-scanner@beta`. If you are upgrading from 2.x, read the [migration notes](CHANGELOG.md#migrating-from-2x).

## Contents

- [Quick start](#quick-start)
- [Scan modes](#scan-modes)
- [CI/CD](#cicd): [GitHub Actions](#github-actions), [GitLab CI](#gitlab-ci), [other CI](#other-ci)
- [Git hooks](#git-hooks): [husky](#husky), [plain git hooks](#plain-git-hooks), [pre-commit framework](#pre-commit-framework), [GUI git clients](#gui-git-clients), [removing the hooks](#removing-the-hooks)
- [AI coding agents](#ai-coding-agents)
- [VS Code](#vs-code)
- [Handling findings](#handling-findings)
- [Reports and output](#reports-and-output)
- [Configuration](#configuration)
- [The gitleaks engine](#the-gitleaks-engine)
- [Network and privacy](#network-and-privacy)
- [Performance](#performance)
- [Compared with other tools](#compared-with-other-tools)
- [Node.js API](#nodejs-api)
- [Troubleshooting](#troubleshooting)

## Quick start

```bash
npm install --save-dev gitleaks-secret-scanner@beta
npx gitleaks-secret-scanner --setup-husky   # scan staged changes on every commit
```

Run a scan by hand at any time:

```bash
npx gitleaks-secret-scanner                       # staged changes
npx gitleaks-secret-scanner --diff-mode history   # the whole repository history
npx gitleaks-secret-scanner --doctor              # check the setup
```

Exit codes: `0` no secrets, `1` secrets found, `2` error. A broken config is an error, never a silent pass.

## Scan modes

| `--diff-mode` | Scans | Use it for |
|---|---|---|
| `staged` (default) | lines added in staged changes | pre-commit hooks |
| `all` | lines added in all uncommitted changes: staged, unstaged and untracked (the index is not touched) | a check before you stage |
| `push` | commits about to be pushed (reads git's pre-push refs), including what merge commits add, octopus merges too (git 2.36+) | pre-push hooks |
| `ci` | the final state of files changed between base and head | pull/merge request pipelines |
| `history` | the whole history; `--depth <n>` limits it to the last n commits | audits, scheduled scans |
| `files` | whole files given after `--`, also outside a git repository (exit 2 if none of them exists) | editors, scripts, one-off checks |

The git-based modes (`staged`, `all`, `push`, `history`) also scan files git treats as binary (a NUL byte, or `-diff`/`binary` attributes), like `ci` and `files` do: gitleaks reads history with `--text --no-textconv --no-ext-diff`, so a large binary file in a diff is scanned as text.

```bash
npx gitleaks-secret-scanner --diff-mode files -- .env config/settings.json
```

**Why `ci` scans the final state:** it reports what the change leaves in the code, so a secret that was added and then removed between base and head is not reported. With squash merges such a secret never reaches the target branch. With merge commits or rebase merges, and on `push` events, the intermediate commits do land in the branch history, secret included. Use `history` mode (or `push` mode in a pre-push hook) when every commit must be clean; in CI it needs the full history (`fetch-depth: 0` on `actions/checkout`, `GIT_DEPTH: 0` in GitLab), and a shallow clone exits 2. A missing base commit is an error with a hint (2.x silently passed).

**Scan cache:** in `staged` and `all` modes, a change that was already scanned clean with the same engine, config and flags is not rescanned. The cache lives in `.git/` and stores only hashes. Findings are never cached. Turn it off with `--no-cache` or `GITLEAKS_NO_CACHE=1`.

## CI/CD

### GitHub Actions

```yaml
on: [pull_request, push]
permissions:
  contents: read
  security-events: write   # only for the SARIF upload
jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: criisv7/gitleaks-secret-scanner@v3.0.0-beta.1
        with:
          sarif: true
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: gitleaks-report.sarif
```

The action scans the pull request (or the pushed commits, final state, see [Why `ci` scans the final state](#scan-modes)), adds `::error` annotations on the changed lines, and writes a job summary with file, line and rule, never the secret. It needs no license key on personal or organization repositories. The default shallow checkout works: a missing base commit is fetched, and when the merge base is not in the shallow clone the scan runs `git fetch --unshallow origin` (exit 2 if that is not possible). In large repositories, `fetch-depth: 0` up front saves that extra fetch.

A push that has no previous commit (a new branch) is compared with the default branch. The first push of the default branch itself, and `schedule` or `workflow_dispatch` runs (they have no previous commit), have nothing to compare with: the scan stops with exit code 2 instead of passing. Use `mode: history` for those (with `fetch-depth: 0` on `actions/checkout`: history mode needs the full history and exits 2 in a shallow clone), or set `BASE_SHA`. Merge queue runs (`merge_group`) are compared with the queue's base commit (`merge_group.base_sha`), so a queue on a release branch scans only the queued changes.

| Input | Default | |
|---|---|---|
| `mode` | `ci` | `ci`, `history`, `all`, `staged`, `push`, `files` (`staged` and `all` scan only what earlier steps staged or changed in the checkout) |
| `sarif` / `html` | `false` | `true` (default file name), a path, or `false` |
| `config` / `baseline` | | paths |
| `gitleaks-version` | pinned | a version or `latest` |
| `args` | | extra CLI flags, e.g. `--redact=50` |
| `fail-on-findings` | `true` | `true`/`false` (also `yes`/`no`, `on`/`off`, `1`/`0`); anything else fails the step |
| `summary` | `true` | same as `fail-on-findings` |
| `working-directory` | `.` | |

Outputs: `findings` (count) and `exit-code`. Findings fail the step whenever `fail-on-findings` is `true`, even if the repository sets `"warnOnly": true` (then `exit-code` is `1` too). The action ignores `GITLEAKS_SKIP`, which is meant for git hooks; use the step's `if:` to skip a scan. Reports listed in the repository's `.gitleaksrc` are written as well (the action uses `--add-report`).

On `pull_request_target` the workflow runs on the base branch, so check out the pull request head before the scan; the action then scans the pull request's commits (`pull_request.head.sha`). Do not run the pull request's own code in such a job, as it has access to your secrets:

```yaml
on: pull_request_target
jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - uses: criisv7/gitleaks-secret-scanner@v3.0.0-beta.1
```

You can also call the CLI directly: `npx gitleaks-secret-scanner@beta --diff-mode ci`.

### GitLab CI

Include the component. Findings appear in the merge request security widget on GitLab tiers that show Secret Detection reports:

```yaml
include:
  - remote: https://raw.githubusercontent.com/criisv7/gitleaks-secret-scanner/v3.0.0-beta.1/templates/gitleaks-secret-scanner.yml
    inputs:
      stage: test
```

Inputs: `stage`, `job-name`, `version`, `image` (needs Node 18+ and git, default `node:22`), `mode` (`ci` or `history`), `args`, `merge-request-pipelines`, `allow-failure`. The job installs the scanner, and keeps the engine and npm caches, in a per-job folder outside the checkout (no GitLab `cache:`), so files committed in a merge request (a planted cache, an `.npmrc`) cannot choose the code that runs. The pinned engine comes from the platform package, so it is not downloaded. Findings fail the job unless `allow-failure` is `true`, even if the repository sets `"warnOnly": true`. Reports listed in the repository's `.gitleaksrc` are written as well (the job uses `--add-report gitlab`). The job ignores `GITLEAKS_SKIP`, which is meant for git hooks (it is often set pipeline-wide for `npm ci`), and fails if the Secret Detection report was not written; use `rules:` to skip the job.

A push pipeline on a new branch is compared with the default branch. A pipeline on the default branch with no previous commit (its first push, and scheduled or manually run pipelines) has nothing to compare with: the job stops with exit code 2 instead of passing. Use `mode: history` for those (for example a separate scheduled job, with `GIT_DEPTH: 0`: history mode needs the full history and exits 2 in a shallow clone), or set `BASE_SHA`.

The job runs in every branch pipeline, and in merge request pipelines when the project creates them, so a branch with an open merge request can be scanned twice. If your `workflow: rules` create merge request pipelines, set `merge-request-pipelines: true` to skip branch pipelines of branches with an open merge request. Leave it `false` with branch-only pipelines (for example GitLab's `Workflows/Branch-Pipelines` template): no merge request pipeline runs there, so pushes to the merge request's branch would never be scanned.

Or write the job yourself:

```yaml
secret-scan:
  image: node:22
  script:
    - npx --yes gitleaks-secret-scanner@beta --diff-mode ci --add-report gitlab
  artifacts:
    when: always
    reports:
      secret_detection: gl-secret-detection-report.json
```

`npx` runs in the checkout, so a merge request's `.npmrc` applies to it. Don't point `GITLEAKS_CACHE_DIR` or `npm_config_cache` inside `$CI_PROJECT_DIR`, or cache those folders: a merge request could commit a cached engine or npx install there.

### Other CI

`--diff-mode ci` reads the base and head from Bitbucket Pipelines, Azure Pipelines and Jenkins (multibranch pull requests via `CHANGE_TARGET`, or the Git plugin's `GIT_PREVIOUS_SUCCESSFUL_COMMIT` for branch builds). Pull request builds work as they are. Branch (push) builds on Bitbucket and Azure, and the first build of a Jenkins branch, have no base to compare with: they stop with exit code 2 until you set `BASE_SHA` or pass `--base` (for example `--base origin/main`, or `--base HEAD~1` for the last commit only). Anywhere else, pass them yourself:

```bash
npx gitleaks-secret-scanner --diff-mode ci --base origin/main --head HEAD
# or: BASE_SHA=... HEAD_SHA=... npx gitleaks-secret-scanner --diff-mode ci
```

`npx gitleaks-secret-scanner --doctor` shows what was detected.

## Git hooks

### husky

```bash
npx gitleaks-secret-scanner --setup-husky                    # pre-commit
npx gitleaks-secret-scanner --setup-husky --hook pre-push    # pre-push (scans the pushed commits)
```

This installs husky v9 if needed (with your package manager), adds the `prepare` script and writes the hook. In a monorepo where `package.json` is in a subfolder, the hook `cd`s into it in a subshell: `(cd "sub" && npx --no-install gitleaks-secret-scanner)`. Running it twice does not add a second line. It works in npm and yarn workspaces where husky is hoisted to the root. In a sub-folder project, a `prepare` of plain `husky` or husky 8's `cd .. && husky install <dir>/.husky` (which never installs that folder's hooks for teammates) is rewritten to `cd "<path to root>" && husky "<dir>/.husky"`; any other `prepare` gets it appended.

husky points `core.hooksPath` at `.husky/_`, so hooks you already have stop running: `.git/hooks/*`, a `core.hooksPath` folder or a global `core.hooksPath`. `--setup-husky` refuses (exit 2) when it finds any, unless you pass `--force`; call those hooks from `.husky/<hook>` instead. The list includes the root's husky hooks when you run it from a sub-folder project and the root already uses husky, the scanner's own hooks under other names (for example `.git/hooks/pre-push` from `--setup-git-hook --hook pre-push`), and any `.git/hooks` file that runs other commands next to the scanner. Only a hook that runs nothing but the scanner, under a name husky will also run, is left out. If husky's install was skipped (for example `HUSKY=0`) and `core.hooksPath` is unset, or set while `.husky/_` is missing, it fails with exit 2 instead of writing a hook that never runs.

**Yarn Plug'n'Play:** hooks and `npx` need `node_modules/.bin`. Set `nodeLinker: node-modules` in `.yarnrc.yml`, or use `--setup-git-hook --command "yarn gitleaks-secret-scanner"`.

### Plain git hooks

```bash
npx gitleaks-secret-scanner --setup-git-hook                  # .git/hooks/pre-commit
npx gitleaks-secret-scanner --setup-git-hook --hook pre-push
```

An existing hook is left alone unless you pass `--force`. A hook that already runs the scanner (including one written by 2.x, also when its line has shell operators, a pinned `@version`, npx options such as `-y`, env assignments in front such as `GITLEAKS_CONFIG=x npx gitleaks-secret-scanner`, or `npx -p gitleaks-secret-scanner@<ver> gitleaks-secret-scanner`) is upgraded in place, and its other commands are kept. Only the `npx [options] gitleaks-secret-scanner[@version]` prefix is replaced (in a monorepo sub-folder project with the scanner installed, by `npx --prefix "<folder>" --no-install gitleaks-secret-scanner`, since the arguments stay relative to the repository root): the arguments are kept as written, a trailing `\` continuation is joined onto the scanner line, and CRLF hooks keep their line ends. With `--force`, the shell tail after the scanner command (`&& npx lint-staged`, `|| exit 1`) is kept. Only a foreign hook is saved as `<hook>.backup` (then `<hook>.backup.1`, `.2`, … so an earlier backup is never overwritten). Use `--command "<cmd>"` to change what the hook runs. `--setup-git-hook` and `--doctor` follow `core.hooksPath` (including `~`). A global `core.hooksPath` (outside the repository) runs the hook in every repository, so `--setup-git-hook` needs `--force` there; a `core.hooksPath` set in the repository's local config is accepted. In a repository that uses husky, including a custom husky folder (`core.hooksPath=<dir>/_`), `--setup-git-hook` stops and points you to `--setup-husky`, so husky does not overwrite the hook.

Generated hooks run `npx --no-install gitleaks-secret-scanner` when the project depends on the scanner (a missing install fails the hook), and `npx --yes gitleaks-secret-scanner@<version>` in a plain repository with no dependency on it. Never a bare `npx gitleaks-secret-scanner`: when the package is missing, npx fetches whatever npm's `latest` is. Run from a monorepo sub-folder that has its own `package.json`, `--setup-git-hook` writes a `(cd "sub" && ...)` block, so that folder's installed version runs (upgraded 2.x lines use `npx --prefix` instead, see above).

**Pre-push:** the scanner reads the refs being pushed from stdin, so put it before any command that reads stdin (for example `git lfs pre-push "$@"`). With no ref lines on stdin it scans every unpushed branch and tag (`HEAD --branches --tags --not --remotes`), which can report secrets on local branches you are not pushing.

Generated pre-push hooks start the scanner with `GITLEAKS_PUSH_REMOTE="$1"`, the name of the remote being pushed to, so commits that remote already has are not scanned again. Hand-written or older pre-push hooks should pass it too: `GITLEAKS_PUSH_REMOTE="$1" npx --no-install gitleaks-secret-scanner --diff-mode push`. Without it, or when you push to a URL instead of a remote name, commits that any remote has are left out.

### pre-commit framework

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/criisv7/gitleaks-secret-scanner
    rev: v3.0.0-beta.1
    hooks:
      - id: gitleaks-secret-scanner        # files being committed, on commit
      - id: gitleaks-secret-scanner-push   # pushed commits: pre-commit install --hook-type pre-push
```

The commit hook scans the whole files pre-commit passes to it. On commit these are the staged files (pre-commit stashes unstaged changes first, so the staged content is what gets scanned). `pre-commit run --all-files` and pre-commit.ci scan every tracked file, and `pre-commit run --files <paths>` scans those files.

The push hook scans the first pushed ref and also every unpushed branch and tag (pre-commit passes only one ref), so a secret on an unrelated local branch can block a push.

### GUI git clients

GUI clients (GitHub Desktop, Sourcetree, VS Code's git panel, IntelliJ) often start hooks with a minimal `PATH` that does not contain `npx`. The generated hooks check for this and **fail closed**: the commit is stopped with the message `npx not found on PATH`, instead of silently skipping the scan.

To fix it, make Node visible to the GUI client:

- **macOS with nvm/fnm/volta:** start the client from a terminal (`open -a "GitHub Desktop"`), or add Node to the hook with `--command "PATH=\"$HOME/.volta/bin:$PATH\" npx --no-install gitleaks-secret-scanner"`.
- **husky:** put the `PATH` export in `~/.config/husky/init.sh`, which husky v9 sources before every hook.
- **Windows:** make sure Node's install folder is on the system `PATH`, not only in your shell profile.

Skip a single commit with `GITLEAKS_SKIP=1 git commit ...` (it prints a warning), or `git commit --no-verify`.

### Removing the hooks

Delete the `# gitleaks-secret-scanner` block (the marker line, the `npx` check and the scanner command) from `.husky/<hook>` or `.git/hooks/<hook>`, and delete the file if nothing else is left in it. Then run `npx --no-install gitleaks-secret-scanner --clean-all` to delete the cached engines, and uninstall the package.

## AI coding agents

Coding agents write files without going through `git commit`. The agent hook checks each file write and edit **before** it happens, and blocks it when it would add a secret. Claude Code is supported. Add this to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [{ "type": "command", "command": "npx --no-install gitleaks-secret-scanner --agent-hook claude" }]
      }
    ]
  }
}
```

That command is for a project that depends on the scanner. Anywhere else pin a version: `npx --yes gitleaks-secret-scanner@<version> --agent-hook claude`. Never use a bare `npx gitleaks-secret-scanner`: when the package is missing, npx fetches whatever npm's `latest` is.

A blocked edit returns exit code 2 with the file, line and rule (never the secret), so the agent can use an environment variable instead. The hook **fails closed**: an engine or config error, or a write payload it cannot read (including empty input), also blocks the edit (exit 2). It waits for the whole payload, however slowly it arrives. A `NotebookEdit` that deletes a cell (`edit_mode: "delete"`) adds nothing, so it is allowed. `GITLEAKS_SKIP=1` skips it.

Your `.gitleaks.toml` and `gitleaks:allow` comments apply. The hook loads `.gitleaks.toml` and `.gitleaksignore` from the repository of the file being written, as that repository's commit hook would; the scanner's own settings (`.gitleaksrc`) are still read from the agent's working folder. Secrets already in a file do not block an edit or a full-file write that keeps them; only new ones do. `.gitleaksignore` fingerprints apply to real lines of files inside the repository (an edit is applied to the current file before scanning); for snippets that are not a file in the repository, only `gitleaks:allow` works. The hook drops the engine's `--redact` from `additionalArgs`, so a secret replaced with a different one is still seen as new.

## VS Code

The [Gitleaks Secret Scanner extension](https://github.com/criisv7/gitleaks-secret-scanner/tree/main/vscode-extension) scans files as you save them, marks secrets in the Problems panel, and has quick fixes to add a `gitleaks:allow` comment or a `.gitleaksignore` entry. It uses this package from your workspace, so the editor, hooks and CI agree.

## Handling findings

When a real secret is found, **remove it and rotate it**. Once a secret has been committed or pushed, treat it as exposed.

For false positives, pick one:

| | How | Scope |
|---|---|---|
| Inline | add a `gitleaks:allow` comment on the line | that line |
| `.gitleaksignore` | add the finding's fingerprint (`--json` prints it) | that finding |
| Config | an `[allowlist]` in `.gitleaks.toml` (`npx gitleaks-secret-scanner --init`) | paths, patterns, rules |
| Baseline | `--create-baseline`, then `-b .gitleaks-baseline.json` | all current findings |

The baseline is for adopting the scanner in an existing repository: record today's findings once, commit the file, and from then on only new secrets fail. It stores a SHA-256 digest of each secret, never the secret itself, and still matches when the line moves. Only findings whose digest is in the baseline given with `-b` are skipped; the baseline file itself is scanned like any other file. An entry with a `Digest` matches only that secret. A native gitleaks report made with `--redact` has no digests, so its entries match only findings in their own commit (never in `staged` mode). `--create-baseline` refuses redacted findings: remove `--redact` from the gitleaks flags first.

```bash
npx gitleaks-secret-scanner --diff-mode history --create-baseline
npx gitleaks-secret-scanner -b .gitleaks-baseline.json
```

## Reports and output

```bash
npx gitleaks-secret-scanner --report sarif --report html=reports/secrets.html
npx gitleaks-secret-scanner --add-report gitlab                # plus the reports listed in .gitleaksrc
npx gitleaks-secret-scanner -f junit -r junit.xml          # 2.x style still works
npx gitleaks-secret-scanner --json                         # machine-readable result on stdout
npx gitleaks-secret-scanner --format github                # ::error annotations only
```

| Format | Default file | For |
|---|---|---|
| `sarif` | `gitleaks-report.sarif` | GitHub code scanning, IDEs |
| `gitlab` | `gl-secret-detection-report.json` | GitLab security widget (schema 15.0.7) |
| `junit` | `gitleaks-report.xml` | test report UIs |
| `html` | `gitleaks-report.html` | people: filterable, dark mode, no external assets |
| `csv` | `gitleaks-report.csv` | spreadsheets (formula injection safe) |
| `json` | `gitleaks-report.json` | scripts (gitleaks report format) |

SARIF results carry `partialFingerprints` (`secret/v1`) so code scanning can match a finding across runs. SARIF regions count columns in UTF-16 code units (`columnKind: utf16CodeUnits`); columns are left out when the source line cannot be read (for example a Node API call without `meta.root`). GitLab vulnerability ids changed formula during the beta, so existing ids in a GitLab project differ once.

`--report` replaces the `reports` listed in `.gitleaksrc` / `package.json`; `--add-report <format>[=path]` writes them too. Report paths from `.gitleaksrc` / `package.json` must stay inside the repository and outside `.git` (exit 2 otherwise). A symlink at a report or baseline path is replaced, never followed.

Reports and `--json` redact secrets. Use `--redact=<percent>` to show part of each secret, or `--include-secrets` to keep them. Console output never prints secrets.

`--format` controls stdout: `pretty` (default), `json`, `github` or `gitlab`. In GitHub Actions, annotations are added automatically. Turn them off with `--no-annotations`.

## Configuration

Settings are read in this order, first wins: command-line flags, environment variables, `.gitleaksrc` (strict JSON: no comments or trailing commas) in the repository root, then a `"gitleaks-secret-scanner"` key in `package.json`. For the gitleaks config this means `-c` beats `GITLEAKS_CONFIG`/`GITLEAKS_CONFIG_TOML`, which beat `configPath` (with a warning). Paths in `.gitleaksrc`/`package.json` are relative to the repository root. A `null` value means "not set". `--config`/`-c`, `--gitleaks-ignore-path`/`-i` and `--baseline-path`/`-b` in `additionalArgs` are read as `configPath`, `ignorePath` and `baselinePath` (relative to the repository root); they beat a `configPath` key, and `GITLEAKS_CONFIG` still beats both.

```json
{
  "diffMode": "staged",
  "version": "8.30.1",
  "configPath": ".gitleaks.toml",
  "baselinePath": ".gitleaks-baseline.json",
  "reports": ["sarif", { "format": "html", "path": "reports/secrets.html" }],
  "redactPercent": 100,
  "warnOnly": false,
  "format": "pretty",
  "cache": true,
  "additionalArgs": ["--max-target-megabytes", "5"]
}
```

Other keys: `ignorePath`, `includeSecrets`, `annotations`, and the 2.x keys `htmlReport`, `reportFormat`, `reportPath`. `base`, `head`, `depth`, `scanDepth`, `useSystemBinary` and `binaryPath` are ignored with a warning, so repository files cannot pick the scanned range or the executable: use `--base`/`--head` (or `BASE_SHA`/`HEAD_SHA`), `--depth`, `--use-system-binary` (or `GITLEAKS_USE_SYSTEM_BINARY=1`) and `GITLEAKS_BINARY`. Unknown keys produce a warning; a value of the wrong type (for example `"warnOnly": "false"`) is an error (exit 2). `--doctor`, `--version` and `--engine-version` still run and show it as a warning.

The gitleaks rules live in `.gitleaks.toml` (also `gitleaks.toml` or `.gitleaks/config.toml`). One that is a dangling symlink or a folder stops scans with exit 2, and `--doctor` reports it. `npx gitleaks-secret-scanner --init` creates one in the repository root that extends the default rules, and prints its path. Flags the wrapper does not know are passed to gitleaks, for example `--enable-rule aws-access-token` or `--max-decode-depth 3`. Flags that would change what is scanned (`--source`, `--log-opts`, `--no-git`, `--staged`, `--exit-code`) are managed by the wrapper. So are `--timeout` (ignored: it stops a scan silently), `--log-level` and the engine's `--redact`: the engine always runs with `--log-level=info --redact=0`, so `--log-level debug` or `trace` shows no engine debug output. The wrapper's `--redact=<percent>` still controls redaction in reports. Flags that take no value (`--warn-only`, `--json`, `--quiet`, `--no-cache`, `--force`, …) reject `--flag=value` with exit 2, so `--warn-only=false` cannot turn the option on. A short-flag cluster that contains `-s` (`-vs DIR`) or hides a wrapper flag that takes a value (`-vc file`) is an error too.

Config is read only from the repository root (or `-c`). A `.gitleaksrc`, `.gitleaks.toml` or `package.json` `"gitleaks-secret-scanner"` block in a sub-folder (2.x read the current folder) is ignored with a warning: move it to the root, or pass `-c sub/.gitleaks.toml`. A `.gitleaksrc` that cannot be read or parsed (including a dangling symlink) stops scans and the agent hook with exit 2; `--help` and `--version` only warn, and `--doctor` prints the warning, counts it as a problem and exits 2. A `package.json` that can be read but not parsed is an error only when it mentions `gitleaks-secret-scanner`; one that cannot be read at all (a dangling symlink, a folder) stops scans with exit 2 in any repository.

A relative `GITLEAKS_CONFIG` path, and a relative `[extend] path` inside the config, resolve from the repository root in every mode, so `staged`, `ci`, `files` and `--doctor` load the same rules.

| Environment variable | |
|---|---|
| `GITLEAKS_VERSION` | engine version, or `latest` |
| `GITLEAKS_BINARY` | use this gitleaks binary |
| `GITLEAKS_USE_SYSTEM_BINARY=1` | same as `--use-system-binary` |
| `GITLEAKS_DIFF_MODE` | default scan mode |
| `GITLEAKS_CACHE_DIR` | engine cache (default `~/.gitleaks-cache`) |
| `GITLEAKS_DOWNLOAD_BASE_URL` | mirror of the gitleaks GitHub releases; use `https://`. A plain `http://` mirror (other than `localhost`, `127.0.0.1`, `[::1]`) works only for versions with bundled checksums (the pinned default) |
| `GITLEAKS_HTTP_TIMEOUT_MS` | network idle timeout (default 30000) |
| `HTTPS_PROXY`, `NO_PROXY` | proxy, including `user:pass@` |
| `GITHUB_TOKEN` | only sent to `api.github.com`, for `latest` lookups |
| `GITLEAKS_NO_CACHE=1` | turn off the scan cache |
| `GITLEAKS_SKIP=1` | skip the scan with a warning (with `--json`, still prints a result: `"skipped": true` and no findings) |
| `GITLEAKS_CONFIG`, `GITLEAKS_CONFIG_TOML` | gitleaks' own config variables |
| `NO_COLOR`, `FORCE_COLOR`, `DEBUG=1` | output |

## The gitleaks engine

Each release pins a gitleaks version (8.30.1 for 3.0.0-beta.1) and bundles its SHA-256 checksums. The engine is found in this order:

1. `GITLEAKS_BINARY` (a `binaryPath` in `.gitleaksrc`/`package.json` is ignored: repository files cannot choose the executable), or gitleaks on `PATH` with `--use-system-binary` or `GITLEAKS_USE_SYSTEM_BINARY=1` (`useSystemBinary` in repository files is ignored too)
2. the `@gitleaks-secret-scanner/<platform>-<arch>` package that npm installs as an optional dependency (macOS, Linux and Windows on x64 and arm64, plus 32-bit Linux/Windows and Linux armv7). Linux armv6 (Raspberry Pi Zero/1) has no platform package, because the `linux-arm` package carries armv7: its armv6 engine is downloaded and checked against a bundled checksum
3. `~/.gitleaks-cache/v<version>/`, re-hashed on every use (about 20 ms)
4. a download from the gitleaks GitHub releases, checked against the bundled checksum

Other versions (`--gitleaks-version 8.24.0` or `latest`) are checked against the release's checksums file. A download that does not match is refused. CI tests run against gitleaks 8.18, 8.24 and the pinned version; from 8.19 the wrapper uses the `git`/`dir` commands.

```bash
npx gitleaks-secret-scanner --version          # wrapper and engine versions, no network
npx gitleaks-secret-scanner --install-only     # warm the cache, e.g. in a Docker build
npx gitleaks-secret-scanner --manage-versions --keep 1
npx gitleaks-secret-scanner dir ./build        # run any gitleaks command directly
```

## Network and privacy

- **No telemetry.** Nothing about you, your code or your findings is sent anywhere.
- **No install scripts.** `npm install` runs no code from this package.
- **Network access only to get the engine:** a download from GitHub releases (or your `GITLEAKS_DOWNLOAD_BASE_URL` mirror) when no platform package or cached copy exists, and an `api.github.com` lookup when you ask for `latest`. Scans themselves never use the network, except in `ci` mode when the base commit has to be fetched from your own git remote.
- `GITHUB_TOKEN` is only sent to `api.github.com`. Redirects from HTTPS to HTTP are refused.

## Performance

A 200-commit, 2,000-file repository with a typical commit staged (20 files, 1,000 added lines), on an Apple M4, gitleaks 8.30.1, median of 7 runs:

| Command | Time |
|---|---|
| `gitleaks git --staged` (raw engine) | 411 ms |
| `gitleaks-secret-scanner` (staged, first scan) | 598 ms |
| `gitleaks-secret-scanner` (staged, unchanged since the last scan) | 170 ms |
| `gitleaks git` (raw engine, full history) | 2.1 s |
| `gitleaks-secret-scanner --diff-mode history` | 2.2 s |

The wrapper adds about 0.2 s to a commit: starting Node, building the scan from git plumbing and re-hashing the engine. Reproduce it with `node scripts/bench.js` from a clone.

## Compared with other tools

| | gitleaks-secret-scanner | [gitleaks-action](https://github.com/gitleaks/gitleaks-action) | [secretlint](https://github.com/secretlint/secretlint) | [TruffleHog](https://github.com/trufflesecurity/trufflehog) | [ggshield](https://github.com/GitGuardian/ggshield) |
|---|---|---|---|---|---|
| Detection | gitleaks rules | gitleaks rules | secretlint rules | detectors that can check a secret is live | GitGuardian API |
| Install | npm, no install scripts | GitHub Action | npm | binary, Docker, brew | pip, brew |
| Account or key needed | no | license key for organizations (v2) | no | no | GitGuardian API key |
| Code leaves your machine | no | no (license check only) | no | only to verify secrets | yes, sent to the API |
| Commit and push hooks | husky, git, pre-commit | no | via lint-staged | git, pre-commit | git, pre-commit |
| PR scans in GitLab, Bitbucket, Azure, Jenkins | yes, auto-detected | GitHub only | files only | yes | yes |

Pick TruffleHog when you need to know which secrets are live, and ggshield if you already use GitGuardian. This package is for teams who want gitleaks' rules everywhere, from a laptop to any CI, without an account.

## Node.js API

```js
const { scan } = require("gitleaks-secret-scanner");

const result = await scan({ mode: "ci", base: "origin/main", reports: [{ format: "sarif" }] });
console.log(result.findings.length, result.suppressed, result.engine.version);
```

`scan()` returns findings with secrets intact; reports are redacted unless `includeSecrets` is set. Relative report paths resolve against `cwd`, and the returned `reportPaths` are absolute. Also exported: `writeReports` (its `meta.root` lets SARIF reports include columns), `writeBaseline`, `redactFindings`, `resolveEngine`, `detectCi`. TypeScript types are included. Requiring the package has no side effects.

## Troubleshooting

- **Start with `npx gitleaks-secret-scanner --doctor`.** It checks Node, git, the engine and its checksum, the cache, your config (by running gitleaks on it, including a `GITLEAKS_CONFIG` / `GITLEAKS_CONFIG_TOML` file), hooks, CI detection and proxy settings.
- **An engine error (exit 2):** a broken config or an engine flag without its value prints the engine's message and a hint about the config or flag to fix.
- **"No base commit" in CI:** pass `--base`, or check out with more history (`fetch-depth: 0`). On the first push of the default branch, and in scheduled or manual runs of it, there is no base: use `--diff-mode history` there.
- **Exit 2 from a `staged`, `all`, `push` or `history` scan with a git error:** git failed inside gitleaks, for example a partial clone whose remote is unreachable, or missing or corrupt objects. Fix the clone (`git fsck`, fetch the missing objects) and scan again.
- **Behind a proxy or offline:** set `HTTPS_PROXY`, use a mirror with `GITLEAKS_DOWNLOAD_BASE_URL`, or point `GITLEAKS_BINARY` at a gitleaks you installed.
- **Hook does nothing in a GUI client:** see [GUI git clients](#gui-git-clients).
- **A stack trace for a bug report:** `DEBUG=1 npx gitleaks-secret-scanner`.

## Credits

The scanning is done by [Gitleaks](https://github.com/gitleaks/gitleaks) by Zachary Rice (MIT). `npx gitleaks-secret-scanner --about` shows the details.

If this saves you from a leaked key, consider [sponsoring the project](https://github.com/sponsors/criisv7).

## License

MIT
