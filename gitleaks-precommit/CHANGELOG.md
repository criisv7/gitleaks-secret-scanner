# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.0.0-beta.1] - 2026-12-29

A rewrite focused on correctness, supply-chain safety and CI. Install with `npm i -D gitleaks-secret-scanner@beta`.

### Fixed (bugs present in 2.x)

These fixes were planned as a 2.1.2 hotfix; they ship in 3.0.0-beta.1 instead, so there is no 2.1.2. 2.x users get them by upgrading.

- **CI mode scanned only one file.** 2.x passed `--source` once per changed file and gitleaks kept only the last one, so pull request scans missed every other file. CI mode now scans the final state of all changed files, including names with spaces, quotes and unicode.
- **A broken gitleaks config passed silently.** gitleaks exits 1 both for "leaks found" and for config errors; 2.x treated both as findings or ignored them. Engine errors are now exit code 2 with the engine's message.
- **CI mode with no base commit passed silently.** It is now an error with a hint.
- **HTML report escaping did nothing**, so report content could inject markup. Everything is escaped and the report ships a strict Content-Security-Policy.
- **`-f sarif -r file` wrote JSON.** Report formats now match what was asked for.
- **Columns were off by one** after the first line of a file (gitleaks counts the newline), so SARIF regions, annotations and editor highlights pointed one character too far. Columns are now 1-based on every line, including the first added line of a change.

### Added
- **Scan modes:** `push` (commits being pushed, for pre-push hooks), `history --depth <n>`, and `files` (whole files after `--`, also outside git).
- **CI auto-detection** of base and head on GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure Pipelines and Jenkins; `--base`/`--head` and `BASE_SHA`/`HEAD_SHA` anywhere else. A shallow clone's missing base commit is fetched. Findings get commit, author and date from `git blame`.
- **GitHub Action** (`uses: criisv7/gitleaks-secret-scanner@v3.0.0-beta.1`) with annotations, a job summary, SARIF/HTML reports and `findings`/`exit-code` outputs. No license key.
- **GitLab CI/CD component** (`templates/gitleaks-secret-scanner.yml`) that publishes a Secret Detection report.
- **VS Code extension** (`vscode-extension/`): scan on save, diagnostics on the exact characters, quick fixes for `gitleaks:allow` and `.gitleaksignore`.
- **pre-commit framework hooks** (`.pre-commit-hooks.yaml`): `gitleaks-secret-scanner` and `gitleaks-secret-scanner-push`.
- **AI coding agent hook:** `--agent-hook claude` blocks Claude Code file writes and edits that would add a secret, before they happen.
- **Reports:** `--report <format>[=path]` (repeatable) for json, csv, junit, sarif, html and gitlab (Secret Detection schema 15.0.7). `--gitlab-report`, `--redact=<pct>`, `--include-secrets`.
- **Stdout formats:** `--format pretty|json|github|gitlab`, `--json`. GitHub Actions annotations are automatic (`--no-annotations` turns them off).
- **Baselines:** `--create-baseline [path]` and `-b <path>`. They store a SHA-256 digest of each secret, never the secret, and still match when lines move.
- **Scan cache** for `staged` and `all` modes: changes already scanned clean with the same engine, config and flags are skipped. Findings are never cached. `--no-cache` or `GITLEAKS_NO_CACHE=1` turns it off.
- **Per-platform engine packages** (`@gitleaks-secret-scanner/<platform>-<arch>`) installed as optional dependencies, so most installs need no download at all.
- **Setup:** `--setup-git-hook` for plain `.git/hooks` (`--force` keeps a `.backup`), `--hook pre-push`, `--command`, and `--init` to create a `.gitleaks.toml` that extends the default rules.
- **`--doctor`** checks Node, git, the engine checksum, cache, config (by running gitleaks on it), hooks, CI detection and proxy settings.
- **`--version`** shows the wrapper and engine versions without network access.
- **Hooks fail closed when `npx` is missing** from a GUI git client's `PATH`, with a link to the fix.
- **Network:** `HTTPS_PROXY` (with credentials) and `NO_PROXY`, `GITLEAKS_DOWNLOAD_BASE_URL` mirrors, `GITLEAKS_HTTP_TIMEOUT_MS`. A stalled network can no longer hang a commit.
- **Node.js API** without side effects on `require`, with TypeScript types: `scan`, `writeReports`, `writeBaseline`, `redactFindings`, `resolveEngine`, `detectCi`.
- `GITLEAKS_SKIP=1` skips a scan with a warning.
- `--add-report <format>[=path]`: like `--report`, but keeps the reports listed in `.gitleaksrc` / `package.json` instead of replacing them.
- `GITLEAKS_USE_SYSTEM_BINARY=1` does what `--use-system-binary` does.
- Test suite (unit, integration against the real engine, CLI and hook end-to-end, installer, action) running on Linux, macOS and Windows with Node 18, 20 and 22, plus older gitleaks engines.

### Changed
- **`--diff-mode all` scans only the lines added** in staged, unstaged and untracked changes (without touching the index). 2.x scanned every unstaged and untracked file whole, so a secret already committed in a file you then modify elsewhere was reported; 3.0 does not report it. Use `--diff-mode files -- <paths>` to scan whole files.
- **The GitHub Action and the GitLab component use `--add-report`**, so the reports listed in a repository's `.gitleaksrc` / `package.json` are written too (they were dropped).
- **The engine is pinned and checksum-verified.** Each release pins a gitleaks version (8.30.1) and bundles the SHA-256 checksums of its release assets and binaries. Cached binaries are re-hashed on every use; a tampered or truncated download is refused. Other versions are checked against the release's checksums file.
- **No install scripts and no runtime dependencies.** `postinstall`/`preuninstall` are gone, and so are axios, fs-extra, tar, unzipper and toml.
- **Reports redact secrets by default.**
- **`.gitleaksrc` / `package.json` values are type-checked.** A wrong type or range (`"warnOnly": "false"`, a negative `redactPercent`, an unknown `diffMode`) is an error (exit 2) naming the key, instead of silently changing behaviour.
- **Stray arguments are an error** (exit 2) instead of being passed to gitleaks: use `--redact=50`, and `--diff-mode files -- <paths>` for files. Values after engine flags (`--log-level debug`) and engine subcommands still pass through.
- **gitleaks versions must be plain `x.y.z`** (optionally `v`-prefixed) or `latest`, from every source.
- **The pre-commit framework hook scans whole files** that pre-commit passes (the staged files on commit), so `pre-commit run --all-files`, `--files` and pre-commit.ci really scan. A staged file that already holds an old, un-ignored secret now blocks the commit.
- **The AI agent hook fails closed:** engine or config errors and unreadable write payloads block the edit (exit 2). `GITLEAKS_SKIP=1` skips it. `.gitleaksignore` entries match real file lines (edits are applied to the file before scanning) and never apply to files outside the repository; secrets already in a file no longer block unrelated edits.
- **GitHub Action yes/no inputs are strict:** `fail-on-findings` and `summary` accept true/false, yes/no, on/off, 1/0; anything else fails the step. `sarif`/`html` accept false/no/off/0 to disable.
- **`--init` writes `.gitleaks.toml` to the repository root**; `--setup-git-hook` and `--doctor` use the hooks folder git really runs (`core.hooksPath`, including `~`); `--setup-git-hook --force` rewrites the scanner's own hook.
- `HTTPS_PROXY=host:port` is read as `http://host:port`; an invalid proxy value is an error naming the variable.
- Merge commits are scanned in `push` and `history` modes (git 2.36+, `--diff-merges=remerge`). Octopus merges (3+ parents), which git cannot remerge, are scanned against their first parent for secrets that no parent already had.
- Relative `GITLEAKS_CONFIG` and `[extend] path` values resolve from the repository root in every mode, so `ci` and `files` modes (and `--doctor`'s config check) load the same config as `staged`. A relative `GITLEAKS_BINARY` resolves from the current folder.
- `GITLEAKS_CONFIG` / `GITLEAKS_CONFIG_TOML` take precedence over a `.gitleaksrc` / `package.json` `configPath` (with a warning), as documented; `-c` still wins.
- `null` in `.gitleaksrc` / `package.json` means "not set". `--doctor`, `--version` and `--engine-version` report invalid values as warnings instead of refusing to run.
- The AI agent hook waits for its whole input and blocks on empty input. A `Write` that keeps a secret already in the file is allowed, as the same change through `Edit` is.
- `--setup-git-hook --force` never overwrites an earlier backup (`<hook>.backup.1`, `.backup.2`, ...).
- GitLab vulnerability ids and SARIF `partialFingerprints` tell apart two secrets on the same line; SARIF `artifactLocation.uri` is URI-encoded (`cfg#prod.env`, `my 100%.env`).
- In `files` mode, outside-repo files that share a name are all scanned and shown by full path, and naming only missing files is an error (exit 2).
- README: Bitbucket and Azure branch builds, and the first build of a Jenkins branch, need `BASE_SHA` or `--base` in `ci` mode (they stop with exit code 2 otherwise).
- Relative paths in `.gitleaksrc` / `package.json` (`configPath`, `ignorePath`, `baselinePath`, report paths) resolve against the folder holding that file, so they work from sub-folders; CLI paths stay relative to the current folder.
- A gitleaks error (broken config, an engine flag without its value) is reported as a config or flag problem with a hint, instead of "Unexpected error ... report it". The exit code is still 2.
- A `.gitleaksrc` / `package.json` saved with a byte-order mark (UTF-8 or UTF-16, as PowerShell 5.1 and older Notepad write) is read instead of being skipped.
- `--setup-husky` and `--setup-git-hook --force` upgrade a 2.x hook in place: the scanner line keeps its position and indentation (inside `if`/`fi`, a function or a `case` branch), and every other command in the hook keeps running. `--setup-git-hook --force` no longer moves a 2.x hook's other commands into `.backup`.
- Generated hooks run `npx --no-install gitleaks-secret-scanner` when the project depends on the scanner (a missing install fails the hook), and `npx --yes gitleaks-secret-scanner@<this version>` anywhere else. A bare `npx gitleaks-secret-scanner` silently downloaded npm's `latest` (2.1.1) in plain repositories, Yarn Plug'n'Play projects or after an uninstall, which let pushes and agent edits with secrets through. A monorepo `cd` runs in a subshell.
- `--setup-git-hook` run from a sub-folder npm project (monorepo) makes the hook `cd` there, so the installed version runs instead of one npx downloads.
- `--setup-husky` in a Yarn Plug'n'Play project explains that husky and npx need `node_modules` (`nodeLinker: node-modules`) instead of saying husky is not installed, and the install hint names your package manager.
- `--config`/`-c`, `--gitleaks-ignore-path`/`-i` and `--baseline-path`/`-b` in `.gitleaksrc` `additionalArgs` are read as `configPath`, `ignorePath` and `baselinePath` (relative to the repository root). The scan cache follows edits to that config, and `files`, `ci`, pre-commit framework and agent-hook scans load it instead of exiting 2.
- Pre-push with no ref lines on stdin (an earlier `git lfs pre-push "$@"` in the hook read them) scans every unpushed branch and tag, not only `HEAD`, so pushing another branch is checked.
- JUnit reports keep emoji and other non-BMP characters in file names and messages.
- `--diff-mode ci` on the first push of the default branch (GitHub `before` or GitLab `CI_COMMIT_BEFORE_SHA` all zeros), and in GitLab scheduled or manual pipelines on it, stops with exit 2 and a hint (`BASE_SHA` or `--diff-mode history`). The fallback base, `origin/<default branch>`, was the head itself, so the scan logged "nothing to scan" and passed: the GitHub Action and the GitLab component never scanned that code.
- GitHub merge queue (`merge_group`) runs are compared with `merge_group.base_sha`, not the default branch, so a queue on a release branch no longer fails on secrets already on that branch. `--doctor` reports the kind as `merge_group`.
- A `.gitleaksrc`, `.gitleaks.toml` or `package.json` `"gitleaks-secret-scanner"` block in a sub-folder between the current folder and the repository root is reported with a warning: 3.x reads config only from the root (2.x read the current folder).
- `--doctor` checks the config in `GITLEAKS_CONFIG` / `GITLEAKS_CONFIG_TOML` by running gitleaks on it, instead of reporting the default rules.
- `--setup-husky` upgrades a 2.x hook to the current block (with the `npx` PATH check), keeping its command, and `--force` rewrites the scanner's own block. It runs husky's JavaScript entry without a shell, so projects in folders with spaces work on Windows.
- `--diff-mode all` works with `core.autocrlf=true` + `core.safecrlf=true` (it stopped with "Unexpected error" on mixed line endings).
- Linux armv6 (Raspberry Pi Zero/1) gets the armv6 engine, verified against a bundled SHA-256, instead of the armv7 one that dies with SIGILL.
- An engine binary cached by 2.x that matches the bundled SHA-256 is reused (and marked verified) instead of downloaded again, so offline upgrades keep working.
- `history`, `push` and `ci` scans with many findings look up source lines, merges and blame in batches: one git process instead of two per finding.
- `ci` mode handles changes of any size: blobs are written in bounded chunks and large ones are streamed to disk (it stopped at 1 GiB with an empty "git cat-file failed" error). `files` mode copies files instead of loading them all into memory.
- An interrupted scan (Ctrl-C, SIGTERM, a cancelled CI job, an editor or agent timeout) removes its temporary copies of the scanned files and stops the engine. A temp folder that cannot be deleted (a Windows antivirus lock) no longer crashes the scan.
- The Node.js API's `scan({ cwd, reports })` writes relative report paths under `cwd`, like every other path option, and returns absolute `reportPaths`.
- `index.d.ts` no longer needs `@types/node`.
- A 2.x hook line with shell operators (`npx gitleaks-secret-scanner || exit 1`, a trailing `&&`) keeps them when upgraded, so `|| exit 1` still blocks the commit and a trailing `&&` is no longer a syntax error. Only the package spec is swapped: the scanner's arguments keep their exact text and folder, so redirects (`2>&1`), `"$(git rev-parse --show-toplevel)/..."` and root-relative paths (`--config web/rules.toml`) still work. In a monorepo the sub-folder install is reached with `npx --prefix "<folder>" --no-install` instead of a `cd`, which made root-relative arguments resolve from the sub-folder and blocked every commit. A trailing `\` continuation is joined onto the scanner line; a backslash at the end of a comment (or inside single quotes) is not a continuation, so the next command no longer disappears into the comment. A pinned 2.x line (`npx gitleaks-secret-scanner@2.1.1`, `npx -p gitleaks-secret-scanner@2.1.1 gitleaks-secret-scanner`), one with npx options (`npx -y ...`) or one with env assignments in front (`GITLEAKS_CONFIG=... npx gitleaks-secret-scanner`) becomes this version's pinned command (assignments kept) instead of being left in place next to a second block. CRLF hooks (Windows checkouts) are upgraded with their line ends kept instead of stopping with "Unexpected error".
- `--setup-husky --force` and `--setup-git-hook --force` keep the shell tail after the scanner command (`&& npx lint-staged`, `|| exit 1`) when they rewrite the scanner's block; they dropped it, and left a continued argument line behind as a command of its own.
- `--setup-husky` in a sub-folder project replaces a `prepare` script that never installs that folder's hooks for teammates (`husky`, husky 8's `cd .. && husky install web/.husky`) with `cd ".." && husky "web/.husky"`, and appends it to any other script; any `prepare` that mentioned husky was accepted, so fresh clones ran without the scanner.
- `--setup-husky` refuses (without `--force`) when husky's `core.hooksPath` would silently stop hooks that run today (`.git/hooks/*`, a `core.hooksPath` folder such as `.githooks`, a global hooks path, or the root's own husky hooks when run from a sub-folder project); with `--force` it lists them. Only a hook that runs nothing but the scanner, under a name husky will also run, is left out: the scanner's own `.git/hooks/pre-push`, and a hook that runs other commands next to the scanner, are listed.
- `--setup-husky` finds husky hoisted to a workspace root's `node_modules` (npm/yarn workspaces) instead of running `npm install` in the workspace and then saying husky is not installed.
- `--setup-husky` stops with exit 2 when husky skipped its install (`HUSKY=0`, no `.git`, a git config error) and shows husky's message, instead of reporting success for a hook git never runs. This includes a `core.hooksPath` that is still set while `.husky/_` is gone (`git clean -fdx`).
- `--setup-git-hook` recognises husky with a custom folder (`core.hooksPath=<dir>/_`) and points to `--setup-husky` instead of overwriting husky's generated wrapper with `--force`.
- A hook comment that only starts with `# gitleaks-secret-scanner` no longer counts as an installed hook: setup no longer says "Already configured" (even with `--force`) and `--doctor` no longer reports "Git hook installed".
- `--doctor` counts an unparsable or mistyped `.gitleaksrc` / `package.json` config (and an invalid `diffMode` or `format`) as a problem (exit 2) instead of printing "gitleaks default rules" and "All checks passed" for a setup on which every scan stops.
- `history --depth <n>` on an unborn branch (a new repository, `git checkout --orphan`) reports nothing to scan (exit 0) instead of a git failure with a `git fsck` hint.
- SARIF regions use UTF-16 columns (`columnKind: utf16CodeUnits`), converted from the source line, so code-scanning highlights are no longer shifted on lines with non-ASCII text. Columns are left out when the line cannot be read.
- With `GITLEAKS_SKIP=1`, `--json` and `--format gitlab` still print a valid document (`"skipped": true`, no findings), so the VS Code extension no longer shows "Unexpected end of JSON input".
- An `.gitleaksrc` report path under a dangling symlinked folder, or one that cannot be written, is reported as a path problem (exit 2) instead of "Unexpected error ... report it".
- A sub-folder whose name starts with `..` (`..pkg`) gets the sub-folder config warning.
- A folder named `.gitleaks.toml`, `gitleaks.toml` or `.gitleaks/config.toml` is a config error (exit 2) for scans and a problem in `--doctor`, and `--init` refuses it, instead of "Unexpected error: EISDIR ... report it".
- Scans work when git hands the hook a relative `GIT_DIR` (`git --git-dir=.git commit`); every git-based scan failed with "not a git repository".
- On git older than 2.31, `git -c <anything> commit` no longer blocks every commit with "bogus format in GIT_CONFIG_PARAMETERS".
- `--diff-mode ci` after a force-push or rebase scans from the real merge base. Fetching the old base with `--depth=1` made it a shallow root even in a full clone, so ci mode diffed the old tip against the new one and skipped a secret both contained. A full clone now fetches a missing base with its history; a shallow clone is unshallowed (`git fetch --unshallow`) when the merge base is not in it. Bases that share no history with head scan every file in head instead of diffing the two tips.
- `--diff-mode history` in a shallow clone stops with exit 2 and a hint (`fetch-depth: 0`, `GIT_DEPTH: 0`, `git fetch --unshallow`, or `--depth <n>`). It printed "Scanning full history" and passed after reading only the commits the clone had (1 with actions/checkout's default, 20 with GitLab's).
- Pre-push hooks pass the remote's name (`GITLEAKS_PUSH_REMOTE="$1"`), and pushes skip only commits that remote already has. Commits on another remote (a private mirror, a fork's upstream) were skipped when pushed to a new one. The pre-commit framework's `PRE_COMMIT_REMOTE_NAME` is used the same way. Re-run `--setup-husky --force` / `--setup-git-hook --force` to update an existing pre-push hook.
- The pre-commit framework's pre-push hook also scans every unpushed branch and tag: pre-commit passes only the first pushed ref, so the other refs of `git push origin main feat` went through unscanned.
- `--diff-mode all` works in a sparse checkout with untracked files outside the cone (git 2.34+); it stopped with "Unexpected error ... report it".
- `files` mode and the AI agent hook scan paths under a `.git` folder (`.git/config`, a nested repository's files). gitleaks skips `.git` folders, so they passed unread.
- `--setup-husky` puts the scanner block before an existing hook's first top-level `exit` or `exec <command>` instead of after it, where it never ran while setup and `--doctor` reported it installed.
- `--setup-husky` in a husky 4-8 project (`core.hooksPath=.husky`) upgrades it instead of refusing because `.husky/pre-commit` "would stop running".
- `--setup-git-hook` refuses (without `--force`) a global `core.hooksPath` outside the repository, where its repository-specific block (`cd web`, `npx --no-install`) broke commits in every other repository. With `--force` it writes a block that works anywhere (no `cd`, the pinned `npx` version).
- The AI agent hook applies the `.gitleaks.toml` of the repository the file is written into, not the one of the agent's working folder, so custom rules of another repository (an added folder, a sibling checkout) are enforced.
- Overwriting an existing report keeps its file mode, so a report locked to `0600` for `--include-secrets` no longer becomes world-readable.
- The GitLab component scans branch pipelines of branches with an open merge request again. It skipped them in favour of a merge request pipeline, which projects with branch-only workflows (GitLab's `Workflows/Branch-Pipelines`) never create, so pushes to a merge request's branch went unscanned until the merge. Set the new `merge-request-pipelines: true` input to skip those branch pipelines when your workflow does run merge request pipelines.
- The release workflow refuses a tag when the GitLab component's `version` default or the README / `.pre-commit-hooks.yaml` pins name another version, so `@3` can no longer ship a component that installs the previous release.

### Security
- **A repository can no longer choose the executable.** `binaryPath` in `.gitleaksrc` / `package.json` is ignored with a warning (use `GITLEAKS_BINARY`), and a crafted `version` such as `8.30.1/../../x` can no longer point outside the cache to a binary committed in the repo.
- Cached binaries are always checked against the bundled SHA-256 when one exists. Installs made with `GITLEAKS_SKIP_CHECKSUM=1` are marked unverified and re-downloaded with verification once the variable is unset.
- `--diff-mode ci` can't be blinded by a file name containing a newline; any unexpected git response is an engine error (exit 2).
- In `files` mode a scanned file named `.gitleaks.toml` can never become the engine config, and in `files` and `ci` modes (and the agent hook) a scanned `.gitleaksignore` can never become the engine's ignore list.
- `--diff-mode ci` scans paths that differ only in case or Unicode normalisation (`Secret.txt` / `secret.txt`) separately, so on macOS and Windows runners one can no longer overwrite and hide the other.
- In `files` mode, the repository's `.gitleaksignore` and baseline never suppress findings in files outside the repository.
- A secret in a file named `.gitleaks-baseline.json` is reported. Only digests recorded in the baseline in use (`-b`) are skipped there.
- A short-flag cluster that hides the managed `-s` (`-vs DIR`) is an error on the command line and is dropped from `additionalArgs`.
- Flags that take no value reject one: `--warn-only=false` and `--include-secrets=false` are errors (exit 2) instead of turning the option on.
- An out-of-range `redactPercent` passed to the Node.js API redacts the whole secret instead of writing it raw.
- The scan cache is invalidated when an extended config (`[extend] path`, `extend.path` or `extend = { path = ... }`) or the `GITLEAKS_CONFIG` file changes, and a staged rename is never cached as a clean new file.
- Control and bidi characters in file names, authors and rule text are escaped in terminal output, GitHub annotations and the Action job summary (Markdown/HTML injection).
- On `pull_request_target` the Action scans the PR head instead of the base branch.
- A repository's `"warnOnly": true` can no longer turn the Action (`fail-on-findings: true`) or the GitLab component (`allow-failure: false`) green while secrets are found; the Action's `exit-code` output is `1` whenever there are findings.
- The Action ignores `GITLEAKS_SKIP=1` (meant for git hooks, often set workflow-wide), so a step can no longer report "No secrets found" without scanning. Use the step's `if:` to skip it.
- The GitLab component ignores `GITLEAKS_SKIP=1` too, and fails when the Secret Detection report was not written. A pipeline-wide `GITLEAKS_SKIP=1` made the job pass without scanning. Use `rules:` to skip the job.
- The GitLab component's `mode` input offers only `ci` and `history`. `all` scans uncommitted changes, which a fresh CI checkout never has, so the job wrote an empty report and passed even when the merge request added a secret.
- The VS Code extension no longer writes the reports listed in a repository's `.gitleaksrc` / `package.json` on every save, which overwrote CI or hook reports with a one-file scan (raw secrets with `includeSecrets`).
- The VS Code extension runs the CLI without a shell, so file names can't inject commands.
- `GITHUB_TOKEN` is only sent to `api.github.com`; HTTPS-to-HTTP redirects are refused.
- CSV reports are safe against formula injection; the HTML report runs one hashed inline script under a strict CSP.
- Console output never prints secrets, and the gitleaks engine's own stdout (which can contain them with `-v`) is never shown.
- `base` and `head` in `.gitleaksrc` / `package.json` are ignored with a warning, so a pull request can no longer point `--diff-mode ci` at an empty range (`"base": "HEAD"`) and pass. Use `--base`/`--head` or `BASE_SHA`/`HEAD_SHA`.
- `depth` (and the 2.x `scanDepth`) in `.gitleaksrc` / `package.json` are ignored with a warning, so a pushed `{"depth": 1}` can no longer stop a `history` scan before earlier commits of the same push. Use `--depth`.
- A `.gitleaksrc` that cannot be read or parsed (a trailing comma, a comment, no read permission), or a broken `package.json` that mentions `gitleaks-secret-scanner`, is an error (exit 2) for scans and the agent hook instead of being skipped with a warning, which dropped its `configPath` rules and passed. `--doctor`, `--help` and `--version` still only warn.
- `staged`, `all`, `push` and `history` scans exit 2 when git fails inside gitleaks (missing or corrupt objects, a partial clone whose remote is unreachable). gitleaks logged the error, scanned 0 commits and exited 0, so the scan printed "No secrets found".
- `--diff-mode ci` looks files up by their raw bytes: two file names that are not valid UTF-8 (`cfg\xfe.txt`, `cfg\xff.txt`) decoded to the same text, and one of them was never scanned.
- The AI agent hook drops the engine's `--redact` from `additionalArgs`: every secret then read "REDACTED", so replacing a secret with a different one looked like keeping it and was allowed.
- Baseline entries with a digest match only that secret, and every scan neutralises the engine's `--redact` (reports redact secrets themselves). With `--redact` in `additionalArgs`, every finding read "REDACTED" and matched baseline entries by file, rule and line, so a different secret on a baselined line was suppressed; `--create-baseline` wrote `"Digest": null`, and now refuses to. An entry without a digest (a native report made with `--redact`) matches only findings of its own commit.
- The engine's `--timeout` is ignored and it always logs at info level: `--timeout` stopped reading silently and reported a clean scan, `--log-level fatal` hid the failed-git-read check (exit 0 instead of 2), and `--log-level debug`/`trace` with `--verbose` printed raw secrets (including `gitleaks:allow` ones).
- Secrets of findings hidden by `.gitleaksignore` or the baseline are redacted in the JSON/CSV reports and `--json` output when another finding's commit `Message` quotes them.
- Credentials in `GITLEAKS_DOWNLOAD_BASE_URL` or a malformed `HTTPS_PROXY` are masked in `--doctor` and in download errors.
- A plain-`http://` download mirror (other than localhost) can no longer install a gitleaks version without bundled checksums: the archive and the checksums file it was checked against both came over unauthenticated HTTP. The log says which checksums file was used.
- `useSystemBinary` in `.gitleaksrc` / `package.json` is ignored with a warning, like `binaryPath`: under `npx` a repository could otherwise supply the `gitleaks` on `PATH`. Use `--use-system-binary` or `GITLEAKS_USE_SYSTEM_BINARY=1`.
- Report and baseline files are written through a temporary file renamed into place, so a symlink committed at the report path is replaced, never followed. Report paths from `.gitleaksrc` / `package.json` must stay inside the repository (exit 2 otherwise).
- `--report-path`/`-r` and `--report-format`/`-f` in `additionalArgs` are ignored with a warning: they redirected the engine's own unredacted report into the repository.
- Config warnings and error messages escape control characters, and no printed line can start a GitHub Actions workflow command (`::stop-commands::`, `::error::`), whether it comes from a `.gitleaksrc` key or a file name.
- `--diff-mode ci` and `files` also scan separately paths that only the filesystem folds together (`ſecrets.env` / `secrets.env`), and files are created exclusively, so one can never overwrite and hide another.
- The AI agent hook exits 2 (blocks the edit) on any unexpected error; exit 1 would let the edit through.
- The GitLab component installs the scanner, and keeps the engine and npm caches, in a per-job folder outside the checkout and no longer uses a GitLab `cache:`. A merge request could commit `.gitleaks-cache/v<version>/` with its own verification marker (plus a `.gitleaksrc` `version`), or an npx install under `.npm/_npx/` or an `.npmrc`, and choose the code that ran as the scanner, which then also poisoned the shared cache for other merge requests.
- gitleaks reads history with git's output pinned (`color.ui=never`, `diff.noprefix=false`, `a/`/`b/` prefixes, full commit ids, default log format). With `color.ui=always` in a user's git config, `staged`, `all`, `push` and `history` scans found nothing, exited 0 and cached the change as clean; with `diff.noprefix=true` findings lost their first folder, so an anchored allowlist path (`^tests/fixtures/`) hid a secret in `deploy/tests/fixtures/`. With `log.showRoot=false`, `history` scans skipped the first commit's diff and missed its secrets; `log.showRoot` is now pinned too. A new test runs every git-based mode under 24 such settings, one at a time and all together. The settings also reach git older than 2.31 (Debian bullseye), which ignores `GIT_CONFIG_COUNT`, where `color.ui=always` still hid every secret.
- `staged`, `all`, `push` and `history` scans read files that git treats as binary (a NUL byte, or `-diff`/`binary` from a user's `core.attributesFile` or `.git/info/attributes`, such as `*.min.js -diff`): git printed "Binary files differ" instead of their content, so those modes found nothing where `ci` and `files` found the secret.
- Report paths from `.gitleaksrc` / `package.json` may not point into `.git` (the git dir and common dir included): a committed `{"reports":["json=.git/hooks/pre-commit"]}` replaced the scanner's own hook with a non-executable file on the first clean scan, so later commits went through unscanned, and `csv=.git/config` broke git.
- `--setup-husky` refuses a `.husky/<hook>` symlink (or a symlinked `.husky`) that points outside the repository or into `.git`, so a cloned repository can no longer make it append to, and chmod 755, a file such as `~/.bashrc` or `.git/config`. The check runs before husky does, so husky no longer writes its `_` folder through the symlink and `core.hooksPath` and `package.json` stay unchanged. It also refuses a symlink (or any non-regular file) inside `.husky/_`, which husky overwrote with its runner text (`_/h`, `_/pre-commit`, `_/.gitignore`), destroying the file it pointed to. Appending to an existing hook only adds execute bits where read bits are set.
- `--init` refuses a `.gitleaks.toml` symlink, dangling or not, even with `--force`, so a cloned repository can no longer make it create or overwrite a file outside the repository.
- A dangling `.gitleaksrc` (or `package.json`) symlink stops scans (exit 2) like any unreadable config, instead of being skipped so the scan ran with the default rules. So does a dangling `.gitleaks.toml` (`gitleaks.toml`, `.gitleaks/config.toml`), which `--doctor` reported as "gitleaks default rules" while secrets matching its custom rules went through.
- JSON and CSV reports and `--json` output redact the secret in the commit `Message` too (as in `Match`), not only in `Secret`. Every finding's secret is redacted in every finding, so in a commit with two secrets whose message quotes one, the other finding's `Message` no longer carries it raw.
- The AI agent hook blocks a `Write`/`Edit`/`MultiEdit`/`NotebookEdit` payload it cannot read (no `file_path`, `content`/`new_string`/`new_source` not a string, `edits` not an array, `tool_input` not an object), as documented, instead of allowing it unscanned. Deleting a notebook cell is still allowed.

### Migrating from 2.x

Most projects only need `npm i -D gitleaks-secret-scanner@beta`. Check these:

| 2.x | 3.0 | What to do |
|---|---|---|
| CI mode with no detectable base passed | exit code 2 | pass `--base`, set `BASE_SHA`, or check out with more history |
| Reports contained raw secrets | redacted | add `--include-secrets` if you really need them |
| `--help` printed gitleaks' help | prints this tool's help | use `--engine-help` for gitleaks' help |
| `-v` was passed to gitleaks | wrapper verbose: streams engine logs (secrets stay hidden) | nothing |
| The engine was downloaded at install (`postinstall`) | from the platform package, or downloaded on first scan | run `npx gitleaks-secret-scanner --install-only` in Docker builds to warm the cache |
| `--log-opts`, `--source`, `--no-git`, `--staged`, `--exit-code` passed through | managed by the wrapper | use `--diff-mode`; in `.gitleaksrc` `additionalArgs` they are ignored with a warning |
| Latest gitleaks by default | pinned 8.30.1 | `--gitleaks-version latest` for the newest |
| husky v4–v8 | husky v9+ only | upgrade husky, or use `--setup-git-hook` |
| Unknown `.gitleaksrc` keys (`verbosity`, `exclusions`, ...) ignored silently | ignored with a warning | remove them; use `.gitleaks.toml` allowlists for exclusions |
| Hooks generated by 2.x | still work, but a bare `npx gitleaks-secret-scanner` can fetch npm's `latest` | re-run `--setup-husky` (plain `.git/hooks`: `--setup-git-hook --force`) to get the `npx` PATH check and a pinned / `--no-install` command; other commands in the hook are kept |
| `.gitleaksrc` / `.gitleaks.toml` next to a sub-folder `package.json`, read from the current folder | read only from the repository root; sub-folder copies are reported with a warning | move them to the root, or pass `-c sub/.gitleaks.toml` |
| `additionalArgs` in `.gitleaksrc` were replaced by command-line arguments (had no effect) | passed to gitleaks (managed and report flags are dropped with a warning) | check that they still make sense |
| `useSystemBinary`, `base`, `head`, `depth`, `scanDepth` in `.gitleaksrc` / `package.json` | ignored with a warning | `--use-system-binary` or `GITLEAKS_USE_SYSTEM_BINARY=1`; `--base`/`--head` or `BASE_SHA`/`HEAD_SHA`; `--depth` |
| A `.gitleaksrc` with a trailing comma or comment was skipped with a warning | exit code 2 | use strict JSON |
| `binaryPath` in `.gitleaksrc` / `package.json` | ignored with a warning | set `GITLEAKS_BINARY` |
| Loosely typed `.gitleaksrc` values (`"true"` strings) | exit code 2 | use real JSON booleans and numbers |
| `--diff-mode all` scanned unstaged and untracked files whole | scans only the lines added | use `--diff-mode files -- <paths>` to scan whole files |

The `.gitleaksrc` keys `version`, `htmlReport`, `reportFormat` and `reportPath`, a top-level `version` in `.gitleaks.toml`, `-f`/`-r`, `--html-report`, `--select-version`, `--manage-versions` and `--clean-all` keep working.

---

## [2.1.1] - 2026-01-15

### Stable Release - Beta Graduation 🚀

This is the **stable release** of v2.0.0-beta.1 with critical bug fixes. The new architecture introduced in beta is now production-ready for downloads.

**Upgrade from v2.0.0-beta.1**: Critical bug fixes included - upgrade recommended
**Upgrade from v1.x**: All features backward compatible - safe to upgrade

### What's New Since v1.x (Introduced in Beta)

#### Intelligent Installation System
- Automatic Gitleaks binary management with caching
- Multi-version support in `~/.gitleaks-cache/`
- Smart fallback to v8.30.0 if GitHub API unreachable
- Cross-platform support (macOS, Linux, Windows)
- Multi-architecture ready (x64, arm64, armv7, x32)

#### Husky Integration
- Interactive Git hook setup during local installation
- Automated pre-commit scanning with Gitleaks
- Zero-config experience with simple prompts
- Manual setup: `npx gitleaks-secret-scanner --setup-husky`

#### Graceful Degradation System
- Context-aware error messages throughout the package
- Specific troubleshooting guidance for common scenarios
- Timeout protection (5s/10s) to prevent hanging
- Manual fallback instructions when automation fails

#### Version Management Improvements
- Smart cleanup prompts based on number of cached versions:
  - 1 version: No prompt (nothing to clean up)
  - 2 versions: Simple yes/no prompt to delete older version
  - 3+ versions: Numeric "keep latest X" prompt (default: 2)
- Better version size display and cache location info
- Cache cleanup utilities: `--manage-versions`, `--clean-all`


### Fixed in v2.1.1 (Beta → Stable)

#### Critical Bug Fixes
- **Pre-commit hook detection bug** - Previously matched comments and echo statements
  - Now uses regex pattern matching: `/^\s*npx\s+gitleaks-secret-scanner/m`
  - Prevents duplicate commands in pre-commit hooks

- **Uninstall cleanup** - Interactive prompt didn't work due to npm lifecycle limitations
  - Changed to informational display that works reliably
  - Shows cached versions with manual cleanup instructions
  - Works in all install contexts (local, global, CI/CD)

### Improved

#### Error Handling
- Binary download failures now provide platform-specific guidance
- Network errors include retry suggestions and manual download links
- Permission errors suggest using sudo or fixing directory permissions
- All errors include actionable next steps

#### User Guidance
- Enhanced manual setup instructions for Husky integration
- Detailed fallback options when GitHub API is unavailable
- Better messaging for git repository and package.json checks
- Clearer indication of what went wrong and how to fix it

#### Documentation
- Updated README with uninstall cleanup instructions
- Added Troubleshooting section with DEBUG mode usage
- Clarified version management behavior
- Added examples for common error scenarios

### Breaking Changes
None - fully backward compatible with v1.x

### Migration Guide
No migration needed. Simply upgrade:

```bash
# For local installation
npm install gitleaks-secret-scanner@latest

# For global installation
npm install -g gitleaks-secret-scanner@latest
```

### Known Limitations
- No automated test suite (planned for future release)

### Acknowledgments
This release addresses feedback from the weekly download community. Thank you for your continued support!

---

## [2.0.0-beta.1] - 2026-01-02

### Added
- Beta release with major UX improvements
- Enhanced error handling framework
- Timeout protection for network requests

---

## [1.2.2] - 2025-06-30

### Fixed
- Bug fixes and stability improvements

---

## [1.2.1] - 2025-06-29

### Fixed
- Minor bug fixes

---

## [1.2.0] - 2025-06-29

### Added
- Version selection capabilities
- Interactive Husky setup during installation

---

## [1.1.2] - 2025-06-XX

### Fixed
- Bug fixes and improvements

---

## [1.1.1] - 2025-06-XX

### Added
- Initial public release
- Basic gitleaks wrapper functionality
- Automated binary downloads

---

[3.0.0-beta.1]: https://github.com/criisv7/gitleaks-secret-scanner/releases/tag/v3.0.0-beta.1
[2.1.1]: https://github.com/criisv7/gitleaks-secret-scanner/releases/tag/v2.1.1
[2.0.0-beta.1]: https://github.com/criisv7/gitleaks-secret-scanner/releases/tag/v2.0.0-beta.1
[1.2.2]: https://github.com/criisv7/gitleaks-secret-scanner/releases/tag/v1.2.2
[1.2.1]: https://github.com/criisv7/gitleaks-secret-scanner/releases/tag/v1.2.1
[1.2.0]: https://github.com/criisv7/gitleaks-secret-scanner/releases/tag/v1.2.0
[1.1.2]: https://github.com/criisv7/gitleaks-secret-scanner/releases/tag/v1.1.2
[1.1.1]: https://github.com/criisv7/gitleaks-secret-scanner/releases/tag/v.1.1.1
