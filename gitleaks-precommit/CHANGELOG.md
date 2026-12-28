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
- **Columns were off by one** after the first line of a file (gitleaks counts the newline), so SARIF regions, annotations and editor highlights pointed one character too far. Columns are now 1-based on every line.

### Added
- **Scan modes:** `all` (staged, unstaged and untracked, without touching the index), `push` (commits being pushed, for pre-push hooks), `history --depth <n>`, and `files` (whole files after `--`, also outside git).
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
- Test suite (unit, integration against the real engine, CLI and hook end-to-end, installer, action) running on Linux, macOS and Windows with Node 18, 20 and 22, plus older gitleaks engines.

### Changed
- **The engine is pinned and checksum-verified.** Each release pins a gitleaks version (8.30.1) and bundles the SHA-256 checksums of its release assets and binaries. Cached binaries are re-hashed on every use; a tampered or truncated download is refused. Other versions are checked against the release's checksums file.
- **No install scripts and no runtime dependencies.** `postinstall`/`preuninstall` are gone, and so are axios, fs-extra, tar, unzipper and toml.
- **Reports redact secrets by default.**

### Security
- `GITHUB_TOKEN` is only sent to `api.github.com`; HTTPS-to-HTTP redirects are refused.
- CSV reports are safe against formula injection; the HTML report runs one hashed inline script under a strict CSP.
- Console output never prints secrets, and the gitleaks engine's own stdout (which can contain them with `-v`) is never shown.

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
| Hooks generated by 2.x | still work | re-run `--setup-husky` to get the `npx` PATH check |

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
