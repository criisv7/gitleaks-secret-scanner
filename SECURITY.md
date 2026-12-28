# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 3.x (including betas) | yes |
| 2.x | critical fixes only, best effort |
| 1.x | no |

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through
[GitHub security advisories](https://github.com/criisv7/gitleaks-secret-scanner/security/advisories/new).

Include the version, your OS and Node.js version, and steps to reproduce. Fixes are released with a GitHub advisory, and you will be credited unless you prefer not to be.

Detection gaps in the gitleaks rules themselves (a secret type that is not found) belong to the
[gitleaks project](https://github.com/gitleaks/gitleaks).

## What this package does to stay safe

- **No install scripts.** `npm install` runs no code from this package.
- **No runtime dependencies.**
- **Pinned, checksum-verified engine.** Each release bundles the SHA-256 checksums of the gitleaks release assets and binaries it pins. Downloads that do not match are refused, and cached binaries are re-hashed on every use.
- **Provenance.** Releases are published from GitHub Actions with [npm provenance](https://docs.npmjs.com/generating-provenance-statements), so you can check which commit and workflow built a version: `npm audit signatures`.
- **No telemetry.** The only network traffic is fetching the engine (GitHub releases, or your mirror) and, when you ask for `latest`, a lookup on `api.github.com`. `GITHUB_TOKEN` is only ever sent to `api.github.com`.
- **Secrets stay out of output.** Console output never prints secrets, and reports redact them unless `--include-secrets` is given.
