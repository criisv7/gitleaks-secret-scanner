# Changelog

## Unreleased

- Security: the scanner is started without a shell. File names with spaces were not scanned (reported clean), and shell metacharacters in a file name (`$(...)`, `;`, `&`) could run commands on save. The `gitleaksSecretScanner.command` setting is split into arguments; on Windows, npm's `.cmd` shim runs `cli.js` with Node directly, and other `.cmd` commands go through `cmd.exe` with every argument escaped.
- Highlights land on the secret when the line has non-ASCII text before it (gitleaks byte columns are converted to editor columns).
- A finding in a file outside the workspace folders is shown on that file, and the file is scanned from its own folder (its repository, config and `.gitleaksignore`), not attached to a same-named file in the workspace.
- "Scan Current File" on an untitled document scans its text instead of reporting "no secrets found" without scanning; a file that is not on disk is reported as not scanned.

## 0.1.0

- First release: scan files on save (and optionally on open), scan uncommitted changes, diagnostics in the Problems panel, quick fixes to add a `gitleaks:allow` comment or a `.gitleaksignore` entry.
