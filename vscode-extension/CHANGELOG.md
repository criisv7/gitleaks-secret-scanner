# Changelog

## Unreleased

- Security: the scanner is started without a shell. File names with spaces were not scanned (reported clean), and shell metacharacters in a file name (`$(...)`, `;`, `&`) could run commands on save. The `gitleaksSecretScanner.command` setting is split into arguments; on Windows, npm's `.cmd` shim runs `cli.js` with Node directly, and other `.cmd` commands go through `cmd.exe` with every argument escaped.
- Highlights land on the secret when the line has non-ASCII text before it (gitleaks byte columns are converted to editor columns).
- A finding in a file outside the workspace folders is shown on that file, and the file is scanned from its own folder (its repository, config and `.gitleaksignore`), not attached to a same-named file in the workspace.
- "Scan Current File" on an untitled document scans its text instead of reporting "no secrets found" without scanning; a file that is not on disk is reported as not scanned.
- A file is scanned from its own git repository even when the workspace folder is a parent folder or a superproject, so that repository's `.gitleaks.toml` rules, `.gitleaksignore` and fingerprints apply (custom-rule secrets were missed).
- The "Allow this line" quick fix is no longer offered for Dockerfile, Makefile, `.properties`, INI and plain text, where an inline `# gitleaks:allow` breaks the build or changes the value. Use the `.gitleaksignore` quick fix there.
- Highlights land on the secret on the first line of a file with a UTF-8 BOM.
- "Ignore this finding" is not offered, and writes nothing, for a finding whose file name has a line break, leading or trailing spaces, or starts with `#`. Such a fingerprint was written to `.gitleaksignore` as several lines, which could ignore a secret in a different file while the clicked finding stayed reported.

- "Scan Uncommitted Changes" runs from the active file's git repository, like file scans. With the workspace folder as the repository's parent it failed with "Not inside a git repository", and with a repository nested in the workspace's repository it scanned the outer one and missed the active file's changes.
- Scans no longer write the reports listed in the repository's `.gitleaksrc` or `package.json` (`reports`, `htmlReport`, `reportFormat`). Every save overwrote them with a one-file scan, with raw secrets when `includeSecrets` was set. The extension reads the CLI's `--json` output only.

## 0.1.0

- First release: scan files on save (and optionally on open), scan uncommitted changes, diagnostics in the Problems panel, quick fixes to add a `gitleaks:allow` comment or a `.gitleaksignore` entry.
