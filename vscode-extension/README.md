# Gitleaks Secret Scanner for VS Code

Find API keys, tokens and passwords in your files as you save them, before they get anywhere near a commit. Scanning is done by [gitleaks](https://github.com/gitleaks/gitleaks) through [gitleaks-secret-scanner](https://www.npmjs.com/package/gitleaks-secret-scanner), on your machine. Nothing is sent anywhere.

## Features

- **Scan on save.** Possible secrets show up as problems on the exact characters, with the rule that matched.
- **Quick fixes** for false positives: add a `gitleaks:allow` comment to the line, or add the finding's fingerprint to `.gitleaksignore`.
- **Scan uncommitted changes** (staged, unstaged and untracked) with the *Gitleaks: Scan Uncommitted Changes for Secrets* command.
- Uses your repository's `.gitleaks.toml`, `.gitleaksignore` and `.gitleaksrc`, so the editor agrees with your git hooks and CI.
- The secret itself is never shown or logged by the extension.

## Requirements

`gitleaks-secret-scanner` 3.0 or later, either in the workspace (recommended) or installed globally:

```bash
npm install --save-dev gitleaks-secret-scanner@beta
```

If it is missing, the extension offers to install it. The gitleaks engine itself is fetched and checksum-verified by that package.

## Settings

| Setting | Default | |
|---|---|---|
| `gitleaksSecretScanner.scanOnSave` | `true` | scan each file when it is saved |
| `gitleaksSecretScanner.scanOnOpen` | `false` | scan each file when it is opened |
| `gitleaksSecretScanner.command` | | how to run the scanner; empty: the workspace install, then `PATH` |
| `gitleaksSecretScanner.args` | `[]` | extra flags, e.g. `["--config", "tools/gitleaks.toml"]` |
| `gitleaksSecretScanner.severity` | `Error` | `Error`, `Warning` or `Information` |
| `gitleaksSecretScanner.exclude` | `node_modules`, `.git` | globs never scanned on save or open |

The extension runs code from your workspace (`node_modules`), so it is disabled in untrusted workspaces.

## Commands

- **Gitleaks: Scan Current File for Secrets**
- **Gitleaks: Scan Uncommitted Changes for Secrets**: the active file's repository; with no file open, the repositories in (or below) each workspace folder.
- **Gitleaks: Clear Secret Findings**

## License

MIT. Gitleaks is by Zachary Rice (MIT).
