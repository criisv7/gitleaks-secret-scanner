# How gitleaks-secret-scanner works

This page explains what happens when you run a scan: how the engine is found and verified, what each scan mode hands to gitleaks, and how findings are filtered and reported.

## The big picture

```mermaid
flowchart LR
    A[git hook, CI job,<br/>agent hook or CLI] --> B[Load config<br/>flags > env > .gitleaksrc > package.json]
    B --> C[Resolve the engine<br/>and verify its SHA-256]
    C --> D[Build the scan target<br/>for the mode]
    D --> E[Run gitleaks<br/>JSON report to a temp file]
    E --> F[Filter findings<br/>.gitleaksignore, baseline]
    F --> G[Output<br/>console, reports, annotations]
    G --> H{Findings?}
    H -- no --> I[exit 0]
    H -- yes --> J[exit 1]
```

Any error along the way (no base commit, a config gitleaks rejects, a download that fails its checksum) exits with code `2`. A hook therefore never passes because something broke.

## Finding and verifying the engine

```mermaid
flowchart TD
    S[Need gitleaks X.Y.Z] --> A{GITLEAKS_BINARY or<br/>--use-system-binary?}
    A -- yes --> Z[Use it as given]
    A -- no --> B{Platform package<br/>@gitleaks-secret-scanner/os-arch<br/>installed?}
    B -- "yes, hash matches" --> Y[Use it]
    B -- "no, or hash mismatch (warning)" --> C{Cached in<br/>~/.gitleaks-cache/vX.Y.Z<br/>with a valid marker?}
    C -- "yes, re-hash matches" --> Y
    C -- no --> D[Download the release archive]
    D --> E{SHA-256 matches the bundled<br/>checksum, or the release's<br/>checksums file?}
    E -- no --> F[Refuse: exit 2]
    E -- yes --> G[Extract the binary in-process<br/>write marker, atomic rename]
    G --> Y
```

- The pinned version's archive and binary hashes are bundled in `lib/constants.js`, so a compromised mirror or a man-in-the-middle cannot swap the binary.
- Archives are extracted by a small built-in tar/zip reader that pulls out only the `gitleaks` entry. Nothing else in the archive is written to disk.
- Installs go to a temporary folder first and are renamed into place, so two hooks running at once cannot leave a half-written binary.
- Every network read has an idle watchdog (`GITLEAKS_HTTP_TIMEOUT_MS`, 30 s by default). A stalled proxy cannot hang a commit.

## What each mode scans

gitleaks scans git history with `git log -p`, or a directory of files. The wrapper builds the right input for each mode with git plumbing commands, without changing your working tree, index or refs.

```mermaid
flowchart TD
    M{--diff-mode} --> ST[staged]
    M --> AL[all]
    M --> PU[push]
    M --> CI[ci]
    M --> HI[history]
    M --> FI[files]
    ST --> V1["write-tree of the index<br/>+ commit-tree on HEAD"] --> L1["gitleaks git: HEAD..virtual commit<br/>(added lines only)"]
    AL --> V2["scratch GIT_INDEX_FILE<br/>git add -A, write-tree, commit-tree"] --> L1
    PU --> R1["pre-push refs from stdin<br/>(or @{u}..HEAD)"] --> L2["gitleaks git: remote..local<br/>for each ref"]
    HI --> L3["gitleaks git<br/>(--max-count for --depth)"]
    CI --> B1["detect base/head<br/>merge-base, fetch if shallow"] --> B2["changed files at head<br/>via git cat-file --batch<br/>into a temp dir"] --> D1["gitleaks dir on the temp dir<br/>+ git blame for author/commit"]
    FI --> D2["copy files (or in-memory<br/>content) to a temp dir"] --> D1b[gitleaks dir]
```

Details worth knowing:

- **staged/all** make a throwaway commit object that no ref points to. gitleaks then sees exactly the lines you are adding, the same way it would see a real commit. `git gc` cleans these objects up.
- **ci** scans the final content of changed files, not every intermediate commit, so a secret added and removed between base and head is not reported. With squash merges it never reaches the target branch; with merge commits, rebase merges and on `push` events the intermediate commits do land in the branch history, secret included. Use `history` mode (or `push` mode in a pre-push hook) when every commit must be clean.
- The source passed to gitleaks in git modes is the absolute `.git` directory. This stops gitleaks from loading `.gitleaksignore` on its own; the wrapper applies it so the count of suppressed findings is correct.
- gitleaks always runs with `--exit-code=0` and a JSON report. A non-zero exit therefore always means an engine error, never "leaks found".

## The scan cache

```mermaid
flowchart LR
    A[Changed files<br/>old blob → new blob] --> K["key = sha256(salt, path, old, new)<br/>salt = wrapper + engine version,<br/>config contents, flags"]
    K --> Q{Every key in<br/>.git/gitleaks-secret-scanner-cache.json?}
    Q -- yes --> S[Skip the engine: clean]
    Q -- no --> R[Run gitleaks]
    R --> C{No findings?}
    C -- yes --> W[Store the keys]
    C -- no --> N[Store nothing]
```

Only clean results are stored, and only as hashes. Changing the config, the engine version or the flags changes the salt, so everything is scanned again.

## Filtering and reporting

1. Engine findings are normalized: paths become repository-relative, and in modes that scan files (`ci`, `files`, `staged`, `all`) the fingerprint is `file:rule:line` without a commit, so it stays the same when you amend or rebase.
2. Findings listed in `.gitleaksignore` (by fingerprint, with or without the commit prefix) are removed and counted.
3. Findings in a baseline are removed when file, rule and the SHA-256 digest of the secret match. Line numbers are not compared, so moved code stays suppressed.
4. In the baseline file in use (`-b`), only findings whose digest is recorded in that baseline are dropped. A secret in any other file named `.gitleaks-baseline.json` is reported.
5. Reports are written with secrets redacted (unless `--include-secrets`). Console output only shows rule, file, line and fingerprint.

## The agent hook

```mermaid
sequenceDiagram
    participant Agent as Claude Code
    participant Hook as gitleaks-secret-scanner --agent-hook claude
    participant GL as gitleaks
    Agent->>Hook: PreToolUse JSON on stdin (Write / Edit / MultiEdit / NotebookEdit)
    Hook->>Hook: Work out the new text the edit adds
    Hook->>GL: Scan it in a temp dir (files mode, repo config)
    GL-->>Hook: Findings
    alt secret found
        Hook-->>Agent: exit 2 + file, line, rule on stderr (edit blocked)
    else clean
        Hook-->>Agent: exit 0 (edit goes ahead)
    end
```

Malformed or empty input, an unreadable write payload, and engine or config errors exit `2` too, so the edit is blocked (fail closed). `GITLEAKS_SKIP=1` skips the hook.
