"use strict";

// End-to-end: spawn the real CLI, as hooks and CI would.

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const h = require("./helpers");
const { resolveEngine } = require("../lib/installer");
const C = require("../lib/constants");

const { KEYS, cli } = h;
const NODE_CMD = `"${process.execPath}" "${h.CLI}"`;

before(() => resolveEngine({ version: h.ENGINE }));
after(h.cleanup);

const stagedSecretRepo = () => {
  const repo = h.mkRepo();
  h.write(repo, "base.txt", "b\n");
  h.commitAll(repo);
  h.write(repo, "app.js", `const key = "${KEYS.a}";\n`);
  h.git(repo, ["add", "-A"]);
  return repo;
};

describe("exit codes and output", () => {
  test("1 with findings, 0 when clean, 2 on errors", () => {
    const repo = stagedSecretRepo();
    const found = cli([], { cwd: repo });
    assert.equal(found.status, 1, found.out);
    assert.match(found.stdout, /1 secret\(s\) found/);
    assert.match(found.stdout, /app\.js:1/);
    assert.ok(!found.out.includes(KEYS.a), "console output must never print the secret");
    h.git(repo, ["reset", "-q"]);
    assert.equal(cli([], { cwd: repo }).status, 0);
    const bad = cli(["--diff-mode", "nope"], { cwd: repo });
    assert.equal(bad.status, 2);
    assert.match(bad.stderr, /Invalid --diff-mode/);
    assert.equal(cli([], { cwd: h.tmp("nogit") }).status, 2);
  });

  test("--json is valid JSON with redacted secrets; --include-secrets keeps them", () => {
    const repo = stagedSecretRepo();
    const r = cli(["--json"], { cwd: repo });
    assert.equal(r.status, 1);
    const doc = JSON.parse(r.stdout);
    assert.equal(doc.findings.length, 1);
    assert.equal(doc.findings[0].Secret, "REDACTED");
    assert.equal(doc.scanner, require("../package.json").version);
    assert.equal(r.stderr, "", "machine output keeps stderr quiet");
    assert.equal(JSON.parse(cli(["--json", "--include-secrets"], { cwd: repo }).stdout).findings[0].Secret, KEYS.a);
  });

  test("--format github prints workflow annotations; --format gitlab prints a GitLab report", () => {
    const repo = stagedSecretRepo();
    const gh = cli(["--format", "github"], { cwd: repo });
    assert.match(gh.stdout, /^::error file=app\.js,line=1,title=Secret detected%3A aws-access-token::/m);
    const gl = JSON.parse(cli(["--format", "gitlab"], { cwd: repo }).stdout);
    assert.equal(gl.vulnerabilities.length, 1);
    assert.equal(gl.scan.type, "secret_detection");
  });

  test("GitHub Actions annotations are automatic unless --no-annotations", () => {
    const repo = stagedSecretRepo();
    assert.match(cli([], { cwd: repo, env: { GITHUB_ACTIONS: "true" } }).stdout, /^::error /m);
    assert.doesNotMatch(cli(["--no-annotations"], { cwd: repo, env: { GITHUB_ACTIONS: "true" } }).stdout, /::error/);
  });

  test("--warn-only exits 0; GITLEAKS_SKIP=1 skips with a warning", () => {
    const repo = stagedSecretRepo();
    const w = cli(["--warn-only"], { cwd: repo });
    assert.equal(w.status, 0);
    assert.match(w.stdout, /1 secret\(s\) found/);
    const s = cli([], { cwd: repo, env: { GITLEAKS_SKIP: "1" } });
    assert.equal(s.status, 0);
    assert.match(s.stderr, /GITLEAKS_SKIP=1/);
  });

  test("-f sarif -r path writes real SARIF (2.x wrote JSON); html and sarif together", () => {
    const repo = stagedSecretRepo();
    const r = cli(["-f", "sarif", "-r", "out/r.sarif", "--html-report", "out/r.html"], { cwd: repo });
    assert.equal(r.status, 1);
    const sarif = JSON.parse(fs.readFileSync(path.join(repo, "out/r.sarif"), "utf8"));
    assert.equal(sarif.version, "2.1.0");
    const html = fs.readFileSync(path.join(repo, "out/r.html"), "utf8");
    assert.match(html, /<title>Gitleaks report: 1 finding\(s\)<\/title>/);
    for (const f of ["out/r.sarif", "out/r.html"]) assert.ok(!fs.readFileSync(path.join(repo, f), "utf8").includes(KEYS.a));
  });

  test("--help, --version (with engine), --about, unknown flags pass through", () => {
    assert.match(cli(["--help"]).stdout, /--diff-mode <mode>/);
    const v = cli(["--version"]).stdout;
    assert.match(v, /gitleaks-secret-scanner v3\./);
    assert.match(v, new RegExp(`gitleaks engine ${(h.ENGINE || C.DEFAULT_GITLEAKS_VERSION).replace(/\./g, "\\.")}`));
    assert.match(cli(["--about"]).stdout, /Zachary Rice/);
    const repo = stagedSecretRepo();
    assert.equal(cli(["--enable-rule", "github-pat"], { cwd: repo }).status, 0, "only the enabled rule runs");
    assert.equal(cli(["--log-opts=-5"], { cwd: repo }).status, 2);
  });

  test("engine pass-through: `gitleaks-secret-scanner version` runs the engine", () => {
    const r = cli(["version"]);
    assert.equal(r.status, 0);
    assert.equal(r.stdout.trim().replace(/^v/, ""), h.ENGINE || C.DEFAULT_GITLEAKS_VERSION);
  });
});

describe("files mode, scan cache and baselines", () => {
  test("--diff-mode files scans given paths, also outside git repositories", () => {
    const dir = h.tmp("plain");
    h.write(dir, "conf/a.env", `AWS=${KEYS.b}\n`);
    h.write(dir, "b.txt", "clean\n");
    const r = cli(["--json", "--", "conf/a.env", "b.txt", "missing.txt"], { cwd: dir });
    assert.equal(r.status, 1);
    const doc = JSON.parse(r.stdout);
    assert.deepEqual(doc.findings.map((f) => f.File), ["conf/a.env"]);
    assert.equal(doc.mode, "files");
    assert.equal(cli(["--diff-mode", "files"], { cwd: dir }).status, 2, "files mode without paths is an error");
    // Absolute paths through a symlink (macOS /var -> /private/var, or a linked checkout) keep their folders.
    if (process.platform !== "win32") {
      const link = path.join(h.tmp("links"), "proj");
      fs.symlinkSync(dir, link);
      const viaLink = JSON.parse(cli(["--json", "--", path.join(link, "conf/a.env")], { cwd: link }).stdout);
      assert.deepEqual(viaLink.findings.map((f) => f.File), ["conf/a.env"]);
    }
  });

  test("the scan cache skips unchanged clean scans and never caches findings", () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", "a\n");
    h.commitAll(repo);
    h.write(repo, "b.txt", "clean change\n");
    h.git(repo, ["add", "-A"]);
    assert.doesNotMatch(cli([], { cwd: repo }).stderr, /cache/);
    assert.match(cli([], { cwd: repo }).stderr, /already scanned clean \(cache\)/);
    assert.doesNotMatch(cli(["--no-cache"], { cwd: repo }).stderr, /cache/);
    h.write(repo, "c.txt", `k=${KEYS.c}\n`);
    h.git(repo, ["add", "-A"]);
    assert.equal(cli([], { cwd: repo }).status, 1);
    assert.equal(cli([], { cwd: repo }).status, 1, "findings are re-scanned every time");
    fs.writeFileSync(path.join(repo, ".gitleaks.toml"), "[extend]\nuseDefault = true\n");
    h.git(repo, ["reset", "-q", "c.txt"]);
    assert.doesNotMatch(cli([], { cwd: repo }).stderr, /cache/, "a config change invalidates the cache");
  });

  test("--create-baseline then --baseline-path", () => {
    const repo = h.mkRepo();
    h.write(repo, "legacy.txt", `k=${KEYS.a}\n`);
    h.commitAll(repo);
    const c = cli(["--diff-mode", "history", "--create-baseline"], { cwd: repo });
    assert.equal(c.status, 0, c.out);
    assert.ok(!fs.readFileSync(path.join(repo, ".gitleaks-baseline.json"), "utf8").includes(KEYS.a));
    assert.equal(cli(["--diff-mode", "history", "-b", ".gitleaks-baseline.json"], { cwd: repo }).status, 0);
    assert.equal(cli(["--diff-mode", "history"], { cwd: repo }).status, 1);
  });
});

describe("agent hook (Claude Code PreToolUse)", () => {
  const hook = (event, cwd) => cli(["--agent-hook", "claude"], { cwd, input: JSON.stringify(event) });

  test("blocks a Write containing a secret (exit 2, reason on stderr)", () => {
    const repo = h.mkRepo();
    const r = hook({ hook_event_name: "PreToolUse", tool_name: "Write", cwd: repo, tool_input: { file_path: path.join(repo, "src/config.ts"), content: `export const k = "${KEYS.d}";\n` } }, repo);
    assert.equal(r.status, 2, r.out);
    assert.match(r.stderr, /blocked this edit/);
    assert.match(r.stderr, /src\/config\.ts, line 1/);
    assert.ok(!r.stderr.includes(KEYS.d));
  });

  test("allows clean Edits and other tools; MultiEdit is checked", () => {
    const repo = h.mkRepo();
    assert.equal(hook({ tool_name: "Edit", cwd: repo, tool_input: { file_path: "a.js", old_string: "x", new_string: "const k = process.env.KEY;" } }, repo).status, 0);
    assert.equal(hook({ tool_name: "Bash", cwd: repo, tool_input: { command: `echo ${KEYS.a}` } }, repo).status, 0);
    assert.equal(hook({ tool_name: "MultiEdit", cwd: repo, tool_input: { file_path: "a.js", edits: [{ new_string: "ok" }, { new_string: `k=${KEYS.b}` }] } }, repo).status, 2);
  });

  test("respects gitleaks:allow and .gitleaksignore path allowlists; unreadable input blocks", () => {
    const repo = h.mkRepo();
    assert.equal(hook({ tool_name: "Write", cwd: repo, tool_input: { file_path: "docs/x.md", content: `k=${KEYS.a} gitleaks:allow` } }, repo).status, 0);
    h.write(repo, ".gitleaks.toml", "[extend]\nuseDefault = true\n[allowlist]\npaths = ['''^fixtures/''']\n");
    assert.equal(hook({ tool_name: "Write", cwd: repo, tool_input: { file_path: path.join(repo, "fixtures/k.txt"), content: `k=${KEYS.a}` } }, repo).status, 0);
    const bad = cli(["--agent-hook", "claude"], { cwd: repo, input: "not json" });
    assert.equal(bad.status, 2);
    assert.match(bad.stderr, /could not parse hook input/);
  });
});

describe("git hooks, for real", () => {
  test("--setup-git-hook blocks a real commit containing a secret and allows a clean one", () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", "a\n");
    h.commitAll(repo);
    const setup = cli(["--setup-git-hook", "--command", NODE_CMD], { cwd: repo });
    assert.equal(setup.status, 0, setup.out);
    const hookFile = path.join(repo, ".git", "hooks", "pre-commit");
    if (process.platform !== "win32") assert.ok(fs.statSync(hookFile).mode & 0o111, "hook is executable");
    assert.equal(cli(["--setup-git-hook", "--command", NODE_CMD], { cwd: repo }).status, 0, "idempotent");
    // Count the marker line: the command itself may contain the package name (e.g. in the checkout path).
    assert.equal(fs.readFileSync(hookFile, "utf8").split(/\r?\n/).filter((l) => l.trim() === C.HOOK_MARKER).length, 1);

    h.write(repo, "leak.txt", `k=${KEYS.a}\n`);
    h.git(repo, ["add", "leak.txt"]);
    const env = { ...h.gitEnv(), GITLEAKS_CACHE_DIR: process.env.GITLEAKS_CACHE_DIR, NO_COLOR: "1", ...(h.ENGINE && { GITLEAKS_VERSION: h.ENGINE }) };
    const blocked = spawnSync("git", ["commit", "-m", "leak"], { cwd: repo, env, encoding: "utf8" });
    assert.notEqual(blocked.status, 0, "commit must be blocked");
    assert.match(blocked.stdout + blocked.stderr, /1 secret\(s\) found/);
    assert.equal(h.git(repo, ["rev-list", "--count", "HEAD"]).trim(), "1");

    h.git(repo, ["rm", "-q", "--cached", "leak.txt"]);
    h.write(repo, "ok.txt", "fine\n");
    h.git(repo, ["add", "ok.txt"]);
    const ok = spawnSync("git", ["commit", "-m", "ok"], { cwd: repo, env, encoding: "utf8" });
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  });

  test("a pre-push hook blocks pushing a commit with a secret to a real remote", () => {
    const remote = h.tmp("remote");
    h.git(remote, ["init", "-q", "--bare", "-b", "main"]);
    const repo = h.mkRepo();
    h.git(repo, ["remote", "add", "origin", remote]);
    h.write(repo, "a.txt", "a\n");
    h.commitAll(repo);
    h.git(repo, ["push", "-q", "-u", "origin", "main"]);
    assert.equal(cli(["--setup-git-hook", "--hook", "pre-push", "--command", `${NODE_CMD} --diff-mode push`], { cwd: repo }).status, 0);
    h.write(repo, "leak.txt", `k=${KEYS.b}\n`);
    h.commitAll(repo, "leak");
    const env = { ...h.gitEnv(), GITLEAKS_CACHE_DIR: process.env.GITLEAKS_CACHE_DIR, NO_COLOR: "1", ...(h.ENGINE && { GITLEAKS_VERSION: h.ENGINE }) };
    const push = spawnSync("git", ["push", "-q", "origin", "main"], { cwd: repo, env, encoding: "utf8" });
    assert.notEqual(push.status, 0, "push must be blocked");
    assert.match(push.stdout + push.stderr, /leak\.txt:1/);
    assert.equal(h.git(remote, ["rev-list", "--count", "main"]).trim(), "1", "remote unchanged");
  });

  test("push mode reads the pre-commit framework's PRE_COMMIT_FROM_REF/TO_REF", () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", "a\n");
    h.commitAll(repo);
    const from = h.git(repo, ["rev-parse", "HEAD"]).trim();
    h.write(repo, "leak.txt", `k=${KEYS.c}\n`);
    h.commitAll(repo, "leak");
    const to = h.git(repo, ["rev-parse", "HEAD"]).trim();
    h.write(repo, "b.txt", "b\n");
    h.commitAll(repo, "later");
    const inRange = cli(["--diff-mode", "push", "--json"], { cwd: repo, env: { PRE_COMMIT_FROM_REF: from, PRE_COMMIT_TO_REF: to } });
    assert.equal(inRange.status, 1, inRange.out);
    assert.deepEqual(JSON.parse(inRange.stdout).findings.map((f) => f.File), ["leak.txt"]);
    // Other unpushed branches are scanned too (pre-commit passes only the first pushed ref): push the leak first.
    const bare = h.tmp("bare");
    h.git(bare, ["init", "-q", "--bare"]);
    h.git(repo, ["push", "-q", bare, `${to}:refs/heads/main`]);
    h.git(repo, ["fetch", "-q", bare, "main:refs/remotes/origin/main"]);
    assert.equal(cli(["--diff-mode", "push"], { cwd: repo, env: { PRE_COMMIT_FROM_REF: to, PRE_COMMIT_TO_REF: "HEAD" } }).status, 0, "only the given range is scanned");
  });

  test("--setup-git-hook refuses to overwrite a foreign hook without --force, then backs it up", () => {
    const repo = h.mkRepo();
    const hookFile = path.join(repo, ".git", "hooks", "pre-commit");
    fs.writeFileSync(hookFile, "#!/bin/sh\necho mine\n", { mode: 0o755 });
    const r = cli(["--setup-git-hook"], { cwd: repo });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /already exists/);
    assert.equal(cli(["--setup-git-hook", "--force"], { cwd: repo }).status, 0);
    assert.equal(fs.readFileSync(`${hookFile}.backup`, "utf8"), "#!/bin/sh\necho mine\n");
  });

  test("--init writes a config that gitleaks accepts (checked by --doctor)", () => {
    const repo = h.mkRepo();
    assert.equal(cli(["--init"], { cwd: repo }).status, 0);
    assert.match(fs.readFileSync(path.join(repo, ".gitleaks.toml"), "utf8"), /useDefault = true/);
    const d = cli(["--doctor"], { cwd: repo });
    assert.equal(d.status, 0, d.out);
    assert.match(d.stdout, /Config file is valid/);
    assert.match(d.stdout, /SHA-256 verified/);
    h.write(repo, ".gitleaks.toml", "[[rules]]\nid = \n");
    const broken = cli(["--doctor"], { cwd: repo });
    assert.equal(broken.status, 2);
    assert.match(broken.stdout, /Config file rejected by gitleaks/);
  });
});

describe("version management", () => {
  test("--manage-versions --keep and --clean-all --yes work non-interactively", () => {
    const cache = h.tmp("vm");
    for (const v of ["8.1.0", "8.2.0", "8.3.0"]) fs.mkdirSync(path.join(cache, `v${v}`));
    const env = { GITLEAKS_CACHE_DIR: cache };
    const m = cli(["--manage-versions", "--keep", "1"], { env });
    assert.equal(m.status, 0, m.out);
    assert.match(m.stdout, /Removed: 8\.2\.0, 8\.1\.0/);
    assert.deepEqual(fs.readdirSync(cache), ["v8.3.0"]);
    assert.equal(cli(["--clean-all"], { env }).status, 2, "needs --yes without a terminal");
    assert.equal(cli(["--clean-all", "--yes"], { env }).status, 0);
    assert.deepEqual(fs.readdirSync(cache), []);
  });
});

describe("platform package", () => {
  test("a matching @gitleaks-secret-scanner/<platform> package is used without any download", { skip: h.ENGINE ? "platform packages carry the pinned engine only" : false }, () => {
    const asset = require("../lib/installer").assetName(C.DEFAULT_GITLEAKS_VERSION);
    const expected = C.KNOWN_BINARY_SHA256[C.DEFAULT_GITLEAKS_VERSION][asset];
    assert.ok(expected, `no embedded hash for ${asset}`);
    // Simulated install: copy the package into node_modules next to a copy of this package.
    const proj = h.tmp("plat");
    const self = path.join(proj, "node_modules", "gitleaks-secret-scanner");
    fs.cpSync(path.join(__dirname, ".."), self, { recursive: true, filter: (p) => !/node_modules|[\\/]test[\\/]|dist/.test(path.relative(path.join(__dirname, ".."), p)) });
    const plat = path.join(proj, "node_modules", ...C.platformPackageName().split("/"));
    fs.mkdirSync(path.join(plat, "bin"), { recursive: true });
    fs.writeFileSync(path.join(plat, "package.json"), JSON.stringify({ name: C.platformPackageName(), version: "0.0.0" }));
    fs.copyFileSync(path.join(process.env.GITLEAKS_CACHE_DIR, `v${C.DEFAULT_GITLEAKS_VERSION}`, C.binaryName()), path.join(plat, "bin", C.binaryName()));
    fs.chmodSync(path.join(plat, "bin", C.binaryName()), 0o755);
    const cli2 = path.join(self, "bin", "cli.js");
    const run = (env) => spawnSync(process.execPath, [cli2, "--engine-version"], { cwd: proj, env: { ...process.env, GITLEAKS_CACHE_DIR: h.tmp("emptycache"), GITLEAKS_DOWNLOAD_BASE_URL: "http://127.0.0.1:9", ...env }, encoding: "utf8" });
    const ok = run({});
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /Source: +platform package/);
    fs.appendFileSync(path.join(plat, "bin", C.binaryName()), "x");
    const tampered = run({ GITLEAKS_HTTP_TIMEOUT_MS: "1000" });
    assert.match(tampered.stderr, /does not match the expected SHA-256/);
    assert.notEqual(tampered.status, 0, "falls back to a download, which fails offline");
  });
});
