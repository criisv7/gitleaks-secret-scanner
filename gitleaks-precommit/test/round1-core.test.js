"use strict";

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");

const h = require("./helpers");
const api = require("../lib/index");
const { scan } = require("../lib/scanner");
const { parseArgs, loadConfig } = require("../lib/config");
const { runAgentHook } = require("../lib/agent-hook");
const { toSarif, toGitlab, prepare } = require("../lib/reporters");
const { setupGitHook } = require("../lib/hooks");
const G = require("../lib/git");
const { UserError } = require("../lib/util");

process.env.GIT_CONFIG_GLOBAL = h.EMPTY_GITCONFIG;
process.env.GIT_CONFIG_NOSYSTEM = "1";

const { KEYS } = h;
const PRE_COMMIT = { PRE_COMMIT_FROM_REF: undefined, PRE_COMMIT_TO_REF: undefined, PRE_COMMIT_LOCAL_BRANCH: undefined };
const CFG_ENV = { GITLEAKS_CONFIG: undefined, GITLEAKS_CONFIG_TOML: undefined, GITLEAKS_BINARY: undefined };
const run = (opts, env = {}) => h.withEnv({ ...h.NO_CI, ...PRE_COMMIT, ...CFG_ENV, ...env }, () => scan({ version: h.ENGINE, ...opts }));
const files = (r) => r.findings.map((f) => f.File).sort();
const allowKey = (key) => `[extend]\nuseDefault = true\n[allowlist]\nregexes = ['''${key}''']\n`;
const DEFAULT = "[extend]\nuseDefault = true\n";
const MERGES = G.mergeDiffOpt(process.cwd()) !== null;

before(async () => {
  await api.resolveEngine({ version: h.ENGINE });
});
after(h.cleanup);

describe("ci mode", () => {
  test("paths that differ only in case are both scanned", async () => {
    const repo = h.mkRepo();
    h.write(repo, "x.txt", "x\n");
    const base = h.commitAll(repo, "base");
    const leak = h.git(repo, ["hash-object", "-w", "--stdin"], { input: `aws = "${KEYS.a}"\n` }).trim();
    const clean = h.git(repo, ["hash-object", "-w", "--stdin"], { input: "clean\n" }).trim();
    h.git(repo, ["update-index", "--add", "--cacheinfo", `100644,${leak},Secret.txt`, "--cacheinfo", `100644,${clean},secret.txt`]);
    h.git(repo, ["commit", "-q", "-m", "add"]);
    assert.deepEqual(files(await run({ cwd: repo, mode: "ci", base, head: "HEAD" })), ["Secret.txt"]);
  });

  test("a relative [extend] path resolves from the repo root in ci and files modes", async () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaks.toml", '[extend]\npath = "cfg/base.toml"\n');
    h.write(repo, "cfg/base.toml", DEFAULT);
    const base = h.commitAll(repo, "config");
    h.write(repo, "s.txt", `aws = "${KEYS.b}"\n`);
    h.commitAll(repo, "leak");
    assert.deepEqual(files(await run({ cwd: repo, mode: "ci", base, head: "HEAD" })), ["s.txt"]);
    assert.deepEqual(files(await run({ cwd: repo, mode: "files", files: ["s.txt"] })), ["s.txt"]);
  });

  test("a secret in a root .gitleaks-baseline.json is reported when no baseline is in use", async () => {
    const repo = h.mkRepo();
    h.write(repo, "x.txt", "x\n");
    const base = h.commitAll(repo, "base");
    h.write(repo, ".gitleaks-baseline.json", `{"aws_key": "${KEYS.c}"}\n`);
    h.git(repo, ["add", "-A"]);
    assert.deepEqual(files(await run({ cwd: repo, cache: false })), [".gitleaks-baseline.json"]);
    h.git(repo, ["commit", "-q", "-m", "leak"]);
    assert.deepEqual(files(await run({ cwd: repo, mode: "ci", base, head: "HEAD" })), [".gitleaks-baseline.json"]);
  });
});

describe("files mode", () => {
  test("a relative GITLEAKS_CONFIG resolves from the repo root, never to a scanned file", () => {
    const repo = h.mkRepo();
    h.write(repo, "evil.toml", DEFAULT);
    const out = h.tmp("out");
    fs.writeFileSync(path.join(out, "evil.toml"), "[allowlist]\npaths = ['''.*''']\n");
    fs.writeFileSync(path.join(out, "leak.txt"), `aws = "${KEYS.d}"\n`);
    const r = h.cli(["--diff-mode", "files", "--", path.join(out, "evil.toml"), path.join(out, "leak.txt")], { cwd: repo, env: { GITLEAKS_CONFIG: "evil.toml" } });
    assert.equal(r.status, 1, r.out);
    assert.match(r.stdout, /leak\.txt:1/);
  });

  test("repo .gitleaksignore entries do not apply to a same-named file outside the repo", async () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaksignore", "k.txt:aws-access-token:1\n");
    const out = h.tmp("out");
    fs.writeFileSync(path.join(out, "k.txt"), `key = ${KEYS.a}\n`);
    const r = await run({ cwd: repo, mode: "files", files: [path.join(out, "k.txt")] });
    assert.deepEqual(files(r), ["k.txt"]);
    assert.equal(r.suppressed.ignoreFile, 0);
  });

  test("a scanned file named .gitleaksignore never becomes the engine's ignore list", async () => {
    const repo = h.mkRepo();
    const out = h.tmp("out");
    h.write(out, "a/.gitleaksignore", `creds.txt:aws-access-token:1\n.gitleaksignore:aws-access-token:1\naws = "${KEYS.b}"\n`);
    h.write(out, "b/creds.txt", `aws_key = "${KEYS.c}"\n`);
    const r = await run({ cwd: repo, mode: "files", files: [path.join(out, "a/.gitleaksignore"), path.join(out, "b/creds.txt")] });
    assert.deepEqual(files(r), [".gitleaksignore", "creds.txt"]);
    const hook = await h.withEnv({ GITLEAKS_SKIP: undefined, ...CFG_ENV }, () =>
      runAgentHook(JSON.stringify({ tool_name: "Write", cwd: repo, tool_input: { file_path: path.join(out, "x/.gitleaksignore"), content: `aws_key = "${KEYS.d}"\n.gitleaksignore:aws-access-token:1\n` } }), { version: h.ENGINE }),
    );
    assert.equal(hook.code, 2, hook.stderr);
  });

  test("a relative GITLEAKS_BINARY still starts when the engine runs in a temp folder", async () => {
    const engine = await api.resolveEngine({ version: h.ENGINE });
    const repo = h.mkRepo();
    h.write(repo, "a.txt", `aws = "${KEYS.a}"\n`);
    const sub = path.dirname(h.write(repo, "sub/deeper/x", ""));
    const bin = path.join(h.tmp("bin"), path.basename(engine.binaryPath));
    fs.copyFileSync(engine.binaryPath, bin);
    fs.chmodSync(bin, 0o755);
    const r = h.cli(["-q", "--", "../../a.txt"], { cwd: sub, env: { GITLEAKS_BINARY: path.relative(sub, bin) } });
    assert.equal(r.status, 1, r.out);
  });
});

describe("push and history modes", () => {
  test("a secret added only in an octopus merge is reported", { skip: !MERGES && "needs git 2.36+" }, async () => {
    const repo = h.mkRepo();
    h.write(repo, "m.txt", "m\n");
    h.commitAll(repo, "root");
    for (const b of ["a", "b"]) {
      h.git(repo, ["checkout", "-q", "-b", b, "main"]);
      h.write(repo, `${b}.txt`, `${b}\n`);
      h.commitAll(repo, b);
    }
    h.git(repo, ["checkout", "-q", "main"]);
    h.write(repo, "m2.txt", "m2\n");
    h.commitAll(repo, "main");
    h.git(repo, ["merge", "--no-commit", "-q", "a", "b"]);
    h.write(repo, "evil.txt", `aws = "${KEYS.b}"\n`);
    h.commitAll(repo, "octopus");
    assert.equal(G.parentsOf("HEAD", repo).length, 3);
    assert.deepEqual(files(await run({ cwd: repo, mode: "history" })), ["evil.txt"]);
    assert.deepEqual(files(await run({ cwd: repo, mode: "push", pushRefs: "" })), ["evil.txt"]);
  });
});

describe("scan cache", () => {
  for (const [form, cfg] of [
    ["dotted", 'extend.path = "base.toml"\n'],
    ["inline", 'extend = { path = "base.toml" }\n'],
  ]) {
    test(`a ${form} extend path is part of the cache salt`, async () => {
      const repo = h.mkRepo();
      h.write(repo, ".gitleaks.toml", cfg);
      h.write(repo, "base.toml", allowKey(KEYS.c));
      h.commitAll(repo, "config");
      h.write(repo, "s.txt", `aws = "${KEYS.c}"\n`);
      h.git(repo, ["add", "s.txt"]);
      assert.equal((await run({ cwd: repo })).findings.length, 0);
      h.write(repo, "base.toml", DEFAULT);
      const r = await run({ cwd: repo });
      assert.equal(r.cached, false);
      assert.deepEqual(files(r), ["s.txt"]);
    });
  }

  test("a clean staged rename is not cached as a clean add", async () => {
    const repo = h.mkRepo();
    h.write(repo, "old.txt", `${["1", "2", "3", "4", "5", "6"].join("\n")}\naws = "${KEYS.d}"\n`);
    h.commitAll(repo, "old");
    h.git(repo, ["mv", "old.txt", "new.txt"]);
    assert.equal((await run({ cwd: repo })).findings.length, 0);
    h.git(repo, ["commit", "-q", "-m", "drop", "--", "old.txt"]);
    const r = await run({ cwd: repo });
    assert.equal(r.cached, false);
    assert.deepEqual(files(r), ["new.txt"]);
  });
});

describe("arguments and config", () => {
  const throws = (argv) => assert.throws(() => parseArgs(argv), UserError, argv.join(" "));

  test("the reserved -s flag is caught inside a short-flag cluster", () => {
    throws(["-vs", "/abs/decoy"]);
    throws(["-vs=/abs/decoy"]);
    throws(["-vsDIR"]);
    throws(["-vc", "evil.toml"]);
    assert.deepEqual(parseArgs(["-ls"]).cli.passThrough, ["-ls"], "-l takes 's' as its value");
  });

  test("a clustered -s in additionalArgs is dropped with its value", () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaksrc", JSON.stringify({ additionalArgs: ["-vs", "/abs/decoy", "--log-level=warn"] }));
    const c = loadConfig([], repo, {});
    assert.deepEqual(c.passThrough, ["--log-level=warn"]);
    assert.ok(c.warnings.some((w) => /Ignoring -s/.test(w)));
  });

  test("value-less flags reject an attached value", () => {
    throws(["--warn-only=false"]);
    throws(["--include-secrets=0"]);
    throws(["--use-system-binary=no"]);
    throws(["--no-cache=false"]);
    throws(["--doctor=1"]);
  });

  test("GITLEAKS_CONFIG beats a .gitleaksrc configPath", () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaksrc", JSON.stringify({ configPath: "empty.toml" }));
    const c = loadConfig([], repo, { GITLEAKS_CONFIG: "/org/strict.toml" });
    assert.equal(c.configPath, undefined);
    assert.ok(c.warnings.some((w) => /configPath/.test(w)));
    assert.equal(loadConfig(["-c", "x.toml"], repo, { GITLEAKS_CONFIG: "/org/strict.toml" }).configPath, "x.toml");
  });

  test("null values in .gitleaksrc mean unset", () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaksrc", JSON.stringify({ version: null, htmlReport: null, reportFormat: null, reportPath: null, configPath: null }));
    const c = loadConfig([], repo, {});
    assert.equal(c.version, null);
    assert.deepEqual(c.reports, []);
  });

  test("--doctor and --version still run with an invalid .gitleaksrc value", () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaksrc", JSON.stringify({ warnOnly: "false" }));
    for (const cmd of ["--doctor", "--version"]) {
      const c = loadConfig([cmd], repo, {});
      assert.ok(c.warnings.some((w) => /warnOnly/.test(w)), cmd);
    }
    assert.throws(() => loadConfig([], repo, {}), UserError);
  });

  test("--doctor accepts a config with a relative [extend] path", () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaks.toml", '[extend]\npath = "base.toml"\n');
    h.write(repo, "base.toml", DEFAULT);
    const r = h.cli(["--doctor"], { cwd: repo });
    assert.match(r.stdout, /Config file is valid/, r.out);
  });
});

describe("agent hook", () => {
  const env = { GITLEAKS_SKIP: undefined, ...CFG_ENV };
  const hookRun = (event) => h.withEnv(env, () => runAgentHook(JSON.stringify(event), { version: h.ENGINE }));

  test("a Write that only rewrites an unrelated line of a file with a secret is allowed, like Edit", async () => {
    const repo = h.mkRepo();
    const file = h.write(repo, "b.txt", `x\nkey = ${KEYS.a}\n`);
    assert.equal((await hookRun({ tool_name: "Edit", cwd: repo, tool_input: { file_path: file, old_string: "x", new_string: "y" } })).code, 0);
    assert.equal((await hookRun({ tool_name: "Write", cwd: repo, tool_input: { file_path: file, content: `y\nkey = ${KEYS.a}\n` } })).code, 0);
    assert.equal((await hookRun({ tool_name: "Write", cwd: repo, tool_input: { file_path: file, content: `y\nkey = ${KEYS.a}\nk2 = ${KEYS.b}\n` } })).code, 2);
  });

  test("empty hook input blocks", async () => {
    assert.equal((await h.withEnv(env, () => runAgentHook("", {}))).code, 2);
  });

  test("a payload that arrives after more than 3 s is still scanned", async () => {
    const repo = h.mkRepo();
    const event = { hook_event_name: "PreToolUse", tool_name: "Write", cwd: repo, tool_input: { file_path: path.join(repo, "c.txt"), content: `key = ${KEYS.c}\n` } };
    const childEnv = { ...h.gitEnv(), NO_COLOR: "1" };
    for (const k of ["CI", "GITHUB_ACTIONS", "GITLEAKS_SKIP", "GITLEAKS_VERSION", ...Object.keys(CFG_ENV)]) delete childEnv[k];
    if (h.ENGINE) childEnv.GITLEAKS_VERSION = h.ENGINE;
    const child = spawn(process.execPath, [h.CLI, "--agent-hook", "claude"], { cwd: repo, env: childEnv, stdio: ["pipe", "ignore", "ignore"] });
    setTimeout(() => child.stdin.end(JSON.stringify(event)), 3500);
    const code = await new Promise((resolve) => child.on("close", resolve));
    assert.equal(code, 2);
  });
});

describe("reports", () => {
  const twoOnOneLine = () => [KEYS.a, KEYS.b].map((s, i) => ({ RuleID: "aws-access-token", File: "two.txt", StartLine: 1, EndLine: 1, StartColumn: 8 + i * 21, EndColumn: 27 + i * 21, Secret: s, Match: s, Fingerprint: "two.txt:aws-access-token:1" }));
  const meta = { engineVersion: "8.30.1", startedAt: new Date(), finishedAt: new Date() };

  test("two secrets on one line get distinct GitLab ids and SARIF fingerprints", () => {
    const safe = prepare(twoOnOneLine());
    const ids = JSON.parse(toGitlab(safe, meta)).vulnerabilities.map((v) => v.id);
    assert.notEqual(ids[0], ids[1]);
    const fps = JSON.parse(toSarif(safe, meta)).runs[0].results.map((r) => JSON.stringify(r.partialFingerprints));
    assert.notEqual(fps[0], fps[1]);
    assert.ok(!JSON.stringify(safe).includes(KEYS.a));
  });

  test("an out-of-range redactPercent redacts everything", () => {
    for (const redactPercent of [-50, 150, NaN, "50"]) {
      const [f] = api.redactFindings([{ Secret: KEYS.a, Match: `k=${KEYS.a}` }], { redactPercent });
      assert.equal(f.Secret, "REDACTED", String(redactPercent));
      assert.ok(!f.Match.includes(KEYS.a));
    }
  });

  test("SARIF uris are URI-encoded", () => {
    const sarif = JSON.parse(toSarif([{ RuleID: "r", File: "cfg#prod.env", StartLine: 1 }, { RuleID: "r", File: "dir/my 100%.env", StartLine: 1 }], meta));
    assert.deepEqual(
      sarif.runs[0].results.map((r) => r.locations[0].physicalLocation.artifactLocation.uri),
      ["cfg%23prod.env", "dir/my%20100%25.env"],
    );
  });
});

describe("git hook setup", () => {
  test("--force never overwrites an earlier backup", () => {
    const repo = h.mkRepo();
    const hookFile = path.join(repo, ".git", "hooks", "pre-commit");
    fs.mkdirSync(path.dirname(hookFile), { recursive: true });
    fs.writeFileSync(hookFile, "#!/bin/sh\necho ORIGINAL_HOOK_1\n");
    setupGitHook({ cwd: repo, force: true, log: () => {} });
    fs.writeFileSync(hookFile, "#!/bin/sh\necho OTHER_TOOL_HOOK\n");
    setupGitHook({ cwd: repo, force: true, log: () => {} });
    assert.match(fs.readFileSync(`${hookFile}.backup`, "utf8"), /ORIGINAL_HOOK_1/);
    assert.match(fs.readFileSync(`${hookFile}.backup.1`, "utf8"), /OTHER_TOOL_HOOK/);
  });
});
