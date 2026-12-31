"use strict";

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");

const h = require("./helpers");
const api = require("../lib/index");
const { scan, pushRanges } = require("../lib/scanner");
const { UserError } = require("../lib/util");

process.env.GIT_CONFIG_GLOBAL = h.EMPTY_GITCONFIG;
process.env.GIT_CONFIG_NOSYSTEM = "1";

const { KEYS } = h;
const PRE_COMMIT = { PRE_COMMIT_FROM_REF: undefined, PRE_COMMIT_TO_REF: undefined, PRE_COMMIT_LOCAL_BRANCH: undefined, PRE_COMMIT_REMOTE_NAME: undefined };
const CFG_ENV = { GITLEAKS_CONFIG: undefined, GITLEAKS_CONFIG_TOML: undefined };
const run = (opts, env = {}) => h.withEnv({ ...h.NO_CI, ...PRE_COMMIT, ...CFG_ENV, ...env }, () => scan({ version: h.ENGINE, ...opts }));
const files = (r) => r.findings.map((f) => f.File).sort();
const allowKey = (key) => `[extend]\nuseDefault = true\n[allowlist]\nregexes = ['''${key}''']\n`;
const DEFAULT = "[extend]\nuseDefault = true\n";

before(async () => {
  await api.resolveEngine({ version: h.ENGINE });
});
after(h.cleanup);

describe("scan cache salt", () => {
  test("a change to an [extend] path target invalidates the cache", async () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaks.toml", '[extend]\npath = "base.toml"\n');
    h.write(repo, "base.toml", allowKey(KEYS.a));
    h.commitAll(repo, "config");
    h.write(repo, "a.txt", `aws=${KEYS.a}\n`);
    h.git(repo, ["add", "a.txt"]);
    assert.equal((await run({ cwd: repo })).findings.length, 0);
    h.write(repo, "base.toml", DEFAULT);
    const r = await run({ cwd: repo });
    assert.equal(r.cached, false);
    assert.deepEqual(files(r), ["a.txt"]);
  });

  test("editing the GITLEAKS_CONFIG file in place invalidates the cache", async () => {
    const repo = h.mkRepo();
    const cfg = path.join(h.tmp("cfg"), "cfg.toml");
    fs.writeFileSync(cfg, allowKey(KEYS.b));
    h.write(repo, "a.txt", `aws=${KEYS.b}\n`);
    h.git(repo, ["add", "a.txt"]);
    assert.equal((await run({ cwd: repo }, { GITLEAKS_CONFIG: cfg })).findings.length, 0);
    fs.writeFileSync(cfg, DEFAULT);
    assert.deepEqual(files(await run({ cwd: repo }, { GITLEAKS_CONFIG: cfg })), ["a.txt"]);
  });
});

describe("ci mode", () => {
  test("a filename with a newline does not hide later files", { skip: process.platform === "win32" && "newline filenames are invalid on Windows" }, async () => {
    const repo = h.mkRepo();
    h.write(repo, "b", "b\n");
    const base = h.commitAll(repo, "base");
    h.write(repo, "we\nird.txt", "hello\n");
    h.write(repo, "z_secret.txt", `aws=${KEYS.c}\n`);
    h.commitAll(repo, "two");
    const r = await run({ cwd: repo, mode: "ci", base, head: "HEAD" });
    assert.deepEqual(files(r), ["z_secret.txt"]);
  });
});

describe("files mode", () => {
  test("outside-root files sharing a name are all scanned, shown by full path", async () => {
    const repo = h.mkRepo();
    const out = h.tmp("out");
    h.write(out, "a/.env", `aws=${KEYS.a}\n`);
    h.write(out, "b/.env", "clean\n");
    const leak = path.join(out, "a", ".env").split(path.sep).join("/");
    for (const order of [["a", "b"], ["b", "a"]]) {
      const r = await run({ cwd: repo, mode: "files", files: order.map((d) => path.join(out, d, ".env")) });
      assert.deepEqual(files(r), [leak], `order ${order}`);
    }
  });

  test("a scanned .gitleaks.toml never becomes the engine config", async () => {
    const repo = h.mkRepo();
    const allowAll = "[extend]\nuseDefault = true\n[allowlist]\npaths = ['''.*''']\n";
    const r = await run({ cwd: repo, mode: "files", contents: [{ path: ".gitleaks.toml", content: allowAll }, { path: "leak.txt", content: `aws=${KEYS.d}\n` }] });
    assert.deepEqual(files(r), ["leak.txt"]);
    const bad = await run({ cwd: repo, mode: "files", contents: [{ path: ".gitleaks.toml", content: "[[[ not toml\n" }, { path: "x.txt", content: "hello\n" }] });
    assert.equal(bad.findings.length, 0);
  });

  test("fails closed when none of the given paths is a file, scans the rest when some are missing", async () => {
    const repo = h.mkRepo();
    await assert.rejects(run({ cwd: repo, mode: "files", files: ["missing.env"] }), (e) => e instanceof UserError && /none of the given paths/.test(e.message));
    const res = h.cli(["-q", "--diff-mode", "files", "--", "missing.env"], { cwd: repo });
    assert.equal(res.status, 2, res.out);
    h.write(repo, "leak.txt", `aws=${KEYS.a}\n`);
    assert.deepEqual(files(await run({ cwd: repo, mode: "files", files: ["missing.env", "leak.txt"] })), ["leak.txt"]);
  });
});

describe("columns", () => {
  const cols = (r) => r.findings.map((f) => [f.StartLine, f.StartColumn, f.EndColumn]);

  test("the first added line of a hunk keeps its 1-based column (staged and history)", async () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", "l1\nl2\nl3\nl4\n");
    h.commitAll(repo, "init");
    h.write(repo, "a.txt", `l1\nl2\nl3\nl4\naws=${KEYS.a}\n`);
    h.git(repo, ["add", "a.txt"]);
    assert.deepEqual(cols(await run({ cwd: repo, cache: false })), [[5, 5, 24]]);
    h.write(repo, "a.txt", `l1\nl2\nl3\nl4\nx\naws=${KEYS.a}\n`);
    h.git(repo, ["add", "a.txt"]);
    assert.deepEqual(cols(await run({ cwd: repo, cache: false })), [[6, 5, 24]], "second line of a hunk");
    h.commitAll(repo, "leak");
    assert.deepEqual(cols(await run({ cwd: repo, mode: "history" })), [[6, 5, 24]]);
    assert.deepEqual(cols(await run({ cwd: repo, mode: "files", files: ["a.txt"] })), [[6, 5, 24]], "files mode");
  });
});

// A repo where main merges branch f and the merge commit alone adds m.txt:2 and resolves a conflict in c.txt with a secret.
const mergeRepo = () => {
  const repo = h.mkRepo();
  const origin = h.tmp("origin");
  h.git(origin, ["init", "-q", "--bare"]);
  h.git(repo, ["remote", "add", "origin", origin]);
  h.write(repo, "c.txt", "base\n");
  const pushed = h.commitAll(repo, "root");
  h.git(repo, ["push", "-q", "origin", "main"]);
  h.git(repo, ["checkout", "-q", "-b", "f"]);
  h.write(repo, "side.txt", `aws=${KEYS.a}\n`);
  h.write(repo, "c.txt", "from f\n");
  h.commitAll(repo, "side");
  h.git(repo, ["checkout", "-q", "main"]);
  h.write(repo, "m.txt", "m\n");
  h.write(repo, "c.txt", "from main\n");
  h.commitAll(repo, "main");
  try {
    h.git(repo, ["merge", "-q", "--no-commit", "f"]);
  } catch {} // conflict in c.txt
  h.write(repo, "m.txt", `m\naws=${KEYS.b}\n`);
  h.write(repo, "c.txt", `resolved\naws=${KEYS.c}\n`);
  const merge = h.commitAll(repo, "merge");
  return { repo, pushed, merge };
};

describe("merge commits", () => {
  const brief = (r) => r.findings.map((f) => `${f.File}:${f.StartLine}:${f.StartColumn}:${f.Commit === undefined ? "-" : f.Commit.slice(0, 7)}`).sort();

  test("push and history scan what a merge commit adds, once, with the real path", async () => {
    const { repo, pushed, merge } = mergeRepo();
    const side = h.git(repo, ["rev-parse", "f"]).trim();
    const want = [`c.txt:2:5:${merge.slice(0, 7)}`, `m.txt:2:5:${merge.slice(0, 7)}`, `side.txt:1:5:${side.slice(0, 7)}`].sort();
    const push = await run({ cwd: repo, mode: "push", pushRefs: `refs/heads/main ${merge} refs/heads/main ${pushed}\n` });
    assert.deepEqual(brief(push), want);
    assert.deepEqual(brief(await run({ cwd: repo, mode: "history" })), want);
  });

  test("a conflict resolution that keeps a side-branch secret reports it once, on the side commit", async () => {
    const repo = h.mkRepo();
    h.write(repo, "c.txt", "base\n");
    h.commitAll(repo, "root");
    h.git(repo, ["checkout", "-q", "-b", "f"]);
    h.write(repo, "c.txt", `aws=${KEYS.a}\n`);
    const side = h.commitAll(repo, "side");
    h.git(repo, ["checkout", "-q", "main"]);
    h.write(repo, "c.txt", "from main\n");
    h.commitAll(repo, "main");
    try {
      h.git(repo, ["merge", "-q", "--no-commit", "f"]);
    } catch {} // conflict in c.txt
    h.write(repo, "c.txt", `aws=${KEYS.a}\n`);
    h.commitAll(repo, "merge");
    assert.deepEqual(brief(await run({ cwd: repo, mode: "history" })), [`c.txt:1:5:${side.slice(0, 7)}`]);
  });
});

describe(".gitleaksrc paths", () => {
  test("relative paths in a root .gitleaksrc work from a sub-directory", async () => {
    const repo = h.mkRepo();
    h.write(repo, "sub/keep.txt", "x\n");
    h.write(repo, "custom.toml", DEFAULT);
    h.write(repo, "ign.txt", "sub/a.txt:aws-access-token:1\n");
    h.commitAll(repo, "init");
    h.write(repo, "sub/a.txt", `aws=${KEYS.a}\n`);
    h.git(repo, ["add", "-A"]);
    const sub = path.join(repo, "sub");
    h.write(repo, ".gitleaksrc", JSON.stringify({ configPath: "custom.toml" }));
    const found = h.cli(["-q", "--no-cache"], { cwd: sub });
    assert.equal(found.status, 1, found.out);
    h.write(repo, ".gitleaksrc", JSON.stringify({ configPath: "custom.toml", ignorePath: "ign.txt" }));
    const ignored = h.cli(["-q", "--no-cache"], { cwd: sub });
    assert.equal(ignored.status, 0, ignored.out);
  });

  test("a same-named file in the current folder never shadows the .gitleaksrc path", async () => {
    const repo = h.mkRepo();
    h.write(repo, "ign.txt", "sub/a.txt:aws-access-token:1\n");
    h.write(repo, "sub/ign.txt", "\n");
    h.write(repo, ".gitleaksrc", JSON.stringify({ ignorePath: "ign.txt" }));
    h.commitAll(repo, "init");
    h.write(repo, "sub/a.txt", `aws=${KEYS.a}\n`);
    h.git(repo, ["add", "-A"]);
    const r = h.cli(["-q", "--no-cache"], { cwd: path.join(repo, "sub") });
    assert.equal(r.status, 0, r.out);
    const viaCli = h.cli(["-q", "--no-cache", "-i", "ign.txt"], { cwd: path.join(repo, "sub") });
    assert.equal(viaCli.status, 1, viaCli.out); // a CLI path is relative to cwd
  });

  test("API paths resolve against options.cwd", async () => {
    const repo = h.mkRepo();
    h.write(repo, "ign.txt", "a.txt:aws-access-token:1\n");
    h.write(repo, "a.txt", `aws=${KEYS.b}\n`);
    h.git(repo, ["add", "-A"]);
    const r = await run({ cwd: repo, ignorePath: "ign.txt" });
    assert.equal(r.findings.length, 0);
    assert.equal(r.suppressed.ignoreFile, 1);
  });
});

describe("pre-push via pre-commit", () => {
  test("a first push of a branch that is not HEAD scans the pushed branch", async () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", "root\n");
    h.commitAll(repo, "root");
    h.git(repo, ["branch", "other"]);
    h.write(repo, "s.env", `aws=${KEYS.d}\n`);
    h.commitAll(repo, "leak");
    h.git(repo, ["checkout", "-q", "other"]);
    const env = { PRE_COMMIT_LOCAL_BRANCH: "refs/heads/main", PRE_COMMIT_REMOTE_NAME: "origin" };
    assert.deepEqual(await h.withEnv(env, async () => pushRanges([], repo, process.env)), ["refs/heads/main --not --remotes", "--branches --tags --not --remotes"]);
    assert.deepEqual(files(await run({ cwd: repo, mode: "push", pushRefs: "" }, env)), ["s.env"]);
  });
});
