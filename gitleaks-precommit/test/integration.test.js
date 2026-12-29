"use strict";

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");

const h = require("./helpers");
const api = require("../lib/index");
const { scan } = require("../lib/scanner");

// Library calls use process.env: isolate git from the developer's global config.
process.env.GIT_CONFIG_GLOBAL = h.EMPTY_GITCONFIG;
process.env.GIT_CONFIG_NOSYSTEM = "1";

const { KEYS } = h;
const files = (r) => r.findings.map((f) => f.File).sort();
const run = (opts) => h.withEnv(h.NO_CI, () => scan({ version: h.ENGINE, ...opts }));

before(async () => {
  await api.resolveEngine({ version: h.ENGINE }); // warm the shared cache once
});
after(h.cleanup);

describe("staged mode", () => {
  test("finds staged secrets only, without commit data in fingerprints", async () => {
    const repo = h.mkRepo();
    h.write(repo, "base.txt", "hello\n");
    h.commitAll(repo, "init");
    h.write(repo, "staged.txt", `aws=${KEYS.a}\n`);
    h.write(repo, "unstaged.txt", `aws=${KEYS.b}\n`);
    h.git(repo, ["add", "staged.txt"]);
    const r = await run({ cwd: repo, mode: "staged" });
    assert.deepEqual(files(r), ["staged.txt"]);
    assert.equal(r.findings[0].Fingerprint, "staged.txt:aws-access-token:1");
    assert.equal(r.findings[0].Commit, undefined);
    assert.equal(r.findings[0].Secret, KEYS.a, "library results keep the raw secret");
  });

  test("only added lines count: a pre-existing secret in a modified file is not reported", async () => {
    const repo = h.mkRepo();
    h.write(repo, "legacy.txt", `old=${KEYS.a}\n`);
    h.commitAll(repo, "legacy");
    fs.appendFileSync(path.join(repo, "legacy.txt"), "harmless change\n");
    h.git(repo, ["add", "legacy.txt"]);
    assert.equal((await run({ cwd: repo })).findings.length, 0);
  });

  test("works on the very first commit (no HEAD) and with no git identity configured", async () => {
    const repo = h.mkRepo({ identity: false });
    h.write(repo, "first.txt", `aws=${KEYS.c}\n`);
    h.git(repo, ["add", "first.txt"]);
    const r = await run({ cwd: repo });
    assert.deepEqual(files(r), ["first.txt"]);
  });

  test("nothing staged: no scan, no findings", async () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", "a\n");
    h.commitAll(repo);
    h.write(repo, "b.txt", `aws=${KEYS.a}\n`);
    const r = await run({ cwd: repo });
    assert.equal(r.findings.length, 0);
  });

  test("runs from a sub-directory of the repository", async () => {
    const repo = h.mkRepo();
    h.write(repo, "pkg/web/index.js", "x\n");
    h.commitAll(repo);
    h.write(repo, "pkg/api/key.txt", `aws=${KEYS.d}\n`);
    h.git(repo, ["add", "-A"]);
    const r = await run({ cwd: path.join(repo, "pkg", "web") });
    assert.deepEqual(files(r), ["pkg/api/key.txt"]);
  });

  test("gitleaks:allow comments are honoured", async () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", `aws=${KEYS.a} # gitleaks:allow\n`);
    h.git(repo, ["add", "-A"]);
    assert.equal((await run({ cwd: repo })).findings.length, 0);
  });
});

describe("all mode", () => {
  test("covers staged, unstaged and untracked, skips .gitignored files, leaves the index untouched", async () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitignore", "ignored.txt\n");
    h.write(repo, "tracked.txt", "v1\n");
    h.commitAll(repo, "init");
    h.write(repo, "staged.txt", `k=${KEYS.a}\n`);
    h.git(repo, ["add", "staged.txt"]);
    fs.appendFileSync(path.join(repo, "tracked.txt"), `k=${KEYS.b}\n`);
    h.write(repo, "untracked.txt", `k=${KEYS.c}\n`);
    h.write(repo, "ignored.txt", `k=${KEYS.d}\n`);
    const before = h.git(repo, ["status", "--porcelain"]);
    const cachedBefore = h.git(repo, ["diff", "--cached", "--name-only"]);
    const r = await run({ cwd: repo, mode: "all" });
    assert.deepEqual(files(r), ["staged.txt", "tracked.txt", "untracked.txt"]);
    assert.equal(h.git(repo, ["status", "--porcelain"]), before);
    assert.equal(h.git(repo, ["diff", "--cached", "--name-only"]), cachedBefore);
  });

  test("clean working tree reports nothing", async () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", "a\n");
    h.commitAll(repo);
    assert.equal((await run({ cwd: repo, mode: "all" })).findings.length, 0);
  });
});

describe("ci mode", () => {
  const prRepo = () => {
    const repo = h.mkRepo();
    h.write(repo, "README.md", "base\n");
    h.write(repo, "old-secret.txt", `legacy=${KEYS.d}\n`);
    const base = h.commitAll(repo, "base");
    h.git(repo, ["checkout", "-q", "-b", "feature"]);
    return { repo, base };
  };

  test("scans EVERY changed file (2.x only scanned the last one), odd file names included", async () => {
    const { repo, base } = prRepo();
    h.write(repo, "one.txt", `k=${KEYS.a}\n`);
    // Windows forbids " in file names; keep the quotes everywhere else.
    const odd = process.platform === "win32" ? "dir with space/two 'quoted'.txt" : 'dir with space/two "quoted".txt';
    h.write(repo, odd, `k=${KEYS.b}\n`);
    h.write(repo, "ünïcødé.txt", `k=${KEYS.c}\n`);
    h.write(repo, "clean.txt", "nothing\n");
    const head = h.commitAll(repo, "feature");
    const r = await run({ cwd: repo, mode: "ci", base, head });
    assert.deepEqual(files(r), [odd, "one.txt", "ünïcødé.txt"]);
    assert.equal(r.range.files, 4);
    for (const f of r.findings) {
      assert.equal(f.Commit, head, "blame enrichment");
      assert.equal(f.Author, "Dev Tester");
      // Final-state scan: commit-free fingerprints stay valid in .gitleaksignore across commits.
      assert.equal(f.Fingerprint, `${f.File}:aws-access-token:1`);
    }
  });

  test("final state: a secret added then removed inside the PR is not reported; untouched files are ignored", async () => {
    const { repo, base } = prRepo();
    h.write(repo, "temp.txt", `k=${KEYS.a}\n`);
    h.commitAll(repo, "oops");
    h.write(repo, "temp.txt", "fixed\n");
    const head = h.commitAll(repo, "fix");
    const r = await run({ cwd: repo, mode: "ci", base, head });
    assert.equal(r.findings.length, 0);
  });

  test("deletion-only PR and base == head produce no findings", async () => {
    const { repo, base } = prRepo();
    h.git(repo, ["rm", "-q", "old-secret.txt"]);
    const head = h.commitAll(repo, "delete");
    assert.equal((await run({ cwd: repo, mode: "ci", base, head })).findings.length, 0);
    assert.equal((await run({ cwd: repo, mode: "ci", base: head, head })).findings.length, 0);
  });

  test("uses the merge base, so changes that landed on main after branching are not blamed on the PR", async () => {
    const { repo, base } = prRepo();
    h.write(repo, "feature.txt", "clean\n");
    const head = h.commitAll(repo, "feature");
    h.git(repo, ["checkout", "-q", "main"]);
    h.write(repo, "main-only.txt", `k=${KEYS.b}\n`);
    const mainTip = h.commitAll(repo, "main moved on");
    const r = await run({ cwd: repo, mode: "ci", base: mainTip, head });
    assert.equal(r.findings.length, 0);
    assert.equal(r.range.base, base);
  });

  test("reads files from the head commit, not the working tree", async () => {
    const { repo, base } = prRepo();
    h.write(repo, "a.txt", `k=${KEYS.a}\n`);
    const head = h.commitAll(repo);
    h.write(repo, "a.txt", "working tree edit\n");
    assert.deepEqual(files(await run({ cwd: repo, mode: "ci", base, head })), ["a.txt"]);
  });

  test("auto-detects GitLab merge request variables", async () => {
    const { repo, base } = prRepo();
    h.write(repo, "a.txt", `k=${KEYS.a}\n`);
    const head = h.commitAll(repo);
    const r = await h.withEnv({ ...h.NO_CI, GITLAB_CI: "true", CI_MERGE_REQUEST_DIFF_BASE_SHA: base, CI_COMMIT_SHA: head }, () => scan({ version: h.ENGINE, cwd: repo, mode: "ci" }));
    assert.equal(r.range.provider, "gitlab");
    assert.deepEqual(files(r), ["a.txt"]);
  });

  test("auto-detects a GitHub pull_request event", async () => {
    const { repo, base } = prRepo();
    h.write(repo, "a.txt", `k=${KEYS.a}\n`);
    const head = h.commitAll(repo);
    const evt = h.write(h.tmp("gh"), "event.json", JSON.stringify({ pull_request: { base: { sha: base }, head: { sha: head } } }));
    const r = await h.withEnv({ ...h.NO_CI, GITHUB_ACTIONS: "true", GITHUB_EVENT_PATH: evt, GITHUB_SHA: head }, () => scan({ version: h.ENGINE, cwd: repo, mode: "ci" }));
    assert.equal(r.range.provider, "github");
    assert.deepEqual(files(r), ["a.txt"]);
  });

  test("new-branch push resolves origin/<default branch> as the base", async () => {
    const { repo, base } = prRepo();
    h.git(repo, ["update-ref", "refs/remotes/origin/main", base]);
    h.write(repo, "a.txt", `k=${KEYS.a}\n`);
    const head = h.commitAll(repo);
    const r = await h.withEnv({ ...h.NO_CI, GITLAB_CI: "true", CI_COMMIT_BEFORE_SHA: "0".repeat(40), CI_DEFAULT_BRANCH: "main", CI_COMMIT_SHA: head }, () => scan({ version: h.ENGINE, cwd: repo, mode: "ci" }));
    assert.equal(r.range.base, base);
    assert.deepEqual(files(r), ["a.txt"]);
  });

  test("fails loudly when no base can be determined (2.x silently passed)", async () => {
    const { repo } = prRepo();
    await assert.rejects(run({ cwd: repo, mode: "ci" }), /could not determine the base commit/);
    await assert.rejects(run({ cwd: repo, mode: "ci", base: "f".repeat(40) }), /not available in this clone/);
  });

  test("path allowlists anchored to the repo root work (files are scanned with repo-relative paths)", async () => {
    const { repo, base } = prRepo();
    h.write(repo, ".gitleaks.toml", "[extend]\nuseDefault = true\n[allowlist]\npaths = ['''^docs/''']\n");
    h.write(repo, "docs/example.md", `k=${KEYS.a}\n`);
    h.write(repo, "src/real.txt", `k=${KEYS.b}\n`);
    const head = h.commitAll(repo);
    assert.deepEqual(files(await run({ cwd: repo, mode: "ci", base, head })), ["src/real.txt"]);
  });
});

describe("finding positions", () => {
  test("columns are 1-based and inclusive on every line, in file and git modes", async () => {
    const repo = h.mkRepo();
    const lines = [`k="${KEYS.a}"`, `k="${KEYS.b}"`, "", `    k="${KEYS.c}"`];
    h.write(repo, "a.txt", lines.join("\n") + "\n");
    h.commitAll(repo);
    for (const mode of ["history", "files"]) {
      const r = await run({ cwd: repo, mode, files: ["a.txt"] });
      assert.equal(r.findings.length, 3, mode);
      for (const f of r.findings) {
        const text = lines[f.StartLine - 1].slice(f.StartColumn - 1, f.EndColumn);
        assert.equal(text, f.Secret, `${mode} line ${f.StartLine}: columns ${f.StartColumn}-${f.EndColumn} select "${text}"`);
      }
    }
  });
});

describe("history and push modes", () => {
  test("history scans all commits; --depth limits it", async () => {
    const repo = h.mkRepo();
    h.write(repo, "old.txt", `k=${KEYS.a}\n`);
    h.commitAll(repo, "old secret");
    h.git(repo, ["rm", "-q", "old.txt"]);
    h.commitAll(repo, "removed");
    h.write(repo, "x.txt", "x\n");
    h.commitAll(repo, "later");
    assert.deepEqual(files(await run({ cwd: repo, mode: "history" })), ["old.txt"]);
    assert.equal((await run({ cwd: repo, mode: "history", depth: 2 })).findings.length, 0);
  });

  const pushRepo = () => {
    const remote = h.tmp("remote");
    h.git(remote, ["init", "-q", "--bare", "-b", "main"]);
    const repo = h.mkRepo();
    h.git(repo, ["remote", "add", "origin", remote]);
    h.write(repo, "a.txt", "a\n");
    h.commitAll(repo, "init");
    h.git(repo, ["push", "-q", "-u", "origin", "main"]);
    return repo;
  };

  test("push: scans only commits the remote does not have (upstream range)", async () => {
    const repo = pushRepo();
    h.write(repo, "new.txt", `k=${KEYS.a}\n`);
    h.commitAll(repo, "unpushed");
    assert.deepEqual(files(await run({ cwd: repo, mode: "push" })), ["new.txt"]);
    h.git(repo, ["push", "-q"]);
    assert.equal((await run({ cwd: repo, mode: "push" })).findings.length, 0);
  });

  test("push: pre-push stdin for a brand-new branch scans commits not on any remote", async () => {
    const repo = pushRepo();
    h.git(repo, ["checkout", "-q", "-b", "topic"]);
    h.write(repo, "t.txt", `k=${KEYS.b}\n`);
    const sha = h.commitAll(repo, "topic");
    const refs = `refs/heads/topic ${sha} refs/heads/topic ${"0".repeat(40)}\n`;
    assert.deepEqual(files(await run({ cwd: repo, mode: "push", pushRefs: refs })), ["t.txt"]);
    const del = `(delete) ${"0".repeat(40)} refs/heads/old ${sha}\n`;
    assert.equal((await run({ cwd: repo, mode: "push", pushRefs: del })).findings.length, 0);
  });
});

describe("suppression", () => {
  test(".gitleaksignore fingerprints work in staged and ci modes and are counted", async () => {
    const repo = h.mkRepo();
    h.write(repo, "base.txt", "b\n");
    const base = h.commitAll(repo);
    h.write(repo, "a.txt", `k=${KEYS.a}\n`);
    h.write(repo, "b.txt", `k=${KEYS.b}\n`);
    h.write(repo, ".gitleaksignore", "# reviewed\na.txt:aws-access-token:1\n");
    h.git(repo, ["add", "-A"]);
    let r = await run({ cwd: repo });
    assert.deepEqual(files(r), ["b.txt"]);
    assert.equal(r.suppressed.ignoreFile, 1);
    const head = h.commitAll(repo);
    r = await run({ cwd: repo, mode: "ci", base, head });
    assert.deepEqual(files(r), ["b.txt"]);
  });

  test("baseline: known findings suppressed, new ones still reported", async () => {
    const repo = h.mkRepo();
    h.write(repo, "legacy.txt", `k=${KEYS.a}\n`);
    h.commitAll(repo);
    const first = await run({ cwd: repo, mode: "history" });
    const bl = path.join(repo, ".gitleaks-baseline.json");
    api.writeBaseline(first.findings, bl);
    h.write(repo, "fresh.txt", `k=${KEYS.b}\n`);
    h.commitAll(repo);
    const r = await run({ cwd: repo, mode: "history", baselinePath: bl });
    assert.deepEqual(files(r), ["fresh.txt"]);
    assert.equal(r.suppressed.baseline, 1);
  });

  test("a committed baseline file does not itself trigger gitleaks rules", async () => {
    const repo = h.mkRepo();
    h.write(repo, "legacy.txt", `k=${KEYS.a}\n`);
    h.commitAll(repo);
    const first = await run({ cwd: repo, mode: "history" });
    api.writeBaseline(first.findings, path.join(repo, "security", "known-findings.json"));
    h.git(repo, ["rm", "-q", "legacy.txt"]);
    h.commitAll(repo, "baseline under a custom name, not filtered by name");
    const r = await run({ cwd: repo, mode: "history", depth: 1 });
    assert.deepEqual(files(r), []);
  });
});

describe("engine, config and API", () => {
  test("an invalid gitleaks config surfaces the engine error", async () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaks.toml", "[[rules]]\nid = \nregex = broken\n");
    h.write(repo, "a.txt", "x\n");
    h.git(repo, ["add", "-A"]);
    await assert.rejects(run({ cwd: repo }), /gitleaks exited with code/);
  });

  test("scan() writes reports with redacted secrets by default", async () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", `k=${KEYS.a}\n`);
    h.git(repo, ["add", "-A"]);
    const out = h.tmp("api-out");
    const r = await h.withEnv(h.NO_CI, () =>
      api.scan({ version: h.ENGINE, cwd: repo, reports: ["json", "sarif", "html", "gitlab", "csv", "junit"].map((format) => ({ format, path: path.join(out, `r.${format}`) })) }),
    );
    assert.equal(r.reportPaths.length, 6);
    for (const p of r.reportPaths) {
      const body = fs.readFileSync(p, "utf8");
      assert.ok(!body.includes(KEYS.a), `${path.basename(p)} leaked the secret`);
      assert.ok(body.includes("a.txt"), `${path.basename(p)} misses the finding`);
    }
    JSON.parse(fs.readFileSync(path.join(out, "r.sarif"), "utf8"));
    JSON.parse(fs.readFileSync(path.join(out, "r.gitlab"), "utf8"));
  });

  test("not a git repository is a clear user error", async () => {
    await assert.rejects(run({ cwd: h.tmp("nogit") }), /Not inside a git repository/);
  });
});
