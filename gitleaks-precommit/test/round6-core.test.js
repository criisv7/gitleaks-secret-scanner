"use strict";

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const h = require("./helpers");
const api = require("../lib/index");
const hooks = require("../lib/hooks");
const I = require("../lib/installer");
const F = require("../lib/findings");
const { managedArgs } = require("../lib/engine");
const { pushRanges } = require("../lib/scanner");
const { redactUrl, compareVersions } = require("../lib/util");
const pkg = require("../package.json");

process.env.GIT_CONFIG_GLOBAL = h.EMPTY_GITCONFIG;
process.env.GIT_CONFIG_NOSYSTEM = "1";

const { KEYS } = h;
const posixOnly = process.platform === "win32" ? "POSIX shell / modes / symlinks" : false;
// Built at runtime so this file never holds a literal token.
const GH = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z5A";
const CORP = "CORP-" + "ABCDEFGHJK1234567890";
const PW = "Tk9f3x" + "Q2zLmP";
const fileUrl = (p) => `file://${p.split(path.sep).join("/")}`;
const quiet = () => {};

const FAKE_HUSKY = [
  'const { execFileSync } = require("child_process");',
  'const d = process.argv[2] || ".husky";',
  'require("fs").mkdirSync(d + "/_", { recursive: true });',
  'require("fs").writeFileSync(d + "/_/h", "husky runner");',
  'require("fs").writeFileSync(d + "/_/pre-commit", "husky hook");',
  'execFileSync("git", ["config", "core.hooksPath", d + "/_"]);',
].join("\n");
const huskyRepo = (dir) => {
  const repo = dir || h.mkRepo();
  h.write(repo, "package.json", '{ "name": "x" }\n');
  h.write(repo, "node_modules/husky/package.json", JSON.stringify({ version: "9.1.7", bin: { husky: "bin.js" } }));
  h.write(repo, "node_modules/husky/bin.js", FAKE_HUSKY);
  return repo;
};

before(async () => {
  await api.resolveEngine({ version: h.ENGINE });
});
after(h.cleanup);

describe("ci mode after a force-push", () => {
  // origin serves the old tip (as GitHub/GitLab do); feat's X adds a secret, then an amend that only touches a.txt gives Y.
  const forcePushed = () => {
    const origin = h.mkRepo();
    h.git(origin, ["config", "uploadpack.allowAnySHA1InWant", "true"]);
    h.write(origin, "i.txt", "init\n");
    h.commitAll(origin, "init");
    h.git(origin, ["checkout", "-q", "-b", "feat"]);
    h.write(origin, "s.txt", `aws_key = "${KEYS.a}"\n`);
    h.write(origin, "a.txt", "a\n");
    const X = h.commitAll(origin, "X");
    h.write(origin, "a.txt", "b\n");
    h.git(origin, ["commit", "-q", "-a", "--amend", "-m", "Y"]);
    return { origin, X, Y: h.git(origin, ["rev-parse", "HEAD"]).trim() };
  };

  for (const depth of [null, 1]) {
    test(`${depth ? "a shallow" : "a full"} clone still scans the file the secret is in`, () => {
      const { origin, X, Y } = forcePushed();
      const top = h.tmp("ci");
      h.git(top, ["clone", "-q", ...(depth ? ["--depth", String(depth)] : []), "--branch", "feat", fileUrl(origin), "c"]);
      const clone = path.join(top, "c");
      const r = h.cli(["--diff-mode", "ci"], { cwd: clone, env: { BASE_SHA: X, HEAD_SHA: Y } });
      assert.equal(r.status, 1, r.out);
      assert.match(r.out, /s\.txt/);
      if (!depth) assert.ok(!fs.existsSync(path.join(clone, ".git", "shallow")), "a full clone must not become shallow");
    });
  }
});

describe("history mode in a shallow clone", () => {
  test("fails instead of passing on the few commits it has; --depth still works", () => {
    const src = h.mkRepo();
    h.write(src, "s.txt", `aws_key = "${KEYS.b}"\n`);
    h.commitAll(src, "add");
    h.write(src, "s.txt", "gone\n");
    h.commitAll(src, "remove");
    for (let i = 0; i < 3; i++) {
      h.write(src, `f${i}.txt`, `${i}\n`);
      h.commitAll(src, `c${i}`);
    }
    const top = h.tmp("hist");
    h.git(top, ["clone", "-q", "--depth", "2", fileUrl(src), "c"]);
    const clone = path.join(top, "c");
    const r = h.cli(["--diff-mode", "history"], { cwd: clone });
    assert.equal(r.status, 2, r.out);
    assert.match(r.out, /shallow clone/);
    assert.equal(h.cli(["--diff-mode", "history", "--depth", "2"], { cwd: clone }).status, 0);
  });
});

describe("pre-push scans what the target remote lacks", () => {
  test("a commit already on another remote is scanned when pushed to a new one", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    const internal = h.tmp("internal");
    const pub = h.tmp("public");
    h.git(internal, ["init", "-q", "--bare"]);
    h.git(pub, ["init", "-q", "--bare"]);
    h.git(repo, ["remote", "add", "internal", internal]);
    h.git(repo, ["remote", "add", "public", pub]);
    h.write(repo, "s.txt", `aws_key = "${KEYS.c}"\n`);
    h.commitAll(repo, "secret");
    h.git(repo, ["push", "-q", "--no-verify", "internal", "main"]);
    const node = JSON.stringify(process.execPath);
    const r = h.cli(["--setup-git-hook", "--hook", "pre-push", "--command", `GITLEAKS_PUSH_REMOTE="$1" ${node} ${JSON.stringify(h.CLI)} --diff-mode push`], { cwd: repo });
    assert.equal(r.status, 0, r.out);
    const push = spawnSync("git", ["push", "public", "main"], { cwd: repo, env: h.gitEnv(), encoding: "utf8" });
    assert.notEqual(push.status, 0, push.stdout + push.stderr);
    assert.match(push.stdout + push.stderr, /s\.txt/);
    assert.equal(h.git(pub, ["for-each-ref"]).trim(), "");
  });

  test("the default pre-push block passes the remote; pushRanges limits to that remote", () => {
    assert.match(hooks.defaultCommand("pre-push"), /^GITLEAKS_PUSH_REMOTE="\$1" npx /);
    const repo = h.mkRepo();
    h.git(repo, ["remote", "add", "pub", "https://example.invalid/x.git"]);
    const sha = "a".repeat(40);
    const refs = [{ localRef: "refs/heads/main", localSha: sha, remoteRef: "refs/heads/main", remoteSha: "0".repeat(40) }];
    assert.deepEqual(pushRanges(refs, repo, { GITLEAKS_PUSH_REMOTE: "pub" }), [`${sha} --not --remotes=pub`]);
    // A URL or unknown name: every remote, as before.
    assert.deepEqual(pushRanges(refs, repo, { GITLEAKS_PUSH_REMOTE: "https://example.invalid/x.git" }), [`${sha} --not --remotes`]);
  });

  test("pre-commit framework: secrets on other branches of the same push are scanned", () => {
    const repo = h.mkRepo();
    const bare = h.tmp("bare");
    h.git(bare, ["init", "-q", "--bare"]);
    h.git(repo, ["remote", "add", "origin", bare]);
    h.write(repo, "a.txt", "a\n");
    const first = h.commitAll(repo, "a");
    h.git(repo, ["push", "-q", "origin", "main"]);
    h.git(repo, ["checkout", "-q", "-b", "feat3"]);
    h.write(repo, "t.txt", `token = "${GH}"\n`);
    h.commitAll(repo, "token");
    h.git(repo, ["checkout", "-q", "main"]);
    h.write(repo, "b.txt", "b\n");
    const tip = h.commitAll(repo, "b");
    const env = { PRE_COMMIT_FROM_REF: first, PRE_COMMIT_TO_REF: tip, PRE_COMMIT_REMOTE_NAME: "origin" };
    const r = h.cli(["--diff-mode", "push"], { cwd: repo, env });
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /t\.txt/);
  });
});

describe("baseline matching never falls back to the line for redacted secrets", () => {
  const baselined = () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", `aws_key = "${KEYS.a}"\n`);
    h.commitAll(repo, "a");
    assert.equal(h.cli(["--diff-mode", "history", "--create-baseline", ".gitleaks-baseline.json"], { cwd: repo }).status, 0);
    return repo;
  };

  test("--redact in additionalArgs does not hide a different secret on a baselined line", () => {
    const repo = baselined();
    h.write(repo, ".gitleaksrc", JSON.stringify({ additionalArgs: ["--redact"] }));
    h.write(repo, "a.txt", `aws_key = "${KEYS.b}"\n`);
    h.git(repo, ["add", "a.txt"]);
    const r = h.cli(["-b", ".gitleaks-baseline.json"], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    // The baselined secret itself is still suppressed.
    h.write(repo, "a.txt", `aws_key = "${KEYS.a}"\nx\n`);
    h.git(repo, ["add", "a.txt"]);
    assert.equal(h.cli(["-b", ".gitleaks-baseline.json"], { cwd: repo }).status, 0);
  });

  test("a baseline created with --redact in additionalArgs still records digests", () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaksrc", JSON.stringify({ additionalArgs: ["--redact"] }));
    h.write(repo, "a.txt", `aws_key = "${KEYS.a}"\n`);
    h.commitAll(repo, "a");
    assert.equal(h.cli(["--diff-mode", "history", "--create-baseline", "b.json"], { cwd: repo }).status, 0);
    const doc = JSON.parse(fs.readFileSync(path.join(repo, "b.json"), "utf8"));
    assert.ok(doc.findings.length && doc.findings.every((f) => /^[0-9a-f]{64}$/.test(f.Digest)), JSON.stringify(doc));
    assert.throws(() => F.writeBaseline([{ File: "a", RuleID: "r", StartLine: 1, Secret: "REDACTED" }], path.join(repo, "c.json")), /no digest/);
  });

  test("a redacted native report only suppresses its own commit's findings", () => {
    const repo = baselined();
    // Engines before 8.19 have only `detect`.
    const sub = h.ENGINE && compareVersions(h.ENGINE, "8.19.0") < 0 ? ["detect", "--source", "."] : ["git", "."];
    const r = h.cli([...sub, "--redact", "--report-format", "json", "--report-path", "native.json", "--exit-code", "0"], { cwd: repo });
    assert.equal(r.status, 0, r.out);
    assert.ok(fs.readFileSync(path.join(repo, "native.json"), "utf8").includes("REDACTED"));
    h.write(repo, "a.txt", `aws_key = "${KEYS.b}"\n`);
    h.git(repo, ["add", "a.txt"]);
    assert.equal(h.cli(["-b", "native.json"], { cwd: repo }).status, 1);
    assert.equal(h.cli(["--diff-mode", "history", "-b", "native.json"], { cwd: repo }).status, 0);
  });
});

describe("engine flags that would make a scan incomplete or leak secrets", () => {
  test("--timeout is dropped; log level and redaction are pinned last", () => {
    assert.deepEqual(managedArgs(["--timeout", "1", "-v", "--timeout=5", "--log-level", "fatal"]), ["-v", "--log-level", "fatal", "--log-level=info", "--redact=0"]);
  });

  test("--log-level fatal no longer hides a failed git read", () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", `aws_key = "${KEYS.a}"\n`);
    h.write(repo, "b.txt", "b content that is unique 4471\n");
    h.commitAll(repo, "c");
    const blob = h.git(repo, ["rev-parse", "HEAD:b.txt"]).trim();
    fs.rmSync(path.join(repo, ".git", "objects", blob.slice(0, 2), blob.slice(2)), { force: true });
    assert.equal(h.cli(["--diff-mode", "history"], { cwd: repo }).status, 2);
    const r = h.cli(["--diff-mode", "history", "--log-level", "fatal"], { cwd: repo });
    assert.equal(r.status, 2, r.out);
  });

  test("--verbose with debug/trace logging never prints raw secrets", () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", `aws_key = "${KEYS.d}" # gitleaks:allow\n`);
    h.write(repo, "c.txt", `x = "${Buffer.from(GH).toString("base64")}"\n`);
    h.git(repo, ["add", "-A"]);
    for (const level of ["debug", "trace"]) {
      const r = h.cli(["--verbose", "--log-level", level, "--no-cache"], { cwd: repo });
      assert.ok(!r.out.includes(GH) && !r.out.includes(KEYS.d), `${level}: ${r.out}`);
    }
  });
});

describe("scans that could not run at all", () => {
  test("--diff-mode all works in a sparse checkout with untracked files outside the cone", () => {
    const repo = h.mkRepo();
    h.write(repo, "in/a.txt", "a\n");
    h.write(repo, "out/b.txt", "b\n");
    h.commitAll(repo, "c");
    h.git(repo, ["sparse-checkout", "set", "in"]);
    h.write(repo, "in/new.txt", `aws_key = "${KEYS.a}"\n`);
    h.write(repo, "out/c.txt", "c\n");
    const r = h.cli(["--diff-mode", "all"], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /in\/new\.txt/);
  });

  test("files mode scans paths under a .git folder", () => {
    const repo = h.mkRepo();
    h.git(repo, ["config", "remote.origin.url", `https://u:${GH}@github.com/x/y`]);
    const r = h.cli(["--diff-mode", "files", "--", ".git/config"], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /\.git\/config/);
  });
});

describe("husky setup", () => {
  test("the block goes before a final exit/exec, which would stop the shell before it", { skip: posixOnly }, () => {
    for (const end of ["exit 0", "exec true"]) {
      const repo = huskyRepo();
      h.write(repo, ".husky/pre-commit", `echo lint ok\n${end}\n`);
      hooks.setupHusky({ cwd: repo, command: "echo SCANNER-RAN", log: quiet });
      const text = fs.readFileSync(path.join(repo, ".husky/pre-commit"), "utf8");
      assert.ok(text.indexOf("SCANNER-RAN") < text.indexOf(end), text);
      assert.match(spawnSync("sh", [path.join(repo, ".husky/pre-commit")], { cwd: repo, encoding: "utf8" }).stdout, /SCANNER-RAN/);
    }
    // exec with only a redirection keeps the shell running: appended as before.
    const repo = huskyRepo();
    h.write(repo, ".husky/pre-commit", "exec < /dev/null\necho lint ok\n");
    hooks.setupHusky({ cwd: repo, command: "echo SCANNER-RAN", log: quiet });
    assert.match(fs.readFileSync(path.join(repo, ".husky/pre-commit"), "utf8"), /echo lint ok\n\n.*\n.*SCANNER-RAN\n$/);
  });

  test("refuses a symlink inside .husky/_ (husky would write through it)", { skip: posixOnly }, () => {
    const repo = huskyRepo();
    const victim = path.join(h.tmp("victim"), "victim.txt");
    fs.writeFileSync(victim, "IMPORTANT USER DATA\n");
    fs.mkdirSync(path.join(repo, ".husky", "_"), { recursive: true });
    fs.symlinkSync(victim, path.join(repo, ".husky", "_", "pre-commit"));
    assert.throws(() => hooks.setupHusky({ cwd: repo, command: "echo x", log: quiet }), /symlink or not a regular file/);
    assert.equal(fs.readFileSync(victim, "utf8"), "IMPORTANT USER DATA\n");
  });

  test("husky 8 (core.hooksPath=.husky) upgrades instead of refusing", () => {
    const repo = huskyRepo();
    h.git(repo, ["config", "core.hooksPath", ".husky"]);
    h.write(repo, ".husky/pre-commit", '#!/usr/bin/env sh\n. "$(dirname -- "$0")/_/husky.sh"\n\n# Gitleaks secret scanning\nnpx gitleaks-secret-scanner\n');
    h.write(repo, ".husky/commit-msg", "#!/bin/sh\necho msg\n");
    const res = hooks.setupHusky({ cwd: repo, log: quiet });
    assert.equal(res.status, "replaced");
  });

  test("a 2.x upgrade in a sub-folder keeps root-relative arguments outside any cd", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    const web = path.join(repo, "web");
    huskyRepo(web);
    h.write(web, "package.json", JSON.stringify({ name: "w", devDependencies: { [pkg.name]: "*" } }));
    h.write(web, ".husky/pre-commit", "npx gitleaks-secret-scanner --config web/rules.toml || exit 1\n");
    hooks.setupHusky({ cwd: web, log: quiet });
    const text = fs.readFileSync(path.join(web, ".husky/pre-commit"), "utf8");
    assert.ok(!text.includes("(cd"), text);
    assert.match(text, /npx --prefix "web" --no-install gitleaks-secret-scanner --config web\/rules\.toml \|\| exit 1\n?$/);
  });

  test("a backslash at the end of a comment does not swallow the next command", () => {
    const repo = h.mkRepo();
    const hookFile = h.write(repo, ".git/hooks/pre-commit", "#!/bin/sh\nnpx gitleaks-secret-scanner # block secrets, see C:\\\necho LINT-RAN\n");
    hooks.setupGitHook({ cwd: repo, force: true, log: quiet });
    assert.match(fs.readFileSync(hookFile, "utf8"), /\necho LINT-RAN\n?$/);
  });
});

describe("--setup-git-hook with a global core.hooksPath", () => {
  test("refuses without --force; with it, writes a repository-independent block", () => {
    const shared = h.tmp("globalhooks");
    const cfg = path.join(h.tmp("gcfg"), "gitconfig");
    fs.writeFileSync(cfg, `[core]\n\thooksPath = ${shared.split(path.sep).join("/")}\n`);
    const repo = h.mkRepo();
    const web = path.join(repo, "web");
    h.write(web, "package.json", JSON.stringify({ name: "w", devDependencies: { [pkg.name]: "*" } }));
    return h.withEnv({ GIT_CONFIG_GLOBAL: cfg }, () => {
      assert.throws(() => hooks.setupGitHook({ cwd: web, log: quiet }), /outside this repository/);
      assert.ok(!fs.existsSync(path.join(shared, "pre-commit")));
      hooks.setupGitHook({ cwd: web, force: true, log: quiet });
      const text = fs.readFileSync(path.join(shared, "pre-commit"), "utf8");
      assert.ok(!text.includes("cd ") && text.includes(`npx --yes ${pkg.name}@${pkg.version}`), text);
    });
  });
});

describe("secrets in reports, logs and files", () => {
  test("a suppressed secret quoted in a commit message is redacted in json/csv reports and --format json", () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", `old = ${KEYS.a}\n`);
    h.write(repo, "b.txt", `tok = ${GH}\n`);
    const sha = h.commitAll(repo, `move old key ${KEYS.a} to a.txt, add b`);
    h.write(repo, ".gitleaksignore", `${sha}:a.txt:aws-access-token:1\n`);
    const r = h.cli(["--diff-mode", "history", "--report", "json=r.json", "--report", "csv=r.csv", "--format", "json"], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    for (const text of [r.stdout, fs.readFileSync(path.join(repo, "r.json"), "utf8"), fs.readFileSync(path.join(repo, "r.csv"), "utf8")]) assert.ok(!text.includes(KEYS.a), text);
  });

  test("overwriting a report keeps its file mode", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", `aws_key = "${KEYS.a}"\n`);
    h.git(repo, ["add", "a.txt"]);
    const report = h.write(repo, "priv.json", "");
    fs.chmodSync(report, 0o600);
    assert.equal(h.cli(["--no-cache", "--include-secrets", "--report", "json=priv.json"], { cwd: repo }).status, 1);
    assert.equal(fs.statSync(report).mode & 0o777, 0o600);
  });

  test("mirror and proxy credentials are masked in --doctor and download errors", () => {
    assert.equal(redactUrl(`https://ci-bot:${PW}@artifacts.example.invalid/g`), "https://***@artifacts.example.invalid/g");
    const repo = h.mkRepo();
    const doctor = h.cli(["--doctor"], { cwd: repo, env: { GITLEAKS_DOWNLOAD_BASE_URL: `https://ci-bot:${PW}@artifacts.example.invalid/gitleaks` } });
    assert.match(doctor.out, /Download mirror/);
    assert.ok(!doctor.out.includes(PW), doctor.out);
    const install = h.cli(["--install-only"], { cwd: repo, env: { GITLEAKS_CACHE_DIR: h.tmp("empty"), HTTPS_PROXY: `http://bob:${PW}#x@proxy.example.invalid:3128` } });
    assert.match(install.out, /not a valid proxy URL/);
    assert.ok(!install.out.includes(PW), install.out);
  });

  test("a plain-http mirror cannot vouch for a version without bundled checksums", () =>
    h.withEnv({ GITLEAKS_DOWNLOAD_BASE_URL: "http://mirror.example.invalid/gitleaks" }, async () => {
      await assert.rejects(I.expectedChecksum("8.29.0", I.assetName("8.29.0")), /plain http/);
    }));
});

describe("agent hook uses the target file's repository config", () => {
  test("a custom-rule secret written into another repository is blocked", () => {
    const ax = h.mkRepo();
    const ay = h.mkRepo();
    h.write(ay, ".gitleaks.toml", '[extend]\nuseDefault = true\n\n[[rules]]\nid = "corp-token"\nregex = \'\'\'CORP-[A-Z0-9]{20}\'\'\'\n');
    const event = { tool_name: "Write", cwd: ax, tool_input: { file_path: path.join(ay, "run.sh"), content: `curl -H "X: ${CORP}" host\n` } };
    const r = h.cli(["--agent-hook", "claude"], { cwd: ax, input: JSON.stringify(event) });
    assert.equal(r.status, 2, r.out);
    assert.match(r.stderr, /corp-token/);
  });
});
