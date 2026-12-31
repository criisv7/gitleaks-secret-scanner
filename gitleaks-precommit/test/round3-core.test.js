"use strict";

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { execFileSync, spawnSync } = require("child_process");

const h = require("./helpers");
const api = require("../lib/index");
const { loadConfig } = require("../lib/config");
const { pushRanges } = require("../lib/scanner");
const hooks = require("../lib/hooks");
const R = require("../lib/reporters");
const C = require("../lib/constants");
const pkg = require("../package.json");

process.env.GIT_CONFIG_GLOBAL = h.EMPTY_GITCONFIG;
process.env.GIT_CONFIG_NOSYSTEM = "1";

const { KEYS } = h;
const posixOnly = process.platform === "win32" ? "POSIX shell / file names" : false;
const ALLOW_A = '[extend]\nuseDefault = true\n[allowlist]\npaths = ["a.txt"]\n';
const DEFAULT_ONLY = "[extend]\nuseDefault = true\n";
const payload = (repo, file, content) => JSON.stringify({ tool_name: "Write", cwd: repo, tool_input: { file_path: path.join(repo, file), content } });

before(async () => {
  await api.resolveEngine({ version: h.ENGINE });
});
after(h.cleanup);

describe("repository files cannot pick the scanned range", () => {
  test('.gitleaksrc "depth" / "scanDepth" no longer limit a history scan', () => {
    for (const key of ["depth", "scanDepth"]) {
      const repo = h.mkRepo();
      h.write(repo, "a.txt", `key = "${KEYS.a}"\n`);
      h.commitAll(repo, "secret");
      h.write(repo, ".gitleaksrc", JSON.stringify({ [key]: 1 }));
      h.commitAll(repo, "rc");
      const r = h.cli(["--diff-mode", "history"], { cwd: repo });
      assert.equal(r.status, 1, r.out);
      assert.match(r.stdout, /a\.txt:1/);
      assert.match(r.stderr, new RegExp(`Ignoring "${key}" in \\.gitleaksrc`));
    }
  });
});

describe("--config / -i / -b in .gitleaksrc additionalArgs", () => {
  const setupRepo = () => {
    const repo = h.mkRepo();
    h.write(repo, "custom.toml", ALLOW_A);
    h.write(repo, ".gitleaksrc", JSON.stringify({ additionalArgs: ["--config=custom.toml"] }));
    h.commitAll(repo, "cfg");
    h.write(repo, "a.txt", `key = "${KEYS.a}"\n`);
    h.git(repo, ["add", "a.txt"]);
    return repo;
  };

  test("an edit to the config they name invalidates the scan cache", () => {
    const repo = setupRepo();
    assert.equal(h.cli([], { cwd: repo }).status, 0);
    h.write(repo, "custom.toml", DEFAULT_ONLY);
    const r = h.cli([], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    assert.doesNotMatch(r.out, /already scanned clean/);
  });

  test("files and ci modes (temp-folder scans) load the config instead of exiting 2", () => {
    const repo = setupRepo();
    const files = h.cli(["--", "a.txt"], { cwd: repo });
    assert.equal(files.status, 0, files.out);
    const base = h.git(repo, ["rev-parse", "HEAD"]).trim();
    h.git(repo, ["commit", "-q", "-m", "a"]);
    const ci = h.cli(["--diff-mode", "ci", "--base", base, "--no-annotations"], { cwd: repo });
    assert.equal(ci.status, 0, ci.out);
    h.write(repo, "custom.toml", DEFAULT_ONLY);
    assert.equal(h.cli(["--", "a.txt"], { cwd: repo }).status, 1);
  });

  test("are read as configPath / ignorePath / baselinePath, resolved from the repository root", () => {
    const dir = h.tmp("lift");
    h.write(dir, ".gitleaksrc", JSON.stringify({ additionalArgs: ["-vc", "rules.toml", "-i=ign", "--baseline-path", "b.json", "--max-decode-depth=2"] }));
    const c = loadConfig([], dir, {});
    assert.deepEqual([c.configPath, c.ignorePath, c.baselinePath], ["rules.toml", "ign", "b.json"].map((p) => path.join(dir, p)));
    assert.deepEqual(c.passThrough, ["-v", "--max-decode-depth=2"]);
    assert.equal(loadConfig(["-c", "cli.toml"], dir, {}).configPath, "cli.toml");
  });
});

describe("hook setup", () => {
  const huskyProject = () => {
    const repo = h.mkRepo();
    h.write(repo, "package.json", '{ "name": "x" }\n');
    h.write(repo, "node_modules/husky/package.json", JSON.stringify({ version: "9.1.7", bin: { husky: "bin.js" } }));
    h.write(repo, "node_modules/husky/bin.js", 'require("fs").mkdirSync(".husky/_", { recursive: true }); require("fs").writeFileSync(".husky/_/h", "");\nrequire("child_process").execFileSync("git", ["config", "core.hooksPath", ".husky/_"]);\n');
    return repo;
  };

  test("--setup-husky upgrades a 2.x scanner line inside if/then/fi in place (valid sh, still conditional)", { skip: posixOnly }, () => {
    const repo = huskyProject();
    const hookFile = h.write(repo, ".husky/pre-commit", 'if [ "$CI" != "true" ]; then\n  npx gitleaks-secret-scanner\nfi\nnpm test\n');
    const r = h.cli(["--setup-husky"], { cwd: repo });
    assert.equal(r.status, 0, r.out);
    const text = fs.readFileSync(hookFile, "utf8");
    assert.equal(spawnSync("sh", ["-n", hookFile]).status, 0, text);
    assert.match(text, new RegExp(`then\\n  ${C.HOOK_MARKER}\\n  command -v npx[^\\n]*\\n  npx --yes gitleaks-secret-scanner@\\S+\\nfi\\nnpm test\\n$`));
  });

  test("--setup-git-hook --force upgrades a 2.x hook in place, keeping its other commands", () => {
    const repo = h.mkRepo();
    const hookFile = h.write(repo, ".git/hooks/pre-commit", "#!/bin/sh\nnpm run lint || exit 1\nnpx gitleaks-secret-scanner\n");
    const r = h.cli(["--setup-git-hook", "--force"], { cwd: repo });
    assert.equal(r.status, 0, r.out);
    const text = fs.readFileSync(hookFile, "utf8");
    assert.match(text, /^#!\/bin\/sh\nnpm run lint \|\| exit 1\n# gitleaks-secret-scanner\ncommand -v npx/);
    assert.ok(!fs.existsSync(`${hookFile}.backup`));
    assert.match(h.cli(["--setup-git-hook", "--force"], { cwd: repo }).stdout, /Already configured/);
  });

  test("generated hooks never run a bare `npx gitleaks-secret-scanner` (pinned, or --no-install for a local dependency)", () => {
    const plain = h.mkRepo();
    assert.equal(h.cli(["--setup-git-hook", "--hook", "pre-push"], { cwd: plain }).status, 0);
    const text = fs.readFileSync(path.join(plain, ".git", "hooks", "pre-push"), "utf8");
    assert.ok(text.includes(`npx --yes gitleaks-secret-scanner@${pkg.version} --diff-mode push\n`), text);
    const dir = h.tmp("dep");
    h.write(dir, "package.json", JSON.stringify({ devDependencies: { "gitleaks-secret-scanner": "^3" } }));
    assert.equal(hooks.defaultCommand("pre-commit", dir), "npx --no-install gitleaks-secret-scanner");
    assert.ok(hooks.alreadyConfigured("npx --no-install gitleaks-secret-scanner\n"));
  });

  test("--setup-git-hook from a monorepo sub-folder cds to the package that installs the scanner", () => {
    const repo = h.mkRepo();
    const project = path.join(repo, "apps", "web app");
    h.write(project, "package.json", JSON.stringify({ devDependencies: { "gitleaks-secret-scanner": "^3" } }));
    const r = h.cli(["--setup-git-hook"], { cwd: project });
    assert.equal(r.status, 0, r.out);
    const text = fs.readFileSync(path.join(repo, ".git", "hooks", "pre-commit"), "utf8");
    assert.ok(text.includes('(cd "apps/web app" && npx --no-install gitleaks-secret-scanner)\n'), text);
  });

  test("--setup-husky in a Yarn Plug'n'Play project explains the PnP problem instead of suggesting npm", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    h.write(repo, "package.json", JSON.stringify({ name: "x", packageManager: "yarn@4.5.3" }));
    h.write(repo, "yarn.lock", "");
    h.write(repo, ".pnp.cjs", "");
    const bin = h.tmp("yarnbin");
    const addHusky = `const f=require("path").join(process.cwd(),"package.json");const p=JSON.parse(require("fs").readFileSync(f,"utf8"));p.devDependencies={husky:"^9.1.7"};require("fs").writeFileSync(f,JSON.stringify(p))`;
    fs.writeFileSync(path.join(bin, "yarn"), `#!/bin/sh\n"${process.execPath}" -e '${addHusky}'\n`, { mode: 0o755 });
    const r = h.cli(["--setup-husky"], { cwd: repo, env: { PATH: `${bin}${path.delimiter}${process.env.PATH}` } });
    assert.equal(r.status, 2, r.out);
    assert.match(r.out, /Plug'n'Play/);
    assert.doesNotMatch(r.out, /npm install --save-dev husky/);
  });
});

describe("ci mode with file names that are not valid UTF-8", () => {
  test("two paths that decode to the same text are both scanned", { skip: posixOnly }, () => {
    for (const [secretName, cleanName] of [["cfg\xfe.txt", "cfg\xff.txt"], ["cfg\xff.txt", "cfg\xfe.txt"]]) {
      const repo = h.mkRepo();
      h.git(repo, ["commit", "-q", "--allow-empty", "-m", "base"]);
      const base = h.git(repo, ["rev-parse", "HEAD"]).trim();
      const blob = (text) => h.git(repo, ["hash-object", "-w", "--stdin"], { input: text }).trim();
      const s = blob(`key = "${KEYS.c}"\n`);
      const c = blob("clean\n");
      const input = Buffer.from(`100644 blob ${s}\t${secretName}\u0000100644 blob ${c}\t${cleanName}\u0000`, "latin1");
      const tree = execFileSync("git", ["mktree", "-z"], { cwd: repo, env: h.gitEnv(), input }).toString().trim();
      const head = h.git(repo, ["commit-tree", tree, "-p", base, "-m", "bad"]).trim();
      const r = h.cli(["--diff-mode", "ci", "--base", base, "--head", head, "--no-annotations", "--no-cache"], { cwd: repo });
      assert.equal(r.status, 1, r.out);
      assert.match(r.stdout, /1 secret\(s\) found/);
    }
  });
});

describe("git failures inside the engine fail the scan", () => {
  test("history scan of a blobless clone whose remote is gone exits 2 instead of passing", () => {
    const top = h.tmp("pc");
    const origin = path.join(top, "origin");
    fs.mkdirSync(origin);
    h.git(origin, ["init", "-q", "-b", "main"]);
    for (const [k, v] of [["user.email", "d@example.test"], ["user.name", "D"], ["uploadpack.allowFilter", "true"], ["commit.gpgsign", "false"]]) h.git(origin, ["config", k, v]);
    h.write(origin, "a.txt", `key = "${KEYS.a}"\n`);
    h.commitAll(origin, "1");
    h.write(origin, "a.txt", "clean\n");
    h.commitAll(origin, "2");
    h.git(top, ["clone", "-q", "--filter=blob:none", `file://${origin.split(path.sep).join("/")}`, "pclone"]);
    fs.renameSync(origin, `${origin}.gone`);
    const r = h.cli(["--diff-mode", "history"], { cwd: path.join(top, "pclone") });
    assert.equal(r.status, 2, r.out);
    assert.match(r.stderr, /git failed while gitleaks read the history/);
    assert.doesNotMatch(r.out, /No secrets found/);
  });
});

describe("a broken .gitleaksrc fails closed", () => {
  const repo = () => {
    const dir = h.mkRepo();
    h.write(dir, "sec/rules.toml", '[extend]\nuseDefault = true\n[[rules]]\nid = "corp-badge"\nregex = \'\'\'ZQX-[0-9]{12}\'\'\'\n');
    h.write(dir, ".gitleaksrc", '{\n "configPath": "sec/rules.toml",\n}\n');
    return dir;
  };
  const badge = () => `badge: ZQX-${"482915736104"}\n`;

  test("scans exit 2 on a trailing comma; --doctor-style commands only warn", () => {
    const dir = repo();
    h.write(dir, "app.yml", badge());
    h.git(dir, ["add", "app.yml"]);
    const r = h.cli(["--no-cache"], { cwd: dir });
    assert.equal(r.status, 2, r.out);
    assert.match(r.stderr, /Could not parse \.gitleaksrc/);
    assert.match(loadConfig(["--doctor"], dir, {}).warnings.join(), /Could not parse \.gitleaksrc/);
  });

  test("the agent hook blocks the write", () => {
    const dir = repo();
    const r = h.cli(["--agent-hook", "claude"], { cwd: dir, input: payload(dir, "cfg.yml", badge()) });
    assert.equal(r.status, 2, r.out);
  });

  test('a broken package.json fails only when it mentions "gitleaks-secret-scanner"', () => {
    const dir = h.tmp("pj");
    h.write(dir, "package.json", '{ "name": "x", }');
    assert.match(loadConfig([], dir, {}).warnings.join(), /Could not parse package\.json/);
    h.write(dir, "package.json", '{ "gitleaks-secret-scanner": { "configPath": "x.toml" }, }');
    assert.throws(() => loadConfig([], dir, {}), /Could not parse package\.json/);
  });
});

describe("pre-push with no ref lines on stdin", () => {
  test("scans every unpushed branch, not just HEAD", () => {
    const top = h.tmp("pp");
    const remote = path.join(top, "remote.git");
    h.git(top, ["init", "-q", "--bare", "-b", "main", remote]);
    const repo = h.mkRepo();
    h.write(repo, "r.md", "readme\n");
    h.commitAll(repo, "init");
    h.git(repo, ["remote", "add", "origin", remote]);
    h.git(repo, ["push", "-q", "-u", "origin", "main"]);
    h.git(repo, ["checkout", "-q", "-b", "feature"]);
    h.write(repo, "s.txt", `key = "${KEYS.b}"\n`);
    h.commitAll(repo, "leak");
    h.git(repo, ["checkout", "-q", "main"]);
    assert.deepEqual(pushRanges([], repo, {}), ["HEAD --branches --tags --not --remotes"]);
    const r = h.cli(["--diff-mode", "push"], { cwd: repo, input: "" });
    assert.equal(r.status, 1, r.out);
    assert.match(r.stdout, /s\.txt:1/);
  });
});

describe("agent hook", () => {
  test("engine --redact in additionalArgs cannot hide a swapped secret", () => {
    const repo = h.mkRepo();
    h.write(repo, "old.txt", `aws_key = "${KEYS.a}"\n`);
    h.write(repo, ".gitleaksrc", JSON.stringify({ additionalArgs: ["--redact"] }));
    const r = h.cli(["--agent-hook", "claude"], { cwd: repo, input: payload(repo, "old.txt", `aws_key = "${KEYS.d}"\n`) });
    assert.equal(r.status, 2, r.out);
    const same = h.cli(["--agent-hook", "claude"], { cwd: repo, input: payload(repo, "old.txt", `aws_key = "${KEYS.a}"\n# note\n`) });
    assert.equal(same.status, 0, same.out);
  });
});

describe("JUnit report", () => {
  test("keeps astral characters (emoji) in file names and drops lone surrogates", () => {
    const xml = R.toJunit([{ File: "\u{1F511}keys/prod.env", RuleID: "r", StartLine: 1, Description: "d\uD800", Fingerprint: "\u{1F511}keys/prod.env:r:1" }]);
    assert.ok(xml.includes('name="\u{1F511}keys/prod.env:1"'), xml);
    assert.ok(!xml.includes("\uD800"));
  });
});
