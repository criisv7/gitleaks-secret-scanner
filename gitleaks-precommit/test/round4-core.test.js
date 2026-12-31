"use strict";

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const h = require("./helpers");
const api = require("../lib/index");
const hooks = require("../lib/hooks");
const { loadConfig } = require("../lib/config");
const { engineEnv } = require("../lib/engine");
const C = require("../lib/constants");
const pkg = require("../package.json");

process.env.GIT_CONFIG_GLOBAL = h.EMPTY_GITCONFIG;
process.env.GIT_CONFIG_NOSYSTEM = "1";

const { KEYS } = h;
const posixOnly = process.platform === "win32" ? "POSIX shell / symlinks" : false;
// Built at runtime so this file never holds a literal token.
const GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
const quiet = () => {};
const isolated = (fn) => h.withEnv({ GIT_CONFIG_GLOBAL: h.EMPTY_GITCONFIG, GIT_CONFIG_NOSYSTEM: "1" }, fn);

// A husky 9 stand-in: honours HUSKY=0 like the real one (message on stdout, exit 0), else sets core.hooksPath.
const FAKE_HUSKY = [
  'const { execFileSync } = require("child_process");',
  'if (process.env.HUSKY === "0") { console.log("HUSKY=0 skip install"); process.exit(0); }',
  'const d = process.argv[2] || ".husky";',
  'require("fs").mkdirSync(d + "/_", { recursive: true });',
  'require("fs").writeFileSync(d + "/_/h", "");',
  'execFileSync("git", ["config", "core.hooksPath", d + "/_"]);',
].join("\n");
const addHusky = (dir) => {
  h.write(dir, "node_modules/husky/package.json", JSON.stringify({ version: "9.1.7", bin: { husky: "bin.js" } }));
  h.write(dir, "node_modules/husky/bin.js", FAKE_HUSKY);
};
const huskyRepo = () => {
  const repo = h.mkRepo();
  h.write(repo, "package.json", '{ "name": "x" }\n');
  addHusky(repo);
  return repo;
};

before(async () => {
  await api.resolveEngine({ version: h.ENGINE });
});
after(h.cleanup);

describe("2.x hook upgrade", () => {
  // sub/ is an npm project whose scanner "finds a secret" (exits 1) on every run.
  const monorepo = (hookText) => {
    const repo = h.mkRepo();
    h.write(repo, "sub/package.json", JSON.stringify({ name: "sub", devDependencies: { [pkg.name]: "*" } }));
    fs.chmodSync(h.write(repo, `sub/node_modules/.bin/${pkg.name}`, "#!/bin/sh\necho FOUND-SECRET\nexit 1\n"), 0o755);
    h.write(repo, ".gitignore", "node_modules\n");
    const hookFile = h.write(repo, ".git/hooks/pre-commit", hookText);
    fs.chmodSync(hookFile, 0o755);
    return { repo, hookFile };
  };

  test("from a monorepo sub-folder keeps '|| exit 1' outside the subshell, so a finding still blocks the commit", { skip: posixOnly }, () => {
    const { repo, hookFile } = monorepo("#!/bin/sh\n# Gitleaks secret scanning\nnpx gitleaks-secret-scanner || exit 1\necho lint ok\n");
    const r = h.cli(["--setup-git-hook", "--force"], { cwd: path.join(repo, "sub") });
    assert.equal(r.status, 0, r.out);
    const text = fs.readFileSync(hookFile, "utf8");
    assert.match(text, /\(cd "sub" && npx --no-install gitleaks-secret-scanner\) \|\| exit 1\n/, text);
    h.write(repo, "a.txt", "x\n");
    h.git(repo, ["add", "a.txt"]);
    const commit = spawnSync("git", ["commit", "-q", "-m", "x"], { cwd: repo, env: h.gitEnv(), encoding: "utf8" });
    assert.notEqual(commit.status, 0, commit.stdout + commit.stderr);
    assert.doesNotMatch(commit.stdout + commit.stderr, /lint ok/);
  });

  test("a trailing '&&' stays valid sh after the upgrade", { skip: posixOnly }, () => {
    const { repo, hookFile } = monorepo("#!/bin/sh\nnpx gitleaks-secret-scanner --diff-mode staged &&\n  echo tests-pass\n");
    assert.equal(h.cli(["--setup-git-hook", "--force"], { cwd: path.join(repo, "sub") }).status, 0);
    const text = fs.readFileSync(hookFile, "utf8");
    assert.equal(spawnSync("sh", ["-n", hookFile]).status, 0, text);
    assert.match(text, /\(cd "sub" && npx --no-install gitleaks-secret-scanner --diff-mode staged\) &&\n {2}echo tests-pass/, text);
  });

  test("a pinned 2.x version or npx options are replaced by this version's pinned command", () => {
    for (const line of ["npx gitleaks-secret-scanner@2.1.1", "npx -y gitleaks-secret-scanner --diff-mode all"]) {
      const repo = h.mkRepo();
      const hookFile = h.write(repo, ".git/hooks/pre-commit", `#!/bin/sh\n${line}\n`);
      assert.equal(h.cli(["--setup-git-hook", "--force"], { cwd: repo }).status, 0);
      const text = fs.readFileSync(hookFile, "utf8");
      const cmd = text.split("\n").find((l) => l.startsWith("npx"));
      assert.match(cmd, new RegExp(`^npx --yes gitleaks-secret-scanner@${pkg.version.replace(/\./g, "\\.")}( --diff-mode all)?$`), text);
      assert.doesNotMatch(text, /2\.1\.1|-y /);
    }
  });
});

describe("--setup-husky", () => {
  test("refuses a .husky/<hook> symlink that points outside the repository (no append, no chmod)", { skip: posixOnly }, async () => {
    const repo = huskyRepo();
    const victim = path.join(path.dirname(repo), `victim-${path.basename(repo)}`);
    fs.writeFileSync(victim, "export FOO=1\n", { mode: 0o600 });
    fs.mkdirSync(path.join(repo, ".husky"));
    fs.symlinkSync(victim, path.join(repo, ".husky", "pre-commit"));
    await isolated(() => assert.throws(() => hooks.setupHusky({ cwd: repo, install: false, log: quiet }), /symlink/));
    assert.equal(fs.readFileSync(victim, "utf8"), "export FOO=1\n");
    assert.equal(fs.statSync(victim).mode & 0o777, 0o600);
    fs.rmSync(victim);
  });

  test("refuses to hide an existing core.hooksPath or .git/hooks hook without --force, warns with it", async () => {
    const repo = huskyRepo();
    h.git(repo, ["config", "core.hooksPath", ".githooks"]);
    h.write(repo, ".githooks/pre-commit", "#!/bin/sh\necho TEAM-HOOK\nexit 1\n");
    await isolated(() => assert.throws(() => hooks.setupHusky({ cwd: repo, install: false, log: quiet }), /would stop running.*\.githooks/));
    assert.equal(h.git(repo, ["config", "core.hooksPath"]).trim(), ".githooks");
    const logs = [];
    await isolated(() => hooks.setupHusky({ cwd: repo, install: false, force: true, log: (m) => logs.push(m) }));
    assert.match(logs.join("\n"), /no longer run under husky/);
    assert.equal(h.git(repo, ["config", "core.hooksPath"]).trim(), ".husky/_");

    const plain = huskyRepo();
    h.write(plain, ".git/hooks/pre-commit", "#!/bin/sh\nnpm run lint\n");
    await isolated(() => assert.throws(() => hooks.setupHusky({ cwd: plain, install: false, log: quiet }), /would stop running/));
  });

  test("finds husky hoisted to a workspace root's node_modules instead of reinstalling it", async () => {
    const repo = h.mkRepo();
    h.write(repo, "package.json", JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"] }));
    addHusky(repo);
    const app = path.join(repo, "packages", "app");
    h.write(app, "package.json", '{ "name": "app" }\n');
    const res = await isolated(() => hooks.setupHusky({ cwd: app, install: false, log: quiet }));
    assert.equal(res.huskyVersion, "9.1.7");
    assert.equal(h.git(repo, ["config", "core.hooksPath"]).trim(), "packages/app/.husky/_");
    assert.equal(JSON.parse(fs.readFileSync(path.join(app, "package.json"), "utf8")).devDependencies, undefined);
  });

  test("fails when husky skips its install (HUSKY=0) instead of reporting success", async () => {
    const repo = huskyRepo();
    await h.withEnv({ GIT_CONFIG_GLOBAL: h.EMPTY_GITCONFIG, GIT_CONFIG_NOSYSTEM: "1", HUSKY: "0" }, () =>
      assert.throws(() => hooks.setupHusky({ cwd: repo, install: false, log: quiet }), /husky did not install its hooks.*HUSKY=0 skip install/s),
    );
    assert.equal(fs.existsSync(path.join(repo, ".husky", "pre-commit")), false);
  });
});

describe("--setup-git-hook and --doctor", () => {
  test("a custom husky dir (core.hooksPath=<dir>/_) counts as husky: --force never writes into '_'", async () => {
    const repo = huskyRepo();
    spawnSync(process.execPath, [path.join(repo, "node_modules/husky/bin.js"), ".config/hooks"], { cwd: repo, env: h.gitEnv() });
    assert.equal(h.git(repo, ["config", "core.hooksPath"]).trim(), ".config/hooks/_");
    const r = h.cli(["--setup-git-hook", "--force"], { cwd: repo });
    assert.equal(r.status, 2, r.out);
    assert.match(r.out, /uses husky/);
    assert.equal(fs.existsSync(path.join(repo, ".config/hooks/_/pre-commit")), false);
  });

  test("a comment that starts with the marker is not an installed hook", () => {
    const repo = h.mkRepo();
    const text = `#!/bin/sh\n${C.HOOK_MARKER}: disabled until the engine download works\n# npx --no-install gitleaks-secret-scanner\nexit 0\n`;
    const hookFile = h.write(repo, ".git/hooks/pre-commit", text);
    assert.equal(hooks.alreadyConfigured(text), false);
    assert.deepEqual(hooks.findInstalledHooks(repo).found, []);
    const r = h.cli(["--setup-git-hook", "--force"], { cwd: repo });
    assert.equal(r.status, 0, r.out);
    assert.match(fs.readFileSync(hookFile, "utf8"), /^npx .*gitleaks-secret-scanner/m);
    assert.equal(fs.readFileSync(`${hookFile}.backup`, "utf8"), text);
  });

  test("--doctor fails (exit 2, no 'default rules') when .gitleaksrc is unparsable or mistyped", () => {
    for (const rc of ['{"configPath":"custom.toml",}', '{"configPath":["custom.toml"],"warnOnly":"false"}']) {
      const repo = h.mkRepo();
      h.write(repo, ".gitleaksrc", rc);
      const r = h.cli(["--doctor"], { cwd: repo });
      assert.equal(r.status, 2, r.out);
      assert.doesNotMatch(r.stdout, /All checks passed|default rules/);
      assert.match(r.stdout, /Scanner config invalid/);
    }
  });
});

describe("files the repository controls", () => {
  test("--init refuses a .gitleaks.toml symlink, dangling or not, even with --force", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    const outside = path.join(path.dirname(repo), `planted-${path.basename(repo)}`);
    fs.symlinkSync(outside, path.join(repo, ".gitleaks.toml"));
    for (const args of [["--init"], ["--init", "--force"]]) {
      const r = h.cli(args, { cwd: repo });
      assert.equal(r.status, 2, r.out);
      assert.match(r.out, /symlink/);
      assert.equal(fs.existsSync(outside), false);
    }
    fs.writeFileSync(outside, "mine\n");
    assert.equal(h.cli(["--init", "--force"], { cwd: repo }).status, 2);
    assert.equal(fs.readFileSync(outside, "utf8"), "mine\n");
    fs.rmSync(outside);
  });

  test("an rc report path inside .git is refused (the hook and .git/config stay intact)", () => {
    const repo = h.mkRepo();
    const hookFile = h.write(repo, ".git/hooks/pre-commit", "#!/bin/sh\nexit 0\n");
    for (const spec of ["json=.git/hooks/pre-commit", "csv=.git/config", "json=.GIT/x.json"]) {
      h.write(repo, ".gitleaksrc", JSON.stringify({ reports: [spec] }));
      h.write(repo, "b.txt", "hi\n");
      h.git(repo, ["add", "b.txt", ".gitleaksrc"]);
      const r = h.cli(["-q"], { cwd: repo });
      assert.equal(r.status, 2, r.out);
      assert.match(r.out, /inside the \.git folder/);
    }
    assert.equal(fs.readFileSync(hookFile, "utf8"), "#!/bin/sh\nexit 0\n");
    assert.match(h.git(repo, ["status", "--short"]), /b\.txt/);
  });

  test("a dangling .gitleaksrc symlink stops the scan instead of being ignored", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    fs.symlinkSync("../shared-missing/.gitleaksrc", path.join(repo, ".gitleaksrc"));
    h.write(repo, "b.txt", "hi\n");
    h.git(repo, ["add", "b.txt"]);
    const r = h.cli([], { cwd: repo });
    assert.equal(r.status, 2, r.out);
    assert.match(r.out, /Could not read \.gitleaksrc/);
  });

  test("a sub-folder named '..pkg' still gets the sub-folder config warning", () => {
    const repo = h.mkRepo();
    h.write(repo, "..pkg/.gitleaks.toml", "[extend]\nuseDefault = true\n");
    const { warnings } = loadConfig([], repo, {}, path.join(repo, "..pkg"));
    assert.ok(warnings.some((w) => w.includes("Ignoring ..pkg/.gitleaks.toml")), warnings.join("\n"));
  });

  test("an rc report under a dangling symlinked folder is a config error, not an 'Unexpected error'", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    const outside = h.tmp("outside");
    fs.symlinkSync(path.join(outside, "newdir"), path.join(repo, "out"));
    fs.symlinkSync(path.join(repo, "missing"), path.join(repo, "in"));
    h.write(repo, "a.txt", `k = "${KEYS.a}"\n`);
    h.git(repo, ["add", "a.txt"]);
    for (const [spec, why] of [
      ["json=out/r.json", /outside the repository/],
      ["json=in/r.json", /Could not write/],
    ]) {
      h.write(repo, ".gitleaksrc", JSON.stringify({ reports: [spec] }));
      const r = h.cli(["-q"], { cwd: repo });
      assert.equal(r.status, 2, r.out);
      assert.match(r.out, why);
      assert.doesNotMatch(r.out, /Unexpected error/);
    }
    assert.deepEqual(fs.readdirSync(outside), []);
  });
});

describe("the engine's git log ignores the user's git config", () => {
  test("color.ui=always: staged and history scans still find the secret", () => {
    const cfg = path.join(h.tmp("cfg"), "gitconfig");
    fs.writeFileSync(cfg, "[color]\n\tui = always\n\tdiff = always\n");
    const repo = h.mkRepo();
    h.write(repo, "README", "base\n");
    h.commitAll(repo, "init");
    h.write(repo, "a.txt", `key = "${KEYS.a}"\n`);
    h.git(repo, ["add", "a.txt"]);
    const env = { GIT_CONFIG_GLOBAL: cfg };
    const staged = h.cli(["--diff-mode", "staged"], { cwd: repo, env });
    assert.equal(staged.status, 1, staged.out);
    h.git(repo, ["commit", "-q", "-m", "secret"]);
    const history = h.cli(["--diff-mode", "history"], { cwd: repo, env });
    assert.equal(history.status, 1, history.out);
    assert.match(history.stdout, /a\.txt:1/);
  });

  test("diff.noprefix=true: findings keep their full path, so an anchored allowlist does not hide them", () => {
    const repo = h.mkRepo();
    h.write(repo, "README", "base\n");
    h.commitAll(repo, "init");
    h.git(repo, ["config", "diff.noprefix", "true"]);
    h.write(repo, "deploy/tests/fixtures/real.txt", `key = "${KEYS.b}"\n`);
    h.write(repo, ".gitleaks.toml", "[extend]\nuseDefault = true\n[allowlist]\npaths = ['^tests/fixtures/']\n");
    h.git(repo, ["add", "-A"]);
    const staged = h.cli(["--diff-mode", "staged", "--json", "--no-cache"], { cwd: repo });
    assert.equal(staged.status, 1, staged.out);
    assert.deepEqual(JSON.parse(staged.stdout).findings.map((f) => f.File), ["deploy/tests/fixtures/real.txt"]);
    h.git(repo, ["commit", "-q", "-m", "x"]);
    const history = h.cli(["--diff-mode", "history", "--json"], { cwd: repo });
    assert.equal(JSON.parse(history.stdout).findings[0].File, "deploy/tests/fixtures/real.txt");
  });

  test("engineEnv appends its settings after GIT_CONFIG_* entries the caller set", () => {
    const env = engineEnv({ GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "core.autocrlf", GIT_CONFIG_VALUE_0: "input", GIT_CONFIG_PARAMETERS: "'color.ui'='always'" });
    assert.equal(env.GIT_CONFIG_KEY_0, "core.autocrlf");
    assert.equal(env.GIT_CONFIG_KEY_1, "color.ui");
    assert.equal(env.GIT_CONFIG_VALUE_1, "never");
    assert.ok(Number(env.GIT_CONFIG_COUNT) > 2);
    assert.match(env.GIT_CONFIG_PARAMETERS, /^'color\.ui'='always' .*'color\.ui'='never'/);
  });
});

describe("scans and output", () => {
  test("history --depth on an unborn HEAD reports nothing to scan (exit 0, no git fsck hint)", () => {
    const repo = h.mkRepo();
    const r = h.cli(["--diff-mode", "history", "--depth", "5"], { cwd: repo });
    assert.equal(r.status, 0, r.out);
    assert.doesNotMatch(r.out, /fsck/);
  });

  test("a secret quoted in the commit message is redacted in JSON/CSV reports and --json stdout", () => {
    const repo = h.mkRepo();
    h.write(repo, "s.txt", `k=${GH}\n`);
    h.git(repo, ["add", "s.txt"]);
    h.git(repo, ["commit", "-q", "-m", `add token ${GH} for deploy`]);
    const r = h.cli(["--diff-mode", "history", "--json", "--report", "csv=h.csv", "--report", "json=h.json"], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    for (const text of [r.stdout, fs.readFileSync(path.join(repo, "h.csv"), "utf8"), fs.readFileSync(path.join(repo, "h.json"), "utf8")]) {
      assert.ok(!text.includes(GH), text);
      assert.match(text, /add token REDACTED for deploy/);
    }
  });

  test("the agent hook blocks a Write/Edit/MultiEdit/NotebookEdit payload it cannot read", () => {
    const repo = h.mkRepo();
    const run = (event) => h.cli(["--agent-hook", "claude"], { cwd: repo, input: JSON.stringify({ cwd: repo, ...event }) });
    const bad = [
      { tool_name: "Write", tool_input: { path: "x.js", content: `k="${GH}"` } },
      { tool_name: "Write" },
      { tool_name: "Write", tool_input: { file_path: "x.js", content: { text: GH } } },
      { tool_name: "Write", tool_input: JSON.stringify({ file_path: "x.js", content: GH }) },
      { tool_name: "Edit", tool_input: { file_path: "a.txt", old_string: "hi", new_str: GH } },
      { tool_name: "MultiEdit", tool_input: { file_path: "a.txt", edits: { 0: { old_string: "hi", new_string: GH } } } },
      { tool_name: "MultiEdit", tool_input: { file_path: "a.txt", edits: [{ old_string: "hi", new_str: GH }] } },
      { tool_name: "NotebookEdit", tool_input: { notebook_path: "n.ipynb", source: GH } },
    ];
    for (const event of bad) {
      const r = run(event);
      assert.equal(r.status, 2, `${JSON.stringify(event)}\n${r.out}`);
      assert.match(r.stderr, /could not read the \w+ payload/);
    }
    assert.equal(run({ tool_name: "NotebookEdit", tool_input: { notebook_path: "n.ipynb", cell_id: "c1", edit_mode: "delete" } }).status, 0);
    assert.equal(run({ tool_name: "Bash", tool_input: { command: "ls" } }).status, 0);
  });

  test("SARIF columns are UTF-16 code units (columnKind set), so the region covers the secret on non-ASCII lines", () => {
    const repo = h.mkRepo();
    const lines = ["const café_ñandú_日本 = 1;", `const café_ñandú_日本 = "${GH}";`];
    h.write(repo, "u.js", lines.join("\n") + "\n");
    for (const args of [["--diff-mode", "files", "--", "u.js"], ["--diff-mode", "staged", "--no-cache"]]) {
      h.git(repo, ["add", "u.js"]);
      const r = h.cli(["--report", "sarif=u.sarif", ...args], { cwd: repo });
      assert.equal(r.status, 1, r.out);
      const run = JSON.parse(fs.readFileSync(path.join(repo, "u.sarif"), "utf8")).runs[0];
      assert.equal(run.columnKind, "utf16CodeUnits");
      const { region } = run.results[0].locations[0].physicalLocation;
      assert.equal(lines[region.startLine - 1].slice(region.startColumn - 1, region.endColumn - 1), GH, JSON.stringify(region));
    }
  });

  test("GITLEAKS_SKIP=1 with --json / --format gitlab still prints a valid document", () => {
    const repo = h.mkRepo();
    h.write(repo, "s.js", "x\n");
    const env = { GITLEAKS_SKIP: "1" };
    const json = h.cli(["--diff-mode", "files", "--json", "--", "s.js"], { cwd: repo, env });
    assert.equal(json.status, 0, json.out);
    const doc = JSON.parse(json.stdout);
    assert.equal(doc.skipped, true);
    assert.deepEqual(doc.findings, []);
    const gl = h.cli(["--diff-mode", "files", "--format", "gitlab", "--", "s.js"], { cwd: repo, env });
    assert.deepEqual(JSON.parse(gl.stdout).vulnerabilities, []);
  });
});
