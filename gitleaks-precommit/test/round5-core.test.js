"use strict";

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { spawnSync, execFileSync } = require("child_process");

const h = require("./helpers");
const api = require("../lib/index");
const hooks = require("../lib/hooks");
const { engineEnv, ENGINE_GIT_CONFIG } = require("../lib/engine");
const C = require("../lib/constants");
const pkg = require("../package.json");

process.env.GIT_CONFIG_GLOBAL = h.EMPTY_GITCONFIG;
process.env.GIT_CONFIG_NOSYSTEM = "1";

const { KEYS } = h;
const posixOnly = process.platform === "win32" ? "POSIX shell / symlinks" : false;
// Built at runtime so this file never holds a literal token.
const GH = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z5A";
const PINNED = `npx --yes ${pkg.name}@${pkg.version}`;
const quiet = () => {};
const isolated = (fn) => h.withEnv({ GIT_CONFIG_GLOBAL: h.EMPTY_GITCONFIG, GIT_CONFIG_NOSYSTEM: "1" }, fn);

// A husky 9 stand-in: honours HUSKY=0 like the real one (message on stdout, exit 0), else sets core.hooksPath.
const FAKE_HUSKY = [
  'const { execFileSync } = require("child_process");',
  'if (process.env.HUSKY === "0") { console.log("HUSKY=0 skip install"); process.exit(0); }',
  'const d = process.argv[2] || ".husky";',
  'require("fs").mkdirSync(d + "/_", { recursive: true });',
  'require("fs").writeFileSync(d + "/_/h", "husky runner");',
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

// An npm project (the repo root or a sub-folder) whose local scanner prints its arguments and exits `code`.
const project = (repo, sub = "", code = 0) => {
  const dir = path.join(repo, sub);
  h.write(dir, "package.json", JSON.stringify({ name: "p", devDependencies: { [pkg.name]: "*" } }));
  fs.chmodSync(h.write(dir, `node_modules/.bin/${pkg.name}`, `#!/bin/sh\necho "SCANNER-ARGS:$*"\nexit ${code}\n`), 0o755);
  h.write(repo, ".gitignore", "node_modules\n");
  return dir;
};
const commit = (repo, args = []) => {
  h.write(repo, `f${Date.now()}${Math.random()}.txt`, "x\n");
  h.git(repo, ["add", "-A"]);
  const r = spawnSync("git", [...args, "commit", "-q", "-m", "x"], { cwd: repo, env: h.gitEnv(), encoding: "utf8" });
  return { status: r.status, out: r.stdout + r.stderr };
};
const shOk = (file) => spawnSync("sh", ["-n", file]).status === 0;

before(async () => {
  await api.resolveEngine({ version: h.ENGINE });
});
after(h.cleanup);

describe("2.x hook upgrade keeps the line's own text", () => {
  test("fd redirects, $(...) and npx -p survive the upgrade unchanged", { skip: posixOnly }, () => {
    const cases = [
      ["npx gitleaks-secret-scanner 2>&1", `${PINNED} 2>&1`],
      ['npx gitleaks-secret-scanner --config "$(git rev-parse --show-toplevel)/.gitleaks.toml"', `${PINNED} --config "$(git rev-parse --show-toplevel)/.gitleaks.toml"`],
      ["npx -p gitleaks-secret-scanner@2.1.1 gitleaks-secret-scanner", PINNED],
      ["npx gitleaks-secret-scanner --diff-mode staged >/dev/null 2>&1 || exit 1", `${PINNED} --diff-mode staged >/dev/null 2>&1 || exit 1`],
    ];
    for (const [line, want] of cases) {
      const repo = h.mkRepo();
      const hookFile = h.write(repo, ".git/hooks/pre-commit", `#!/bin/sh\n${line}\n`);
      const r = h.cli(["--setup-git-hook", "--force"], { cwd: repo });
      assert.equal(r.status, 0, r.out);
      const text = fs.readFileSync(hookFile, "utf8");
      assert.equal(text.split("\n").find((l) => l.startsWith("npx")), want, text);
      assert.ok(shOk(hookFile), text);
    }
  });

  test("in a monorepo, redirects and $(...) stay inside the cd subshell and a clean commit passes", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    const sub = project(repo, "web");
    const hookFile = h.write(repo, ".git/hooks/pre-commit", '#!/bin/sh\nnpx gitleaks-secret-scanner --config "$(git rev-parse --show-toplevel)/x.toml" 2>&1\n');
    assert.equal(h.cli(["--setup-git-hook", "--force"], { cwd: sub }).status, 0);
    const text = fs.readFileSync(hookFile, "utf8");
    assert.match(text, /^\(cd "web" && npx --no-install gitleaks-secret-scanner --config "\$\(git rev-parse --show-toplevel\)\/x\.toml" 2>&1\)$/m, text);
    const c = commit(repo);
    assert.equal(c.status, 0, c.out);
    assert.match(c.out, /SCANNER-ARGS:--config \/.*\/x\.toml/);
  });

  test("a backslash continuation is joined, so in a monorepo its arguments run inside the subshell", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    const sub = project(repo, "web");
    const hookFile = h.write(repo, ".git/hooks/pre-commit", "#!/bin/sh\nnpx gitleaks-secret-scanner \\\n  --diff-mode staged\necho after\n");
    assert.equal(h.cli(["--setup-git-hook", "--force"], { cwd: sub }).status, 0);
    const text = fs.readFileSync(hookFile, "utf8");
    assert.ok(shOk(hookFile), text);
    assert.match(text, /^\(cd "web" && npx --no-install gitleaks-secret-scanner {3}--diff-mode staged\)\necho after$/m, text);
    const c = commit(repo);
    assert.equal(c.status, 0, c.out);
    assert.match(c.out, /SCANNER-ARGS:--diff-mode staged/);
  });

  test("a CRLF hook is upgraded (line ends kept) instead of crashing with 'Unexpected error'", () => {
    const repo = h.mkRepo();
    const hookFile = h.write(repo, ".git/hooks/pre-commit", "#!/bin/sh\r\n# Gitleaks secret scanning\r\nnpx gitleaks-secret-scanner || exit 1\r\necho done\r\n");
    const r = h.cli(["--setup-git-hook", "--force"], { cwd: repo });
    assert.equal(r.status, 0, r.out);
    assert.doesNotMatch(r.out, /Unexpected error/);
    const text = fs.readFileSync(hookFile, "utf8");
    assert.equal(text, `#!/bin/sh\r\n${C.HOOK_MARKER}\r\n${text.split("\r\n")[2]}\r\n${PINNED} || exit 1\r\necho done\r\n`);
  });

  test("an env-prefixed scanner line is upgraded in place, not left next to a second block", () => {
    const repo = huskyRepo();
    const hookFile = h.write(repo, ".husky/pre-commit", "GITLEAKS_CONFIG=.gitleaks.toml npx gitleaks-secret-scanner\n");
    return isolated(() => {
      hooks.setupHusky({ cwd: repo, install: false, log: quiet });
      const text = fs.readFileSync(hookFile, "utf8");
      assert.equal(text.split(C.HOOK_MARKER).length, 2, text);
      assert.match(text, new RegExp(`^GITLEAKS_CONFIG=\\.gitleaks\\.toml ${PINNED.replace(/[.@]/g, "\\$&")}$`, "m"), text);
      assert.match(text, /command -v npx/);
      assert.doesNotMatch(text, /^GITLEAKS_CONFIG=\.gitleaks\.toml npx gitleaks-secret-scanner$/m);
    });
  });

  test("an env-prefixed line in a plain git hook with --force keeps the hook's other commands (no .backup)", () => {
    const repo = h.mkRepo();
    const hookFile = h.write(repo, ".git/hooks/pre-commit", "#!/bin/sh\necho other\nGITLEAKS_CONFIG=x.toml npx gitleaks-secret-scanner\n");
    assert.equal(h.cli(["--setup-git-hook", "--force"], { cwd: repo }).status, 0);
    assert.equal(fs.existsSync(`${hookFile}.backup`), false);
    assert.match(fs.readFileSync(hookFile, "utf8"), /^echo other\n/m);
  });
});

describe("--force re-run keeps what the upgrade kept", () => {
  test("'&& npx lint-staged' after the scanner survives a second --force run", () => {
    const repo = h.mkRepo();
    const hookFile = h.write(repo, ".git/hooks/pre-commit", "#!/bin/sh\nnpx gitleaks-secret-scanner && npx lint-staged\n");
    for (let i = 0; i < 2; i++) assert.equal(h.cli(["--setup-git-hook", "--force"], { cwd: repo }).status, 0);
    assert.match(fs.readFileSync(hookFile, "utf8"), new RegExp(`^${PINNED.replace(/[.@]/g, "\\$&")} && npx lint-staged$`, "m"));
  });

  test("with husky too, and a continuation never leaves an orphaned argument line", { skip: posixOnly }, async () => {
    const repo = huskyRepo();
    project(repo);
    const hookFile = h.write(repo, ".husky/pre-commit", "npx gitleaks-secret-scanner \\\n  --diff-mode staged || exit 1\n");
    await isolated(() => hooks.setupHusky({ cwd: repo, install: false, log: quiet }));
    await isolated(() => hooks.setupHusky({ cwd: repo, install: false, force: true, log: quiet }));
    const text = fs.readFileSync(hookFile, "utf8");
    assert.ok(shOk(hookFile), text);
    assert.doesNotMatch(text, /^\s+--diff-mode/m, text);
    assert.match(text, /^npx --no-install gitleaks-secret-scanner \|\| exit 1$/m, text);
  });

  test("a CRLF hook with the marker is replaced with --force, line ends kept", () => {
    const repo = h.mkRepo();
    const hookFile = h.write(repo, ".git/hooks/pre-commit", `#!/bin/sh\r\n${C.HOOK_MARKER}\r\nnpx --yes ${pkg.name}@0.0.1 && echo ok\r\n`);
    assert.equal(h.cli(["--setup-git-hook", "--force"], { cwd: repo }).status, 0);
    const text = fs.readFileSync(hookFile, "utf8");
    assert.match(text, new RegExp(`\\r\\n${PINNED.replace(/[.@]/g, "\\$&")} && echo ok\\r\\n$`), JSON.stringify(text));
    assert.doesNotMatch(text, /[^\r]\n/);
  });
});

describe("--setup-husky in a sub-folder project", () => {
  const sub = (prepare) => {
    const repo = h.mkRepo();
    addHusky(repo);
    const web = path.join(repo, "web");
    h.write(web, "package.json", JSON.stringify({ name: "web", scripts: prepare ? { prepare } : {} }));
    return { repo, web };
  };
  const prepareOf = (web) => JSON.parse(fs.readFileSync(path.join(web, "package.json"), "utf8")).scripts.prepare;
  const WANT = 'cd ".." && husky "web/.husky"';

  test("a 2.x prepare that never installs web/.husky is replaced, a correct or unrelated one is kept or extended", async () => {
    for (const [given, want] of [
      ["husky", WANT],
      ["cd .. && husky install web/.husky", WANT],
      [WANT, WANT],
      ["cd .. && husky web/.husky", "cd .. && husky web/.husky"],
      ["npm run build", `npm run build && ${WANT}`],
      ["npm run build && husky", `npm run build && husky && ${WANT}`],
    ]) {
      const { web } = sub(given);
      await isolated(() => hooks.setupHusky({ cwd: web, install: false, log: quiet }));
      assert.equal(prepareOf(web), want, given);
    }
  });
});

describe("hooks --setup-husky would hide", () => {
  test("the scanner's own pre-push hook and a mixed pre-commit are listed; a scanner-only pre-commit is not", async () => {
    const repo = huskyRepo();
    assert.equal(h.cli(["--setup-git-hook", "--hook", "pre-push"], { cwd: repo }).status, 0);
    await isolated(() => assert.throws(() => hooks.setupHusky({ cwd: repo, install: false, log: quiet }), /would stop running: .*pre-push/));

    const mixed = huskyRepo();
    h.write(mixed, ".git/hooks/pre-commit", "#!/bin/sh\n./scripts/check-licenses.sh || exit 1\nnpx gitleaks-secret-scanner\n");
    await isolated(() => assert.throws(() => hooks.setupHusky({ cwd: mixed, install: false, log: quiet }), /would stop running: .*pre-commit/));

    const own = huskyRepo();
    assert.equal(h.cli(["--setup-git-hook"], { cwd: own }).status, 0);
    await isolated(() => hooks.setupHusky({ cwd: own, install: false, log: quiet }));
    assert.equal(h.git(own, ["config", "core.hooksPath"]).trim(), ".husky/_");
  });

  test("root husky hooks are listed before a sub-folder project moves core.hooksPath", async () => {
    const repo = huskyRepo();
    spawnSync(process.execPath, [path.join(repo, "node_modules/husky/bin.js")], { cwd: repo, env: h.gitEnv() });
    h.write(repo, ".husky/commit-msg", "grep -qE '^(feat|fix)' \"$1\"\n");
    const web = path.join(repo, "web");
    h.write(web, "package.json", '{ "name": "web" }\n');
    await isolated(() => assert.throws(() => hooks.setupHusky({ cwd: web, install: false, log: quiet }), /would stop running: .*\.husky[\\/]commit-msg/));
    assert.equal(h.git(repo, ["config", "core.hooksPath"]).trim(), ".husky/_");
    // Re-running in the same husky folder is not "hiding" anything.
    await isolated(() => hooks.setupHusky({ cwd: repo, install: false, log: quiet }));
  });
});

describe("--setup-husky never writes through hostile paths", () => {
  test("a .husky symlink out of the repository is refused before husky runs (no core.hooksPath, files outside untouched)", { skip: posixOnly }, async () => {
    const repo = huskyRepo();
    const outside = h.tmp("outside");
    h.write(outside, "_/h", "precious\n");
    fs.symlinkSync(outside, path.join(repo, ".husky"));
    await isolated(() => assert.throws(() => hooks.setupHusky({ cwd: repo, install: false, log: quiet }), /symlink/));
    assert.equal(fs.readFileSync(path.join(outside, "_/h"), "utf8"), "precious\n");
    assert.deepEqual(fs.readdirSync(path.join(outside, "_")), ["h"]);
    assert.equal(spawnSync("git", ["config", "core.hooksPath"], { cwd: repo, env: h.gitEnv() }).status, 1);
    assert.equal(fs.readFileSync(path.join(repo, "package.json"), "utf8"), '{ "name": "x" }\n');
  });

  test("a .husky/<hook> symlink into .git (e.g. .git/config) is refused and the file is not touched", { skip: posixOnly }, async () => {
    const repo = huskyRepo();
    const cfg = fs.readFileSync(path.join(repo, ".git/config"), "utf8");
    fs.mkdirSync(path.join(repo, ".husky"));
    fs.symlinkSync("../.git/config", path.join(repo, ".husky", "pre-commit"));
    await isolated(() => assert.throws(() => hooks.setupHusky({ cwd: repo, install: false, log: quiet }), /git directory/));
    assert.equal(fs.readFileSync(path.join(repo, ".git/config"), "utf8"), cfg);
    assert.equal(h.git(repo, ["status", "--short"]).includes("fatal"), false);
  });

  test("HUSKY=0 with core.hooksPath already set but .husky/_ removed (git clean) fails instead of reporting success", async () => {
    const repo = huskyRepo();
    await isolated(() => hooks.setupHusky({ cwd: repo, install: false, log: quiet }));
    fs.rmSync(path.join(repo, ".husky", "_"), { recursive: true });
    await h.withEnv({ GIT_CONFIG_GLOBAL: h.EMPTY_GITCONFIG, GIT_CONFIG_NOSYSTEM: "1", HUSKY: "0" }, () =>
      assert.throws(() => hooks.setupHusky({ cwd: repo, hook: "pre-push", install: false, log: quiet }), /husky did not install its hooks/),
    );
    assert.equal(fs.existsSync(path.join(repo, ".husky", "pre-push")), false);
  });
});

describe("the repository's gitleaks config file", () => {
  const custom = "[extend]\nuseDefault = true\n[[rules]]\nid = \"acme-token\"\nregex = '''acme_[a-z0-9]{24}'''\n";
  const staged = () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", `tok = acme_${"q7w8e9r0t1y2u3i4o5p6a7s8"}\n`);
    h.git(repo, ["add", "a.txt"]);
    return repo;
  };

  test("a dangling .gitleaks.toml symlink stops the scan (exit 2) instead of falling back to the default rules", { skip: posixOnly }, () => {
    const repo = staged();
    h.write(repo, "shared/gl.toml", custom);
    fs.symlinkSync("shared/gl.toml", path.join(repo, ".gitleaks.toml"));
    assert.equal(h.cli(["--no-cache"], { cwd: repo }).status, 1);
    fs.renameSync(path.join(repo, "shared"), path.join(repo, "shared.off"));
    const r = h.cli(["--no-cache"], { cwd: repo });
    assert.equal(r.status, 2, r.out);
    assert.match(r.out, /\.gitleaks\.toml is not a readable file/);
    const doctor = h.cli(["--doctor"], { cwd: repo });
    assert.doesNotMatch(doctor.stdout, /default rules/);
    assert.match(doctor.stdout, /\.gitleaks\.toml is not a readable file/);
  });

  test("a folder named .gitleaks.toml or gitleaks.toml is a config error, not 'Unexpected error', for scans, --doctor and --init", () => {
    for (const name of [".gitleaks.toml", "gitleaks.toml"]) {
      const repo = h.mkRepo();
      fs.mkdirSync(path.join(repo, name));
      const scan = h.cli([], { cwd: repo });
      assert.equal(scan.status, 2, scan.out);
      assert.match(scan.out, /not a readable file/);
      const doctor = h.cli(["--doctor"], { cwd: repo });
      assert.doesNotMatch(doctor.out, /Unexpected error|default rules/);
      assert.match(doctor.stdout, /not a readable file/);
      for (const args of [["--init"], ["--init", "--force"]]) {
        const r = h.cli(args, { cwd: repo });
        assert.doesNotMatch(r.out, /Unexpected error/);
        if (name === ".gitleaks.toml") assert.equal(r.status, 2, r.out);
      }
    }
  });
});

describe("the engine's git environment", () => {
  test("GIT_CONFIG_PARAMETERS always pins the settings in the 'key=value' form every git version reads", () => {
    for (const parent of [undefined, "'core.abbrev=12'"]) {
      const env = engineEnv({ ...process.env, GIT_CONFIG_PARAMETERS: parent });
      for (const [k, v] of ENGINE_GIT_CONFIG) assert.ok(env.GIT_CONFIG_PARAMETERS.includes(`'${k}=${v}'`), env.GIT_CONFIG_PARAMETERS);
      assert.doesNotMatch(env.GIT_CONFIG_PARAMETERS, /'='/);
      // git < 2.31 ignores GIT_CONFIG_COUNT: the settings must still arrive.
      for (const k of Object.keys(env)) if (/^GIT_CONFIG_(COUNT|KEY_|VALUE_)/.test(k)) delete env[k];
      const cfg = path.join(h.tmp("cfg"), "gitconfig");
      fs.writeFileSync(cfg, "[color]\n\tui = always\n");
      const get = (key) => execFileSync("git", ["config", "--get", key], { env: { ...env, GIT_CONFIG_GLOBAL: cfg }, encoding: "utf8" }).trim();
      assert.equal(get("color.ui"), "never");
      if (parent) assert.equal(get("core.abbrev"), "12");
    }
  });

  test("a relative GIT_DIR from `git --git-dir=.git commit` no longer breaks the scan", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    h.write(repo, "README", "base\n");
    h.commitAll(repo, "init");
    h.write(repo, "a.txt", `key = "${KEYS.a}"\n`);
    h.commitAll(repo, "secret");
    const r = h.cli(["--diff-mode", "history"], { cwd: repo, env: { GIT_DIR: ".git" } });
    assert.equal(r.status, 1, r.out);
    assert.doesNotMatch(r.out, /not a git repository/);

    fs.writeFileSync(path.join(repo, ".git/hooks/pre-commit"), `#!/bin/sh\nexec "${process.execPath}" "${h.CLI}" --diff-mode staged --no-cache\n`, { mode: 0o755 });
    h.write(repo, "clean.txt", "hello\n");
    h.git(repo, ["add", "clean.txt"]);
    const c = spawnSync("git", ["--git-dir=.git", "commit", "-q", "-m", "clean"], { cwd: repo, env: { ...h.gitEnv(), ...(h.ENGINE ? { GITLEAKS_VERSION: h.ENGINE } : {}) }, encoding: "utf8" });
    assert.equal(c.status, 0, c.stdout + c.stderr);
  });

  test("git modes scan files git treats as binary (a NUL byte, a user's -diff attribute) like ci mode does", () => {
    const repo = h.mkRepo();
    h.write(repo, "README", "base\n");
    const base = h.commitAll(repo, "init");
    h.write(repo, "cfg.env", `aws_key = ${KEYS.a}\n\0\n`);
    h.write(repo, "data.min.js", `var k="${KEYS.b}";\n`);
    h.git(repo, ["add", "-A"]);
    const attrs = path.join(h.tmp("attrs"), "attributes");
    fs.writeFileSync(attrs, "data.min.js -diff\n");
    const cfg = path.join(path.dirname(attrs), "gitconfig");
    fs.writeFileSync(cfg, `[core]\n\tattributesFile = "${attrs.replace(/\\/g, "/")}"\n`);
    const env = { GIT_CONFIG_GLOBAL: cfg };
    const files = (r) => JSON.parse(r.stdout).findings.map((f) => f.File).sort();
    const stagedRun = h.cli(["--diff-mode", "staged", "--json", "--no-cache"], { cwd: repo, env });
    assert.equal(stagedRun.status, 1, stagedRun.out);
    assert.deepEqual(files(stagedRun), ["cfg.env", "data.min.js"]);
    const head = h.commitAll(repo, "secrets");
    assert.deepEqual(files(h.cli(["--diff-mode", "history", "--json"], { cwd: repo, env })), ["cfg.env", "data.min.js"]);
    assert.deepEqual(files(h.cli(["--diff-mode", "ci", "--base", base, "--head", head, "--json"], { cwd: repo, env })), ["cfg.env", "data.min.js"]);
  });
});

describe("report redaction", () => {
  test("a commit Message quoting one finding's secret is redacted in every finding of that commit", () => {
    const findings = [
      { RuleID: "aws-access-token", Secret: KEYS.a, Match: KEYS.a, Message: `rotate ${KEYS.a}`, Line: `a=${KEYS.a} b=${GH}` },
      { RuleID: "github-pat", Secret: GH, Match: GH, Message: `rotate ${KEYS.a}`, Line: `a=${KEYS.a} b=${GH}` },
    ];
    for (const redactPercent of [100, 50]) {
      const out = JSON.stringify(api.redactFindings(findings, { redactPercent }));
      assert.ok(!out.includes(KEYS.a) && !out.includes(GH), out);
    }
  });

  test("--json and the CSV report never carry the other secret of a two-secret commit", () => {
    const repo = h.mkRepo();
    h.write(repo, "README", "base\n");
    h.commitAll(repo, "init");
    h.write(repo, "two.txt", `a=${KEYS.c} b=${GH}\n`);
    h.commitAll(repo, `rotate ${KEYS.c}`);
    const csv = path.join(repo, "out.csv");
    const r = h.cli(["--diff-mode", "history", "--json", "--report", `csv=${csv}`], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    assert.equal(JSON.parse(r.stdout).findings.length, 2);
    assert.ok(!r.stdout.includes(KEYS.c), r.stdout);
    assert.ok(!fs.readFileSync(csv, "utf8").includes(KEYS.c));
  });
});
