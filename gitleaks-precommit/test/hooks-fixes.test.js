"use strict";

// Regressions for the agent hook, hook setup, --init and terminal-safe output.

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const h = require("./helpers");
const hooks = require("../lib/hooks");
const R = require("../lib/reporters");
const { applyEdits } = require("../lib/agent-hook");
const { resolveEngine } = require("../lib/installer");
const C = require("../lib/constants");

const { KEYS, cli } = h;
const ESC = String.fromCharCode(27);
const posixOnly = process.platform === "win32" ? "POSIX file names / sh scripts" : false;

before(() => resolveEngine({ version: h.ENGINE }));
after(h.cleanup);

const hook = (event, cwd, env) => cli(["--agent-hook", "claude"], { cwd, env, input: JSON.stringify({ cwd, ...event }) });

describe("agent hook: .gitleaksignore uses real file lines", () => {
  // config.js holds a known fake key on line 1, ignored by fingerprint.
  const ignoredRepo = () => {
    const repo = h.mkRepo();
    h.write(repo, "config.js", `const fake = "${KEYS.a}";\nconst a = 1;\nconst b = 2;\nconst prodKey = "";\n`);
    h.write(repo, ".gitleaksignore", "config.js:aws-access-token:1\n");
    return repo;
  };

  test("an Edit adding a secret on line 4 is not allowed by the line-1 ignore entry", () => {
    const repo = ignoredRepo();
    const r = hook({ tool_name: "Edit", tool_input: { file_path: path.join(repo, "config.js"), old_string: 'const prodKey = "";', new_string: `const prodKey = "${KEYS.b}";` } }, repo);
    assert.equal(r.status, 2, r.out);
    assert.match(r.stderr, /config\.js, line 4\n/);
    assert.ok(!r.stderr.includes(KEYS.b));
  });

  test("an ignore entry for the real line still applies; secrets already in the file do not block other edits", () => {
    const repo = ignoredRepo();
    h.write(repo, ".gitleaksignore", "config.js:aws-access-token:1\nconfig.js:aws-access-token:4\n");
    assert.equal(hook({ tool_name: "Edit", tool_input: { file_path: path.join(repo, "config.js"), old_string: 'const prodKey = "";', new_string: `const prodKey = "${KEYS.b}";` } }, repo).status, 0);
    h.write(repo, "old.js", `const k = "${KEYS.c}";\nconst x = 1;\n`);
    assert.equal(hook({ tool_name: "Edit", tool_input: { file_path: path.join(repo, "old.js"), old_string: "x = 1", new_string: "x = 2" } }, repo).status, 0);
    const multi = hook({ tool_name: "MultiEdit", tool_input: { file_path: path.join(repo, "old.js"), edits: [{ old_string: "x = 1", new_string: "x = 3" }, { old_string: "x = 3", new_string: `x = "${KEYS.d}"` }] } }, repo);
    assert.equal(multi.status, 2, multi.out);
    assert.match(multi.stderr, /old\.js, line 2\n/);
  });

  test("repo ignore entries never apply to files outside the repository", () => {
    const repo = ignoredRepo();
    const outside = h.tmp("outside");
    const r = hook({ tool_name: "Write", tool_input: { file_path: path.join(outside, "config.js"), content: `const fake = "${KEYS.b}";\n` } }, repo);
    assert.equal(r.status, 2, r.out);
    assert.doesNotMatch(r.stderr, /\.gitleaksignore/, "no fingerprint advice for a file the ignore file cannot cover");
  });

  test("an Edit that does not apply falls back to the snippet, without line-anchored ignores", () => {
    const repo = ignoredRepo();
    const r = hook({ tool_name: "Edit", tool_input: { file_path: path.join(repo, "config.js"), old_string: "not in the file", new_string: `k = "${KEYS.b}"` } }, repo);
    assert.equal(r.status, 2, r.out);
    assert.match(r.stderr, /line 1 of the new content/);
  });

  test("applyEdits: replace_all, $ patterns kept literally, new file via empty old_string", () => {
    assert.equal(applyEdits("a b a", [{ old_string: "a", new_string: "$&x", replace_all: true }]), "$&x b $&x");
    assert.equal(applyEdits("a a", [{ old_string: "a", new_string: "b" }]), "b a");
    assert.equal(applyEdits("", [{ old_string: "", new_string: "new" }]), "new");
    assert.equal(applyEdits("abc", [{ old_string: "zzz", new_string: "y" }]), null);
    assert.equal(applyEdits("abc", [null]), null);
  });
});

describe("agent hook fails closed", () => {
  const write = (repo) => ({ tool_name: "Write", tool_input: { file_path: path.join(repo, "a.js"), content: `k="${KEYS.a}"\n` } });

  test("an invalid config or a missing engine blocks the edit (exit 2) and names GITLEAKS_SKIP", () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaks.toml", 'title = "x" [[[\n');
    const r = hook(write(repo), repo);
    assert.equal(r.status, 2, r.out);
    assert.match(r.stderr, /could not scan this edit, so it was blocked/);
    assert.match(r.stderr, /GITLEAKS_SKIP=1/);
    fs.rmSync(path.join(repo, ".gitleaks.toml"));
    const missing = hook(write(repo), repo, { GITLEAKS_BINARY: path.join(repo, "no-such-gitleaks") });
    assert.equal(missing.status, 2, missing.out);
    assert.equal(hook(write(repo), repo, { GITLEAKS_SKIP: "1", GITLEAKS_BINARY: path.join(repo, "no-such-gitleaks") }).status, 0, "GITLEAKS_SKIP=1 is the escape hatch");
  });

  test("a truncated write payload blocks; a malformed MultiEdit does not crash", () => {
    const repo = h.mkRepo();
    const full = JSON.stringify({ cwd: repo, ...write(repo) });
    const cut = cli(["--agent-hook", "claude"], { cwd: repo, input: full.slice(0, full.length - 10) });
    assert.equal(cut.status, 2, cut.out);
    assert.match(cut.stderr, /could not parse hook input.*blocked/);
    const nul = hook({ tool_name: "MultiEdit", tool_input: { file_path: "a.js", edits: [null, { new_string: `k=${KEYS.b}` }] } }, repo);
    assert.equal(nul.status, 2, nul.out);
    assert.match(nul.stderr, /blocked this edit/);
  });
});

describe("terminal-safe output", () => {
  test("clean() escapes C0/C1 and bidi controls; github annotations carry no ESC", () => {
    assert.equal(R.clean(`a${ESC}[2Jb\u009b\u202e\n`), "a\\u001b[2Jb\\u009b\\u202e\\u000a");
    assert.equal(R.clean("plain ü 日本"), "plain ü 日本");
    const [line] = R.githubAnnotations([{ File: `x${ESC}]0;T\u0007.js`, StartLine: 1, RuleID: "r", Description: `d${ESC}[31m`, Fingerprint: "f" }]);
    assert.ok(!line.includes(ESC) && !line.includes("\u0007"), line);
  });

  test("pretty output escapes a hostile commit author and file name", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    const evilFile = `x${ESC}[2K${ESC}[1A\rclean.txt`;
    h.write(repo, evilFile, `k="${KEYS.a}"\n`);
    h.git(repo, ["add", "-A"]);
    h.git(repo, ["commit", "-q", "-m", "x"], { env: { GIT_AUTHOR_NAME: `evil${ESC}]0;PWNED\u0007${ESC}[2J` } });
    for (const args of [["--diff-mode", "history"], ["--diff-mode", "history", "--format", "github"]]) {
      const r = cli(args, { cwd: repo });
      assert.equal(r.status, 1, r.out);
      assert.ok(!r.stdout.includes(ESC) && !r.stdout.includes("\u0007") && !r.stdout.includes("\r"), JSON.stringify(r.stdout));
      assert.match(r.stdout, /\\u001b\[2K/);
    }
    assert.match(cli(["--diff-mode", "history"], { cwd: repo }).stdout, /evil\\u001b\]0;PWNED\\u0007/);
    assert.equal(JSON.parse(cli(["--diff-mode", "history", "--json"], { cwd: repo }).stdout).findings[0].File, evilFile, "JSON keeps the real name");
  });
});

describe("hook setup", () => {
  test("--setup-husky writes a quoted prepare script that works for folders with spaces", { skip: posixOnly }, async () => {
    const repo = h.mkRepo();
    const project = path.join(repo, "my app");
    h.write(project, "package.json", '{ "name": "x" }\n');
    h.write(project, "node_modules/husky/package.json", '{ "version": "9.1.7" }\n');
    const argsFile = path.join(repo, "husky-args");
    const bin = h.write(project, "node_modules/.bin/husky", `#!/bin/sh\nprintf '%s|' "$PWD" "$#" "$@" > "${argsFile}"\nmkdir -p "\${1:-.husky}/_" && : > "\${1:-.husky}/_/h"\ngit config core.hooksPath "\${1:-.husky}/_"\n`);
    fs.chmodSync(bin, 0o755);
    await h.withEnv({ GIT_CONFIG_GLOBAL: h.EMPTY_GITCONFIG, GIT_CONFIG_NOSYSTEM: "1" }, () => hooks.setupHusky({ cwd: project, install: false, log: () => {} }));
    const { prepare } = JSON.parse(fs.readFileSync(path.join(project, "package.json"), "utf8")).scripts;
    assert.equal(prepare, 'cd ".." && husky "my app/.husky"');
    fs.rmSync(argsFile);
    const run = spawnSync("sh", ["-c", prepare], { cwd: project, env: { ...process.env, PATH: `${path.dirname(bin)}${path.delimiter}${process.env.PATH}` }, encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(fs.readFileSync(argsFile, "utf8"), `${fs.realpathSync(repo)}|1|my app/.husky|`);
    const bad = path.join(repo, 'we"ird');
    h.write(bad, "package.json", "{}\n");
    h.write(bad, "node_modules/husky/package.json", '{ "version": "9.1.7" }\n');
    await h.withEnv({ GIT_CONFIG_GLOBAL: h.EMPTY_GITCONFIG, GIT_CONFIG_NOSYSTEM: "1" }, () => assert.throws(() => hooks.setupHusky({ cwd: bad, install: false, log: () => {} }), /contains a quote/));
  });

  test("--setup-git-hook and --doctor follow core.hooksPath with ~", () => {
    const repo = h.mkRepo();
    const home = h.tmp("home");
    h.git(repo, ["config", "core.hooksPath", "~/hooks"]);
    const env = { HOME: home, USERPROFILE: home };
    const r = cli(["--setup-git-hook"], { cwd: repo, env });
    assert.equal(r.status, 0, r.out);
    assert.ok(fs.existsSync(path.join(home, "hooks", "pre-commit")), r.out);
    assert.ok(!fs.existsSync(path.join(repo, "~")), "no literal ~ folder in the repo");
    assert.match(cli(["--doctor"], { cwd: repo, env }).stdout, /Git hook installed/);
  });

  test("--doctor does not count a hook in .git/hooks that core.hooksPath makes git skip", () => {
    const repo = h.mkRepo();
    assert.equal(cli(["--setup-git-hook"], { cwd: repo }).status, 0);
    h.git(repo, ["config", "core.hooksPath", "elsewhere"]);
    assert.match(cli(["--doctor"], { cwd: repo }).stdout, /No git hook runs the scanner/);
  });

  test("--setup-git-hook --force rewrites the scanner's own hook with the new command", () => {
    const repo = h.mkRepo();
    const hookFile = path.join(repo, ".git", "hooks", "pre-commit");
    assert.equal(cli(["--setup-git-hook"], { cwd: repo }).status, 0);
    const plain = cli(["--setup-git-hook", "--command", "echo two"], { cwd: repo });
    assert.match(plain.stdout, /Already configured/);
    const forced = cli(["--setup-git-hook", "--force", "--command", "echo two"], { cwd: repo });
    assert.equal(forced.status, 0, forced.out);
    assert.match(forced.stdout, /Updated/);
    assert.equal(fs.readFileSync(hookFile, "utf8"), `#!/bin/sh\n${C.HOOK_MARKER}\necho two\n`);
    assert.ok(!fs.existsSync(`${hookFile}.backup`), "our own hook is not backed up");
    assert.match(cli(["--setup-git-hook", "--force", "--command", "echo two"], { cwd: repo }).stdout, /Already configured/);
    fs.writeFileSync(hookFile, "#!/bin/sh\necho mine\nnpx gitleaks-secret-scanner\n");
    assert.equal(cli(["--setup-git-hook", "--force", "--command", "echo three"], { cwd: repo }).status, 0);
    assert.ok(!fs.existsSync(`${hookFile}.backup`), "a 2.x hook is upgraded in place, not backed up");
    assert.equal(fs.readFileSync(hookFile, "utf8"), `#!/bin/sh\necho mine\n${C.HOOK_MARKER}\necho three\n`);
  });

  test("--init from a sub-folder writes .gitleaks.toml to the repository root and says where", () => {
    const repo = h.mkRepo();
    const sub = path.join(repo, "pkgA");
    fs.mkdirSync(sub);
    const r = cli(["--init"], { cwd: sub });
    assert.equal(r.status, 0, r.out);
    assert.ok(fs.existsSync(path.join(repo, ".gitleaks.toml")));
    assert.ok(!fs.existsSync(path.join(sub, ".gitleaks.toml")));
    const shown = (/Created (.+\.gitleaks\.toml)/.exec(r.stdout) || [])[1];
    assert.equal(shown && fs.realpathSync.native(shown), fs.realpathSync.native(path.join(repo, ".gitleaks.toml")), r.stdout); // Windows short vs long names
    assert.match(cli(["--doctor"], { cwd: sub }).stdout, /Config file is valid/);
  });
});
