"use strict";

// Regression tests: no shell for file paths, out-of-repo mapping, byte-to-UTF-16 columns.

const { test, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync, execFileSync } = require("child_process");
const L = require("../lib");

const CLI = path.resolve(__dirname, "..", "..", "gitleaks-precommit", "bin", "cli.js");
const KEY = ["AKIA", "Z7QWERTYUIOP", "2345"].join(""); // built at runtime, never a literal secret
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "gss-vsc-fixes-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const env = () => {
  const e = { ...process.env, NO_COLOR: "1", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: os.devNull };
  for (const k of Object.keys(e)) if (/^(CI|GITHUB_|GITLAB_|BITBUCKET_|TF_BUILD|JENKINS_URL|BASE_SHA|HEAD_SHA)/.test(k)) delete e[k];
  return e;
};

// Runs the CLI exactly as extension.js does: resolveCli + spawnSpec + scanArgs, no shell.
const scan = (cwd, files, setting = `"${process.execPath}" "${CLI}"`) => {
  const spec = L.spawnSpec(L.resolveCli({ setting }), L.scanArgs({ files }));
  const r = spawnSync(spec.command, spec.args, { ...spec.options, cwd, env: env(), encoding: "utf8" });
  return L.parseResult(r.stdout, r.stderr, r.status);
};

const repo = (name) => {
  const dir = path.join(tmp, name);
  fs.mkdirSync(dir, { recursive: true });
  execFileSync("git", ["init", "-q"], { cwd: dir, env: env() });
  return dir;
};

test("setting is split into argv without a shell, quotes kept together", () => {
  assert.deepEqual(L.splitCommand(`node "C:\\Program Files\\x\\cli.js" --flag ''`), ["node", "C:\\Program Files\\x\\cli.js", "--flag", ""]);
  const cli = L.resolveCli({ setting: "npx gitleaks-secret-scanner@beta", platform: "linux" });
  const spec = L.spawnSpec(cli, ["--", "/a b/x$(touch P).env"]);
  assert.equal(spec.options.shell, false);
  assert.deepEqual(spec.args, ["gitleaks-secret-scanner@beta", "--", "/a b/x$(touch P).env"]);
});

test("paths with spaces and shell metacharacters are scanned, never executed", () => {
  const dir = repo("My Project");
  const names = ["secret file.env", "x$(touch PWNED).env", "a;touch PWNED2;b.env", "c`touch PWNED3`.env"];
  for (const n of names) fs.writeFileSync(path.join(dir, n), `aws=${KEY}\n`);
  const res = scan(dir, names.map((n) => path.join(dir, n)));
  assert.deepEqual(res.findings.map((f) => f.File).sort(), [...names].sort());
  for (const p of ["PWNED", "PWNED2", "PWNED3"]) assert.ok(!fs.existsSync(path.join(dir, p)), `${p} must not be created`);
});

test("Windows: npm's .cmd shim runs cli.js with node, no cmd.exe", () => {
  const shim = path.join("C:", "npm", "gitleaks-secret-scanner.cmd");
  const cliJs = path.join(path.dirname(shim), "node_modules", "gitleaks-secret-scanner", "bin", "cli.js");
  const cli = L.resolveCli({ platform: "win32", onPath: (b) => (b === "gitleaks-secret-scanner.cmd" ? shim : null), exists: (p) => p === cliJs });
  assert.deepEqual(cli, { command: process.execPath, args: [cliJs], electronNode: true });
});

test("Windows: other .cmd commands go through cmd.exe with every argument escaped", () => {
  const cli = L.resolveCli({ setting: "npx gitleaks-secret-scanner@beta", platform: "win32", onPath: () => null });
  assert.equal(cli.winCmd, true);
  const spec = L.spawnSpec(cli, ["--", "C:\\My Project\\a&calc.env"], { comspec: "cmd.exe" });
  assert.deepEqual(spec.args.slice(0, 3), ["/d", "/s", "/c"]);
  assert.equal(spec.options.shell, false);
  assert.equal(spec.options.windowsVerbatimArguments, true);
  const line = spec.args[3];
  assert.ok(line.includes("My^^^ Project") && line.includes("a^^^&calc.env"), line);
  assert.equal(L.resolveCli({ setting: "node C:\\x\\cli.js", platform: "win32", onPath: (b) => (b === "node.exe" ? "C:\\node\\node.exe" : null) }).winCmd, undefined);
});

test("a file outside the workspace repo maps to the requested file, not <root>/<name>", () => {
  const ws = repo("ws");
  const outside = path.join(tmp, "outside");
  fs.mkdirSync(outside);
  const file = path.join(outside, "credentials");
  fs.writeFileSync(file, `aws=${KEY}\n`);
  const { root, findings } = scan(ws, [file]);
  assert.equal(findings.length, 1);
  assert.deepEqual([...L.byFile(root, findings, { requested: [file], folders: [ws] }).keys()], [file]);
  // Several requested files: the unique one ending in the reported name wins.
  const other = path.join(ws, "other.txt");
  assert.deepEqual([...L.byFile(root, findings, { requested: [other, file], folders: [ws] }).keys()], [file]);
});

test("byte columns are converted to UTF-16 columns using the line text", () => {
  const dir = repo("cols");
  const line = `# ünïcödé €€€ 😀 k=${KEY}`;
  fs.writeFileSync(path.join(dir, "cols.env"), `x\n${line}\n`);
  const [f] = scan(dir, [path.join(dir, "cols.env")]).findings;
  const lines = ["x", line];
  const r = L.findingRange(f, (i) => lines[i]);
  assert.equal(line.slice(r.startCol, r.endCol), KEY);
  assert.equal(L.utf16Col("abc", 2), 2);
  assert.equal(L.utf16Col("é€x", 5), 2);
  assert.equal(L.utf16Col(undefined, 7), 7);
});
