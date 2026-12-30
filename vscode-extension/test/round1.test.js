"use strict";

// Regression tests: scan from the file's own repo, inline allow only where # is a mid-line comment, BOM columns.

const { test, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync, execFileSync } = require("child_process");
const L = require("../lib");

const CLI = path.resolve(__dirname, "..", "..", "gitleaks-precommit", "bin", "cli.js");
const KEY = ["AKIA", "Z7QWERTYUIOP", "2345"].join(""); // built at runtime, never a literal secret
const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "gss-vsc-round1-")));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const env = () => {
  const e = { ...process.env, NO_COLOR: "1", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: os.devNull };
  for (const k of Object.keys(e)) if (/^(CI|GITHUB_|GITLAB_|BITBUCKET_|TF_BUILD|JENKINS_URL|BASE_SHA|HEAD_SHA|GITLEAKS_SKIP|GITLEAKS_CONFIG)/.test(k)) delete e[k];
  return e;
};

// Runs the CLI as extension.js does.
const scan = (cwd, files) => {
  const spec = L.spawnSpec(L.resolveCli({ setting: `"${process.execPath}" "${CLI}"` }), L.scanArgs({ files }));
  const r = spawnSync(spec.command, spec.args, { ...spec.options, cwd, env: env(), encoding: "utf8" });
  return L.parseResult(r.stdout, r.stderr, r.status);
};

test("a file in a repo below a non-repo workspace folder is scanned with that repo's config", () => {
  const w = path.join(tmp, "W");
  const proj = path.join(w, "proj");
  fs.mkdirSync(proj, { recursive: true });
  execFileSync("git", ["init", "-q"], { cwd: proj, env: env() });
  fs.writeFileSync(path.join(proj, ".gitleaks.toml"), '[extend]\nuseDefault = true\n\n[[rules]]\nid = "corp-token"\nregex = \'\'\'corp_[a-z0-9]{24}\'\'\'\n');
  const file = path.join(proj, "x.txt");
  fs.writeFileSync(file, `token = "${["corp_", "abcdefghijkl", "mnopqrstuvwx"].join("")}"\n`);
  const cwd = L.scanCwd(file, w);
  assert.equal(cwd, proj);
  const res = scan(cwd, [file]);
  assert.equal(res.root, proj);
  assert.deepEqual(res.findings.map((f) => `${f.RuleID}:${f.File}`), ["corp-token:x.txt"]);
  // Outside any repo: the workspace folder, else the file's folder.
  const loose = path.join(tmp, "loose", "a.txt");
  assert.equal(L.scanCwd(loose, "/ws", () => false), "/ws");
  assert.equal(L.scanCwd(loose, null, () => false), path.dirname(loose));
});

test("no inline allow comment where # does not start a comment mid-line", () => {
  for (const lang of ["dockerfile", "properties", "ini", "makefile", "plaintext"]) assert.equal(L.allowSuffix(lang, "ENV API_KEY=abc123"), null, lang);
  assert.equal(L.allowSuffix("shellscript", "K=x"), " # gitleaks:allow");
});

test("a secret on the first line of a UTF-8 BOM file is highlighted exactly", () => {
  const dir = path.join(tmp, "bom");
  fs.mkdirSync(dir);
  execFileSync("git", ["init", "-q"], { cwd: dir, env: env() });
  const file = path.join(dir, "k.txt");
  const line = `k = "${KEY}"`;
  fs.writeFileSync(file, `\uFEFF${line}\nnext = 1\n`);
  assert.equal(L.hasBom(file), true);
  const [f] = scan(dir, [file]).findings;
  const r = L.findingRange(f, (i) => (i === 0 ? line : undefined), { bom: L.hasBom(file) });
  assert.equal(line.slice(r.startCol, r.endCol), KEY);
  fs.writeFileSync(file, `${line}\n`);
  assert.equal(L.hasBom(file), false);
  const [g] = scan(dir, [file]).findings;
  const s = L.findingRange(g, () => line, { bom: false });
  assert.equal(line.slice(s.startCol, s.endCol), KEY);
});
