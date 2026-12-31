"use strict";

// Regression tests: the "Ignore this finding" quick fix never writes a fingerprint that is not one .gitleaksignore line.

const { test, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync, execFileSync } = require("child_process");
const L = require("../lib");
const { parseIgnoreFile, isIgnored } = require("../../gitleaks-precommit/lib/findings");

const CLI = path.resolve(__dirname, "..", "..", "gitleaks-precommit", "bin", "cli.js");
const KEY_A = ["AKIA", "Z7QWERTYUIOP", "2345"].join(""); // built at runtime, never a literal secret
const KEY_B = ["AKIA", "Q4MNBVCXZLKJ", "3456"].join("");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "gss-vsc-round3-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const env = () => {
  const e = { ...process.env, NO_COLOR: "1", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: os.devNull };
  for (const k of Object.keys(e)) if (/^(CI|GITHUB_|GITLAB_|BITBUCKET_|TF_BUILD|JENKINS_URL|BASE_SHA|HEAD_SHA)/.test(k)) delete e[k];
  return e;
};

// Runs the CLI exactly as extension.js does: resolveCli + spawnSpec + scanArgs, no shell.
const scan = (cwd, files) => {
  const spec = L.spawnSpec(L.resolveCli({ setting: `"${process.execPath}" "${CLI}"` }), L.scanArgs({ files }));
  const r = spawnSync(spec.command, spec.args, { ...spec.options, cwd, env: env(), encoding: "utf8" });
  return L.parseResult(r.stdout, r.stderr, r.status);
};

test("fingerprints that cannot round-trip through .gitleaksignore are refused, never written", () => {
  const evil = { File: "notes\nsrc/config.js", RuleID: "generic-api-key", StartLine: 3 };
  const fp = `${evil.File}:${evil.RuleID}:${evil.StartLine}`;
  assert.equal(L.ignorable(fp), false);
  assert.throws(() => L.addIgnoreLine("", fp), /cannot be added to \.gitleaksignore/);
  for (const bad of ["a\r.js:r:1", " a.js:r:1", "a.js:r:1 ", "#a.js:r:1", "", undefined]) assert.equal(L.ignorable(bad), false, JSON.stringify(bad));
  assert.equal(L.ignorable("src/a b.js:r:1"), true);
  assert.equal(L.addIgnoreLine("", "src/a b.js:r:1"), "src/a b.js:r:1\n");
  // What the 0.1.0 helper wrote ignored src/config.js and not the clicked finding.
  const naive = `${fp}\n`;
  assert.ok(isIgnored({ File: "src/config.js", RuleID: "generic-api-key", StartLine: 3 }, parseIgnoreFile(naive)));
});

test("a file name with a newline: the real CLI fingerprint is refused, so another file's secret stays reported", { skip: process.platform === "win32" && "Windows file names cannot contain a newline" }, () => {
  const dir = path.join(tmp, "repo");
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  execFileSync("git", ["init", "-q"], { cwd: dir, env: env() });
  const real = path.join(dir, "src", "config.js");
  const odd = path.join(dir, "notes\nsrc", "config.js");
  fs.writeFileSync(real, `a\nb\nconst k = "${KEY_A}";\n`);
  fs.mkdirSync(path.dirname(odd), { recursive: true });
  fs.writeFileSync(odd, `a\nb\nconst k = "${KEY_B}";\n`);
  const first = scan(dir, [real, odd]);
  const hit = first.findings.find((f) => f.File.includes("\n"));
  assert.ok(hit, JSON.stringify(first.findings.map((f) => f.File)));
  assert.match(hit.Fingerprint, /\n/);
  assert.throws(() => L.addIgnoreLine("", hit.Fingerprint));
  assert.ok(!fs.existsSync(path.join(dir, ".gitleaksignore")));
  assert.equal(scan(dir, [real, odd]).findings.length, 2);
});
