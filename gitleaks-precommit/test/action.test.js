"use strict";

// The GitHub Action wrapper (../../action/run.js): input parsing, outputs, job summary.

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");

const h = require("./helpers");
const { resolveEngine } = require("../lib/installer");
const action = require("../../action/run.js");

before(() => resolveEngine({ version: h.ENGINE }));
after(h.cleanup);

test("splitArgs handles quotes and empty strings like a shell", () => {
  assert.deepEqual(action.splitArgs(`--base origin/main --redact=50  -c "my config.toml" ''`), ["--base", "origin/main", "--redact=50", "-c", "my config.toml", ""]);
  assert.deepEqual(action.splitArgs(""), []);
  assert.throws(() => action.splitArgs(`-c "open`), /Unterminated/);
});

test("buildArgs maps inputs to flags", () => {
  const env = { "INPUT_MODE": "history", "INPUT_GITLEAKS-VERSION": "8.24.0", "INPUT_SARIF": "true", "INPUT_HTML": "out/r.html", "INPUT_ARGS": "--depth 5", "INPUT_BASELINE": "b.json" };
  assert.deepEqual(action.buildArgs(env, "/t/r.json"), ["--diff-mode", "history", "--add-report", "json=/t/r.json", "--gitleaks-version", "8.24.0", "--baseline-path", "b.json", "--add-report", "sarif=gitleaks-report.sarif", "--add-report", "html=out/r.html", "--depth", "5"]);
  assert.deepEqual(action.buildArgs({ INPUT_SARIF: "false" }, "r"), ["--diff-mode", "ci", "--add-report", "json=r"]);
  assert.throws(() => action.buildArgs({ INPUT_MODE: "everything" }, "r"), /Unknown mode/);
});

const runIn = (repo, inputs) => {
  const out = path.join(h.tmp("gh"), "out");
  const sum = path.join(path.dirname(out), "summary.md");
  const env = { ...h.gitEnv(), PATH: process.env.PATH, GITLEAKS_CACHE_DIR: process.env.GITLEAKS_CACHE_DIR, NO_COLOR: "1", GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: sum, RUNNER_TEMP: path.dirname(out), "INPUT_WORKING-DIRECTORY": repo, ...inputs };
  for (const k of Object.keys(h.NO_CI)) delete env[k];
  delete env.GITLEAKS_VERSION;
  if (h.ENGINE) env.GITLEAKS_VERSION = h.ENGINE;
  for (const k of Object.keys(env)) if (/^(GITHUB_(?!OUTPUT|STEP_SUMMARY)|GITLAB_|CI_)/.test(k)) delete env[k];
  const errors = [];
  const code = action.main(env, { stdio: "pipe", stderr: { write: (m) => errors.push(m) } });
  const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, "utf8") : "");
  return { code, outputs: read(out), summary: read(sum), errors: errors.join("") };
};

test("findings: exit 1, outputs and a summary without the secret; fail-on-findings=false passes", () => {
  const repo = h.mkRepo();
  h.write(repo, "a.txt", "a\n");
  h.commitAll(repo);
  h.write(repo, "deploy/env.sh", `export AWS=${h.KEYS.a}\n`);
  h.git(repo, ["add", "-A"]);
  const r = runIn(repo, { INPUT_MODE: "staged", INPUT_SARIF: "true" });
  assert.equal(r.code, 1);
  assert.match(r.outputs, /^findings=1$/m);
  assert.match(r.outputs, /^exit-code=1$/m);
  assert.match(r.summary, /\| `deploy\/env\.sh` \| 1 \| aws-access-token \|/);
  assert.ok(!r.summary.includes(h.KEYS.a));
  assert.equal(JSON.parse(fs.readFileSync(path.join(repo, "gitleaks-report.sarif"), "utf8")).version, "2.1.0");
  assert.equal(runIn(repo, { INPUT_MODE: "staged", "INPUT_FAIL-ON-FINDINGS": "false" }).code, 0);
});

test("clean: exit 0; errors: exit 2 with a failure summary", () => {
  const repo = h.mkRepo();
  h.write(repo, "a.txt", "a\n");
  h.commitAll(repo);
  const clean = runIn(repo, { INPUT_MODE: "history" });
  assert.equal(clean.code, 0);
  assert.match(clean.summary, /No secrets found/);
  const bad = runIn(repo, { INPUT_MODE: "ci" }); // no CI variables and no --base: a missing base is an error
  assert.equal(bad.code, 2);
  assert.match(bad.summary, /scan failed/);
  const nope = runIn(repo, { INPUT_MODE: "nope" });
  assert.equal(nope.code, 2);
  assert.match(nope.errors, /^::error::Unknown mode "nope"/);
});
