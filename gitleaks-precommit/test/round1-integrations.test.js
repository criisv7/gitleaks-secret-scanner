"use strict";

// Regression tests: the Action and GitLab component enforce findings despite warnOnly, the Action ignores
// GITLEAKS_SKIP, and CI push builds without a base on Bitbucket/Azure/Jenkins fail closed as documented.

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const h = require("./helpers");
const { resolveEngine } = require("../lib/installer");
const action = require("../../action/run.js");

const ROOT = path.join(__dirname, "..", "..");

before(() => resolveEngine({ version: h.ENGINE }));
after(h.cleanup);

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

const stagedSecret = (extra = {}) => {
  const repo = h.mkRepo();
  h.write(repo, "a.txt", "a\n");
  for (const [f, c] of Object.entries(extra)) h.write(repo, f, c);
  h.commitAll(repo);
  h.write(repo, "env.sh", `export AWS=${h.KEYS.a}\n`);
  h.git(repo, ["add", "-A"]);
  return repo;
};

test("action: a repo's warnOnly does not turn fail-on-findings=true green, and exit-code says 1", () => {
  const repo = stagedSecret({ ".gitleaksrc": '{ "warnOnly": true }\n' });
  const r = runIn(repo, { INPUT_MODE: "staged", "INPUT_FAIL-ON-FINDINGS": "true" });
  assert.equal(r.code, 1);
  assert.match(r.outputs, /^findings=1$/m);
  assert.match(r.outputs, /^exit-code=1$/m);
  assert.equal(runIn(repo, { INPUT_MODE: "staged", "INPUT_FAIL-ON-FINDINGS": "false" }).code, 0);
});

test("action: GITLEAKS_SKIP=1 does not skip the scan or report 'No secrets found'", () => {
  const repo = stagedSecret();
  const r = runIn(repo, { INPUT_MODE: "staged", GITLEAKS_SKIP: "1" });
  assert.equal(r.code, 1);
  assert.match(r.outputs, /^findings=1$/m);
  assert.doesNotMatch(r.summary, /No secrets found/);
  assert.match(r.errors, /GITLEAKS_SKIP is ignored/);
});

test("GitLab component: findings fail the job even when the scan exits 0 (warnOnly)", () => {
  const yml = fs.readFileSync(path.join(ROOT, "templates", "gitleaks-secret-scanner.yml"), "utf8");
  const line = yml.split(/\r?\n/).find((l) => /^\s*- node -e "/.test(l));
  assert.ok(line, "the component checks the report after the scan");
  const js = line.replace(/^\s*- node -e "/, "").replace(/"\s*$/, "");
  const check = (report) => {
    const dir = h.tmp("gl");
    if (report) fs.writeFileSync(path.join(dir, "gl-secret-detection-report.json"), JSON.stringify(report));
    return spawnSync(process.execPath, ["-e", js], { cwd: dir, encoding: "utf8" }).status;
  };
  assert.equal(check({ vulnerabilities: [{ id: "x" }] }), 1);
  assert.equal(check({ vulnerabilities: [] }), 0);
  assert.equal(check(null), 0, "no report (scan skipped or failed earlier): the scan line decides");
});

test("ci: Bitbucket/Azure/Jenkins push builds without a base fail closed (exit 2); BASE_SHA scans; README says so", () => {
  const repo = h.mkRepo();
  h.write(repo, "a.txt", "a\n");
  const first = h.commitAll(repo);
  h.write(repo, "env.sh", `export AWS=${h.KEYS.b}\n`);
  const head = h.commitAll(repo);
  const providers = {
    bitbucket: { BITBUCKET_BUILD_NUMBER: "5", BITBUCKET_COMMIT: head, BITBUCKET_BRANCH: "main" },
    azure: { TF_BUILD: "True", BUILD_SOURCEVERSION: head },
    jenkins: { JENKINS_URL: "http://jenkins.example.test/", GIT_COMMIT: head, GIT_PREVIOUS_SUCCESSFUL_COMMIT: "" },
  };
  for (const [name, env] of Object.entries(providers)) {
    const r = h.cli(["--diff-mode", "ci"], { cwd: repo, env });
    assert.equal(r.status, 2, `${name}: ${r.out}`);
    assert.match(r.out, new RegExp(`CI provider: ${name}`));
    assert.equal(h.cli(["--diff-mode", "ci"], { cwd: repo, env: { ...env, BASE_SHA: first } }).status, 1, name);
  }
  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  assert.match(readme, /Branch \(push\) builds on Bitbucket and Azure, and the first build of a Jenkins branch[^.]*set `BASE_SHA` or pass `--base`/);
});
