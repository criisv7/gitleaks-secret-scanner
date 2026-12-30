"use strict";

// Regression tests for the integrations: pull_request_target head, strict Action booleans,
// job-summary escaping, and the pre-commit framework hook definition.

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");

const h = require("./helpers");
const { resolveEngine } = require("../lib/installer");
const { detectCi } = require("../lib/ci-env");
const action = require("../../action/run.js");

before(() => resolveEngine({ version: h.ENGINE }));
after(h.cleanup);

const event = (body) => {
  const f = path.join(h.tmp("ev"), "event.json");
  fs.writeFileSync(f, JSON.stringify(body));
  return f;
};

test("pull_request_target scans the PR head, not GITHUB_SHA (the base branch)", () => {
  const [b, hd] = ["b".repeat(40), "h".repeat(40)];
  const ev = event({ pull_request: { base: { sha: b }, head: { sha: hd } } });
  assert.equal(detectCi({}, { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "pull_request_target", GITHUB_SHA: b, GITHUB_EVENT_PATH: ev }).head, hd);
  // Any PR payload whose GITHUB_SHA is the base gets the head too.
  assert.equal(detectCi({}, { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "workflow_run", GITHUB_SHA: b, GITHUB_EVENT_PATH: ev }).head, hd);
  // pull_request keeps the merge commit.
  assert.equal(detectCi({}, { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "pull_request", GITHUB_SHA: "m".repeat(40), GITHUB_EVENT_PATH: ev }).head, "m".repeat(40));
});

// Runs action/run.js as a GitHub runner would, keeping the GITHUB_* variables given.
const runAction = (repo, vars) => {
  const out = path.join(h.tmp("gh"), "out");
  const sum = path.join(path.dirname(out), "summary.md");
  const env = { ...h.gitEnv(), PATH: process.env.PATH, GITLEAKS_CACHE_DIR: process.env.GITLEAKS_CACHE_DIR, NO_COLOR: "1", GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: sum, RUNNER_TEMP: path.dirname(out), "INPUT_WORKING-DIRECTORY": repo };
  for (const k of Object.keys(env)) if (/^(GITLAB_|CI_|BITBUCKET_|TF_BUILD|JENKINS_URL)/.test(k)) delete env[k];
  delete env.GITLEAKS_VERSION;
  if (h.ENGINE) env.GITLEAKS_VERSION = h.ENGINE;
  Object.assign(env, vars);
  const errors = [];
  const code = action.main(env, { stdio: "pipe", stderr: { write: (m) => errors.push(m) } });
  const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, "utf8") : "");
  return { code, outputs: read(out), summary: read(sum), errors: errors.join("") };
};

const prRepo = () => {
  const repo = h.mkRepo();
  h.write(repo, "a.txt", "a\n");
  h.commitAll(repo, "base");
  h.write(repo, "deploy/env.sh", `export AWS=${h.KEYS.a}\n`);
  h.commitAll(repo, "pr");
  return { repo, base: h.git(repo, ["rev-parse", "HEAD~1"]).trim(), head: h.git(repo, ["rev-parse", "HEAD"]).trim() };
};

test("Action on pull_request_target finds the secret in the checked-out PR head", () => {
  const { repo, base, head } = prRepo();
  const r = runAction(repo, { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "pull_request_target", GITHUB_SHA: base, GITHUB_EVENT_PATH: event({ pull_request: { base: { sha: base }, head: { sha: head } } }), INPUT_MODE: "ci" });
  assert.equal(r.code, 1);
  assert.match(r.outputs, /^findings=1$/m);
});

test("boolean inputs are strict: unknown values fail the step instead of failing open", () => {
  const { repo, base, head } = prRepo();
  const ci = { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "pull_request", GITHUB_SHA: head, GITHUB_EVENT_PATH: event({ pull_request: { base: { sha: base }, head: { sha: head } } }), INPUT_MODE: "ci" };
  for (const v of ["ture", "enabled", "maybe"]) {
    const r = runAction(repo, { ...ci, "INPUT_FAIL-ON-FINDINGS": v });
    assert.equal(r.code, 2, v);
    assert.match(r.errors, /::error::Input "fail-on-findings" must be true or false/);
  }
  assert.equal(runAction(repo, { ...ci, "INPUT_FAIL-ON-FINDINGS": "ON" }).code, 1);
  assert.equal(runAction(repo, { ...ci, "INPUT_FAIL-ON-FINDINGS": "Off" }).code, 0);
  assert.equal(runAction(repo, { ...ci, INPUT_SUMMARY: "nope" }).code, 2);
  assert.equal(action.bool({ INPUT_X: " No " }, "x", "true"), false);
  assert.equal(action.bool({}, "x", "true"), true);
});

test("sarif/html: false, no, off, 0 and empty disable the report; on/yes/1 use the default name", () => {
  for (const v of ["false", "no", "off", "0", "NO", ""]) assert.deepEqual(action.buildArgs({ INPUT_SARIF: v, INPUT_HTML: v }, "r"), ["--diff-mode", "ci", "--add-report", "json=r"], v);
  for (const v of ["on", "yes", "1", "TRUE"]) assert.deepEqual(action.buildArgs({ INPUT_SARIF: v }, "r").slice(-2), ["--add-report", "sarif=gitleaks-report.sarif"], v);
  assert.deepEqual(action.buildArgs({ INPUT_HTML: "out/r.html" }, "r").slice(-2), ["--add-report", "html=out/r.html"]);
});

test("job summary: file names cannot close the code span or inject Markdown/HTML", () => {
  const evil = "x` <img src=x title=INJECTED> [link](https:evil.example) `.sh";
  const s = action.summary([{ File: evil, StartLine: 1, RuleID: "r" }, { File: "a\\|b|c\nd", StartLine: 2, RuleID: "<b>x</b>" }, { File: "ok/file.env", StartLine: 3, RuleID: "aws-access-token" }], 1);
  const rows = s.split("\n").filter((l) => l.startsWith("| ") && !l.startsWith("| File"));
  assert.equal(rows.length, 3);
  for (const row of rows) assert.equal(row.replace(/&#\d+;/g, "").split("|").length, 5, row); // exactly 3 cells
  assert.ok(!/<img|<b>|\[link\]\(|`/.test(rows[0] + rows[1]), rows.join("\n"));
  assert.match(rows[0], /^\| <code>x&#96; &#60;img src&#61;x title&#61;INJECTED&#62; /);
  assert.equal(rows[2], "| `ok/file.env` | 3 | aws-access-token |");
});

test("pre-commit hook scans the files pre-commit passes (so --all-files and --files scan), staged mode otherwise", () => {
  const yaml = fs.readFileSync(path.join(__dirname, "..", "..", ".pre-commit-hooks.yaml"), "utf8").replace(/\r\n/g, "\n"); // CRLF checkouts on Windows
  const hook = yaml.split(/^- id: /m).find((b) => b.startsWith("gitleaks-secret-scanner\n"));
  assert.match(hook, /^\s+entry: gitleaks-secret-scanner --$/m);
  assert.match(hook, /^\s+pass_filenames: true$/m);
  assert.doesNotMatch(hook, /always_run: true/);
  // What pre-commit runs: the entry plus file names. The secret is found in files mode.
  const repo = h.mkRepo();
  h.write(repo, "s p.env", `k=${h.KEYS.b}\n`);
  h.commitAll(repo);
  const r = h.cli(["--", "s p.env", "missing-is-skipped.txt"], { cwd: repo });
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.out, /s p\.env:1/);
  // With no file names (a deletion-only commit is skipped by pre-commit; a bare run) it is staged mode.
  assert.equal(h.cli(["--"], { cwd: repo }).status, 0);
});
