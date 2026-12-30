"use strict";

// Regression tests: ci mode on the first push of the default branch fails instead of scanning nothing,
// and GitHub merge queue (merge_group) events diff against the queue's base.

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

const ZEROS = "0".repeat(40);
const event = (obj) => h.write(h.tmp("evt"), "event.json", JSON.stringify(obj));

// A repository whose only commit adds a secret; the checkout's origin/main is that commit (a first push).
const firstPushRepo = () => {
  const repo = h.mkRepo();
  h.write(repo, "leak.txt", `k=${h.KEYS.a}\n`);
  const sha = h.commitAll(repo);
  h.git(repo, ["update-ref", "refs/remotes/origin/main", sha]);
  return { repo, sha };
};

// Runs action/run.js the way the runner does, with these GitHub variables.
const runAction = (repo, vars) => {
  const out = path.join(h.tmp("gh"), "out");
  const sum = path.join(path.dirname(out), "summary.md");
  const env = { ...h.gitEnv(), NO_COLOR: "1", GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: sum, RUNNER_TEMP: path.dirname(out), "INPUT_WORKING-DIRECTORY": repo };
  for (const k of Object.keys(env)) if (/^(GITHUB_(?!OUTPUT|STEP_SUMMARY)|GITLAB_|CI_|CI$|BASE_SHA|HEAD_SHA|GITLEAKS_VERSION)/.test(k)) delete env[k];
  if (h.ENGINE) env.GITLEAKS_VERSION = h.ENGINE;
  Object.assign(env, { GITHUB_ACTIONS: "true" }, vars);
  const errors = [];
  const code = action.main(env, { stdio: "pipe", stderr: { write: (m) => errors.push(m) } });
  const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, "utf8") : "");
  return { code, outputs: read(out), summary: read(sum), errors: errors.join("") };
};

test("detectCi: a push with no previous commit falls back to the default branch only when it is another branch", () => {
  const gh = (ref, extra = {}) => detectCi({}, { GITHUB_ACTIONS: "true", GITHUB_SHA: "a1", GITHUB_REF: ref, GITHUB_EVENT_PATH: event({ before: ZEROS, repository: { default_branch: "main" }, ...extra }) });
  assert.equal(gh("refs/heads/main").baseRef, null);
  assert.equal(gh("refs/heads/feature").baseRef, "main");
  assert.equal(gh(undefined, { ref: "refs/heads/main" }).baseRef, null);
  assert.equal(gh("refs/tags/v1").baseRef, "main");
  const gl = (vars) => detectCi({}, { GITLAB_CI: "true", CI_COMMIT_BEFORE_SHA: ZEROS, CI_DEFAULT_BRANCH: "main", CI_COMMIT_SHA: "hd", ...vars });
  assert.equal(gl({ CI_COMMIT_BRANCH: "main" }).baseRef, null);
  assert.equal(gl({ CI_COMMIT_REF_NAME: "main" }).baseRef, null);
  assert.equal(gl({ CI_COMMIT_BRANCH: "feature" }).baseRef, "main");
});

test("GitHub Action, first push of the default branch: exit 2 with a hint, not 'No secrets found'", () => {
  const { repo, sha } = firstPushRepo();
  const evt = event({ ref: "refs/heads/main", before: ZEROS, after: sha, created: true, repository: { default_branch: "main" } });
  const r = runAction(repo, { GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/main", GITHUB_SHA: sha, GITHUB_EVENT_PATH: evt });
  assert.equal(r.code, 2, r.errors);
  assert.match(r.outputs, /^exit-code=2$/m);
  assert.doesNotMatch(r.summary, /No secrets found/);
  // The hint the error carries: an explicit base, or history mode.
  const cli = h.cli(["--diff-mode", "ci"], { cwd: repo, env: { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/main", GITHUB_SHA: sha, GITHUB_EVENT_PATH: evt } });
  assert.equal(cli.status, 2, cli.out);
  assert.match(cli.out, /could not determine the base commit[\s\S]*BASE_SHA[\s\S]*--diff-mode history/);
  // history mode finds the secret.
  assert.equal(h.cli(["--diff-mode", "history"], { cwd: repo }).status, 1);
});

test("GitLab, first push / scheduled pipeline on the default branch: exit 2, not a pass", () => {
  const { repo, sha } = firstPushRepo();
  const r = h.cli(["--diff-mode", "ci", "--add-report", "gitlab", "--no-annotations"], { cwd: repo, env: { GITLAB_CI: "true", CI_COMMIT_BEFORE_SHA: ZEROS, CI_COMMIT_SHA: sha, CI_COMMIT_BRANCH: "main", CI_COMMIT_REF_NAME: "main", CI_DEFAULT_BRANCH: "main" } });
  assert.equal(r.status, 2, r.out);
  assert.match(r.out, /could not determine the base commit \(CI provider: gitlab\)/);
});

test("a new feature branch with no previous commit still diffs against origin/<default branch>", () => {
  const { repo } = firstPushRepo();
  h.git(repo, ["checkout", "-q", "-b", "feature"]);
  h.write(repo, "b.txt", `k=${h.KEYS.b}\n`);
  const head = h.commitAll(repo);
  const evt = event({ ref: "refs/heads/feature", before: ZEROS, after: head, created: true, repository: { default_branch: "main" } });
  const r = h.cli(["--diff-mode", "ci", "--json"], { cwd: repo, env: { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/feature", GITHUB_SHA: head, GITHUB_EVENT_PATH: evt } });
  assert.equal(r.status, 1, r.out);
  assert.deepEqual(JSON.parse(r.stdout).findings.map((f) => f.File), ["b.txt"]);
});

// main = M; release = M + legacy.txt (a secret already on release) = B; the queued change adds pr.txt = H.
const queueRepo = (prContent) => {
  const repo = h.mkRepo();
  h.write(repo, "a.txt", "a\n");
  const main = h.commitAll(repo);
  h.git(repo, ["update-ref", "refs/remotes/origin/main", main]);
  h.git(repo, ["checkout", "-q", "-b", "release"]);
  h.write(repo, "legacy.txt", `k=${h.KEYS.a}\n`);
  const base = h.commitAll(repo);
  h.write(repo, "pr.txt", prContent);
  const head = h.commitAll(repo);
  const evt = event({ action: "checks_requested", merge_group: { head_sha: head, head_ref: "refs/heads/gh-readonly-queue/release/pr-1", base_sha: base, base_ref: "refs/heads/release" }, repository: { default_branch: "main" } });
  return { repo, base, head, env: { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "merge_group", GITHUB_SHA: head, GITHUB_EVENT_PATH: evt } };
};

test("detectCi: merge_group uses merge_group.base_sha and kind merge_group", () => {
  const evt = event({ merge_group: { head_sha: "h".repeat(40), base_sha: "b".repeat(40), base_ref: "refs/heads/release" }, repository: { default_branch: "main" } });
  assert.deepEqual(detectCi({}, { GITHUB_ACTIONS: "true", GITHUB_SHA: "h".repeat(40), GITHUB_EVENT_PATH: evt }), { provider: "github", kind: "merge_group", base: "b".repeat(40), baseRef: null, head: "h".repeat(40) });
  const noSha = event({ merge_group: { head_sha: "h".repeat(40), base_ref: "refs/heads/release" } });
  assert.equal(detectCi({}, { GITHUB_ACTIONS: "true", GITHUB_EVENT_PATH: noSha }).baseRef, "release");
});

test("merge queue on a release branch: only the queued change is scanned", () => {
  const clean = queueRepo("hello\n");
  const r = runAction(clean.repo, clean.env);
  assert.equal(r.code, 0, r.errors);
  assert.match(r.outputs, /^findings=0$/m);
  const leaky = queueRepo(`k=${h.KEYS.c}\n`);
  const out = h.cli(["--diff-mode", "ci", "--json"], { cwd: leaky.repo, env: leaky.env });
  assert.equal(out.status, 1, out.out);
  assert.deepEqual(JSON.parse(out.stdout).findings.map((f) => f.File), ["pr.txt"]);
});
