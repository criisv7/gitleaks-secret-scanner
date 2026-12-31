"use strict";

// Regression tests: the GitLab component still scans merge request branches in branch-only workflows, and a
// release tag cannot ship a stale GitLab component default or README pins.

const { test, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const h = require("./helpers");

const ROOT = path.join(__dirname, "..", "..");
const TEMPLATE = path.join(ROOT, "templates", "gitleaks-secret-scanner.yml");
const RELEASE = path.join(ROOT, ".github", "workflows", "release.yml");
const README = fs.readFileSync(path.join(ROOT, "README.md"), "utf8").replace(/\r\n/g, "\n");
const lf = (f) => fs.readFileSync(f, "utf8").replace(/\r\n/g, "\n");

after(h.cleanup);

// Whether the job lands in a pipeline: the rules evaluated as GitLab does (first match wins), job variables included.
const jobRuns = (pipeline, inputs = {}) => {
  const raw = lf(TEMPLATE);
  const [spec, job] = raw.split(/^---$/m);
  const defaults = {};
  for (const m of spec.matchAll(/^ {4}([\w-]+):\n((?: {6}.*\n)+)/gm)) {
    const d = m[2].match(/default: "?([^"\n]*)"?/);
    defaults[m[1]] = d ? d[1] : "";
  }
  const yml = job.replace(/\$\[\[ inputs\.(\S+) \]\]/g, (_, k) => String(k in inputs ? inputs[k] : defaults[k]));
  const vars = Object.fromEntries([...yml.matchAll(/^ {4}(\w+): "(.*)"$/gm)].map((m) => [m[1], m[2]]));
  const env = { ...vars, ...pipeline };
  const rules = yml.match(/^ {2}rules:\n((?: {4}.*\n?)+)/m)[1].split(/\n(?= {4}- )/).map((r) => ({ cond: r.match(/if: (.*)/)[1].trim(), when: (r.match(/when: (\w+)/) || [])[1] || "on_success" }));
  const term = (t) => {
    const eq = t.match(/^\$(\w+) == "(.*)"$/);
    return eq ? (env[eq[1]] || "") === eq[2] : Boolean(env[t.replace(/^\$/, "")]);
  };
  const hit = rules.find((r) => r.cond.split("&&").every((t) => term(t.trim())));
  return Boolean(hit) && hit.when !== "never";
};

test("GitLab component: a branch pipeline with an open MR is scanned by default (branch-only workflows have no MR pipeline)", () => {
  const branchWithMr = { CI_PIPELINE_SOURCE: "push", CI_COMMIT_BRANCH: "feat", CI_OPEN_MERGE_REQUESTS: "group/proj!1" };
  assert.equal(jobRuns(branchWithMr), true, "default inputs: the MR's pushes are scanned in branch pipelines");
  assert.equal(jobRuns({ CI_PIPELINE_SOURCE: "merge_request_event" }), true);
  assert.equal(jobRuns({ CI_PIPELINE_SOURCE: "push", CI_COMMIT_BRANCH: "feat" }), true);
  assert.equal(jobRuns(branchWithMr, { "merge-request-pipelines": true }), false, "opt-in: no duplicate scan when MR pipelines run");
  assert.equal(jobRuns({ CI_PIPELINE_SOURCE: "merge_request_event" }, { "merge-request-pipelines": true }), true);
  assert.match(README, /`merge-request-pipelines: true`/);
  assert.match(README, /Branch-Pipelines/);
});

// Runs the release workflow's "Check the tag matches" step against a copy of the repository's pinned files.
const metaStep = (mutate = () => {}) => {
  const run = lf(RELEASE).match(/- name: Check the tag matches[^\n]*\n(?: {8}.*\n)*? {8}run: \|\n((?: {10}.*\n|\n)+)/)[1].replace(/^ {10}/gm, "");
  const dir = h.tmp("release");
  const files = ["README.md", "gitleaks-precommit/README.md", "gitleaks-precommit/package.json", ".pre-commit-hooks.yaml", "templates/gitleaks-secret-scanner.yml"];
  for (const f of files) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.copyFileSync(path.join(ROOT, f), path.join(dir, f));
  }
  mutate(dir);
  const version = JSON.parse(fs.readFileSync(path.join(dir, "gitleaks-precommit/package.json"), "utf8")).version;
  const out = path.join(dir, "out.txt");
  const r = spawnSync("bash", ["-c", run], { cwd: path.join(dir, "gitleaks-precommit"), encoding: "utf8", env: { ...process.env, GITHUB_REF_NAME: `v${version}`, GITHUB_OUTPUT: out } });
  return { code: r.status, out: r.stdout + r.stderr };
};
const edit = (file, from, to) => (dir) => {
  const p = path.join(dir, file);
  const s = fs.readFileSync(p, "utf8");
  assert.ok(s.includes(from), `${file} contains ${from}`);
  fs.writeFileSync(p, s.split(from).join(to));
};

test("release: the tag check refuses a stale GitLab component default or README/pre-commit pins", { skip: process.platform === "win32" && "runs the workflow's bash step" }, () => {
  const version = require("../package.json").version;
  const ok = metaStep();
  assert.equal(ok.code, 0, ok.out);
  const stale = metaStep(edit("templates/gitleaks-secret-scanner.yml", `default: "${version}"`, 'default: "0.0.1"'));
  assert.notEqual(stale.code, 0, "a component that installs another version must stop the release");
  assert.match(stale.out, /version default/);
  for (const file of ["README.md", "gitleaks-precommit/README.md", ".pre-commit-hooks.yaml"]) {
    const r = metaStep(edit(file, `v${version}`, "v0.0.1"));
    assert.notEqual(r.code, 0, `${file}: stale pin must stop the release`);
    assert.match(r.out, new RegExp(`${file.replace(/[.\\/]/g, "\\$&")}:\\d+:.*0\\.0\\.1`), r.out);
  }
});

test("release: the workflow refers only to files that exist", () => {
  const refs = [...lf(RELEASE).matchAll(/(?<![\w$/-])((?:[\w-]+\/)*[\w-]+\.md)\b/g)].map((m) => m[1]);
  for (const ref of new Set(refs)) {
    const found = [ROOT, path.join(ROOT, "gitleaks-precommit")].some((d) => fs.existsSync(path.join(d, ref)));
    assert.ok(found, `release.yml mentions ${ref}, which does not exist`);
  }
});
