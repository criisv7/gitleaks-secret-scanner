"use strict";

// Regression tests: the GitLab component scans even when GITLEAKS_SKIP=1 is set pipeline-wide,
// and a missing Secret Detection report fails the job instead of passing it.

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const h = require("./helpers");
const { resolveEngine } = require("../lib/installer");

const ROOT = path.join(__dirname, "..", "..");
const TEMPLATE = path.join(ROOT, "templates", "gitleaks-secret-scanner.yml");
const README = path.join(ROOT, "README.md");
const posixOnly = process.platform === "win32" ? "runs the component's shell script" : false;
const REPORT = "gl-secret-detection-report.json";
const ghToken = () => ["ghp", "_", "Z4x9QmT2vLk8RwP3nJc7Hy5Bd1Fs6Ga0Ue2K"].join(""); // built at runtime

let engine;
before(async () => (engine = await resolveEngine({ version: h.ENGINE })));
after(h.cleanup);

// The job's variables and script lines, with the inputs at their defaults.
const component = () => {
  const yml = fs.readFileSync(TEMPLATE, "utf8").replace(/\$\[\[ inputs\.(\S+) \]\]/g, (_, k) => ({ mode: "ci", args: "", version: "3.0.0-beta.1" })[k] ?? "");
  const block = (name) => {
    const m = yml.match(new RegExp(`^  ${name}:\\n((?:    .*\\n)+)`, "m"));
    return m ? m[1].split("\n").filter(Boolean) : [];
  };
  const vars = Object.fromEntries(block("variables").map((l) => l.trim().match(/^(\w+): "(.*)"$/)).filter(Boolean).map((m) => [m[1], m[2]]));
  const steps = (name) => block(name).map((l) => l.trim()).filter((l) => l.startsWith("- ")).map((l) => l.slice(2));
  return { vars, script: steps("script"), afterScript: steps("after_script") };
};

// Runs the job like a GitLab runner (script with -e, then after_script); npm is stubbed to install this checkout's CLI.
const runJob = (repo, { base, head, env = {} }) => {
  const { vars, script, afterScript } = component();
  const stub = h.tmp("stub");
  fs.writeFileSync(path.join(stub, "npm"), `#!/bin/sh\nmkdir -p node_modules/gitleaks-secret-scanner/bin\nprintf '%s' 'require(${JSON.stringify(h.CLI)});' > node_modules/gitleaks-secret-scanner/bin/cli.js\n`, { mode: 0o755 });
  const ci = { CI_PROJECT_DIR: repo, CI_JOB_ID: `gss-test-${process.pid}-${crypto.randomBytes(4).toString("hex")}` };
  const expanded = Object.fromEntries(Object.entries(vars).map(([k, v]) => [k, v.replace(/\$(\w+)/g, (_, n) => ci[n] ?? "")]));
  const clean = h.gitEnv();
  for (const k of [...Object.keys(h.NO_CI), "GITLEAKS_VERSION", "GITLEAKS_SKIP", "GITLEAKS_BINARY"]) delete clean[k];
  const jobEnv = { ...clean, ...ci, ...expanded, NO_COLOR: "1", GITLAB_CI: "true", CI_PIPELINE_SOURCE: "merge_request_event", CI_MERGE_REQUEST_DIFF_BASE_SHA: base, CI_COMMIT_SHA: head, PATH: `${stub}${path.delimiter}${process.env.PATH}`, GITLEAKS_BINARY: engine.binaryPath, ...env };
  const sh = (lines) => spawnSync("sh", ["-ec", lines.join("\n")], { cwd: repo, env: jobEnv, encoding: "utf8", timeout: 120000 });
  const res = sh(script);
  sh(afterScript);
  return { status: res.status, out: res.stdout + res.stderr };
};

const mrWithToken = (rc) => {
  const repo = h.mkRepo();
  h.write(repo, "a.txt", "a\n");
  if (rc) h.write(repo, ".gitleaksrc", rc);
  const base = h.commitAll(repo, "base");
  h.write(repo, "s.js", `const t = "${ghToken()}";\n`);
  return { repo, base, head: h.commitAll(repo, "mr") };
};

test("GitLab component: GITLEAKS_SKIP=1 set pipeline-wide does not skip the scan", { skip: posixOnly }, () => {
  const { repo, base, head } = mrWithToken();
  const r = runJob(repo, { base, head, env: { GITLEAKS_SKIP: "1" } });
  assert.equal(r.status, 1, r.out);
  assert.doesNotMatch(r.out, /secret scan skipped/);
  assert.equal(JSON.parse(fs.readFileSync(path.join(repo, REPORT), "utf8")).vulnerabilities.length, 1);
});

test("GitLab component: GITLEAKS_SKIP=1 with warnOnly still fails the job on findings", { skip: posixOnly }, () => {
  const { repo, base, head } = mrWithToken('{ "warnOnly": true }\n');
  const r = runJob(repo, { base, head, env: { GITLEAKS_SKIP: "1" } });
  assert.equal(r.status, 1, r.out);
  assert.match(r.out, /Secrets found/);
});

test("GitLab component: a missing Secret Detection report fails the check", () => {
  const line = fs.readFileSync(TEMPLATE, "utf8").split(/\r?\n/).find((l) => /^\s*- node -e "/.test(l));
  const js = line.replace(/^\s*- node -e "/, "").replace(/"\s*$/, "");
  const r = spawnSync(process.execPath, ["-e", js], { cwd: h.tmp("gl"), encoding: "utf8" });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /was not written/);
});

test("README: the GitLab section says the component ignores GITLEAKS_SKIP", () => {
  const md = fs.readFileSync(README, "utf8");
  const gitlab = md.slice(md.indexOf("### GitLab CI"), md.indexOf("\n### ", md.indexOf("### GitLab CI") + 1));
  assert.match(gitlab, /GITLEAKS_SKIP/);
});
