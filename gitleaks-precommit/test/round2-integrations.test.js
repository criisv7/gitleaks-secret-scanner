"use strict";

// Regression tests: the GitLab component keeps its install and caches outside the merge request's checkout,
// and the component and the Action keep the reports a repository lists in .gitleaksrc.

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const h = require("./helpers");
const { resolveEngine } = require("../lib/installer");
const action = require("../../action/run.js");

const ROOT = path.join(__dirname, "..", "..");
const TEMPLATE = path.join(ROOT, "templates", "gitleaks-secret-scanner.yml");
const posixOnly = process.platform === "win32" ? "runs the component's shell script" : false;

let engine;
before(async () => (engine = await resolveEngine({ version: h.ENGINE })));
after(h.cleanup);

// Reads the job's variables, script and after_script, with the inputs at their defaults.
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

// Stub npm/npx: log their cwd, then install or run this checkout's CLI.
const stubs = () => {
  const dir = h.tmp("stub");
  const log = path.join(dir, "cwd.log");
  const shim = `require(${JSON.stringify(h.CLI)});\n`;
  fs.writeFileSync(path.join(dir, "npm"), `#!/bin/sh\npwd -P >> "${log}"\nmkdir -p node_modules/gitleaks-secret-scanner/bin\nprintf '%s' '${shim}' > node_modules/gitleaks-secret-scanner/bin/cli.js\n`, { mode: 0o755 });
  fs.writeFileSync(path.join(dir, "npx"), `#!/bin/sh\npwd -P >> "${log}"\nshift; shift\nexec node "${h.CLI}" "$@"\n`, { mode: 0o755 });
  return { dir, cwds: () => (fs.existsSync(log) ? fs.readFileSync(log, "utf8").split("\n").filter(Boolean) : []) };
};

// Runs the component's job the way a GitLab runner does: script with -e, then after_script.
const runJob = (repo, { base, head, env = {} }) => {
  const { vars, script, afterScript } = component();
  const stub = stubs();
  const jobId = `gss-test-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
  const ci = { CI_PROJECT_DIR: repo, CI_JOB_ID: jobId };
  const expanded = Object.fromEntries(Object.entries(vars).map(([k, v]) => [k, v.replace(/\$(\w+)/g, (_, n) => ci[n] ?? "")]));
  const clean = h.gitEnv();
  for (const k of [...Object.keys(h.NO_CI), "GITLEAKS_VERSION", "GITLEAKS_SKIP", "GITLEAKS_BINARY"]) delete clean[k];
  const jobEnv = { ...clean, ...ci, ...expanded, NO_COLOR: "1", GITLAB_CI: "true", CI_PIPELINE_SOURCE: "merge_request_event", CI_MERGE_REQUEST_DIFF_BASE_SHA: base, CI_COMMIT_SHA: head, PATH: `${stub.dir}${path.delimiter}${process.env.PATH}`, ...env };
  const sh = (lines) => spawnSync("sh", ["-ec", lines.join("\n")], { cwd: repo, env: jobEnv, encoding: "utf8", timeout: 120000 });
  const res = sh(script);
  sh(afterScript);
  return { status: res.status, out: res.stdout + res.stderr, cwds: stub.cwds(), home: expanded.GSS_HOME || path.dirname(expanded.GITLEAKS_CACHE_DIR || "") };
};

const inside = (p, dir) => !path.relative(dir, p).startsWith("..") && !path.isAbsolute(path.relative(dir, p));

test("GitLab component: an engine and marker committed in the MR's cache folder never run", { skip: posixOnly }, () => {
  const repo = h.mkRepo();
  h.write(repo, "a.txt", "a\n");
  const base = h.commitAll(repo, "base");
  const ran = path.join(repo, "RAN_REPO_BINARY");
  const fake = `#!/bin/sh\ntouch "${ran}"\nwhile [ $# -gt 0 ]; do [ "$1" = --report-path ] && printf '[]' > "$2"; shift; done\nexit 0\n`;
  const dir = path.join(".gitleaks-cache", "v8.27.2");
  fs.mkdirSync(path.join(repo, dir), { recursive: true });
  fs.writeFileSync(path.join(repo, dir, "gitleaks"), fake, { mode: 0o755 });
  h.write(repo, path.join(dir, ".gss-verified.json"), JSON.stringify({ version: "8.27.2", binarySha256: crypto.createHash("sha256").update(fake).digest("hex") }));
  h.write(repo, ".gitleaksrc", '{ "version": "8.27.2" }\n');
  h.write(repo, ".npmrc", "registry=http://127.0.0.1:9/\n");
  h.write(repo, "a.txt", `k = ${h.KEYS.a}\n`);
  const head = h.commitAll(repo, "mr");
  // No network: 8.27.2 can only come from a download, which fails, or from the planted cache.
  const r = runJob(repo, { base, head, env: { GITLEAKS_DOWNLOAD_BASE_URL: "http://127.0.0.1:9", GITLEAKS_HTTP_TIMEOUT_MS: "3000" } });
  assert.equal(fs.existsSync(ran), false, `the committed binary ran:\n${r.out}`);
  assert.notEqual(r.status, 0, r.out);
  assert.doesNotMatch(r.out, /No secrets found/);
  assert.ok(r.cwds.length, "the scanner is installed by the job");
  for (const cwd of r.cwds) assert.ok(!inside(cwd, fs.realpathSync(repo)), `npm/npx ran in the checkout (its .npmrc and _npx cache apply): ${cwd}`);
  const { vars } = component();
  for (const k of ["GITLEAKS_CACHE_DIR", "npm_config_cache"]) assert.doesNotMatch(vars[k], /CI_PROJECT_DIR/, k);
  assert.doesNotMatch(fs.readFileSync(TEMPLATE, "utf8"), /^\s*cache:/m, "a GitLab cache is restored into the checkout");
  assert.equal(fs.existsSync(r.home), false, "after_script removes the job folder");
});

test("GitLab component: a repository's .gitleaksrc reports are still written next to the Secret Detection report", { skip: posixOnly }, () => {
  const repo = h.mkRepo();
  h.write(repo, "a.txt", "a\n");
  h.write(repo, ".gitleaksrc", '{ "reports": ["csv"] }\n');
  const base = h.commitAll(repo, "base");
  h.write(repo, "env.sh", `export AWS=${h.KEYS.b}\n`);
  const head = h.commitAll(repo, "mr");
  const r = runJob(repo, { base, head, env: { GITLEAKS_BINARY: engine.binaryPath } });
  assert.equal(r.status, 1, r.out);
  assert.equal(JSON.parse(fs.readFileSync(path.join(repo, "gl-secret-detection-report.json"), "utf8")).vulnerabilities.length, 1);
  assert.match(fs.readFileSync(path.join(repo, "gitleaks-report.csv"), "utf8"), /env\.sh/);
});

test("action: a repository's .gitleaksrc reports are still written", () => {
  const repo = h.mkRepo();
  h.write(repo, "a.txt", "a\n");
  h.write(repo, ".gitleaksrc", '{ "reports": ["csv"] }\n');
  h.commitAll(repo);
  h.write(repo, "env.sh", `export AWS=${h.KEYS.c}\n`);
  h.git(repo, ["add", "-A"]);
  const out = path.join(h.tmp("gh"), "out");
  const env = { ...h.gitEnv(), NO_COLOR: "1", GITHUB_OUTPUT: out, RUNNER_TEMP: path.dirname(out), "INPUT_WORKING-DIRECTORY": repo, INPUT_MODE: "staged", INPUT_SARIF: "true" };
  for (const k of [...Object.keys(h.NO_CI), "GITLEAKS_VERSION", "GITLEAKS_SKIP"]) delete env[k];
  for (const k of Object.keys(env)) if (/^(GITHUB_(?!OUTPUT)|GITLAB_|CI_)/.test(k)) delete env[k];
  if (h.ENGINE) env.GITLEAKS_VERSION = h.ENGINE;
  assert.equal(action.main(env, { stdio: "pipe", stderr: { write() {} } }), 1);
  assert.match(fs.readFileSync(out, "utf8"), /^findings=1$/m);
  assert.match(fs.readFileSync(path.join(repo, "gitleaks-report.csv"), "utf8"), /env\.sh/);
  assert.ok(fs.existsSync(path.join(repo, "gitleaks-report.sarif")), "the sarif input is written too");
});
