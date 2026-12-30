"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync, spawnSync } = require("child_process");

// Shared engine cache for the suite (persisted between runs to avoid re-downloading).
process.env.GITLEAKS_CACHE_DIR = process.env.GSS_TEST_CACHE || path.join(os.tmpdir(), "gss-test-cache");

const CLI = path.join(__dirname, "..", "bin", "cli.js");

// Built at runtime so this file never contains a literal key.
const awsKey = (suffix) => `AKIA${suffix}`;
const KEYS = {
  a: awsKey("Q2T7WZ4XKJ5MN3PL"),
  b: awsKey("R5M2N7PQ3WX4YZ6K"),
  c: awsKey("W3X5Y7Z2Q4R6T2MN"),
  d: awsKey("T6Y2U3I4O5P7A2SD"),
};

const tmpDirs = [];
const tmp = (prefix = "t") => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), `gss-${prefix}-`));
  tmpDirs.push(d);
  return fs.realpathSync(d);
};

const cleanup = () => {
  while (tmpDirs.length) {
    try {
      fs.rmSync(tmpDirs.pop(), { recursive: true, force: true, maxRetries: 5 });
    } catch {} // Windows: a just-exited gitleaks.exe can hold its folder briefly
  }
};

// Isolated git environment: no global/system config leaks into tests.
// An empty global config, so the developer's or runner's git settings do not leak into tests.
// (Git for Windows rejects the null device, \\.\nul, as a config path.)
const EMPTY_GITCONFIG = path.join(os.tmpdir(), `gss-test-gitconfig-${process.pid}`);
fs.writeFileSync(EMPTY_GITCONFIG, "");
process.on("exit", () => fs.rmSync(EMPTY_GITCONFIG, { force: true }));

const gitEnv = (extra = {}) => ({
  ...process.env,
  GIT_CONFIG_GLOBAL: EMPTY_GITCONFIG,
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_TERMINAL_PROMPT: "0",
  ...extra,
});

const git = (cwd, args, opts = {}) => execFileSync("git", args, { cwd, env: gitEnv(opts.env), encoding: "utf8", stdio: ["pipe", "pipe", "pipe"], input: opts.input });

const mkRepo = ({ identity = true } = {}) => {
  const dir = tmp("repo");
  git(dir, ["init", "-q", "-b", "main"]);
  if (identity) {
    git(dir, ["config", "user.email", "dev@example.test"]);
    git(dir, ["config", "user.name", "Dev Tester"]);
  }
  git(dir, ["config", "commit.gpgsign", "false"]);
  return dir;
};

const write = (repo, file, content) => {
  const p = path.join(repo, file);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, content);
  return p;
};

const commitAll = (repo, msg = "commit") => {
  git(repo, ["add", "-A"]);
  git(repo, ["commit", "-q", "-m", msg]);
  return git(repo, ["rev-parse", "HEAD"]).trim();
};

// Runs the CLI with a clean CI-free environment.
// Run the whole suite against another engine: GSS_TEST_ENGINE=8.18.4 npm test (default: the pinned version).
const ENGINE = process.env.GSS_TEST_ENGINE || undefined;

const cli = (args, { cwd, env = {}, input } = {}) => {
  const clean = { ...gitEnv() };
  for (const k of ["CI", "GITHUB_ACTIONS", "GITLAB_CI", "BITBUCKET_BUILD_NUMBER", "TF_BUILD", "JENKINS_URL", "BASE_SHA", "HEAD_SHA", "GITHUB_EVENT_PATH", "GITLEAKS_SKIP", "GITLEAKS_VERSION", "GITLEAKS_DIFF_MODE"]) delete clean[k];
  if (ENGINE) clean.GITLEAKS_VERSION = ENGINE;
  const res = spawnSync(process.execPath, [CLI, ...args], { cwd, env: { ...clean, NO_COLOR: "1", ...env }, input: input === undefined ? "" : input, encoding: "utf8", timeout: 120000 });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, out: res.stdout + res.stderr };
};

// Env for library calls: strip CI variables so detection is deterministic.
const withEnv = async (vars, fn) => {
  // Windows env names are case-insensitive: HTTPS_PROXY and https_proxy are one variable, so merge them
  // (a defined value wins) and save everything before changing anything.
  const merged = {};
  for (const [k, v] of Object.entries(vars)) {
    const key = process.platform === "win32" ? Object.keys(merged).find((m) => m.toUpperCase() === k.toUpperCase()) || k : k;
    if (!(key in merged) || merged[key] === undefined) merged[key] = v;
  }
  const saved = Object.fromEntries(Object.keys(merged).map((k) => [k, process.env[k]]));
  for (const [k, v] of Object.entries(merged)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    return await fn();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
};

const NO_CI = { CI: undefined, GITHUB_ACTIONS: undefined, GITLAB_CI: undefined, BITBUCKET_BUILD_NUMBER: undefined, TF_BUILD: undefined, JENKINS_URL: undefined, BASE_SHA: undefined, HEAD_SHA: undefined, GITHUB_EVENT_PATH: undefined };

const hasCmd = (cmd) => spawnSync(cmd, ["--version"], { stdio: "ignore" }).status === 0;

module.exports = { ENGINE, EMPTY_GITCONFIG, CLI, KEYS, awsKey, tmp, cleanup, git, gitEnv, mkRepo, write, commitAll, cli, withEnv, NO_CI, hasCmd };
