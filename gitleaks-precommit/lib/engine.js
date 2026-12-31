"use strict";

const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");

const { SUBCOMMANDS_MIN_VERSION } = require("./constants");
const { compareVersions, makeTempDir, removeDir, trackChild, UserError } = require("./util");

const STDERR_LIMIT = 64 * 1024;
// gitleaks colours its log lines; the codes would show up escaped in the error message.
const ANSI_RE = /\u001b\[[0-9;]*m/g;
// gitleaks logs a failed `git log` (missing objects, an unreachable promisor remote) and still exits 0 with no findings.
const GIT_FAILURE_RE = /\[git\] (fatal|error):.*/i;

// gitleaks rejected the scan (broken config, bad flag): a user error, not a bug in this tool.
class EngineError extends UserError {}
const ENGINE_HINT = "gitleaks rejected the scan: check your gitleaks config (GITLEAKS_CONFIG, -c, .gitleaks.toml) and any gitleaks flags you passed. --doctor checks the config.";

const GIT_HINT = "Check the repository with git fsck; in a partial or shallow clone make sure the remote is reachable (or fetch the missing objects), then scan again.";

// gitleaks parses its own `git log -p`: pin the settings that change that output (colour, path prefixes, header format, root commit diff).
const ENGINE_GIT_CONFIG = [
  ["color.ui", "never"],
  ["color.diff", "never"],
  ["diff.noprefix", "false"],
  ["diff.mnemonicPrefix", "false"],
  ["diff.srcPrefix", "a/"],
  ["diff.dstPrefix", "b/"],
  ["diff.relative", "false"],
  ["diff.suppressBlankEmpty", "false"],
  ["log.abbrevCommit", "false"],
  ["log.showSignature", "false"],
  ["log.showRoot", "true"],
  ["log.decorate", "false"],
  ["log.date", "default"],
  ["format.pretty", "medium"],
];

// git variables that name paths, which git resolves against the cwd: the engine runs elsewhere (-C <gitdir>).
const GIT_PATH_VARS = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"];

// Appends ENGINE_GIT_CONFIG after any GIT_CONFIG_KEY_n the caller already set, so later entries win.
const engineEnv = (env = process.env, base = process.cwd()) => {
  const n = /^\d+$/.test(env.GIT_CONFIG_COUNT || "") ? Number(env.GIT_CONFIG_COUNT) : 0;
  const out = { ...env, GIT_CONFIG_COUNT: String(n + ENGINE_GIT_CONFIG.length) };
  ENGINE_GIT_CONFIG.forEach(([k, v], i) => {
    out[`GIT_CONFIG_KEY_${n + i}`] = k;
    out[`GIT_CONFIG_VALUE_${n + i}`] = v;
  });
  // Also GIT_CONFIG_PARAMETERS (after a parent `git -c`), in the 'key=value' form every git reads: git < 2.31 ignores GIT_CONFIG_COUNT.
  out.GIT_CONFIG_PARAMETERS = [env.GIT_CONFIG_PARAMETERS, ...ENGINE_GIT_CONFIG.map(([k, v]) => `'${k}=${v}'`)].filter(Boolean).join(" ");
  // `git --git-dir=.git commit` hands hooks a relative GIT_DIR: make such paths absolute against the wrapper's cwd.
  for (const k of GIT_PATH_VARS) if (env[k] && !path.isAbsolute(env[k])) out[k] = path.resolve(base, env[k]);
  if (env.GIT_ALTERNATE_OBJECT_DIRECTORIES) out.GIT_ALTERNATE_OBJECT_DIRECTORIES = env.GIT_ALTERNATE_OBJECT_DIRECTORIES.split(path.delimiter).map((d) => (d ? path.resolve(base, d) : d)).join(path.delimiter);
  return out;
};

// Engine flags that would make a scan incomplete or put raw secrets in its log: --timeout stops reading silently,
// --log-level fatal hides the git-failure check, debug/trace print secrets, --redact breaks baseline digests.
const TIMEOUT_RE = /^--timeout(=|$)/;
const managedArgs = (passThrough) => {
  const out = [];
  for (let i = 0; i < passThrough.length; i++) {
    if (!TIMEOUT_RE.test(passThrough[i])) out.push(passThrough[i]);
    else if (!passThrough[i].includes("=") && /^\d+$/.test(passThrough[i + 1] || "")) i++;
  }
  // Last value wins: the engine always logs at info level and never redacts (reports redact secrets themselves).
  return [...out, "--log-level=info", "--redact=0"];
};

const supportsSubcommands = (version) => !version || compareVersions(version, SUBCOMMANDS_MIN_VERSION) >= 0;

/**
 * Builds the engine argv for a scan target.
 * target: { type: "dir", path } | { type: "git", path, logOpts }
 */
const targetArgs = (target, version) => {
  if (supportsSubcommands(version)) {
    return target.type === "dir"
      ? ["dir", target.path]
      : ["git", target.path, ...(target.logOpts ? [`--log-opts=${target.logOpts}`] : [])];
  }
  return target.type === "dir"
    ? ["detect", "--no-git", "--source", target.path]
    : ["detect", "--source", target.path, ...(target.logOpts ? [`--log-opts=${target.logOpts}`] : [])];
};

/**
 * Runs gitleaks once and returns the parsed JSON findings.
 * --exit-code=0 makes leaks exit 0, so any non-zero exit (e.g. 1 for a broken config,
 * which gitleaks otherwise shares with "leaks found") is an engine error.
 */
const runEngine = ({ binaryPath, version, target, cwd, configPath, passThrough = [], verbose = false }) =>
  new Promise((resolve, reject) => {
    const reportDir = makeTempDir("report");
    const reportPath = path.join(reportDir, "report.json");
    const args = [
      ...targetArgs(target, version),
      "--report-format=json",
      `--report-path=${reportPath}`,
      "--exit-code=0",
      "--no-banner",
      // .gitleaksignore is applied by the wrapper (consistently for every mode); point the engine at an empty folder.
      `--gitleaks-ignore-path=${reportDir}`,
      ...(configPath ? [`--config=${configPath}`] : []),
      ...managedArgs(passThrough),
    ];
    // Engine stdout is never shown: with -v it would print raw secrets. --verbose streams its logs (stderr).
    const child = spawn(binaryPath, args, { cwd, env: engineEnv(), stdio: ["ignore", "ignore", "pipe"] });
    const untrack = trackChild(child);
    let stderr = "";
    child.stderr.on("data", (d) => {
      if (verbose) process.stderr.write(d);
      if (stderr.length < STDERR_LIMIT) stderr += d.toString();
    });
    child.on("error", (err) => {
      untrack();
      removeDir(reportDir);
      reject(new Error(`Could not start gitleaks (${binaryPath}): ${err.message}`));
    });
    child.on("close", (code, signal) => {
      untrack();
      try {
        const log = stderr.replace(ANSI_RE, "").trim();
        if (signal) return reject(new Error(`gitleaks was killed by ${signal}.\n${log}`));
        // Checked first: older engines exit 1 on git errors, newer ones exit 0 after a "partial scan".
        const gitFailure = target.type === "git" && GIT_FAILURE_RE.exec(log);
        if (gitFailure) return reject(new UserError(`git failed while gitleaks read the history, so the scan is incomplete: ${gitFailure[0]}\n${log}`, GIT_HINT));
        if (code !== 0) return reject(new EngineError(`gitleaks exited with code ${code}.\n${log}`, ENGINE_HINT));
        if (!fs.existsSync(reportPath)) return reject(new Error(`gitleaks did not write a report.\n${log}`));
        const raw = fs.readFileSync(reportPath, "utf8").trim();
        resolve(raw ? JSON.parse(raw) : []);
      } catch (err) {
        reject(new Error(`Could not read the gitleaks report: ${err.message}`));
      } finally {
        removeDir(reportDir);
      }
    });
  });

module.exports = { runEngine, managedArgs, targetArgs, supportsSubcommands, EngineError, engineEnv, ENGINE_GIT_CONFIG };
