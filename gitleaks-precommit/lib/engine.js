"use strict";

const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");

const { SUBCOMMANDS_MIN_VERSION } = require("./constants");
const { compareVersions, makeTempDir, removeDir } = require("./util");

const STDERR_LIMIT = 64 * 1024;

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
      ...passThrough,
    ];
    // Engine stdout is never shown: with -v it would print raw secrets. --verbose streams its logs (stderr).
    const child = spawn(binaryPath, args, { cwd, stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (d) => {
      if (verbose) process.stderr.write(d);
      if (stderr.length < STDERR_LIMIT) stderr += d.toString();
    });
    child.on("error", (err) => {
      removeDir(reportDir);
      reject(new Error(`Could not start gitleaks (${binaryPath}): ${err.message}`));
    });
    child.on("close", (code, signal) => {
      try {
        if (code !== 0) {
          const why = signal ? `was killed by ${signal}` : `exited with code ${code}`;
          return reject(new Error(`gitleaks ${why}.\n${stderr.trim()}`));
        }
        if (!fs.existsSync(reportPath)) return reject(new Error(`gitleaks did not write a report.\n${stderr.trim()}`));
        const raw = fs.readFileSync(reportPath, "utf8").trim();
        resolve(raw ? JSON.parse(raw) : []);
      } catch (err) {
        reject(new Error(`Could not read the gitleaks report: ${err.message}`));
      } finally {
        removeDir(reportDir);
      }
    });
  });

module.exports = { runEngine, targetArgs, supportsSubcommands };
