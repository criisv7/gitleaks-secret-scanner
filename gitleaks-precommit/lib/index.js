"use strict";

// Programmatic API. Requiring this module has no side effects.

const scanner = require("./scanner");
const reporters = require("./reporters");
const installer = require("./installer");
const { detectCi } = require("./ci-env");
const { writeBaseline } = require("./findings");
const C = require("./constants");
const pkg = require("../package.json");

/**
 * Scans a repository and optionally writes reports.
 * @param {import("./index").ScanOptions} [options]
 * @returns {Promise<import("./index").ScanResult>}
 */
const scan = async (options = {}) => {
  const startedAt = new Date();
  const result = await scanner.scan(options);
  const finishedAt = new Date();
  if (options.reports && options.reports.length) {
    result.reportPaths = reporters.writeReports(
      options.reports,
      result.findings,
      { root: result.root, mode: result.mode, engineVersion: result.engine.version, durationMs: result.durationMs, range: result.range, head: result.range && result.range.head, startedAt, finishedAt },
      { includeSecrets: options.includeSecrets, redactPercent: options.redactPercent },
      // Like every other path option: relative to cwd; reportPaths come back absolute.
      { cwd: options.cwd || process.cwd() },
    );
  }
  return result;
};

module.exports = {
  scan,
  writeReports: reporters.writeReports,
  writeBaseline,
  redactFindings: reporters.prepare,
  resolveEngine: installer.resolveEngine,
  detectCi,
  DEFAULT_GITLEAKS_VERSION: C.DEFAULT_GITLEAKS_VERSION,
  version: pkg.version,
};
