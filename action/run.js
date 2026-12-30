#!/usr/bin/env node
"use strict";

// GitHub Action entry point: turns action inputs into CLI flags, runs the scanner and
// publishes outputs plus a job summary. Kept dependency-free and testable (see test/action.test.js).

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const CLI = path.join(__dirname, "..", "gitleaks-precommit", "bin", "cli.js");
const MODES = ["ci", "staged", "all", "history", "push", "files"];

/** Splits an `args` input like a shell would (quotes, no expansion). */
const splitArgs = (text) => {
  const out = [];
  let cur = "";
  let quote = null;
  let has = false;
  for (const ch of String(text || "")) {
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      has = true;
    } else if (/\s/.test(ch)) {
      if (has || cur) out.push(cur);
      cur = "";
      has = false;
    } else cur += ch;
  }
  if (quote) throw new Error(`Unterminated ${quote} in args.`);
  if (has || cur) out.push(cur);
  return out;
};

const input = (env, name, fallback = "") => {
  const v = env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`];
  return v === undefined || v === "" ? fallback : v.trim();
};

const TRUE = /^(true|yes|on|1)$/i;
const FALSE = /^(false|no|off|0)$/i;

/** Strict boolean input: true/false/yes/no/on/off/1/0, anything else is an error (never fail open). */
const bool = (env, name, fallback) => {
  const v = input(env, name, fallback);
  if (TRUE.test(v)) return true;
  if (FALSE.test(v)) return false;
  throw new Error(`Input "${name}" must be true or false, got "${v}".`);
};

/** Report input: off (false/no/off/0/empty), on (true/yes/on/1: the default file name) or a path. */
const report = (env, name, defaultFile) => {
  const v = input(env, name);
  if (!v || FALSE.test(v)) return null;
  return TRUE.test(v) ? defaultFile : v;
};

/** Builds the CLI argv from action inputs. */
const buildArgs = (env, jsonReport) => {
  const mode = input(env, "mode", "ci");
  if (!MODES.includes(mode)) throw new Error(`Unknown mode "${mode}". Use one of: ${MODES.join(", ")}.`);
  // --add-report keeps the reports a repository lists in .gitleaksrc / package.json (--report would replace them).
  const args = ["--diff-mode", mode, "--add-report", `json=${jsonReport}`];
  const version = input(env, "gitleaks-version");
  if (version) args.push("--gitleaks-version", version);
  const config = input(env, "config");
  if (config) args.push("--config", config);
  const baseline = input(env, "baseline");
  if (baseline) args.push("--baseline-path", baseline);
  const sarif = report(env, "sarif", "gitleaks-report.sarif");
  if (sarif) args.push("--add-report", `sarif=${sarif}`);
  const html = report(env, "html", "gitleaks-report.html");
  if (html) args.push("--add-report", `html=${html}`);
  args.push(...splitArgs(input(env, "args")));
  return args;
};

// Entity-encodes everything but plain characters, so names cannot inject Markdown, HTML or table cells.
const esc = (s) => String(s).replace(/[\r\n]+/g, " ").replace(/[^A-Za-z0-9 .\/-]/gu, (c) => `&#${c.codePointAt(0)};`);
// A code span unless the name holds characters that could close it or split the table row.
const fileCell = (name) => (/[`|\\\r\n]/.test(String(name)) ? `<code>${esc(name)}</code>` : `\`${name}\``);

/** Markdown job summary: locations and rules only, never secrets. */
const summary = (findings, code) => {
  if (code === 2) return "### 🔐 Secret scan\n\n⚠️ The scan failed. See the job log.\n";
  if (!findings.length) return "### 🔐 Secret scan\n\n✅ No secrets found.\n";
  const rows = findings.slice(0, 100).map((f) => `| ${fileCell(f.File)} | ${Number(f.StartLine) || ""} | ${esc(f.RuleID)} |`);
  const more = findings.length > 100 ? `\n…and ${findings.length - 100} more.\n` : "";
  return `### 🔐 Secret scan\n\n❌ ${findings.length} secret(s) found. Remove and rotate them, or add a \`gitleaks:allow\` comment for false positives.\n\n| File | Line | Rule |\n|---|---|---|\n${rows.join("\n")}\n${more}`;
};

const main = (env = process.env, { stdio = "inherit", stderr = process.stderr } = {}) => {
  const tmp = fs.mkdtempSync(path.join(env.RUNNER_TEMP || os.tmpdir(), "gss-action-"));
  const jsonReport = path.join(tmp, "report.json");
  let args;
  let failOnFindings;
  let writeSummary;
  try {
    args = buildArgs(env, jsonReport);
    failOnFindings = bool(env, "fail-on-findings", "true");
    writeSummary = bool(env, "summary", "true");
  } catch (e) {
    fs.rmSync(tmp, { recursive: true, force: true });
    stderr.write(`::error::${e.message}\n`);
    return 2;
  }
  const workdir = input(env, "working-directory", ".");
  // GITLEAKS_SKIP=1 is for git hooks (often set workflow-wide for npm ci): the step must not pass without scanning.
  const { GITLEAKS_SKIP: skip, ...childEnv } = env;
  if (skip === "1") {
    stderr.write("::notice::GITLEAKS_SKIP is ignored by the action. Use the step's `if:` to skip the scan.\n");
  }
  const res = spawnSync(process.execPath, [CLI, ...args], { cwd: path.resolve(workdir), stdio, env: childEnv });
  let code = res.status === null ? 2 : res.status;
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(jsonReport, "utf8"));
  } catch {
    /* no report: the scan failed before writing one */
  }
  // fail-on-findings decides, not a repo's "warnOnly" (.gitleaksrc/package.json), which makes the CLI exit 0.
  if (code === 0 && findings.length) code = 1;
  fs.rmSync(tmp, { recursive: true, force: true });
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `findings=${findings.length}\nexit-code=${code}\n`);
  if (env.GITHUB_STEP_SUMMARY && writeSummary) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, summary(findings, code));
  if (code === 1 && !failOnFindings) return 0;
  return code;
};

if (require.main === module) process.exitCode = main();

module.exports = { splitArgs, buildArgs, summary, main, bool };
