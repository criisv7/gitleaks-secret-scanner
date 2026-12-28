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

const bool = (v) => /^(true|1|yes)$/i.test(String(v));

/** Builds the CLI argv from action inputs. */
const buildArgs = (env, jsonReport) => {
  const mode = input(env, "mode", "ci");
  if (!MODES.includes(mode)) throw new Error(`Unknown mode "${mode}". Use one of: ${MODES.join(", ")}.`);
  const args = ["--diff-mode", mode, "--report", `json=${jsonReport}`];
  const version = input(env, "gitleaks-version");
  if (version) args.push("--gitleaks-version", version);
  const config = input(env, "config");
  if (config) args.push("--config", config);
  const baseline = input(env, "baseline");
  if (baseline) args.push("--baseline-path", baseline);
  const sarif = input(env, "sarif");
  if (sarif && !/^false$/i.test(sarif)) args.push("--report", `sarif=${bool(sarif) ? "gitleaks-report.sarif" : sarif}`);
  const html = input(env, "html");
  if (html && !/^false$/i.test(html)) args.push("--report", `html=${bool(html) ? "gitleaks-report.html" : html}`);
  args.push(...splitArgs(input(env, "args")));
  return args;
};

const esc = (s) => String(s).replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");

/** Markdown job summary: locations and rules only, never secrets. */
const summary = (findings, code) => {
  if (code === 2) return "### 🔐 Secret scan\n\n⚠️ The scan failed. See the job log.\n";
  if (!findings.length) return "### 🔐 Secret scan\n\n✅ No secrets found.\n";
  const rows = findings.slice(0, 100).map((f) => `| \`${esc(f.File)}\` | ${f.StartLine} | ${esc(f.RuleID)} |`);
  const more = findings.length > 100 ? `\n…and ${findings.length - 100} more.\n` : "";
  return `### 🔐 Secret scan\n\n❌ ${findings.length} secret(s) found. Remove and rotate them, or add a \`gitleaks:allow\` comment for false positives.\n\n| File | Line | Rule |\n|---|---|---|\n${rows.join("\n")}\n${more}`;
};

const main = (env = process.env, { stdio = "inherit", stderr = process.stderr } = {}) => {
  const tmp = fs.mkdtempSync(path.join(env.RUNNER_TEMP || os.tmpdir(), "gss-action-"));
  const jsonReport = path.join(tmp, "report.json");
  let args;
  try {
    args = buildArgs(env, jsonReport);
  } catch (e) {
    stderr.write(`::error::${e.message}\n`);
    return 2;
  }
  const workdir = input(env, "working-directory", ".");
  const res = spawnSync(process.execPath, [CLI, ...args], { cwd: path.resolve(workdir), stdio, env });
  const code = res.status === null ? 2 : res.status;
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(jsonReport, "utf8"));
  } catch {
    /* no report: the scan failed before writing one */
  }
  fs.rmSync(tmp, { recursive: true, force: true });
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `findings=${findings.length}\nexit-code=${code}\n`);
  if (env.GITHUB_STEP_SUMMARY && bool(input(env, "summary", "true"))) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, summary(findings, code));
  if (code === 1 && !bool(input(env, "fail-on-findings", "true"))) return 0;
  return code;
};

if (require.main === module) process.exitCode = main();

module.exports = { splitArgs, buildArgs, summary, main };
