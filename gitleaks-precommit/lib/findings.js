"use strict";

const fs = require("fs");
const path = require("path");

const { sha256, toPosix, safeWriteFile, UserError } = require("./util");

const COMMIT_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;

const fingerprintOf = (f) => `${f.Commit ? `${f.Commit}:` : ""}${f.File}:${f.RuleID}:${f.StartLine}`;

// How far gitleaks' StartColumn is past the real one (0 or 1), checked against the line's bytes; null if unknown.
// gitleaks counts the newline before a line inside its fragment: every line after the first of a file (dir targets)
// or of a diff hunk (git targets), so the first added line of a hunk is already 1-based.
const columnShift = (line, f) => {
  const match = Buffer.from(String(f.Match || "").split("\n")[0]);
  if (!line || !match.length || !(f.StartColumn >= 1)) return null;
  const order = f.StartLine > 1 ? [1, 0] : [0, 1];
  const d = order.find((s) => f.StartColumn - 1 - s >= 0 && line.indexOf(match, f.StartColumn - 1 - s) === f.StartColumn - 1 - s);
  return d === undefined ? null : d;
};

// Makes paths repo-relative/posix, columns 1-based, and drops data that belongs to throwaway scan commits.
// lineOf(raw) returns the finding's source line (Buffer) to verify columns; rename(file) maps scan paths to display paths.
const normalize = (findings, { stripCommit = false, pathPrefix = null, lineOf = null, rename = null } = {}) =>
  findings.map((raw) => {
    const f = { ...raw };
    let file = String(f.File || "");
    if (pathPrefix && path.isAbsolute(file)) file = path.relative(pathPrefix, file);
    f.File = toPosix(file).replace(/^\.\//, "");
    if (rename) f.File = rename(f.File);
    const d = lineOf ? columnShift(lineOf(raw), f) : null;
    if (d !== null) {
      f.StartColumn -= d;
      if (f.EndLine === f.StartLine) f.EndColumn -= d;
      else if (f.EndLine > 1 && f.EndColumn > 1) f.EndColumn -= 1;
    } else {
      if (f.StartLine > 1 && f.StartColumn > 1) f.StartColumn -= 1;
      if (f.EndLine > 1 && f.EndColumn > 1) f.EndColumn -= 1;
    }
    if (stripCommit) {
      for (const k of ["Commit", "Author", "Email", "Date", "Message", "Link"]) delete f[k];
    }
    f.Fingerprint = fingerprintOf(f);
    return f;
  });

// Parses `.gitleaksignore`: `[commit:]file:rule:line`, file paths may contain colons.
const parseIgnoreFile = (text) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"))
    .map((line) => {
      const parts = line.split(":");
      if (parts.length < 3) return null;
      const lineNo = parts.pop();
      const rule = parts.pop();
      const commit = parts.length > 1 && COMMIT_RE.test(parts[0]) ? parts.shift() : null;
      return { commit, file: toPosix(parts.join(":")), rule, line: Number(lineNo) };
    })
    .filter(Boolean);

const loadIgnoreEntries = (repoRoot, ignorePath) => {
  const candidates = ignorePath ? [path.resolve(ignorePath)] : [path.join(repoRoot, ".gitleaksignore")];
  const entries = [];
  for (let p of candidates) {
    if (fs.existsSync(p) && fs.statSync(p).isDirectory()) p = path.join(p, ".gitleaksignore");
    if (fs.existsSync(p)) entries.push(...parseIgnoreFile(fs.readFileSync(p, "utf8")));
  }
  return entries;
};

const isIgnored = (f, entries) =>
  entries.some((e) => e.file === f.File && e.rule === f.RuleID && e.line === f.StartLine && (!e.commit || e.commit === f.Commit));

// Baseline entries match on file + rule + SHA-256 of the secret ("Digest"), so they survive line moves
// and new commits. The field is not called e.g. "SecretHash": gitleaks' generic-api-key rule flags that.
const secretHash = (f) => (f.Secret && f.Secret !== "REDACTED" ? sha256(f.Secret) : null);

const loadBaseline = (baselinePath) => {
  if (!fs.existsSync(baselinePath)) throw new UserError(`Baseline file not found: ${baselinePath}`, "Create one with --create-baseline.");
  let data;
  try {
    data = JSON.parse(fs.readFileSync(baselinePath, "utf8"));
  } catch (err) {
    throw new UserError(`Baseline file is not valid JSON: ${baselinePath} (${err.message})`);
  }
  const list = Array.isArray(data) ? data : data.findings || [];
  return list.map((b) => ({
    file: toPosix(String(b.File || "")),
    rule: b.RuleID,
    hash: b.Digest || secretHash(b),
    line: b.StartLine,
    // A redacted native report has no digest: such an entry matches only its own commit (from Commit or its fingerprint).
    commit: b.Commit || (COMMIT_RE.test(String(b.Fingerprint || "").split(":")[0]) ? String(b.Fingerprint).split(":")[0] : null),
  }));
};

// A digest entry matches only that secret; an entry without one matches its line, and only in its commit when it names one.
const inBaseline = (f, baseline) => {
  const hash = secretHash(f);
  return baseline.some((b) => b.file === f.File && b.rule === f.RuleID && (b.hash ? b.hash === hash : b.line === f.StartLine && (!b.commit || b.commit === f.Commit)));
};

const toBaselineEntry = (f) => ({
  RuleID: f.RuleID,
  Description: f.Description,
  File: f.File,
  StartLine: f.StartLine,
  Digest: secretHash(f),
  Fingerprint: f.Fingerprint,
});

const writeBaseline = (findings, baselinePath, meta) => {
  const blind = findings.find((f) => !secretHash(f));
  if (blind) throw new UserError(`Cannot write a baseline: the secret of ${blind.File}:${blind.StartLine} (${blind.RuleID}) is redacted, so it has no digest.`, "Remove --redact from the gitleaks flags (additionalArgs) and create the baseline again.");
  const doc = {
    tool: "gitleaks-secret-scanner",
    note: "Known findings to ignore. Secrets are stored only as SHA-256 hashes.",
    createdAt: new Date().toISOString(),
    ...meta,
    findings: findings.map(toBaselineEntry),
  };
  safeWriteFile(baselinePath, JSON.stringify(doc, null, 2) + "\n");
};

// Raw secrets of findings a scan suppressed (.gitleaksignore, baseline), keyed by its findings array: reports still redact them.
const suppressedSecrets = new WeakMap();

const dedupe = (findings) => {
  const seen = new Set();
  return findings.filter((f) => {
    const key = `${f.Fingerprint}\u0000${f.Secret || ""}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
};

module.exports = {
  normalize,
  parseIgnoreFile,
  loadIgnoreEntries,
  isIgnored,
  loadBaseline,
  inBaseline,
  writeBaseline,
  dedupe,
  fingerprintOf,
  secretHash,
  suppressedSecrets,
};
