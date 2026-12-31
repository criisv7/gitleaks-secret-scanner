"use strict";

const path = require("path");
const { pathToFileURL } = require("url");

const pkg = require("../../package.json");
const { DEFAULT_REPORT_PATHS } = require("../constants");
const fs = require("fs");
const G = require("../git");
const { sha256, safeWriteFile } = require("../util");
const { renderHtml } = require("./html");
const { suppressedSecrets } = require("../findings");

// An out-of-range percentage (API callers are not validated) redacts everything.
const redactSecret = (secret, percent) => {
  if (!secret) return secret;
  const p = typeof percent === "number" && percent >= 0 && percent <= 100 ? percent : 100;
  const keep = Math.floor(secret.length * (1 - p / 100));
  return keep > 0 ? `${secret.slice(0, keep)}...` : "REDACTED";
};

// SHA-256 of each prepared finding's raw secret, so report ids stay distinct after redaction.
const rawDigests = new WeakMap();
const secretDigest = (f) => rawDigests.get(f) || (f.Secret ? sha256(f.Secret) : "");

// Free-text fields that can quote the secret: the matched text, the commit message, the source line.
const TEXT_FIELDS = ["Match", "Message", "Line"];

// Reports never carry raw secrets unless includeSecrets is set. Every finding's secret is redacted in every finding's text
// (one commit Message can quote another finding's secret), longest first in one pass.
const prepare = (findings, { includeSecrets = false, redactPercent = 100 } = {}) => {
  if (includeSecrets) return findings;
  const secrets = [...new Set([...findings.map((f) => f.Secret), ...(suppressedSecrets.get(findings) || [])].filter((s) => typeof s === "string" && s))].sort((a, b) => b.length - a.length);
  const re = secrets.length ? new RegExp(secrets.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "g") : null;
  return findings.map((f) => {
    const out = { ...f, Secret: redactSecret(f.Secret, redactPercent) };
    if (re) for (const k of TEXT_FIELDS) if (typeof f[k] === "string" && f[k]) out[k] = f[k].replace(re, (s) => redactSecret(s, redactPercent));
    if (f.Secret) rawDigests.set(out, sha256(f.Secret));
    return out;
  });
};

// Identifies one secret: two secrets of one rule on one line share a Fingerprint (file:rule:line).
const findingId = (f) => sha256(`${f.Fingerprint}:${f.StartColumn || 0}:${secretDigest(f)}`);

// SARIF uris are URI references: encode each segment ("cfg#prod.env" is not "cfg"); absolute paths become file: URLs.
const sarifUri = (file) => (/^(\/|[A-Za-z]:\/)/.test(file) ? pathToFileURL(file).href : file.split("/").map(encodeURIComponent).join("/"));

const CSV_COLUMNS = ["RuleID", "Commit", "File", "SymlinkFile", "Secret", "Match", "StartLine", "EndLine", "StartColumn", "EndColumn", "Author", "Message", "Date", "Email", "Fingerprint", "Tags"];

// Quotes every cell and neutralises spreadsheet formula prefixes.
const csvCell = (v) => {
  let s = Array.isArray(v) ? v.join(" ") : v === undefined || v === null ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
};

const toCsv = (findings) => [CSV_COLUMNS.join(","), ...findings.map((f) => CSV_COLUMNS.map((c) => csvCell(f[c])).join(","))].join("\n") + "\n";

const xml = (s) =>
  String(s === undefined || s === null ? "" : s)
    .replace(/[^\x09\x0A\x0D\x20-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/gu, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");

const toJunit = (findings) => {
  const cases = findings.length
    ? findings
        .map(
          (f) =>
            `    <testcase classname="${xml(f.RuleID)}" name="${xml(`${f.File}:${f.StartLine}`)}">\n` +
            `      <failure message="${xml(f.Description)}" type="${xml(f.RuleID)}">${xml(`${f.Description}\nFile: ${f.File}\nLine: ${f.StartLine}\nFingerprint: ${f.Fingerprint}`)}</failure>\n` +
            `    </testcase>`,
        )
        .join("\n")
    : `    <testcase classname="gitleaks" name="no secrets detected"/>`;
  return (
    `<?xml version="1.0" encoding="UTF-8"?>\n<testsuites>\n  <testsuite name="gitleaks" tests="${Math.max(findings.length, 1)}" failures="${findings.length}">\n` +
    `${cases}\n  </testsuite>\n</testsuites>\n`
  );
};

// Source lines (Buffers) of a finding's file: the commit's blob, the index (staged), or the file on disk.
const sourceLines = (f, meta, cache) => {
  const rev = meta.mode === "ci" ? meta.head : f.Commit || (meta.mode === "staged" ? "" : null);
  const key = `${rev === null ? "disk" : rev}:${f.File}`;
  if (!cache.has(key)) {
    let lines = null;
    try {
      lines = rev !== null && rev !== undefined ? G.blobLines(rev, f.File, meta.root) : G.splitLines(fs.readFileSync(path.resolve(meta.root, f.File)));
    } catch {}
    cache.set(key, lines);
  }
  return cache.get(key);
};

// SARIF counts columns in UTF-16 code units; gitleaks counts UTF-8 bytes. Converted from the source line when its
// bytes at StartColumn are the match; null (columns left out) when the line cannot be read or does not match.
const utf16Columns = (findings, meta) => {
  if (!meta || !meta.root) return findings.map(() => null);
  const cache = new Map();
  return findings.map((f) => {
    try {
      const lines = sourceLines(f, meta, cache);
      const start = lines && lines[f.StartLine - 1];
      const end = lines && lines[(f.EndLine || f.StartLine) - 1];
      const match = Buffer.from(String(f.Match || f.Secret || "").split("\n")[0]);
      if (!start || !end || !match.length || !(f.StartColumn >= 1) || !(f.EndColumn >= 1) || f.EndColumn > end.length) return null;
      if (start.indexOf(match, f.StartColumn - 1) !== f.StartColumn - 1) return null;
      const u16 = (buf, bytes) => buf.subarray(0, bytes).toString("utf8").length;
      return { startColumn: u16(start, f.StartColumn - 1) + 1, endColumn: u16(end, f.EndColumn) + 1 };
    } catch {
      return null;
    }
  });
};

const toSarif = (findings, meta) => {
  // meta.columns: from writeReports (raw findings); otherwise computed here, from what the findings still hold.
  const cols = (meta && meta.columns) || utf16Columns(findings, meta);
  const rules = [...new Map(findings.map((f) => [f.RuleID, { id: f.RuleID, name: f.RuleID, shortDescription: { text: f.Description || f.RuleID } }])).values()];
  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "gitleaks",
              semanticVersion: meta.engineVersion || undefined,
              informationUri: "https://github.com/gitleaks/gitleaks",
              rules,
            },
          },
          columnKind: "utf16CodeUnits",
          results: findings.map((f, i) => ({
            ruleId: f.RuleID,
            level: "error",
            message: { text: `${f.RuleID} has detected a secret in ${f.File}.` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: sarifUri(String(f.File || "")) },
                  region: {
                    startLine: f.StartLine || 1,
                    endLine: f.EndLine || f.StartLine || 1,
                    ...(cols[i] || {}),
                    snippet: { text: f.Secret || "" },
                  },
                },
              },
            ],
            partialFingerprints: {
              ...(f.Commit ? { commitSha: f.Commit } : {}),
              fingerprint: f.Fingerprint,
              "secret/v1": findingId(f),
            },
          })),
        },
      ],
    },
    null,
    2,
  );
};

const gitlabTime = (d) => d.toISOString().slice(0, 19);

const uuidFrom = (s) => {
  const h = sha256(s);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
};

// GitLab secret detection report (schema 15.x), shown in the merge request security widget.
const toGitlab = (findings, meta) =>
  JSON.stringify(
    {
      version: "15.0.7",
      vulnerabilities: findings.map((f) => ({
        id: uuidFrom(findingId(f)),
        name: f.Description || f.RuleID,
        description: `${f.Description || f.RuleID} detected by gitleaks rule ${f.RuleID}.`,
        severity: "Critical",
        location: { file: f.File, start_line: f.StartLine, end_line: f.EndLine || f.StartLine, commit: { sha: f.Commit || meta.head || "0000000" } },
        identifiers: [{ type: "gitleaks_rule_id", name: `Gitleaks rule ID ${f.RuleID}`, value: f.RuleID }],
      })),
      scan: {
        analyzer: { id: "gitleaks-secret-scanner", name: "gitleaks-secret-scanner", version: pkg.version, vendor: { name: "gitleaks-secret-scanner" } },
        scanner: { id: "gitleaks", name: "Gitleaks", version: meta.engineVersion || "unknown", vendor: { name: "Gitleaks" }, url: "https://github.com/gitleaks/gitleaks" },
        type: "secret_detection",
        start_time: gitlabTime(meta.startedAt),
        end_time: gitlabTime(meta.finishedAt),
        status: "success",
      },
    },
    null,
    2,
  );

const RENDERERS = {
  json: (f) => JSON.stringify(f, null, 2) + "\n",
  csv: toCsv,
  junit: toJunit,
  sarif: toSarif,
  gitlab: toGitlab,
  html: renderHtml,
};

/**
 * Writes each requested report. reports: [{ format, path?, within? }]; relative paths resolve against `cwd`.
 * A symlink at the report path is replaced, never followed; `within` (set for paths from repository files) must contain the report.
 * @returns {string[]} written paths
 */
const writeReports = (reports, findings, meta, secretOpts, { cwd } = {}) => {
  const safe = prepare(findings, secretOpts);
  // Columns are converted from the raw findings: the match is needed to check the source line, and is redacted in `safe`.
  if (reports.some((r) => r.format === "sarif")) meta = { ...meta, columns: utf16Columns(findings, meta) };
  return reports.map(({ format, path: p, within }) => {
    const rel = p || DEFAULT_REPORT_PATHS[format];
    const out = cwd ? path.resolve(cwd, rel) : rel;
    safeWriteFile(out, RENDERERS[format](safe, meta), { within });
    return out;
  });
};

// Escapes C0/C1 control and bidi characters, so file names, authors and rule text cannot drive a terminal or forge lines.
const UNSAFE_RE = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g;
const escapeControls = (s) => String(s === undefined || s === null ? "" : s).replace(UNSAFE_RE, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
// A leading "::" would make the GitHub runner read the printed line as a workflow command (::stop-commands::, ::error::).
const noWorkflowCommand = (s) => s.replace(/^(\s*):(?=:)/, "$1\\u003a");
const clean = (s) => noWorkflowCommand(escapeControls(s));
const cleanLines = (s) => String(s === undefined || s === null ? "" : s).split(/\r?\n/).map(clean).join("\n");
const escapeLines = (s) => String(s === undefined || s === null ? "" : s).split(/\r?\n/).map(escapeControls).join("\n");

// GitHub Actions workflow commands; values must escape %, CR, LF (and , : in properties). Newlines survive as %0A.
const ghEscapeData = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const ghEscapeProp = (s) => ghEscapeData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

const githubAnnotations = (findings) =>
  findings.map((f) => `::error file=${ghEscapeProp(escapeLines(f.File))},line=${f.StartLine},title=${ghEscapeProp(escapeLines(`Secret detected: ${f.RuleID}`))}::${ghEscapeData(escapeLines(`${f.Description} (fingerprint ${f.Fingerprint})`))}`);

module.exports = { writeReports, prepare, redactSecret, toCsv, toJunit, toSarif, toGitlab, githubAnnotations, clean, cleanLines, RENDERERS };
