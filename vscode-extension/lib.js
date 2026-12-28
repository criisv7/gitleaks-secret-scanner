"use strict";

// Pure helpers for the extension (no vscode import), unit-tested in test/lib.test.js.

const fs = require("fs");
const path = require("path");

const IS_WIN = process.platform === "win32";

/**
 * Works out how to run the scanner: an explicit command, the workspace's own install, or PATH.
 * Returns { command, args, electronNode } or null when nothing is found.
 */
const resolveCli = ({ setting, workspaceRoot, exists = fs.existsSync, onPath }) => {
  if (setting && setting.trim()) return { command: setting.trim(), args: [], shell: true };
  if (workspaceRoot) {
    const local = path.join(workspaceRoot, "node_modules", "gitleaks-secret-scanner", "bin", "cli.js");
    if (exists(local)) return { command: process.execPath, args: [local], electronNode: true };
  }
  const bin = IS_WIN ? "gitleaks-secret-scanner.cmd" : "gitleaks-secret-scanner";
  if (onPath && onPath(bin)) return { command: bin, args: [], shell: IS_WIN };
  return null;
};

/** CLI arguments for scanning given files (absolute paths) or the uncommitted changes. */
const scanArgs = ({ files, extra = [] }) =>
  files ? ["--diff-mode", "files", "--json", "--no-annotations", ...extra, "--", ...files] : ["--diff-mode", "all", "--json", "--no-annotations", "--no-cache", ...extra];

/** Parses the CLI's --json output. Throws with the CLI's message on errors (exit 2). */
const parseResult = (stdout, stderr, code) => {
  if (code === 2 || code === null) {
    const msg = String(stderr || "").split("\n").map((l) => l.trim()).filter(Boolean).find((l) => /^✖|error/i.test(l)) || String(stderr || "").trim().split("\n")[0];
    throw new Error(msg ? msg.replace(/^✖\s*/, "") : `gitleaks-secret-scanner exited with code ${code}.`);
  }
  const doc = JSON.parse(stdout);
  return { root: doc.root, findings: Array.isArray(doc.findings) ? doc.findings : [] };
};

/** 0-based range of a finding; gitleaks columns are 1-based and EndColumn is inclusive. */
const findingRange = (f) => {
  const startLine = Math.max(0, (f.StartLine || 1) - 1);
  const endLine = Math.max(startLine, (f.EndLine || f.StartLine || 1) - 1);
  const startCol = Math.max(0, (f.StartColumn || 1) - 1);
  let endCol = Math.max(0, f.EndColumn || 0);
  if (endLine === startLine && endCol <= startCol) endCol = startCol + 1;
  return { startLine, startCol, endLine, endCol };
};

const safeReal = (p, realpath) => {
  try {
    return realpath(p);
  } catch {
    return p;
  }
};

/**
 * Maps a path reported by the CLI (git reports real paths, e.g. /private/var/...) back to the path
 * VS Code uses (e.g. /var/...): a requested file with the same real path, else the same place under a folder.
 */
const toEditorPath = (abs, { requested = [], folders = [], realpath = fs.realpathSync.native } = {}) => {
  const realAbs = safeReal(abs, realpath);
  const hit = requested.find((r) => r === abs || safeReal(r, realpath) === realAbs);
  if (hit) return hit;
  for (const folder of folders) {
    const rel = path.relative(safeReal(folder, realpath), realAbs);
    if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) return path.join(folder, rel);
  }
  return abs;
};

/** Groups findings by absolute file path, as the editor knows it. */
const byFile = (root, findings, mapping) => {
  const map = new Map();
  for (const f of findings) {
    const abs = toEditorPath(path.resolve(root, f.File), mapping);
    if (!map.has(abs)) map.set(abs, []);
    map.get(abs).push(f);
  }
  return map;
};

const message = (f) => `Possible secret (${f.RuleID}): ${String(f.Description || "matches a gitleaks rule").replace(/\.\s*$/, "")}. Remove it and rotate it, or allowlist a false positive.`;

/** Appends a fingerprint to .gitleaksignore text, keeping one per line and no duplicates. */
const addIgnoreLine = (text, fingerprint) => {
  const lines = String(text || "").split(/\r?\n/);
  if (lines.some((l) => l.trim() === fingerprint)) return null;
  const body = String(text || "");
  return `${body}${body && !body.endsWith("\n") ? "\n" : ""}${fingerprint}\n`;
};

// Line-comment tokens by language id, for the inline `gitleaks:allow` quick fix.
const COMMENT = {
  "#": ["python", "shellscript", "yaml", "toml", "ruby", "perl", "r", "dockerfile", "makefile", "properties", "dotenv", "ini", "powershell", "elixir", "coffeescript", "terraform", "hcl", "plaintext"],
  "//": ["javascript", "typescript", "javascriptreact", "typescriptreact", "java", "c", "cpp", "csharp", "go", "rust", "swift", "kotlin", "scala", "php", "dart", "groovy", "jsonc", "objective-c", "fsharp"],
  "--": ["sql", "lua", "haskell"],
};
const commentFor = (languageId) => Object.keys(COMMENT).find((tok) => COMMENT[tok].includes(languageId)) || null;

/** The text to append to a line for `gitleaks:allow`, or null when the language has no line comments. */
const allowSuffix = (languageId, lineText) => {
  const tok = commentFor(languageId);
  if (!tok || /gitleaks:allow/.test(lineText)) return null;
  return `${/\s$/.test(lineText) || lineText === "" ? "" : " "}${tok} gitleaks:allow`;
};

module.exports = { resolveCli, scanArgs, parseResult, findingRange, byFile, toEditorPath, message, addIgnoreLine, allowSuffix, commentFor };
