"use strict";

// Pure helpers for the extension (no vscode import), unit-tested in test/lib.test.js.

const fs = require("fs");
const path = require("path");

/** Splits a command setting into argv like a shell would (quotes, no expansion; backslashes are literal for Windows paths). */
const splitCommand = (text) => {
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
  if (has || cur) out.push(cur);
  return out;
};

/**
 * Works out how to run the scanner: an explicit command, the workspace's own install, or PATH.
 * Never uses a shell. `winCmd` marks a Windows .cmd shim, run through cmd.exe with escaped arguments.
 * `onPath(bin)` returns the full path of bin on PATH, or null. Returns { command, args, electronNode?, winCmd? } or null.
 */
const resolveCli = ({ setting, workspaceRoot, exists = fs.existsSync, onPath = () => null, platform = process.platform }) => {
  const win = platform === "win32";
  const argv = splitCommand(setting);
  if (argv.length) {
    const [command, ...args] = argv;
    const native = !win || /\.(exe|com)$/i.test(command) || Boolean(onPath(`${command}.exe`));
    return native ? { command, args } : { command, args, winCmd: true };
  }
  if (workspaceRoot) {
    const local = path.join(workspaceRoot, "node_modules", "gitleaks-secret-scanner", "bin", "cli.js");
    if (exists(local)) return { command: process.execPath, args: [local], electronNode: true };
  }
  const found = onPath(win ? "gitleaks-secret-scanner.cmd" : "gitleaks-secret-scanner");
  if (!found) return null;
  if (!win) return { command: found, args: [] };
  // npm's global .cmd shim sits next to node_modules: run the package's cli.js directly, no cmd.exe.
  const cli = path.join(path.dirname(found), "node_modules", "gitleaks-secret-scanner", "bin", "cli.js");
  return exists(cli) ? { command: process.execPath, args: [cli], electronNode: true } : { command: found, args: [], winCmd: true };
};

// cmd.exe metacharacters, escaped with ^ (twice for .cmd shims, which re-parse %*), as cross-spawn does.
const CMD_META = /([()\][%!^"`<>&|;, *?])/g;
const cmdArg = (arg) => {
  let a = String(arg).replace(/(\\*)"/g, '$1$1\\"').replace(/(\\*)$/, "$1$1");
  a = `"${a}"`.replace(CMD_META, "^$1");
  return a.replace(CMD_META, "^$1");
};

/** spawn() arguments for a resolved CLI: never a shell, so file names are passed verbatim. */
const spawnSpec = (cli, args, { comspec = process.env.comspec || "cmd.exe" } = {}) => {
  const all = [...cli.args, ...args];
  if (!cli.winCmd) return { command: cli.command, args: all, options: { shell: false } };
  const line = [String(cli.command).replace(CMD_META, "^$1"), ...all.map(cmdArg)].join(" ");
  return { command: comspec, args: ["/d", "/s", "/c", `"${line}"`], options: { shell: false, windowsVerbatimArguments: true } };
};

/**
 * CLI arguments for scanning given files (absolute paths) or the uncommitted changes.
 * `report`: a throwaway file for the one report written, so the repository's configured reports are not overwritten.
 */
const scanArgs = ({ files, extra = [], report }) => {
  const own = report ? ["--report", `json=${report}`] : [];
  return files ? ["--diff-mode", "files", "--json", "--no-annotations", ...own, ...extra, "--", ...files] : ["--diff-mode", "all", "--json", "--no-annotations", "--no-cache", ...own, ...extra];
};

/** Parses the CLI's --json output. Throws with the CLI's message on errors (exit 2). */
const parseResult = (stdout, stderr, code) => {
  if (code === 2 || code === null) {
    const msg = String(stderr || "").split("\n").map((l) => l.trim()).filter(Boolean).find((l) => /^✖|error/i.test(l)) || String(stderr || "").trim().split("\n")[0];
    throw new Error(msg ? msg.replace(/^✖\s*/, "") : `gitleaks-secret-scanner exited with code ${code}.`);
  }
  const doc = JSON.parse(stdout);
  // GITLEAKS_SKIP=1 in VS Code's environment: nothing was scanned, so it must not read as "no secrets".
  if (doc.skipped) throw new Error("GITLEAKS_SKIP=1 is set in VS Code's environment: nothing was scanned.");
  return { root: doc.root, findings: Array.isArray(doc.findings) ? doc.findings : [] };
};

const BOM_BYTES = 3;

/** True when the file starts with a UTF-8 byte order mark. */
const hasBom = (file) => {
  let fd;
  try {
    fd = fs.openSync(file, "r");
    const b = Buffer.alloc(BOM_BYTES);
    return fs.readSync(fd, b, 0, BOM_BYTES, 0) === BOM_BYTES && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
};

/**
 * Folder to run a file scan from: the file's git repository (so its config, .gitleaksignore and fingerprints
 * apply, as in its hooks), else the workspace folder, else the file's own folder.
 */
const scanCwd = (file, folder, exists = fs.existsSync) => {
  for (let dir = path.dirname(file); ; dir = path.dirname(dir)) {
    if (exists(path.join(dir, ".git"))) return dir;
    if (path.dirname(dir) === dir) break;
  }
  return folder || path.dirname(file);
};

/** The git repository containing dir (dir itself or a parent), or null. */
const gitRoot = (dir, exists = fs.existsSync) => {
  for (let d = dir; ; d = path.dirname(d)) {
    if (exists(path.join(d, ".git"))) return d;
    if (path.dirname(d) === d) return null;
  }
};

const SKIP_DIRS = new Set(["node_modules", "vendor", "dist", "build", "out"]);

/** Git repositories at or below dir, up to `depth` folder levels down (dot-folders and dependency folders skipped). */
const reposBelow = (dir, depth = 3) => {
  if (fs.existsSync(path.join(dir, ".git"))) return [dir];
  if (depth <= 0) return [];
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
  return entries.filter((e) => e.isDirectory() && !e.name.startsWith(".") && !SKIP_DIRS.has(e.name)).flatMap((e) => reposBelow(path.join(dir, e.name), depth - 1));
};

/** True when file is root itself or inside it. */
const isUnder = (file, root) => {
  const rel = path.relative(root, file);
  return rel === "" || (!!rel && !rel.startsWith("..") && !path.isAbsolute(rel));
};

/** UTF-16 offset (VS Code column) of a UTF-8 byte offset (gitleaks column) in a line; the byte offset itself without the text. */
const utf16Col = (text, byteCol) => {
  if (typeof text !== "string") return byteCol;
  let bytes = 0;
  let col = 0;
  for (const ch of text) {
    if (bytes >= byteCol) return col;
    bytes += Buffer.byteLength(ch, "utf8");
    col += ch.length;
  }
  return col + Math.max(0, byteCol - bytes);
};

/**
 * 0-based range of a finding; gitleaks columns are 1-based UTF-8 byte offsets and EndColumn is inclusive.
 * `lineAt(i)` returns the text of 0-based line i (if known, without a BOM), to convert bytes to UTF-16 columns.
 * `bom`: the file starts with a UTF-8 BOM, which gitleaks counts (3 bytes) on the first line but editors hide.
 */
const findingRange = (f, lineAt = () => undefined, { bom = false } = {}) => {
  const startLine = Math.max(0, (f.StartLine || 1) - 1);
  const endLine = Math.max(startLine, (f.EndLine || f.StartLine || 1) - 1);
  const skip = (line) => (bom && line === 0 ? BOM_BYTES : 0);
  const startCol = utf16Col(lineAt(startLine), Math.max(0, (f.StartColumn || 1) - 1 - skip(startLine)));
  let endCol = utf16Col(lineAt(endLine), Math.max(0, (f.EndColumn || 0) - skip(endLine)));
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
 * VS Code uses (e.g. /var/...). A single requested file owns every finding. Otherwise: a requested file
 * with the same real path, then the only requested file ending in the reported path (files outside the
 * repo are reported by name), then the same place under a folder.
 */
const toEditorPath = (abs, { requested = [], folders = [], realpath = fs.realpathSync.native, reported } = {}) => {
  if (requested.length === 1) return requested[0];
  const realAbs = safeReal(abs, realpath);
  const hit = requested.find((r) => r === abs || safeReal(r, realpath) === realAbs);
  if (hit) return hit;
  if (reported) {
    const tail = path.sep + path.normalize(reported);
    const ends = requested.filter((r) => (path.sep + path.normalize(r)).endsWith(tail));
    if (ends.length === 1) return ends[0];
  }
  for (const folder of folders) {
    const rel = path.relative(safeReal(folder, realpath), realAbs);
    if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) return path.join(folder, rel);
  }
  return abs;
};

/** Groups findings by absolute file path, as the editor knows it. */
const byFile = (root, findings, mapping = {}) => {
  const map = new Map();
  for (const f of findings) {
    const abs = toEditorPath(path.resolve(root, f.File), { ...mapping, reported: f.File });
    if (!map.has(abs)) map.set(abs, []);
    map.get(abs).push(f);
  }
  return map;
};

const message = (f) => `Possible secret (${f.RuleID}): ${String(f.Description || "matches a gitleaks rule").replace(/\.\s*$/, "")}. Remove it and rotate it, or allowlist a false positive.`;

// .gitleaksignore is line-based, trimmed, with # comments: a fingerprint outside that (a file name with a newline)
// would be written as other lines and could ignore a different file's finding.
const ignorable = (fingerprint) => typeof fingerprint === "string" && fingerprint !== "" && !/[\r\n]/.test(fingerprint) && fingerprint.trim() === fingerprint && !fingerprint.startsWith("#");

/** Appends a fingerprint to .gitleaksignore text, keeping one per line and no duplicates; throws if it cannot round-trip. */
const addIgnoreLine = (text, fingerprint) => {
  if (!ignorable(fingerprint)) throw new Error(`This finding cannot be added to .gitleaksignore: its file name has a line break, leading or trailing spaces, or starts with "#". Rename the file, or allowlist it in .gitleaks.toml.`);
  const lines = String(text || "").split(/\r?\n/);
  if (lines.some((l) => l.trim() === fingerprint)) return null;
  const body = String(text || "");
  return `${body}${body && !body.endsWith("\n") ? "\n" : ""}${fingerprint}\n`;
};

// Line-comment tokens by language id, for the inline `gitleaks:allow` quick fix. Only languages where the token
// starts a comment mid-line: not Dockerfile, Makefile, .properties, INI or plain text, where it changes the value.
const COMMENT = {
  "#": ["python", "shellscript", "yaml", "toml", "ruby", "perl", "r", "dotenv", "powershell", "elixir", "coffeescript", "terraform", "hcl"],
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

module.exports = { splitCommand, resolveCli, spawnSpec, utf16Col, hasBom, scanCwd, gitRoot, reposBelow, isUnder, scanArgs, parseResult, findingRange, byFile, toEditorPath, message, ignorable, addIgnoreLine, allowSuffix, commentFor };
