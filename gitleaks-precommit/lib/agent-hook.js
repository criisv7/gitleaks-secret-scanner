"use strict";

// Claude Code PreToolUse hook: scans what an agent is about to write, before it reaches disk.
// Exit 2 blocks the tool call and feeds stderr back to the agent; exit 0 allows it.
// It fails closed: if the scan cannot run (engine, config, bad payload), the edit is blocked too.

const fs = require("fs");
const path = require("path");

const G = require("./git");
const { scan } = require("./scanner");
const { clean, cleanLines } = require("./reporters");
const { makeTempDir, removeDir } = require("./util");

const EXIT_ALLOW = 0;
const EXIT_HOOK_ERROR = 1;
const EXIT_BLOCK = 2;

const SKIP_HINT = "Fix it (npx gitleaks-secret-scanner --doctor shows what is wrong), or set GITLEAKS_SKIP=1 in the agent's environment to skip the scan.";
// Unparsable stdin that still looks like a write event is blocked, not waved through.

// Applies Edit/MultiEdit edits to the current file text; null when an edit does not apply (the tool would fail too).
const applyEdits = (text, edits) => {
  let out = text;
  for (const e of edits) {
    if (!e || typeof e.old_string !== "string" || typeof e.new_string !== "string") return null;
    if (e.old_string === "") {
      if (out !== "") return null;
      out = e.new_string;
    } else if (!out.includes(e.old_string)) return null;
    else out = e.replace_all ? out.split(e.old_string).join(e.new_string) : out.replace(e.old_string, () => e.new_string);
  }
  return out;
};

const readText = (abs) => {
  try {
    return fs.statSync(abs).isFile() ? fs.readFileSync(abs, "utf8") : "";
  } catch {
    return "";
  }
};

/**
 * Extracts what each Write / Edit / MultiEdit / NotebookEdit would leave on disk.
 * Edits are applied to the current file so line numbers are real; `before` is the current text.
 * `fragment` marks content whose line numbers are not file lines (a notebook cell, an edit that does not apply).
 */
// Tools that write files: a payload for one of these that cannot be read is blocked, not waved through.
const WRITE_TOOLS = ["Write", "Edit", "MultiEdit", "NotebookEdit"];

const proposedContents = (event, cwd = (event && event.cwd) || process.cwd()) => {
  const tool = event && event.tool_name;
  if (!WRITE_TOOLS.includes(tool)) return [];
  const unreadable = (why) => {
    throw new Error(`could not read the ${tool} payload (${why})`);
  };
  const input = event.tool_input;
  if (!input || typeof input !== "object" || Array.isArray(input)) unreadable("tool_input is not an object");
  // Deleting a notebook cell writes nothing new.
  if (tool === "NotebookEdit" && input.edit_mode === "delete") return [];
  const file = input.file_path || input.notebook_path;
  if (typeof file !== "string" || !file) unreadable("no file_path");
  const edit = (edits) => {
    const before = readText(path.resolve(cwd, file));
    const after = applyEdits(before, edits);
    if (after !== null) return [{ path: file, content: after, before }];
    return [{ path: file, content: edits.map((e) => (e && typeof e.new_string === "string" ? e.new_string : "")).join("\n"), fragment: true }];
  };
  switch (tool) {
    case "Write":
      if (typeof input.content !== "string") unreadable("content is not a string");
      // `before` (the current file) lets an unrelated rewrite of a file that already holds a secret through, as Edit does.
      return [{ path: file, content: input.content, before: readText(path.resolve(cwd, file)) }];
    case "Edit":
      if (typeof input.new_string !== "string") unreadable("new_string is not a string");
      return edit([input]);
    case "MultiEdit":
      if (!Array.isArray(input.edits)) unreadable("edits is not an array");
      // The readable edits are still scanned (a secret there is reported as such); the edit is blocked either way.
      return edit(input.edits).map((c) => (input.edits.every((e) => e && typeof e.new_string === "string") ? c : { ...c, unreadable: `could not read the ${tool} payload (an edit has no new_string)` }));
    default:
      if (typeof input.new_source !== "string") unreadable("new_source is not a string");
      return [{ path: file, content: input.new_source, fragment: true }];
  }
};

// Resolves symlinks of the nearest existing ancestor (a new file's folder may not exist yet).
const realish = (p) => {
  try {
    return fs.realpathSync.native(p);
  } catch {
    const parent = path.dirname(p);
    return parent === p ? p : path.join(realish(parent), path.basename(p));
  }
};

const isInside = (root, abs) => {
  const rel = path.relative(realish(root), realish(abs));
  return rel !== "" && rel.split(path.sep)[0] !== ".." && !path.isAbsolute(rel);
};

const rootFor = (cwd) => {
  try {
    return G.repoRoot(cwd);
  } catch {
    return path.resolve(cwd);
  }
};

// Findings in `after` that `before` does not already have (the edit adds them).
const added = (after, before) => {
  const key = (f) => `${f.RuleID}\0${f.Secret || f.Match || ""}`;
  const seen = new Map();
  before.forEach((f) => seen.set(key(f), (seen.get(key(f)) || 0) + 1));
  return after.filter((f) => {
    const n = seen.get(key(f)) || 0;
    if (n) seen.set(key(f), n - 1);
    return !n;
  });
};

// The folder whose repository's config applies to a file: its own repository's root, else the event's cwd.
const scanDirFor = (abs, cwd) => {
  let dir = path.dirname(abs);
  while (!fs.existsSync(dir) && path.dirname(dir) !== dir) dir = path.dirname(dir);
  try {
    return G.repoRoot(dir);
  } catch {
    return cwd;
  }
};

const scanOne = async (c, eventCwd, scanOptions) => {
  const abs = path.resolve(eventCwd, c.path);
  // The target file's repository decides the rules (.gitleaks.toml, .gitleaksrc), as its own commit hook would.
  const cwd = scanDirFor(abs, eventCwd);
  // .gitleaksignore entries are file:rule:line, so they only apply to real lines of files inside the repo.
  const trusted = !c.fragment && isInside(rootFor(cwd), abs);
  const noIgnore = trusted ? null : makeTempDir("noignore");
  try {
    const own = (p) => (p ? path.resolve(eventCwd, p) : p);
    const ignorePath = noIgnore ? path.join(noIgnore, ".gitleaksignore") : own(scanOptions.ignorePath);
    const run = async (content) => (await scan({ ...scanOptions, configPath: own(scanOptions.configPath), ignorePath, mode: "files", cwd, contents: [{ path: abs, content }], cache: false })).findings;
    let found = await run(c.content);
    if (found.length && c.before) found = added(found, await run(c.before));
    return found.map((f) => ({ ...f, fragment: Boolean(c.fragment), trusted }));
  } finally {
    if (noIgnore) removeDir(noIgnore);
  }
};

const blockMessage = (findings) =>
  [
    `gitleaks-secret-scanner blocked this edit: the new content contains ${findings.length} likely secret(s).`,
    ...findings.map((f) => `- ${clean(f.RuleID)} (${clean(f.Description || "secret")}) in ${clean(f.File)}, line ${f.StartLine}${f.fragment ? " of the new content" : ""}`),
    "Do not write secrets into files. Read them from an environment variable or a secret manager instead, and use a placeholder in code and examples.",
    findings.every((f) => f.trusted)
      ? 'If this is a false positive (e.g. a documented example value), the user can add "gitleaks:allow" on that line or the fingerprint to .gitleaksignore.'
      : 'If this is a false positive (e.g. a documented example value), the user can add "gitleaks:allow" on that line.',
  ].join("\n");

/**
 * Runs the hook for one stdin payload. Returns { code, stderr }.
 * @param {string} stdinText raw hook JSON
 * @param {object} scanOptions passed to scan() (version, configPath, ...)
 */
// The engine's --redact makes every Secret "REDACTED", so a swapped secret would look already present; the hook never prints secrets.
const ENGINE_REDACT_RE = /^--redact(=|$)/;

const runAgentHook = async (stdinText, scanOptions = {}) => {
  if (process.env.GITLEAKS_SKIP === "1") return { code: EXIT_ALLOW, stderr: "gitleaks-secret-scanner: GITLEAKS_SKIP=1, secret scan skipped." };
  if (!String(stdinText || "").trim()) {
    return { code: EXIT_BLOCK, stderr: `gitleaks-secret-scanner: no hook input arrived on stdin. The edit was blocked. ${SKIP_HINT}` };
  }
  let event;
  try {
    event = JSON.parse(stdinText);
  } catch (err) {
    return { code: EXIT_BLOCK, stderr: `gitleaks-secret-scanner: could not parse hook input as JSON (${err.message}). The edit was blocked. ${SKIP_HINT}` };
  }
  try {
    const cwd = (event && event.cwd) || scanOptions.cwd || process.cwd();
    const contents = proposedContents(event, cwd);
    if (contents.length === 0) return { code: EXIT_ALLOW, stderr: "" };
    const findings = [];
    const opts = { ...scanOptions, passThrough: (scanOptions.passThrough || []).filter((a) => !ENGINE_REDACT_RE.test(a)) };
    for (const c of contents) findings.push(...(await scanOne(c, cwd, opts)));
    if (findings.length) return { code: EXIT_BLOCK, stderr: blockMessage(findings), findings };
    const bad = contents.find((c) => c.unreadable);
    if (bad) return { code: EXIT_BLOCK, stderr: `gitleaks-secret-scanner could not scan this edit, so it was blocked: ${bad.unreadable}\n${SKIP_HINT}` };
    return { code: EXIT_ALLOW, stderr: "" };
  } catch (err) {
    return { code: EXIT_BLOCK, stderr: `gitleaks-secret-scanner could not scan this edit, so it was blocked: ${cleanLines(err.message)}\n${SKIP_HINT}` };
  }
};

module.exports = { runAgentHook, proposedContents, applyEdits, EXIT_ALLOW, EXIT_BLOCK, EXIT_HOOK_ERROR };
