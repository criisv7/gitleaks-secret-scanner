"use strict";

// Claude Code PreToolUse hook: scans what an agent is about to write, before it reaches disk.
// Exit 2 blocks the tool call and feeds stderr back to the agent; exit 0 allows it;
// exit 1 is a non-blocking hook error (shown to the user, the tool call proceeds).

const { scan } = require("./scanner");

const EXIT_ALLOW = 0;
const EXIT_HOOK_ERROR = 1;
const EXIT_BLOCK = 2;

// Extracts { path, content } pairs from Write / Edit / MultiEdit / NotebookEdit tool inputs.
const proposedContents = (event) => {
  const input = (event && event.tool_input) || {};
  const file = input.file_path || input.notebook_path;
  if (!file) return [];
  switch (event.tool_name) {
    case "Write":
      return typeof input.content === "string" ? [{ path: file, content: input.content }] : [];
    case "Edit":
      return typeof input.new_string === "string" ? [{ path: file, content: input.new_string }] : [];
    case "MultiEdit":
      return Array.isArray(input.edits) ? [{ path: file, content: input.edits.map((e) => e.new_string || "").join("\n") }] : [];
    case "NotebookEdit":
      return typeof input.new_source === "string" ? [{ path: file, content: input.new_source }] : [];
    default:
      return [];
  }
};

const blockMessage = (findings) =>
  [
    `gitleaks-secret-scanner blocked this edit: the new content contains ${findings.length} likely secret(s).`,
    ...findings.map((f) => `- ${f.RuleID} (${f.Description || "secret"}) in ${f.File}, line ${f.StartLine} of the new content`),
    "Do not write secrets into files. Read them from an environment variable or a secret manager instead, and use a placeholder in code and examples.",
    'If this is a false positive (e.g. a documented example value), the user can add "gitleaks:allow" on that line or the fingerprint to .gitleaksignore.',
  ].join("\n");

/**
 * Runs the hook for one stdin payload. Returns { code, stderr }.
 * @param {string} stdinText raw hook JSON
 * @param {object} scanOptions passed to scan() (version, configPath, ...)
 */
const runAgentHook = async (stdinText, scanOptions = {}) => {
  let event;
  try {
    event = JSON.parse(stdinText || "{}");
  } catch (err) {
    return { code: EXIT_HOOK_ERROR, stderr: `gitleaks-secret-scanner: could not parse hook input as JSON (${err.message}).` };
  }
  const contents = proposedContents(event);
  if (contents.length === 0) return { code: EXIT_ALLOW, stderr: "" };
  try {
    const result = await scan({ ...scanOptions, mode: "files", cwd: event.cwd || scanOptions.cwd, contents, cache: false });
    return result.findings.length ? { code: EXIT_BLOCK, stderr: blockMessage(result.findings), findings: result.findings } : { code: EXIT_ALLOW, stderr: "" };
  } catch (err) {
    return { code: EXIT_HOOK_ERROR, stderr: `gitleaks-secret-scanner hook error: ${err.message}` };
  }
};

module.exports = { runAgentHook, proposedContents, EXIT_ALLOW, EXIT_BLOCK, EXIT_HOOK_ERROR };
