"use strict";

// Regression tests, driving extension.js through a mock vscode module:
// "Scan Uncommitted Changes" runs from the active file's repository, and scans never write the repository's configured reports.

const { test, before, after, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const Module = require("module");
const { execFileSync } = require("child_process");
const L = require("../lib");

const CLI = path.resolve(__dirname, "..", "..", "gitleaks-precommit", "bin", "cli.js");
const TOKEN = ["ghp", "_", "Z4x9QmT2vLk8RwP3nJc7Hy5Bd1Fs6Ga0Ue2K"].join(""); // built at runtime, never a literal secret
const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "gss-vsc-round4-")));
const gitconfig = path.join(tmp, "gitconfig");
fs.writeFileSync(gitconfig, "");

// Minimal vscode API: what extension.js touches for activation, the scan commands and diagnostics.
const state = { folders: [], editor: null, log: [], diags: new Map(), commands: new Map() };
const Uri = { file: (p) => ({ scheme: "file", fsPath: p, path: p, toString: () => `file://${p}` }) };
const disposable = () => ({ dispose() {} });
const vscode = {
  Uri,
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
  ProgressLocation: { Window: 10 },
  CodeActionKind: { QuickFix: "quickfix" },
  Range: class { constructor(a, b, c, d) { Object.assign(this, { start: { line: a, character: b }, end: { line: c, character: d } }); } },
  Position: class { constructor(line, character) { Object.assign(this, { line, character }); } },
  Diagnostic: class { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } },
  CodeAction: class { constructor(title, kind) { Object.assign(this, { title, kind }); } },
  WorkspaceEdit: class { insert() {} },
  workspace: {
    getConfiguration: () => ({ get: (k, d) => (k === "command" ? `"${process.execPath}" "${CLI}"` : d) }),
    get workspaceFolders() { return state.folders.map((p) => ({ uri: Uri.file(p) })); },
    getWorkspaceFolder: (uri) => {
      const p = state.folders.find((f) => uri.fsPath === f || uri.fsPath.startsWith(f + path.sep));
      return p ? { uri: Uri.file(p) } : undefined;
    },
    textDocuments: [],
    onDidSaveTextDocument: disposable,
    onDidOpenTextDocument: disposable,
    onDidCloseTextDocument: disposable,
  },
  languages: {
    createDiagnosticCollection: () => ({
      set: (uri, list) => state.diags.set(uri.fsPath, list),
      delete: (uri) => state.diags.delete(uri.fsPath),
      clear: () => state.diags.clear(),
      forEach: (fn) => [...state.diags.keys()].forEach((p) => fn(Uri.file(p))),
      dispose() {},
    }),
    registerCodeActionsProvider: disposable,
    match: () => 0,
  },
  window: {
    get activeTextEditor() { return state.editor; },
    createOutputChannel: () => ({ appendLine: (m) => state.log.push(m), dispose() {} }),
    showInformationMessage: (m) => state.log.push(m),
    showWarningMessage: async (m) => state.log.push(m),
    setStatusBarMessage: (m) => state.log.push(m),
    withProgress: (_opts, fn) => fn(),
  },
  commands: {
    registerCommand: (id, fn) => (state.commands.set(id, fn), disposable()),
    executeCommand: () => {},
  },
};

let saved;
before(() => {
  const load = Module._load;
  Module._load = function (request, ...rest) {
    return request === "vscode" ? vscode : load.call(this, request, ...rest);
  };
  saved = { ...process.env };
  for (const k of Object.keys(process.env)) if (/^(CI|GITHUB_|GITLAB_|BITBUCKET_|TF_BUILD|JENKINS_URL|BASE_SHA|HEAD_SHA|GITLEAKS_SKIP)/.test(k)) delete process.env[k];
  Object.assign(process.env, { GIT_CONFIG_GLOBAL: gitconfig, GIT_CONFIG_NOSYSTEM: "1" });
  require("../extension").activate({ subscriptions: [] });
});
after(() => {
  process.env = saved;
  fs.rmSync(tmp, { recursive: true, force: true });
});
beforeEach(() => {
  state.log = [];
  state.diags.clear();
});

let n = 0;
const repo = (dir) => (fs.mkdirSync(dir, { recursive: true }), execFileSync("git", ["init", "-q"], { cwd: dir, env: process.env }), dir);
const secretFile = (dir) => {
  const f = path.join(dir, "s.js");
  fs.writeFileSync(f, `const t = "${TOKEN}";\n`);
  return f;
};
const setup = ({ folder, file }) => {
  state.folders = [folder];
  state.editor = file ? { document: { uri: Uri.file(file), isUntitled: false, isDirty: false, lineCount: 1, lineAt: () => ({ text: "" }) } } : null;
};
const run = (id) => state.commands.get(`gitleaksSecretScanner.${id}`)();
const ws = () => path.join(tmp, `ws${++n}`);

test("Scan Uncommitted Changes: the workspace folder is the parent of the active file's repository", async () => {
  const folder = ws();
  const file = secretFile(repo(path.join(folder, "app")));
  setup({ folder, file });
  await run("scanChanges");
  assert.ok(!state.log.some((m) => /Scan failed/.test(m)), state.log.join("\n"));
  assert.equal(state.diags.get(file)?.length, 1, state.log.join("\n"));
});

test("Scan Uncommitted Changes: the active file is in a repository nested in the workspace's repository", async () => {
  const folder = repo(ws());
  const file = secretFile(repo(path.join(folder, "inner")));
  setup({ folder, file });
  await run("scanChanges");
  assert.equal(state.diags.get(file)?.length, 1, state.log.join("\n"));
});

test("Scan Uncommitted Changes with no active editor scans the workspace folder", async () => {
  const folder = repo(ws());
  const file = secretFile(folder);
  setup({ folder });
  await run("scanChanges");
  assert.equal(state.diags.get(file)?.length, 1, state.log.join("\n"));
});

test("scans never write the reports configured in the repository's .gitleaksrc", async () => {
  const folder = ws();
  const app = repo(path.join(folder, "app"));
  fs.writeFileSync(path.join(app, ".gitleaksrc"), JSON.stringify({ reports: ["html=secrets-report.html", "sarif=gitleaks.sarif"] }));
  const file = secretFile(app);
  setup({ folder, file });
  await run("scanFile");
  assert.equal(state.diags.get(file)?.length, 1, state.log.join("\n"));
  await run("scanChanges");
  assert.equal(state.diags.get(file)?.length, 1, state.log.join("\n"));
  for (const f of ["secrets-report.html", "gitleaks.sarif"]) assert.equal(fs.existsSync(path.join(app, f)), false, f);
});

test("scanArgs: an own report file replaces the configured reports, before the file list", () => {
  assert.deepEqual(L.scanArgs({ files: ["/a.js"], report: "/t/r.json" }), ["--diff-mode", "files", "--json", "--no-annotations", "--report", "json=/t/r.json", "--", "/a.js"]);
  assert.deepEqual(L.scanArgs({ files: null, report: "/t/r.json" }).slice(-2), ["--report", "json=/t/r.json"]);
});
