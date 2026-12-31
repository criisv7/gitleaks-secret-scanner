"use strict";

// Regression tests, driving extension.js through a mock vscode module: GITLEAKS_SKIP in VS Code's environment
// is a failure, not "no secrets"; "Scan Uncommitted Changes" without a file editor finds the repositories below a
// parent workspace folder, and replaces only the scanned repository's diagnostics.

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
const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "gss-vsc-round5-")));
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
const setup = ({ folder, folders, file }) => {
  state.folders = folders || [folder];
  state.editor = file ? { document: { uri: Uri.file(file), isUntitled: false, isDirty: false, lineCount: 1, lineAt: () => ({ text: "" }) } } : null;
};
const run = (id) => state.commands.get(`gitleaksSecretScanner.${id}`)();
const ws = () => path.join(tmp, `ws${++n}`);


const failedMsg = () => state.log.find((m) => /Scan failed/.test(m));

test("GITLEAKS_SKIP=1 in VS Code's environment: scans report a failure and keep the existing diagnostics", async () => {
  const folder = repo(ws());
  const file = secretFile(folder);
  setup({ folder, file });
  await run("scanFile");
  assert.equal(state.diags.get(file)?.length, 1, state.log.join("\n"));
  process.env.GITLEAKS_SKIP = "1";
  try {
    state.log = [];
    await run("scanFile");
    assert.match(failedMsg() || "", /GITLEAKS_SKIP=1 .*nothing was scanned/, state.log.join("\n"));
    assert.ok(!state.log.some((m) => /no secrets/.test(m)), state.log.join("\n"));
    state.log = [];
    await run("scanChanges");
    assert.match(failedMsg() || "", /GITLEAKS_SKIP=1/, state.log.join("\n"));
    assert.ok(!state.log.some((m) => /no secrets/.test(m)), state.log.join("\n"));
    assert.equal(state.diags.get(file)?.length, 1, "existing diagnostics kept");
  } finally {
    delete process.env.GITLEAKS_SKIP;
  }
});

test("parseResult: a skipped scan (GITLEAKS_SKIP=1) throws instead of returning no findings", () => {
  assert.throws(() => L.parseResult(JSON.stringify({ skipped: true, findings: [] }), "", 0), /GITLEAKS_SKIP=1/);
});

for (const editor of ["none", "untitled"]) {
  test(`Scan Uncommitted Changes with ${editor === "none" ? "no active editor" : "an untitled editor"}: scans the repositories below a parent workspace folder`, async () => {
    const folder = ws();
    const a = secretFile(repo(path.join(folder, "app")));
    const b = secretFile(repo(path.join(folder, "libs", "core")));
    setup({ folder });
    if (editor === "untitled") state.editor = { document: { uri: { scheme: "untitled", fsPath: "Untitled-1", path: "Untitled-1" }, isUntitled: true } };
    await run("scanChanges");
    assert.equal(failedMsg(), undefined, state.log.join("\n"));
    assert.equal(state.diags.get(a)?.length, 1, state.log.join("\n"));
    assert.equal(state.diags.get(b)?.length, 1, state.log.join("\n"));
    assert.ok(state.log.some((m) => /2 possible secret/.test(m)), state.log.join("\n"));
  });
}

test("Scan Uncommitted Changes keeps the diagnostics of other workspace folders' repositories", async () => {
  const f1 = repo(ws());
  const f2 = repo(ws());
  const s1 = secretFile(f1);
  const s2 = secretFile(f2);
  setup({ folders: [f1, f2], file: s1 });
  await run("scanChanges");
  assert.equal(state.diags.get(s1)?.length, 1, state.log.join("\n"));
  setup({ folders: [f1, f2], file: s2 });
  await run("scanChanges");
  assert.equal(state.diags.get(s2)?.length, 1, state.log.join("\n"));
  assert.equal(state.diags.get(s1)?.length, 1, "the first repository's finding is kept");
});

test("Scan Uncommitted Changes still removes a fixed finding in the scanned repository", async () => {
  const folder = repo(ws());
  const file = secretFile(folder);
  setup({ folder, file });
  await run("scanChanges");
  assert.equal(state.diags.get(file)?.length, 1, state.log.join("\n"));
  fs.writeFileSync(file, "const t = 1;\n");
  await run("scanChanges");
  assert.equal(state.diags.has(file), false, state.log.join("\n"));
});

test("reposBelow: finds nested repositories, skipping dot-folders and node_modules", () => {
  const root = ws();
  for (const d of ["a", "b/c", "node_modules/x", ".cache/y"]) repo(path.join(root, d));
  assert.deepEqual(L.reposBelow(root).map((p) => path.relative(root, p)).sort(), ["a", path.join("b", "c")]);
  assert.equal(L.gitRoot(path.join(root, "b", "c", "sub")), path.join(root, "b", "c"));
});
