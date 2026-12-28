"use strict";

const vscode = require("vscode");
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const L = require("./lib");

const SOURCE = "gitleaks";
const TIMEOUT_MS = 120000;

let diagnostics;
let output;
let notFoundShown = false;
// key "<file>|<line>|<rule>" -> { fingerprint, root }, for the quick fixes.
const findingIndex = new Map();
const running = new Map();

const cfg = () => vscode.workspace.getConfiguration("gitleaksSecretScanner");

const onPath = (bin) => (process.env.PATH || "").split(path.delimiter).some((dir) => dir && fs.existsSync(path.join(dir, bin)));

const folderFor = (uri) => {
  const f = uri && vscode.workspace.getWorkspaceFolder(uri);
  return f ? f.uri.fsPath : vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0] ? vscode.workspace.workspaceFolders[0].uri.fsPath : null;
};

const run = (cli, args, cwd) =>
  new Promise((resolve, reject) => {
    const env = { ...process.env, NO_COLOR: "1" };
    if (cli.electronNode) env.ELECTRON_RUN_AS_NODE = "1";
    const child = spawn(cli.command, [...cli.args, ...args], { cwd, env, shell: Boolean(cli.shell), windowsHide: true });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => child.kill(), TIMEOUT_MS);
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (stderr.trim()) output.appendLine(stderr.trim());
      try {
        resolve(L.parseResult(stdout, stderr, code));
      } catch (e) {
        reject(e);
      }
    });
  });

const notFound = async () => {
  if (notFoundShown) return;
  notFoundShown = true;
  const pick = await vscode.window.showWarningMessage(
    "Gitleaks Secret Scanner: gitleaks-secret-scanner is not installed in this workspace or on PATH.",
    "Install in workspace",
    "Settings",
  );
  if (pick === "Install in workspace") {
    const term = vscode.window.createTerminal("gitleaks-secret-scanner");
    term.show();
    term.sendText("npm install --save-dev gitleaks-secret-scanner@beta");
  } else if (pick === "Settings") {
    vscode.commands.executeCommand("workbench.action.openSettings", "gitleaksSecretScanner.command");
  }
};

const severity = () => vscode.DiagnosticSeverity[cfg().get("severity", "Error")] ?? vscode.DiagnosticSeverity.Error;

const toDiagnostics = (root, file, findings) =>
  findings.map((f) => {
    const r = L.findingRange(f);
    const d = new vscode.Diagnostic(new vscode.Range(r.startLine, r.startCol, r.endLine, r.endCol), L.message(f), severity());
    d.source = SOURCE;
    d.code = f.RuleID;
    findingIndex.set(`${file}|${r.startLine}|${f.RuleID}`, { fingerprint: f.Fingerprint, root });
    return d;
  });

const scan = async (uris, { changes = false } = {}) => {
  const anchor = uris && uris[0];
  const cwd = folderFor(anchor) || (anchor && path.dirname(anchor.fsPath));
  if (!cwd) return;
  const cli = L.resolveCli({ setting: cfg().get("command", ""), workspaceRoot: folderFor(anchor), onPath });
  if (!cli) return notFound();
  const args = L.scanArgs({ files: changes ? null : uris.map((u) => u.fsPath), extra: cfg().get("args", []) });
  try {
    const { root, findings } = await run(cli, args, cwd);
    const folders = (vscode.workspace.workspaceFolders || []).map((f) => f.uri.fsPath);
    const grouped = L.byFile(root, findings, { requested: changes ? [] : uris.map((u) => u.fsPath), folders });
    if (changes) diagnostics.clear();
    else for (const u of uris) diagnostics.delete(u);
    for (const [file, list] of grouped) diagnostics.set(vscode.Uri.file(file), toDiagnostics(root, file, list));
    return findings.length;
  } catch (e) {
    if (e.code === "ENOENT") return notFound();
    output.appendLine(`Scan failed: ${e.message}`);
    vscode.window.setStatusBarMessage(`$(warning) Gitleaks: ${e.message}`, 8000);
  }
};

// One scan per file at a time; a save during a scan queues a single rescan.
const scanDocument = (doc) => {
  if (doc.uri.scheme !== "file" || doc.isUntitled) return;
  const excluded = cfg().get("exclude", []).some((pattern) => vscode.languages.match({ pattern }, doc) > 0);
  if (excluded) return;
  const key = doc.uri.fsPath;
  const state = running.get(key);
  if (state) {
    state.again = true;
    return;
  }
  const next = { again: false };
  running.set(key, next);
  scan([doc.uri]).finally(() => {
    running.delete(key);
    if (next.again) scanDocument(doc);
  });
};

class QuickFixes {
  provideCodeActions(document, _range, context) {
    const actions = [];
    for (const d of context.diagnostics.filter((x) => x.source === SOURCE)) {
      const hit = findingIndex.get(`${document.uri.fsPath}|${d.range.start.line}|${d.code}`);
      const lineText = document.lineAt(d.range.start.line).text;
      const suffix = L.allowSuffix(document.languageId, lineText);
      if (suffix) {
        const a = new vscode.CodeAction("Allow this line (gitleaks:allow comment)", vscode.CodeActionKind.QuickFix);
        a.edit = new vscode.WorkspaceEdit();
        a.edit.insert(document.uri, new vscode.Position(d.range.start.line, lineText.length), suffix);
        a.diagnostics = [d];
        actions.push(a);
      }
      if (hit) {
        const a = new vscode.CodeAction("Ignore this finding (add fingerprint to .gitleaksignore)", vscode.CodeActionKind.QuickFix);
        a.command = { command: "gitleaksSecretScanner.ignoreFinding", title: a.title, arguments: [hit, document.uri] };
        a.diagnostics = [d];
        actions.push(a);
      }
    }
    return actions;
  }
}

const ignoreFinding = async ({ fingerprint, root }, uri) => {
  const file = path.join(root, ".gitleaksignore");
  const current = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : "";
  const next = L.addIgnoreLine(current, fingerprint);
  if (next !== null) fs.writeFileSync(file, next);
  vscode.window.setStatusBarMessage(`Gitleaks: added ${fingerprint} to .gitleaksignore`, 5000);
  if (uri) await scan([uri]);
};

function activate(context) {
  diagnostics = vscode.languages.createDiagnosticCollection(SOURCE);
  output = vscode.window.createOutputChannel("Gitleaks Secret Scanner");
  context.subscriptions.push(
    diagnostics,
    output,
    vscode.workspace.onDidSaveTextDocument((doc) => cfg().get("scanOnSave", true) && scanDocument(doc)),
    vscode.workspace.onDidOpenTextDocument((doc) => cfg().get("scanOnOpen", false) && scanDocument(doc)),
    vscode.workspace.onDidCloseTextDocument((doc) => diagnostics.delete(doc.uri)),
    vscode.languages.registerCodeActionsProvider({ scheme: "file" }, new QuickFixes(), { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }),
    vscode.commands.registerCommand("gitleaksSecretScanner.scanFile", async () => {
      const ed = vscode.window.activeTextEditor;
      if (!ed) return;
      if (ed.document.isDirty) await ed.document.save();
      const n = await scan([ed.document.uri]);
      if (typeof n === "number") vscode.window.showInformationMessage(n ? `Gitleaks: ${n} possible secret(s) found.` : "Gitleaks: no secrets found.");
    }),
    vscode.commands.registerCommand("gitleaksSecretScanner.scanChanges", async () => {
      const anchor = vscode.window.activeTextEditor ? vscode.window.activeTextEditor.document.uri : vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0].uri;
      if (!anchor) return;
      const n = await vscode.window.withProgress({ location: vscode.ProgressLocation.Window, title: "Gitleaks: scanning changes" }, () => scan([anchor], { changes: true }));
      if (typeof n === "number") vscode.window.showInformationMessage(n ? `Gitleaks: ${n} possible secret(s) in uncommitted changes. See the Problems panel.` : "Gitleaks: no secrets in uncommitted changes.");
    }),
    vscode.commands.registerCommand("gitleaksSecretScanner.clear", () => diagnostics.clear()),
    vscode.commands.registerCommand("gitleaksSecretScanner.ignoreFinding", ignoreFinding),
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
