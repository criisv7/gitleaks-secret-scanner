"use strict";

const vscode = require("vscode");
const fs = require("fs");
const os = require("os");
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

// Full path of bin on PATH, or null.
const onPath = (bin) => {
  for (const dir of (process.env.PATH || "").split(path.delimiter)) if (dir && fs.existsSync(path.join(dir, bin))) return path.join(dir, bin);
  return null;
};

// Text of 0-based line i of a file: the open document's, else the file on disk (for byte-to-UTF-16 columns), BOM removed.
const linesOf = (file) => {
  const doc = vscode.workspace.textDocuments.find((d) => d.uri.scheme === "file" && d.uri.fsPath === file);
  if (doc) return (i) => (i < doc.lineCount ? doc.lineAt(i).text : undefined);
  let lines;
  return (i) => {
    if (!lines) {
      try {
        lines = fs.readFileSync(file, "utf8").replace(/^\uFEFF/, "").split(/\r?\n/);
      } catch {
        lines = [];
      }
    }
    return lines[i];
  };
};

const folderFor = (uri) => {
  const f = uri && vscode.workspace.getWorkspaceFolder(uri);
  return f ? f.uri.fsPath : vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0] ? vscode.workspace.workspaceFolders[0].uri.fsPath : null;
};

const run = (cli, args, cwd) =>
  new Promise((resolve, reject) => {
    const env = { ...process.env, NO_COLOR: "1" };
    if (cli.electronNode) env.ELECTRON_RUN_AS_NODE = "1";
    const spec = L.spawnSpec(cli, args);
    const child = spawn(spec.command, spec.args, { ...spec.options, cwd, env, windowsHide: true });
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

// `root` is null for in-memory documents: no .gitleaksignore quick fix for them.
const toDiagnostics = (root, file, findings, lineAt, bom = false) =>
  findings.map((f) => {
    const r = L.findingRange(f, lineAt, { bom });
    const d = new vscode.Diagnostic(new vscode.Range(r.startLine, r.startCol, r.endLine, r.endCol), L.message(f), severity());
    d.source = SOURCE;
    d.code = f.RuleID;
    if (root) findingIndex.set(`${file}|${r.startLine}|${f.RuleID}`, { fingerprint: f.Fingerprint, root });
    return d;
  });

const failed = (e) => {
  if (e.code === "ENOENT") return notFound();
  output.appendLine(`Scan failed: ${e.message}`);
  vscode.window.setStatusBarMessage(`$(warning) Gitleaks: ${e.message}`, 8000);
};

const cliFor = (anchor) => L.resolveCli({ setting: cfg().get("command", ""), workspaceRoot: folderFor(anchor), onPath });

const isFile = (uri) => uri.scheme === "file" && Boolean(fs.statSync(uri.fsPath, { throwIfNoEntry: false })?.isFile());

// The CLI writes its report to a temp file that is then removed: the repository's configured reports are left alone.
const withReport = async (fn) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gss-report-"));
  try {
    return await fn(path.join(dir, "report.json"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
};

// Repositories a changes scan covers: the active file's, else each workspace folder's (or those below it, for a parent folder).
const changeRoots = (anchor) => {
  if (anchor && isFile(anchor)) return [L.scanCwd(anchor.fsPath, folderFor(anchor))];
  const folders = (vscode.workspace.workspaceFolders || []).map((f) => f.uri.fsPath);
  const roots = [...new Set(folders.flatMap((f) => (L.gitRoot(f) ? [f] : L.reposBelow(f))))];
  return roots.length ? roots : folders.slice(0, 1);
};

// Removes the diagnostics of files under any of dirs: a changes scan replaces only its own repository's.
const clearUnder = (dirs) => {
  const stale = [];
  diagnostics.forEach((uri) => uri.scheme === "file" && dirs.some((d) => d && L.isUnder(uri.fsPath, d)) && stale.push(uri));
  for (const u of stale) diagnostics.delete(u);
};

const scanOne = async (uris, cwd, cli, changes) => {
  const files = changes ? null : uris.map((u) => u.fsPath);
  const { root, findings } = await withReport((report) => run(cli, L.scanArgs({ files, extra: cfg().get("args", []), report }), cwd));
  const folders = (vscode.workspace.workspaceFolders || []).map((f) => f.uri.fsPath);
  const grouped = L.byFile(root, findings, { requested: changes ? [] : uris.map((u) => u.fsPath), folders });
  if (changes) clearUnder([root, cwd]);
  else for (const u of uris) diagnostics.delete(u);
  for (const [file, list] of grouped) diagnostics.set(vscode.Uri.file(file), toDiagnostics(root, file, list, linesOf(file), L.hasBom(file)));
  return findings.length;
};

const scan = async (uris, { changes = false } = {}) => {
  const anchor = uris && uris[0];
  // A file, and the changes around the active file, are scanned from its own repository, so that repo's config, .gitleaksignore and fingerprints apply.
  const cwds = changes ? changeRoots(anchor) : [L.scanCwd(anchor.fsPath, vscode.workspace.getWorkspaceFolder(anchor) && folderFor(anchor))];
  if (!cwds.length) return;
  let total = 0;
  for (const cwd of cwds) {
    const cli = cliFor(changes && !(anchor && isFile(anchor)) ? vscode.Uri.file(cwd) : anchor);
    if (!cli) return notFound();
    try {
      total += await scanOne(uris, cwd, cli, changes);
    } catch (e) {
      return failed(e);
    }
  }
  return total;
};

// Untitled and other non-file documents: scan the editor's text through a temp file.
const scanText = async (doc) => {
  const cli = cliFor(doc.uri);
  if (!cli) return notFound();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gss-untitled-"));
  const file = path.join(dir, path.basename(doc.uri.path).replace(/[^\w.-]/g, "_") || "untitled");
  try {
    fs.writeFileSync(file, doc.getText());
    const { findings } = await withReport((report) => run(cli, L.scanArgs({ files: [file], extra: cfg().get("args", []), report }), folderFor(doc.uri) || dir));
    diagnostics.set(doc.uri, toDiagnostics(null, null, findings, (i) => (i < doc.lineCount ? doc.lineAt(i).text : undefined)));
    return findings.length;
  } catch (e) {
    return failed(e);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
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
      if (hit && L.ignorable(hit.fingerprint)) {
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
  let next;
  try {
    next = L.addIgnoreLine(current, fingerprint);
  } catch (e) {
    vscode.window.showWarningMessage(`Gitleaks: ${e.message}`);
    return;
  }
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
      const doc = ed.document;
      let n;
      if (doc.uri.scheme !== "file" || doc.isUntitled) n = await scanText(doc);
      else {
        if (doc.isDirty) await doc.save();
        if (!fs.existsSync(doc.uri.fsPath)) return vscode.window.showWarningMessage("Gitleaks: this file is not on disk, so it was not scanned.");
        n = await scan([doc.uri]);
      }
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
