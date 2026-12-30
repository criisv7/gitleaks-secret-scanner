const vscode = require("vscode");
const assert = require("assert");
const fs = require("fs");
const path = require("path");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitFor = async (fn, ms = 30000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = fn();
    if (v) return v;
    await sleep(200);
  }
  throw new Error("timed out");
};

exports.run = async () => {
  const ws = vscode.workspace.workspaceFolders[0].uri.fsPath;
  const key = "AKIA" + "ZZZZQWERTYUIOPAS";
  const file = path.join(ws, "src", "config.js");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, "// settings\nconst region = 'eu';\n");
  const ext = vscode.extensions.all.find((e) => e.id.toLowerCase() === "criisv7.gitleaks-secret-scanner");
  assert.ok(ext, "extension present");
  const doc = await vscode.workspace.openTextDocument(file);
  const ed = await vscode.window.showTextDocument(doc);
  await waitFor(() => ext.isActive, 20000);
  await ed.edit((b) => b.insert(new vscode.Position(2, 0), `const key = "${key}";\n`));
  await doc.save();
  const diags = await waitFor(() => {
    const d = vscode.languages.getDiagnostics(doc.uri).filter((x) => x.source === "gitleaks");
    return d.length ? d : null;
  });
  assert.equal(diags.length, 1);
  const d = diags[0];
  assert.equal(d.code, "aws-access-token");
  assert.equal(d.range.start.line, 2);
  assert.equal(doc.getText(d.range), key, `diagnostic covers exactly the secret, got "${doc.getText(d.range)}"`);
  assert.ok(!d.message.includes(key), "message never contains the secret");
  console.log("PASS diagnostic on save:", d.message);

  const actions = await vscode.commands.executeCommand("vscode.executeCodeActionProvider", doc.uri, d.range, vscode.CodeActionKind.QuickFix.value);
  const titles = actions.map((a) => a.title);
  console.log("code actions:", titles);
  const ignore = actions.find((a) => /gitleaksignore/.test(a.title));
  const allow = actions.find((a) => /gitleaks:allow/.test(a.title));
  assert.ok(ignore && allow, "both quick fixes offered");

  await vscode.commands.executeCommand(ignore.command.command, ...ignore.command.arguments);
  const ignoreText = fs.readFileSync(path.join(ws, ".gitleaksignore"), "utf8");
  assert.equal(ignoreText, "src/config.js:aws-access-token:3\n");
  await waitFor(() => vscode.languages.getDiagnostics(doc.uri).filter((x) => x.source === "gitleaks").length === 0);
  console.log("PASS .gitleaksignore quick fix:", JSON.stringify(ignoreText));

  fs.rmSync(path.join(ws, ".gitleaksignore"));
  await ed.edit((b) => b.insert(new vscode.Position(0, 0), "\n"));
  await doc.save();
  const d2 = await waitFor(() => vscode.languages.getDiagnostics(doc.uri).find((x) => x.source === "gitleaks"));
  const actions2 = await vscode.commands.executeCommand("vscode.executeCodeActionProvider", doc.uri, d2.range, vscode.CodeActionKind.QuickFix.value);
  await vscode.workspace.applyEdit(actions2.find((a) => /gitleaks:allow/.test(a.title)).edit);
  assert.match(doc.lineAt(3).text, /;\s\/\/ gitleaks:allow$/);
  await doc.save();
  await waitFor(() => vscode.languages.getDiagnostics(doc.uri).filter((x) => x.source === "gitleaks").length === 0);
  console.log("PASS gitleaks:allow quick fix:", doc.lineAt(3).text.replace(key, "<key>"));

  // A file name with spaces and shell metacharacters, and non-ASCII text before the secret.
  const odd = path.join(ws, "my dir", "x$(touch PWNED); y.env");
  fs.mkdirSync(path.dirname(odd), { recursive: true });
  fs.writeFileSync(odd, "");
  const oddDoc = await vscode.workspace.openTextDocument(odd);
  const oddEd = await vscode.window.showTextDocument(oddDoc);
  await oddEd.edit((b) => b.insert(new vscode.Position(0, 0), `# ünïcödé €€€ 😀 k=${key}\n`));
  await oddDoc.save();
  const d3 = await waitFor(() => vscode.languages.getDiagnostics(oddDoc.uri).find((x) => x.source === "gitleaks"));
  assert.equal(oddDoc.getText(d3.range), key, `diagnostic covers exactly the secret, got "${oddDoc.getText(d3.range)}"`);
  assert.ok(!fs.existsSync(path.join(ws, "PWNED")) && !fs.existsSync(path.join(path.dirname(odd), "PWNED")), "file name never runs as a command");
  console.log("PASS odd file name and UTF-16 columns");

  // Untitled documents are scanned from the editor's text, never reported clean unscanned.
  const untitled = await vscode.workspace.openTextDocument({ content: `token = "${key}"\n` });
  await vscode.window.showTextDocument(untitled);
  await vscode.commands.executeCommand("gitleaksSecretScanner.scanFile");
  const d4 = await waitFor(() => vscode.languages.getDiagnostics(untitled.uri).find((x) => x.source === "gitleaks"));
  assert.equal(untitled.getText(d4.range), key);
  console.log("PASS untitled document scanned");

  await vscode.commands.executeCommand("gitleaksSecretScanner.clear");
  console.log("ALL EXTENSION HOST TESTS PASSED");
};
