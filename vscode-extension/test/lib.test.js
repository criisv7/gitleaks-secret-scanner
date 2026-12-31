"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const L = require("../lib");

test("resolveCli: setting, then workspace install, then PATH, else null", () => {
  assert.deepEqual(L.resolveCli({ setting: " npx gitleaks-secret-scanner@beta ", platform: "linux" }), { command: "npx", args: ["gitleaks-secret-scanner@beta"] });
  const local = L.resolveCli({ setting: "", workspaceRoot: "/w", exists: (p) => p === path.join("/w", "node_modules", "gitleaks-secret-scanner", "bin", "cli.js") });
  assert.equal(local.command, process.execPath);
  assert.equal(local.electronNode, true);
  assert.equal(L.resolveCli({ workspaceRoot: "/w", exists: () => false, onPath: () => "/bin/gitleaks-secret-scanner", platform: "linux" }).args.length, 0);
  assert.equal(L.resolveCli({ workspaceRoot: "/w", exists: () => false, onPath: () => false }), null);
});

test("scanArgs: files after --, changes in all mode without cache", () => {
  assert.deepEqual(L.scanArgs({ files: ["/a b/c.js"], extra: ["-c", "x.toml"] }), ["--diff-mode", "files", "--json", "--no-annotations", "-c", "x.toml", "--", "/a b/c.js"]);
  assert.deepEqual(L.scanArgs({ files: null }), ["--diff-mode", "all", "--json", "--no-annotations", "--no-cache"]);
});

test("parseResult: JSON on 0/1, the CLI's message on 2", () => {
  assert.deepEqual(L.parseResult('{"root":"/r","findings":[{"File":"a"}]}', "", 1), { root: "/r", findings: [{ File: "a" }] });
  assert.throws(() => L.parseResult("", "Scanning...\n✖ Invalid --diff-mode \"x\".\n  Use one of: staged\n", 2), /^Error: Invalid --diff-mode "x"\.$/);
  assert.throws(() => L.parseResult("", "", null), /exited with code null/);
});

test("findingRange converts 1-based inclusive columns and never returns an empty range", () => {
  assert.deepEqual(L.findingRange({ StartLine: 3, EndLine: 3, StartColumn: 5, EndColumn: 24 }), { startLine: 2, startCol: 4, endLine: 2, endCol: 24 });
  assert.deepEqual(L.findingRange({ StartLine: 1, EndLine: 1, StartColumn: 0, EndColumn: 0 }), { startLine: 0, startCol: 0, endLine: 0, endCol: 1 });
  assert.deepEqual(L.findingRange({ StartLine: 2, EndLine: 4, StartColumn: 10, EndColumn: 3 }), { startLine: 1, startCol: 9, endLine: 3, endCol: 3 });
});

test("byFile groups by absolute path", () => {
  const m = L.byFile("/r", [{ File: "a.js" }, { File: "sub/b.js" }, { File: "a.js" }]);
  assert.deepEqual([...m.keys()], [path.resolve("/r", "a.js"), path.resolve("/r", "sub/b.js")]);
  assert.equal(m.get(path.resolve("/r", "a.js")).length, 2);
});

test("toEditorPath maps real paths back to symlinked editor paths", () => {
  const realpath = (p) => p.replace(/^\/var\//, "/private/var/");
  assert.equal(L.toEditorPath("/private/var/w/a.js", { requested: ["/var/w/a.js"], realpath }), "/var/w/a.js");
  assert.equal(L.toEditorPath("/private/var/w/src/b.js", { folders: ["/var/w"], realpath }), path.join("/var/w", "src/b.js"));
  assert.equal(L.toEditorPath("/elsewhere/c.js", { folders: ["/var/w"], realpath }), "/elsewhere/c.js");
});

test("message never ends a sentence twice", () => {
  assert.equal(L.message({ RuleID: "r", Description: "Found a key." }), "Possible secret (r): Found a key. Remove it and rotate it, or allowlist a false positive.");
});

test("addIgnoreLine appends once, with a trailing newline", () => {
  assert.equal(L.addIgnoreLine("", "a.js:rule:1"), "a.js:rule:1\n");
  assert.equal(L.addIgnoreLine("x:y:2", "a.js:rule:1"), "x:y:2\na.js:rule:1\n");
  assert.equal(L.addIgnoreLine("a.js:rule:1\n", "a.js:rule:1"), null);
});

test("allowSuffix picks the language's line comment", () => {
  assert.equal(L.allowSuffix("javascript", 'const k = "x";'), " // gitleaks:allow");
  assert.equal(L.allowSuffix("python", "k = 'x'  "), "# gitleaks:allow");
  assert.equal(L.allowSuffix("dotenv", "K=x"), " # gitleaks:allow");
  assert.equal(L.allowSuffix("json", '"k": "x"'), null, "JSON has no comments");
  assert.equal(L.allowSuffix("javascript", "k // gitleaks:allow"), null);
});

test("contract with the real CLI: files-mode JSON maps to the right file and range, and gitleaks:allow works", () => {
  const cli = path.join(__dirname, "..", "..", "gitleaks-precommit", "bin", "cli.js");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gss-vsc-"));
  const key = "AKIA" + "ZZZZQWERTYUIOPAS";
  const file = path.join(dir, "src", "config.js");
  fs.mkdirSync(path.dirname(file));
  fs.writeFileSync(file, `// settings\nconst key = "${key}";\n`);
  const runCli = () => {
    const r = spawnSync(process.execPath, [cli, ...L.scanArgs({ files: [file] })], { cwd: dir, encoding: "utf8", env: { ...process.env, NO_COLOR: "1", GITLEAKS_CACHE_DIR: process.env.GITLEAKS_CACHE_DIR || path.join(os.tmpdir(), "gss-test-cache") } });
    return L.parseResult(r.stdout, r.stderr, r.status);
  };
  try {
    const { root, findings } = runCli();
    assert.equal(findings.length, 1);
    const [[abs, list]] = [...L.byFile(root, findings, { requested: [file] })];
    assert.equal(abs, file, "mapped back to the path the editor asked for");
    const r = L.findingRange(list[0]);
    assert.equal(r.startLine, 1);
    const line = fs.readFileSync(file, "utf8").split("\n")[1];
    assert.ok(line.slice(r.startCol, r.endCol).includes(key), `range covers the secret: "${line.slice(r.startCol, r.endCol)}"`);
    assert.equal(list[0].Secret, "REDACTED");
    fs.writeFileSync(file, `// settings\nconst key = "${key}";${L.allowSuffix("javascript", 'const key = "x";')}\n`);
    assert.equal(runCli().findings.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
