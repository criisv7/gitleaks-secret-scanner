"use strict";

// Runs test/host/suite.js inside a real, throwaway VS Code (downloaded by @vscode/test-electron),
// against a temp workspace that links this repo's gitleaks-secret-scanner. Usage: npm run test:host
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");
const { runTests } = require("@vscode/test-electron");

(async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "gss-vscode-"));
  const ws = path.join(tmp, "ws");
  fs.mkdirSync(path.join(ws, "node_modules"), { recursive: true });
  execFileSync("git", ["init", "-q", "-b", "main"], { cwd: ws });
  fs.symlinkSync(path.resolve(__dirname, "..", "..", "..", "gitleaks-precommit"), path.join(ws, "node_modules", "gitleaks-secret-scanner"), "junction");
  try {
    await runTests({
      extensionDevelopmentPath: path.resolve(__dirname, "..", ".."),
      extensionTestsPath: path.join(__dirname, "suite.js"),
      launchArgs: [ws, "--disable-extensions", "--user-data-dir", path.join(tmp, "user"), "--extensions-dir", path.join(tmp, "ext"), "--skip-welcome", "--disable-workspace-trust"],
    });
  } catch (e) {
    console.error("Extension host tests failed:", e);
    process.exitCode = 1;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
})();
