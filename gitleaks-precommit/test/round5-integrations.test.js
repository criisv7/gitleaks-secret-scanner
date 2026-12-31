"use strict";

// Regression tests: the GitLab component no longer offers a mode that scans nothing in CI, and the README matches
// what an unreadable package.json does.

const { test, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");

const h = require("./helpers");

const ROOT = path.join(__dirname, "..", "..");
const TEMPLATE = path.join(ROOT, "templates", "gitleaks-secret-scanner.yml");
const README = fs.readFileSync(path.join(ROOT, "README.md"), "utf8").replace(/\r\n/g, "\n");

after(h.cleanup);

test("GitLab component: mode offers only ci and history (staged/all scan nothing in a fresh checkout)", () => {
  const yml = fs.readFileSync(TEMPLATE, "utf8").replace(/\r\n/g, "\n");
  const mode = yml.match(/^ {4}mode:\n((?: {6}.*\n)+)/m);
  assert.ok(mode, "mode input found");
  const options = mode[1].match(/options: \[(.*)\]/)[1].split(",").map((s) => s.trim());
  assert.deepEqual(options, ["ci", "history"]);
  assert.doesNotMatch(mode[1], /\ball\b/);
  assert.match(README, /`mode` \(`ci` or `history`\)/, "README lists the component's modes");
});

test("README: an unreadable package.json stops scans in any repository, as the code does", { skip: process.platform === "win32" && "needs symlinks" }, () => {
  assert.doesNotMatch(README, /A broken `package\.json` is an error only when it mentions/);
  assert.match(README, /`package\.json` that can be read but not parsed is an error only when it mentions `gitleaks-secret-scanner`; one that cannot be read at all \(a dangling symlink, a folder\) stops scans with exit 2/);
  const repo = h.mkRepo();
  fs.symlinkSync(path.join("..", "tooling-missing", "package.json"), path.join(repo, "package.json"));
  h.write(repo, "s.txt", "hello\n");
  h.git(repo, ["add", "s.txt"]);
  const r = h.cli([], { cwd: repo });
  assert.equal(r.status, 2, r.out);
  assert.match(r.out, /package\.json/, r.out);
});
