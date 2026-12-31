"use strict";

// Users' own git settings change what `git diff` / `git log` print. Each one below must not hide a
// secret, mangle a finding's path, or change the exit code, in any git-based scan mode.
const { describe, test, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const h = require("./helpers");

after(h.cleanup);

// [name, git config lines]: each is written to a global gitconfig used only by the scanner run.
const SETTINGS = [
  ["color.ui=always", { color: { ui: "always" } }],
  ["color.diff=always", { color: { diff: "always", status: "always" } }],
  ["diff.noprefix", { diff: { noprefix: "true" } }],
  ["diff.mnemonicPrefix", { diff: { mnemonicPrefix: "true" } }],
  ["diff.srcPrefix/dstPrefix", { diff: { srcPrefix: "SRC/", dstPrefix: "DST/" } }],
  ["diff.relative", { diff: { relative: "true" } }],
  ["diff.external", { diff: { external: "true" } }],
  ["diff.renames=copies", { diff: { renames: "copies" } }],
  ["diff.context=0", { diff: { context: "0" } }],
  ["diff.suppressBlankEmpty", { diff: { suppressBlankEmpty: "true" } }],
  ["diff.orderFile", { diff: { orderFile: "ORDER_FILE" } }],
  ["diff.wsErrorHighlight", { diff: { wsErrorHighlight: "all" }, color: { ui: "always" } }],
  ["log.showRoot=false", { log: { showRoot: "false" } }],
  ["log.showSignature", { log: { showSignature: "true" } }],
  ["log.decorate=full", { log: { decorate: "full" } }],
  ["log.abbrevCommit", { log: { abbrevCommit: "true" }, core: { abbrev: "7" } }],
  ["log.follow", { log: { follow: "true" } }],
  ["log.date=relative", { log: { date: "relative" } }],
  ["format.pretty=oneline", { format: { pretty: "oneline" } }],
  ["core.quotePath=true", { core: { quotePath: "true" } }],
  ["core.autocrlf=true", { core: { autocrlf: "true" } }],
  ["status.showUntrackedFiles=no", { status: { showUntrackedFiles: "no", short: "true", branch: "true", relativePaths: "false" } }],
  ["i18n.logOutputEncoding", { i18n: { logOutputEncoding: "ISO-8859-1" } }],
  ["core.commentChar", { core: { commentChar: ";" } }],
];

const toIni = (cfg) =>
  Object.entries(cfg)
    .map(([section, kv]) => `[${section}]\n` + Object.entries(kv).map(([k, v]) => `\t${k} = "${v}"\n`).join(""))
    .join("");

const merge = (cfgs) => {
  const out = {};
  for (const c of cfgs) for (const [s, kv] of Object.entries(c)) out[s] = { ...out[s], ...kv };
  return out;
};

// One repo per setting, with a secret where each mode should find it. Built with a clean git config.
const UNICODE = "src/app/naïve file.js";
const build = () => {
  const repo = h.mkRepo();
  const remote = h.tmp("remote");
  h.git(remote, ["init", "-q", "--bare", "-b", "main"]);
  h.write(repo, "root/first.js", `const root = "${h.KEYS.d}";\n`);
  const base = h.commitAll(repo, "root commit");
  h.git(repo, ["remote", "add", "origin", remote]);
  h.git(repo, ["push", "-q", "-u", "origin", "main"]);
  h.write(repo, "src/app/committed.js", `const committed = "${h.KEYS.a}";\n`);
  const head = h.commitAll(repo, "unpushed commit");
  h.write(repo, "src/app/staged.js", `const staged = "${h.KEYS.b}";\n`);
  h.write(repo, UNICODE, `const odd = "${h.awsKey("M4N6P2Q7R3S5T2UV")}";\n`);
  h.git(repo, ["add", "--", "src/app/staged.js", UNICODE]);
  h.write(repo, "lib/sub/tracked.js", "// clean\n");
  h.git(repo, ["add", "--", "lib/sub/tracked.js"]);
  h.write(repo, "lib/sub/tracked.js", `const unstaged = "${h.KEYS.c}";\n`);
  h.write(repo, "lib/sub/untracked.js", `const untracked = "${h.awsKey("Z2X4C6V7B3N5M2QW")}";\n`);
  return { repo, base, head };
};

const STAGED = [UNICODE, "src/app/staged.js"];
const EXPECT = {
  staged: STAGED,
  all: ["lib/sub/tracked.js", "lib/sub/untracked.js", ...STAGED],
  history: ["root/first.js", "src/app/committed.js"],
  push: ["src/app/committed.js"],
  ci: ["src/app/committed.js"],
};

const files = (res) => {
  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
  } catch {
    assert.fail(`no JSON on stdout (exit ${res.status}):\n${res.out}`);
  }
  return [...new Set(parsed.findings.map((f) => f.File))].sort();
};

const check = (cfg) => {
  const { repo, base, head } = build();
  const gitconfig = path.join(h.tmp("cfg"), "gitconfig");
  const order = path.join(path.dirname(gitconfig), "order");
  fs.writeFileSync(order, "lib/*\nroot/*\n");
  fs.writeFileSync(gitconfig, toIni(cfg).replace("ORDER_FILE", order.replace(/\\/g, "/")));
  const env = { GIT_CONFIG_GLOBAL: gitconfig };
  const run = (mode, cwd = repo, extra = {}) => {
    const res = h.cli(["--diff-mode", mode, "--json", "--no-cache"], { cwd, env: { ...env, ...extra } });
    assert.equal(res.status, 1, `${mode}: expected exit 1 (secrets found), got ${res.status}\n${res.out}`);
    return files(res);
  };
  for (const mode of ["staged", "all", "history", "push"]) assert.deepEqual(run(mode), [...EXPECT[mode]].sort(), mode);
  assert.deepEqual(run("ci", repo, { BASE_SHA: base, HEAD_SHA: head }), EXPECT.ci, "ci");
  // From a sub-folder (diff.relative and status.relativePaths change paths there).
  assert.deepEqual(run("all", path.join(repo, "lib", "sub")), [...EXPECT.all].sort(), "all from a sub-folder");
  // The cache must not record a run under this setting as clean.
  const cached = h.cli(["--json"], { cwd: repo, env });
  assert.equal(cached.status, 1, `staged with cache: expected exit 1\n${cached.out}`);
};

describe("scans are unaffected by the user's git config", { concurrency: 4 }, () => {
  test("baseline: no extra settings", () => check({}));
  for (const [name, cfg] of SETTINGS) test(name, () => check(cfg));
  test("all settings combined", () => check(merge(SETTINGS.map(([, c]) => c))));
});
