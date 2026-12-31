"use strict";

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { spawn, spawnSync } = require("child_process");

const h = require("./helpers");
const api = require("../lib/index");
const { scan } = require("../lib/scanner");
const { loadConfig } = require("../lib/config");
const hooks = require("../lib/hooks");
const I = require("../lib/installer");
const C = require("../lib/constants");
const G = require("../lib/git");

process.env.GIT_CONFIG_GLOBAL = h.EMPTY_GITCONFIG;
process.env.GIT_CONFIG_NOSYSTEM = "1";

const { KEYS } = h;
const posixOnly = process.platform === "win32" ? "POSIX file names / symlinks / signals" : false;
const CFG_ENV = { GITLEAKS_CONFIG: undefined, GITLEAKS_CONFIG_TOML: undefined, GITLEAKS_BINARY: undefined, GITLEAKS_USE_SYSTEM_BINARY: undefined };
const run = (opts, env = {}) => h.withEnv({ ...h.NO_CI, ...CFG_ENV, ...env }, () => scan({ version: h.ENGINE, ...opts }));
const files = (r) => r.findings.map((f) => f.File).sort();
const corpToken = () => `corp_tok_${"q7w8e9r0t1y2u3i4o5p6a7s8"}`;
const CORP_RULES = '[extend]\nuseDefault = true\n[[rules]]\nid = "corp-token"\nregex = \'\'\'corp_tok_[a-z0-9]{24}\'\'\'\n';
// Records its cwd and args, and sets core.hooksPath as real husky does.
const HUSKY_BIN = (argsFile) =>
  `require("fs").writeFileSync(${JSON.stringify(argsFile)}, [process.cwd(), ...process.argv.slice(2)].join("|"));\nrequire("fs").mkdirSync((process.argv[2] || ".husky") + "/_", { recursive: true });\nrequire("fs").writeFileSync((process.argv[2] || ".husky") + "/_/h", "");\nrequire("child_process").execFileSync("git", ["config", "core.hooksPath", (process.argv[2] || ".husky") + "/_"]);\n`;

// A repo with an empty base commit; returns { repo, base }.
const baseRepo = () => {
  const repo = h.mkRepo();
  h.git(repo, ["commit", "-q", "--allow-empty", "-m", "base"]);
  return { repo, base: h.git(repo, ["rev-parse", "HEAD"]).trim() };
};

const stagedLeak = (extra = {}) => {
  const repo = h.mkRepo();
  h.write(repo, "cfg.env", `key = "${KEYS.a}"\n`);
  for (const [f, c] of Object.entries(extra)) h.write(repo, f, c);
  h.git(repo, ["add", "-A"]);
  return repo;
};

before(async () => {
  await api.resolveEngine({ version: h.ENGINE });
});
after(h.cleanup);

describe("repository files cannot narrow what a scan checks", () => {
  test('.gitleaksrc "base"/"head" are ignored: BASE_SHA and the CI range decide', () => {
    const { repo, base } = baseRepo();
    h.write(repo, "creds.txt", `aws_access_key_id = ${KEYS.b}\n`);
    h.write(repo, ".gitleaksrc", JSON.stringify({ base: "HEAD", head: "HEAD" }));
    h.commitAll(repo, "pr");
    const r = h.cli(["--diff-mode", "ci", "--no-annotations"], { cwd: repo, env: { BASE_SHA: base } });
    assert.equal(r.status, 1, r.out);
    assert.match(r.stdout, /creds\.txt:1/);
    assert.match(r.stderr, /Ignoring "base" in \.gitleaksrc/);
    const c = loadConfig([], repo, {});
    assert.deepEqual([c.base, c.head], [undefined, undefined]);
    assert.equal(loadConfig(["--base", "abc"], repo, {}).base, "abc");
  });

  test('.gitleaksrc "useSystemBinary" is ignored; the flag and GITLEAKS_USE_SYSTEM_BINARY=1 still work', () => {
    const dir = h.tmp("usb");
    h.write(dir, ".gitleaksrc", JSON.stringify({ useSystemBinary: true }));
    const c = loadConfig([], dir, {});
    assert.equal(c.useSystemBinary, false);
    assert.match(c.warnings.join("\n"), /Ignoring "useSystemBinary" in \.gitleaksrc: repository files cannot choose the executable/);
    assert.equal(loadConfig(["--use-system-binary"], dir, {}).useSystemBinary, true);
    assert.equal(loadConfig([], dir, { GITLEAKS_USE_SYSTEM_BINARY: "1" }).useSystemBinary, true);
  });

  test("additionalArgs engine report flags are dropped: no unredacted engine report, no crash", () => {
    for (const args of [["--report-path", "leaks.json"], ["--report-format", "sarif"], ["-rleaks.json"], ["--report-path=leaks.json"]]) {
      const repo = stagedLeak({ ".gitleaksrc": JSON.stringify({ additionalArgs: args }) });
      const r = h.cli(["--no-cache"], { cwd: repo });
      assert.equal(r.status, 1, `${args}: ${r.out}`);
      assert.match(r.stderr, /in additionalArgs: reports are written by gitleaks-secret-scanner/);
      assert.ok(!fs.existsSync(path.join(repo, "leaks.json")), "the engine wrote its raw report into the repo");
    }
  });

  test("a .gitleaksrc report path outside the repository is refused", () => {
    const parent = h.tmp("rcout");
    const repo = path.join(parent, "repo");
    fs.mkdirSync(repo);
    h.git(repo, ["init", "-q", "-b", "main"]);
    h.write(repo, "cfg.env", `key = "${KEYS.a}"\n`);
    h.write(repo, ".gitleaksrc", JSON.stringify({ reports: ["json=../victim.rc"] }));
    h.git(repo, ["add", "-A"]);
    const r = h.cli(["--no-cache"], { cwd: repo });
    assert.equal(r.status, 2, r.out);
    assert.match(r.stderr, /outside the repository/);
    assert.ok(!fs.existsSync(path.join(parent, "victim.rc")));
    // A command-line path is the user's own choice.
    const ok = h.cli(["--no-cache", "--report", `json=${path.join(parent, "mine.json")}`], { cwd: repo });
    assert.equal(ok.status, 1, ok.out);
    assert.ok(fs.existsSync(path.join(parent, "mine.json")));
  });

  test("report and baseline writes replace a committed symlink instead of following it", { skip: posixOnly }, () => {
    const parent = h.tmp("symrep");
    const victim = path.join(parent, "victim.sh");
    fs.writeFileSync(victim, "echo original\n");
    const repo = path.join(parent, "repo");
    fs.mkdirSync(repo);
    h.git(repo, ["init", "-q", "-b", "main"]);
    for (const f of ["gl-secret-detection-report.json", ".gitleaks-baseline.json"]) fs.symlinkSync("../victim.sh", path.join(repo, f));
    fs.mkdirSync(path.join(parent, "victimdir"));
    fs.symlinkSync("../victimdir", path.join(repo, "out"));
    h.write(repo, "cfg.env", `key = "${KEYS.a}"\n`);
    h.git(repo, ["add", "cfg.env"]);
    const r = h.cli(["--no-cache", "--gitlab-report", "--no-annotations"], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    const b = h.cli(["--no-cache", "--create-baseline"], { cwd: repo });
    assert.equal(b.status, 0, b.out);
    assert.equal(fs.readFileSync(victim, "utf8"), "echo original\n");
    assert.ok(!fs.lstatSync(path.join(repo, "gl-secret-detection-report.json")).isSymbolicLink());
    // A .gitleaksrc path through a symlinked folder that leaves the repo is refused too.
    h.write(repo, ".gitleaksrc", JSON.stringify({ reports: ["json=out/r.json"] }));
    const s = h.cli(["--no-cache"], { cwd: repo });
    assert.equal(s.status, 2, s.out);
    assert.deepEqual(fs.readdirSync(path.join(parent, "victimdir")), []);
  });

  test("API scan() writes relative report paths under cwd and returns absolute paths", async () => {
    const repo = h.mkRepo();
    h.write(repo, "sub/a.txt", `k=${KEYS.c}\n`);
    h.git(repo, ["add", "-A"]);
    const elsewhere = h.tmp("elsewhere");
    const prev = process.cwd();
    process.chdir(elsewhere);
    try {
      const r = await h.withEnv({ ...h.NO_CI, ...CFG_ENV }, () =>
        api.scan({ version: h.ENGINE, cwd: path.join(repo, "sub"), cache: false, reports: [{ format: "sarif" }, { format: "json", path: "out/r.json" }] }),
      );
      assert.deepEqual(r.reportPaths, [path.join(repo, "sub", "gitleaks-report.sarif"), path.join(repo, "sub", "out", "r.json")]);
      r.reportPaths.forEach((p) => assert.ok(fs.existsSync(p), p));
      assert.deepEqual(fs.readdirSync(elsewhere), []);
    } finally {
      process.chdir(prev);
    }
  });

  test("--add-report keeps the repository's own reports (used by the Action and the GitLab component)", () => {
    const repo = stagedLeak({ ".gitleaksrc": JSON.stringify({ reports: ["sarif=rc.sarif"] }) });
    const out = path.join(h.tmp("addrep"), "r.json");
    const r = h.cli(["--no-cache", "--add-report", `json=${out}`], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    assert.ok(fs.existsSync(path.join(repo, "rc.sarif")) && fs.existsSync(out));
    fs.rmSync(path.join(repo, "rc.sarif"));
    assert.equal(h.cli(["--no-cache", "--report", `json=${out}`], { cwd: repo }).status, 1);
    assert.ok(!fs.existsSync(path.join(repo, "rc.sarif")), "--report still replaces the repository's reports");
  });
});

describe("output cannot be forged by repository text", () => {
  const forgedLine = (text) => text.split(/\r?\n/).find((l) => /^\s*::(?!error file=)/.test(l));

  test("config warnings and errors escape control characters and workflow commands", () => {
    const repo = h.mkRepo();
    h.write(repo, ".gitleaksrc", JSON.stringify({ "x\n::error file=README.md,line=1::Forged\n::stop-commands::abc\u001b]0;pwned\u0007": 1 }));
    const r = h.cli(["--diff-mode", "all"], { cwd: repo });
    assert.equal(forgedLine(r.stderr), undefined, r.stderr);
    assert.ok(!r.stderr.includes("\u001b") && !r.stderr.includes("\u0007"), "raw escape sequence printed");
    for (const rc of [{ configPath: "nope\n::warning::Forged via configPath" }, { reports: ["x\n::error::Forged from report format"] }]) {
      h.write(repo, ".gitleaksrc", JSON.stringify(rc));
      const e = h.cli(["--diff-mode", "all"], { cwd: repo });
      assert.equal(e.status, 2, e.out);
      assert.equal(forgedLine(e.stderr), undefined, e.stderr);
    }
  });

  test("a file named ::stop-commands::x is not printed as a workflow command", { skip: posixOnly }, () => {
    const repo = h.mkRepo();
    h.write(repo, "::stop-commands::pause", `aws = "${KEYS.d}"\n`);
    h.git(repo, ["add", "-A"]);
    const r = h.cli(["--no-cache"], { cwd: repo, env: { GITHUB_ACTIONS: "true" } });
    assert.equal(r.status, 1, r.out);
    assert.equal(forgedLine(r.stdout), undefined, r.stdout);
    assert.match(r.stdout, /::error file=/, "the scanner's own annotation is still printed");
  });

  test("an engine error is a user error: no bug-report banner, no raw colour codes", () => {
    const repo = stagedLeak({ "bad.toml": '[[rules]]\nid = "x"\nregex = "("\n' });
    for (const args of [["-c", "bad.toml"], ["--max-target-megabytes"]]) {
      const r = h.cli(["--no-cache", ...args], { cwd: repo });
      assert.equal(r.status, 2, r.out);
      assert.match(r.stderr, /gitleaks exited with code/);
      assert.doesNotMatch(r.stderr, /Unexpected error|report it at/);
      assert.doesNotMatch(r.stderr, /\\u001b\[/);
    }
  });
});

describe("case folding on macOS/Windows", () => {
  const S = "\u017fecrets.env"; // "ſecrets.env": one file with "secrets.env" on APFS/NTFS, though toLowerCase differs

  test("ci mode scans both paths when the filesystem folds more than toLowerCase", async () => {
    const { repo, base } = baseRepo();
    const leak = h.git(repo, ["hash-object", "-w", "--stdin"], { input: `aws_access_key_id = ${KEYS.a}\n` }).trim();
    const clean = h.git(repo, ["hash-object", "-w", "--stdin"], { input: "nothing here\n" }).trim();
    h.git(repo, ["update-index", "--add", "--cacheinfo", `100644,${leak},secrets.env`, "--cacheinfo", `100644,${clean},${S}`]);
    h.git(repo, ["commit", "-q", "-m", "pr"]);
    assert.deepEqual(files(await run({ cwd: repo, mode: "ci", base, head: "HEAD" })), ["secrets.env"]);
  });

  test("files mode scans outside-repo files whose names fold together", async () => {
    const repo = h.mkRepo();
    const out = h.tmp("fold");
    h.write(out, "a/secrets.env", `aws = ${KEYS.b}\n`);
    h.write(out, `b/${S}`, "nothing here\n");
    const r = await run({ cwd: repo, mode: "files", files: [path.join(out, "a/secrets.env"), path.join(out, "b", S)] });
    assert.equal(r.findings.length, 1);
  });
});

describe("temp cleanup and interruption", () => {
  const payload = (cwd) => JSON.stringify({ tool_name: "Write", cwd, tool_input: { file_path: path.join(cwd, "creds.env"), content: `aws_access_key_id = ${KEYS.c}\n` } });
  const withPreload = (repo, code, args, input) => {
    const preload = h.write(h.tmp("preload"), "p.js", code);
    const env = { ...h.gitEnv(), NO_COLOR: "1" };
    for (const k of ["CI", "GITHUB_ACTIONS", "GITLEAKS_SKIP", "GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"]) delete env[k];
    if (h.ENGINE) env.GITLEAKS_VERSION = h.ENGINE;
    return spawnSync(process.execPath, ["-r", preload, h.CLI, ...args], { cwd: repo, env, input, encoding: "utf8", timeout: 120000 });
  };

  test("a temp folder that cannot be deleted (Windows EBUSY) does not crash the scan", () => {
    const repo = h.mkRepo();
    const ebusy = `const fs = require("fs"); const rm = fs.rmSync; fs.rmSync = (p, o) => { if (String(p).includes("gss-report-")) { const e = new Error("EBUSY: resource busy or locked, rmdir '" + p + "'"); e.code = "EBUSY"; throw e; } return rm(p, o); };\n`;
    const hook = withPreload(repo, ebusy, ["--agent-hook", "claude"], payload(repo));
    assert.equal(hook.status, 2, hook.stderr);
    assert.match(hook.stderr, /blocked this edit/);
    h.write(repo, "cfg.env", `key = "${KEYS.a}"\n`);
    h.git(repo, ["add", "-A"]);
    const staged = withPreload(repo, ebusy, ["--no-cache"], "");
    assert.equal(staged.status, 1, staged.stderr);
  });

  test("the agent hook fails closed (exit 2) on an uncaught exception", () => {
    const repo = h.mkRepo();
    const boom = `const fs = require("fs"); const mk = fs.mkdtempSync; fs.mkdtempSync = (p, o) => { if (String(p).includes("gss-report-")) process.nextTick(() => { throw new Error("boom from a listener"); }); return mk(p, o); };\n`;
    const r = withPreload(repo, boom, ["--agent-hook", "claude"], payload(repo));
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /boom from a listener/);
  });

  test("SIGTERM during a scan removes the temp copies and stops the engine", { skip: posixOnly }, async () => {
    const tmpdir = h.tmp("sigtmp");
    const pidFile = path.join(h.tmp("sigpid"), "pid");
    const stub = h.write(h.tmp("stub"), "gitleaks", `#!/bin/sh\nif [ "$1" = version ]; then echo 8.30.1; exit 0; fi\necho $$ > "${pidFile}"\nexec sleep 30\n`);
    fs.chmodSync(stub, 0o755);
    const repo = h.mkRepo();
    h.write(repo, "a.txt", `aws = ${KEYS.a}\n`);
    const env = { ...h.gitEnv(), TMPDIR: tmpdir, GITLEAKS_BINARY: stub };
    delete env.GITLEAKS_VERSION;
    const child = spawn(process.execPath, [h.CLI, "--diff-mode", "files", "--", "a.txt"], { cwd: repo, env, stdio: "ignore" });
    const exited = new Promise((resolve) => child.on("exit", (code, signal) => resolve({ code, signal })));
    for (let i = 0; i < 200 && !fs.existsSync(pidFile); i++) await new Promise((r) => setTimeout(r, 50));
    assert.ok(fs.existsSync(pidFile), "the stub engine never started");
    await new Promise((r) => setTimeout(r, 100));
    assert.ok(fs.readdirSync(tmpdir).some((d) => d.startsWith("gss-scan-")), "no temp copy to clean up");
    child.kill("SIGTERM");
    const { signal } = await exited;
    assert.equal(signal, "SIGTERM");
    assert.deepEqual(fs.readdirSync(tmpdir).filter((d) => d.startsWith("gss-")), []);
    const pid = Number(fs.readFileSync(pidFile, "utf8"));
    await new Promise((r) => setTimeout(r, 200));
    assert.throws(() => process.kill(pid, 0), /ESRCH/, "the engine process was left running");
  });
});

describe("config files", () => {
  test("a .gitleaksrc with a UTF-8 or UTF-16 byte-order mark is read", () => {
    const repo = h.mkRepo();
    h.write(repo, "sec/rules.toml", CORP_RULES);
    h.write(repo, "app.cfg", `see ${corpToken()}\n`);
    h.git(repo, ["add", "-A"]);
    fs.writeFileSync(path.join(repo, ".gitleaksrc"), `\ufeff${JSON.stringify({ configPath: "sec/rules.toml" })}\r\n`);
    const r = h.cli(["--no-cache"], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    assert.match(r.stdout, /corp-token/);
    fs.writeFileSync(path.join(repo, ".gitleaksrc"), Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(JSON.stringify({ redactPercent: 40 }), "utf16le")]));
    assert.equal(loadConfig([], repo, {}).redactPercent, 40);
  });

  test('"depth" and the 2.x "scanDepth" in .gitleaksrc are ignored with a warning (not unknown keys)', () => {
    const dir = h.tmp("sd");
    h.write(dir, ".gitleaksrc", JSON.stringify({ diffMode: "history", scanDepth: 2, depth: 5 }));
    const c = loadConfig([], dir, {});
    assert.equal(c.depth, undefined);
    assert.match(c.warnings.join("\n"), /Ignoring "scanDepth"/);
    assert.doesNotMatch(c.warnings.join("\n"), /unknown config key/);
    assert.equal(loadConfig(["--depth", "2"], dir, {}).depth, 2);
  });

  test("a sub-folder config that 3.x does not read is reported", () => {
    const repo = h.mkRepo();
    h.write(repo, "sub/.gitleaks.toml", CORP_RULES);
    h.write(repo, "sub/package.json", JSON.stringify({ name: "x", "gitleaks-secret-scanner": { depth: 3 } }));
    h.write(repo, "sub/app.js", `const t = "${corpToken()}";\n`);
    h.git(repo, ["add", "-A"]);
    const r = h.cli(["--no-cache"], { cwd: path.join(repo, "sub") });
    assert.match(r.stderr, /Ignoring sub\/\.gitleaks\.toml: config is read only from the repository root/);
    assert.match(r.stderr, /Ignoring sub\/package\.json "gitleaks-secret-scanner"/);
    assert.doesNotMatch(h.cli(["--no-cache"], { cwd: repo }).stderr, /config is read only from the repository root/);
  });

  test("--doctor checks the GITLEAKS_CONFIG / GITLEAKS_CONFIG_TOML a scan will load", () => {
    const repo = h.mkRepo();
    h.write(repo, "bad.toml", '[[rules]]\nid = "x"\nregex = "("\n');
    h.write(repo, "good.toml", CORP_RULES);
    const missing = h.cli(["--doctor"], { cwd: repo, env: { GITLEAKS_CONFIG: "nope.toml" } });
    assert.equal(missing.status, 2, missing.out);
    assert.match(missing.stdout, /Config from GITLEAKS_CONFIG rejected/);
    assert.doesNotMatch(missing.stdout, /default rules|All checks passed/);
    assert.equal(h.cli(["--doctor"], { cwd: repo, env: { GITLEAKS_CONFIG: "bad.toml" } }).status, 2);
    assert.equal(h.cli(["--doctor"], { cwd: repo, env: { GITLEAKS_CONFIG_TOML: '[[rules]]\nid = "x"\nregex = "("\n' } }).status, 2);
    assert.match(h.cli(["--doctor"], { cwd: repo, env: { GITLEAKS_CONFIG: "good.toml" } }).stdout, /Config from GITLEAKS_CONFIG is valid/);
  });
});

describe("hooks", () => {
  const huskyProject = (folder) => {
    const repo = path.join(h.tmp("hsp"), "Jane Doe", "proj");
    fs.mkdirSync(repo, { recursive: true });
    h.git(repo, ["init", "-q", "-b", "main"]);
    const project = path.join(repo, folder);
    h.write(project, "package.json", '{ "name": "x" }\n');
    const argsFile = path.join(repo, "husky-args");
    h.write(project, "node_modules/husky/package.json", JSON.stringify({ version: "9.1.7", bin: { husky: "bin.js" } }));
    h.write(project, "node_modules/husky/bin.js", HUSKY_BIN(argsFile));
    return { repo, project, argsFile };
  };
  const setup = (project, extra = {}) => h.withEnv({ GIT_CONFIG_GLOBAL: h.EMPTY_GITCONFIG, GIT_CONFIG_NOSYSTEM: "1" }, () => hooks.setupHusky({ cwd: project, install: false, log: () => {}, ...extra }));

  test("--setup-husky runs husky's JS entry without a shell (paths with spaces, no .bin shim)", async () => {
    const { repo, project, argsFile } = huskyProject("my app");
    await setup(project);
    const [ranIn, arg] = fs.readFileSync(argsFile, "utf8").split("|");
    assert.equal(fs.realpathSync.native(ranIn), fs.realpathSync.native(repo)); // Windows: 8.3 short vs long name
    assert.equal(arg, "my app/.husky");
    assert.match(fs.readFileSync(path.join(project, ".husky", "pre-commit"), "utf8"), new RegExp(C.HOOK_MARKER));
  });

  test("--setup-husky upgrades a 2.x hook to the guarded block, keeping its command", async () => {
    const { project } = huskyProject("");
    const hookFile = path.join(project, ".husky", "pre-commit");
    h.write(project, ".husky/pre-commit", '#!/usr/bin/env sh\n. "$(dirname -- "$0")/_/husky.sh"\n\n# Gitleaks secret scanning\nnpx gitleaks-secret-scanner --diff-mode all\n');
    const res = await setup(project);
    assert.equal(res.status, "replaced");
    const text = fs.readFileSync(hookFile, "utf8");
    assert.match(text, /husky\.sh/);
    assert.ok(text.includes(C.HOOK_MARKER) && text.includes("command -v npx"), text);
    assert.equal(text.match(/gitleaks-secret-scanner\S* --diff-mode all/g).length, 1);
    assert.doesNotMatch(text, /# Gitleaks secret scanning/);
    assert.equal((await setup(project)).status, "unchanged");
  });
});

describe("git edge cases", () => {
  test("--diff-mode all works under core.autocrlf=true + core.safecrlf=true", () => {
    const repo = h.mkRepo();
    h.write(repo, "a.txt", "a\n");
    h.commitAll(repo, "a");
    h.git(repo, ["config", "core.autocrlf", "true"]);
    h.git(repo, ["config", "core.safecrlf", "true"]);
    h.write(repo, "mixed.txt", `x\r\naws = ${KEYS.b}\n`);
    const r = h.cli(["--diff-mode", "all", "--no-cache"], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    assert.match(r.stdout, /mixed\.txt/);
  });

  test("ci mode writes big changes in bounded chunks and streams large blobs", async () => {
    const { repo, base } = baseRepo();
    h.write(repo, "big.txt", `${"x".repeat(300)}\naws = ${KEYS.a}\n`);
    h.write(repo, "s1.txt", `aws = ${KEYS.b}\n`);
    h.write(repo, "s2.txt", "ok\n");
    h.write(repo, "s3.txt", "fine\n");
    h.commitAll(repo, "pr");
    const saved = { ...G.limits };
    Object.assign(G.limits, { batchBytes: 64, batchCount: 2 });
    try {
      assert.deepEqual(files(await run({ cwd: repo, mode: "ci", base, head: "HEAD" })), ["big.txt", "s1.txt"]);
    } finally {
      Object.assign(G.limits, saved);
    }
  });

  test("history and ci modes look up lines, merges and blame in batches, not per finding", async () => {
    const repo = h.mkRepo();
    h.write(repo, "x.txt", "x\n");
    const base = h.commitAll(repo, "base");
    for (let i = 0; i < 4; i++) {
      h.write(repo, `s${i}.txt`, `aws = ${h.awsKey(`Q2T7WZ4XKJ5MN3P${"ABCD"[i]}`)}\nother = ${h.awsKey(`R5M2N7PQ3WX4YZ6${"EFGH"[i]}`)}\n`);
      h.commitAll(repo, `leak ${i}`);
    }
    const calls = { blobLines: 0, isMerge: 0, blame: 0 };
    const saved = {};
    for (const k of Object.keys(calls)) {
      saved[k] = G[k];
      G[k] = (...a) => (calls[k]++, saved[k](...a));
    }
    try {
      assert.equal((await run({ cwd: repo, mode: "history" })).findings.length, 8);
      assert.equal((await run({ cwd: repo, mode: "ci", base, head: "HEAD" })).findings.length, 8);
    } finally {
      Object.assign(G, saved);
    }
    assert.deepEqual(calls, { blobLines: 0, isMerge: 0, blame: 0 });
  });
});

describe("engine install", () => {
  test("armv6 gets the armv6 engine, verified against a bundled binary hash", () => {
    assert.equal(I.assetName("8.30.1", "linux", "arm", 6), "gitleaks_8.30.1_linux_armv6.tar.gz");
    assert.equal(I.assetName("8.30.1", "linux", "arm", 7), "gitleaks_8.30.1_linux_armv7.tar.gz");
    assert.equal(I.isArmv6("arm", 6), true);
    assert.equal(I.isArmv6("arm64", 6), false);
    assert.match(C.KNOWN_BINARY_SHA256["8.30.1"]["gitleaks_8.30.1_linux_armv6.tar.gz"], /^[0-9a-f]{64}$/);
  });

  test("a 2.x cached binary matching the bundled SHA-256 is adopted offline instead of re-downloaded", async (t) => {
    const V = C.DEFAULT_GITLEAKS_VERSION;
    await api.resolveEngine({ version: V });
    const src = path.join(C.cacheDir(), `v${V}`, C.binaryName());
    if (!(C.KNOWN_BINARY_SHA256[V] || {})[I.assetName(V)] || !fs.existsSync(src)) return t.skip("no bundled hash or cached engine for this platform");
    const cache = h.tmp("legacy-cache");
    fs.mkdirSync(path.join(cache, `v${V}`));
    fs.copyFileSync(src, path.join(cache, `v${V}`, C.binaryName()));
    const engine = await h.withEnv({ GITLEAKS_CACHE_DIR: cache, GITLEAKS_DOWNLOAD_BASE_URL: "http://127.0.0.1:9", GITLEAKS_BINARY: undefined }, () => I.resolveEngine({ version: V }));
    assert.equal(engine.source, "cache");
    assert.ok(fs.existsSync(path.join(cache, `v${V}`, I.MARKER)));
  });
});

describe("types", () => {
  test("index.d.ts does not need @types/node", () => {
    assert.doesNotMatch(fs.readFileSync(path.join(__dirname, "..", "lib", "index.d.ts"), "utf8"), /\bNodeJS\./);
  });
});
