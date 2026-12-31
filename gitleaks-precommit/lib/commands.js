"use strict";

const fs = require("fs");
const path = require("path");
const readline = require("readline");
const { spawn } = require("child_process");

const pkg = require("../package.json");
const C = require("./constants");
const G = require("./git");
const I = require("./installer");
const { detectCi } = require("./ci-env");
const { envProxyFor } = require("./http");
const { findInstalledHooks } = require("./hooks");
const { findConfig, dirConfigText, portableConfig } = require("./scanner");
const { loadIgnoreEntries } = require("./findings");
const { runEngine } = require("./engine");
const { makeTempDir, removeDir, paint, UserError, redactUrl } = require("./util");

const out = (s = "") => process.stdout.write(`${s}\n`);

const ask = (question) =>
  new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer.trim());
    });
  });

const requireTty = (flagHint) => {
  if (!process.stdin.isTTY) throw new UserError("This command is interactive and needs a terminal.", flagHint);
};

// Scans read the config from the repository root, so that is where it goes (cwd outside a repository).
const init = ({ cwd = process.cwd(), force = false } = {}) => {
  let dir = path.resolve(cwd);
  try {
    dir = G.repoRoot(cwd);
  } catch {}
  const target = path.join(dir, ".gitleaks.toml");
  // A cloned repository can commit .gitleaks.toml as a symlink (even a dangling one): never write through it.
  let link = false;
  try {
    link = fs.lstatSync(target).isSymbolicLink();
  } catch {}
  if (link) throw new UserError(`${target} is a symlink; --init does not write through it.`, "Remove the symlink (or edit the file it points to yourself), then re-run --init.");
  if (fs.existsSync(target) && !fs.statSync(target).isFile()) throw new UserError(`${target} is not a file (a folder?); --init does not replace it.`, "Remove or rename it, then re-run --init.");
  if (fs.existsSync(target) && !force) {
    out(`ℹ️  ${target} already exists (use --force to overwrite).`);
    return target;
  }
  fs.writeFileSync(target, fs.readFileSync(path.join(__dirname, "..", "templates", "gitleaks.toml")), { flag: force ? "w" : "wx" });
  out(`✅ Created ${target} (extends the rules bundled with the gitleaks engine).`);
  return target;
};

const help = () =>
  out(`gitleaks-secret-scanner v${pkg.version}: secret scanning for git hooks and CI, powered by Gitleaks.

Usage: gitleaks-secret-scanner [options] [gitleaks flags]

Scan scope (--diff-mode <mode>):
  staged    (default) lines added in staged changes; for pre-commit hooks
  all       lines added in all uncommitted changes (staged, unstaged, untracked)
  ci        final state of files changed in a pull/merge request; base and head are
            auto-detected on GitHub, GitLab, Bitbucket, Azure and Jenkins
            (or set BASE_SHA/HEAD_SHA, or --base/--head)
  push      commits about to be pushed; for pre-push hooks
  history   whole repository history (--depth <n> limits it to the last n commits)
  files     whole files given after --, e.g. -- src/a.js .env (also outside git)
  --no-cache  rescan even if staged/all changes were already scanned clean

Reports (secrets are redacted unless --include-secrets):
  --report <format>[=path]   json, csv, junit, sarif, html, gitlab; repeatable
  --add-report <format>[=path]  like --report, but keeps the .gitleaksrc reports
  --html-report [path]       same as --report html[=path]
  --gitlab-report [path]     GitLab secret detection report (MR security widget)
  -f, --report-format <fmt>  with -r, --report-path <path> (2.x style)
  --redact=<pct>             partially redact secrets in reports (default 100)
  --format <fmt>             stdout: pretty (default), json, github, gitlab
  --json                     same as --format json
  --no-annotations           no GitHub Actions ::error annotations

Findings:
  -c, --config <path>                gitleaks config (default: .gitleaks.toml in the repo)
  -i, --gitleaks-ignore-path <path>  .gitleaksignore file (default: repo root)
  -b, --baseline-path <path>         ignore findings recorded in a baseline
  --create-baseline [path]           record current findings (default ${C.DEFAULT_BASELINE_PATH})
  --warn-only                        report findings but exit 0

Engine:
  --gitleaks-version <v|latest>  engine version (default: pinned ${C.DEFAULT_GITLEAKS_VERSION})
  --use-system-binary            use gitleaks from PATH instead of downloading
  --install-only                 download and verify the engine, then exit
  --engine-version               show the engine in use
  --select-version               choose an engine version interactively
  --manage-versions [--keep <n>] list cached engines, optionally prune
  --clean-all [--yes]            delete all cached engines

Setup:
  --init                           create .gitleaks.toml in the repository root
  --setup-husky [--hook pre-push]  add the scanner to a husky (v9+) hook
  --setup-git-hook [--hook ...]    add it to a plain git hook (honours core.hooksPath);
                                   --force replaces it (a foreign hook is kept as <hook>.backup)
  --command "<cmd>"                custom hook command
  --doctor                         check installation, config, hooks and CI detection
  --agent-hook claude              block AI agent file edits that add secrets (PreToolUse hook;
                                   blocks too if the scan cannot run, GITLEAKS_SKIP=1 skips it)

Other:
  -q, --quiet  -v, --verbose  --version  --about  --help  --engine-help
  Unknown flags are passed to gitleaks (e.g. --max-target-megabytes 5, --enable-rule aws-access-token).

Environment: GITLEAKS_VERSION, GITLEAKS_BINARY, GITLEAKS_CACHE_DIR, GITLEAKS_DOWNLOAD_BASE_URL,
  GITLEAKS_HTTP_TIMEOUT_MS, GITHUB_TOKEN, HTTPS_PROXY/NO_PROXY, GITLEAKS_NO_CACHE=1,
  GITLEAKS_SKIP=1 (skip a scan or agent hook), GITLEAKS_USE_SYSTEM_BINARY=1, BASE_SHA/HEAD_SHA.

Exit codes: 0 no secrets, 1 secrets found, 2 error.`);

const about = () =>
  out(`gitleaks-secret-scanner v${pkg.version} (MIT), by Vijay Kumar
https://github.com/criisv7/gitleaks-secret-scanner

Runs the Gitleaks engine by Zachary Rice (MIT): https://github.com/gitleaks/gitleaks
This wrapper is not affiliated with or endorsed by the Gitleaks project.`);

const engineInfo = async (config) => {
  const engine = await I.resolveEngine({ version: config.version, binaryPath: config.binaryPath, useSystemBinary: config.useSystemBinary, log: (m) => process.stderr.write(`${m}\n`) });
  out(`Engine version:  ${engine.version || "unknown"}`);
  out(`Binary:          ${engine.binaryPath}`);
  out(`Source:          ${engine.source}`);
  out(`Cache directory: ${C.cacheDir()}`);
  out(`Cached versions: ${I.listCachedVersions().join(", ") || "none"}`);
  return engine;
};

// Describes the engine without any network access (for --version).
const engineVersionOffline = async (config) => {
  const custom = process.env.GITLEAKS_BINARY;
  if (custom) return `${I.engineVersionOf(custom) || "unknown"} (custom binary ${custom})`;
  if (config.useSystemBinary) {
    const found = I.findOnPath("gitleaks");
    return found ? `${I.engineVersionOf(found) || "unknown"} (system PATH)` : "not found on PATH";
  }
  if (config.version === "latest") return "latest (resolved when a scan runs)";
  let v;
  try {
    v = await I.resolveVersion(config.version);
  } catch (e) {
    return e.message;
  }
  if (await I.platformPackageBinary(v, () => {})) return `${v} (platform package)`;
  const cached = await I.verifiedCachedBinary(v);
  if (cached.ok && cached.unverified) return `${v} (cached, NOT verified: GITLEAKS_SKIP_CHECKSUM=1)`;
  return cached.ok ? `${v} (cached, SHA-256 verified)` : `${v} (downloaded and verified on first scan)`;
};

const runEngineCommand = async (config, args) => {
  const engine = await I.resolveEngine({ version: config.version, binaryPath: config.binaryPath, useSystemBinary: config.useSystemBinary, log: (m) => process.stderr.write(`${m}\n`) });
  return new Promise((resolve) => {
    const child = spawn(engine.binaryPath, args, { stdio: "inherit" });
    child.on("error", (err) => {
      process.stderr.write(`Could not start gitleaks: ${err.message}\n`);
      resolve(C.EXIT.ERROR);
    });
    child.on("close", (code) => resolve(code === null ? C.EXIT.ERROR : code));
  });
};

const selectVersion = async () => {
  requireTty("Use --gitleaks-version <version> --install-only instead.");
  const versions = await I.fetchAvailableVersions(20);
  out("\nAvailable gitleaks versions:\n");
  versions.forEach((v, i) => out(`  ${String(i + 1).padStart(2)}. ${v.version}  (${new Date(v.published).toISOString().slice(0, 10)})${v.version === C.DEFAULT_GITLEAKS_VERSION ? "  [default]" : ""}`));
  const n = Number(await ask(`\nSelect 1-${versions.length} (anything else cancels): `));
  if (!Number.isInteger(n) || n < 1 || n > versions.length) {
    out("Cancelled.");
    return;
  }
  const chosen = versions[n - 1].version;
  await I.resolveEngine({ version: chosen, log: out });
  out(`✅ gitleaks ${chosen} installed and verified. Use it with --gitleaks-version ${chosen} or "version": "${chosen}" in .gitleaksrc.`);
};

const fmtMb = (bytes) => `${(bytes / 1048576).toFixed(1)} MB`;

const manageVersions = async ({ keep } = {}) => {
  const versions = I.listCachedVersions();
  if (versions.length === 0) {
    out("No cached gitleaks versions.");
    return;
  }
  out(`Cached gitleaks versions in ${C.cacheDir()}:`);
  versions.forEach((v) => out(`  ${v.padEnd(10)} ${fmtMb(I.cachedVersionSize(v))}`));
  let keepCount = keep;
  if (keepCount === undefined) {
    if (!process.stdin.isTTY || versions.length < 2) return;
    const answer = await ask(`Keep how many of the newest versions? [${versions.length}]: `);
    keepCount = answer === "" ? versions.length : Number(answer);
    if (!Number.isInteger(keepCount) || keepCount < 0) throw new UserError("Please enter a whole number.");
  }
  const removed = versions.slice(keepCount).filter((v) => I.removeCachedVersion(v));
  out(removed.length ? `✅ Removed: ${removed.join(", ")}` : "Nothing removed.");
};

const cleanAll = async ({ yes } = {}) => {
  const root = C.cacheDir();
  I.cleanTempDirs(0); // leftovers from interrupted downloads
  const versions = I.listCachedVersions();
  if (!fs.existsSync(root) || versions.length === 0) {
    out("No cached gitleaks versions.");
    return;
  }
  if (!yes) {
    requireTty("Re-run with --yes to delete without a prompt.");
    const answer = (await ask(`Delete ${versions.length} cached version(s) in ${root}? [y/N]: `)).toLowerCase();
    if (answer !== "y" && answer !== "yes") {
      out("Cancelled.");
      return;
    }
  }
  versions.forEach((v) => I.removeCachedVersion(v));
  out(`✅ Deleted ${versions.length} cached version(s).`);
};

const doctor = async (config, { cwd = process.cwd() } = {}) => {
  const p = paint(process.stdout);
  let failures = 0;
  const ok = (label, detail) => out(`${p.green("✔")} ${label}${detail ? p.dim(`  ${detail}`) : ""}`);
  const warn = (label, detail) => out(`${p.yellow("!")} ${label}${detail ? p.dim(`  ${detail}`) : ""}`);
  const bad = (label, detail) => {
    failures++;
    out(`${p.red("✖")} ${label}${detail ? p.dim(`  ${detail}`) : ""}`);
  };

  out(p.bold(`gitleaks-secret-scanner v${pkg.version} doctor\n`));
  const [major] = process.versions.node.split(".").map(Number);
  (major >= 18 ? ok : bad)(`Node.js ${process.versions.node}`, `${process.platform}/${process.arch}`);

  const gitVersion = G.tryGit(["--version"]);
  gitVersion ? ok(gitVersion.trim()) : bad("git not found on PATH");

  let root = null;
  try {
    root = G.repoRoot(cwd);
    ok("Git repository", root);
  } catch {
    warn("Not inside a git repository", "scans need one");
  }

  let engine = null;
  try {
    engine = await I.resolveEngine({ version: config.version, binaryPath: config.binaryPath, useSystemBinary: config.useSystemBinary, log: () => {} });
    const verified = ["cache", "download", "platform package"].includes(engine.source);
    ok(`gitleaks ${engine.version || "unknown"} (${engine.source})`, `${engine.binaryPath}${verified ? ", SHA-256 verified" : ""}`);
    if (engine.version && engine.version !== C.DEFAULT_GITLEAKS_VERSION && verified) warn(`Pinned to gitleaks ${engine.version}`, `this release's default is ${C.DEFAULT_GITLEAKS_VERSION}`);
  } catch (err) {
    bad("gitleaks engine unavailable", err.message);
  }

  try {
    fs.mkdirSync(C.cacheDir(), { recursive: true });
    fs.accessSync(C.cacheDir(), fs.constants.W_OK);
    ok("Cache directory writable", C.cacheDir());
  } catch (err) {
    bad("Cache directory not writable", `${C.cacheDir()} (${err.code || err.message}); set GITLEAKS_CACHE_DIR`);
  }

  // Errors that every scan stops on (exit 2); --doctor only warned and dropped the key, so count them here.
  for (const e of config.configErrors || []) bad("Scanner config invalid (scans stop with exit 2)", e);

  if (root) {
    let configPath = null;
    let configFailed = false;
    try {
      configPath = findConfig(root, config.configPath);
    } catch (err) {
      configFailed = true;
      bad("Config file", err.message);
    }
    if (configPath && engine) {
      const empty = makeTempDir("doctor");
      try {
        // From the repo root, as scans run, so relative extend paths resolve.
        await runEngine({ binaryPath: engine.binaryPath, version: engine.version, target: { type: "dir", path: empty }, cwd: root, configPath });
        ok("Config file is valid", path.relative(root, configPath) || configPath);
      } catch (err) {
        bad("Config file rejected by gitleaks", err.message.split("\n").slice(0, 3).join(" "));
      } finally {
        removeDir(empty);
      }
    } else if (!configPath && !configFailed) {
      // findConfig leaves GITLEAKS_CONFIG(_TOML) to the engine: check what scans will really load.
      const envName = ["GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"].find((k) => process.env[k]);
      if (!envName) {
        if (!(config.configErrors || []).length) ok("Config", "gitleaks default rules (run --init to customise)");
      }
      else if (engine) {
        const empty = makeTempDir("doctor");
        try {
          const file = portableConfig(dirConfigText(null, root), root, empty);
          const target = path.join(empty, "empty");
          fs.mkdirSync(target);
          await runEngine({ binaryPath: engine.binaryPath, version: engine.version, target: { type: "dir", path: target }, cwd: root, configPath: file });
          ok(`Config from ${envName} is valid`, envName === "GITLEAKS_CONFIG" ? process.env.GITLEAKS_CONFIG : "inline TOML");
        } catch (err) {
          bad(`Config from ${envName} rejected`, err.message.split("\n").slice(0, 3).join(" "));
        } finally {
          removeDir(empty);
        }
      }
    }
    const ignores = loadIgnoreEntries(root, config.ignorePath);
    ok(".gitleaksignore", ignores.length ? `${ignores.length} fingerprint(s)` : "none");

    const hooks = findInstalledHooks(root);
    hooks.found.length
      ? ok("Git hook installed", hooks.found.map((f) => path.relative(root, f)).join(", "))
      : warn("No git hook runs the scanner", "run --setup-husky or --setup-git-hook");
  }

  if (process.env.CI) {
    const ci = detectCi({ base: config.base, head: config.head });
    ci.base || ci.baseRef
      ? ok(`CI detected: ${ci.provider} (${ci.kind})`, `base ${ci.base || `origin/${ci.baseRef}`}, head ${ci.head || "HEAD"}`)
      : warn(`CI detected: ${ci.provider}`, "no base commit found for --diff-mode ci; set BASE_SHA");
  }
  try {
    const proxy = envProxyFor(new URL(C.downloadBaseUrl()));
    if (proxy) ok("Proxy", `${proxy.protocol}//${proxy.host}`);
  } catch (e) {
    bad("Proxy", e.message);
  }
  if (process.env.GITLEAKS_DOWNLOAD_BASE_URL) ok("Download mirror", redactUrl(C.downloadBaseUrl()));
  if (process.env.GITLEAKS_SKIP_CHECKSUM === "1") warn("GITLEAKS_SKIP_CHECKSUM=1", "downloads are not verified");

  out(failures ? p.red(`\n${failures} problem(s) found.`) : p.green("\nAll checks passed."));
  return failures ? C.EXIT.ERROR : C.EXIT.CLEAN;
};

module.exports = { init, help, about, engineInfo, engineVersionOffline, runEngineCommand, selectVersion, manageVersions, cleanAll, doctor };
