"use strict";

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const G = require("./git");
const { HOOK_MARKER } = require("./constants");
const { toPosix, UserError, realish } = require("./util");
const pkg = require("../package.json");

const HELP_URL = "https://github.com/criisv7/gitleaks-secret-scanner#gui-git-clients";

// True when the project lists or has installed this package, so npx finds it in node_modules/.bin.
const isLocalDependency = (projectDir) => {
  if (!projectDir) return false;
  if (fs.existsSync(path.join(projectDir, "node_modules", pkg.name, "package.json"))) return true;
  try {
    const p = JSON.parse(fs.readFileSync(path.join(projectDir, "package.json"), "utf8"));
    return ["dependencies", "devDependencies", "optionalDependencies"].some((k) => p[k] && p[k][pkg.name]);
  } catch {
    return false;
  }
};

// Never a bare `npx gitleaks-secret-scanner`: when the package is missing, npx would silently fetch whatever npm's
// "latest" is. A local dependency fails closed once uninstalled; anywhere else this exact version is pinned.
const scannerCommand = (projectDir) => (isLocalDependency(projectDir) ? `npx --no-install ${pkg.name}` : `npx --yes ${pkg.name}@${pkg.version}`);

const defaultCommand = (hook, projectDir) => `${scannerCommand(projectDir)}${hook === "pre-push" ? " --diff-mode push" : ""}`;

// Fails closed with a clear message when a GUI git client runs hooks without node on PATH.
const npxGuard = `command -v npx >/dev/null 2>&1 || { echo "gitleaks-secret-scanner: npx not found on PATH, cannot scan for secrets. See ${HELP_URL}" >&2; exit 1; }`;

// A subshell, so the cd never changes the folder of commands after the block (it can sit in the middle of a hook).
const hookBlock = (command, cdPath) => {
  const lines = [HOOK_MARKER];
  if (/^\s*npx\s/.test(command)) lines.push(npxGuard);
  lines.push(cdPath ? `(cd "${cdPath}" && ${command})` : command);
  return lines.join("\n") + "\n";
};

// Paths go inside "..." in sh and cmd scripts: refuse characters those would expand or end the quote on.
const UNQUOTABLE_RE = /["$`%\\\n\r]/;
const assertQuotable = (p) => {
  if (UNQUOTABLE_RE.test(p)) throw new UserError(`Cannot write a hook for the folder "${p}": its name contains a quote, $, %, backtick, backslash or newline.`, "Rename the folder, or use --setup-git-hook from the repository root.");
  return p;
};

// The block's lines with the indentation of the line they replace (inside if/then/fi, a function, ...).
const indented = (block, like) => block.replace(/\n$/, "").split("\n").map((b) => /^\s*/.exec(like)[0] + b);

// Replaces the scanner's own block (marker, npx guard, command line) in place; null if the hook has no marker.
const replaceOwnBlock = (content, block) => {
  const lines = content.split("\n");
  const i = lines.findIndex((l) => l.trim() === HOOK_MARKER);
  if (i < 0) return null;
  let n = 1;
  if (lines[i + n] && lines[i + n].trimStart().startsWith("command -v npx")) n++;
  if (i + n < lines.length) n++;
  lines.splice(i, n, ...indented(block, lines[i]));
  return lines.join("\n").replace(/\n*$/, "\n");
};

// The scanner command, with or without npx and npx options (`npx --no-install gitleaks-secret-scanner`).
const SCANNER_LINE = String.raw`^\s*(npx\s+(-[\w=-]+\s+)*)?gitleaks-secret-scanner\b`;

const alreadyConfigured = (content) => content.includes(HOOK_MARKER) || new RegExp(SCANNER_LINE, "m").test(content);

const detectPackageManager = (dir) => {
  if (fs.existsSync(path.join(dir, "pnpm-lock.yaml"))) return { name: "pnpm", args: ["add", "-D", "husky"] };
  if (fs.existsSync(path.join(dir, "yarn.lock"))) return { name: "yarn", args: ["add", "-D", "husky"] };
  if (fs.existsSync(path.join(dir, "bun.lockb")) || fs.existsSync(path.join(dir, "bun.lock"))) return { name: "bun", args: ["add", "-d", "husky"] };
  return { name: "npm", args: ["install", "--save-dev", "husky"] };
};

const isPnp = (...dirs) => dirs.some((d) => fs.existsSync(path.join(d, ".pnp.cjs")) || fs.existsSync(path.join(d, ".pnp.js")));

// husky's package folder: node_modules, or (run through yarn under Plug'n'Play) wherever the PnP resolver puts it.
const huskyPkgDir = (projectDir) => {
  const local = path.join(projectDir, "node_modules", "husky");
  if (fs.existsSync(path.join(local, "package.json")) || !process.versions.pnp) return local;
  try {
    return path.dirname(require.resolve("husky/package.json", { paths: [projectDir] }));
  } catch {
    return local;
  }
};

const installedHuskyVersion = (projectDir) => {
  try {
    return JSON.parse(fs.readFileSync(path.join(huskyPkgDir(projectDir), "package.json"), "utf8")).version;
  } catch {
    return null;
  }
};

const huskyBin = (projectDir) => path.join(projectDir, "node_modules", ".bin", process.platform === "win32" ? "husky.cmd" : "husky");

// Runs `husky [dir]` from `cwd`. Through husky's JS entry with this node when its package names one: no shell, so
// paths with spaces work on Windows (husky.cmd needs cmd.exe, which splits unquoted paths).
const runHusky = (projectDir, args, cwd) => {
  const pkgDir = huskyPkgDir(projectDir);
  let entry = null;
  try {
    const { bin } = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
    const rel = typeof bin === "string" ? bin : bin && bin.husky;
    if (rel && fs.existsSync(path.join(pkgDir, rel))) entry = path.join(pkgDir, rel);
  } catch {}
  if (entry) return execFileSync(process.execPath, [entry, ...args], { cwd, stdio: "pipe" });
  if (process.platform !== "win32") return execFileSync(huskyBin(projectDir), args, { cwd, stdio: "pipe" });
  // cmd.exe fallback: quote the program and each argument (assertQuotable keeps quotes out of them).
  return execFileSync(`"${huskyBin(projectDir)}"`, args.map((a) => `"${a}"`), { cwd, stdio: "pipe", shell: true });
};

// A 2.x hook: the scanner line without this version's marker block (and 2.x's comment above it).
const LEGACY_LINE_RE = new RegExp(SCANNER_LINE);
const LEGACY_COMMENT_RE = /^\s*#\s*Gitleaks secret scanning\s*$/i;

// Rewrites a 2.x hook's scanner line in place (same position and indentation) as this version's block, keeping its
// arguments and every other line; a bare `npx gitleaks-secret-scanner` gets the safe npx form.
const upgradeLegacyHook = (file, command, cdPath, projectDir) => {
  if (!fs.existsSync(file)) return null;
  const content = fs.readFileSync(file, "utf8");
  if (content.includes(HOOK_MARKER)) return null;
  const lines = content.split("\n");
  if (!lines.some((l) => LEGACY_LINE_RE.test(l))) return null;
  const out = [];
  lines.forEach((l, i) => {
    if (LEGACY_COMMENT_RE.test(l) && LEGACY_LINE_RE.test(lines[i + 1] || "")) return;
    if (!LEGACY_LINE_RE.test(l)) return out.push(l);
    const cmd = command || l.trim().replace(/^npx\s+gitleaks-secret-scanner\b/, () => scannerCommand(projectDir));
    out.push(...indented(hookBlock(cmd, cdPath), l));
  });
  fs.writeFileSync(file, out.join("\n"), { mode: 0o755 });
  fs.chmodSync(file, 0o755);
  return "replaced";
};

const writeHookFile = (file, block, { shebang, replace = false }) => {
  if (fs.existsSync(file)) {
    const content = fs.readFileSync(file, "utf8");
    if (alreadyConfigured(content)) {
      const replaced = replace ? replaceOwnBlock(content, block) : null;
      const next = replaced === null ? content : replaced;
      if (next === content) return "unchanged";
      fs.writeFileSync(file, next, { mode: 0o755 });
      fs.chmodSync(file, 0o755);
      return "replaced";
    }
    fs.writeFileSync(file, `${content}${content.endsWith("\n") ? "" : "\n"}\n${block}`, { mode: 0o755 });
    fs.chmodSync(file, 0o755);
    return "appended";
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `${shebang ? "#!/bin/sh\n" : ""}${block}`, { mode: 0o755 });
  fs.chmodSync(file, 0o755);
  return "created";
};

/**
 * Sets up husky (v9+) and adds the scanner to a husky hook.
 * Works when package.json lives in a sub-folder of the git repository (monorepos).
 */
const setupHusky = ({ hook = "pre-commit", command, cwd = process.cwd(), log = console.log, install = true, force = false } = {}) => {
  const root = G.repoRoot(cwd);
  const projectDir = path.resolve(cwd);
  const pkgPath = path.join(projectDir, "package.json");
  if (!fs.existsSync(pkgPath)) throw new UserError("No package.json in the current directory.", "Run --setup-husky from your npm project folder, or use --setup-git-hook.");

  let version = installedHuskyVersion(projectDir);
  if (!version && install) {
    const pm = detectPackageManager(projectDir);
    log(`Installing husky with ${pm.name}...`);
    try {
      execFileSync(pm.name, pm.args, { cwd: projectDir, stdio: "inherit", shell: process.platform === "win32" });
    } catch (err) {
      throw new UserError(`Could not install husky: ${err.message}`, `Install it yourself (${pm.name} ${pm.args.join(" ")}) and re-run --setup-husky.`);
    }
    version = installedHuskyVersion(projectDir);
  }
  if (!version && isPnp(projectDir, root)) {
    throw new UserError("husky is not in node_modules: this is a Yarn Plug'n'Play project.", 'Set nodeLinker: node-modules in .yarnrc.yml and run yarn install (npx and git hooks need node_modules/.bin), then re-run --setup-husky. Or use --setup-git-hook --command "yarn gitleaks-secret-scanner".');
  }
  if (!version) {
    const pm = detectPackageManager(projectDir);
    throw new UserError("husky is not installed.", `Install husky (${pm.name} ${pm.args.join(" ")}) and re-run --setup-husky.`);
  }
  if (Number(version.split(".")[0]) < 9) {
    throw new UserError(`husky ${version} is installed; gitleaks-secret-scanner 3.x supports husky 9+.`, "Upgrade husky (npm install --save-dev husky@latest), or use --setup-git-hook.");
  }

  // Real paths on both sides: Windows can name one folder by its 8.3 short name and its long name.
  const relProject = assertQuotable(toPosix(path.relative(realish(root), realish(projectDir))));
  const huskyDir = relProject ? `${relProject}/.husky` : ".husky";
  const relRoot = relProject ? toPosix(path.relative(realish(projectDir), realish(root))) : "";

  // `husky [dir]` must run from the repository root; it sets core.hooksPath.
  runHusky(projectDir, relProject ? [huskyDir] : [], root);

  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  // Quoted: npm runs scripts with sh (POSIX) or cmd.exe (Windows), and both split unquoted paths on spaces.
  const prepare = relProject ? `cd "${relRoot}" && husky "${huskyDir}"` : "husky";
  pkg.scripts = pkg.scripts || {};
  if (!pkg.scripts.prepare || !pkg.scripts.prepare.includes("husky")) {
    pkg.scripts.prepare = pkg.scripts.prepare ? `${pkg.scripts.prepare} && ${prepare}` : prepare;
    fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n");
    log(`Added "prepare": "${pkg.scripts.prepare}" to package.json.`);
  }

  const hookFile = path.join(projectDir, ".husky", hook);
  const status =
    upgradeLegacyHook(hookFile, command, relProject || null, projectDir) ||
    writeHookFile(hookFile, hookBlock(command || defaultCommand(hook, projectDir), relProject || null), { shebang: false, replace: force });
  log(`${status === "unchanged" ? "Already configured" : status === "created" ? "Created" : "Updated"}: ${toPosix(path.relative(projectDir, hookFile))} (husky ${version})`);
  return { hookFile, status, huskyVersion: version };
};

// The hooks folder git really runs: honours core.hooksPath (~, relative paths) and worktrees.
const hooksDirOf = (root) => G.gitPath("hooks", root);

/** Writes a plain git hook (no husky, works for any language). */
const setupGitHook = ({ hook = "pre-commit", command, cwd = process.cwd(), force = false, log = console.log } = {}) => {
  const root = G.repoRoot(cwd);
  const hooksPathCfg = (G.tryGit(["config", "--get", "core.hooksPath"], { cwd: root }) || "").trim();
  if (hooksPathCfg && /\.husky/.test(hooksPathCfg)) {
    throw new UserError(`This repository uses husky (core.hooksPath=${hooksPathCfg}).`, "Use --setup-husky instead, so husky does not overwrite the hook.");
  }
  const hookFile = path.join(hooksDirOf(root), hook);
  // From a sub-folder npm project (monorepo), git still runs the hook from the root: cd to where the package is installed.
  const here = path.resolve(cwd);
  const projectDir = fs.existsSync(path.join(here, "package.json")) ? here : root;
  const rel = toPosix(path.relative(realish(root), realish(projectDir)));
  const cdPath = rel && !rel.startsWith("..") ? assertQuotable(rel) : null;
  const block = hookBlock(command || defaultCommand(hook, projectDir), cdPath);
  const existing = fs.existsSync(hookFile) ? fs.readFileSync(hookFile, "utf8") : null;
  // A 2.x hook (the scanner line, no marker) with --force: only the scanner's line is rewritten, the rest keeps running.
  if (existing !== null && force && !existing.includes(HOOK_MARKER) && alreadyConfigured(existing)) {
    upgradeLegacyHook(hookFile, command, cdPath, projectDir);
    log(`Updated: ${hookFile}`);
    return { hookFile, status: "replaced" };
  }
  // A foreign hook is backed up first.
  if (existing !== null && !alreadyConfigured(existing)) {
    if (!force) {
      throw new UserError(`${hookFile} already exists and was not created by gitleaks-secret-scanner.`, "Add the scanner command to it yourself, or re-run with --force (the old hook is saved as <hook>.backup).");
    }
    // Never overwrite an earlier backup: the first one may be the user's original hook.
    let backup = `${hookFile}.backup`;
    for (let n = 1; fs.existsSync(backup); n++) backup = `${hookFile}.backup.${n}`;
    fs.renameSync(hookFile, backup);
    log(`Saved the existing hook as ${path.basename(backup)}.`);
  }
  const status = writeHookFile(hookFile, block, { shebang: true, replace: force });
  log(`${{ unchanged: "Already configured", replaced: "Updated" }[status] || "Created"}: ${hookFile}`);
  return { hookFile, status };
};

/** Lists hook files that run the scanner, for `--doctor`. */
const findInstalledHooks = (root) => {
  const hooksPathCfg = (G.tryGit(["config", "--get", "core.hooksPath"], { cwd: root }) || "").trim();
  // Only the folder git runs hooks from counts; a hook left in .git/hooks under core.hooksPath never runs.
  const active = hooksDirOf(root);
  const dirs = new Set([active]);
  if (path.basename(active) === "_") dirs.add(path.dirname(active)); // husky v9: .husky/_ wraps .husky/<hook>
  const found = [];
  for (const dir of dirs) {
    for (const hook of ["pre-commit", "pre-push"]) {
      const f = path.join(dir, hook);
      if (fs.existsSync(f) && alreadyConfigured(fs.readFileSync(f, "utf8"))) found.push(f);
    }
  }
  return { found, hooksPath: hooksPathCfg || null };
};

module.exports = { setupHusky, setupGitHook, findInstalledHooks, hookBlock, defaultCommand, scannerCommand, detectPackageManager, alreadyConfigured };
