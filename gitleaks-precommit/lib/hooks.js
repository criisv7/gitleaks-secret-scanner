"use strict";

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const G = require("./git");
const { HOOK_MARKER } = require("./constants");
const { toPosix, UserError, realish, isWithin } = require("./util");
const { inGitDir } = require("./config");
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

// git passes pre-push hooks the remote's name as $1: only commits that remote lacks are scanned.
const defaultCommand = (hook, projectDir) => (hook === "pre-push" ? `GITLEAKS_PUSH_REMOTE="$1" ${scannerCommand(projectDir)} --diff-mode push` : scannerCommand(projectDir));

// Fails closed with a clear message when a GUI git client runs hooks without node on PATH.
const npxGuard = `command -v npx >/dev/null 2>&1 || { echo "gitleaks-secret-scanner: npx not found on PATH, cannot scan for secrets. See ${HELP_URL}" >&2; exit 1; }`;

// Leading VAR=value assignments, and npx with its options (-p/--package take a value).
const ENV_PREFIX = String.raw`(?:[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|[^\s"'])*\s+)*`;
const NPX_PREFIX = String.raw`npx\s+(?:(?:-p|--package|--prefix)(?:=\S+|\s+(?:"[^"]*"|\S+))\s+|-[\w=-]+\s+)*`;
const NPX_COMMAND_RE = new RegExp(String.raw`^\s*${ENV_PREFIX}npx\s`);

// A subshell, so the cd never changes the folder of commands after the block (it can sit in the middle of a hook).
const hookBlock = (command, cdPath) => {
  const lines = [HOOK_MARKER];
  if (NPX_COMMAND_RE.test(command)) lines.push(npxGuard);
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

// The scanner command, with or without env assignments, npx and npx options (`npx --no-install gitleaks-secret-scanner`).
const SCANNER_LINE = String.raw`^\s*${ENV_PREFIX}(${NPX_PREFIX})?gitleaks-secret-scanner(?=$|[\s@|&;<>()])`;

// Where a command's own words end: the first unquoted |, &, ;, an unbalanced ), a # starting a word or a trailing \
// (redirections such as 2>&1, quotes, $(...) and backticks belong to the words).
const wordsEnd = (s) => {
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "\\") {
      if (i === s.length - 1) return i;
      i++;
    } else if (c === "'" || c === "`") {
      const j = s.indexOf(c, i + 1);
      if (j < 0) return s.length;
      i = j;
    } else if (c === '"') {
      for (i++; i < s.length && s[i] !== '"'; i += s[i] === "\\" ? 2 : 1);
    } else if (c === "(") depth++;
    else if (c === ")") {
      if (depth === 0) return i;
      depth--;
    } else if (depth > 0) continue;
    else if (c === ";" || c === "|" || (c === "#" && (i === 0 || /\s/.test(s[i - 1])))) return i;
    else if (c === "&" && !/[<>]/.test(s[i - 1] || "") && s[i + 1] !== ">") return i;
  }
  return s.length;
};

// The text after a command's own words, with its leading whitespace (` && npx lint-staged`, ` || exit 1`).
const tailOf = (s) => {
  let a = wordsEnd(s);
  while (a > 0 && /\s/.test(s[a - 1])) a--;
  return s.slice(a);
};

// lines[i] with the backslash-continued lines after it joined on (sh drops each backslash-newline), and how many it used.
const logicalLine = (lines, i) => {
  let text = lines[i];
  let n = 1;
  while (continues(text) && i + n < lines.length) text = text.slice(0, -1) + lines[i + n++];
  return [text, n];
};

// True when sh joins the next line on: a trailing backslash outside single quotes and comments.
const continues = (s) => {
  let quote = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote === "'") {
      if (c === "'") quote = null;
    } else if (c === "\\") {
      if (i === s.length - 1) return true;
      i++;
    } else if (quote) {
      if (c === quote) quote = null;
    } else if (c === "'" || c === '"' || c === "`") quote = c;
    else if (c === "#" && (i === 0 || /\s/.test(s[i - 1]))) return false;
  }
  return false;
};

// Hook text with LF line ends, and a writer that restores CRLF if the file used it (Windows checkouts).
const lf = (text) => ({ text: text.replace(/\r\n/g, "\n"), back: text.includes("\r\n") ? (t) => t.replace(/\r?\n/g, "\r\n") : (t) => t });

// Replaces the scanner's own block (marker, npx guard, command line) in place, keeping any shell tail after the scanner
// command (`&& npx lint-staged`, `|| exit 1`); null if the hook has no marker.
const replaceOwnBlock = (content, block) => {
  const { text, back } = lf(content);
  const lines = text.split("\n");
  const i = lines.findIndex((l) => l.trim() === HOOK_MARKER);
  if (i < 0) return null;
  let n = 1;
  if (lines[i + n] && lines[i + n].trimStart().startsWith("command -v npx")) n++;
  let tail = "";
  if (i + n < lines.length) {
    const [cmd, used] = logicalLine(lines, i + n);
    n += used;
    // Only a command this tool wrote (the scanner, or its cd subshell) is split; anything else is replaced whole.
    if (/^\s*\(/.test(cmd) || new RegExp(SCANNER_LINE).test(cmd)) tail = tailOf(cmd);
  }
  const next = indented(block, lines[i]);
  next[next.length - 1] += tail;
  lines.splice(i, n, ...next);
  return back(lines.join("\n").replace(/\n*$/, "\n"));
};

// The marker as a whole line (as replaceOwnBlock finds it): a comment that merely starts with it does not count.
const hasMarker = (content) => content.split("\n").some((l) => l.trim() === HOOK_MARKER);

const alreadyConfigured = (content) => hasMarker(content) || new RegExp(SCANNER_LINE, "m").test(content);

const detectPackageManager = (dir) => {
  if (fs.existsSync(path.join(dir, "pnpm-lock.yaml"))) return { name: "pnpm", args: ["add", "-D", "husky"] };
  if (fs.existsSync(path.join(dir, "yarn.lock"))) return { name: "yarn", args: ["add", "-D", "husky"] };
  if (fs.existsSync(path.join(dir, "bun.lockb")) || fs.existsSync(path.join(dir, "bun.lock"))) return { name: "bun", args: ["add", "-d", "husky"] };
  return { name: "npm", args: ["install", "--save-dev", "husky"] };
};

const isPnp = (...dirs) => dirs.some((d) => fs.existsSync(path.join(d, ".pnp.cjs")) || fs.existsSync(path.join(d, ".pnp.js")));

// husky's package folder: node_modules, a workspace root's node_modules inside the repository (hoisted), or
// (run through yarn under Plug'n'Play) wherever the PnP resolver puts it.
const huskyPkgDir = (projectDir, root = projectDir) => {
  const local = path.join(projectDir, "node_modules", "husky");
  if (fs.existsSync(path.join(local, "package.json"))) return local;
  try {
    const dir = path.dirname(require.resolve("husky/package.json", { paths: [projectDir] }));
    if (process.versions.pnp || isWithin(root, dir)) return dir;
  } catch {}
  return local;
};

const installedHuskyVersion = (projectDir, root) => {
  try {
    return JSON.parse(fs.readFileSync(path.join(huskyPkgDir(projectDir, root), "package.json"), "utf8")).version;
  } catch {
    return null;
  }
};

const huskyBin = (projectDir) => path.join(projectDir, "node_modules", ".bin", process.platform === "win32" ? "husky.cmd" : "husky");

// Runs `husky [dir]` from `cwd`. Through husky's JS entry with this node when its package names one: no shell, so
// paths with spaces work on Windows (husky.cmd needs cmd.exe, which splits unquoted paths).
const runHusky = (projectDir, args, cwd) => {
  const pkgDir = huskyPkgDir(projectDir, cwd);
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

// A 2.x line: env assignments, the package spec (npx, its options, an optional @version), then the rest of the line.
const LEGACY_PARTS_RE = new RegExp(String.raw`^(\s*)(${ENV_PREFIX})(${NPX_PREFIX})?gitleaks-secret-scanner(?:@[^\s|&;<>()]*)?(?=$|[\s|&;<>()])(.*)$`);

// One 2.x scanner line (continuations joined) as this version's block: only the package spec is swapped, and the
// scanner's arguments and shell tail keep their exact text and folder (git runs hooks from the root, so they are
// root-relative): a sub-folder install is reached with npx --prefix, never a cd.
const upgradeLine = (line, command, cdPath, projectDir) => {
  const m = LEGACY_PARTS_RE.exec(line);
  if (!m) throw new UserError(`Cannot upgrade the hook line "${line.trim()}".`, "Change it to `npx gitleaks-secret-scanner` (other commands on their own lines), then re-run the setup.");
  const [, , env, npx, rest] = m;
  const tail = tailOf(rest);
  const args = rest.slice(0, rest.length - tail.length);
  const scanner = !npx ? pkg.name : cdPath && isLocalDependency(projectDir) ? `npx --prefix "${cdPath}" --no-install ${pkg.name}` : scannerCommand(projectDir);
  const block = indented(command ? hookBlock(`${env}${command}`, cdPath) : hookBlock(`${env}${scanner}${args}`, null), line);
  block[block.length - 1] += tail;
  return block;
};

// Rewrites a 2.x hook's scanner line in place (same position and indentation) as this version's block, keeping its
// arguments, its shell operators and every other line; an npx line gets the safe npx form.
const upgradeLegacyHook = (file, command, cdPath, projectDir, within) => {
  if (!fs.existsSync(file)) return null;
  const { text, back } = lf(fs.readFileSync(file, "utf8"));
  if (hasMarker(text)) return null;
  const lines = text.split("\n");
  if (!lines.some((l) => LEGACY_LINE_RE.test(l))) return null;
  assertHookTarget(file, within);
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    if (LEGACY_COMMENT_RE.test(lines[i]) && LEGACY_LINE_RE.test(lines[i + 1] || "")) continue;
    if (!LEGACY_LINE_RE.test(lines[i])) {
      out.push(lines[i]);
      continue;
    }
    // Continued arguments are joined on, so the whole command is rewritten as one line.
    const [line, used] = logicalLine(lines, i);
    i += used - 1;
    out.push(...upgradeLine(line, command, cdPath, projectDir));
  }
  fs.writeFileSync(file, back(out.join("\n")));
  makeExecutable(file);
  return "replaced";
};

// Adds execute bits where read bits are set (a 600 file becomes 700): never widens who can read the file.
const makeExecutable = (file) => {
  const mode = fs.statSync(file).mode & 0o777;
  fs.chmodSync(file, mode | ((mode & 0o444) >> 2));
};

// within (husky: hook files come from the repository): refuse a symlink, or a symlinked folder, that leads outside it.
const assertHookTarget = (file, within) => {
  if (!within) return;
  let link = false;
  try {
    link = fs.lstatSync(file).isSymbolicLink();
  } catch {}
  let real = null;
  try {
    real = link ? fs.realpathSync.native(file) : null;
  } catch {}
  if ((link && !real) || !isWithin(within, real || file)) {
    throw new UserError(`Refusing to write ${file}: it is a symlink (or in a symlinked folder) that points outside the repository.`, "Replace it with a regular file, then re-run the setup.");
  }
  if (inGitDir(within, real || file)) {
    throw new UserError(`Refusing to write ${file}: it is a symlink (or in a symlinked folder) that points into the git directory.`, "Replace it with a regular file, then re-run the setup.");
  }
};

// A top-level line that ends the hook: exit, or exec of a command (exec with only redirections keeps the shell going).
const ENDS_HOOK_RE = /^(exit(\s|;|$)|exec\s+(?![0-9]*[<>])\S)/;

// The block at the end of the hook, or before its first top-level exit/exec, which would stop the shell before it.
const insertBlock = (content, block) => {
  const { text, back } = lf(content);
  const lines = text.split("\n");
  const at = lines.findIndex((l) => ENDS_HOOK_RE.test(l));
  if (at < 0) return back(`${text}${text.endsWith("\n") ? "" : "\n"}\n${block}`);
  lines.splice(at, 0, ...block.replace(/\n$/, "").split("\n"), "");
  return back(lines.join("\n"));
};

const writeHookFile = (file, block, { shebang, replace = false, within = null }) => {
  assertHookTarget(file, within);
  if (fs.existsSync(file)) {
    const content = fs.readFileSync(file, "utf8");
    if (alreadyConfigured(content)) {
      const replaced = replace ? replaceOwnBlock(content, block) : null;
      const next = replaced === null ? content : replaced;
      if (next === content) return "unchanged";
      fs.writeFileSync(file, next);
      makeExecutable(file);
      return "replaced";
    }
    fs.writeFileSync(file, insertBlock(content, block));
    makeExecutable(file);
    return "appended";
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  assertHookTarget(file, within);
  fs.writeFileSync(file, `${shebang ? "#!/bin/sh\n" : ""}${block}`, { mode: 0o755, flag: within ? "wx" : "w" });
  fs.chmodSync(file, 0o755);
  return "created";
};

// husky's generated folder: .../_ holding its `h` runner (9.x) or husky.sh (8.x), or any path naming .husky.
const isHuskyDir = (cfg, dir) => /\.husky/.test(cfg) || (path.basename(dir) === "_" && ["h", "husky.sh"].some((f) => fs.existsSync(path.join(dir, f))));

// A hook that only runs the scanner (shebang, comments, the npx guard, scanner commands with at most `|| exit 1`).
const onlyScanner = (content) =>
  content.split(/\r?\n/).every((l) => {
    const t = l.trim();
    if (!t || t.startsWith("#") || t.startsWith("command -v npx")) return true;
    return new RegExp(SCANNER_LINE).test(t.replace(/^\(cd "[^"]*" && /, "")) && /^\s*(\|\|\s*exit(\s+\d+)?\s*)?$/.test(tailOf(t));
  });

// Hooks git runs today that husky's core.hooksPath would silently stop: everything in the active hooks folder (another
// husky folder's own hooks included) except samples, backups, and a scanner-only hook that husky will run as well.
const hooksHuskyWouldHide = (root, huskyDir, hook, projectHusky) => {
  const cfg = (G.tryGit(["config", "--get", "core.hooksPath"], { cwd: root }) || "").trim();
  let dir = hooksDirOf(root);
  if (isHuskyDir(cfg, dir)) {
    if (realish(path.resolve(root, dir)) === realish(path.resolve(root, huskyDir, "_"))) return [];
    // husky 4-8 (core.hooksPath=.husky): husky 9 runs those same files through .husky/_.
    if (realish(path.resolve(root, dir)) === realish(projectHusky)) return [];
    if (path.basename(dir) === "_") dir = path.dirname(dir);
  }
  const huskyRuns = (n) => {
    try {
      return n === hook || alreadyConfigured(fs.readFileSync(path.join(projectHusky, n), "utf8"));
    } catch {
      return false;
    }
  };
  let names = [];
  try {
    names = fs.readdirSync(dir);
  } catch {
    return [];
  }
  return names
    .filter((n) => !n.startsWith(".") && !n.endsWith(".sample") && !/\.backup(\.\d+)?$/.test(n))
    .filter((n) => {
      const f = path.join(dir, n);
      try {
        return fs.statSync(f).isFile() && !(huskyRuns(n) && onlyScanner(fs.readFileSync(f, "utf8")));
      } catch {
        return false;
      }
    })
    .map((n) => path.join(dir, n));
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

  // Real paths on both sides: Windows can name one folder by its 8.3 short name and its long name.
  const relProject = assertQuotable(toPosix(path.relative(realish(root), realish(projectDir))));
  const huskyDir = relProject ? `${relProject}/.husky` : ".husky";
  const relRoot = relProject ? toPosix(path.relative(realish(projectDir), realish(root))) : "";
  // Before husky runs: it writes into .husky/_, so a .husky symlinked out of the repository (or into .git) is refused first.
  for (const p of [".husky", ".husky/_", `.husky/${hook}`]) assertHookTarget(path.join(projectDir, p), root);
  // husky writes h, husky.sh, .gitignore and a file per hook name in .husky/_, following symlinks: refuse any non-regular entry.
  const huskyGen = path.join(projectDir, ".husky", "_");
  for (const n of fs.existsSync(huskyGen) ? fs.readdirSync(huskyGen) : []) {
    if (!fs.lstatSync(path.join(huskyGen, n)).isFile()) {
      throw new UserError(`Refusing to run husky: ${toPosix(path.join(huskyDir, "_", n))} is a symlink or not a regular file, and husky would write through it.`, "Delete the .husky/_ folder (husky recreates it), then re-run the setup.");
    }
  }

  // husky replaces core.hooksPath: hooks that run today would stop without a word, so refuse as --setup-git-hook does.
  const hidden = hooksHuskyWouldHide(root, huskyDir, hook, path.join(projectDir, ".husky"));
  if (hidden.length && !force) {
    throw new UserError(
      `husky sets core.hooksPath, so these existing hooks would stop running: ${hidden.join(", ")}`,
      "Call them from .husky/<hook> after setup (e.g. add `sh <path>` to .husky/pre-commit), or re-run with --force to set up husky anyway.",
    );
  }
  if (hidden.length) log(`Warning: these hooks no longer run under husky; call them from .husky/<hook>: ${hidden.join(", ")}`);

  let version = installedHuskyVersion(projectDir, root);
  if (!version && install) {
    const pm = detectPackageManager(projectDir);
    log(`Installing husky with ${pm.name}...`);
    try {
      execFileSync(pm.name, pm.args, { cwd: projectDir, stdio: "inherit", shell: process.platform === "win32" });
    } catch (err) {
      throw new UserError(`Could not install husky: ${err.message}`, `Install it yourself (${pm.name} ${pm.args.join(" ")}) and re-run --setup-husky.`);
    }
    version = installedHuskyVersion(projectDir, root);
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

  // `husky [dir]` must run from the repository root; it sets core.hooksPath.
  const huskyOut = String(runHusky(projectDir, relProject ? [huskyDir] : [], root) || "").trim();
  // husky reports a skipped install (HUSKY=0, no .git, a git config error) on stdout and still exits 0.
  const hooksPath = (G.tryGit(["config", "--get", "core.hooksPath"], { cwd: root }) || "").trim();
  // A matching setting is not enough: .husky/_ is gitignored, so git clean or a new checkout can remove it.
  const runner = ["h", "husky.sh"].some((f) => fs.existsSync(path.resolve(root, huskyDir, "_", f)));
  if (!hooksPath || path.resolve(root, hooksPath) !== path.resolve(root, huskyDir, "_") || !runner) {
    throw new UserError(`husky did not install its hooks (core.hooksPath is ${hooksPath ? `"${hooksPath}"` : "unset"}), so git would never run them${huskyOut ? `: ${huskyOut}` : "."}`, "Unset HUSKY (HUSKY=0 skips the install) and re-run --setup-husky.");
  }

  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  // Quoted: npm runs scripts with sh (POSIX) or cmd.exe (Windows), and both split unquoted paths on spaces.
  const prepare = relProject ? `cd "${relRoot}" && husky "${huskyDir}"` : "husky";
  pkg.scripts = pkg.scripts || {};
  const old = pkg.scripts.prepare;
  // In a sub-folder, a plain `husky` (or husky 8's `husky install <dir>`) installs nothing or the wrong folder for teammates.
  const installsOurs = old && (relProject ? new RegExp(`husky\\s+(?!install\\b)["']?${huskyDir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["']?(\\s|$)`).test(old) : old.includes("husky"));
  if (!installsOurs) {
    const huskyOnly = relProject && old && /^\s*(cd\s+("[^"]*"|\S+)\s*&&\s*)?husky(\s+install)?(\s+("[^"]*"|[^\s&|;]+))?\s*$/.test(old);
    pkg.scripts.prepare = old && !huskyOnly ? `${old} && ${prepare}` : prepare;
    fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n");
    log(huskyOnly ? `Replaced "prepare": "${old}" with "${prepare}" in package.json (it did not install ${huskyDir}).` : `Added "prepare": "${pkg.scripts.prepare}" to package.json.`);
  }

  const hookFile = path.join(projectDir, ".husky", hook);
  const status =
    upgradeLegacyHook(hookFile, command, relProject || null, projectDir, root) ||
    writeHookFile(hookFile, hookBlock(command || defaultCommand(hook, projectDir), relProject || null), { shebang: false, replace: force, within: root });
  log(`${status === "unchanged" ? "Already configured" : status === "created" ? "Created" : "Updated"}: ${toPosix(path.relative(projectDir, hookFile))} (husky ${version})`);
  return { hookFile, status, huskyVersion: version };
};

// The hooks folder git really runs: honours core.hooksPath (~, relative paths) and worktrees.
const hooksDirOf = (root) => G.gitPath("hooks", root);

/** Writes a plain git hook (no husky, works for any language). */
const setupGitHook = ({ hook = "pre-commit", command, cwd = process.cwd(), force = false, log = console.log } = {}) => {
  const root = G.repoRoot(cwd);
  const hooksPathCfg = (G.tryGit(["config", "--get", "core.hooksPath"], { cwd: root }) || "").trim();
  if (hooksPathCfg && isHuskyDir(hooksPathCfg, hooksDirOf(root))) {
    throw new UserError(`This repository uses husky (core.hooksPath=${hooksPathCfg}).`, "Use --setup-husky instead, so husky does not overwrite the hook.");
  }
  const hooksDir = hooksDirOf(root);
  const hookFile = path.join(hooksDir, hook);
  // A global core.hooksPath outside the repository and its git dir runs for other repositories too.
  const outside = !isWithin(root, hooksDir) && !isWithin(path.resolve(root, G.git(["rev-parse", "--git-common-dir"], { cwd: root }).trim()), hooksDir);
  const shared = outside && !G.tryGit(["config", "--local", "--get", "core.hooksPath"], { cwd: root });
  if (shared && !force) {
    throw new UserError(`The hooks folder ${hooksDir} (core.hooksPath) is outside this repository, so git runs its hooks in other repositories too.`, "Re-run with --force to write a hook that works in any repository (no cd, a pinned npx version), or point core.hooksPath at a folder in this repository.");
  }
  // From a sub-folder npm project (monorepo), git still runs the hook from the root: cd to where the package is installed.
  const here = path.resolve(cwd);
  const projectDir = shared ? null : fs.existsSync(path.join(here, "package.json")) ? here : root;
  const rel = projectDir ? toPosix(path.relative(realish(root), realish(projectDir))) : "";
  const cdPath = rel && !rel.startsWith("..") ? assertQuotable(rel) : null;
  const block = hookBlock(command || defaultCommand(hook, projectDir), cdPath);
  const existing = fs.existsSync(hookFile) ? fs.readFileSync(hookFile, "utf8") : null;
  // A 2.x hook (the scanner line, no marker) with --force: only the scanner's line is rewritten, the rest keeps running.
  if (existing !== null && force && !hasMarker(existing) && alreadyConfigured(existing)) {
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
