"use strict";

const fs = require("fs");
const path = require("path");

const G = require("./git");
const { runEngine } = require("./engine");
const { detectCi } = require("./ci-env");
const { resolveEngine } = require("./installer");
const F = require("./findings");
const { ZERO_SHA, DEFAULT_BASELINE_PATH } = require("./constants");
const { makeTempDir, removeDir, sha256, toPosix, UserError } = require("./util");
const pkg = require("../package.json");

const CONFIG_CANDIDATES = [".gitleaks.toml", "gitleaks.toml", ".gitleaks/config.toml"];

const findConfig = (root, explicit) => {
  if (explicit) {
    const p = path.resolve(explicit);
    if (!fs.existsSync(p)) throw new UserError(`Config file not found: ${explicit}`);
    return p;
  }
  // Let gitleaks apply its own env-based config when the user set one.
  if (process.env.GITLEAKS_CONFIG || process.env.GITLEAKS_CONFIG_TOML) return null;
  const hit = CONFIG_CANDIDATES.map((c) => path.join(root, c)).find((p) => fs.existsSync(p));
  return hit || null;
};

// Scans the diff between `parent` and a throwaway commit of `tree` (only added lines are scanned).
// File changes (old blob -> new blob) already scanned clean with the same engine and config are skipped.
const scanVirtualCommit = async (ctx, tree) => {
  const parent = G.hasCommit("HEAD", ctx.root) ? "HEAD" : null;
  const parentTree = parent ? G.git(["rev-parse", "HEAD^{tree}"], { cwd: ctx.root }).trim() : G.emptyTree(ctx.root);
  if (parentTree === tree) return { findings: [], skipped: true };

  const keys = ctx.cache ? G.treeChanges(parentTree, tree, ctx.root).map((c) => ScanCache.key(ctx.cacheSalt, c)) : [];
  if (ctx.cache && keys.length && keys.every((k) => ctx.cache.has(k))) {
    ctx.log(`All ${keys.length} changed file(s) were already scanned clean (cache).`);
    return { findings: [], cached: true };
  }

  const commit = G.commitTree(tree, parent, ctx.root);
  const logOpts = parent ? `${G.revParse(parent, ctx.root)}..${commit}` : commit;
  const raw = await ctx.run(ctx.gitTarget(logOpts), ctx.root);
  if (ctx.cache && raw.length === 0) ctx.cache.add(keys);
  return { findings: F.normalize(raw, { stripCommit: true, pathPrefix: ctx.root }) };
};

// Remembers clean file changes in .git/; findings are never cached.
const ScanCache = {
  MAX: 20000,
  key: (salt, c) => sha256(`${salt}\0${c.path}\0${c.oldBlob}\0${c.newBlob}`),
  open(file) {
    let entries = [];
    try {
      entries = JSON.parse(fs.readFileSync(file, "utf8")).clean || [];
    } catch {}
    const set = new Set(entries);
    return {
      has: (k) => set.has(k),
      add(keys) {
        keys.forEach((k) => set.add(k));
        const all = [...set].slice(-ScanCache.MAX);
        try {
          fs.writeFileSync(file, JSON.stringify({ tool: "gitleaks-secret-scanner", clean: all }));
        } catch {}
      },
    };
  },
};

// Scans whole files from disk (or in-memory content) in a temp dir, keeping repo-relative paths.
const scanFiles = async (ctx) => {
  const entries = [];
  for (const f of ctx.opts.files || []) {
    const abs = path.resolve(ctx.opts.cwd || process.cwd(), f);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
      ctx.log(`Skipping ${f}: not a file.`);
      continue;
    }
    entries.push({ rel: relativeTo(ctx.root, abs), content: fs.readFileSync(abs) });
  }
  for (const v of ctx.opts.contents || []) entries.push({ rel: relativeTo(ctx.root, path.resolve(ctx.opts.cwd || process.cwd(), v.path)), content: Buffer.from(v.content) });
  if (entries.length === 0) return { findings: [] };
  ctx.log(`Scanning ${entries.length} file(s)...`);
  const dir = makeTempDir("files");
  try {
    for (const e of entries) {
      const target = path.join(dir, e.rel);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, e.content);
    }
    const raw = await ctx.run({ type: "dir", path: "." }, dir);
    return { findings: F.normalize(raw, { pathPrefix: dir }) };
  } finally {
    removeDir(dir);
  }
};

// Resolves symlinks and Windows 8.3 short names (macOS /var -> /private/var, RUNNER~1 -> runneradmin).
// For a path that does not exist yet (an agent writing a new file), resolves its nearest existing folder.
const realPath = (p) => {
  const rest = [];
  let cur = path.resolve(p);
  for (;;) {
    try {
      return path.join(fs.realpathSync.native(cur), ...rest);
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) return p;
      rest.unshift(path.basename(cur));
      cur = parent;
    }
  }
};

const inside = (rel) => rel && !rel.startsWith("..") && !path.isAbsolute(rel);

// Repo-relative path; files outside the root keep only their name.
const relativeTo = (root, abs) => {
  const rel = path.relative(root, abs);
  if (inside(rel)) return rel;
  const real = path.relative(realPath(root), realPath(abs));
  return inside(real) ? real : path.basename(abs);
};

const scanStaged = async (ctx) => {
  if (G.stagedFiles(ctx.root).length === 0) {
    ctx.log("No staged changes to scan.");
    return { findings: [] };
  }
  ctx.log("Scanning staged changes...");
  return scanVirtualCommit(ctx, G.indexTree(ctx.root));
};

const scanAll = async (ctx) => {
  ctx.log("Scanning all uncommitted changes (staged, unstaged and untracked)...");
  const scratch = makeTempDir("index");
  try {
    const result = await scanVirtualCommit(ctx, G.workingTree(ctx.root, scratch));
    if (result.skipped) ctx.log("No uncommitted changes to scan.");
    return result;
  } finally {
    removeDir(scratch);
  }
};

const ensureCommit = (rev, root, what) => {
  if (G.hasCommit(rev, root)) return G.revParse(rev, root);
  if (/^[0-9a-f]{7,64}$/i.test(rev) && G.fetchCommit(rev, root) && G.hasCommit(rev, root)) return G.revParse(rev, root);
  throw new UserError(
    `The ${what} commit ${rev} is not available in this clone.`,
    "Fetch more history (e.g. actions/checkout with fetch-depth: 0, or GIT_DEPTH: 0 in GitLab), or set BASE_SHA/HEAD_SHA.",
  );
};

const resolveBaseRef = (ref, root) => {
  const remote = `origin/${ref}`;
  if (!G.hasCommit(remote, root)) G.tryGit(["fetch", "--no-tags", "--quiet", "origin", `+refs/heads/${ref}:refs/remotes/origin/${ref}`], { cwd: root });
  return G.hasCommit(remote, root) ? G.revParse(remote, root) : null;
};

const scanCi = async (ctx) => {
  const ci = detectCi({ base: ctx.opts.base, head: ctx.opts.head });
  const head = ensureCommit(ci.head || "HEAD", ctx.root, "head");
  let base = ci.base ? ensureCommit(ci.base, ctx.root, "base") : null;
  if (!base && ci.baseRef) base = resolveBaseRef(ci.baseRef, ctx.root);
  if (!base) {
    throw new UserError(
      `--diff-mode ci could not determine the base commit (CI provider: ${ci.provider}).`,
      [
        "Set BASE_SHA (and optionally HEAD_SHA), or pass --base <sha> [--head <sha>].",
        "Auto-detected: GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure Pipelines, Jenkins.",
        "To scan the whole repository instead, use --diff-mode history.",
      ].join("\n"),
    );
  }
  if (base === head) {
    ctx.log("Base and head are the same commit: nothing to scan.");
    return { findings: [], range: { provider: ci.provider, base, head } };
  }
  const from = G.mergeBase(base, head, ctx.root) || base;
  const files = G.changedFiles(from, head, ctx.root);
  const range = { provider: ci.provider, kind: ci.kind, base: from, head, files: files.length };
  ctx.log(`Scanning the final state of ${files.length} changed file(s) between ${from.slice(0, 8)} and ${head.slice(0, 8)} (${ci.provider})...`);
  if (files.length === 0) return { findings: [], range };

  const dir = makeTempDir("ci");
  try {
    if (G.writeBlobsAt(head, files, dir, ctx.root).length === 0) return { findings: [], range };
    const raw = await ctx.run({ type: "dir", path: "." }, dir);
    const findings = F.normalize(raw, { pathPrefix: dir }).map((f) => {
      const who = G.blame(head, f.File, f.StartLine, ctx.root);
      return who ? { ...f, ...Object.fromEntries(Object.entries(who).filter(([, v]) => v)) } : f;
    });
    return { findings, range };
  } finally {
    removeDir(dir);
  }
};

const scanHistory = async (ctx) => {
  const depth = ctx.opts.depth;
  ctx.log(depth ? `Scanning the last ${depth} commit(s)...` : `Scanning full history (${G.commitCount("--all", ctx.root)} commits)...`);
  const raw = await ctx.run(ctx.gitTarget(depth ? `--max-count=${depth}` : null), ctx.root);
  return { findings: F.normalize(raw, { pathPrefix: ctx.root }) };
};

// Parses git's pre-push stdin: "<local ref> <local sha> <remote ref> <remote sha>".
const parsePushRefs = (text) =>
  String(text || "")
    .split(/\r?\n/)
    .map((l) => l.trim().split(/\s+/))
    .filter((p) => p.length === 4)
    .map(([localRef, localSha, remoteRef, remoteSha]) => ({ localRef, localSha, remoteRef, remoteSha }));

const pushRanges = (refs, root, env = process.env) => {
  // The pre-commit framework passes the push range in env vars instead of stdin.
  if (refs.length === 0 && env.PRE_COMMIT_FROM_REF && env.PRE_COMMIT_TO_REF) {
    const from = env.PRE_COMMIT_FROM_REF;
    return [!ZERO_SHA.test(from) && G.hasCommit(from, root) ? `${from}..${env.PRE_COMMIT_TO_REF}` : `${env.PRE_COMMIT_TO_REF} --not --remotes`];
  }
  if (refs.length === 0) {
    const upstream = G.upstreamOf(root);
    return [upstream ? `${upstream}..HEAD` : "HEAD --not --remotes"];
  }
  return refs
    .filter((r) => !ZERO_SHA.test(r.localSha))
    .map((r) => (!ZERO_SHA.test(r.remoteSha) && G.hasCommit(r.remoteSha, root) ? `${r.remoteSha}..${r.localSha}` : `${r.localSha} --not --remotes`));
};

const scanPush = async (ctx) => {
  const ranges = pushRanges(parsePushRefs(ctx.opts.pushRefs), ctx.root);
  const findings = [];
  for (const logOpts of ranges) {
    const count = G.commitCount(logOpts.split(" "), ctx.root);
    if (count === 0) {
      ctx.log(`No new commits to scan for ${logOpts}.`);
      continue;
    }
    ctx.log(`Scanning ${count} commit(s) to push (${logOpts})...`);
    findings.push(...F.normalize(await ctx.run(ctx.gitTarget(logOpts), ctx.root), { pathPrefix: ctx.root }));
  }
  return { findings };
};

const MODES = { staged: scanStaged, all: scanAll, ci: scanCi, history: scanHistory, push: scanPush, files: scanFiles };

// files mode also works outside a git repository (e.g. an editor folder).
const resolveRoot = (mode, cwd) => {
  if (mode !== "files") return G.repoRoot(cwd);
  try {
    return G.repoRoot(cwd);
  } catch {
    return path.resolve(cwd || process.cwd());
  }
};

/**
 * Runs a scan and applies .gitleaksignore and baseline filtering.
 * @param {object} opts see lib/index.d.ts (ScanOptions) for the documented option set
 */
const scan = async (opts = {}) => {
  const started = Date.now();
  const log = opts.log || (() => {});
  const mode = opts.mode || "staged";
  if (!MODES[mode]) throw new UserError(`Unknown diff mode "${mode}".`, `Use one of: ${Object.keys(MODES).join(", ")}.`);
  const root = resolveRoot(mode, opts.cwd);
  const engine = await resolveEngine({ version: opts.version, binaryPath: opts.binaryPath, useSystemBinary: opts.useSystemBinary, log });
  const configPath = findConfig(root, opts.configPath);
  const gitDir = mode === "files" ? null : G.absoluteGitDir(root);
  const passThrough = opts.passThrough || [];
  const useCache = opts.cache !== false && (mode === "staged" || mode === "all");
  const ctx = {
    root,
    opts,
    log,
    // git-mode source is the git dir: gitleaks always loads <source>/.gitleaksignore, which the wrapper applies itself.
    gitTarget: (logOpts) => ({ type: "git", path: gitDir, logOpts }),
    cache: useCache ? ScanCache.open(path.join(gitDir, "gitleaks-secret-scanner-cache.json")) : null,
    cacheSalt: useCache
      ? sha256(
          [pkg.version, engine.version || engine.binaryPath, configPath ? fs.readFileSync(configPath, "utf8") : "", process.env.GITLEAKS_CONFIG || "", process.env.GITLEAKS_CONFIG_TOML || "", passThrough.join("\0")].join("\0"),
        )
      : null,
    run: (target, cwd) => runEngine({ binaryPath: engine.binaryPath, version: engine.version, target, cwd, configPath, passThrough, verbose: opts.verbose }),
  };

  const result = await MODES[mode](ctx);
  const ignoreEntries = F.loadIgnoreEntries(root, opts.ignorePath);
  const baseline = opts.baselinePath ? F.loadBaseline(path.resolve(opts.baselinePath)) : [];
  // The baseline file only holds digests; never report findings inside it.
  const baselineFiles = new Set([DEFAULT_BASELINE_PATH, opts.baselinePath && toPosix(path.relative(root, path.resolve(opts.baselinePath)))].filter(Boolean));
  const all = F.dedupe(result.findings).filter((f) => !baselineFiles.has(f.File));
  const findings = all.filter((f) => !F.isIgnored(f, ignoreEntries) && !(baseline.length && F.inBaseline(f, baseline)));
  const ignored = all.filter((f) => F.isIgnored(f, ignoreEntries)).length;

  return {
    mode,
    root,
    findings,
    suppressed: { ignoreFile: ignored, baseline: all.length - findings.length - ignored },
    range: result.range || null,
    cached: Boolean(result.cached),
    configPath,
    engine: { version: engine.version, binaryPath: engine.binaryPath, source: engine.source },
    durationMs: Date.now() - started,
  };
};

module.exports = { scan, parsePushRefs, pushRanges, findConfig };
