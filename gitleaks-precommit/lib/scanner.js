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
const DEFAULT_CONFIG = "[extend]\nuseDefault = true\n";

// Reads a finding's source line from its commit (real or virtual) to verify columns.
const lineReader = (root) => {
  const blobs = new Map();
  return (f) => {
    if (!f.Commit || !f.File || !(f.StartLine >= 1)) return null;
    const key = `${f.Commit}:${f.File}`;
    if (!blobs.has(key)) blobs.set(key, G.blobLines(f.Commit, f.File, root));
    const lines = blobs.get(key);
    return (lines && lines[f.StartLine - 1]) || null;
  };
};

// Relative paths are relative to cwd (config files already resolve theirs against their own folder).
const userPath = (p, root, cwd) => (!p || path.isAbsolute(p) ? p : path.resolve(cwd || process.cwd(), p));

const findConfig = (root, explicit, cwd) => {
  if (explicit) {
    const p = userPath(explicit, root, cwd);
    if (!fs.existsSync(p)) throw new UserError(`Config file not found: ${explicit}`);
    return p;
  }
  // Let gitleaks apply its own env-based config when the user set one.
  if (process.env.GITLEAKS_CONFIG || process.env.GITLEAKS_CONFIG_TOML) return null;
  const hit = CONFIG_CANDIDATES.map((c) => path.join(root, c)).find((p) => fs.existsSync(p));
  return hit || null;
};

// `[extend] path = "..."` of a gitleaks config, if any.
const extendPath = (text) => {
  const section = text.split(/^(?=\s*\[)/m).find((sec) => /^\s*\[extend\]/.test(sec));
  const m = section && /^\s*path\s*=\s*(["'])(.+?)\1/m.exec(section);
  return m ? m[2] : null;
};

// Config text plus every file it extends (followed recursively, cycle-safe), for the scan cache salt.
// An extend path is tried relative to the extending file and to the engine's cwd (the repo root).
const effectiveConfig = (text, dir, root, seen = new Set()) => {
  const ext = extendPath(text);
  if (!ext) return text;
  const more = [...new Set([path.resolve(dir, ext), path.resolve(root, ext)])].map((p) => {
    if (seen.has(p) || !fs.existsSync(p) || !fs.statSync(p).isFile()) return `\0${p}`;
    seen.add(p);
    return `\0${p}\0${effectiveConfig(fs.readFileSync(p, "utf8"), path.dirname(p), root, seen)}`;
  });
  return text + more.join("");
};

const configSalt = (configPath, root, env = process.env) => {
  const file = (p) => (p && fs.existsSync(p) && fs.statSync(p).isFile() ? effectiveConfig(fs.readFileSync(p, "utf8"), path.dirname(p), root, new Set([p])) : "");
  const envFile = env.GITLEAKS_CONFIG ? path.resolve(root, env.GITLEAKS_CONFIG) : null;
  return [file(configPath), env.GITLEAKS_CONFIG || "", file(envFile), env.GITLEAKS_CONFIG_TOML ? effectiveConfig(env.GITLEAKS_CONFIG_TOML, root, root) : ""].join("\0");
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
  return { findings: F.normalize(raw, { stripCommit: true, pathPrefix: ctx.root, lineOf: ctx.lineOf }) };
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
  const base = ctx.opts.cwd || process.cwd();
  const given = ctx.opts.files || [];
  const contents = ctx.opts.contents || [];
  const entries = [];
  for (const f of given) {
    const abs = path.resolve(base, f);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
      ctx.log(`Skipping ${f}: not a file.`);
      continue;
    }
    entries.push({ abs, content: fs.readFileSync(abs) });
  }
  for (const v of contents) entries.push({ abs: path.resolve(base, v.path), content: Buffer.from(v.content) });
  if (entries.length === 0) {
    if (given.length) throw new UserError(`Nothing to scan: none of the given paths is a file (${given.join(", ")}).`, "Check the paths given after --.");
    return { findings: [] };
  }
  // Files outside the root keep only their name; a name given twice shows the full path instead.
  for (const e of entries) {
    const rel = relativeTo(ctx.root, e.abs);
    e.rel = toPosix(rel || path.basename(e.abs));
    e.outside = !rel;
  }
  for (const e of entries) e.display = e.outside && entries.some((o) => o !== e && o.rel === e.rel && o.abs !== e.abs) ? toPosix(e.abs) : e.rel;
  ctx.log(`Scanning ${entries.length} file(s)...`);
  const findings = [];
  for (const batch of layoutBatches(entries)) {
    const dir = makeTempDir("files");
    try {
      for (const e of batch.values()) {
        const target = path.join(dir, e.rel);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, e.content);
      }
      const raw = await ctx.run({ type: "dir", path: "." }, dir);
      const rename = (file) => (batch.get(file.toLowerCase()) || { display: file }).display;
      findings.push(...F.normalize(raw, { pathPrefix: dir, rename }));
    } finally {
      removeDir(dir);
    }
  }
  return { findings };
};

// Splits entries into temp-dir layouts where no two paths collide (case-insensitively, or as file vs folder).
const layoutBatches = (entries) => {
  const batches = [];
  const parents = (key) => key.split("/").slice(0, -1).map((_, i, a) => a.slice(0, i + 1).join("/"));
  for (const e of entries) {
    const key = e.rel.toLowerCase();
    const fits = (b) => !b.files.has(key) && !b.dirs.has(key) && !parents(key).some((p) => b.files.has(p));
    let b = batches.find(fits);
    if (!b) batches.push((b = { files: new Map(), dirs: new Set() }));
    b.files.set(key, e);
    parents(key).forEach((p) => b.dirs.add(p));
  }
  return batches.map((b) => b.files);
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

// Repo-relative path, or null for a file outside the root.
const relativeTo = (root, abs) => {
  const rel = path.relative(root, abs);
  if (inside(rel)) return rel;
  const real = path.relative(realPath(root), realPath(abs));
  return inside(real) ? real : null;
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
  // Without log options gitleaks runs `--full-history --all`; keep that when adding the merge diff option.
  const raw = await ctx.run(ctx.gitTarget(withMerges(ctx, depth ? `--max-count=${depth}` : "--full-history --all")), ctx.root);
  return { findings: normalizeCommits(ctx, raw) };
};

// Adds merge-commit diffs to log options (git 2.36+); older git skips merges, as gitleaks does by default.
const withMerges = (ctx, logOpts) => {
  if (ctx.mergeOpt === undefined) {
    ctx.mergeOpt = G.mergeDiffOpt(ctx.root);
    if (!ctx.mergeOpt) ctx.log("Note: git older than 2.36: content added only in merge commits is not scanned.");
  }
  return ctx.mergeOpt ? `${logOpts} ${ctx.mergeOpt}` : logOpts;
};

// A conflict resolution that keeps a side-branch secret shows it again in the merge's remerge diff: report it once.
const dropMergeRepeats = (ctx, raw) => {
  const key = (f) => `${f.File}\u0000${f.RuleID}\u0000${f.Secret}`;
  const merge = new Map();
  const isMerge = (c) => (merge.has(c) ? merge.get(c) : merge.set(c, G.isMerge(c, ctx.root)).get(c));
  const plain = new Set(raw.filter((f) => f.Commit && !isMerge(f.Commit)).map(key));
  return raw.filter((f) => !(f.Commit && isMerge(f.Commit) && plain.has(key(f))));
};

// remerge diffs of conflicted files carry a header that makes gitleaks report "b/<path>".
const normalizeCommits = (ctx, raw) =>
  F.normalize(
    dropMergeRepeats(ctx, raw.map((f) => (/^b\//.test(f.File || "") && f.Commit && !G.hasPath(f.Commit, f.File, ctx.root) && G.hasPath(f.Commit, f.File.slice(2), ctx.root) ? { ...f, File: f.File.slice(2) } : f))),
    { pathPrefix: ctx.root, lineOf: ctx.lineOf },
  );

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
  // A push that includes the root commit: pre-commit sets only the pushed local ref (which may not be HEAD).
  const local = env.PRE_COMMIT_LOCAL_BRANCH;
  if (refs.length === 0 && local && !/\s/.test(local) && G.hasCommit(local, root)) return [`${local} --not --remotes`];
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
    findings.push(...normalizeCommits(ctx, await ctx.run(ctx.gitTarget(withMerges(ctx, logOpts)), ctx.root)));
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
  const configPath = findConfig(root, opts.configPath, opts.cwd);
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
    cacheSalt: useCache ? sha256([pkg.version, engine.version || engine.binaryPath, configSalt(configPath, root), passThrough.join("\0")].join("\0")) : null,
    lineOf: lineReader(root),
    run: async (target, cwd) => {
      // A dir target always gets an explicit config, so a scanned .gitleaks.toml at the temp root is never auto-loaded.
      const fallback = target.type === "dir" && !configPath && !process.env.GITLEAKS_CONFIG && !process.env.GITLEAKS_CONFIG_TOML;
      const cfgDir = fallback ? makeTempDir("config") : null;
      try {
        if (cfgDir) fs.writeFileSync(path.join(cfgDir, "gitleaks.toml"), DEFAULT_CONFIG);
        const config = cfgDir ? path.join(cfgDir, "gitleaks.toml") : configPath;
        return await runEngine({ binaryPath: engine.binaryPath, version: engine.version, target, cwd, configPath: config, passThrough, verbose: opts.verbose });
      } finally {
        if (cfgDir) removeDir(cfgDir);
      }
    },
  };

  const result = await MODES[mode](ctx);
  const ignoreEntries = F.loadIgnoreEntries(root, userPath(opts.ignorePath, root, opts.cwd));
  const baselinePath = userPath(opts.baselinePath, root, opts.cwd);
  const baseline = baselinePath ? F.loadBaseline(baselinePath) : [];
  // The baseline file only holds digests; never report findings inside it.
  const baselineFiles = new Set([DEFAULT_BASELINE_PATH, baselinePath && toPosix(path.relative(root, baselinePath))].filter(Boolean));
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
