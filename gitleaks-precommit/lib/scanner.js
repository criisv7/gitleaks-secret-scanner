"use strict";

const fs = require("fs");
const path = require("path");

const G = require("./git");
const { runEngine } = require("./engine");
const { detectCi } = require("./ci-env");
const { resolveEngine } = require("./installer");
const F = require("./findings");
const { ZERO_SHA } = require("./constants");
const { makeTempDir, removeDir, sha256, toPosix, UserError } = require("./util");
const pkg = require("../package.json");

const CONFIG_CANDIDATES = [".gitleaks.toml", "gitleaks.toml", ".gitleaks/config.toml"];
const DEFAULT_CONFIG = "[extend]\nuseDefault = true\n";
// Errors from an exclusive create whose target (or a folder on its way) already exists.
const CLASH_CODES = ["EEXIST", "ENOTDIR", "EISDIR"];

// Reads a finding's source line from its commit (real or virtual) to verify columns.
// prefetch(raws) loads every blob those findings need with one git process instead of one per finding.
const lineReader = (root) => {
  const blobs = new Map();
  const usable = (f) => f.Commit && f.File && f.StartLine >= 1;
  const read = (f) => {
    if (!usable(f)) return null;
    const key = `${f.Commit}:${f.File}`;
    if (!blobs.has(key)) blobs.set(key, G.blobLines(f.Commit, f.File, root));
    const lines = blobs.get(key);
    return (lines && lines[f.StartLine - 1]) || null;
  };
  read.prefetch = (raws) => {
    const pairs = new Map();
    for (const f of raws) if (usable(f) && !blobs.has(`${f.Commit}:${f.File}`)) pairs.set(`${f.Commit}:${f.File}`, { rev: f.Commit, file: f.File });
    if (pairs.size) for (const [k, v] of G.blobsLines([...pairs.values()], root)) blobs.set(k, v);
  };
  return read;
};

// Relative paths are relative to cwd (config files already resolve theirs against their own folder).
const userPath = (p, root, cwd) => (!p || path.isAbsolute(p) ? p : path.resolve(cwd || process.cwd(), p));

const present = (p) => {
  try {
    return Boolean(fs.lstatSync(p));
  } catch {
    return false;
  }
};
const isFile = (p) => {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
};

const findConfig = (root, explicit, cwd) => {
  if (explicit) {
    const p = userPath(explicit, root, cwd);
    if (!fs.existsSync(p)) throw new UserError(`Config file not found: ${explicit}`);
    return p;
  }
  // Let gitleaks apply its own env-based config when the user set one.
  if (process.env.GITLEAKS_CONFIG || process.env.GITLEAKS_CONFIG_TOML) return null;
  // lstat: a dangling symlink or a folder is present, and fails closed instead of falling back to the default rules.
  const hit = CONFIG_CANDIDATES.map((c) => path.join(root, c)).find(present);
  if (hit && !isFile(hit)) {
    throw new UserError(`${toPosix(path.relative(root, hit))} is not a readable file (a dangling symlink or a folder), so scans would silently skip its rules.`, "Fix or remove it (check out the folder a symlinked config points to), then scan again.");
  }
  return hit || null;
};

const EXTEND_IN_SECTION = [/^(\s*path\s*=\s*)(["'])(.+?)\2/m];
const EXTEND_AT_TOP = [/^(\s*extend\s*\.\s*path\s*=\s*)(["'])(.+?)\2/m, /^(\s*extend\s*=\s*\{[^}\n]*?\bpath\s*=\s*)(["'])(.+?)\2/m];

// The extend path of a gitleaks config (`[extend] path`, `extend.path` or `extend = { path }`): { value, start, end } of its quoted string.
const extendMatch = (text) => {
  let offset = 0;
  for (const [i, part] of text.split(/^(?=\s*\[)/m).entries()) {
    const res = /^\s*\[\s*extend\s*\]/.test(part) ? EXTEND_IN_SECTION : i === 0 && !/^\s*\[/.test(part) ? EXTEND_AT_TOP : [];
    for (const re of res) {
      const m = re.exec(part);
      if (m) return { value: m[3], start: offset + m.index + m[1].length, end: offset + m.index + m[0].length };
    }
    offset += part.length;
  }
  return null;
};

const extendPath = (text) => (extendMatch(text) || {}).value || null;

const tomlString = (s) => (/['\n]/.test(s) ? JSON.stringify(s) : `'${s}'`);

// Copy of a config whose extend chain uses absolute paths, resolved from the repo root as gitleaks does in the git
// modes (it resolves them against its cwd), so dir scans that run in a temp folder load the same config.
const portableConfig = (text, root, dir, depth = 0) => {
  const m = extendMatch(text);
  let out = text;
  if (m && depth < 8) {
    const abs = path.resolve(root, m.value);
    const target = fs.existsSync(abs) && fs.statSync(abs).isFile() ? portableConfig(fs.readFileSync(abs, "utf8"), root, dir, depth + 1) : abs;
    out = text.slice(0, m.start) + tomlString(target) + text.slice(m.end);
  }
  const file = path.join(dir, `config-${depth}.toml`);
  fs.writeFileSync(file, out);
  return file;
};

// The config text a dir scan uses, in gitleaks' own order: --config, GITLEAKS_CONFIG (from the repo root), GITLEAKS_CONFIG_TOML, default.
const dirConfigText = (configPath, root, env = process.env) => {
  const file = configPath || (env.GITLEAKS_CONFIG && path.resolve(root, env.GITLEAKS_CONFIG));
  if (file && !fs.existsSync(file)) throw new UserError(`Config file not found: ${file}`, "Check GITLEAKS_CONFIG.");
  return file ? fs.readFileSync(file, "utf8") : env.GITLEAKS_CONFIG_TOML || DEFAULT_CONFIG;
};

// Config text plus every file it extends (followed recursively, cycle-safe), for the scan cache salt.
// An extend path is tried relative to the extending file and to the engine's cwd (the repo root, in every mode).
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
  ctx.lineOf.prefetch(raw);
  // The engine diffs with rename detection: a renamed file scans clean, so its add key must not be cached.
  if (ctx.cache && raw.length === 0 && !G.hasRenames(parentTree, tree, ctx.root)) ctx.cache.add(keys);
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
    entries.push({ abs, src: abs }); // copied when written: never all in memory at once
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
  const write = (batch, dir, clash) =>
    batch.forEach((e) => {
      const target = path.join(dir, e.path);
      try {
        fs.mkdirSync(path.dirname(target), { recursive: true });
        if (e.src) fs.copyFileSync(e.src, target, fs.constants.COPYFILE_EXCL);
        else fs.writeFileSync(target, e.content, { flag: "wx" });
      } catch (err) {
        if (!CLASH_CODES.includes(err.code)) throw err;
        clash(e);
      }
    });
  return { findings: await scanLayouts(ctx, entries, write) };
};

// Case-, compatibility- and Unicode-normalisation-insensitive key: such paths can be one file on macOS and Windows.
// Upper- then lower-casing also folds what toLowerCase alone does not (ſ/s, ς/σ, ß/ss); the writers catch the rest.
const caseKey = (p) => p.normalize("NFKC").toUpperCase().toLowerCase().normalize("NFKC");

// gitleaks' dir walk skips every .git folder: such a path component gets another name, as does a top-level .gitleaksignore.
const scanPath = (rel) => {
  const p = rel.split("/").map((c) => (caseKey(c) === ".git" ? `${c}.gss-scanned` : c)).join("/");
  return caseKey(p) === ".gitleaksignore" ? `${p}.gss-scanned` : p;
};

// Scans entries ({ rel, display, outside? }) in temp dirs where no two paths collide, mapping findings back to display paths.
// gitleaks loads <scan root>/.gitleaksignore itself, so a scanned file of that name is written under another name.
// write(batch, dir, clash) writes each entry at its `path` exclusively, calls clash(entry) for one whose target already
// exists (the filesystem folded two names into one; it is scanned in a later folder), and returns false when there is nothing to scan.
const scanLayouts = async (ctx, entries, write) => {
  const findings = [];
  let pending = entries.map((e) => ({ ...e, path: scanPath(e.rel) }));
  while (pending.length) {
    const deferred = [];
    for (const batch of layoutBatches(pending)) await scanBatch(ctx, batch, write, deferred, findings);
    if (deferred.length === pending.length) throw new Error(`Could not lay out ${deferred.length} file(s) for scanning: ${deferred.map((e) => e.rel).join(", ")}`);
    pending = deferred;
  }
  return findings;
};

const scanBatch = async (ctx, batch, write, deferred, findings) => {
  const dir = makeTempDir("scan");
  try {
    const clash = (e) => {
      batch.delete(caseKey(e.path));
      deferred.push(e);
    };
    if ((await write([...batch.values()], dir, clash)) === false) return;
    const raw = await ctx.run({ type: "dir", path: "." }, dir);
    const hits = [];
    const rename = (file) => {
      const e = batch.get(caseKey(file));
      hits.push(e);
      return e ? e.display : file;
    };
    F.normalize(raw, { pathPrefix: dir, rename }).forEach((f, i) => {
      if (hits[i] && hits[i].outside) ctx.outside.add(f);
      findings.push(f);
    });
  } finally {
    removeDir(dir);
  }
};

// Splits entries into temp-dir layouts where no two paths collide (case-insensitively, or as file vs folder).
const layoutBatches = (entries) => {
  const batches = [];
  const parents = (key) => key.split("/").slice(0, -1).map((_, i, a) => a.slice(0, i + 1).join("/"));
  for (const e of entries) {
    const key = caseKey(e.path || e.rel);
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
  let from = G.mergeBase(base, head, ctx.root);
  // A shallow clone cuts history before the merge base (and a fetched old tip is a shallow root): fetch the rest.
  if (!from && G.isShallow(ctx.root)) {
    ctx.log("Shallow clone: fetching full history to find the merge base...");
    if (G.unshallow(ctx.root)) from = G.mergeBase(base, head, ctx.root);
    if (!from && G.isShallow(ctx.root)) {
      throw new UserError(`--diff-mode ci could not find the merge base of ${base.slice(0, 8)} and ${head.slice(0, 8)} in this shallow clone.`, "Fetch full history (actions/checkout with fetch-depth: 0, or GIT_DEPTH: 0 in GitLab), then scan again.");
    }
  }
  // Unrelated histories: diffing the two tips would skip files the same in both, so every file in head is scanned.
  if (!from) {
    ctx.log(`${base.slice(0, 8)} and ${head.slice(0, 8)} share no history: scanning every file in head.`);
    from = G.emptyTree(ctx.root);
  }
  const files = G.changedFiles(from, head, ctx.root);
  const range = { provider: ci.provider, kind: ci.kind, base: from, head, files: files.length };
  ctx.log(`Scanning the final state of ${files.length} changed file(s) between ${from.slice(0, 8)} and ${head.slice(0, 8)} (${ci.provider})...`);
  if (files.length === 0) return { findings: [], range };

  // Paths differing only in case are separate files in git but one file on macOS/Windows: scan them in separate batches.
  // Blobs are looked up by raw bytes (key); two names that decode to the same text collide like case variants do.
  const entries = files.map((f) => ({ key: f, rel: G.decodePath(f), display: G.decodePath(f) }));
  const write = (batch, dir, clash) => {
    const as = new Map(batch.map((e) => [e.key, e]));
    return G.writeBlobsAt(head, [...as.keys()], dir, ctx.root, (f) => as.get(f).path, (f) => clash(as.get(f))).length > 0;
  };
  const found = await scanLayouts(ctx, entries, write);
  // One git blame per file, not per finding.
  const blames = new Map();
  for (const f of found) blames.set(f.File, [...(blames.get(f.File) || []), f.StartLine]);
  for (const [file, lines] of blames) blames.set(file, G.blameLines(head, file, lines, ctx.root));
  const findings = found.map((f) => {
    const byLine = blames.get(f.File);
    const who = byLine ? byLine.get(f.StartLine) : G.blame(head, f.File, f.StartLine, ctx.root);
    return who ? { ...f, ...Object.fromEntries(Object.entries(who).filter(([, v]) => v)) } : f;
  });
  return { findings, range };
};

const scanHistory = async (ctx) => {
  const depth = ctx.opts.depth;
  // --depth walks back from HEAD; an unborn HEAD (new repo, orphan branch) has nothing to walk, which git reports as fatal.
  if (depth && !G.hasCommit("HEAD", ctx.root)) {
    ctx.log("HEAD has no commits yet: nothing to scan.");
    return { findings: [] };
  }
  // A shallow clone holds only the newest commits: a "full history" scan of it would pass while older ones were never read.
  if (!depth && G.isShallow(ctx.root)) {
    throw new UserError("--diff-mode history needs the full history, but this is a shallow clone.", "Fetch it (actions/checkout with fetch-depth: 0, GIT_DEPTH: 0 in GitLab, or git fetch --unshallow), or pass --depth <n> to scan only the newest commits.");
  }
  ctx.log(depth ? `Scanning the last ${depth} commit(s)...` : `Scanning full history (${G.commitCount("--all", ctx.root)} commits)...`);
  // Without log options gitleaks runs `--full-history --all`; keep that when adding the merge diff option.
  const logOpts = depth ? `--max-count=${depth}` : "--full-history --all";
  const raw = await ctx.run(ctx.gitTarget(withMerges(ctx, logOpts)), ctx.root);
  return { findings: normalizeCommits(ctx, [...raw, ...(await octopusFindings(ctx, depth ? `${logOpts} HEAD` : logOpts))]) };
};

// git skips remerge diffs of octopus merges (3+ parents): scan those against their first parent instead,
// keeping only secrets that no parent's version of the file already holds (what the merge itself added).
const octopusFindings = async (ctx, logOpts) => {
  if (!ctx.mergeOpt) return [];
  const octopus = G.octopusMerges(logOpts.split(" "), ctx.root);
  if (octopus.length === 0) return [];
  const raw = await ctx.run(ctx.gitTarget(`--no-walk --diff-merges=first-parent ${octopus.join(" ")}`), ctx.root);
  return raw.filter((f) => !G.parentsOf(f.Commit, ctx.root).some((p) => (G.blobText(p, f.File, ctx.root) || "").includes(f.Secret)));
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
  const merge = G.mergeMap([...new Set(raw.map((f) => f.Commit).filter(Boolean))], ctx.root);
  const isMerge = (c) => (merge.has(c) ? merge.get(c) : merge.set(c, G.isMerge(c, ctx.root)).get(c));
  const plain = new Set(raw.filter((f) => f.Commit && !isMerge(f.Commit)).map(key));
  return raw.filter((f) => !(f.Commit && isMerge(f.Commit) && plain.has(key(f))));
};

// remerge diffs of conflicted files carry a header that makes gitleaks report "b/<path>".
const normalizeCommits = (ctx, raw) => {
  const kept = dropMergeRepeats(ctx, raw.map((f) => (/^b\//.test(f.File || "") && f.Commit && !G.hasPath(f.Commit, f.File, ctx.root) && G.hasPath(f.Commit, f.File.slice(2), ctx.root) ? { ...f, File: f.File.slice(2) } : f)));
  ctx.lineOf.prefetch(kept);
  return F.normalize(kept, { pathPrefix: ctx.root, lineOf: ctx.lineOf });
};

// Parses git's pre-push stdin: "<local ref> <local sha> <remote ref> <remote sha>".
const parsePushRefs = (text) =>
  String(text || "")
    .split(/\r?\n/)
    .map((l) => l.trim().split(/\s+/))
    .filter((p) => p.length === 4)
    .map(([localRef, localSha, remoteRef, remoteSha]) => ({ localRef, localSha, remoteRef, remoteSha }));

// Excludes commits the target remote already has (its tracking refs). The remote comes from the hook ($1, through
// GITLEAKS_PUSH_REMOTE) or the pre-commit framework; unknown (a URL, a manual run): every remote, as before.
const notRemotes = (root, env) => {
  const remote = env.GITLEAKS_PUSH_REMOTE || env.PRE_COMMIT_REMOTE_NAME;
  return remote && /^[\w.-]+$/.test(remote) && G.tryGit(["config", "--get", `remote.${remote}.url`], { cwd: root }) ? `--not --remotes=${remote}` : "--not --remotes";
};

const pushRanges = (refs, root, env = process.env) => {
  const not = notRemotes(root, env);
  // The pre-commit framework passes only the first pushed ref in env vars: other branches and tags in the push are
  // covered by every unpushed branch and tag.
  if (refs.length === 0 && env.PRE_COMMIT_FROM_REF && env.PRE_COMMIT_TO_REF) {
    const from = env.PRE_COMMIT_FROM_REF;
    return [!ZERO_SHA.test(from) && G.hasCommit(from, root) ? `${from}..${env.PRE_COMMIT_TO_REF}` : `${env.PRE_COMMIT_TO_REF} ${not}`, `--branches --tags ${not}`];
  }
  // A push that includes the root commit: pre-commit sets only the pushed local ref (which may not be HEAD).
  const local = env.PRE_COMMIT_LOCAL_BRANCH;
  if (refs.length === 0 && local && !/\s/.test(local) && G.hasCommit(local, root)) return [`${local} ${not}`, `--branches --tags ${not}`];
  // No ref lines (an earlier command in the hook, e.g. `git lfs pre-push`, read them): every unpushed branch and tag.
  if (refs.length === 0) return [`HEAD --branches --tags ${not}`];
  return refs
    .filter((r) => !ZERO_SHA.test(r.localSha))
    .map((r) => (!ZERO_SHA.test(r.remoteSha) && G.hasCommit(r.remoteSha, root) ? `${r.remoteSha}..${r.localSha}` : `${r.localSha} ${not}`));
};

const scanPush = async (ctx) => {
  const ranges = pushRanges(parsePushRefs(ctx.opts.pushRefs), ctx.root);
  if (/^HEAD --branches/.test(ranges[0])) ctx.log("No ref lines on stdin (run the scanner before any command that reads them): scanning every unpushed branch and tag.");
  const findings = [];
  for (const logOpts of ranges) {
    const count = G.commitCount(logOpts.split(" "), ctx.root);
    if (count === 0) {
      ctx.log(`No new commits to scan for ${logOpts}.`);
      continue;
    }
    ctx.log(`Scanning ${count} commit(s) to push (${logOpts})...`);
    const raw = await ctx.run(ctx.gitTarget(withMerges(ctx, logOpts)), ctx.root);
    findings.push(...normalizeCommits(ctx, [...raw, ...(await octopusFindings(ctx, logOpts))]));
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
    // --text: git prints "Binary files differ" instead of the content for a NUL byte or a user's -diff/binary attribute.
    gitTarget: (logOpts) => ({ type: "git", path: gitDir, logOpts: `--text --no-textconv --no-ext-diff ${logOpts}` }),
    cache: useCache ? ScanCache.open(path.join(gitDir, "gitleaks-secret-scanner-cache.json")) : null,
    cacheSalt: useCache ? sha256([pkg.version, engine.version || engine.binaryPath, configSalt(configPath, root), passThrough.join("\0")].join("\0")) : null,
    lineOf: lineReader(root),
    // Findings in files outside the repo: repo .gitleaksignore / baseline entries never apply to them.
    outside: new WeakSet(),
    run: async (target, cwd) => {
      const go = (config) => runEngine({ binaryPath: engine.binaryPath, version: engine.version, target, cwd, configPath: config, passThrough, verbose: opts.verbose });
      if (target.type !== "dir") return go(configPath);
      // Dir scans run in a temp folder: an explicit config (so a scanned .gitleaks.toml is never auto-loaded) whose
      // relative GITLEAKS_CONFIG and extend paths resolve from the repo root, as in the git modes.
      const cfgDir = makeTempDir("config");
      try {
        return await go(portableConfig(dirConfigText(configPath, root), root, cfgDir));
      } finally {
        removeDir(cfgDir);
      }
    },
  };

  const result = await MODES[mode](ctx);
  const ignoreEntries = F.loadIgnoreEntries(root, userPath(opts.ignorePath, root, opts.cwd));
  const baselinePath = userPath(opts.baselinePath, root, opts.cwd);
  const baseline = baselinePath ? F.loadBaseline(baselinePath) : [];
  // The baseline in use holds digests: a digest it records is not a secret. Anything else in it is still reported.
  const baselineFile = baselinePath && toPosix(path.relative(root, baselinePath));
  const isDigest = (f) => f.File === baselineFile && baseline.some((b) => b.hash && b.hash === f.Secret);
  const all = F.dedupe(result.findings).filter((f) => !isDigest(f));
  const ignorable = (f) => !ctx.outside.has(f);
  const ignored = all.filter((f) => ignorable(f) && F.isIgnored(f, ignoreEntries)).length;
  const findings = all.filter((f) => !ignorable(f) || (!F.isIgnored(f, ignoreEntries) && !(baseline.length && F.inBaseline(f, baseline))));
  // A kept finding's commit Message can quote a suppressed secret.
  F.suppressedSecrets.set(findings, result.findings.map((f) => f.Secret).filter((x) => typeof x === "string" && x));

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

module.exports = { scan, parsePushRefs, pushRanges, findConfig, dirConfigText, portableConfig };
