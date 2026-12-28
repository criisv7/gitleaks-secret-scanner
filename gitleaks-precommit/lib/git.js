"use strict";

const fs = require("fs");
const path = require("path");
const { execFileSync, spawnSync } = require("child_process");

const { UserError } = require("./util");

const MAX_BUFFER = 1024 * 1024 * 1024;

// Identity for throwaway scan commits, so scans work where user.name/email are unset (CI images).
const SCAN_IDENTITY = {
  GIT_AUTHOR_NAME: "gitleaks-secret-scanner",
  GIT_AUTHOR_EMAIL: "scanner@localhost",
  GIT_COMMITTER_NAME: "gitleaks-secret-scanner",
  GIT_COMMITTER_EMAIL: "scanner@localhost",
};

const git = (args, { cwd, env, input, encoding = "utf8" } = {}) =>
  execFileSync("git", ["-c", "core.quotepath=off", ...args], {
    cwd,
    env: env ? { ...process.env, ...env } : process.env,
    input,
    encoding,
    maxBuffer: MAX_BUFFER,
    stdio: ["pipe", "pipe", "pipe"],
  });

const tryGit = (args, opts) => {
  try {
    return git(args, opts);
  } catch {
    return null;
  }
};

const splitZ = (out) => (out ? out.split("\0").filter(Boolean) : []);

const repoRoot = (cwd = process.cwd()) => {
  const out = tryGit(["rev-parse", "--show-toplevel"], { cwd });
  if (!out) throw new UserError("Not inside a git repository.", "Run the scanner from a git working tree (git init / git clone first).");
  return out.trim();
};

const absoluteGitDir = (cwd) => git(["rev-parse", "--absolute-git-dir"], { cwd }).trim();

const hasCommit = (rev, cwd) => tryGit(["rev-parse", "--verify", "--quiet", `${rev}^{commit}`], { cwd }) !== null;

const revParse = (rev, cwd) => git(["rev-parse", "--verify", `${rev}^{commit}`], { cwd }).trim();

const stagedFiles = (cwd) => splitZ(git(["diff", "--cached", "--name-only", "-z", "--no-renames"], { cwd }));

const gitPath = (name, cwd) => {
  const p = git(["rev-parse", "--git-path", name], { cwd }).trim();
  return path.isAbsolute(p) ? p : path.join(cwd, p);
};

// Commits a tree without touching refs; returns the commit sha.
const commitTree = (tree, parent, cwd) =>
  git(["commit-tree", tree, ...(parent ? ["-p", parent] : []), "-m", "gitleaks-secret-scanner virtual commit"], { cwd, env: SCAN_IDENTITY }).trim();

// Tree of the current index (staged changes).
const indexTree = (cwd) => git(["write-tree"], { cwd }).trim();

// Tree of the whole working tree (tracked changes + untracked, honouring .gitignore), via a scratch index.
const workingTree = (cwd, scratchDir) => {
  const scratchIndex = path.join(scratchDir, "index");
  const realIndex = gitPath("index", cwd);
  if (fs.existsSync(realIndex)) fs.copyFileSync(realIndex, scratchIndex);
  const env = { GIT_INDEX_FILE: scratchIndex };
  git(["add", "-A", "--", "."], { cwd, env });
  return git(["write-tree"], { cwd, env }).trim();
};

const emptyTree = (cwd) => git(["hash-object", "-t", "tree", "--stdin"], { cwd, input: "" }).trim();

// Per-file blob changes between two trees: [{ path, oldBlob, newBlob }].
const treeChanges = (fromTree, toTree, cwd) => {
  const parts = git(["diff-tree", "-r", "-z", "--no-renames", "--raw", fromTree, toTree], { cwd }).split("\0");
  const out = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const m = /^:\d+ \d+ ([0-9a-f]+) ([0-9a-f]+) \w/.exec(parts[i]);
    if (m) out.push({ path: parts[i + 1], oldBlob: m[1], newBlob: m[2] });
  }
  return out;
};

const changedFiles = (base, head, cwd) =>
  splitZ(git(["diff", "--name-only", "-z", "--no-renames", "--diff-filter=d", base, head, "--"], { cwd }));

const mergeBase = (a, b, cwd) => {
  const out = tryGit(["merge-base", a, b], { cwd });
  return out ? out.trim() : null;
};

const fetchCommit = (sha, cwd) => tryGit(["fetch", "--no-tags", "--quiet", "--depth=1", "origin", sha], { cwd }) !== null;

// Writes `<rev>:<path>` blobs for each path under destDir in one `git cat-file --batch` call.
const writeBlobsAt = (rev, files, destDir, cwd) => {
  if (files.length === 0) return [];
  const input = files.map((f) => `${rev}:${f}`).join("\n") + "\n";
  const res = spawnSync("git", ["cat-file", "--batch"], { cwd, input, maxBuffer: MAX_BUFFER });
  if (res.status !== 0) throw new Error(`git cat-file failed: ${res.stderr.toString()}`);
  const out = res.stdout;
  const written = [];
  let pos = 0;
  for (const file of files) {
    const nl = out.indexOf(0x0a, pos);
    const header = out.toString("utf8", pos, nl);
    pos = nl + 1;
    const m = /^[0-9a-f]+ (\w+) (\d+)$/.exec(header);
    if (!m) continue; // "<obj> missing" (e.g. submodule entries)
    const size = Number(m[2]);
    const content = out.subarray(pos, pos + size);
    pos += size + 1;
    if (m[1] !== "blob") continue;
    const target = path.join(destDir, file);
    if (!path.resolve(target).startsWith(path.resolve(destDir) + path.sep)) continue;
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content);
    written.push(file);
  }
  return written;
};

const blame = (rev, file, line, cwd) => {
  const out = tryGit(["blame", "--porcelain", "-L", `${line},${line}`, rev, "--", file], { cwd });
  if (!out) return null;
  const field = (re) => (re.exec(out) || [])[1];
  const time = field(/^author-time (\d+)$/m);
  return {
    Commit: field(/^([0-9a-f]{40,64}) /m),
    Author: field(/^author (.+)$/m),
    Email: field(/^author-mail <(.*)>$/m),
    Date: time ? new Date(Number(time) * 1000).toISOString() : undefined,
  };
};

const upstreamOf = (cwd) => {
  const out = tryGit(["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], { cwd });
  return out ? out.trim() : null;
};

const commitCount = (revs, cwd) => Number((tryGit(["rev-list", "--count", ...[].concat(revs)], { cwd }) || "0").trim());

module.exports = {
  git,
  tryGit,
  repoRoot,
  absoluteGitDir,
  hasCommit,
  revParse,
  stagedFiles,
  gitPath,
  commitTree,
  indexTree,
  workingTree,
  changedFiles,
  emptyTree,
  treeChanges,
  mergeBase,
  fetchCommit,
  writeBlobsAt,
  blame,
  upstreamOf,
  commitCount,
  SCAN_IDENTITY,
};
