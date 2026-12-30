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

// True when a rename- and copy-detecting diff of the two trees pairs any files up.
const hasRenames = (fromTree, toTree, cwd) => git(["diff-tree", "-r", "-z", "-M", "-C", "--diff-filter=RC", "--name-only", fromTree, toTree], { cwd }) !== "";

const changedFiles = (base, head, cwd) =>
  splitZ(git(["diff", "--name-only", "-z", "--no-renames", "--diff-filter=d", base, head, "--"], { cwd }));

const mergeBase = (a, b, cwd) => {
  const out = tryGit(["merge-base", a, b], { cwd });
  return out ? out.trim() : null;
};

const fetchCommit = (sha, cwd) => tryGit(["fetch", "--no-tags", "--quiet", "--depth=1", "origin", sha], { cwd }) !== null;

// Tree entries of `rev` by path: { type, id }. -z keeps any path (even one with a newline) byte-exact.
const treeEntries = (rev, cwd) => {
  const out = new Map();
  for (const rec of splitZ(git(["ls-tree", "-r", "-z", "--full-tree", rev], { cwd }))) {
    const m = /^\d+ (\w+) ([0-9a-f]+)\t([\s\S]+)$/.exec(rec);
    if (m) out.set(m[3], { type: m[1], id: m[2] });
  }
  return out;
};

// Writes the blobs of `files` at `rev` under destDir (at as(file)) via one `git cat-file --batch` fed blob ids, never paths.
// Throws on any unexpected response, so a file is never silently left unscanned.
const writeBlobsAt = (rev, files, destDir, cwd, as = (f) => f) => {
  const tree = treeEntries(rev, cwd);
  const todo = files.filter((f) => {
    const e = tree.get(f);
    if (!e) throw new Error(`${JSON.stringify(f)} is not in ${rev}.`);
    return e.type === "blob"; // gitlinks (submodules) have no content here
  });
  if (todo.length === 0) return [];
  const input = todo.map((f) => tree.get(f).id).join("\n") + "\n";
  const res = spawnSync("git", ["cat-file", "--batch"], { cwd, input, maxBuffer: MAX_BUFFER });
  if (res.status !== 0) throw new Error(`git cat-file failed: ${res.stderr.toString()}`);
  const out = res.stdout;
  const root = path.resolve(destDir) + path.sep;
  let pos = 0;
  for (const file of todo) {
    const nl = out.indexOf(0x0a, pos);
    const m = nl < 0 ? null : /^([0-9a-f]+) blob (\d+)$/.exec(out.toString("utf8", pos, nl));
    const size = m ? Number(m[2]) : 0;
    if (!m || m[1] !== tree.get(file).id || nl + 1 + size > out.length) throw new Error(`git cat-file returned an unexpected response for ${JSON.stringify(file)}.`);
    const target = path.join(destDir, as(file));
    if (!path.resolve(target).startsWith(root)) throw new Error(`Refusing to write ${JSON.stringify(file)} outside the scan folder.`);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, out.subarray(nl + 1, nl + 1 + size));
    pos = nl + 1 + size + 1;
  }
  if (pos !== out.length) throw new Error("git cat-file returned more objects than requested.");
  return todo;
};

// Lines of `<rev>:<file>` as Buffers, or null when it does not exist.
const blobLines = (rev, file, cwd) => {
  const buf = tryGit(["cat-file", "blob", `${rev}:${file}`], { cwd, encoding: "buffer" });
  if (!buf) return null;
  const lines = [];
  for (let pos = 0; pos <= buf.length; ) {
    const nl = buf.indexOf(0x0a, pos);
    const end = nl < 0 ? buf.length : nl;
    lines.push(buf.subarray(pos, end));
    pos = end + 1;
  }
  return lines;
};

// Text of `<rev>:<file>`, or null when it does not exist.
const blobText = (rev, file, cwd) => tryGit(["cat-file", "blob", `${rev}:${file}`], { cwd });

const hasPath = (rev, file, cwd) => tryGit(["cat-file", "-e", `${rev}:${file}`], { cwd }) !== null;

const parentsOf = (rev, cwd) => (tryGit(["rev-list", "--parents", "-n", "1", rev], { cwd }) || "").trim().split(/\s+/).slice(1);

const isMerge = (rev, cwd) => parentsOf(rev, cwd).length > 1;

// Merges with 3+ parents among the commits `revs` select.
const octopusMerges = (revs, cwd) =>
  (tryGit(["rev-list", "--parents", ...revs], { cwd }) || "")
    .split("\n")
    .map((l) => l.trim().split(/\s+/))
    .filter((p) => p.length > 3)
    .map((p) => p[0]);

// git 2.36+ can diff a merge against its automatic merge result: only what the merge itself added.
const mergeDiffOpt = (cwd) => {
  const m = /(\d+)\.(\d+)/.exec(tryGit(["--version"], { cwd }) || "");
  return m && (Number(m[1]) > 2 || (Number(m[1]) === 2 && Number(m[2]) >= 36)) ? "--diff-merges=remerge" : null;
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
  hasRenames,
  emptyTree,
  treeChanges,
  mergeBase,
  fetchCommit,
  writeBlobsAt,
  blobLines,
  blobText,
  hasPath,
  mergeDiffOpt,
  isMerge,
  parentsOf,
  octopusMerges,
  blame,
  upstreamOf,
  commitCount,
  SCAN_IDENTITY,
};
