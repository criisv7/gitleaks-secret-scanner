"use strict";

const fs = require("fs");
const path = require("path");
const { execFileSync, spawnSync } = require("child_process");

const { UserError } = require("./util");

const MAX_BUFFER = 1024 * 1024 * 1024;
// Blobs up to batchBytes go through one `cat-file --batch` per chunk of that size; bigger ones stream straight to disk.
const limits = { batchBytes: 64 * 1024 * 1024, batchCount: 500 };
const CLASH_CODES = ["EEXIST", "ENOTDIR", "EISDIR"];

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
  // A throwaway index: core.safecrlf (on with autocrlf on many Windows setups) would only abort the scan.
  // --sparse (git 2.34+): in a sparse checkout, add refuses (and fails) on files outside the cone.
  git(["-c", "core.safecrlf=false", "add", "-A", ...(gitAtLeast(2, 34, cwd) ? ["--sparse"] : []), "--", "."], { cwd, env });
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

// Paths as raw bytes (latin1 strings: one char per byte), so names that are not valid UTF-8 never decode to the same string.
const changedFiles = (base, head, cwd) =>
  splitZ(git(["diff", "--name-only", "-z", "--no-renames", "--diff-filter=d", base, head, "--"], { cwd, encoding: "latin1" }));

// A raw (latin1) path as text for display and for the scan folder.
const decodePath = (raw) => Buffer.from(raw, "latin1").toString("utf8");

const mergeBase = (a, b, cwd) => {
  const out = tryGit(["merge-base", a, b], { cwd });
  return out ? out.trim() : null;
};

const isShallow = (cwd) => (tryGit(["rev-parse", "--is-shallow-repository"], { cwd }) || "").trim() === "true";

// --depth=1 only in a shallow clone: in a full one it would make the commit a shallow root and hide its merge base.
const fetchCommit = (sha, cwd) => tryGit(["fetch", "--no-tags", "--quiet", ...(isShallow(cwd) ? ["--depth=1"] : []), "origin", sha], { cwd }) !== null;

const unshallow = (cwd) => tryGit(["fetch", "--no-tags", "--quiet", "--unshallow", "origin"], { cwd }) !== null;

// Tree entries of `rev` by raw (latin1) path: { type, id }. -z keeps any path (even one with a newline) byte-exact.
const treeEntries = (rev, cwd) => {
  const out = new Map();
  for (const rec of splitZ(git(["ls-tree", "-r", "-z", "--full-tree", rev], { cwd, encoding: "latin1" }))) {
    const m = /^\d+ (\w+) ([0-9a-f]+)\t([\s\S]+)$/.exec(rec);
    if (m) out.set(m[3], { type: m[1], id: m[2] });
  }
  return out;
};

// Sizes of blob ids, in order, via one `git cat-file --batch-check`.
const blobSizes = (ids, cwd) => {
  const out = git(["cat-file", "--batch-check"], { cwd, input: ids.join("\n") + "\n" }).split("\n");
  return ids.map((id, i) => {
    const m = /^([0-9a-f]+) blob (\d+)$/.exec(out[i] || "");
    if (!m || m[1] !== id) throw new Error(`git cat-file returned an unexpected response for blob ${id}.`);
    return Number(m[2]);
  });
};

// Writes the blobs of `files` (raw latin1 paths, as changedFiles returns them) at `rev` under destDir (at as(file)) fed blob ids, never paths: small blobs in chunks
// through `git cat-file --batch`, large ones streamed to disk, so memory stays bounded however big the change is.
// Files are created exclusively: when the target (or a folder on its way) already exists, as happens when the
// filesystem folds two names into one, onClash(file) is called and the file is left for another folder; without
// onClash that throws. Throws on any unexpected git response, so a file is never silently left unscanned.
const writeBlobsAt = (rev, files, destDir, cwd, as = (f) => f, onClash = null) => {
  const tree = treeEntries(rev, cwd);
  const todo = files.filter((f) => {
    const e = tree.get(f);
    if (!e) throw new Error(`${JSON.stringify(f)} is not in ${rev}.`);
    return e.type === "blob"; // gitlinks (submodules) have no content here
  });
  if (todo.length === 0) return [];
  const root = path.resolve(destDir) + path.sep;
  const written = [];
  // Opens the target exclusively; null when it clashes with a file already written.
  const open = (file) => {
    const target = path.join(destDir, as(file));
    if (!path.resolve(target).startsWith(root)) throw new Error(`Refusing to write ${JSON.stringify(file)} outside the scan folder.`);
    try {
      fs.mkdirSync(path.dirname(target), { recursive: true });
      return fs.openSync(target, "wx");
    } catch (err) {
      if (!onClash || !CLASH_CODES.includes(err.code)) throw err;
      onClash(file);
      return null;
    }
  };
  const sizes = blobSizes(todo.map((f) => tree.get(f).id), cwd);
  const small = [];
  todo.forEach((file, i) => {
    if (sizes[i] <= limits.batchBytes) return small.push({ file, size: sizes[i] });
    const fd = open(file);
    if (fd === null) return;
    try {
      const res = spawnSync("git", ["cat-file", "blob", tree.get(file).id], { cwd, stdio: ["ignore", fd, "pipe"] });
      if (res.status !== 0 || fs.fstatSync(fd).size !== sizes[i]) throw new Error(`git cat-file failed for ${JSON.stringify(file)}: ${res.error ? res.error.message : res.stderr.toString()}`);
    } finally {
      fs.closeSync(fd);
    }
    written.push(file);
  });
  for (let i = 0; i < small.length; ) {
    const chunk = [];
    let bytes = 0;
    while (i < small.length && chunk.length < limits.batchCount && (chunk.length === 0 || bytes + small[i].size <= limits.batchBytes)) {
      bytes += small[i].size;
      chunk.push(small[i++].file);
    }
    const input = chunk.map((f) => tree.get(f).id).join("\n") + "\n";
    const res = spawnSync("git", ["cat-file", "--batch"], { cwd, input, maxBuffer: bytes + chunk.length * 128 + 1024 });
    if (res.status !== 0) throw new Error(`git cat-file failed: ${res.error ? res.error.message : res.stderr.toString()}`);
    const out = res.stdout;
    let pos = 0;
    for (const file of chunk) {
      const nl = out.indexOf(0x0a, pos);
      const m = nl < 0 ? null : /^([0-9a-f]+) blob (\d+)$/.exec(out.toString("utf8", pos, nl));
      const size = m ? Number(m[2]) : 0;
      if (!m || m[1] !== tree.get(file).id || nl + 1 + size > out.length) throw new Error(`git cat-file returned an unexpected response for ${JSON.stringify(file)}.`);
      const fd = open(file);
      if (fd !== null) {
        try {
          fs.writeSync(fd, out, nl + 1, size);
        } finally {
          fs.closeSync(fd);
        }
        written.push(file);
      }
      pos = nl + 1 + size + 1;
    }
    if (pos !== out.length) throw new Error("git cat-file returned more objects than requested.");
  }
  return written;
};

const splitLines = (buf) => {
  const lines = [];
  for (let pos = 0; pos <= buf.length; ) {
    const nl = buf.indexOf(0x0a, pos);
    const end = nl < 0 ? buf.length : nl;
    lines.push(buf.subarray(pos, end));
    pos = end + 1;
  }
  return lines;
};

// Lines of many `<rev>:<file>` blobs ([{ rev, file }]) via `git cat-file --batch`: Map "rev:file" -> lines (null if missing).
const blobsLines = (pairs, cwd) => {
  const out = new Map();
  const batchable = pairs.filter((p) => !/[\n\r]/.test(p.file));
  pairs.filter((p) => !batchable.includes(p)).forEach((p) => out.set(`${p.rev}:${p.file}`, blobLines(p.rev, p.file, cwd)));
  for (let i = 0; i < batchable.length; i += limits.batchCount) {
    const chunk = batchable.slice(i, i + limits.batchCount);
    const res = spawnSync("git", ["cat-file", "--batch"], { cwd, input: chunk.map((p) => `${p.rev}:${p.file}`).join("\n") + "\n", maxBuffer: MAX_BUFFER });
    const buf = res.status === 0 ? res.stdout : null;
    let pos = 0;
    for (const p of chunk) {
      const key = `${p.rev}:${p.file}`;
      const nl = buf ? buf.indexOf(0x0a, pos) : -1;
      if (nl < 0) {
        out.set(key, blobLines(p.rev, p.file, cwd)); // unexpected output: fall back to one lookup each
        continue;
      }
      const m = /^[0-9a-f]+ (\w+) (\d+)$/.exec(buf.toString("utf8", pos, nl));
      if (!m) {
        out.set(key, null); // "<rev:path> missing"
        pos = nl + 1;
        continue;
      }
      const size = Number(m[2]);
      out.set(key, m[1] === "blob" ? splitLines(buf.subarray(nl + 1, nl + 1 + size)) : null);
      pos = nl + 1 + size + 1;
    }
  }
  return out;
};

// Lines of `<rev>:<file>` as Buffers, or null when it does not exist.
const blobLines = (rev, file, cwd) => {
  const buf = tryGit(["cat-file", "blob", `${rev}:${file}`], { cwd, encoding: "buffer" });
  return buf ? splitLines(buf) : null;
};

// Text of `<rev>:<file>`, or null when it does not exist.
const blobText = (rev, file, cwd) => tryGit(["cat-file", "blob", `${rev}:${file}`], { cwd });

const hasPath = (rev, file, cwd) => tryGit(["cat-file", "-e", `${rev}:${file}`], { cwd }) !== null;

const parentsOf = (rev, cwd) => (tryGit(["rev-list", "--parents", "-n", "1", rev], { cwd }) || "").trim().split(/\s+/).slice(1);

const isMerge = (rev, cwd) => parentsOf(rev, cwd).length > 1;

// Merge status of many commits with one `git rev-list`: Map sha -> boolean (missing entries: look up one by one).
const mergeMap = (revs, cwd) => {
  const out = new Map();
  if (!revs.length) return out;
  const text = tryGit(["rev-list", "--no-walk=unsorted", "--parents", "--stdin"], { cwd, input: revs.join("\n") + "\n" }) || "";
  for (const line of text.split("\n")) {
    const p = line.trim().split(/\s+/);
    if (p[0]) out.set(p[0], p.length > 2);
  }
  return out;
};

// Merges with 3+ parents among the commits `revs` select.
const octopusMerges = (revs, cwd) =>
  (tryGit(["rev-list", "--parents", ...revs], { cwd }) || "")
    .split("\n")
    .map((l) => l.trim().split(/\s+/))
    .filter((p) => p.length > 3)
    .map((p) => p[0]);

const gitAtLeast = (major, minor, cwd) => {
  const m = /(\d+)\.(\d+)/.exec(tryGit(["--version"], { cwd }) || "");
  return Boolean(m) && (Number(m[1]) > major || (Number(m[1]) === major && Number(m[2]) >= minor));
};

// git 2.36+ can diff a merge against its automatic merge result: only what the merge itself added.
const mergeDiffOpt = (cwd) => (gitAtLeast(2, 36, cwd) ? "--diff-merges=remerge" : null);

// Blame of several lines of one file with a single `git blame`: Map line -> { Commit, Author, Email, Date } (null on failure).
const blameLines = (rev, file, lines, cwd) => {
  const wanted = [...new Set(lines)].filter((n) => n >= 1);
  if (!wanted.length) return new Map();
  const out = tryGit(["blame", "--porcelain", ...wanted.flatMap((n) => ["-L", `${n},${n}`]), rev, "--", file], { cwd });
  if (out === null) return null;
  const info = new Map();
  const byLine = new Map();
  let cur = null;
  for (const l of out.split("\n")) {
    const m = /^([0-9a-f]{40,64}) \d+ (\d+)(?: \d+)?$/.exec(l);
    if (m) {
      cur = m[1];
      if (!info.has(cur)) info.set(cur, {});
      byLine.set(Number(m[2]), cur);
    } else if (cur && l && !l.startsWith("\t")) {
      const sp = l.indexOf(" ");
      info.get(cur)[sp < 0 ? l : l.slice(0, sp)] = sp < 0 ? "" : l.slice(sp + 1);
    }
  }
  const res = new Map();
  for (const [n, sha] of byLine) {
    const i = info.get(sha);
    const time = i["author-time"];
    res.set(n, {
      Commit: sha,
      Author: i.author,
      Email: i["author-mail"] ? i["author-mail"].replace(/^<(.*)>$/, "$1") : undefined,
      Date: time ? new Date(Number(time) * 1000).toISOString() : undefined,
    });
  }
  return res;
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
  decodePath,
  hasRenames,
  emptyTree,
  treeChanges,
  mergeBase,
  fetchCommit,
  isShallow,
  unshallow,
  writeBlobsAt,
  blobLines,
  splitLines,
  blobsLines,
  mergeMap,
  blameLines,
  limits,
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
