"use strict";

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

// Strict x.y.z (optional leading v): versions become cache paths, so no suffixes, slashes or dots beyond these.
const VERSION_RE = /^v?(\d+)\.(\d+)\.(\d+)$/;

const parseVersion = (v) => {
  const m = VERSION_RE.exec(String(v || "").trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
};

const isValidVersion = (v) => parseVersion(v) !== null;

const normalizeVersion = (v) => String(v).trim().replace(/^v/, "");

// Negative when a < b, positive when a > b; unparsable versions sort last.
const compareVersions = (a, b) => {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb) return pa ? 1 : pb ? -1 : 0;
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] - pb[i];
  return 0;
};

const sha256 = (data) => crypto.createHash("sha256").update(data).digest("hex");

const sha256File = (file) =>
  new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    fs.createReadStream(file)
      .on("error", reject)
      .on("data", (chunk) => hash.update(chunk))
      .on("end", () => resolve(hash.digest("hex")));
  });

// Temp dirs and engine processes alive right now: removed / killed if the scan is interrupted (SIGINT, SIGTERM).
const live = { dirs: new Set(), children: new Set(), handlers: null };

const rmQuiet = (dir) => {
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  } catch {} // Windows: antivirus or the indexer can hold a just-written file; never crash a scan over cleanup
};

const onSignal = (sig) => {
  for (const c of live.children) {
    try {
      c.kill();
    } catch {}
  }
  for (const d of live.dirs) rmQuiet(d);
  live.dirs.clear();
  live.children.clear();
  untrapSignals();
  // Re-raise for the default action, unless the host process (an API user) handles the signal itself.
  if (process.listenerCount(sig) === 0) process.kill(process.pid, sig);
};

const trapSignals = () => {
  if (live.handlers) return;
  live.handlers = ["SIGINT", "SIGTERM", "SIGHUP"].map((sig) => {
    const h = () => onSignal(sig);
    process.once(sig, h);
    return [sig, h];
  });
};

function untrapSignals() {
  if (!live.handlers) return;
  live.handlers.forEach(([sig, h]) => process.removeListener(sig, h));
  live.handlers = null;
}

const settle = () => {
  if (!live.dirs.size && !live.children.size) untrapSignals();
};

const makeTempDir = (prefix) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `gss-${prefix}-`));
  live.dirs.add(dir);
  trapSignals();
  return dir;
};

const removeDir = (dir) => {
  if (!dir) return;
  rmQuiet(dir);
  live.dirs.delete(dir);
  settle();
};

// Kills `child` if the scan is interrupted; returns a function that stops tracking it.
const trackChild = (child) => {
  live.children.add(child);
  trapSignals();
  return () => {
    live.children.delete(child);
    settle();
  };
};

// Writes via a temp file renamed over `file`: a symlink planted at `file` is replaced, never followed.
// within: the written file must resolve (symlinked folders included) inside this folder.
const safeWriteFile = (file, data, { within } = {}) => {
  const abs = path.resolve(file);
  if (within && !isWithin(within, abs)) {
    throw new UserError(`Refusing to write ${file}: it is outside ${within}.`, "Paths in .gitleaksrc / package.json must stay inside the repository. Use a command-line flag for other locations.");
  }
  if (within && inGitPath(within, abs)) throw new UserError(`Refusing to write ${file}: it is inside a .git folder.`, "Paths in .gitleaksrc / package.json must be in the working tree. Use a command-line flag for other locations.");
  const tmp = `${abs}.gss-${process.pid}-${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    if (within && (!isWithin(within, abs) || inGitPath(within, abs))) throw new UserError(`Refusing to write ${file}: a symlinked folder points outside ${within}.`);
    fs.writeFileSync(tmp, data, { flag: "wx" });
    // Keep the mode of a file being replaced (a report locked to 0600 must not become world-readable).
    const prev = (() => {
      try {
        return fs.statSync(abs);
      } catch {
        return null;
      }
    })();
    if (prev && prev.isFile()) fs.chmodSync(tmp, prev.mode & 0o777);
    fs.renameSync(tmp, abs);
  } catch (err) {
    rmQuiet(tmp);
    if (err instanceof UserError) throw err;
    // A dangling symlinked folder, a file where a folder should be, no permission: a path problem, not a bug.
    throw new UserError(`Could not write ${file}: ${err.message}`, "Check the report / baseline path (and any symlinked folder on it).");
  }
};

// Real path of `p`, or of its nearest existing folder plus the rest (a file not written yet).
// A dangling symlink is followed to where it points, so a link to a missing folder outside is still outside.
const realish = (p, hops = 0) => {
  try {
    return fs.realpathSync.native(p);
  } catch {
    try {
      if (hops < 40 && fs.lstatSync(p).isSymbolicLink()) return realish(path.resolve(path.dirname(p), fs.readlinkSync(p)), hops + 1);
    } catch {}
    const parent = path.dirname(p);
    return parent === p ? p : path.join(realish(parent, hops), path.basename(p));
  }
};

const isWithin = (root, abs) => {
  const rel = path.relative(realish(path.resolve(root)), realish(path.resolve(abs)));
  return rel !== "" && rel.split(path.sep)[0] !== ".." && !path.isAbsolute(rel);
};

// True when abs (symlinks resolved) sits in a .git folder below root: git's own files are never report targets.
const inGitPath = (root, abs) =>
  path
    .relative(realish(path.resolve(root)), realish(path.resolve(abs)))
    .split(path.sep)
    .some((s) => s.toLowerCase() === ".git");

// A URL with its user:password@ part masked, for messages (Node sends URL credentials as Basic auth, so mirrors may hold them).
const redactUrl = (u) => String(u).replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/?#]*@/i, "$1***@");

const toPosix = (p) => p.split(path.sep).join("/");

const useColor = (stream) =>
  !process.env.NO_COLOR && process.env.FORCE_COLOR !== "0" && (Boolean(process.env.FORCE_COLOR) || Boolean(stream && stream.isTTY));

const paint = (stream) => {
  const on = useColor(stream);
  const wrap = (code) => (s) => (on ? `\u001b[${code}m${s}\u001b[0m` : String(s));
  return { red: wrap(31), green: wrap(32), yellow: wrap(33), cyan: wrap(36), dim: wrap(2), bold: wrap(1) };
};

// Thrown for user-facing failures: printed without a stack trace, exit code 2.
class UserError extends Error {
  constructor(message, hint) {
    super(message);
    this.name = "UserError";
    this.hint = hint;
  }
}

module.exports = {
  parseVersion,
  isValidVersion,
  normalizeVersion,
  compareVersions,
  sha256,
  sha256File,
  makeTempDir,
  removeDir,
  trackChild,
  safeWriteFile,
  isWithin,
  inGitPath,
  realish,
  toPosix,
  redactUrl,
  useColor,
  paint,
  UserError,
};
