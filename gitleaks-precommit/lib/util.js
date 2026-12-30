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

const makeTempDir = (prefix) => fs.mkdtempSync(path.join(os.tmpdir(), `gss-${prefix}-`));

const removeDir = (dir) => {
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
};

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
  toPosix,
  useColor,
  paint,
  UserError,
};
