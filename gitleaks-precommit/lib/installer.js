"use strict";

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const C = require("./constants");
const http = require("./http");
const { extractEntry } = require("./archive");
const { compareVersions, isValidVersion, normalizeVersion, sha256, sha256File, UserError, redactUrl } = require("./util");

const MARKER = ".gss-verified.json";

// ARM version Node was built for ("6" on a Raspberry Pi Zero/1); an armv7 engine dies there with SIGILL.
const armVersion = () => Number((process.config && process.config.variables && process.config.variables.arm_version) || 7);
const isArmv6 = (arch = process.arch, armv = armVersion()) => arch === "arm" && armv <= 6;

const assetName = (version, platform = process.platform, arch = process.arch, armv = armVersion()) => {
  const osName = { darwin: "darwin", linux: "linux", win32: "windows" }[platform];
  if (!osName) throw new UserError(`Unsupported platform: ${platform}`, "Set GITLEAKS_BINARY to a gitleaks binary you installed yourself.");
  const archName = { x64: "x64", arm64: "arm64", arm: isArmv6(arch, armv) ? "armv6" : "armv7", ia32: "x32" }[arch];
  if (!archName) throw new UserError(`Unsupported architecture: ${arch}`, "Set GITLEAKS_BINARY to a gitleaks binary you installed yourself.");
  return `gitleaks_${version}_${osName}_${archName}.${osName === "windows" ? "zip" : "tar.gz"}`;
};

const TMP_PREFIX = ".tmp-v";
const STALE_TMP_MS = 30 * 60 * 1000;

// Cache path for a version; refuses anything that is not plain x.y.z or that would land outside the cache.
const versionDir = (version) => {
  if (!/^\d+\.\d+\.\d+$/.test(String(version))) throw new UserError(`Invalid gitleaks version "${version}".`, 'Use a version like 8.30.1, or "latest".');
  const root = path.resolve(C.cacheDir());
  const dir = path.resolve(root, `v${version}`);
  if (path.dirname(dir) !== root) throw new UserError(`Refusing cache path outside ${root}: ${dir}`);
  return dir;
};

// Bundled SHA-256 of the extracted binary for this version/platform, if known.
const knownBinarySha = (version) => {
  try {
    return (C.KNOWN_BINARY_SHA256[version] || {})[assetName(version)] || null;
  } catch {
    return null;
  }
};

// Removes .tmp-v* download dirs older than maxAgeMs (left behind by interrupted installs).
const cleanTempDirs = (maxAgeMs = STALE_TMP_MS) => {
  const root = C.cacheDir();
  let removed = 0;
  let entries = [];
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    return 0;
  }
  for (const e of entries) {
    if (!e.isDirectory() || !e.name.startsWith(TMP_PREFIX)) continue;
    const p = path.join(root, e.name);
    try {
      if (maxAgeMs > 0 && Date.now() - fs.statSync(p).mtimeMs < maxAgeMs) continue;
      fs.rmSync(p, { recursive: true, force: true });
      removed++;
    } catch {}
  }
  return removed;
};

const parseChecksums = (text) => {
  const map = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^([a-f0-9]{64})\s+\*?(\S+)\s*$/i.exec(line.trim());
    if (m) map[m[2]] = m[1].toLowerCase();
  }
  return map;
};

const expectedChecksum = async (version, asset) => {
  const known = C.KNOWN_CHECKSUMS[version] && C.KNOWN_CHECKSUMS[version][asset];
  if (known) return { sha: known, source: "bundled" };
  const url = `${C.downloadBaseUrl()}/v${version}/gitleaks_${version}_checksums.txt`;
  // Archive and checksums from one plain-http server prove nothing: anyone on the path can replace both (loopback excepted).
  if (!/^(https:|http:\/\/([^/@]*@)?(localhost|127\.0\.0\.1|\[::1\])[:/])/i.test(url)) throw new Error(`${redactUrl(C.downloadBaseUrl())} is plain http, so the checksums file it serves cannot verify gitleaks ${version}; only versions with bundled checksums install from an http mirror. Use an https mirror`);
  const sha = parseChecksums(await http.getText(url))[asset];
  if (!sha) throw new Error(`No checksum for ${asset} in ${redactUrl(url)}`);
  return { sha, source: C.downloadBaseUrl() === C.DEFAULT_DOWNLOAD_BASE_URL ? "release checksums file" : "the mirror's checksums file" };
};

const readMarker = (dir) => {
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, MARKER), "utf8"));
  } catch {
    return null;
  }
};

// A cached binary is trusted only if it carries our marker and still hashes to the recorded value,
// and to the bundled KNOWN_BINARY_SHA256 when one exists (the marker alone could be planted).
// Installs made with GITLEAKS_SKIP_CHECKSUM=1 are reused only while that variable is still set, flagged unverified.
const verifiedCachedBinary = async (version) => {
  const dir = versionDir(version);
  const bin = path.join(dir, C.binaryName());
  let marker = readMarker(dir);
  // A 2.x cache has no marker: a binary matching the bundled SHA-256 is verified anyway, so adopt it (offline upgrades).
  if (!marker && fs.existsSync(bin)) marker = await adoptLegacyBinary(version, dir, bin);
  if (!marker || !fs.existsSync(bin)) return { bin, ok: false, reason: marker ? "binary missing" : "not verified by 3.x" };
  const actual = await sha256File(bin);
  if (actual !== marker.binarySha256) return { bin, ok: false, reason: "binary hash changed since install" };
  const known = knownBinarySha(version);
  if (known) return actual === known ? { bin, ok: true, marker, unverified: false } : { bin, ok: false, reason: "binary does not match the bundled SHA-256" };
  if (marker.checksumSkipped) {
    return process.env.GITLEAKS_SKIP_CHECKSUM === "1"
      ? { bin, ok: true, marker, unverified: true }
      : { bin, ok: false, reason: "installed with GITLEAKS_SKIP_CHECKSUM=1, never verified" };
  }
  return { bin, ok: true, marker, unverified: false };
};

// Writes the marker for a marker-less cached binary that hashes to the bundled value; null otherwise.
const adoptLegacyBinary = async (version, dir, bin) => {
  const known = knownBinarySha(version);
  if (!known || (await sha256File(bin)) !== known) return null;
  const marker = { version, asset: assetName(version), binarySha256: known, verifiedAt: new Date().toISOString(), adopted: true };
  try {
    fs.writeFileSync(path.join(dir, MARKER), JSON.stringify(marker, null, 2));
  } catch {} // read-only cache: still verified for this run
  return marker;
};

// Removes `dir` if the process is interrupted, then re-raises the signal.
const cleanupOnSignal = (dir) => {
  const handlers = ["SIGINT", "SIGTERM"].map((sig) => {
    const h = () => {
      fs.rmSync(dir, { recursive: true, force: true });
      off();
      process.kill(process.pid, sig);
    };
    process.once(sig, h);
    return [sig, h];
  });
  const off = () => handlers.forEach(([sig, h]) => process.removeListener(sig, h));
  return off;
};

const installVersion = async (version, log = () => {}) => {
  const asset = assetName(version);
  const root = C.cacheDir();
  const target = versionDir(version);
  fs.mkdirSync(root, { recursive: true });
  cleanTempDirs();
  const tmp = fs.mkdtempSync(path.join(root, `${TMP_PREFIX}${version}-`));
  const offSignal = cleanupOnSignal(tmp);
  try {
    const archivePath = path.join(tmp, asset);
    const url = `${C.downloadBaseUrl()}/v${version}/${asset}`;
    log(`Downloading gitleaks ${version} (${asset})...`);
    try {
      await http.download(url, archivePath);
    } catch (err) {
      if (err.statusCode === 404) {
        throw new UserError(
          `gitleaks ${version} has no release asset ${asset} (404).`,
          `Check https://github.com/gitleaks/gitleaks/releases/tag/v${version}, pick another version, or set GITLEAKS_BINARY.`,
        );
      }
      throw new UserError(`Could not download gitleaks ${version}: ${err.message}`, networkHint());
    }

    const archiveSha = await sha256File(archivePath);
    const skipped = process.env.GITLEAKS_SKIP_CHECKSUM === "1";
    if (skipped) {
      log("⚠️  GITLEAKS_SKIP_CHECKSUM=1: the downloaded archive was NOT verified.");
    } else {
      let expected;
      try {
        expected = await expectedChecksum(version, asset);
      } catch (err) {
        throw new UserError(
          `Could not obtain the checksum for ${asset}: ${err.message}`,
          "The binary was not installed. Retry, use a mirror that also serves the checksums file, or (not recommended) set GITLEAKS_SKIP_CHECKSUM=1.",
        );
      }
      if (archiveSha !== expected.sha) {
        throw new UserError(
          `Checksum mismatch for ${asset}: expected ${expected.sha}, got ${archiveSha}.`,
          "The download was corrupted or tampered with and has been discarded. Do not bypass this check.",
        );
      }
      log(`Verified SHA-256 (${expected.source}).`);
    }

    const binary = extractEntry(archivePath, C.binaryName());
    const known = knownBinarySha(version);
    if (known && sha256(binary) !== known) {
      throw new UserError(`The gitleaks ${version} binary does not match the bundled SHA-256.`, "The download was corrupted or tampered with and has been discarded.");
    }
    const stage = path.join(tmp, "v");
    fs.mkdirSync(stage);
    const binPath = path.join(stage, C.binaryName());
    fs.writeFileSync(binPath, binary, { mode: 0o755 });
    fs.writeFileSync(
      path.join(stage, MARKER),
      JSON.stringify(
        { version, asset, archiveSha256: archiveSha, binarySha256: sha256(binary), ...(skipped && !known ? { checksumSkipped: true } : { verifiedAt: new Date().toISOString() }) },
        null,
        2,
      ),
    );

    const raced = await verifiedCachedBinary(version);
    if (raced.ok) return raced.bin; // installed by a concurrent process meanwhile
    // Never delete the old install in place: on Windows a running gitleaks.exe survives and leaves a half-deleted dir.
    try {
      if (fs.existsSync(target)) {
        const old = `${tmp}-old`;
        renameRetry(target, old);
        try {
          fs.rmSync(old, { recursive: true, force: true, maxRetries: 3 });
        } catch {} // still in use: swept later by cleanTempDirs
      }
      renameRetry(stage, target);
    } catch (err) {
      // Another process installed it concurrently, or still runs the old binary: accept a verified install.
      const cached = await verifiedCachedBinary(version);
      if (cached.ok) return cached.bin;
      throw err;
    }
    return path.join(target, C.binaryName());
  } finally {
    offSignal();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
};

// Windows: antivirus or a just-exited gitleaks.exe can hold a folder for a moment (EPERM/EACCES/EBUSY on rename).
const RENAME_RETRY = new Set(["EPERM", "EACCES", "EBUSY"]);
const renameRetry = (from, to, tries = 10) => {
  for (let i = 1; ; i++) {
    try {
      return fs.renameSync(from, to);
    } catch (err) {
      if (process.platform !== "win32" || !RENAME_RETRY.has(err.code) || i >= tries) throw err;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50 * i);
    }
  }
};

const networkHint = () =>
  [
    "Check your connection to github.com.",
    "Behind a proxy? Set HTTPS_PROXY. Using a mirror? Set GITLEAKS_DOWNLOAD_BASE_URL.",
    "Or install gitleaks yourself and set GITLEAKS_BINARY=/path/to/gitleaks (or use --use-system-binary).",
  ].join("\n");

const fetchLatestVersion = async () => {
  const release = await http.getJson(`${C.GITHUB_API_BASE_URL}/repos/gitleaks/gitleaks/releases/latest`, { timeoutMs: 10000 });
  const v = normalizeVersion(release && release.tag_name);
  if (!isValidVersion(v)) throw new Error(`unexpected release tag "${release && release.tag_name}"`);
  return v;
};

const fetchAvailableVersions = async (limit = 20) => {
  const releases = await http.getJson(`${C.GITHUB_API_BASE_URL}/repos/gitleaks/gitleaks/releases?per_page=${limit}`, { timeoutMs: 10000 });
  return releases
    .filter((r) => !r.prerelease && !r.draft)
    .map((r) => ({ version: normalizeVersion(r.tag_name), published: r.published_at }))
    .filter((r) => isValidVersion(r.version));
};

const listCachedVersions = () => {
  const root = C.cacheDir();
  if (!fs.existsSync(root)) return [];
  return fs
    .readdirSync(root)
    .filter((d) => /^v\d+\.\d+\.\d+$/.test(d))
    .map((d) => d.slice(1))
    .sort((a, b) => compareVersions(b, a));
};

const findOnPath = (name) => {
  const exts = process.platform === "win32" ? (process.env.PATHEXT || ".EXE").split(";") : [""];
  for (const dir of (process.env.PATH || "").split(path.delimiter).filter(Boolean)) {
    for (const ext of exts) {
      const candidate = path.join(dir, process.platform === "win32" && !name.toLowerCase().endsWith(ext.toLowerCase()) ? name + ext.toLowerCase() : name);
      try {
        fs.accessSync(candidate, fs.constants.X_OK);
        if (fs.statSync(candidate).isFile()) return path.resolve(candidate);
      } catch {}
    }
  }
  return null;
};

const engineVersionOf = (binaryPath) => {
  try {
    const out = execFileSync(binaryPath, ["version"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 15000 }).trim();
    const m = /(\d+\.\d+\.\d+)/.exec(out);
    return m ? m[1] : null;
  } catch {
    return null;
  }
};

// Picks the version to use: explicit request > "latest" lookup > pinned default.
const resolveVersion = async (requested, log = () => {}) => {
  if (!requested) return C.DEFAULT_GITLEAKS_VERSION;
  if (requested === "latest") {
    try {
      return await fetchLatestVersion();
    } catch (err) {
      const newest = listCachedVersions()[0];
      const fallback = newest || C.DEFAULT_GITLEAKS_VERSION;
      log(`⚠️  Could not look up the latest gitleaks release (${err.message}); using ${fallback}.`);
      return fallback;
    }
  }
  const v = normalizeVersion(requested);
  if (!/^\d+\.\d+\.\d+$/.test(v)) throw new UserError(`Invalid gitleaks version "${requested}".`, 'Use a version like 8.30.1, or "latest".');
  return v;
};

// Binary from the optional @gitleaks-secret-scanner/<platform>-<arch> package, trusted only if it
// hashes to the value embedded in this package for that engine version.
const platformPackageBinary = async (version, log) => {
  if (isArmv6()) return null; // the linux-arm package carries the armv7 binary
  const expected = knownBinarySha(version);
  if (!expected) return null;
  let manifest;
  try {
    manifest = require.resolve(`${C.platformPackageName()}/package.json`, { paths: [path.join(__dirname, "..")] });
  } catch {
    return null;
  }
  const bin = path.join(path.dirname(manifest), "bin", C.binaryName());
  if (!fs.existsSync(bin)) return null;
  if ((await sha256File(bin)) !== expected) {
    log(`⚠️  Ignoring ${C.platformPackageName()}: its binary does not match the expected SHA-256.`);
    return null;
  }
  return bin;
};

/**
 * Resolves the gitleaks binary to run.
 * @returns {Promise<{binaryPath: string, version: string|null, source: string}>}
 */
const resolveEngine = async ({ version, binaryPath, useSystemBinary, log = () => {} } = {}) => {
  // Absolute, so it still starts when the engine runs from another folder.
  const explicitBinary = (binaryPath || process.env.GITLEAKS_BINARY) && path.resolve(binaryPath || process.env.GITLEAKS_BINARY);
  if (explicitBinary) {
    if (!fs.existsSync(explicitBinary)) throw new UserError(`GITLEAKS_BINARY/binaryPath points to a missing file: ${explicitBinary}`);
    return { binaryPath: explicitBinary, version: engineVersionOf(explicitBinary), source: "custom binary" };
  }
  if (useSystemBinary) {
    const found = findOnPath("gitleaks");
    if (!found) throw new UserError("--use-system-binary was set but no gitleaks binary is on PATH.", "Install gitleaks (e.g. brew install gitleaks) or drop the flag.");
    return { binaryPath: found, version: engineVersionOf(found), source: "system PATH" };
  }

  const resolved = await resolveVersion(version, log);
  const bundled = await platformPackageBinary(resolved, log);
  if (bundled) return { binaryPath: bundled, version: resolved, source: "platform package" };
  const cached = await verifiedCachedBinary(resolved);
  if (cached.ok) return { binaryPath: cached.bin, version: resolved, source: cached.unverified ? "cache (unverified)" : "cache" };
  if (fs.existsSync(versionDir(resolved))) log(`Re-installing cached gitleaks ${resolved} (${cached.reason}).`);
  const installed = await installVersion(resolved, log);
  return { binaryPath: installed, version: resolved, source: "download" };
};

const removeCachedVersion = (version) => {
  const dir = versionDir(normalizeVersion(version));
  cleanTempDirs();
  if (!fs.existsSync(dir)) return false;
  fs.rmSync(dir, { recursive: true, force: true });
  return true;
};

const cachedVersionSize = (version) => {
  try {
    return fs.statSync(path.join(versionDir(version), C.binaryName())).size;
  } catch {
    return 0;
  }
};

module.exports = {
  assetName,
  isArmv6,
  parseChecksums,
  expectedChecksum,
  resolveVersion,
  resolveEngine,
  installVersion,
  verifiedCachedBinary,
  platformPackageBinary,
  fetchLatestVersion,
  fetchAvailableVersions,
  listCachedVersions,
  removeCachedVersion,
  cachedVersionSize,
  engineVersionOf,
  findOnPath,
  versionDir,
  cleanTempDirs,
  MARKER,
};
