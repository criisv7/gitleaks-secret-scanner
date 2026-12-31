#!/usr/bin/env node
"use strict";

/**
 * Builds the per-platform npm packages (@gitleaks-secret-scanner/<platform>-<arch>) that carry a
 * checksum-verified gitleaks binary, so installs need no GitHub download and no install scripts.
 *
 *   node scripts/build-platform-packages.js [outDir]     build packages (default: dist/platform)
 *   node scripts/build-platform-packages.js --print-hashes  print binary SHA-256s for lib/constants.js
 *   node scripts/build-platform-packages.js --set-optional-deps  add them to package.json (release only)
 */

const fs = require("fs");
const path = require("path");
const os = require("os");

const C = require("../lib/constants");
const I = require("../lib/installer");
const http = require("../lib/http");
const { extractEntry } = require("../lib/archive");
const { sha256, sha256File } = require("../lib/util");
const pkg = require("../package.json");

const V = C.DEFAULT_GITLEAKS_VERSION;
const PLATFORMS = C.PLATFORM_PACKAGES;

const ensureArchive = async (asset, dir) => {
  const file = path.join(dir, asset);
  if (!fs.existsSync(file)) await http.download(`${C.DEFAULT_DOWNLOAD_BASE_URL}/v${V}/${asset}`, file);
  const actual = await sha256File(file);
  if (actual !== C.KNOWN_CHECKSUMS[V][asset]) throw new Error(`Checksum mismatch for ${asset}: ${actual}`);
  return file;
};

const main = async () => {
  const arg = process.argv[2];
  if (arg === "--set-optional-deps") {
    const pkgPath = path.join(__dirname, "..", "package.json");
    const json = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    json.optionalDependencies = Object.fromEntries(PLATFORMS.map((p) => [C.platformPackageName(p.platform, p.arch), json.version]));
    fs.writeFileSync(pkgPath, JSON.stringify(json, null, 2) + "\n");
    console.log(`optionalDependencies set to ${json.version} for ${PLATFORMS.length} platform packages.`);
    return;
  }

  const dl = fs.mkdtempSync(path.join(os.tmpdir(), "gss-platform-dl-"));
  try {
    if (arg === "--print-hashes") {
      const out = {};
      // linux armv6 has no platform package (npm cannot tell it from armv7) but is downloaded and verified there.
      for (const p of [...PLATFORMS, { platform: "linux", arch: "arm", armv: 6 }]) {
        const asset = I.assetName(V, p.platform, p.arch, p.armv || 7);
        const bin = extractEntry(await ensureArchive(asset, dl), p.platform === "win32" ? "gitleaks.exe" : "gitleaks");
        out[asset] = sha256(bin);
      }
      console.log(JSON.stringify({ [V]: out }, null, 2));
      return;
    }

    const outDir = path.resolve(arg || path.join(__dirname, "..", "dist", "platform"));
    fs.rmSync(outDir, { recursive: true, force: true });
    for (const p of PLATFORMS) {
      const asset = I.assetName(V, p.platform, p.arch, 7);
      const archive = await ensureArchive(asset, dl);
      const binName = p.platform === "win32" ? "gitleaks.exe" : "gitleaks";
      const binary = extractEntry(archive, binName);
      if (sha256(binary) !== C.KNOWN_BINARY_SHA256[V][asset]) throw new Error(`Binary hash mismatch for ${asset}; update KNOWN_BINARY_SHA256`);
      const name = C.platformPackageName(p.platform, p.arch);
      const dir = path.join(outDir, name.split("/")[1]);
      fs.mkdirSync(path.join(dir, "bin"), { recursive: true });
      fs.writeFileSync(path.join(dir, "bin", binName), binary, { mode: 0o755 });
      fs.writeFileSync(path.join(dir, "LICENSE"), extractEntry(archive, "LICENSE"));
      fs.writeFileSync(
        path.join(dir, "README.md"),
        `# ${name}\n\nThe [gitleaks](https://github.com/gitleaks/gitleaks) ${V} binary for ${p.platform}/${p.arch}, used by ` +
          `[gitleaks-secret-scanner](https://www.npmjs.com/package/gitleaks-secret-scanner). Install that package instead of this one.\n\n` +
          `gitleaks is MIT licensed by Zachary Rice (see LICENSE). This binary is unmodified from the official release asset \`${asset}\`, ` +
          `SHA-256 \`${C.KNOWN_CHECKSUMS[V][asset]}\` (archive), \`${C.KNOWN_BINARY_SHA256[V][asset]}\` (binary).\n`,
      );
      fs.writeFileSync(
        path.join(dir, "package.json"),
        JSON.stringify(
          {
            name,
            version: pkg.version,
            description: `gitleaks ${V} binary for ${p.platform}-${p.arch} (used by gitleaks-secret-scanner)`,
            license: "MIT",
            repository: pkg.repository,
            os: [p.platform],
            cpu: [p.arch],
            files: ["bin", "LICENSE", "README.md"],
            gitleaksVersion: V,
            preferUnplugged: true,
          },
          null,
          2,
        ) + "\n",
      );
      console.log(`built ${name} (${asset})`);
    }
  } finally {
    fs.rmSync(dl, { recursive: true, force: true });
  }
};

main().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
