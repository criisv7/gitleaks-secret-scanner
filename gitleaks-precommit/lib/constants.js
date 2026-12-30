"use strict";

const os = require("os");
const path = require("path");

// Engine version used when nothing pins one; bump deliberately with KNOWN_CHECKSUMS.
const DEFAULT_GITLEAKS_VERSION = "8.30.1";

// SHA-256 of the official release archives for the default version, so the default
// install does not depend on a checksums file fetched from the same server.
const KNOWN_CHECKSUMS = {
  "8.30.1": {
    "gitleaks_8.30.1_darwin_arm64.tar.gz": "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
    "gitleaks_8.30.1_darwin_x64.tar.gz": "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
    "gitleaks_8.30.1_linux_arm64.tar.gz": "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
    "gitleaks_8.30.1_linux_armv6.tar.gz": "5c2a4ee657a27614e10352bed2b8f1018ef9b05fc6c037cf737776bbe1255766",
    "gitleaks_8.30.1_linux_armv7.tar.gz": "8d39f0d94ba0d774b2282187656fb039a2d82893ec1fd6be7d7121aae759a57d",
    "gitleaks_8.30.1_linux_x32.tar.gz": "a87ba11adab22b4d6c6ea28b2da60f09154d5c2fdb44d4b07015d1e0433daecb",
    "gitleaks_8.30.1_linux_x64.tar.gz": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    "gitleaks_8.30.1_windows_arm64.zip": "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f",
    "gitleaks_8.30.1_windows_x32.zip": "190ad53db301eec3e90afe3a1a75270768b8ebf89e731345e19421c32c1ae1a1",
    "gitleaks_8.30.1_windows_x64.zip": "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
  },
};

// SHA-256 of the gitleaks binary inside each archive above; verifies platform packages and caches.
// Regenerate with: node scripts/build-platform-packages.js --print-hashes
const KNOWN_BINARY_SHA256 = {
  "8.30.1": {
    "gitleaks_8.30.1_darwin_arm64.tar.gz": "ba52fb1bfabbcde42f032afad3d6e0b19dff8ed105229a16e7caa338bbc0e84f",
    "gitleaks_8.30.1_darwin_x64.tar.gz": "cee01fea7173f1b779dff188e1c26ecbcb4027d394acc573b23aaf0be260e291",
    "gitleaks_8.30.1_linux_x64.tar.gz": "88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509",
    "gitleaks_8.30.1_linux_arm64.tar.gz": "00e91bbe655bd7c47753e8cfe61cb76ea1a5d7e7702fe161ee40102b46b3823b",
    "gitleaks_8.30.1_linux_armv6.tar.gz": "7376e69ccad630205bed4393e6889f07eaa569559bcd628178d0b112bc3502ab",
    "gitleaks_8.30.1_linux_armv7.tar.gz": "14d7b3e2e5e4cd8fa6b4d16a3f06146c81246394164a16b63af9f296b4678c02",
    "gitleaks_8.30.1_linux_x32.tar.gz": "436ad753b1e11071277bb3cbbe2e52774095d377bfc8fac41c3f469a812758d4",
    "gitleaks_8.30.1_windows_x64.zip": "17157e2ee8b76fc8b1d8bee607a250e34b8a8023c8bc81822d4b5ee4d78fcb7c",
    "gitleaks_8.30.1_windows_arm64.zip": "200df852fdecbedb19a33960657333cba5e231740bc8968972b507b50f93b194",
    "gitleaks_8.30.1_windows_x32.zip": "07324ec79fca999054d3142e3128d4099bf70e2f1aea79d98df50c120f5b84fe",
  },
};

// Optional per-platform packages that ship the verified binary (no download, no install script).
const PLATFORM_PACKAGES = [
  { platform: "darwin", arch: "arm64" },
  { platform: "darwin", arch: "x64" },
  { platform: "linux", arch: "x64" },
  { platform: "linux", arch: "arm64" },
  { platform: "linux", arch: "arm" },
  { platform: "linux", arch: "ia32" },
  { platform: "win32", arch: "x64" },
  { platform: "win32", arch: "arm64" },
  { platform: "win32", arch: "ia32" },
];
const platformPackageName = (platform = process.platform, arch = process.arch) => `@gitleaks-secret-scanner/${platform}-${arch}`;

// First engine release with the `git` / `dir` subcommands (older ones only have `detect`).
const SUBCOMMANDS_MIN_VERSION = "8.19.0";

const DEFAULT_DOWNLOAD_BASE_URL = "https://github.com/gitleaks/gitleaks/releases/download";
const GITHUB_API_BASE_URL = "https://api.github.com";

const cacheDir = () => process.env.GITLEAKS_CACHE_DIR || path.join(os.homedir(), ".gitleaks-cache");
const downloadBaseUrl = () => (process.env.GITLEAKS_DOWNLOAD_BASE_URL || DEFAULT_DOWNLOAD_BASE_URL).replace(/\/+$/, "");
const binaryName = () => (process.platform === "win32" ? "gitleaks.exe" : "gitleaks");

const EXIT = { CLEAN: 0, FINDINGS: 1, ERROR: 2 };

const DIFF_MODES = ["staged", "all", "ci", "history", "push", "files"];
const OUTPUT_FORMATS = ["pretty", "json", "github", "gitlab"];
const REPORT_FORMATS = ["json", "csv", "junit", "sarif", "html", "gitlab"];
const DEFAULT_REPORT_PATHS = {
  json: "gitleaks-report.json",
  csv: "gitleaks-report.csv",
  junit: "gitleaks-report.xml",
  sarif: "gitleaks-report.sarif",
  html: "gitleaks-report.html",
  gitlab: "gl-secret-detection-report.json",
};

const DEFAULT_BASELINE_PATH = ".gitleaks-baseline.json";
const HOOK_MARKER = "# gitleaks-secret-scanner";
const ZERO_SHA = /^0+$/;

module.exports = {
  DEFAULT_GITLEAKS_VERSION,
  KNOWN_CHECKSUMS,
  KNOWN_BINARY_SHA256,
  PLATFORM_PACKAGES,
  platformPackageName,
  SUBCOMMANDS_MIN_VERSION,
  DEFAULT_DOWNLOAD_BASE_URL,
  GITHUB_API_BASE_URL,
  cacheDir,
  downloadBaseUrl,
  binaryName,
  EXIT,
  DIFF_MODES,
  OUTPUT_FORMATS,
  REPORT_FORMATS,
  DEFAULT_REPORT_PATHS,
  DEFAULT_BASELINE_PATH,
  HOOK_MARKER,
  ZERO_SHA,
};
