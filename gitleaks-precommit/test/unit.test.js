"use strict";

const { test, describe, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { execFileSync } = require("child_process");

const h = require("./helpers");
const { parseArgs, loadConfig, tomlVersion } = require("../lib/config");
const { detectCi } = require("../lib/ci-env");
const F = require("../lib/findings");
const R = require("../lib/reporters");
const { renderHtml, SCRIPT_HASH } = require("../lib/reporters/html");
const I = require("../lib/installer");
const { extractEntry } = require("../lib/archive");
const { compareVersions } = require("../lib/util");
const { targetArgs } = require("../lib/engine");
const { parsePushRefs } = require("../lib/scanner");
const hooks = require("../lib/hooks");
const C = require("../lib/constants");

after(h.cleanup);

const finding = (over = {}) => ({
  RuleID: "aws-access-token",
  Description: "AWS key",
  File: "src/app.js",
  StartLine: 3,
  EndLine: 3,
  StartColumn: 5,
  EndColumn: 24,
  Secret: h.KEYS.a,
  Match: `key=${h.KEYS.a}`,
  Fingerprint: "src/app.js:aws-access-token:3",
  ...over,
});

describe("argument parsing", () => {
  test("wrapper flags, inline values and pass-through", () => {
    const { cli } = parseArgs(["--diff-mode=ci", "--base", "abc", "--max-target-megabytes", "5", "--enable-rule", "aws-access-token", "--warn-only"]);
    assert.equal(cli.diffMode, "ci");
    assert.equal(cli.base, "abc");
    assert.equal(cli.warnOnly, true);
    assert.deepEqual(cli.passThrough, ["--max-target-megabytes", "5", "--enable-rule", "aws-access-token"]);
  });

  test("reports: repeatable --report, optional-path flags and 2.x -f/-r pairing", () => {
    const { cli } = parseArgs(["--report", "sarif=out/a.sarif", "--html-report", "--gitlab-report", "gl.json", "-f", "junit", "-r", "j.xml", "--report=csv"]);
    assert.deepEqual(cli.reports, [
      { format: "sarif", path: "out/a.sarif" },
      { format: "html", path: undefined },
      { format: "gitlab", path: "gl.json" },
      { format: "csv", path: undefined },
      { format: "junit", path: "j.xml" },
    ]);
  });

  test("--html-report followed by another flag does not swallow it", () => {
    const { cli } = parseArgs(["--html-report", "--diff-mode", "all"]);
    assert.deepEqual(cli.reports, [{ format: "html", path: undefined }]);
    assert.equal(cli.diffMode, "all");
  });

  test("rejects reserved engine flags, bad formats and bad numbers", () => {
    assert.throws(() => parseArgs(["--log-opts=-5"]), /managed by gitleaks-secret-scanner/);
    assert.throws(() => parseArgs(["--source", "."]), /managed by/);
    assert.throws(() => parseArgs(["--report", "pdf"]), /Unknown report format/);
    assert.throws(() => parseArgs(["--depth", "0"]), /positive whole number/);
    assert.throws(() => parseArgs(["--depth"]), /requires a value/);
    assert.throws(() => parseArgs(["--redact=150"]), /percentage/);
  });

  test("--redact percentages and engine sub-command pass-through", () => {
    assert.equal(parseArgs(["--redact=40"]).cli.redactPercent, 40);
    assert.equal(parseArgs(["--redact"]).cli.redactPercent, 100);
    const { cli } = parseArgs(["dir", "--help"]);
    assert.deepEqual(cli.commands, ["engine"]);
    assert.deepEqual(cli.engineArgs, ["dir", "--help"]);
  });

  test("--report-path without --report-format warns", () => {
    assert.match(parseArgs(["-r", "x.json"]).warnings[0], /without --report-format/);
  });
});

describe("config loading", () => {
  test("precedence: CLI > env > .gitleaksrc > package.json > legacy toml", () => {
    const dir = h.tmp("cfg");
    h.write(dir, "package.json", JSON.stringify({ "gitleaks-secret-scanner": { diffMode: "all", version: "8.20.0", warnOnly: true } }));
    h.write(dir, ".gitleaksrc", JSON.stringify({ version: "8.21.0", additionalArgs: ["--max-target-megabytes", "2"] }));
    h.write(dir, ".gitleaks.toml", 'version = "8.18.0"\n[extend]\nuseDefault = true\n');
    let c = loadConfig([], dir, {});
    assert.equal(c.version, "8.21.0");
    assert.equal(c.diffMode, "all");
    assert.equal(c.warnOnly, true);
    assert.deepEqual(c.passThrough, ["--max-target-megabytes", "2"]);
    c = loadConfig([], dir, { GITLEAKS_VERSION: "8.22.0", GITLEAKS_DIFF_MODE: "history" });
    assert.equal(c.version, "8.22.0");
    assert.equal(c.diffMode, "history");
    c = loadConfig(["--gitleaks-version", "8.23.0", "--diff-mode", "ci", "--enable-rule", "x"], dir, { GITLEAKS_VERSION: "8.22.0" });
    assert.equal(c.version, "8.23.0");
    assert.equal(c.diffMode, "ci");
    assert.deepEqual(c.passThrough, ["--max-target-megabytes", "2", "--enable-rule", "x"]);
  });

  test("legacy .gitleaks.toml version is read only from the top level", () => {
    const dir = h.tmp("toml");
    h.write(dir, ".gitleaks.toml", '[extend]\nuseDefault = true\n[[rules]]\nid = "x"\nversion = "9.9.9"\n');
    assert.equal(tomlVersion(dir), null);
    h.write(dir, ".gitleaks.toml", 'title = "t"\nversion = "8.24.0"\n');
    assert.equal(tomlVersion(dir), "8.24.0");
  });

  test("unknown keys warn, invalid JSON throws (warns for --doctor), invalid values throw", () => {
    const dir = h.tmp("cfg2");
    h.write(dir, ".gitleaksrc", JSON.stringify({ verbosity: "info", exclusions: [] }));
    assert.match(loadConfig([], dir, {}).warnings.join(), /unknown config key\(s\): verbosity, exclusions/);
    h.write(dir, ".gitleaksrc", "{ nope");
    assert.throws(() => loadConfig([], dir, {}), /Could not parse \.gitleaksrc/);
    assert.match(loadConfig(["--doctor"], dir, {}).warnings.join(), /Could not parse \.gitleaksrc/);
    h.write(dir, ".gitleaksrc", "{}");
    assert.throws(() => loadConfig(["--diff-mode", "everything"], dir, {}), /Invalid --diff-mode/);
    assert.throws(() => loadConfig(["--hook", "post-commit"], dir, {}), /Unsupported --hook/);
    // A 2.x .gitleaksrc must not block commits after upgrading: managed flags are dropped with a warning.
    h.write(dir, ".gitleaksrc", JSON.stringify({ additionalArgs: ["--log-opts=-I", "--source", ".", "--no-git", "--max-decode-depth=2"] }));
    const legacy = loadConfig([], dir, {});
    assert.deepEqual(legacy.passThrough, ["--max-decode-depth=2"]);
    assert.equal(legacy.warnings.filter((w) => /Ignoring .* in additionalArgs/.test(w)).length, 3);
    assert.throws(() => loadConfig(["--log-opts=-I"], dir, {}), /managed by gitleaks-secret-scanner/);
  });

  test(".gitleaksrc reports, including 2.x htmlReport/reportFormat keys", () => {
    const dir = h.tmp("cfg3");
    h.write(dir, ".gitleaksrc", JSON.stringify({ reports: ["sarif", { format: "gitlab", path: "gl.json" }], htmlReport: "r.html", reportFormat: "csv", reportPath: "c.csv" }));
    assert.deepEqual(loadConfig([], dir, {}).reports.map(({ within, ...r }) => r), [
      { format: "sarif", path: undefined },
      { format: "gitlab", path: path.join(dir, "gl.json") }, // config-file paths resolve against the config folder
      { format: "html", path: path.join(dir, "r.html") },
      { format: "csv", path: path.join(dir, "c.csv") },
    ]);
  });
});

describe("CI detection", () => {
  const event = (obj) => h.write(h.tmp("evt"), "event.json", JSON.stringify(obj));

  test("GitHub pull_request uses the merge commit as head", () => {
    const ci = detectCi({}, { GITHUB_ACTIONS: "true", GITHUB_SHA: "m".repeat(40), GITHUB_EVENT_PATH: event({ pull_request: { base: { sha: "b".repeat(40) }, head: { sha: "h".repeat(40) } } }) });
    assert.deepEqual(ci, { provider: "github", kind: "pull_request", base: "b".repeat(40), baseRef: null, head: "m".repeat(40) });
  });

  test("GitHub push; new branch (before = zeros) falls back to the default branch", () => {
    let ci = detectCi({}, { GITHUB_ACTIONS: "true", GITHUB_SHA: "a1", GITHUB_EVENT_PATH: event({ before: "b1", after: "a1", repository: { default_branch: "main" } }) });
    assert.equal(ci.base, "b1");
    ci = detectCi({}, { GITHUB_ACTIONS: "true", GITHUB_SHA: "a1", GITHUB_EVENT_PATH: event({ before: "0".repeat(40), repository: { default_branch: "trunk" } }) });
    assert.equal(ci.base, null);
    assert.equal(ci.baseRef, "trunk");
  });

  test("GitLab merge request, push and new-branch push", () => {
    assert.equal(detectCi({}, { GITLAB_CI: "true", CI_MERGE_REQUEST_DIFF_BASE_SHA: "mb", CI_COMMIT_SHA: "hd" }).base, "mb");
    const push = detectCi({}, { GITLAB_CI: "true", CI_COMMIT_BEFORE_SHA: "bf", CI_COMMIT_SHA: "hd" });
    assert.deepEqual([push.kind, push.base, push.head], ["push", "bf", "hd"]);
    const fresh = detectCi({}, { GITLAB_CI: "true", CI_COMMIT_BEFORE_SHA: "0".repeat(40), CI_DEFAULT_BRANCH: "main", CI_COMMIT_SHA: "hd" });
    assert.deepEqual([fresh.base, fresh.baseRef], [null, "main"]);
  });

  test("Bitbucket, Azure and Jenkins", () => {
    assert.equal(detectCi({}, { BITBUCKET_BUILD_NUMBER: "1", BITBUCKET_PR_ID: "4", BITBUCKET_PR_DESTINATION_BRANCH: "develop", BITBUCKET_COMMIT: "c" }).baseRef, "develop");
    const az = detectCi({}, { TF_BUILD: "True", SYSTEM_PULLREQUEST_TARGETBRANCH: "refs/heads/main", BUILD_SOURCEVERSION: "c" });
    assert.deepEqual([az.provider, az.baseRef, az.head], ["azure", "main", "c"]);
    const jk = detectCi({}, { JENKINS_URL: "x", CHANGE_TARGET: "main", GIT_COMMIT: "c", GIT_PREVIOUS_SUCCESSFUL_COMMIT: "p" });
    assert.deepEqual([jk.base, jk.baseRef], [null, "main"]);
  });

  test("explicit BASE_SHA/HEAD_SHA (or --base/--head) win; empty values are ignored", () => {
    assert.equal(detectCi({}, { GITLAB_CI: "true", CI_MERGE_REQUEST_DIFF_BASE_SHA: "mb", BASE_SHA: "ex" }).base, "ex");
    assert.equal(detectCi({ base: "flag" }, { BASE_SHA: "ex" }).base, "flag");
    const ci = detectCi({}, { GITLAB_CI: "true", BASE_SHA: "", CI_COMMIT_BEFORE_SHA: "bf", CI_COMMIT_SHA: "hd" });
    assert.equal(ci.base, "bf");
    assert.equal(detectCi({}, {}).provider, "unknown");
  });
});

describe(".gitleaksignore and baselines", () => {
  test("parses file:rule:line, commit:file:rule:line and colons in paths", () => {
    const sha = "a".repeat(40);
    const entries = F.parseIgnoreFile(`# comment\n\nsrc/a.js:aws-access-token:3\n${sha}:src/b.js:generic-api-key:9\nC:weird:name.txt:rule:1\nbad-line\n`);
    assert.deepEqual(entries, [
      { commit: null, file: "src/a.js", rule: "aws-access-token", line: 3 },
      { commit: sha, file: "src/b.js", rule: "generic-api-key", line: 9 },
      { commit: null, file: "C:weird:name.txt", rule: "rule", line: 1 },
    ]);
  });

  test("ignore entries with a commit only match that commit", () => {
    const sha = "b".repeat(40);
    const [plain, pinned] = F.parseIgnoreFile(`src/app.js:aws-access-token:3\n${sha}:src/app.js:aws-access-token:4`);
    assert.ok(F.isIgnored(finding(), [plain]));
    assert.ok(!F.isIgnored(finding({ StartLine: 4 }), [pinned]));
    assert.ok(F.isIgnored(finding({ StartLine: 4, Commit: sha }), [pinned]));
  });

  test("baselines store hashes, never secrets, and survive line moves", () => {
    const dir = h.tmp("bl");
    const file = path.join(dir, "baseline.json");
    F.writeBaseline([finding()], file, { mode: "history" });
    const raw = fs.readFileSync(file, "utf8");
    assert.ok(!raw.includes(h.KEYS.a), "baseline must not contain the secret");
    assert.ok(raw.includes(crypto.createHash("sha256").update(h.KEYS.a).digest("hex")));
    const bl = F.loadBaseline(file);
    assert.ok(F.inBaseline(finding({ StartLine: 40 }), bl));
    assert.ok(!F.inBaseline(finding({ Secret: h.KEYS.b }), bl));
    assert.ok(!F.inBaseline(finding({ File: "other.js" }), bl));
  });

  test("a plain gitleaks JSON report also works as a baseline", () => {
    const file = h.write(h.tmp("bl2"), "gl.json", JSON.stringify([finding()]));
    assert.ok(F.inBaseline(finding(), F.loadBaseline(file)));
    assert.throws(() => F.loadBaseline(path.join(path.dirname(file), "missing.json")), /not found/);
  });

  test("normalize strips scan-commit data and rebuilds fingerprints", () => {
    const [f] = F.normalize([finding({ File: "./src/app.js", Commit: "c".repeat(40), Author: "x", Fingerprint: "junk" })], { stripCommit: true });
    assert.equal(f.File, "src/app.js");
    assert.equal(f.Commit, undefined);
    assert.equal(f.Author, undefined);
    assert.equal(f.Fingerprint, "src/app.js:aws-access-token:3");
  });
});

describe("reports", () => {
  const meta = { mode: "ci", engineVersion: "8.30.1", durationMs: 1234, startedAt: new Date("2026-01-02T03:04:05.678Z"), finishedAt: new Date("2026-01-02T03:04:07Z"), head: "d".repeat(40) };

  test("secrets are redacted by default, partially with redactPercent, kept with includeSecrets", () => {
    const [full] = R.prepare([finding()]);
    assert.equal(full.Secret, "REDACTED");
    assert.equal(full.Match, "key=REDACTED");
    const [part] = R.prepare([finding()], { redactPercent: 50 });
    assert.equal(part.Secret, `${h.KEYS.a.slice(0, 10)}...`);
    assert.equal(R.prepare([finding()], { includeSecrets: true })[0].Secret, h.KEYS.a);
  });

  test("CSV quotes cells and neutralises formula injection", () => {
    const csv = R.toCsv([finding({ File: '=HYPERLINK("x")', Author: 'a,"b"' })]);
    assert.match(csv, /"'=HYPERLINK\(""x""\)"/);
    assert.match(csv, /"a,""b"""/);
    assert.equal(csv.split("\n")[0].split(",").length, 16);
  });

  test("JUnit escapes XML and is well formed", () => {
    const xml = R.toJunit([finding({ File: 'a<b>&"c".js', Description: "x\u0001y" })]);
    assert.match(xml, /name="a&lt;b&gt;&amp;&quot;c&quot;\.js:3"/);
    assert.ok(!xml.includes("\u0001"));
    assert.match(R.toJunit([]), /tests="1" failures="0"/);
  });

  test("SARIF 2.1.0 structure", () => {
    const sarif = JSON.parse(R.toSarif([finding(), finding({ File: "b.js" })], meta));
    assert.equal(sarif.version, "2.1.0");
    const run = sarif.runs[0];
    assert.equal(run.tool.driver.rules.length, 1);
    assert.equal(run.results.length, 2);
    const loc = run.results[0].locations[0].physicalLocation;
    assert.deepEqual([loc.artifactLocation.uri, loc.region.startLine], ["src/app.js", 3]);
    assert.ok(run.results[0].partialFingerprints.fingerprint);
  });

  test("GitLab secret detection report", () => {
    const gl = JSON.parse(R.toGitlab([finding()], meta));
    assert.equal(gl.scan.type, "secret_detection");
    assert.equal(gl.scan.start_time, "2026-01-02T03:04:05");
    assert.match(gl.scan.end_time, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/);
    const v = gl.vulnerabilities[0];
    assert.match(v.id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    assert.deepEqual(v.location, { file: "src/app.js", start_line: 3, end_line: 3, commit: { sha: "d".repeat(40) } });
    assert.equal(v.identifiers[0].value, "aws-access-token");
  });

  test("GitHub annotations escape workflow-command characters", () => {
    const [line] = R.githubAnnotations([finding({ File: "a,b:c.js", Description: "50%\nnext" })]);
    assert.equal(line.split("::")[1], "error file=a%2Cb%3Ac.js,line=3,title=Secret detected%3A aws-access-token");
    assert.ok(line.endsWith("50%25%0Anext (fingerprint src/app.js:aws-access-token:3)"));
  });

  test("HTML escapes every field (2.x XSS regression) and never shows secrets", () => {
    const evil = `<img src=x onerror=alert(1)>"'&`;
    const html = renderHtml(R.prepare([finding({ File: evil, Description: `<script>alert(2)</script>`, Author: evil, RuleID: evil })]), meta);
    assert.ok(!html.includes("<img src=x"));
    assert.ok(!html.includes("<script>alert(2)"));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;&quot;&#39;&amp;"));
    assert.ok(!html.includes(h.KEYS.a));
    assert.match(html, /Gitleaks engine<\/div><div class="v">8\.30\.1/);
    assert.match(html, /1\.2 s/);
  });

  test("HTML CSP hash matches the inline script exactly", () => {
    const html = renderHtml([finding()], meta);
    const script = /<script>([\s\S]*?)<\/script>/.exec(html)[1];
    assert.equal(crypto.createHash("sha256").update(script).digest("base64"), SCRIPT_HASH);
    assert.ok(html.includes(`script-src 'sha256-${SCRIPT_HASH}'`));
    assert.equal((html.match(/<script/g) || []).length, 1);
  });

  test("writeReports writes every format at once with defaults", () => {
    const dir = h.tmp("rep");
    const cwd = process.cwd();
    process.chdir(dir);
    try {
      const paths = R.writeReports(C.REPORT_FORMATS.map((format) => ({ format })), [finding()], meta);
      assert.deepEqual(paths, C.REPORT_FORMATS.map((f) => C.DEFAULT_REPORT_PATHS[f]));
      for (const p of paths) assert.ok(!fs.readFileSync(path.join(dir, p), "utf8").includes(h.KEYS.a), `${p} leaked the secret`);
    } finally {
      process.chdir(cwd);
    }
  });
});

describe("installer helpers", () => {
  test("asset names for every supported platform", () => {
    assert.equal(I.assetName("8.30.1", "darwin", "arm64"), "gitleaks_8.30.1_darwin_arm64.tar.gz");
    assert.equal(I.assetName("8.30.1", "linux", "x64"), "gitleaks_8.30.1_linux_x64.tar.gz");
    assert.equal(I.assetName("8.30.1", "linux", "arm"), "gitleaks_8.30.1_linux_armv7.tar.gz");
    assert.equal(I.assetName("8.30.1", "win32", "x64"), "gitleaks_8.30.1_windows_x64.zip");
    assert.equal(I.assetName("8.30.1", "win32", "arm64"), "gitleaks_8.30.1_windows_arm64.zip");
    assert.equal(I.assetName("8.30.1", "win32", "ia32"), "gitleaks_8.30.1_windows_x32.zip");
    assert.throws(() => I.assetName("8.30.1", "sunos", "x64"), /Unsupported platform/);
    assert.throws(() => I.assetName("8.30.1", "linux", "s390x"), /Unsupported architecture/);
  });

  test("every bundled checksum belongs to an asset name we generate", () => {
    const v = C.DEFAULT_GITLEAKS_VERSION;
    const generated = new Set();
    for (const p of ["darwin", "linux", "win32"]) for (const a of ["x64", "arm64", "arm", "ia32"]) {
      try {
        generated.add(I.assetName(v, p, a));
      } catch {}
    }
    for (const name of ["gitleaks_8.30.1_darwin_x64.tar.gz", "gitleaks_8.30.1_linux_arm64.tar.gz", "gitleaks_8.30.1_windows_x64.zip"]) assert.ok(generated.has(name));
    for (const [name, sha] of Object.entries(C.KNOWN_CHECKSUMS[v])) {
      assert.match(sha, /^[a-f0-9]{64}$/, name);
      assert.ok(name.startsWith(`gitleaks_${v}_`), name);
    }
  });

  test("parses checksum files", () => {
    const map = I.parseChecksums(`${"a".repeat(64)}  gitleaks_1.0.0_linux_x64.tar.gz\n${"B".repeat(64)} *gitleaks_1.0.0_windows_x64.zip\r\ngarbage\n`);
    assert.deepEqual(map, { "gitleaks_1.0.0_linux_x64.tar.gz": "a".repeat(64), "gitleaks_1.0.0_windows_x64.zip": "b".repeat(64) });
  });

  test("resolveVersion: default, v-prefix, invalid", async () => {
    assert.equal(await I.resolveVersion(null), C.DEFAULT_GITLEAKS_VERSION);
    assert.equal(await I.resolveVersion("v8.29.1"), "8.29.1");
    await assert.rejects(I.resolveVersion("8.x"), /Invalid gitleaks version/);
    await assert.rejects(I.resolveVersion("$(rm -rf /)"), /Invalid gitleaks version/);
  });

  test("compareVersions", () => {
    assert.ok(compareVersions("8.19.0", "8.18.4") > 0);
    assert.ok(compareVersions("8.9.0", "8.10.0") < 0);
    assert.equal(compareVersions("v8.30.1", "8.30.1"), 0);
  });

  test("engine argv: dir/git for >= 8.19, detect for older engines", () => {
    assert.deepEqual(targetArgs({ type: "dir", path: "." }, "8.30.1"), ["dir", "."]);
    assert.deepEqual(targetArgs({ type: "git", path: ".", logOpts: "a..b" }, "8.19.0"), ["git", ".", "--log-opts=a..b"]);
    assert.deepEqual(targetArgs({ type: "dir", path: "." }, "8.18.4"), ["detect", "--no-git", "--source", "."]);
    assert.deepEqual(targetArgs({ type: "git", path: ".", logOpts: "a..b" }, "8.18.4"), ["detect", "--source", ".", "--log-opts=a..b"]);
  });
});

describe("archive extraction", () => {
  test("extracts only the named entry from tar.gz and zip (no traversal)", { skip: !h.hasCmd("zip") && "zip not installed" }, () => {
    const dir = h.tmp("arc");
    const src = path.join(dir, "src");
    fs.mkdirSync(path.join(src, "nested"), { recursive: true });
    fs.writeFileSync(path.join(src, "gitleaks"), "BINARY-CONTENT");
    fs.writeFileSync(path.join(src, "gitleaks.exe"), Buffer.alloc(300000, 7));
    fs.writeFileSync(path.join(src, "README.md"), "readme");
    execFileSync("tar", ["-czf", path.join(dir, "a.tar.gz"), "-C", src, "README.md", "gitleaks"]);
    execFileSync("zip", ["-q", "-9", path.join(dir, "a.zip"), "README.md", "gitleaks.exe"], { cwd: src });
    assert.equal(extractEntry(path.join(dir, "a.tar.gz"), "gitleaks").toString(), "BINARY-CONTENT");
    assert.deepEqual(extractEntry(path.join(dir, "a.zip"), "gitleaks.exe"), Buffer.alloc(300000, 7));
    assert.throws(() => extractEntry(path.join(dir, "a.tar.gz"), "missing"), /not found/);
    const listing = fs.readdirSync(dir).sort();
    assert.deepEqual(listing, ["a.tar.gz", "a.zip", "src"]);
  });

  test("rejects corrupt archives", () => {
    const f = h.write(h.tmp("bad"), "x.zip", "not a zip at all, not even close........................");
    assert.throws(() => extractEntry(f, "gitleaks.exe"), /Invalid zip/);
    const g = h.write(h.tmp("bad2"), "x.tar.gz", "garbage");
    assert.throws(() => extractEntry(g, "gitleaks"));
  });
});

describe("push refs and hooks", () => {
  test("parses pre-push stdin", () => {
    const z = "0".repeat(40);
    const refs = parsePushRefs(`refs/heads/f ${"a".repeat(40)} refs/heads/f ${z}\n\nrefs/heads/x ${z} refs/heads/x ${"b".repeat(40)}\n`);
    assert.equal(refs.length, 2);
    assert.equal(refs[0].remoteSha, z);
    assert.equal(refs[1].localSha, z);
  });

  test("hook blocks: npx guard, monorepo cd, idempotency detection", () => {
    const block = hooks.hookBlock(hooks.defaultCommand("pre-push"), "packages/web");
    assert.match(block, /^# gitleaks-secret-scanner\n/);
    assert.match(block, /command -v npx/);
    assert.match(block, /\(cd "packages\/web" && GITLEAKS_PUSH_REMOTE="\$1" npx --yes gitleaks-secret-scanner@\S+ --diff-mode push\)/);
    assert.ok(!hooks.hookBlock("node scan.js").includes("command -v npx"));
    assert.ok(hooks.alreadyConfigured("npx gitleaks-secret-scanner\n"));
    assert.ok(!hooks.alreadyConfigured('echo "run npx gitleaks-secret-scanner later"\n'));
  });

  test("package manager detection", () => {
    const d = h.tmp("pm");
    assert.equal(hooks.detectPackageManager(d).name, "npm");
    h.write(d, "pnpm-lock.yaml", "");
    assert.equal(hooks.detectPackageManager(d).name, "pnpm");
  });
});
