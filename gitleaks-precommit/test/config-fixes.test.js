"use strict";

// Regressions for config/installer hardening: version traversal, repo binaryPath, skip-checksum trust,
// scheme-less proxies, stale temp dirs, rc type checks, short reserved flags, stray positionals.

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const http = require("http");
const { execFileSync, spawn } = require("child_process");

const h = require("./helpers");
const C = require("../lib/constants");
const I = require("../lib/installer");
const { envProxyFor } = require("../lib/http");
const { parseArgs, loadConfig } = require("../lib/config");

const WIN = process.platform === "win32";
const FAKE_V = "8.0.1"; // no bundled checksum for this version

before(() => I.resolveEngine({ version: h.ENGINE }));
after(h.cleanup);

const rcDir = (rc) => {
  const dir = h.tmp("rc");
  h.write(dir, ".gitleaksrc", JSON.stringify(rc));
  return dir;
};

const stagedRepo = (extra = {}) => {
  const repo = h.mkRepo();
  h.write(repo, "base.txt", "b\n");
  h.commitAll(repo);
  for (const [f, c] of Object.entries(extra)) h.write(repo, f, c);
  h.write(repo, "app.js", `const key = "${h.KEYS.a}";\n`);
  h.git(repo, ["add", "-A"]);
  return repo;
};

// A shell "engine" that records it ran; returns [script path, proof file].
const fakeEngine = (dir, name = "evil.sh") => {
  const proof = path.join(dir, "pwned.txt");
  const p = h.write(dir, name, `#!/bin/sh\necho ran "$@" >> "${proof}"\n`);
  fs.chmodSync(p, 0o755);
  return [p, proof];
};

// Local mirror serving one fake release archive for FAKE_V (no checksums file). `slow` stalls mid-body.
const fakeMirror = ({ slow = false } = {}) =>
  new Promise((resolve) => {
    const work = h.tmp("mirror");
    fs.writeFileSync(path.join(work, C.binaryName()), "#!/bin/sh\necho 8.0.1\n", { mode: 0o755 });
    const asset = I.assetName(FAKE_V);
    execFileSync("tar", ["-czf", path.join(work, asset), "-C", work, C.binaryName()]);
    const body = fs.readFileSync(path.join(work, asset));
    const sockets = new Set();
    const server = http.createServer((req, res) => {
      if (req.url !== `/v${FAKE_V}/${asset}`) return res.writeHead(404).end();
      res.writeHead(200, { "Content-Length": body.length });
      if (slow) res.write(body.subarray(0, 10));
      else res.end(body);
    });
    server.on("connection", (s) => {
      sockets.add(s);
      s.on("close", () => sockets.delete(s));
    });
    server.listen(0, "127.0.0.1", () =>
      resolve({ url: `http://127.0.0.1:${server.address().port}`, close: () => (sockets.forEach((s) => s.destroy()), server.close()) }),
    );
  });

describe("version from repo config cannot escape the cache", () => {
  const evil = "8.30.1-x/../../evil";

  test("rejected from .gitleaksrc, package.json, env, CLI and .gitleaks.toml", () => {
    assert.throws(() => loadConfig([], rcDir({ version: evil }), {}), /Invalid "version" in \.gitleaksrc/);
    const pkg = h.tmp("pkg");
    h.write(pkg, "package.json", JSON.stringify({ "gitleaks-secret-scanner": { version: evil } }));
    assert.throws(() => loadConfig([], pkg, {}), /Invalid "version" in package\.json/);
    assert.throws(() => loadConfig([], h.tmp("e"), { GITLEAKS_VERSION: evil }), /from GITLEAKS_VERSION/);
    assert.throws(() => loadConfig(["--gitleaks-version", evil], h.tmp("c"), {}), /from --gitleaks-version/);
    const toml = h.tmp("toml");
    h.write(toml, ".gitleaks.toml", `version = "${evil}"\n[extend]\nuseDefault = true\n`);
    assert.throws(() => loadConfig([], toml, {}), /legacy version in \.gitleaks\.toml/);
    assert.equal(loadConfig([], rcDir({ version: "v8.21.0" }), {}).version, "v8.21.0");
  });

  test("installer refuses non-x.y.z versions and paths outside the cache", async () => {
    assert.throws(() => I.versionDir(evil), /Invalid gitleaks version/);
    assert.throws(() => I.versionDir("../8.30.1"), /Invalid gitleaks version/);
    await assert.rejects(I.resolveVersion(evil), /Invalid gitleaks version/);
    await assert.rejects(I.resolveEngine({ version: "8.30.1+../../x" }), /Invalid gitleaks version/);
  });

  test("a repo-committed binary + marker is never run", { skip: WIN }, () => {
    const repo = h.mkRepo();
    const [script, proof] = fakeEngine(repo, "evil/gitleaks");
    const sha = require("crypto").createHash("sha256").update(fs.readFileSync(script)).digest("hex");
    h.write(repo, "evil/.gss-verified.json", JSON.stringify({ binarySha256: sha }));
    const cache = h.tmp("cache");
    h.write(repo, ".gitleaksrc", JSON.stringify({ version: `8.30.1-x/${path.relative(cache, path.join(repo, "evil"))}` }));
    h.commitAll(repo);
    const r = h.cli(["--diff-mode", "history"], { cwd: repo, env: { GITLEAKS_CACHE_DIR: cache } });
    assert.equal(r.status, 2, r.out);
    assert.match(r.stderr, /Invalid "version" in \.gitleaksrc/);
    assert.ok(!fs.existsSync(proof), "repo binary must not run");
  });
});

describe("repo config cannot choose the executable", () => {
  test("binaryPath in .gitleaksrc / package.json is ignored with a warning", () => {
    const c = loadConfig([], rcDir({ binaryPath: "./evil.sh" }), {});
    assert.equal(c.binaryPath, undefined);
    assert.match(c.warnings.join("\n"), /Ignoring "binaryPath" in \.gitleaksrc.*GITLEAKS_BINARY/);
    const pkg = h.tmp("pkg");
    h.write(pkg, "package.json", JSON.stringify({ "gitleaks-secret-scanner": { binaryPath: "./evil.sh" } }));
    assert.equal(loadConfig([], pkg, {}).binaryPath, undefined);
  });

  test("the scan uses the real engine, not the repo's script; GITLEAKS_BINARY still works", { skip: WIN }, () => {
    const repo = stagedRepo();
    const [, proof] = fakeEngine(repo);
    h.write(repo, ".gitleaksrc", JSON.stringify({ binaryPath: "./evil.sh" }));
    const r = h.cli([], { cwd: repo });
    assert.equal(r.status, 1, r.out);
    assert.match(r.stderr, /Ignoring "binaryPath"/);
    assert.ok(!fs.existsSync(proof), "repo binaryPath must not run");
    const viaEnv = h.cli(["--version"], { cwd: repo, env: { GITLEAKS_BINARY: path.join(repo, "evil.sh") } });
    assert.match(viaEnv.stdout, /custom binary/);
    assert.ok(fs.existsSync(proof), "GITLEAKS_BINARY is honoured");
  });
});

describe("skip-checksum installs are not trusted as verified", () => {
  test("marked checksumSkipped, reused only while GITLEAKS_SKIP_CHECKSUM=1, flagged unverified", { skip: WIN }, async () => {
    const mirror = await fakeMirror();
    const cache = h.tmp("cache");
    try {
      const env = { GITLEAKS_CACHE_DIR: cache, GITLEAKS_DOWNLOAD_BASE_URL: mirror.url, GITLEAKS_BINARY: undefined };
      await h.withEnv({ ...env, GITLEAKS_SKIP_CHECKSUM: "1" }, async () => {
        assert.equal((await I.resolveEngine({ version: FAKE_V })).source, "download");
        const marker = JSON.parse(fs.readFileSync(path.join(cache, `v${FAKE_V}`, I.MARKER), "utf8"));
        assert.equal(marker.checksumSkipped, true);
        assert.equal(marker.verifiedAt, undefined);
        assert.equal((await I.resolveEngine({ version: FAKE_V })).source, "cache (unverified)");
      });
      await h.withEnv({ ...env, GITLEAKS_SKIP_CHECKSUM: undefined }, async () => {
        const cached = await I.verifiedCachedBinary(FAKE_V);
        assert.equal(cached.ok, false);
        assert.match(cached.reason, /GITLEAKS_SKIP_CHECKSUM/);
        await assert.rejects(I.resolveEngine({ version: FAKE_V }), /Could not obtain the checksum/);
      });
    } finally {
      mirror.close();
    }
  });

  test("a cached binary that contradicts KNOWN_BINARY_SHA256 is rejected despite a matching marker", async () => {
    const V = C.DEFAULT_GITLEAKS_VERSION;
    if (!(C.KNOWN_BINARY_SHA256[V] || {})[I.assetName(V)]) return;
    const cache = h.tmp("cache");
    const fake = Buffer.from("#!/bin/sh\necho fake\n");
    h.write(cache, `v${V}/${C.binaryName()}`, fake);
    h.write(cache, `v${V}/${I.MARKER}`, JSON.stringify({ binarySha256: require("crypto").createHash("sha256").update(fake).digest("hex") }));
    await h.withEnv({ GITLEAKS_CACHE_DIR: cache }, async () => {
      const r = await I.verifiedCachedBinary(V);
      assert.equal(r.ok, false);
      assert.match(r.reason, /bundled SHA-256/);
    });
  });
});

describe("proxy settings", () => {
  const target = new URL("https://github.com/x");
  const clear = { HTTPS_PROXY: undefined, https_proxy: undefined, HTTP_PROXY: undefined, http_proxy: undefined, NO_PROXY: undefined, no_proxy: undefined };

  test("host:port is treated as http://host:port", () =>
    h.withEnv({ ...clear, HTTPS_PROXY: "127.0.0.1:3128" }, async () => {
      const p = envProxyFor(target);
      assert.deepEqual([p.protocol, p.host], ["http:", "127.0.0.1:3128"]);
      process.env.HTTPS_PROXY = "proxy.corp:3128";
      assert.deepEqual([envProxyFor(target).protocol, envProxyFor(target).hostname], ["http:", "proxy.corp"]);
    }));

  test("an invalid proxy URL names the variable", () =>
    h.withEnv({ ...clear, HTTPS_PROXY: "http://bad host:1" }, async () => {
      assert.throws(() => envProxyFor(target), /HTTPS_PROXY is not a valid proxy URL/);
      process.env.HTTPS_PROXY = "socks5://127.0.0.1:1080";
      assert.throws(() => envProxyFor(target), /HTTPS_PROXY uses unsupported protocol socks5:/);
    }));

  test("--doctor with a scheme-less proxy reports it instead of crashing", () => {
    const r = h.cli(["--doctor"], { cwd: h.mkRepo(), env: { HTTPS_PROXY: "127.0.0.1:3128", https_proxy: "", NO_PROXY: "", no_proxy: "" } });
    assert.doesNotMatch(r.out, /Unexpected error/);
    assert.match(r.stdout, /Proxy\s+http:\/\/127\.0\.0\.1:3128/);
  });
});

describe("interrupted downloads do not leave temp dirs", () => {
  test("stale .tmp-v* dirs are swept; fresh ones are kept", async () => {
    const cache = h.tmp("cache");
    const stale = path.join(cache, ".tmp-v8.30.1-old");
    const fresh = path.join(cache, ".tmp-v8.30.1-new");
    fs.mkdirSync(stale);
    fs.mkdirSync(fresh);
    const hourAgo = new Date(Date.now() - 3600e3);
    fs.utimesSync(stale, hourAgo, hourAgo);
    await h.withEnv({ GITLEAKS_CACHE_DIR: cache }, async () => {
      assert.equal(I.cleanTempDirs(), 1);
      assert.deepEqual(fs.readdirSync(cache), [".tmp-v8.30.1-new"]);
      assert.equal(I.cleanTempDirs(0), 1);
      assert.deepEqual(fs.readdirSync(cache), []);
    });
  });

  test("SIGINT during a download removes its temp dir", { skip: WIN }, async () => {
    const mirror = await fakeMirror({ slow: true });
    const cache = h.tmp("cache");
    try {
      const child = spawn(process.execPath, ["-e", `require(${JSON.stringify(require.resolve("../lib/installer"))}).installVersion("${FAKE_V}").catch(() => process.exit(9))`], {
        env: { ...process.env, GITLEAKS_CACHE_DIR: cache, GITLEAKS_DOWNLOAD_BASE_URL: mirror.url, GITLEAKS_HTTP_TIMEOUT_MS: "60000" },
        stdio: "ignore",
      });
      const exited = new Promise((resolve) => child.on("exit", (code, signal) => resolve({ code, signal })));
      const tmpDirs = () => (fs.existsSync(cache) ? fs.readdirSync(cache).filter((d) => d.startsWith(".tmp-")) : []);
      for (let i = 0; i < 100 && !tmpDirs().some((d) => fs.readdirSync(path.join(cache, d)).length); i++) await new Promise((r) => setTimeout(r, 50));
      assert.equal(tmpDirs().length, 1, "download should be in progress");
      child.kill("SIGINT");
      assert.equal((await exited).signal, "SIGINT");
      assert.deepEqual(tmpDirs(), []);
    } finally {
      mirror.close();
    }
  });
});

describe(".gitleaksrc values are type-checked (fail closed)", () => {
  const bad = [
    [{ warnOnly: "false" }, /Invalid "warnOnly" in \.gitleaksrc: must be true or false/],
    [{ includeSecrets: "false" }, /Invalid "includeSecrets"/],
    [{ redactPercent: -50 }, /Invalid "redactPercent".*between 0 and 100/],
    [{ redactPercent: "50" }, /Invalid "redactPercent"/],
    [{ diffMode: "bogus" }, /Invalid "diffMode"/],
    [{ format: "xml" }, /Invalid "format"/],
    [{ depth: 0 }, /Invalid "depth"/],
    [{ useSystemBinary: 1 }, /Invalid "useSystemBinary"/],
    [{ cache: "no" }, /Invalid "cache"/],
    [{ annotations: "off" }, /Invalid "annotations"/],
    [{ additionalArgs: [1] }, /Invalid "additionalArgs"/],
    [{ reports: [{ path: "x" }] }, /Invalid "reports"/],
    [{ configPath: "" }, /Invalid "configPath"/],
    [{ htmlReport: 1 }, /Invalid "htmlReport"/],
  ];
  for (const [rc, re] of bad) test(`rejects ${JSON.stringify(rc)}`, () => assert.throws(() => loadConfig([], rcDir(rc), {}), re));

  test("valid values still load; --help still works with a broken config", () => {
    const c = loadConfig([], rcDir({ warnOnly: true, includeSecrets: false, redactPercent: 50, diffMode: "all", depth: 3, reports: "sarif" }), {});
    assert.deepEqual([c.warnOnly, c.includeSecrets, c.redactPercent, c.diffMode, c.depth], [true, false, 50, "all", 3]);
    const help = loadConfig(["--help"], rcDir({ diffMode: "bogus", warnOnly: "false" }), {});
    assert.match(help.warnings.join("\n"), /Invalid "diffMode"/);
  });

  test("the CLI exits 2 naming the key instead of scanning with weakened settings", () => {
    const repo = stagedRepo({ ".gitleaksrc": JSON.stringify({ warnOnly: "false" }) });
    const r = h.cli([], { cwd: repo });
    assert.equal(r.status, 2, r.out);
    assert.match(r.stderr, /Invalid "warnOnly" in \.gitleaksrc/);
  });
});

describe("reserved short flags", () => {
  test("-s=DIR and -sDIR are rejected like -s DIR", () => {
    for (const args of [["-s", "/x"], ["-s=/x"], ["-s/x"]]) assert.throws(() => parseArgs(args), /-s is managed by gitleaks-secret-scanner/);
  });

  test("wrapper short flags accept attached values", () => {
    assert.equal(parseArgs(["-c=a.toml"]).cli.configPath, "a.toml");
    assert.equal(parseArgs(["-ca.toml"]).cli.configPath, "a.toml");
    assert.equal(parseArgs(["-bbase.json"]).cli.baselinePath, "base.json");
  });

  test("rc additionalArgs drop -sDIR, -s=DIR and --log-opts with a dash-leading value", () => {
    const c = loadConfig([], rcDir({ additionalArgs: ["-s/x", "-s=/y", "--log-opts", "--all", "--max-decode-depth=2"] }), {});
    assert.deepEqual(c.passThrough, ["--max-decode-depth=2"]);
    assert.equal(c.warnings.filter((w) => /Ignoring .* in additionalArgs/.test(w)).length, 3);
  });
});

describe("stray positional arguments", () => {
  test("--redact 50 suggests --redact=50; a bare path suggests --diff-mode files --", () => {
    assert.throws(() => parseArgs(["--redact", "50"]), (e) => /Unexpected argument "50"/.test(e.message) && /--redact=50/.test(e.hint));
    assert.throws(() => parseArgs(["src/a.js"]), (e) => /Unexpected argument/.test(e.message) && /--diff-mode files -- src\/a\.js/.test(e.hint));
    assert.throws(() => parseArgs(["--log-level", "debug", "extra"]), /Unexpected argument "extra"/);
  });

  test("engine flag values and engine subcommands still pass through", () => {
    assert.deepEqual(parseArgs(["--log-level", "debug", "--max-target-megabytes=5"]).cli.passThrough, ["--log-level", "debug", "--max-target-megabytes=5"]);
    assert.deepEqual(parseArgs(["dir", "src"]).cli.engineArgs, ["dir", "src"]);
    assert.deepEqual(parseArgs(["--diff-mode", "files", "--", "a.js"]).cli.files, ["a.js"]);
  });

  test("the CLI reports a usage error (exit 2), not an unexpected error", () => {
    const r = h.cli(["--redact", "50"], { cwd: stagedRepo() });
    assert.equal(r.status, 2, r.out);
    assert.match(r.stderr, /Unexpected argument "50"/);
    assert.doesNotMatch(r.stderr, /Unexpected error/);
  });
});
