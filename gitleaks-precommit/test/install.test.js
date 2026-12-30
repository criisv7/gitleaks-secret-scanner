"use strict";

// Network tests: download real gitleaks release assets (once, cached in the OS temp dir).

const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const http = require("http");
const net = require("net");

const h = require("./helpers");
const C = require("../lib/constants");
const I = require("../lib/installer");
const httpLib = require("../lib/http");
const { extractEntry } = require("../lib/archive");
const { sha256File } = require("../lib/util");

const V = C.DEFAULT_GITLEAKS_VERSION;
const ASSET_DIR = path.join(os.tmpdir(), "gss-test-assets");
const REAL_BASE = C.DEFAULT_DOWNLOAD_BASE_URL;
const localAsset = I.assetName(V);

const fetchAsset = async (version, asset) => {
  const dest = path.join(ASSET_DIR, `v${version}`, asset);
  if (!fs.existsSync(dest)) {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    await httpLib.download(`${REAL_BASE}/v${version}/${asset}`, `${dest}.part`);
    fs.renameSync(`${dest}.part`, dest);
  }
  return dest;
};

// Serves files from `root` laid out as /v<version>/<asset>; records request headers.
const startMirror = (root) =>
  new Promise((resolve) => {
    const requests = [];
    const server = http.createServer((req, res) => {
      requests.push({ url: req.url, headers: req.headers });
      const file = path.join(root, decodeURIComponent(req.url));
      if (!file.startsWith(root) || !fs.existsSync(file)) {
        res.writeHead(404).end();
        return;
      }
      res.writeHead(200);
      fs.createReadStream(file).pipe(res);
    });
    server.listen(0, "127.0.0.1", () => resolve({ server, requests, url: `http://127.0.0.1:${server.address().port}` }));
  });

// Minimal HTTP CONNECT proxy that counts tunnels.
const startProxy = () =>
  new Promise((resolve) => {
    const tunnels = [];
    const server = http.createServer((req, res) => res.writeHead(405).end());
    server.on("connect", (req, client, head) => {
      tunnels.push({ target: req.url, auth: req.headers["proxy-authorization"] });
      const [host, port] = req.url.split(":");
      const upstream = net.connect(Number(port), host, () => {
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        upstream.write(head);
        upstream.pipe(client);
        client.pipe(upstream);
      });
      upstream.on("error", () => client.destroy());
      client.on("error", () => upstream.destroy());
    });
    server.listen(0, "127.0.0.1", () => resolve({ server, tunnels, url: `http://user:p%40ss@127.0.0.1:${server.address().port}` }));
  });

const freshCache = async (fn, extraEnv = {}) => {
  const cache = h.tmp("cache");
  return h.withEnv({ GITLEAKS_CACHE_DIR: cache, GITLEAKS_DOWNLOAD_BASE_URL: undefined, GITLEAKS_SKIP_CHECKSUM: undefined, GITLEAKS_BINARY: undefined, ...extraEnv }, () => fn(cache));
};

before(async () => {
  await fetchAsset(V, localAsset);
});
after(h.cleanup);

describe("installing the engine", () => {
  test("fresh install downloads, verifies the bundled checksum and writes a marker", async () => {
    await freshCache(async (cache) => {
      const logs = [];
      const engine = await I.resolveEngine({ log: (m) => logs.push(m) });
      assert.equal(engine.source, "download");
      assert.equal(engine.version, V);
      assert.ok(logs.some((l) => l.includes("Verified SHA-256 (bundled)")));
      const marker = JSON.parse(fs.readFileSync(path.join(cache, `v${V}`, I.MARKER), "utf8"));
      assert.equal(marker.archiveSha256, C.KNOWN_CHECKSUMS[V][localAsset]);
      assert.equal(marker.binarySha256, await sha256File(engine.binaryPath));
      assert.equal(I.engineVersionOf(engine.binaryPath), V);
      assert.equal((await I.resolveEngine({})).source, "cache");
      assert.deepEqual(fs.readdirSync(cache), [`v${V}`], "no temp folders left behind");
    });
  });

  test("a non-default version is verified against the release checksums file", async () => {
    await freshCache(async () => {
      const logs = [];
      const engine = await I.resolveEngine({ version: "8.29.1", log: (m) => logs.push(m) });
      assert.equal(I.engineVersionOf(engine.binaryPath), "8.29.1");
      assert.ok(logs.some((l) => l.includes("release checksums file")));
    });
  });

  test("a tampered cached binary is detected and replaced", async () => {
    await freshCache(async () => {
      const { binaryPath } = await I.resolveEngine({});
      fs.appendFileSync(binaryPath, "evil");
      const logs = [];
      const again = await I.resolveEngine({ log: (m) => logs.push(m) });
      assert.equal(again.source, "download");
      assert.ok(logs.some((l) => l.includes("binary hash changed since install")));
      assert.equal(I.engineVersionOf(again.binaryPath), V);
    });
  });

  test("replacing a cached version whose old binary is still in use never leaves a half-deleted install", async () => {
    await freshCache(async () => {
      const { binaryPath } = await I.resolveEngine({});
      fs.appendFileSync(binaryPath, "evil");
      const rmSync = fs.rmSync;
      fs.rmSync = (p, o) => {
        if (String(p).endsWith("-old")) throw Object.assign(new Error("EBUSY: resource busy"), { code: "EBUSY" }); // Windows: running exe
        return rmSync(p, o);
      };
      let again;
      try {
        again = await I.resolveEngine({});
      } finally {
        fs.rmSync = rmSync;
      }
      assert.equal(I.engineVersionOf(again.binaryPath), V);
      assert.equal((await I.verifiedCachedBinary(V)).ok, true);
      assert.ok(I.cleanTempDirs(0) >= 1); // the moved-aside old install is swept later
    });
  });

  test("a 2.x cache entry (no marker) is re-downloaded and verified", async () => {
    await freshCache(async (cache) => {
      fs.mkdirSync(path.join(cache, `v${V}`), { recursive: true });
      fs.writeFileSync(path.join(cache, `v${V}`, C.binaryName()), "#!/bin/sh\necho unverified\n", { mode: 0o755 });
      const logs = [];
      const engine = await I.resolveEngine({ log: (m) => logs.push(m) });
      assert.equal(engine.source, "download");
      assert.ok(logs.some((l) => l.includes("not verified by 3.x")));
    });
  });

  test("concurrent installs into one cache both succeed", async () => {
    await freshCache(async (cache) => {
      const [a, b] = await Promise.all([I.resolveEngine({}), I.resolveEngine({})]);
      assert.equal(a.binaryPath, b.binaryPath);
      assert.equal(I.engineVersionOf(a.binaryPath), V);
      assert.deepEqual(fs.readdirSync(cache), [`v${V}`]);
    });
  });
});

describe("mirrors, tampering and tokens", () => {
  let mirror;
  let root;
  before(async () => {
    root = h.tmp("mirror");
    mirror = await startMirror(root);
  });
  after(() => mirror.server.close());

  test("a tampered archive from a mirror is rejected and nothing is installed", async () => {
    const dir = path.join(root, `v${V}`);
    fs.mkdirSync(dir, { recursive: true });
    const real = fs.readFileSync(path.join(ASSET_DIR, `v${V}`, localAsset));
    real[real.length - 100] ^= 0xff;
    fs.writeFileSync(path.join(dir, localAsset), real);
    await freshCache(
      async (cache) => {
        await assert.rejects(I.resolveEngine({}), /Checksum mismatch/);
        assert.deepEqual(fs.readdirSync(cache), [], "no binary and no temp folder may remain");
      },
      { GITLEAKS_DOWNLOAD_BASE_URL: mirror.url },
    );
  });

  test("an untampered mirror works and never receives the GitHub token", async () => {
    fs.copyFileSync(path.join(ASSET_DIR, `v${V}`, localAsset), path.join(root, `v${V}`, localAsset));
    mirror.requests.length = 0;
    await freshCache(
      async () => {
        const engine = await I.resolveEngine({});
        assert.equal(engine.source, "download");
        assert.ok(mirror.requests.length >= 1);
        for (const r of mirror.requests) assert.equal(r.headers.authorization, undefined);
        assert.match(mirror.requests[0].headers["user-agent"], /^gitleaks-secret-scanner\//);
      },
      { GITLEAKS_DOWNLOAD_BASE_URL: mirror.url, GITHUB_TOKEN: "ghp_should_never_be_sent" },
    );
  });

  test("a version the mirror has no checksums file for is refused", async () => {
    const asset = I.assetName("8.29.1");
    fs.mkdirSync(path.join(root, "v8.29.1"), { recursive: true });
    fs.copyFileSync(await fetchAsset("8.29.1", asset), path.join(root, "v8.29.1", asset));
    await freshCache(
      async (cache) => {
        await assert.rejects(I.resolveEngine({ version: "8.29.1" }), /Could not obtain the checksum/);
        assert.deepEqual(fs.readdirSync(cache), []);
      },
      { GITLEAKS_DOWNLOAD_BASE_URL: mirror.url },
    );
  });

  test("GITLEAKS_SKIP_CHECKSUM=1 installs with a loud warning", async () => {
    await freshCache(
      async () => {
        const logs = [];
        const engine = await I.resolveEngine({ version: "8.29.1", log: (m) => logs.push(m) });
        assert.equal(I.engineVersionOf(engine.binaryPath), "8.29.1");
        assert.ok(logs.some((l) => l.includes("NOT verified")));
      },
      { GITLEAKS_DOWNLOAD_BASE_URL: mirror.url, GITLEAKS_SKIP_CHECKSUM: "1" },
    );
  });

  test("a missing release asset is a clear 404 error", async () => {
    await freshCache(async () => assert.rejects(I.resolveEngine({ version: "8.0.99" }), /no release asset .* \(404\)/), { GITLEAKS_DOWNLOAD_BASE_URL: mirror.url });
  });
});

describe("stalled networks never hang a hook", () => {
  // Accepts connections; `mode` decides how it misbehaves.
  const startStaller = (mode) =>
    new Promise((resolve) => {
      const sockets = [];
      const server = net.createServer((s) => {
        sockets.push(s);
        s.on("error", () => {});
        if (mode === "body") s.once("data", () => s.write("HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\npartial"));
        if (mode === "connect") s.once("data", () => s.write("HTTP/1.1 200 Connection Established\r\n\r\n")); // then silence: TLS never completes
      });
      server.listen(0, "127.0.0.1", () => resolve({ port: server.address().port, close: () => (sockets.forEach((s) => s.destroy()), server.close()) }));
    });

  const timed = async (fn) => {
    const t = Date.now();
    await fn();
    return Date.now() - t;
  };

  test("no response at all", async () => {
    const s = await startStaller("silent");
    try {
      const ms = await timed(() => assert.rejects(httpLib.getText(`http://127.0.0.1:${s.port}/x`, { timeoutMs: 800 }), /timed out/));
      assert.ok(ms < 5000, `took ${ms} ms`);
    } finally {
      s.close();
    }
  });

  test("body stops mid-download", async () => {
    const s = await startStaller("body");
    try {
      const dest = path.join(h.tmp("stall"), "f");
      const ms = await timed(() => assert.rejects(httpLib.download(`http://127.0.0.1:${s.port}/x`, dest, { timeoutMs: 800 }), /stalled/));
      assert.ok(ms < 5000, `took ${ms} ms`);
    } finally {
      s.close();
    }
  });

  test("proxy tunnel opens but TLS never completes", async () => {
    const s = await startStaller("connect");
    try {
      await h.withEnv({ HTTPS_PROXY: `http://127.0.0.1:${s.port}`, NO_PROXY: undefined, no_proxy: undefined, https_proxy: undefined }, async () => {
        const ms = await timed(() => assert.rejects(httpLib.getText("https://github.com/", { timeoutMs: 800 }), /timed out/));
        assert.ok(ms < 5000, `took ${ms} ms`);
      });
    } finally {
      s.close();
    }
  });

  test("GITLEAKS_HTTP_TIMEOUT_MS applies to engine downloads", async () => {
    const s = await startStaller("silent");
    try {
      await freshCache(
        async () => {
          const ms = await timed(() => assert.rejects(I.resolveEngine({}), /timed out/));
          assert.ok(ms < 5000, `took ${ms} ms`);
        },
        { GITLEAKS_DOWNLOAD_BASE_URL: `http://127.0.0.1:${s.port}`, GITLEAKS_HTTP_TIMEOUT_MS: "800" },
      );
    } finally {
      s.close();
    }
  });
});

describe("proxy and platforms", () => {
  test("downloads through an HTTPS_PROXY CONNECT tunnel with proxy auth", async () => {
    const proxy = await startProxy();
    try {
      await freshCache(
        async () => {
          const engine = await I.resolveEngine({});
          assert.equal(engine.source, "download");
          assert.ok(proxy.tunnels.some((t) => t.target === "github.com:443"));
          assert.equal(proxy.tunnels[0].auth, `Basic ${Buffer.from("user:p@ss").toString("base64")}`);
          // Regression: a finished download must leave no idle watchdog armed (it fired later on Node 22).
          await new Promise((r) => setTimeout(r, 6000));
        },
        { HTTPS_PROXY: proxy.url, https_proxy: undefined, NO_PROXY: undefined, no_proxy: undefined, GITLEAKS_HTTP_TIMEOUT_MS: "5000" },
      );
    } finally {
      proxy.server.close();
    }
  });

  test("NO_PROXY bypasses the proxy", () => {
    return h.withEnv({ HTTPS_PROXY: "http://127.0.0.1:9", NO_PROXY: "example.com,.github.com" }, () => {
      assert.equal(httpLib.envProxyFor(new URL("https://api.github.com/x")), null);
      assert.equal(httpLib.envProxyFor(new URL("https://example.com/x")), null);
      assert.ok(httpLib.envProxyFor(new URL("https://objects.githubusercontent.com/x")));
    });
  });

  test("real Windows zip and Linux tarball extract to valid executables", async () => {
    const win = await fetchAsset(V, I.assetName(V, "win32", "x64"));
    const lin = await fetchAsset(V, I.assetName(V, "linux", "arm64"));
    assert.equal(await sha256File(win), C.KNOWN_CHECKSUMS[V][path.basename(win)]);
    assert.equal(await sha256File(lin), C.KNOWN_CHECKSUMS[V][path.basename(lin)]);
    const exe = extractEntry(win, "gitleaks.exe");
    assert.equal(exe.subarray(0, 2).toString("latin1"), "MZ", "PE executable");
    assert.ok(exe.length > 5e6);
    const elf = extractEntry(lin, "gitleaks");
    assert.deepEqual([...elf.subarray(0, 4)], [0x7f, 0x45, 0x4c, 0x46], "ELF executable");
  });

  test("GITLEAKS_BINARY and --use-system-binary bypass downloads", async () => {
    const { binaryPath } = await I.resolveEngine({});
    const bin = h.tmp("sysbin");
    fs.copyFileSync(binaryPath, path.join(bin, C.binaryName()));
    fs.chmodSync(path.join(bin, C.binaryName()), 0o755);
    await h.withEnv({ GITLEAKS_BINARY: path.join(bin, C.binaryName()) }, async () => {
      const e = await I.resolveEngine({});
      assert.deepEqual([e.source, e.version], ["custom binary", V]);
    });
    await h.withEnv({ PATH: `${bin}${path.delimiter}${process.env.PATH}`, GITLEAKS_BINARY: undefined }, async () => {
      const e = await I.resolveEngine({ useSystemBinary: true });
      assert.deepEqual([e.source, e.binaryPath], ["system PATH", path.join(bin, C.binaryName())]);
    });
    await h.withEnv({ PATH: h.tmp("empty"), GITLEAKS_BINARY: undefined }, () => assert.rejects(I.resolveEngine({ useSystemBinary: true }), /no gitleaks binary is on PATH/));
  });

  test('"latest" resolves via the GitHub API (or falls back to a cached version)', async () => {
    const v = await I.resolveVersion("latest");
    assert.match(v, /^\d+\.\d+\.\d+$/);
  });
});
