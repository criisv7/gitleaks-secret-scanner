"use strict";

const fs = require("fs");
const http = require("http");
const https = require("https");
const tls = require("tls");
const { Transform } = require("stream");
const { pipeline } = require("stream/promises");

const pkg = require("../package.json");
const { UserError, redactUrl } = require("./util");

const MAX_REDIRECTS = 5;
const DEFAULT_TIMEOUT_MS = 30000;
const USER_AGENT = `${pkg.name}/${pkg.version}`;

const envProxyFor = (url) => {
  const noProxy = process.env.NO_PROXY || process.env.no_proxy || "";
  const host = url.hostname.toLowerCase();
  const bypass = noProxy
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
    .some((entry) => entry === "*" || host === entry.replace(/^\./, "") || host.endsWith(entry.startsWith(".") ? entry : `.${entry}`));
  if (bypass) return null;
  const names = url.protocol === "https:" ? ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] : ["HTTP_PROXY", "http_proxy"];
  const name = names.find((n) => process.env[n]);
  if (!name) return null;
  const raw = process.env[name].trim();
  // Like curl/npm, a bare host:port means an http:// proxy.
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`;
  let proxy;
  try {
    proxy = new URL(withScheme);
  } catch {
    throw new UserError(`${name} is not a valid proxy URL: ${raw.replace(/^([^/]*\/\/)?.*@/, "$1***@")}`, `Use http://host:port, e.g. ${name}=http://proxy.example.com:3128`);
  }
  if (proxy.protocol !== "http:") throw new UserError(`${name} uses unsupported protocol ${proxy.protocol}`, `Only http:// proxies are supported, e.g. ${name}=http://proxy.example.com:3128`);
  return proxy;
};

const proxyAuthHeader = (proxy) =>
  proxy.username ? { "Proxy-Authorization": `Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString("base64")}` } : {};

/**
 * Idle watchdog: fires `onExpire` if `touch()` is not called within `ms`.
 * Socket timeouts are not relied on: they do not cover tunnelled TLS sockets reliably.
 */
const watchdog = (ms, onExpire) => {
  let timer = null;
  const touch = () => {
    clearTimeout(timer);
    timer = setTimeout(onExpire, ms);
    if (timer.unref) timer.unref();
  };
  touch();
  return { touch, stop: () => clearTimeout(timer) };
};

// Opens a CONNECT tunnel through an http:// proxy and returns a TLS socket to the target.
const connectTunnel = (proxy, url, track) =>
  new Promise((resolve, reject) => {
    if (proxy.protocol !== "http:") return reject(new Error(`Unsupported proxy protocol ${proxy.protocol} (only http:// proxies are supported)`));
    const port = url.port || 443;
    const req = http.request({
      host: proxy.hostname,
      port: proxy.port || 80,
      method: "CONNECT",
      path: `${url.hostname}:${port}`,
      headers: { Host: `${url.hostname}:${port}`, ...proxyAuthHeader(proxy) },
      agent: false,
    });
    track(req);
    req.on("connect", (res, socket) => {
      track(socket);
      if (res.statusCode !== 200) {
        socket.destroy();
        return reject(new Error(`Proxy CONNECT failed with status ${res.statusCode}`));
      }
      const secure = tls.connect({ socket, servername: url.hostname });
      track(secure);
      secure.once("secureConnect", () => resolve(secure));
      secure.once("error", reject);
    });
    req.on("error", reject);
    req.end();
  });

/**
 * One GET (no redirects). Resolves with the response once headers arrive.
 * Every socket involved is tracked so the watchdog can tear them all down.
 */
const requestOnce = (url, headers, timeoutMs) =>
  new Promise((resolve, reject) => {
    const handles = [];
    const track = (h) => handles.push(h);
    let settled = false;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      dog.stop();
      handles.forEach((h) => h.destroy && h.destroy());
      reject(err);
    };
    const proxy = envProxyFor(url);
    const dog = watchdog(timeoutMs, () => fail(new Error(`Request to ${url.host} timed out after ${timeoutMs / 1000}s without data`)));

    const isHttps = url.protocol === "https:";
    const base = { method: "GET", headers: { "User-Agent": USER_AGENT, ...headers } };

    const start = (options, mod, target) => {
      const req = target ? mod.request(target, options) : mod.request(options);
      track(req);
      req.on("response", (res) => {
        if (settled) return res.destroy();
        settled = true;
        // Hand the watchdog to the body reader: it keeps running until the body ends.
        res.watchdog = watchdog(timeoutMs, () => {
          const err = new Error(`Download from ${url.host} stalled for ${timeoutMs / 1000}s`);
          handles.forEach((h) => h.destroy && h.destroy(err));
          res.destroy(err);
        });
        dog.stop();
        // No "data" listener here: it would switch the stream to flowing mode and drop
        // chunks before the consumer attaches. Consumers call res.watchdog.touch().
        // Once the body is done, stop the watchdog and close this request's sockets (proxy tunnels
        // included): on Node 22 a tunnelled response can end without "close", leaving a timer that
        // fires later and sockets that keep the process alive.
        const done = () => {
          res.watchdog.stop();
          handles.forEach((h) => h.destroy && !h.destroyed && h.destroy());
        };
        res.once("end", done);
        res.once("close", done);
        res.once("error", done);
        resolve(res);
      });
      req.on("error", fail);
      req.end();
    };

    if (proxy && isHttps) {
      connectTunnel(proxy, url, track)
        .then((socket) => {
          dog.touch();
          // createConnection is only honoured when no agent is used.
          start({ ...base, agent: false, createConnection: () => socket }, https, url);
        })
        .catch(fail);
    } else if (proxy) {
      // Plain-http target through the proxy: absolute-form request line.
      start({ ...base, host: proxy.hostname, port: proxy.port || 80, path: url.href, agent: false, headers: { ...base.headers, ...proxyAuthHeader(proxy) } }, http);
    } else {
      start(base, isHttps ? https : http, url);
    }
  });

// GitHub tokens go to api.github.com only, never to redirect targets or mirrors.
const authHeadersFor = (url) => {
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  return token && url.hostname === "api.github.com" ? { Authorization: `Bearer ${token}` } : {};
};

const defaultTimeout = () => Number(process.env.GITLEAKS_HTTP_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS;

const followRedirects = async (rawUrl, { headers = {}, timeoutMs = defaultTimeout() } = {}) => {
  let url = new URL(rawUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const res = await requestOnce(url, { ...headers, ...authHeadersFor(url) }, timeoutMs);
    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
      res.destroy();
      const next = new URL(res.headers.location, url);
      if (url.protocol === "https:" && next.protocol !== "https:") throw new Error(`Refusing redirect from https to ${next.protocol}`);
      url = next;
      continue;
    }
    if (res.statusCode !== 200) {
      res.destroy();
      const err = new Error(`GET ${url.origin}${url.pathname} failed with status ${res.statusCode}`);
      err.statusCode = res.statusCode;
      throw err;
    }
    return res;
  }
  throw new Error(`Too many redirects for ${redactUrl(rawUrl)}`);
};

const getText = async (url, opts) => {
  const res = await followRedirects(url, opts);
  const chunks = [];
  try {
    for await (const chunk of res) {
      res.watchdog.touch();
      chunks.push(chunk);
    }
  } finally {
    res.watchdog.stop();
  }
  return Buffer.concat(chunks).toString("utf8");
};

const getJson = async (url, opts) => JSON.parse(await getText(url, opts));

const download = async (url, dest, opts) => {
  const res = await followRedirects(url, opts);
  const touch = new Transform({
    transform(chunk, _enc, cb) {
      res.watchdog.touch();
      cb(null, chunk);
    },
  });
  try {
    await pipeline(res, touch, fs.createWriteStream(dest));
  } finally {
    res.watchdog.stop();
  }
};

module.exports = { getText, getJson, download, envProxyFor, _watchdog: watchdog };
