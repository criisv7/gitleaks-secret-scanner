"use strict";

const crypto = require("crypto");

const pkg = require("../../package.json");

const esc = (v) =>
  String(v === undefined || v === null ? "" : v)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");

const FILTER_SCRIPT = `
const q = document.getElementById("q");
const rows = Array.from(document.querySelectorAll("tbody tr"));
const shown = document.getElementById("shown");
q && q.addEventListener("input", () => {
  const term = q.value.toLowerCase();
  let n = 0;
  rows.forEach((r) => { const hit = r.textContent.toLowerCase().includes(term); r.hidden = !hit; if (hit) n++; });
  shown.textContent = n;
});
`;

const SCRIPT_HASH = crypto.createHash("sha256").update(FILTER_SCRIPT).digest("base64");

const fmtDuration = (ms) => (ms === undefined ? "n/a" : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);

const row = (f) => `<tr>
  <td class="mono">${esc(f.File)}</td>
  <td class="num">${esc(f.StartLine)}</td>
  <td><span class="badge">${esc(f.RuleID)}</span></td>
  <td>${esc(f.Description)}</td>
  <td class="mono">${esc(f.Commit ? f.Commit.slice(0, 8) : "")}</td>
  <td>${esc(f.Author || "")}</td>
  <td>${esc(f.Date ? new Date(f.Date).toISOString().replace("T", " ").slice(0, 16) : "")}</td>
  <td class="mono small">${esc(f.Fingerprint)}</td>
</tr>`;

// Self-contained report; the CSP only allows the one inline script whose hash we computed.
const renderHtml = (findings, meta = {}) => {
  const files = new Set(findings.map((f) => f.File)).size;
  const rules = new Set(findings.map((f) => f.RuleID)).size;
  const generated = (meta.finishedAt || new Date()).toISOString().replace("T", " ").slice(0, 19) + " UTC";
  const range = meta.range && meta.range.base ? `${esc(meta.range.base.slice(0, 8))}..${esc(meta.range.head.slice(0, 8))}` : "";
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${SCRIPT_HASH}'; img-src data:">
<title>Gitleaks report: ${findings.length} finding(s)</title>
<style>
  :root { --bg:#f6f7f9; --card:#fff; --ink:#1f2328; --muted:#59636e; --line:#d1d9e0; --bad:#cf222e; --good:#1a7f37; --accent:#0969da; }
  @media (prefers-color-scheme: dark) { :root { --bg:#0d1117; --card:#161b22; --ink:#e6edf3; --muted:#9198a1; --line:#30363d; --bad:#f85149; --good:#3fb950; --accent:#4493f8; } }
  * { box-sizing: border-box; }
  body { margin:0; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif; background:var(--bg); color:var(--ink); }
  main { max-width:1400px; margin:0 auto; padding:24px; }
  h1 { font-size:22px; margin:0 0 4px; }
  .sub { color:var(--muted); margin:0 0 20px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px 14px; }
  .card .k { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.04em; }
  .card .v { font-size:20px; font-weight:600; margin-top:2px; word-break:break-all; }
  .bad { color:var(--bad); } .good { color:var(--good); }
  .toolbar { display:flex; gap:12px; align-items:center; margin-bottom:10px; }
  input[type=search] { flex:1; max-width:420px; padding:7px 10px; border:1px solid var(--line); border-radius:6px; background:var(--card); color:var(--ink); }
  .table-wrap { overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:8px; }
  table { width:100%; border-collapse:collapse; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; background:var(--bg); position:sticky; top:0; }
  tr:last-child td { border-bottom:0; }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; word-break:break-all; }
  .small { font-size:12px; color:var(--muted); }
  .num { text-align:right; font-variant-numeric:tabular-nums; }
  .badge { display:inline-block; padding:1px 8px; border-radius:999px; border:1px solid var(--line); font-size:12px; white-space:nowrap; }
  .empty { padding:48px; text-align:center; font-size:16px; }
  footer { color:var(--muted); font-size:12px; margin-top:16px; }
</style>
</head>
<body>
<main>
  <h1>Gitleaks secret scan report</h1>
  <p class="sub">Generated ${esc(generated)}. Secret values are never included in this report.</p>
  <section class="cards">
    <div class="card"><div class="k">Findings</div><div class="v ${findings.length ? "bad" : "good"}">${findings.length}</div></div>
    <div class="card"><div class="k">Files affected</div><div class="v">${files}</div></div>
    <div class="card"><div class="k">Rules triggered</div><div class="v">${rules}</div></div>
    <div class="card"><div class="k">Scan mode</div><div class="v">${esc(meta.mode || "n/a")}</div></div>
    <div class="card"><div class="k">Duration</div><div class="v">${esc(fmtDuration(meta.durationMs))}</div></div>
    <div class="card"><div class="k">Gitleaks engine</div><div class="v">${esc(meta.engineVersion || "unknown")}</div></div>
    ${range ? `<div class="card"><div class="k">Commit range</div><div class="v mono">${range}</div></div>` : ""}
  </section>
  ${
    findings.length
      ? `<div class="toolbar"><input id="q" type="search" placeholder="Filter by file, rule, author..." aria-label="Filter findings"><span class="small">Showing <span id="shown">${findings.length}</span> of ${findings.length}</span></div>
  <div class="table-wrap"><table>
    <thead><tr><th>File</th><th>Line</th><th>Rule</th><th>Description</th><th>Commit</th><th>Author</th><th>Date</th><th>Fingerprint</th></tr></thead>
    <tbody>
${findings.map(row).join("\n")}
    </tbody>
  </table></div>`
      : `<div class="table-wrap"><div class="empty good">No secrets detected.</div></div>`
  }
  <footer>gitleaks-secret-scanner v${esc(pkg.version)}. To ignore a reviewed false positive, add its fingerprint to <span class="mono">.gitleaksignore</span>.</footer>
</main>
<script>${FILTER_SCRIPT}</script>
</body>
</html>
`;
};

module.exports = { renderHtml, esc, SCRIPT_HASH };
