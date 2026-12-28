// Benchmark: wrapper vs raw gitleaks on a synthetic repo (README "Performance").
// Usage: node scripts/bench.js bin/cli.js ~/.gitleaks-cache/v8.30.1/gitleaks /tmp/gss-bench
const { execFileSync, spawnSync } = require("child_process");
const fs = require("fs"), path = require("path");
const [cli, bin, dir] = process.argv.slice(2);
const env = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_AUTHOR_NAME: "b", GIT_AUTHOR_EMAIL: "b@example.com", GIT_COMMITTER_NAME: "b", GIT_COMMITTER_EMAIL: "b@example.com", NO_COLOR: "1" };
for (const k of ["CI", "GITHUB_ACTIONS", "GITLAB_CI"]) delete env[k];
const git = (...a) => execFileSync("git", a, { cwd: dir, env, stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 30 });
fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(dir, { recursive: true });
git("init", "-q", "-b", "main");
const line = (i) => `export const value${i} = computeSomething(${i}, "lorem ipsum dolor sit amet ${i}");\n`;
const file = (n, lines, salt) => Array.from({ length: lines }, (_, i) => line(i + n * 1000 + salt)).join("");
// 2,000 files x 200 lines (~30 MB) of history over 200 commits
for (let c = 0; c < 200; c++) {
  for (let f = 0; f < 10; f++) { const n = c * 10 + f; fs.mkdirSync(path.join(dir, `src/m${n % 50}`), { recursive: true }); fs.writeFileSync(path.join(dir, `src/m${n % 50}/f${n}.js`), file(n, 200, 0)); }
  git("add", "-A"); git("commit", "-qm", `c${c}`);
}
// a typical commit: 20 files changed, 50 lines each
for (let f = 0; f < 20; f++) fs.appendFileSync(path.join(dir, `src/m${f}/f${f}.js`), file(f, 50, 7));
git("add", "-A");
const time = (label, cmd, args, runs = 7) => {
  const ts = [];
  let status;
  for (let i = 0; i < runs; i++) { const t = process.hrtime.bigint(); const r = spawnSync(cmd, args, { cwd: dir, env, stdio: "ignore" }); status = r.status; ts.push(Number(process.hrtime.bigint() - t) / 1e6); }
  ts.sort((a, b) => a - b);
  console.log(`${label.padEnd(58)} median ${Math.round(ts[Math.floor(runs / 2)])} ms  (min ${Math.round(ts[0])}, exit ${status})`);
};
const node = process.execPath;
console.log(`repo: ${git("rev-list", "--count", "HEAD").toString().trim()} commits, ${git("ls-files").toString().split("\n").length - 1} files; staged: 20 files, +1000 lines`);
time("gitleaks git --staged (raw engine)", bin, ["git", "--staged", "--no-banner", "--exit-code=0", "-l", "error", "."]);
time("gitleaks-secret-scanner (staged, --no-cache)", node, [cli, "--no-cache", "-q"]);
spawnSync(node, [cli, "-q"], { cwd: dir, env }); // prime the scan cache
time("gitleaks-secret-scanner (staged, unchanged since last scan)", node, [cli, "-q"]);
time("gitleaks-secret-scanner --version (startup)", node, [cli, "--version"]);
time("gitleaks git (raw engine, full history)", bin, ["git", "--no-banner", "--exit-code=0", "-l", "error", "."], 3);
time("gitleaks-secret-scanner --diff-mode history", node, [cli, "--diff-mode", "history", "-q"], 3);
