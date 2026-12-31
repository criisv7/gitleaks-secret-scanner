#!/usr/bin/env node
"use strict";

const pkg = require("../package.json");
const { loadConfig } = require("../lib/config");
const api = require("../lib/index");
const cmd = require("../lib/commands");
const hooks = require("../lib/hooks");
const I = require("../lib/installer");
const G = require("../lib/git");
const { writeReports, prepare, githubAnnotations, clean, cleanLines, RENDERERS } = require("../lib/reporters");
const { runAgentHook } = require("../lib/agent-hook");
const { writeBaseline } = require("../lib/findings");
const { EXIT } = require("../lib/constants");
const { paint, UserError } = require("../lib/util");

const err = paint(process.stderr);
const outp = paint(process.stdout);

const STDIN_TIMEOUT_MS = 3000;

// git pipes ref lines to pre-push hooks (and agents pipe hook JSON); read without hanging on a terminal.
// timeoutMs null waits for the end of input (the agent hook must never act on a payload that has not arrived yet).
const readStdin = (timeoutMs = STDIN_TIMEOUT_MS) =>
  new Promise((resolve) => {
    if (process.stdin.isTTY) return resolve("");
    let data = "";
    const done = () => {
      clearTimeout(timer);
      process.stdin.removeAllListeners();
      process.stdin.pause();
      resolve(data);
    };
    const timer = timeoutMs === null ? null : setTimeout(done, timeoutMs);
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (d) => (data += d));
    process.stdin.on("end", done);
    process.stdin.on("error", done);
  });

const configRoot = () => {
  try {
    return G.repoRoot(process.cwd());
  } catch {
    return process.cwd();
  }
};

const printFindings = (result) => {
  const { findings, mode, durationMs, engine, suppressed } = result;
  const meta = outp.dim(`(${mode}, ${durationMs} ms, gitleaks ${engine.version || "unknown"})`);
  const hidden = suppressed.ignoreFile + suppressed.baseline;
  const hiddenNote = hidden ? outp.dim(`  ${hidden} known finding(s) suppressed by .gitleaksignore/baseline.`) : "";
  if (findings.length === 0) {
    console.log(`${outp.green("✔ No secrets found")} ${meta}`);
    if (hiddenNote) console.log(hiddenNote);
    return;
  }
  console.log(`${outp.red(`✖ ${findings.length} secret(s) found`)} ${meta}\n`);
  for (const f of findings) {
    // File, author and rule text can come from untrusted commits: never print them raw.
    console.log(`  ${outp.bold(clean(f.RuleID))}  ${clean(f.Description)}`);
    console.log(`  ${outp.cyan(`${clean(f.File)}:${f.StartLine}`)}`);
    const who = [f.Commit && f.Commit.slice(0, 8), f.Author, f.Date && f.Date.slice(0, 10)].filter(Boolean).map(clean).join(" · ");
    if (who) console.log(`  ${outp.dim(who)}`);
    console.log(`  ${outp.dim(`fingerprint ${clean(f.Fingerprint)}`)}\n`);
  }
  if (hiddenNote) console.log(`${hiddenNote}\n`);
  console.log(outp.bold("What to do:"));
  console.log("  • Remove the secret and rotate it: treat it as exposed.");
  if (["history", "push", "ci"].includes(mode)) console.log("  • Already in git history? Rotate it; rewriting history (git filter-repo) alone is not enough.");
  console.log('  • False positive? Add a "gitleaks:allow" comment on the line, or its fingerprint to .gitleaksignore.');
};

const runScan = async (config) => {
  const machine = config.format === "json" || config.format === "gitlab";
  if (process.env.GITLEAKS_SKIP === "1") {
    process.stderr.write(err.yellow("⚠️  GITLEAKS_SKIP=1: secret scan skipped.\n"));
    // Machine formats still get a valid document: callers parse stdout (the VS Code extension does).
    if (config.format === "json") process.stdout.write(`${JSON.stringify({ scanner: pkg.version, skipped: true, mode: config.diffMode, findings: [] }, null, 2)}\n`);
    if (config.format === "gitlab") process.stdout.write(`${RENDERERS.gitlab([], { mode: config.diffMode, startedAt: new Date(), finishedAt: new Date() })}\n`);
    return EXIT.CLEAN;
  }
  const log = config.quiet || machine ? () => {} : (m) => process.stderr.write(`${err.dim(m)}\n`);
  const startedAt = new Date();
  const result = await api.scan({
    mode: config.diffMode,
    version: config.version,
    binaryPath: config.binaryPath,
    useSystemBinary: config.useSystemBinary,
    configPath: config.configPath,
    ignorePath: config.ignorePath,
    baselinePath: config.createBaseline ? undefined : config.baselinePath,
    depth: config.depth,
    base: config.base,
    head: config.head,
    pushRefs: config.diffMode === "push" ? await readStdin() : undefined,
    files: config.files,
    cache: config.cache,
    passThrough: config.passThrough,
    verbose: config.verbose,
    log,
  });
  const finishedAt = new Date();

  if (config.createBaseline) {
    writeBaseline(result.findings, config.createBaseline, { mode: result.mode, engineVersion: result.engine.version });
    console.log(`✅ Baseline with ${result.findings.length} finding(s) written to ${config.createBaseline}. Use it with --baseline-path ${config.createBaseline}.`);
    return EXIT.CLEAN;
  }

  const secretOpts = { includeSecrets: config.includeSecrets, redactPercent: config.redactPercent };
  const meta = { root: result.root, mode: result.mode, engineVersion: result.engine.version, durationMs: result.durationMs, range: result.range, head: result.range && result.range.head, startedAt, finishedAt };
  const written = writeReports(config.reports, result.findings, meta, secretOpts);

  const annotate = config.format === "github" || (process.env.GITHUB_ACTIONS === "true" && config.annotations && config.format === "pretty");
  if (config.format === "json") {
    process.stdout.write(`${JSON.stringify({ scanner: pkg.version, ...result, findings: prepare(result.findings, secretOpts), reportPaths: written }, null, 2)}\n`);
  } else if (config.format === "gitlab") {
    process.stdout.write(`${RENDERERS.gitlab(prepare(result.findings, secretOpts), meta)}\n`);
  } else if (config.format === "github") {
    console.log(result.findings.length ? `${result.findings.length} secret(s) found (${result.mode}).` : `No secrets found (${result.mode}).`);
  } else if (!config.quiet || result.findings.length) {
    printFindings(result);
  }
  if (!config.quiet && !machine) written.forEach((p) => process.stderr.write(`${err.dim(`Report written: ${clean(p)}`)}\n`));
  if (annotate && result.findings.length) process.stdout.write(`${githubAnnotations(result.findings).join("\n")}\n`);
  if (result.findings.length && config.warnOnly) {
    process.stderr.write(err.yellow("--warn-only: exiting 0 despite findings.\n"));
    return EXIT.CLEAN;
  }
  return result.findings.length ? EXIT.FINDINGS : EXIT.CLEAN;
};

const main = async () => {
  const config = loadConfig(process.argv.slice(2), configRoot());
  // Warnings quote repository files (key names, values): never print them raw.
  config.warnings.forEach((w) => process.stderr.write(err.yellow(`⚠️  ${clean(w)}\n`)));
  const log = (m) => console.log(m);
  switch (config.commands[0]) {
    case "help":
      cmd.help();
      return EXIT.CLEAN;
    case "about":
      cmd.about();
      return EXIT.CLEAN;
    case "version":
      console.log(`${pkg.name} v${pkg.version}`);
      console.log(`gitleaks engine ${await cmd.engineVersionOffline(config)}`);
      return EXIT.CLEAN;
    case "agent-hook": {
      // Exit 1 is a non-blocking error for Claude Code: anything that escapes must block the edit (exit 2).
      const failClosed = (e) => {
        process.stderr.write(`gitleaks-secret-scanner could not scan this edit, so it was blocked: ${cleanLines(e && e.message)}\n`);
        process.exit(EXIT.ERROR);
      };
      process.on("uncaughtException", failClosed);
      process.on("unhandledRejection", failClosed);
      const res = await runAgentHook(await readStdin(null), {
        version: config.version,
        binaryPath: config.binaryPath,
        useSystemBinary: config.useSystemBinary,
        configPath: config.configPath,
        ignorePath: config.ignorePath,
        passThrough: config.passThrough,
      });
      if (res.stderr) process.stderr.write(`${res.stderr}\n`);
      return res.code;
    }
    case "engine-version":
      await cmd.engineInfo(config);
      return EXIT.CLEAN;
    case "engine-help":
      return cmd.runEngineCommand(config, ["--help"]);
    case "engine":
      return cmd.runEngineCommand(config, config.engineArgs);
    case "init":
      cmd.init({ force: config.force });
      return EXIT.CLEAN;
    case "setup-husky":
      hooks.setupHusky({ hook: config.hook, command: config.command, force: config.force, log });
      return EXIT.CLEAN;
    case "setup-git-hook":
      hooks.setupGitHook({ hook: config.hook, command: config.command, force: config.force, log });
      return EXIT.CLEAN;
    case "doctor":
      return cmd.doctor(config);
    case "select-version":
      await cmd.selectVersion();
      return EXIT.CLEAN;
    case "manage-versions":
      await cmd.manageVersions({ keep: config.keep });
      return EXIT.CLEAN;
    case "clean-all":
      await cmd.cleanAll({ yes: config.yes });
      return EXIT.CLEAN;
    case "install-only": {
      const engine = await I.resolveEngine({ version: config.version, binaryPath: config.binaryPath, useSystemBinary: config.useSystemBinary, log });
      console.log(`✅ gitleaks ${engine.version || ""} ready (${engine.source}): ${engine.binaryPath}`);
      return EXIT.CLEAN;
    }
    default:
      return runScan(config);
  }
};

// exitCode (not process.exit) so piped stdout (e.g. --json) is fully flushed.
main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((e) => {
    if (e instanceof UserError) {
      process.stderr.write(`${err.red(`✖ ${cleanLines(e.message)}`)}\n`);
      if (e.hint) process.stderr.write(`${cleanLines(e.hint).split("\n").map((l) => `  ${l}`).join("\n")}\n`);
    } else {
      process.stderr.write(`${err.red(`✖ Unexpected error: ${cleanLines(e.message)}`)}\n`);
      process.stderr.write(`  Run with DEBUG=1 for a stack trace, and report it at ${pkg.bugs.url}\n`);
    }
    if (process.env.DEBUG) process.stderr.write(`${e.stack}\n`);
    process.exitCode = EXIT.ERROR;
  });
