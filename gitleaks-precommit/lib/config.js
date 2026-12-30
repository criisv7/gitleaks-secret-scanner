"use strict";

const fs = require("fs");
const path = require("path");

const { DIFF_MODES, OUTPUT_FORMATS, REPORT_FORMATS, DEFAULT_BASELINE_PATH } = require("./constants");
const { UserError, isValidVersion } = require("./util");

// Wrapper commands that run instead of a scan.
const COMMANDS = {
  "--init": "init",
  "--setup-husky": "setup-husky",
  "--setup-git-hook": "setup-git-hook",
  "--doctor": "doctor",
  "--select-version": "select-version",
  "--manage-versions": "manage-versions",
  "--clean-all": "clean-all",
  "--install-only": "install-only",
  "--version": "version",
  "--engine-version": "engine-version",
  "--about": "about",
  "--options": "help",
  "--help": "help",
  "-h": "help",
  "--engine-help": "engine-help",
};

// Positional first arguments that go straight to the gitleaks binary.
const ENGINE_SUBCOMMANDS = ["git", "dir", "detect", "protect", "stdin", "version", "help", "completion"];

// Engine flags the wrapper controls itself; passing them through would break the scan target.
const RESERVED_ENGINE_FLAGS = ["--source", "-s", "--log-opts", "--no-git", "--staged", "--pre-commit", "--report-template", "--exit-code"];

const RC_KEYS = [
  "version", "diffMode", "configPath", "ignorePath", "baselinePath", "depth", "reports", "htmlReport", "reportFormat", "reportPath",
  "includeSecrets", "redactPercent", "warnOnly", "useSystemBinary", "binaryPath", "additionalArgs", "annotations", "base", "head",
  "format", "cache",
];

const AGENT_HOOKS = ["claude"];

// Wrapper short flags that take a value; "-cfile" / "-c=file" are split like "-c file".
const SHORT_VALUE_FLAGS = ["-f", "-r", "-c", "-i", "-b"];
const RESERVED_SHORT = RESERVED_ENGINE_FLAGS.filter((f) => /^-[^-]$/.test(f));

// "-sDIR" / "-s=DIR" -> ["-s", "DIR"] for the given short flags; anything else -> [arg, null].
const splitShort = (arg, flags) => {
  const head = arg.slice(0, 2);
  if (/^-[^-]/.test(arg) && arg.length > 2 && flags.includes(head)) return [head, arg.slice(2).replace(/^=/, "")];
  return [arg, null];
};

// gitleaks shorthands that take a value. pflag reads a cluster like "-vs DIR" as "-v -s DIR".
const ENGINE_SHORT_VALUE = "bcfilrs";

// First value-taking shorthand in a short-flag cluster: { flag, at, value } (value null: it takes the next word).
const shortCluster = (arg) => {
  if (!/^-[^-]/.test(arg)) return null;
  for (let k = 1; k < arg.length && arg[k] !== "="; k++) {
    if (ENGINE_SHORT_VALUE.includes(arg[k])) return { flag: `-${arg[k]}`, at: k - 1, value: arg.slice(k + 1).replace(/^=/, "") || null };
  }
  return null;
};

const reservedError = (flag) =>
  new UserError(`${flag} is managed by gitleaks-secret-scanner and cannot be passed through.`, "Use --diff-mode to choose what is scanned.");

const parseReportSpec = (spec) => {
  const [format, ...rest] = String(spec).split("=");
  const fmt = format.trim().toLowerCase();
  if (!REPORT_FORMATS.includes(fmt)) throw new UserError(`Unknown report format "${format}".`, `Use one of: ${REPORT_FORMATS.join(", ")}.`);
  const p = rest.join("=").trim();
  return { format: fmt, path: p || undefined };
};

/** Splits argv into wrapper options and engine pass-through flags. */
const parseArgs = (argv) => {
  const cli = { reports: [], passThrough: [], commands: [], files: [] };
  const warnings = [];
  if (argv.length && ENGINE_SUBCOMMANDS.includes(argv[0])) return { cli: { ...cli, commands: ["engine"], engineArgs: argv }, warnings };

  let pendingFormat = null;
  let pendingPath = null;
  let passFlagAt = -2; // index of the last pass-through flag that may take the next word as its value
  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i];
    if (arg === "--") {
      cli.files.push(...argv.slice(i + 1));
      break;
    }
    let inline = null;
    const eq = arg.startsWith("--") ? arg.indexOf("=") : -1;
    if (eq > 0) {
      inline = arg.slice(eq + 1);
      arg = arg.slice(0, eq);
    } else {
      [arg, inline] = splitShort(arg, [...SHORT_VALUE_FLAGS, ...RESERVED_SHORT]);
    }
    const next = () => {
      if (inline !== null) return inline;
      const v = argv[i + 1];
      if (v === undefined || (v.startsWith("-") && v !== "-")) throw new UserError(`${arg} requires a value.`);
      i++;
      return v;
    };
    // Flags without a value: "--warn-only=false" must not silently turn the option on.
    const bare = () => {
      if (inline !== null) throw new UserError(`${arg} does not take a value (got "${argv[i]}").`, `Pass ${arg} on its own, or leave it out.`);
    };
    const optional = () => {
      if (inline !== null) return inline;
      const v = argv[i + 1];
      if (v === undefined || v.startsWith("-")) return true;
      i++;
      return v;
    };

    if (COMMANDS[arg]) {
      bare();
      cli.commands.push(COMMANDS[arg]);
      continue;
    }
    switch (arg) {
      case "--diff-mode":
      case "--mode":
        cli.diffMode = next();
        break;
      case "--base":
        cli.base = next();
        break;
      case "--head":
        cli.head = next();
        break;
      case "--depth": {
        const n = Number(next());
        if (!Number.isInteger(n) || n < 1) throw new UserError("--depth requires a positive whole number.");
        cli.depth = n;
        break;
      }
      case "--gitleaks-version":
        cli.version = next();
        break;
      case "--use-system-binary":
        bare();
        cli.useSystemBinary = true;
        break;
      case "--report":
        cli.reports.push(parseReportSpec(next()));
        break;
      case "-f":
      case "--report-format":
        pendingFormat = next();
        break;
      case "-r":
      case "--report-path":
        pendingPath = next();
        break;
      case "--html-report": {
        const v = optional();
        cli.reports.push({ format: "html", path: v === true ? undefined : v });
        break;
      }
      case "--gitlab-report": {
        const v = optional();
        cli.reports.push({ format: "gitlab", path: v === true ? undefined : v });
        break;
      }
      case "--include-secrets":
        bare();
        cli.includeSecrets = true;
        break;
      case "--redact": {
        const pct = inline === null ? 100 : Number(inline);
        if (!(pct >= 0 && pct <= 100)) throw new UserError("--redact takes a percentage between 0 and 100, e.g. --redact=50.");
        cli.redactPercent = pct;
        break;
      }
      case "-c":
      case "--config":
        cli.configPath = next();
        break;
      case "-i":
      case "--gitleaks-ignore-path":
        cli.ignorePath = next();
        break;
      case "-b":
      case "--baseline-path":
        cli.baselinePath = next();
        break;
      case "--create-baseline": {
        const v = optional();
        cli.createBaseline = v === true ? DEFAULT_BASELINE_PATH : v;
        break;
      }
      case "--warn-only":
        bare();
        cli.warnOnly = true;
        break;
      case "--json":
        bare();
        cli.format = "json";
        break;
      case "--format": {
        const v = next().toLowerCase();
        if (!OUTPUT_FORMATS.includes(v)) throw new UserError(`Unknown --format "${v}".`, `Use one of: ${OUTPUT_FORMATS.join(", ")}.`);
        cli.format = v;
        break;
      }
      case "--file":
        cli.files.push(next());
        break;
      case "--agent-hook": {
        const v = next().toLowerCase();
        if (!AGENT_HOOKS.includes(v)) throw new UserError(`Unknown --agent-hook "${v}".`, `Supported: ${AGENT_HOOKS.join(", ")}.`);
        cli.commands.push("agent-hook");
        cli.agentHook = v;
        break;
      }
      case "--no-cache":
        bare();
        cli.cache = false;
        break;
      case "-q":
      case "--quiet":
        bare();
        cli.quiet = true;
        break;
      case "--no-annotations":
        bare();
        cli.annotations = false;
        break;
      case "-v":
      case "--verbose":
        bare();
        cli.verbose = true;
        break;
      case "--no-banner":
      case "--no-color":
        bare();
        break; // accepted for 2.x compatibility; the wrapper prints no banner
      case "--command":
        cli.command = next();
        break;
      case "--hook":
        cli.hook = next();
        break;
      case "--force":
        bare();
        cli.force = true;
        break;
      case "--yes":
      case "-y":
        bare();
        cli.yes = true;
        break;
      case "--keep": {
        const n = Number(next());
        if (!Number.isInteger(n) || n < 0) throw new UserError("--keep requires a whole number.");
        cli.keep = n;
        break;
      }
      default: {
        if (RESERVED_ENGINE_FLAGS.includes(arg)) throw reservedError(arg);
        const cluster = shortCluster(argv[i]);
        if (cluster && RESERVED_SHORT.includes(cluster.flag)) throw reservedError(cluster.flag);
        if (cluster && cluster.at > 0 && SHORT_VALUE_FLAGS.includes(cluster.flag)) {
          throw new UserError(`${argv[i]} hides the wrapper flag ${cluster.flag} in a cluster.`, `Pass ${cluster.flag} as a separate argument.`);
        }
        // A bare word is only an engine flag's value ("--log-level debug"); anything else is a usage error.
        if (!arg.startsWith("-") && passFlagAt !== i - 1) {
          const hint = argv[i - 1] === "--redact" ? `Use --redact=${arg} (the percentage must be attached with =).` : `To scan specific files use: --diff-mode files -- ${arg}`;
          throw new UserError(`Unexpected argument "${arg}".`, hint);
        }
        if (arg.startsWith("-") && inline === null && !argv[i].includes("=")) passFlagAt = i;
        cli.passThrough.push(argv[i]);
      }
    }
  }
  if (pendingFormat) {
    const spec = parseReportSpec(pendingFormat);
    cli.reports.push({ format: spec.format, path: pendingPath || spec.path });
  } else if (pendingPath) {
    warnings.push("--report-path was given without --report-format; ignoring it.");
  }
  return { cli, warnings };
};

const RESERVED_WITH_VALUE = ["--source", "-s", "--log-opts", "--report-template", "--exit-code"];

// 2.x configs often carry flags 3.0 manages itself; drop them with a warning so upgrades do not block commits.
const rcPassThrough = (args, warnings) => {
  const list = [].concat(args || []).map(String);
  const kept = [];
  for (let i = 0; i < list.length; i++) {
    const cluster = shortCluster(list[i]);
    const reservedShort = cluster && RESERVED_SHORT.includes(cluster.flag);
    const flag = reservedShort ? cluster.flag : list[i].split("=")[0];
    const inline = reservedShort ? cluster.value !== null : list[i].includes("=");
    if (!RESERVED_ENGINE_FLAGS.includes(flag)) {
      kept.push(list[i]);
      continue;
    }
    // A value-taking managed flag always owns the next element, even "--all" in "--log-opts --all".
    if (!inline && RESERVED_WITH_VALUE.includes(flag) && list[i + 1] !== undefined) i++;
    warnings.push(`Ignoring ${flag} in additionalArgs: gitleaks-secret-scanner manages it (use --diff-mode to choose what is scanned).`);
  }
  return kept;
};

const readJson = (file, warnings) => {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (err) {
    warnings.push(`Could not parse ${path.basename(file)} (${err.message}); ignoring it.`);
    return null;
  }
};

const LEGACY_TOML_VERSION = /^\s*version\s*=\s*["']([^"']+)["']/m;

// 2.x read a top-level `version = "x.y.z"` from .gitleaks.toml; keep honouring it.
const tomlVersion = (root) => {
  for (const name of [".gitleaks.toml", "gitleaks.toml", ".gitleaks/config.toml"]) {
    const p = path.join(root, name);
    if (!fs.existsSync(p)) continue;
    const head = fs.readFileSync(p, "utf8").split(/^\s*\[/m)[0];
    const m = LEGACY_TOML_VERSION.exec(head);
    return m ? m[1] : null;
  }
  return null;
};

const isStr = (v) => typeof v === "string" && v.trim() !== "";
const STRING = (v) => (isStr(v) ? null : "must be a non-empty string");
const BOOL = (v) => (typeof v === "boolean" ? null : "must be true or false (not a string)");
const oneOf = (list) => (v) => (typeof v === "string" && list.includes(v) ? null : `must be one of: ${list.join(", ")}`);
const reportItem = (r) => isStr(r) || (r && typeof r === "object" && isStr(r.format) && (r.path === undefined || isStr(r.path)));

// Fail closed: a mistyped value ("warnOnly": "false") must never silently weaken the scan.
const RC_CHECKS = {
  version: (v) => (typeof v === "string" && (v === "latest" || isValidVersion(v)) ? null : 'must be a version like "8.30.1" or "latest"'),
  diffMode: oneOf(DIFF_MODES),
  configPath: STRING,
  ignorePath: STRING,
  baselinePath: STRING,
  depth: (v) => (Number.isInteger(v) && v > 0 ? null : "must be a positive whole number"),
  reports: (v) => ([].concat(v).every(reportItem) ? null : 'must be a report spec ("sarif=out.sarif") or a list of them'),
  htmlReport: (v) => (typeof v === "boolean" || isStr(v) ? null : "must be true or a file path"),
  reportFormat: STRING,
  reportPath: STRING,
  includeSecrets: BOOL,
  redactPercent: (v) => (typeof v === "number" && v >= 0 && v <= 100 ? null : "must be a number between 0 and 100"),
  warnOnly: BOOL,
  useSystemBinary: BOOL,
  additionalArgs: (v) => ([].concat(v).every((a) => typeof a === "string") ? null : "must be a string or a list of strings"),
  annotations: BOOL,
  base: STRING,
  head: STRING,
  format: oneOf(OUTPUT_FORMATS),
  cache: BOOL,
};

// Validates one config source in place; repo files may not pick the executable.
const checkRc = (obj, source, warnings, lenient) => {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    warnings.push(`Ignoring ${source}: expected a JSON object.`);
    return {};
  }
  const out = { ...obj };
  // null means unset (2.x wrote null defaults).
  for (const key of Object.keys(out)) if (out[key] === null) delete out[key];
  if (out.binaryPath !== undefined) {
    warnings.push(`Ignoring "binaryPath" in ${source}: repository files cannot choose the executable. Set GITLEAKS_BINARY=/path/to/gitleaks instead.`);
    delete out.binaryPath;
  }
  for (const [key, check] of Object.entries(RC_CHECKS)) {
    if (out[key] === undefined) continue;
    const problem = check(out[key]);
    if (!problem) continue;
    const msg = `Invalid "${key}" in ${source}: ${problem} (got ${JSON.stringify(out[key])}).`;
    if (!lenient) throw new UserError(msg, `Fix or remove "${key}" in ${source} (see README "Configuration").`);
    warnings.push(msg);
    delete out[key];
  }
  return out;
};

const rcFrom = (root, warnings, lenient = false) => {
  const rcPath = path.join(root, ".gitleaksrc");
  const pkgPath = path.join(root, "package.json");
  const rc = fs.existsSync(rcPath) ? readJson(rcPath, warnings) || {} : {};
  const pkgJson = fs.existsSync(pkgPath) ? readJson(pkgPath, warnings) || {} : {};
  const fromPkg = (pkgJson && pkgJson["gitleaks-secret-scanner"]) || {};
  const merged = { ...checkRc(fromPkg, 'package.json "gitleaks-secret-scanner"', warnings, lenient), ...checkRc(rc, ".gitleaksrc", warnings, lenient) };
  const unknown = Object.keys(merged).filter((k) => !RC_KEYS.includes(k));
  if (unknown.length) warnings.push(`Ignoring unknown config key(s): ${unknown.join(", ")} (see README "Configuration").`);
  return merged;
};

// Versions become cache paths: only x.y.z (optionally v-prefixed) or "latest" from any source.
const checkVersion = (v, source) => {
  if (v === null || v === undefined || v === "latest" || isValidVersion(v)) return v;
  throw new UserError(`Invalid gitleaks version "${v}" from ${source}.`, 'Use a version like 8.30.1, or "latest".');
};

const rcReports = (rc, abs = (p) => p) => {
  const out = [];
  for (const r of [].concat(rc.reports || [])) out.push(typeof r === "string" ? parseReportSpec(r) : parseReportSpec(`${r.format}${r.path ? `=${r.path}` : ""}`));
  if (rc.htmlReport) out.push({ format: "html", path: rc.htmlReport === true ? undefined : rc.htmlReport });
  if (rc.reportFormat) out.push({ ...parseReportSpec(rc.reportFormat), path: rc.reportPath || undefined });
  return out.map((r) => (r.path ? { ...r, path: abs(r.path) } : r));
};

/**
 * Merges CLI > environment > .gitleaksrc > package.json > legacy .gitleaks.toml.
 * @param {string[]} argv
 * @param {string} root directory holding the config files (repo root or cwd)
 */
const loadConfig = (argv, root = process.cwd(), env = process.env) => {
  const { cli, warnings } = parseArgs(argv);
  // help and the diagnostic commands must work even with a broken config (bad keys become warnings).
  const lenient = ["help", "about", "doctor", "version", "engine-version"].includes(cli.commands[0]);
  const rc = rcFrom(root, warnings, lenient);
  const pick = (k) => (cli[k] !== undefined ? cli[k] : rc[k]);
  // CLI paths are relative to cwd; config-file paths are relative to the folder holding the config.
  const abs = (p) => (typeof p === "string" && p && !path.isAbsolute(p) ? path.resolve(root, p) : p);
  const pickPath = (k) => (cli[k] !== undefined ? cli[k] : abs(rc[k]));
  // Environment beats .gitleaksrc: gitleaks' GITLEAKS_CONFIG(_TOML) wins over a repo's configPath.
  const envConfig = env.GITLEAKS_CONFIG || env.GITLEAKS_CONFIG_TOML;
  if (envConfig && cli.configPath === undefined && rc.configPath !== undefined) {
    warnings.push(`Ignoring "configPath" from .gitleaksrc/package.json: ${env.GITLEAKS_CONFIG ? "GITLEAKS_CONFIG" : "GITLEAKS_CONFIG_TOML"} is set.`);
  }
  const config = {
    commands: cli.commands,
    engineArgs: cli.engineArgs,
    diffMode: cli.diffMode || (cli.files.length ? "files" : null) || env.GITLEAKS_DIFF_MODE || rc.diffMode || "staged",
    files: cli.files,
    agentHook: cli.agentHook,
    format: pick("format") || "pretty",
    cache: pick("cache") !== false && env.GITLEAKS_NO_CACHE !== "1",
    version:
      checkVersion(cli.version, "--gitleaks-version") ||
      checkVersion(env.GITLEAKS_VERSION, "GITLEAKS_VERSION") ||
      checkVersion(rc.version, ".gitleaksrc/package.json") ||
      checkVersion(tomlVersion(root), "the legacy version in .gitleaks.toml") ||
      null,
    base: pick("base"),
    head: pick("head"),
    depth: pick("depth"),
    configPath: envConfig && cli.configPath === undefined ? undefined : pickPath("configPath"),
    ignorePath: pickPath("ignorePath"),
    baselinePath: pickPath("baselinePath"),
    createBaseline: cli.createBaseline,
    reports: cli.reports.length ? cli.reports : rcReports(rc, abs),
    includeSecrets: Boolean(pick("includeSecrets")),
    redactPercent: pick("redactPercent") === undefined ? 100 : pick("redactPercent"),
    warnOnly: Boolean(pick("warnOnly")),
    useSystemBinary: Boolean(pick("useSystemBinary")),
    annotations: pick("annotations") !== false,
    passThrough: [...rcPassThrough(rc.additionalArgs, warnings), ...cli.passThrough],
    quiet: Boolean(cli.quiet),
    verbose: Boolean(cli.verbose),
    command: cli.command,
    hook: cli.hook || "pre-commit",
    force: Boolean(cli.force),
    yes: Boolean(cli.yes),
    keep: cli.keep,
    warnings,
  };
  if (lenient) return config;
  if (!DIFF_MODES.includes(config.diffMode)) {
    throw new UserError(`Invalid --diff-mode "${config.diffMode}".`, `Use one of: ${DIFF_MODES.join(", ")}.`);
  }
  if (config.diffMode === "files" && config.files.length === 0 && !config.commands.length) {
    throw new UserError("--diff-mode files needs paths.", "Pass them after --, e.g. gitleaks-secret-scanner --diff-mode files -- src/a.js src/b.js");
  }
  if (!OUTPUT_FORMATS.includes(config.format)) throw new UserError(`Unknown format "${config.format}" in config.`, `Use one of: ${OUTPUT_FORMATS.join(", ")}.`);
  if (!["pre-commit", "pre-push"].includes(config.hook)) throw new UserError(`Unsupported --hook "${config.hook}".`, "Use pre-commit or pre-push.");
  return config;
};

module.exports = { parseArgs, loadConfig, parseReportSpec, tomlVersion, RC_KEYS, ENGINE_SUBCOMMANDS, RESERVED_ENGINE_FLAGS };
