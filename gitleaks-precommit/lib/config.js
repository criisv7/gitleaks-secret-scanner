"use strict";

const fs = require("fs");
const path = require("path");

const { DIFF_MODES, OUTPUT_FORMATS, REPORT_FORMATS, DEFAULT_BASELINE_PATH } = require("./constants");
const { UserError } = require("./util");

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
    }
    const next = () => {
      if (inline !== null) return inline;
      const v = argv[i + 1];
      if (v === undefined || (v.startsWith("-") && v !== "-")) throw new UserError(`${arg} requires a value.`);
      i++;
      return v;
    };
    const optional = () => {
      if (inline !== null) return inline;
      const v = argv[i + 1];
      if (v === undefined || v.startsWith("-")) return true;
      i++;
      return v;
    };

    if (COMMANDS[arg]) {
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
        cli.warnOnly = true;
        break;
      case "--json":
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
        cli.cache = false;
        break;
      case "-q":
      case "--quiet":
        cli.quiet = true;
        break;
      case "--no-annotations":
        cli.annotations = false;
        break;
      case "-v":
      case "--verbose":
        cli.verbose = true;
        break;
      case "--no-banner":
      case "--no-color":
        break; // accepted for 2.x compatibility; the wrapper prints no banner
      case "--command":
        cli.command = next();
        break;
      case "--hook":
        cli.hook = next();
        break;
      case "--force":
        cli.force = true;
        break;
      case "--yes":
      case "-y":
        cli.yes = true;
        break;
      case "--keep": {
        const n = Number(next());
        if (!Number.isInteger(n) || n < 0) throw new UserError("--keep requires a whole number.");
        cli.keep = n;
        break;
      }
      default:
        if (RESERVED_ENGINE_FLAGS.includes(arg)) {
          throw new UserError(`${arg} is managed by gitleaks-secret-scanner and cannot be passed through.`, "Use --diff-mode to choose what is scanned.");
        }
        cli.passThrough.push(argv[i]);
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
    const [flag, inline] = [list[i].split("=")[0], list[i].includes("=")];
    if (!RESERVED_ENGINE_FLAGS.includes(flag)) {
      kept.push(list[i]);
      continue;
    }
    if (!inline && RESERVED_WITH_VALUE.includes(flag) && list[i + 1] !== undefined && !list[i + 1].startsWith("--")) i++;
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

const rcFrom = (root, warnings) => {
  const rcPath = path.join(root, ".gitleaksrc");
  const pkgPath = path.join(root, "package.json");
  const rc = fs.existsSync(rcPath) ? readJson(rcPath, warnings) || {} : {};
  const pkgJson = fs.existsSync(pkgPath) ? readJson(pkgPath, warnings) || {} : {};
  const fromPkg = pkgJson["gitleaks-secret-scanner"] || {};
  const merged = { ...fromPkg, ...rc };
  const unknown = Object.keys(merged).filter((k) => !RC_KEYS.includes(k));
  if (unknown.length) warnings.push(`Ignoring unknown config key(s): ${unknown.join(", ")} (see README "Configuration").`);
  return merged;
};

const rcReports = (rc) => {
  const out = [];
  for (const r of [].concat(rc.reports || [])) out.push(typeof r === "string" ? parseReportSpec(r) : parseReportSpec(`${r.format}${r.path ? `=${r.path}` : ""}`));
  if (rc.htmlReport) out.push({ format: "html", path: rc.htmlReport === true ? undefined : rc.htmlReport });
  if (rc.reportFormat) out.push({ ...parseReportSpec(rc.reportFormat), path: rc.reportPath || undefined });
  return out;
};

/**
 * Merges CLI > environment > .gitleaksrc > package.json > legacy .gitleaks.toml.
 * @param {string[]} argv
 * @param {string} root directory holding the config files (repo root or cwd)
 */
const loadConfig = (argv, root = process.cwd(), env = process.env) => {
  const { cli, warnings } = parseArgs(argv);
  const rc = rcFrom(root, warnings);
  const pick = (k) => (cli[k] !== undefined ? cli[k] : rc[k]);
  const config = {
    commands: cli.commands,
    engineArgs: cli.engineArgs,
    diffMode: cli.diffMode || (cli.files.length ? "files" : null) || env.GITLEAKS_DIFF_MODE || rc.diffMode || "staged",
    files: cli.files,
    agentHook: cli.agentHook,
    format: pick("format") || "pretty",
    cache: pick("cache") !== false && env.GITLEAKS_NO_CACHE !== "1",
    version: cli.version || env.GITLEAKS_VERSION || rc.version || tomlVersion(root) || null,
    base: pick("base"),
    head: pick("head"),
    depth: pick("depth"),
    configPath: pick("configPath"),
    ignorePath: pick("ignorePath"),
    baselinePath: pick("baselinePath"),
    createBaseline: cli.createBaseline,
    reports: cli.reports.length ? cli.reports : rcReports(rc),
    includeSecrets: Boolean(pick("includeSecrets")),
    redactPercent: pick("redactPercent") === undefined ? 100 : pick("redactPercent"),
    warnOnly: Boolean(pick("warnOnly")),
    useSystemBinary: Boolean(pick("useSystemBinary")),
    binaryPath: rc.binaryPath,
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
