export type DiffMode = "staged" | "all" | "ci" | "history" | "push" | "files";
export type ReportFormat = "json" | "csv" | "junit" | "sarif" | "html" | "gitlab";

/** A gitleaks finding (gitleaks JSON report schema, paths repo-relative). */
export interface Finding {
  RuleID: string;
  Description: string;
  File: string;
  StartLine: number;
  EndLine: number;
  StartColumn: number;
  EndColumn: number;
  Secret: string;
  Match: string;
  Fingerprint: string;
  Entropy?: number;
  Tags?: string[];
  Commit?: string;
  Author?: string;
  Email?: string;
  Date?: string;
  Message?: string;
  [key: string]: unknown;
}

export interface ReportSpec {
  format: ReportFormat;
  /** Defaults to gitleaks-report.<ext> (gl-secret-detection-report.json for gitlab). scan() resolves a relative path against `cwd`; a symlink at the path is replaced, not followed. */
  path?: string;
}

export interface ScanOptions {
  /** Default "staged". */
  mode?: DiffMode;
  /** Any directory inside the repository. Default process.cwd(). */
  cwd?: string;
  /** Engine version, or "latest". Default: the pinned version of this release. */
  version?: string;
  /** Path to a gitleaks binary to use instead of downloading one (overrides GITLEAKS_BINARY). Never read from .gitleaksrc/package.json. */
  binaryPath?: string;
  /** Use gitleaks from PATH. */
  useSystemBinary?: boolean;
  /** gitleaks config file. Default: .gitleaks.toml / gitleaks.toml / .gitleaks/config.toml in the repo root. */
  configPath?: string;
  /** .gitleaksignore file (or folder containing one). Default: repo root. */
  ignorePath?: string;
  /** Baseline written by --create-baseline (or a gitleaks JSON report). */
  baselinePath?: string;
  /** history mode: only the last N commits. */
  depth?: number;
  /** ci mode: base/head commits. Auto-detected from CI variables when omitted. */
  base?: string;
  head?: string;
  /** files mode: paths to scan (relative to cwd). Works outside git repositories. */
  files?: string[];
  /** files mode: in-memory contents to scan (e.g. unsaved editor buffers); paths are relative to cwd. */
  contents?: Array<{ path: string; content: string }>;
  /** staged/all modes: skip files already scanned clean with the same config (default true). */
  cache?: boolean;
  /** push mode: git pre-push stdin text ("<local ref> <local sha> <remote ref> <remote sha>" lines). */
  pushRefs?: string;
  /** Extra flags passed to the gitleaks engine. */
  passThrough?: string[];
  /** Stream engine logs to stderr. */
  verbose?: boolean;
  /** Progress messages. */
  log?: (message: string) => void;
  /** Reports to write after the scan. */
  reports?: ReportSpec[];
  /** Keep raw secrets in reports (default false: redacted). */
  includeSecrets?: boolean;
  /** Percentage of each secret to redact in reports (default 100). */
  redactPercent?: number;
}

export interface ScanResult {
  mode: DiffMode;
  root: string;
  /** Findings after .gitleaksignore and baseline filtering. Secrets are NOT redacted here. */
  findings: Finding[];
  suppressed: { ignoreFile: number; baseline: number };
  range: { provider: string; kind?: string; base: string; head: string; files?: number } | null;
  /** True when every change was already scanned clean with the same config, so the engine did not run. */
  cached: boolean;
  configPath: string | null;
  /** source: "platform package" | "cache" | "cache (unverified)" (GITLEAKS_SKIP_CHECKSUM=1 install) | "download" | "custom binary" | "system PATH". */
  engine: { version: string | null; binaryPath: string; source: string };
  durationMs: number;
  /** Absolute paths of the reports scan() wrote. */
  reportPaths?: string[];
}

export interface CiRange {
  provider: string;
  kind: string;
  base: string | null;
  baseRef: string | null;
  head: string | null;
}

export function scan(options?: ScanOptions): Promise<ScanResult>;
export function writeReports(
  reports: ReportSpec[],
  findings: Finding[],
  meta: { root?: string; mode?: string; engineVersion?: string | null; durationMs?: number; range?: ScanResult["range"]; head?: string; startedAt: Date; finishedAt: Date },
  secretOptions?: { includeSecrets?: boolean; redactPercent?: number },
): string[];
export function writeBaseline(findings: Finding[], baselinePath: string, meta?: Record<string, unknown>): void;
export function redactFindings(findings: Finding[], options?: { includeSecrets?: boolean; redactPercent?: number }): Finding[];
export function resolveEngine(options?: { version?: string; binaryPath?: string; useSystemBinary?: boolean; log?: (m: string) => void }): Promise<{ binaryPath: string; version: string | null; source: string }>;
export function detectCi(options?: { base?: string; head?: string }, env?: Record<string, string | undefined>): CiRange;
export const DEFAULT_GITLEAKS_VERSION: string;
export const version: string;
