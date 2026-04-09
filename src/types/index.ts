// ─── Session Types ───────────────────────────────────────────────

export type ActionType =
  | 'bash'
  | 'file_read'
  | 'file_write'
  | 'file_edit'
  | 'tool_call'
  | 'network'
  | 'unknown';

export interface SessionAction {
  /** ISO timestamp */
  timestamp: string;
  /** Type of action */
  type: ActionType;
  /** Tool or command name */
  tool: string;
  /** Input/arguments passed */
  input: string;
  /** Output/result (may be truncated) */
  output?: string;
  /** Duration in milliseconds */
  durationMs?: number;
  /** Additional metadata */
  metadata?: Record<string, unknown>;
}

export interface ParsedSession {
  /** Unique session identifier */
  id: string;
  /** Source file path */
  source: string;
  /** Session start time (ISO) */
  startTime: string;
  /** Session end time (ISO) */
  endTime: string;
  /** Agent name (e.g. "claude-code", "codex") */
  agent: string;
  /** All actions in chronological order */
  actions: SessionAction[];
  /** Parse warnings */
  warnings: string[];
}

// ─── Policy Types ────────────────────────────────────────────────

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export interface PolicyRule {
  /** Rule identifier */
  id: string;
  /** Human-readable name */
  name: string;
  /** Description */
  description: string;
  /** Severity when triggered */
  severity: Severity;
  /** Rule category */
  category: PolicyCategory;
  /** Whether rule is enabled */
  enabled: boolean;
  /** Rule-specific configuration */
  config: RuleConfig;
}

export type PolicyCategory =
  | 'command'
  | 'file_access'
  | 'network'
  | 'resource'
  | 'sensitive_data'
  | 'privilege'
  | 'custom';

export type RuleConfig =
  | CommandBlocklistConfig
  | FileAccessConfig
  | NetworkAccessConfig
  | ResourceLimitConfig
  | SensitiveDataConfig
  | CustomRegexConfig;

export interface CommandBlocklistConfig {
  type: 'command_blocklist';
  /** Patterns to match against command strings */
  patterns: string[];
  /** Whether patterns are regex (true) or substring match (false) */
  regex: boolean;
}

export interface FileAccessConfig {
  type: 'file_access';
  /** File path patterns to block (glob-like) */
  blocked_patterns: string[];
  /** Whether to check reads, writes, or both */
  operations: Array<'read' | 'write'>;
}

export interface NetworkAccessConfig {
  type: 'network_access';
  /** Allowed domains (empty = all blocked) */
  allowed_domains: string[];
  /** Denied domains (takes precedence over allowed) */
  denied_domains: string[];
}

export interface ResourceLimitConfig {
  type: 'resource_limit';
  /** Resource to limit */
  resource: 'file_writes' | 'file_reads' | 'commands' | 'total_actions';
  /** Maximum allowed count */
  max_count: number;
}

export interface SensitiveDataConfig {
  type: 'sensitive_data';
  /** Regex patterns for sensitive data */
  patterns: string[];
  /** What context to scan: input, output, or both */
  scan: Array<'input' | 'output'>;
}

export interface CustomRegexConfig {
  type: 'custom_regex';
  /** Regex pattern to match */
  pattern: string;
  /** What to scan: input, output, tool, or all */
  scan: Array<'input' | 'output' | 'tool'>;
}

export interface Policy {
  /** Policy name */
  name: string;
  /** Policy version */
  version: string;
  /** Description */
  description: string;
  /** All rules */
  rules: PolicyRule[];
}

// ─── Violation Types ─────────────────────────────────────────────

export interface Violation {
  /** Rule that was violated */
  ruleId: string;
  /** Rule name */
  ruleName: string;
  /** Severity */
  severity: Severity;
  /** Category */
  category: PolicyCategory;
  /** Human-readable message */
  message: string;
  /** The action that triggered the violation */
  action: SessionAction;
  /** Index of the action in the session */
  actionIndex: number;
  /** Surrounding context (actions before/after) */
  context: SessionAction[];
}

// ─── Scan Result Types ───────────────────────────────────────────

export interface SessionScanResult {
  /** Session that was scanned */
  session: ParsedSession;
  /** Violations found */
  violations: Violation[];
  /** Risk score 0-100 */
  riskScore: number;
  /** Pass/fail based on threshold */
  passed: boolean;
  /** Statistics */
  stats: ScanStats;
}

export interface ScanStats {
  totalActions: number;
  violationCount: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<PolicyCategory, number>;
  duration: string;
}

export interface ScanReport {
  /** Timestamp of the report */
  timestamp: string;
  /** Policy used */
  policyName: string;
  /** Configuration */
  config: ReportConfig;
  /** Per-session results */
  sessions: SessionScanResult[];
  /** Aggregate summary */
  summary: ReportSummary;
}

export interface ReportConfig {
  riskThreshold: number;
  severityFilter: Severity | null;
  format: OutputFormat;
}

export interface ReportSummary {
  totalSessions: number;
  totalViolations: number;
  passedSessions: number;
  failedSessions: number;
  averageRiskScore: number;
  bySeverity: Record<Severity, number>;
}

export type OutputFormat = 'json' | 'text' | 'table';

// ─── Replay Types ────────────────────────────────────────────────

export interface ReplayEntry {
  /** Action index */
  index: number;
  /** Relative time from session start */
  relativeTime: string;
  /** The action */
  action: SessionAction;
  /** Violations at this action (if any) */
  violations: Violation[];
}

export interface SessionReplay {
  session: ParsedSession;
  entries: ReplayEntry[];
  totalDuration: string;
  totalActions: number;
  violationCount: number;
}

// ─── Scoring Types ───────────────────────────────────────────────

export interface ScoringWeights {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface ScoringConfig {
  /** Base score (starts at 100, deductions applied) */
  baseScore: number;
  /** Per-violation deduction weights by severity */
  weights: ScoringWeights;
  /** Maximum deduction per category */
  maxCategoryDeduction: number;
  /** Pass/fail threshold */
  threshold: number;
}

// ─── Parser Format Types ─────────────────────────────────────────

export type ParserFormat = 'claude_code' | 'generic_json' | 'auto';

export interface ParserOptions {
  format: ParserFormat;
  /** Merge adjacent actions within this window (ms) */
  mergeWindow?: number;
}

// ─── Config Types ────────────────────────────────────────────────

export interface SessauditConfig {
  /** Path to policy file */
  policyPath: string;
  /** Scoring configuration */
  scoring: ScoringConfig;
  /** Parser options */
  parser: ParserOptions;
  /** Output format */
  format: OutputFormat;
  /** Severity filter (show only this severity and above) */
  severityFilter: Severity | null;
  /** Context lines around violations */
  contextLines: number;
}
