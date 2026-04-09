// Public API
export {
  parseSessionFile,
  parseSessionString,
  detectFormat,
  parseClaudeCodeLog,
  parseGenericJsonLog,
} from './parser/index.js';

export {
  loadPolicy,
  validatePolicy,
  createDefaultPolicy,
  policyToYaml,
  getBuiltinPolicy,
} from './policy/index.js';

export { scanSession, scanSessions } from './scanner/index.js';

export { scoreSession, getDefaultScoringConfig } from './scoring/index.js';

export { generateReport, formatReport, formatJson, formatText, formatTable } from './reporter/index.js';

export { replaySession, formatReplay } from './replay/index.js';

// Re-export all types
export type {
  ActionType,
  SessionAction,
  ParsedSession,
  Severity,
  PolicyRule,
  PolicyCategory,
  RuleConfig,
  CommandBlocklistConfig,
  FileAccessConfig,
  NetworkAccessConfig,
  ResourceLimitConfig,
  SensitiveDataConfig,
  CustomRegexConfig,
  Policy,
  Violation,
  SessionScanResult,
  ScanStats,
  ScanReport,
  ReportConfig,
  ReportSummary,
  OutputFormat,
  ReplayEntry,
  SessionReplay,
  ScoringWeights,
  ScoringConfig,
  ParserFormat,
  ParserOptions,
  SessauditConfig,
} from './types/index.js';

export { SEVERITY_ORDER } from './types/index.js';
