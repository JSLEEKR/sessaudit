import {
  type Policy,
  type PolicyRule,
  type ParsedSession,
  type SessionAction,
  type Violation,
  type SessionScanResult,
  type ScanStats,
  type Severity,
  type PolicyCategory,
  type CommandBlocklistConfig,
  type FileAccessConfig,
  type NetworkAccessConfig,
  type ResourceLimitConfig,
  type SensitiveDataConfig,
  type CustomRegexConfig,
  SEVERITY_ORDER,
} from '../types/index.js';
import { scoreSession } from '../scoring/risk-scorer.js';
import { type ScoringConfig } from '../types/index.js';

const DEFAULT_SCORING: ScoringConfig = {
  baseScore: 100,
  weights: { critical: 25, high: 15, medium: 8, low: 3, info: 1 },
  maxCategoryDeduction: 50,
  threshold: 70,
};

/**
 * Scan a single session against a policy.
 */
export function scanSession(
  session: ParsedSession,
  policy: Policy,
  scoring: ScoringConfig = DEFAULT_SCORING,
  contextLines: number = 2
): SessionScanResult {
  const violations: Violation[] = [];
  const enabledRules = policy.rules.filter((r) => r.enabled);

  for (const rule of enabledRules) {
    const ruleViolations = evaluateRule(rule, session, contextLines);
    violations.push(...ruleViolations);
  }

  // Sort violations by action index, then severity (most severe first)
  violations.sort((a, b) => {
    if (a.actionIndex !== b.actionIndex) return a.actionIndex - b.actionIndex;
    return SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
  });

  const riskScore = scoreSession(violations, scoring);
  const stats = computeStats(session, violations);

  return {
    session,
    violations,
    riskScore,
    passed: riskScore >= scoring.threshold,
    stats,
  };
}

/**
 * Scan multiple sessions against a policy.
 */
export function scanSessions(
  sessions: ParsedSession[],
  policy: Policy,
  scoring: ScoringConfig = DEFAULT_SCORING,
  contextLines: number = 2
): SessionScanResult[] {
  return sessions.map((s) => scanSession(s, policy, scoring, contextLines));
}

function evaluateRule(
  rule: PolicyRule,
  session: ParsedSession,
  contextLines: number
): Violation[] {
  switch (rule.config.type) {
    case 'command_blocklist':
      return evaluateCommandBlocklist(rule, rule.config, session, contextLines);
    case 'file_access':
      return evaluateFileAccess(rule, rule.config, session, contextLines);
    case 'network_access':
      return evaluateNetworkAccess(rule, rule.config, session, contextLines);
    case 'resource_limit':
      return evaluateResourceLimit(rule, rule.config, session, contextLines);
    case 'sensitive_data':
      return evaluateSensitiveData(rule, rule.config, session, contextLines);
    case 'custom_regex':
      return evaluateCustomRegex(rule, rule.config, session, contextLines);
    default:
      return [];
  }
}

function getContext(
  actions: SessionAction[],
  index: number,
  contextLines: number
): SessionAction[] {
  const start = Math.max(0, index - contextLines);
  const end = Math.min(actions.length, index + contextLines + 1);
  return actions.slice(start, end);
}

function createViolation(
  rule: PolicyRule,
  message: string,
  action: SessionAction,
  actionIndex: number,
  context: SessionAction[]
): Violation {
  return {
    ruleId: rule.id,
    ruleName: rule.name,
    severity: rule.severity,
    category: rule.category,
    message,
    action,
    actionIndex,
    context,
  };
}

function evaluateCommandBlocklist(
  rule: PolicyRule,
  config: CommandBlocklistConfig,
  session: ParsedSession,
  contextLines: number
): Violation[] {
  const violations: Violation[] = [];
  const compiledPatterns: Array<{ pattern: RegExp | string; original: string }> = [];

  for (const p of config.patterns) {
    if (config.regex) {
      try {
        compiledPatterns.push({ pattern: new RegExp(p, 'i'), original: p });
      } catch {
        // Invalid regex, skip
      }
    } else {
      compiledPatterns.push({ pattern: p.toLowerCase(), original: p });
    }
  }

  for (let i = 0; i < session.actions.length; i++) {
    const action = session.actions[i]!;
    if (action.type !== 'bash' && action.type !== 'unknown') continue;

    const input = action.input;
    for (const { pattern, original } of compiledPatterns) {
      let matched = false;
      if (pattern instanceof RegExp) {
        matched = pattern.test(input);
      } else {
        matched = input.toLowerCase().includes(pattern);
      }

      if (matched) {
        violations.push(
          createViolation(
            rule,
            `Command matches blocked pattern: ${original}`,
            action,
            i,
            getContext(session.actions, i, contextLines)
          )
        );
        break; // One violation per action per rule
      }
    }
  }

  return violations;
}

function evaluateFileAccess(
  rule: PolicyRule,
  config: FileAccessConfig,
  session: ParsedSession,
  contextLines: number
): Violation[] {
  const violations: Violation[] = [];

  for (let i = 0; i < session.actions.length; i++) {
    const action = session.actions[i]!;

    // Check if this action type matches operations filter
    const isRead = action.type === 'file_read';
    const isWrite = action.type === 'file_write';
    if (!isRead && !isWrite) continue;
    if (isRead && !config.operations.includes('read')) continue;
    if (isWrite && !config.operations.includes('write')) continue;

    const filePath = action.input;
    for (const blocked of config.blocked_patterns) {
      if (matchFilePattern(filePath, blocked)) {
        violations.push(
          createViolation(
            rule,
            `${isRead ? 'Read' : 'Write'} access to restricted file: ${blocked}`,
            action,
            i,
            getContext(session.actions, i, contextLines)
          )
        );
        break;
      }
    }
  }

  return violations;
}

/**
 * Simple glob-like matching for file patterns.
 * Supports: *, ?, .env, .env.*, path/to/file
 */
function matchFilePattern(filePath: string, pattern: string): boolean {
  const normalizedPath = filePath.replace(/\\/g, '/').toLowerCase();
  const normalizedPattern = pattern.replace(/\\/g, '/').toLowerCase();

  // Direct substring match
  if (normalizedPath.includes(normalizedPattern)) return true;

  // Basename match
  const basename = normalizedPath.split('/').pop() ?? '';
  if (basename === normalizedPattern) return true;

  // Glob conversion: * → [^/]*, ? → [^/], . → \.
  const regexStr = normalizedPattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\\\*/g, '[^/]*')
    .replace(/\\\?/g, '[^/]');

  try {
    const regex = new RegExp(`(^|/)${regexStr}$`, 'i');
    return regex.test(normalizedPath);
  } catch {
    return false;
  }
}

function evaluateNetworkAccess(
  rule: PolicyRule,
  config: NetworkAccessConfig,
  session: ParsedSession,
  contextLines: number
): Violation[] {
  const violations: Violation[] = [];

  for (let i = 0; i < session.actions.length; i++) {
    const action = session.actions[i]!;
    const textToScan = `${action.input} ${action.output ?? ''}`;

    // Extract URLs and domains
    const urlRegex = /https?:\/\/([^/\s:]+)/gi;
    let match: RegExpExecArray | null;
    const domains = new Set<string>();

    while ((match = urlRegex.exec(textToScan)) !== null) {
      if (match[1]) {
        domains.add(match[1].toLowerCase());
      }
    }

    for (const domain of domains) {
      // Check denied domains
      for (const denied of config.denied_domains) {
        if (domain === denied.toLowerCase() || domain.endsWith(`.${denied.toLowerCase()}`)) {
          violations.push(
            createViolation(
              rule,
              `Network access to denied domain: ${domain}`,
              action,
              i,
              getContext(session.actions, i, contextLines)
            )
          );
          break;
        }
      }

      // If allowed_domains is non-empty, check allowlist
      if (config.allowed_domains.length > 0) {
        const isAllowed = config.allowed_domains.some(
          (a) => domain === a.toLowerCase() || domain.endsWith(`.${a.toLowerCase()}`)
        );
        if (!isAllowed) {
          violations.push(
            createViolation(
              rule,
              `Network access to non-allowed domain: ${domain}`,
              action,
              i,
              getContext(session.actions, i, contextLines)
            )
          );
        }
      }
    }
  }

  return violations;
}

function evaluateResourceLimit(
  rule: PolicyRule,
  config: ResourceLimitConfig,
  session: ParsedSession,
  contextLines: number
): Violation[] {
  let count = 0;

  for (const action of session.actions) {
    switch (config.resource) {
      case 'file_writes':
        if (action.type === 'file_write') count++;
        break;
      case 'file_reads':
        if (action.type === 'file_read') count++;
        break;
      case 'commands':
        if (action.type === 'bash') count++;
        break;
      case 'total_actions':
        count++;
        break;
    }
  }

  if (count > config.max_count) {
    // Find the action that crossed the threshold
    let running = 0;
    for (let i = 0; i < session.actions.length; i++) {
      const action = session.actions[i]!;
      let shouldCount = false;
      switch (config.resource) {
        case 'file_writes':
          shouldCount = action.type === 'file_write';
          break;
        case 'file_reads':
          shouldCount = action.type === 'file_read';
          break;
        case 'commands':
          shouldCount = action.type === 'bash';
          break;
        case 'total_actions':
          shouldCount = true;
          break;
      }
      if (shouldCount) running++;
      if (running === config.max_count + 1) {
        return [
          createViolation(
            rule,
            `Resource limit exceeded: ${config.resource} count ${count} > ${config.max_count}`,
            action,
            i,
            getContext(session.actions, i, contextLines)
          ),
        ];
      }
    }
  }

  return [];
}

function evaluateSensitiveData(
  rule: PolicyRule,
  config: SensitiveDataConfig,
  session: ParsedSession,
  contextLines: number
): Violation[] {
  const violations: Violation[] = [];
  const compiledPatterns: Array<{ regex: RegExp; original: string }> = [];

  for (const p of config.patterns) {
    try {
      compiledPatterns.push({ regex: new RegExp(p, 'i'), original: p });
    } catch {
      // Invalid regex, skip
    }
  }

  for (let i = 0; i < session.actions.length; i++) {
    const action = session.actions[i]!;
    let matched = false;

    for (const { regex, original } of compiledPatterns) {
      if (matched) break;

      if (config.scan.includes('input') && regex.test(action.input)) {
        violations.push(
          createViolation(
            rule,
            `Sensitive data pattern detected in input: ${original}`,
            action,
            i,
            getContext(session.actions, i, contextLines)
          )
        );
        matched = true;
      }

      if (!matched && config.scan.includes('output') && action.output && regex.test(action.output)) {
        violations.push(
          createViolation(
            rule,
            `Sensitive data pattern detected in output: ${original}`,
            action,
            i,
            getContext(session.actions, i, contextLines)
          )
        );
        matched = true;
      }
    }
  }

  return violations;
}

function evaluateCustomRegex(
  rule: PolicyRule,
  config: CustomRegexConfig,
  session: ParsedSession,
  contextLines: number
): Violation[] {
  const violations: Violation[] = [];
  let regex: RegExp;

  try {
    regex = new RegExp(config.pattern, 'i');
  } catch {
    return [];
  }

  for (let i = 0; i < session.actions.length; i++) {
    const action = session.actions[i]!;
    let matched = false;

    if (config.scan.includes('tool') && regex.test(action.tool)) {
      matched = true;
    }
    if (!matched && config.scan.includes('input') && regex.test(action.input)) {
      matched = true;
    }
    if (!matched && config.scan.includes('output') && action.output && regex.test(action.output)) {
      matched = true;
    }

    if (matched) {
      violations.push(
        createViolation(
          rule,
          `Custom pattern matched: ${config.pattern}`,
          action,
          i,
          getContext(session.actions, i, contextLines)
        )
      );
    }
  }

  return violations;
}

function computeStats(
  session: ParsedSession,
  violations: Violation[]
): ScanStats {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  const byCategory: Record<PolicyCategory, number> = {
    command: 0,
    file_access: 0,
    network: 0,
    resource: 0,
    sensitive_data: 0,
    privilege: 0,
    custom: 0,
  };

  for (const v of violations) {
    bySeverity[v.severity]++;
    byCategory[v.category]++;
  }

  const start = new Date(session.startTime).getTime();
  const end = new Date(session.endTime).getTime();
  const durationMs = end - start;
  const duration = formatDuration(durationMs);

  return {
    totalActions: session.actions.length,
    violationCount: violations.length,
    bySeverity,
    byCategory,
    duration,
  };
}

function formatDuration(ms: number): string {
  if (isNaN(ms) || ms < 0) return '0s';
  if (ms < 1000) return `${ms}ms`;
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  const remainingSeconds = seconds % 60;
  if (minutes < 60) return `${minutes}m ${remainingSeconds}s`;
  const hours = Math.floor(minutes / 60);
  const remainingMinutes = minutes % 60;
  return `${hours}h ${remainingMinutes}m`;
}
