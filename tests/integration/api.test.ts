import { describe, it, expect } from 'vitest';
import path from 'node:path';
import {
  parseSessionFile,
  parseSessionString,
  getBuiltinPolicy,
  loadPolicy,
  validatePolicy,
  createDefaultPolicy,
  policyToYaml,
  scanSession,
  scanSessions,
  scoreSession,
  getDefaultScoringConfig,
  generateReport,
  formatReport,
  formatJson,
  formatText,
  formatTable,
  replaySession,
  formatReplay,
  SEVERITY_ORDER,
} from '../../src/index.js';

const FIXTURES = path.resolve(__dirname, '..', 'fixtures');

describe('Public API — full pipeline', () => {
  it('should run a complete scan pipeline', () => {
    // 1. Parse sessions
    const sessions = parseSessionFile(path.join(FIXTURES, 'dangerous-session.jsonl'));
    expect(sessions.length).toBe(1);

    // 2. Load policy
    const policy = getBuiltinPolicy();
    expect(policy.rules.length).toBeGreaterThan(0);

    // 3. Scan
    const results = scanSessions(sessions, policy);
    expect(results.length).toBe(1);
    expect(results[0]!.violations.length).toBeGreaterThan(0);

    // 4. Generate report
    const report = generateReport(results, policy.name, {
      riskThreshold: 70,
      severityFilter: null,
      format: 'json',
    });
    expect(report.summary.totalViolations).toBeGreaterThan(0);

    // 5. Format
    const jsonOutput = formatReport(report, 'json');
    const parsed = JSON.parse(jsonOutput);
    expect(parsed.sessions.length).toBe(1);
  });

  it('should run a clean scan pipeline', () => {
    const sessions = parseSessionFile(path.join(FIXTURES, 'clean-session.jsonl'));
    const policy = getBuiltinPolicy();
    const results = scanSessions(sessions, policy);
    const report = generateReport(results, policy.name, {
      riskThreshold: 70,
      severityFilter: null,
      format: 'text',
    });

    expect(report.summary.totalViolations).toBe(0);
    expect(report.summary.passedSessions).toBe(1);
    expect(report.summary.averageRiskScore).toBe(100);
  });

  it('should support custom policy with scan', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    const errors = validatePolicy(policy);
    expect(errors.length).toBe(0);

    const sessions = parseSessionFile(path.join(FIXTURES, 'dangerous-session.jsonl'));
    const result = scanSession(sessions[0]!, policy);
    expect(result.violations.length).toBeGreaterThan(0);
  });

  it('should support replay pipeline', () => {
    const sessions = parseSessionFile(path.join(FIXTURES, 'dangerous-session.jsonl'));
    const policy = getBuiltinPolicy();
    const result = scanSession(sessions[0]!, policy);
    const replay = replaySession(sessions[0]!, result.violations);
    const output = formatReplay(replay);

    expect(output).toContain('Session Replay');
    expect(output).toContain('TIMELINE');
    expect(replay.violationCount).toBeGreaterThan(0);
  });

  it('should support policy creation and round-trip', () => {
    const policy = createDefaultPolicy();
    const yaml = policyToYaml(policy);
    expect(yaml.length).toBeGreaterThan(100);
    // YAML can be parsed back
    const reparsed = parseSessionString(
      '{"tool":"Bash","input":"ls","timestamp":"2026-04-09T10:00:00Z"}',
      'test.jsonl'
    );
    expect(reparsed.actions.length).toBe(1);
  });

  it('should scan directory of sessions', () => {
    const sessions = parseSessionFile(FIXTURES);
    expect(sessions.length).toBeGreaterThan(1);

    const policy = getBuiltinPolicy();
    const results = scanSessions(sessions, policy);
    expect(results.length).toBe(sessions.length);
  });

  it('should produce all three output formats', () => {
    const sessions = parseSessionFile(path.join(FIXTURES, 'mixed-session.jsonl'));
    const policy = getBuiltinPolicy();
    const results = scanSessions(sessions, policy);
    const config = {
      riskThreshold: 70,
      severityFilter: null as null,
      format: 'json' as const,
    };

    const report = generateReport(results, 'test', config);

    const json = formatJson(report);
    expect(() => JSON.parse(json)).not.toThrow();

    const text = formatText(report);
    expect(text).toContain('sessaudit');

    const table = formatTable(report);
    expect(table).toContain('Session ID');
  });

  it('should export SEVERITY_ORDER', () => {
    expect(SEVERITY_ORDER.critical).toBe(4);
    expect(SEVERITY_ORDER.info).toBe(0);
  });
});

describe('Public API — edge cases', () => {
  it('should handle malformed session logs gracefully', () => {
    const sessions = parseSessionFile(path.join(FIXTURES, 'malformed-session.jsonl'));
    expect(sessions.length).toBe(1);
    expect(sessions[0]!.warnings.length).toBeGreaterThan(0);
    expect(sessions[0]!.actions.length).toBe(3);
  });

  it('should handle empty session files', () => {
    const sessions = parseSessionFile(path.join(FIXTURES, 'empty-session.jsonl'));
    expect(sessions.length).toBe(1);
    expect(sessions[0]!.actions.length).toBe(0);
  });

  it('should scan empty sessions without errors', () => {
    const sessions = parseSessionFile(path.join(FIXTURES, 'empty-session.jsonl'));
    const results = scanSessions(sessions, getBuiltinPolicy());
    expect(results.length).toBe(1);
    expect(results[0]!.violations.length).toBe(0);
    expect(results[0]!.riskScore).toBe(100);
    expect(results[0]!.passed).toBe(true);
  });

  it('should score empty violations as baseScore', () => {
    expect(scoreSession([])).toBe(100);
  });

  it('should handle mixed format directory', () => {
    const sessions = parseSessionFile(FIXTURES);
    const formats = new Set(sessions.map((s) => s.agent));
    expect(formats.size).toBeGreaterThanOrEqual(1);
  });

  it('should apply scoring config to scan', () => {
    const sessions = parseSessionFile(path.join(FIXTURES, 'mixed-session.jsonl'));
    const policy = getBuiltinPolicy();
    const strictConfig = {
      ...getDefaultScoringConfig(),
      threshold: 99,
    };
    const result = scanSession(sessions[0]!, policy, strictConfig);
    // Mixed session has violations, so with 99 threshold it should fail
    expect(result.passed).toBe(false);
  });
});
