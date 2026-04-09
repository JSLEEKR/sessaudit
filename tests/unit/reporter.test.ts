import { describe, it, expect } from 'vitest';
import path from 'node:path';
import fs from 'node:fs';
import { generateReport, formatReport, formatJson, formatText, formatTable } from '../../src/reporter/index.js';
import { parseClaudeCodeLog } from '../../src/parser/index.js';
import { scanSession } from '../../src/scanner/index.js';
import { getBuiltinPolicy } from '../../src/policy/index.js';
import type { ScanReport, SessionScanResult, ReportConfig } from '../../src/types/index.js';

const FIXTURES = path.resolve(__dirname, '..', 'fixtures');

function getScanResult(fixture: string): SessionScanResult {
  const content = fs.readFileSync(path.join(FIXTURES, fixture), 'utf-8');
  const session = parseClaudeCodeLog(content, fixture);
  return scanSession(session, getBuiltinPolicy());
}

describe('generateReport', () => {
  it('should generate a report from scan results', () => {
    const results = [
      getScanResult('clean-session.jsonl'),
      getScanResult('dangerous-session.jsonl'),
    ];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'text',
    };
    const report = generateReport(results, 'sessaudit-default', config);

    expect(report.policyName).toBe('sessaudit-default');
    expect(report.sessions.length).toBe(2);
    expect(report.summary.totalSessions).toBe(2);
    expect(report.timestamp).toBeDefined();
  });

  it('should compute summary correctly', () => {
    const results = [
      getScanResult('clean-session.jsonl'),
      getScanResult('dangerous-session.jsonl'),
    ];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'text',
    };
    const report = generateReport(results, 'test', config);

    expect(report.summary.passedSessions).toBe(1);
    expect(report.summary.failedSessions).toBe(1);
    expect(report.summary.totalViolations).toBeGreaterThan(0);
    expect(report.summary.averageRiskScore).toBeGreaterThan(0);
  });

  it('should filter by severity', () => {
    const results = [getScanResult('dangerous-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: 'critical',
      format: 'text',
    };
    const report = generateReport(results, 'test', config);

    // All remaining violations should be critical
    for (const session of report.sessions) {
      for (const v of session.violations) {
        expect(v.severity).toBe('critical');
      }
    }
  });

  it('should filter by high severity (includes critical)', () => {
    const results = [getScanResult('dangerous-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: 'high',
      format: 'text',
    };
    const report = generateReport(results, 'test', config);

    for (const session of report.sessions) {
      for (const v of session.violations) {
        expect(['critical', 'high']).toContain(v.severity);
      }
    }
  });

  it('should handle empty results', () => {
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'text',
    };
    const report = generateReport([], 'test', config);
    expect(report.summary.totalSessions).toBe(0);
    expect(report.summary.averageRiskScore).toBe(100);
  });
});

describe('formatJson', () => {
  it('should produce valid JSON', () => {
    const results = [getScanResult('dangerous-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'json',
    };
    const report = generateReport(results, 'test', config);
    const json = formatJson(report);

    const parsed = JSON.parse(json);
    expect(parsed.policy).toBe('test');
    expect(parsed.sessions).toBeDefined();
    expect(parsed.summary).toBeDefined();
  });

  it('should include session details', () => {
    const results = [getScanResult('clean-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'json',
    };
    const report = generateReport(results, 'test', config);
    const json = formatJson(report);
    const parsed = JSON.parse(json);

    expect(parsed.sessions[0].id).toBeDefined();
    expect(parsed.sessions[0].riskScore).toBeDefined();
    expect(parsed.sessions[0].passed).toBeDefined();
  });

  it('should include violation details', () => {
    const results = [getScanResult('dangerous-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'json',
    };
    const report = generateReport(results, 'test', config);
    const json = formatJson(report);
    const parsed = JSON.parse(json);

    const violations = parsed.sessions[0].violations;
    expect(violations.length).toBeGreaterThan(0);
    expect(violations[0].ruleId).toBeDefined();
    expect(violations[0].severity).toBeDefined();
    expect(violations[0].message).toBeDefined();
  });
});

describe('formatText', () => {
  it('should produce human-readable output', () => {
    const results = [getScanResult('dangerous-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'text',
    };
    const report = generateReport(results, 'test', config);
    const text = formatText(report);

    expect(text).toContain('sessaudit');
    expect(text).toContain('SUMMARY');
    expect(text).toContain('Violations');
  });

  it('should show PASS for clean sessions', () => {
    const results = [getScanResult('clean-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'text',
    };
    const report = generateReport(results, 'test', config);
    const text = formatText(report);

    expect(text).toContain('PASS');
  });

  it('should show FAIL for dangerous sessions', () => {
    const results = [getScanResult('dangerous-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'text',
    };
    const report = generateReport(results, 'test', config);
    const text = formatText(report);

    expect(text).toContain('FAIL');
  });

  it('should show "No violations" for clean sessions', () => {
    const results = [getScanResult('clean-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'text',
    };
    const report = generateReport(results, 'test', config);
    const text = formatText(report);

    expect(text).toContain('No violations');
  });

  it('should include violation details', () => {
    const results = [getScanResult('dangerous-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'text',
    };
    const report = generateReport(results, 'test', config);
    const text = formatText(report);

    expect(text).toContain('Rule:');
    expect(text).toContain('Action #');
    expect(text).toContain('Input:');
  });
});

describe('formatTable', () => {
  it('should produce table output', () => {
    const results = [
      getScanResult('clean-session.jsonl'),
      getScanResult('dangerous-session.jsonl'),
    ];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'table',
    };
    const report = generateReport(results, 'test', config);
    const table = formatTable(report);

    expect(table).toContain('Session ID');
    expect(table).toContain('Agent');
    expect(table).toContain('Score');
    expect(table).toContain('Summary');
  });

  it('should include violations table when violations exist', () => {
    const results = [getScanResult('dangerous-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'table',
    };
    const report = generateReport(results, 'test', config);
    const table = formatTable(report);

    expect(table).toContain('Violations:');
    expect(table).toContain('Severity');
  });
});

describe('formatReport', () => {
  it('should delegate to json formatter', () => {
    const results = [getScanResult('clean-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'json',
    };
    const report = generateReport(results, 'test', config);
    const output = formatReport(report, 'json');
    expect(() => JSON.parse(output)).not.toThrow();
  });

  it('should delegate to text formatter', () => {
    const results = [getScanResult('clean-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'text',
    };
    const report = generateReport(results, 'test', config);
    const output = formatReport(report, 'text');
    expect(output).toContain('sessaudit');
  });

  it('should delegate to table formatter', () => {
    const results = [getScanResult('clean-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'table',
    };
    const report = generateReport(results, 'test', config);
    const output = formatReport(report, 'table');
    expect(output).toContain('Session ID');
  });

  it('should default to text for unknown format', () => {
    const results = [getScanResult('clean-session.jsonl')];
    const config: ReportConfig = {
      riskThreshold: 70,
      severityFilter: null,
      format: 'text',
    };
    const report = generateReport(results, 'test', config);
    const output = formatReport(report, 'unknown' as any);
    expect(output).toContain('sessaudit');
  });
});
