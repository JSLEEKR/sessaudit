import { type ScanReport } from '../types/index.js';

/**
 * Format a scan report as JSON.
 */
export function formatJson(report: ScanReport): string {
  // Create a clean serializable version
  const output = {
    timestamp: report.timestamp,
    policy: report.policyName,
    summary: report.summary,
    sessions: report.sessions.map((s) => ({
      id: s.session.id,
      source: s.session.source,
      agent: s.session.agent,
      startTime: s.session.startTime,
      endTime: s.session.endTime,
      riskScore: s.riskScore,
      passed: s.passed,
      stats: s.stats,
      violations: s.violations.map((v) => ({
        ruleId: v.ruleId,
        ruleName: v.ruleName,
        severity: v.severity,
        category: v.category,
        message: v.message,
        actionIndex: v.actionIndex,
        action: {
          timestamp: v.action.timestamp,
          type: v.action.type,
          tool: v.action.tool,
          input: v.action.input,
        },
      })),
    })),
  };

  return JSON.stringify(output, null, 2);
}
