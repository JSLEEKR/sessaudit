import {
  type SessionScanResult,
  type ScanReport,
  type ReportSummary,
  type ReportConfig,
  type OutputFormat,
  type Severity,
  SEVERITY_ORDER,
} from '../types/index.js';
import { formatJson } from './json-formatter.js';
import { formatText } from './text-formatter.js';
import { formatTable } from './table-formatter.js';

/**
 * Generate a full scan report from session results.
 */
export function generateReport(
  results: SessionScanResult[],
  policyName: string,
  config: ReportConfig
): ScanReport {
  const filteredResults = config.severityFilter
    ? filterBySeverity(results, config.severityFilter)
    : results;

  const summary = computeSummary(filteredResults);

  return {
    timestamp: new Date().toISOString(),
    policyName,
    config,
    sessions: filteredResults,
    summary,
  };
}

/**
 * Format a report to a string based on output format.
 */
export function formatReport(report: ScanReport, format: OutputFormat): string {
  switch (format) {
    case 'json':
      return formatJson(report);
    case 'text':
      return formatText(report);
    case 'table':
      return formatTable(report);
    default:
      return formatText(report);
  }
}

function filterBySeverity(
  results: SessionScanResult[],
  minSeverity: Severity
): SessionScanResult[] {
  const minLevel = SEVERITY_ORDER[minSeverity];
  return results.map((result) => ({
    ...result,
    violations: result.violations.filter(
      (v) => SEVERITY_ORDER[v.severity] >= minLevel
    ),
  }));
}

function computeSummary(results: SessionScanResult[]): ReportSummary {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  let totalViolations = 0;
  let passedSessions = 0;
  let totalRiskScore = 0;

  for (const result of results) {
    totalViolations += result.violations.length;
    if (result.passed) passedSessions++;
    totalRiskScore += result.riskScore;

    for (const v of result.violations) {
      bySeverity[v.severity]++;
    }
  }

  return {
    totalSessions: results.length,
    totalViolations,
    passedSessions,
    failedSessions: results.length - passedSessions,
    averageRiskScore: results.length > 0 ? Math.round(totalRiskScore / results.length) : 100,
    bySeverity,
  };
}
