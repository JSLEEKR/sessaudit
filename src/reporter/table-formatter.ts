import chalk from 'chalk';
import {
  type ScanReport,
  type Severity,
} from '../types/index.js';

const SEVERITY_COLORS: Record<Severity, (s: string) => string> = {
  critical: chalk.bgRed.white.bold,
  high: chalk.red.bold,
  medium: chalk.yellow,
  low: chalk.blue,
  info: chalk.gray,
};

/**
 * Format a scan report as a compact table.
 */
export function formatTable(report: ScanReport): string {
  const lines: string[] = [];

  // Header
  lines.push('');
  lines.push(chalk.bold.cyan('sessaudit Report') + ` — ${report.policyName}`);
  lines.push('');

  // Session summary table
  lines.push(chalk.bold('Sessions:'));
  lines.push('');

  const colWidths = {
    id: 30,
    agent: 15,
    score: 8,
    status: 8,
    violations: 12,
    critical: 6,
    high: 6,
    medium: 6,
  };

  // Header row
  const header = [
    pad('Session ID', colWidths.id),
    pad('Agent', colWidths.agent),
    pad('Score', colWidths.score),
    pad('Status', colWidths.status),
    pad('Violations', colWidths.violations),
    pad('Crit', colWidths.critical),
    pad('High', colWidths.high),
    pad('Med', colWidths.medium),
  ].join(' ');

  lines.push(chalk.bold(header));
  lines.push('─'.repeat(header.length));

  for (const result of report.sessions) {
    const status = result.passed ? chalk.green('PASS') : chalk.red('FAIL');
    const scoreStr = result.riskScore >= 80
      ? chalk.green(String(result.riskScore))
      : result.riskScore >= 60
        ? chalk.yellow(String(result.riskScore))
        : chalk.red(String(result.riskScore));

    const critCount = result.stats.bySeverity.critical;
    const highCount = result.stats.bySeverity.high;
    const medCount = result.stats.bySeverity.medium;

    const row = [
      pad(truncate(result.session.id, colWidths.id - 1), colWidths.id),
      pad(result.session.agent, colWidths.agent),
      pad(scoreStr, colWidths.score),
      pad(status, colWidths.status),
      pad(String(result.violations.length), colWidths.violations),
      pad(critCount > 0 ? chalk.red(String(critCount)) : '0', colWidths.critical),
      pad(highCount > 0 ? chalk.yellow(String(highCount)) : '0', colWidths.high),
      pad(medCount > 0 ? chalk.blue(String(medCount)) : '0', colWidths.medium),
    ].join(' ');

    lines.push(row);
  }

  lines.push('');

  // Violations detail table (if any)
  const allViolations = report.sessions.flatMap((s) =>
    s.violations.map((v) => ({ ...v, sessionId: s.session.id }))
  );

  if (allViolations.length > 0) {
    lines.push(chalk.bold('Violations:'));
    lines.push('');

    const vHeader = [
      pad('Severity', 12),
      pad('Session', 25),
      pad('Rule', 25),
      pad('Message', 50),
    ].join(' ');

    lines.push(chalk.bold(vHeader));
    lines.push('─'.repeat(vHeader.length));

    for (const v of allViolations) {
      const sevStr = SEVERITY_COLORS[v.severity](v.severity.toUpperCase());
      const row = [
        pad(sevStr, 12),
        pad(truncate(v.sessionId, 24), 25),
        pad(truncate(v.ruleId, 24), 25),
        truncate(v.message, 50),
      ].join(' ');
      lines.push(row);
    }
    lines.push('');
  }

  // Summary
  const { summary } = report;
  lines.push(chalk.bold('Summary:'));
  lines.push(`  Sessions: ${summary.totalSessions} | Passed: ${summary.passedSessions} | Failed: ${summary.failedSessions}`);
  lines.push(`  Violations: ${summary.totalViolations} | Avg Score: ${summary.averageRiskScore}/100`);
  lines.push('');

  return lines.join('\n');
}

function pad(str: string, width: number): string {
  // Strip ANSI codes for length calculation
  const plainLength = str.replace(/\x1b\[[0-9;]*m/g, '').length;
  if (plainLength >= width) return str;
  return str + ' '.repeat(width - plainLength);
}

function truncate(str: string, maxLen: number): string {
  if (str.length <= maxLen) return str;
  return str.substring(0, maxLen - 2) + '..';
}
