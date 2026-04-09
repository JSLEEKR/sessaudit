import chalk from 'chalk';
import {
  type ScanReport,
  type SessionScanResult,
  type Violation,
  type Severity,
} from '../types/index.js';

const SEVERITY_COLORS: Record<Severity, (s: string) => string> = {
  critical: chalk.bgRed.white.bold,
  high: chalk.red.bold,
  medium: chalk.yellow,
  low: chalk.blue,
  info: chalk.gray,
};

const SEVERITY_ICONS: Record<Severity, string> = {
  critical: '[CRIT]',
  high: '[HIGH]',
  medium: '[MED] ',
  low: '[LOW] ',
  info: '[INFO]',
};

/**
 * Format a scan report as human-readable text with colors.
 */
export function formatText(report: ScanReport): string {
  const lines: string[] = [];

  // Header
  lines.push(chalk.bold('='.repeat(70)));
  lines.push(chalk.bold.cyan('  sessaudit — Agent Session Security Report'));
  lines.push(chalk.bold('='.repeat(70)));
  lines.push('');
  lines.push(`  Policy:     ${report.policyName}`);
  lines.push(`  Generated:  ${report.timestamp}`);
  lines.push(`  Sessions:   ${report.summary.totalSessions}`);
  lines.push('');

  // Summary
  lines.push(chalk.bold('─'.repeat(70)));
  lines.push(chalk.bold('  SUMMARY'));
  lines.push(chalk.bold('─'.repeat(70)));
  lines.push('');

  const { summary } = report;
  const passRate = summary.totalSessions > 0
    ? Math.round((summary.passedSessions / summary.totalSessions) * 100)
    : 100;

  const scoreColor = summary.averageRiskScore >= 80
    ? chalk.green
    : summary.averageRiskScore >= 60
      ? chalk.yellow
      : chalk.red;

  lines.push(`  Total Violations:  ${summary.totalViolations}`);
  lines.push(`  Average Score:     ${scoreColor(String(summary.averageRiskScore) + '/100')}`);
  lines.push(`  Pass Rate:         ${passRate}% (${summary.passedSessions}/${summary.totalSessions})`);
  lines.push('');
  lines.push('  Violations by Severity:');
  for (const severity of ['critical', 'high', 'medium', 'low', 'info'] as Severity[]) {
    const count = summary.bySeverity[severity];
    if (count > 0) {
      lines.push(`    ${SEVERITY_COLORS[severity](SEVERITY_ICONS[severity])} ${count}`);
    }
  }
  lines.push('');

  // Per-session details
  for (const result of report.sessions) {
    lines.push(...formatSessionResult(result));
  }

  // Footer
  lines.push(chalk.bold('='.repeat(70)));
  if (summary.failedSessions > 0) {
    lines.push(chalk.red.bold(`  RESULT: FAIL — ${summary.failedSessions} session(s) below threshold`));
  } else {
    lines.push(chalk.green.bold('  RESULT: PASS — All sessions within acceptable risk'));
  }
  lines.push(chalk.bold('='.repeat(70)));

  return lines.join('\n');
}

function formatSessionResult(result: SessionScanResult): string[] {
  const lines: string[] = [];

  lines.push(chalk.bold('─'.repeat(70)));

  const statusIcon = result.passed ? chalk.green('[PASS]') : chalk.red('[FAIL]');
  lines.push(`  ${statusIcon} Session: ${chalk.bold(result.session.id)}`);
  lines.push(`  Source:   ${result.session.source}`);
  lines.push(`  Agent:    ${result.session.agent}`);
  lines.push(`  Duration: ${result.stats.duration}`);
  lines.push(`  Actions:  ${result.stats.totalActions}`);
  lines.push(`  Score:    ${result.riskScore}/100`);
  lines.push(`  Violations: ${result.violations.length}`);
  lines.push('');

  if (result.violations.length === 0) {
    lines.push(chalk.green('  No violations found.'));
    lines.push('');
    return lines;
  }

  for (const violation of result.violations) {
    lines.push(...formatViolation(violation));
  }

  return lines;
}

function formatViolation(v: Violation): string[] {
  const lines: string[] = [];
  const colorFn = SEVERITY_COLORS[v.severity];
  const icon = SEVERITY_ICONS[v.severity];

  lines.push(`  ${colorFn(icon)} ${v.message}`);
  lines.push(`         Rule: ${v.ruleId} (${v.category})`);
  lines.push(`         Action #${v.actionIndex}: [${v.action.type}] ${v.action.tool}`);

  // Show truncated input
  const input = v.action.input.length > 100
    ? v.action.input.substring(0, 100) + '...'
    : v.action.input;
  lines.push(`         Input: ${chalk.dim(input)}`);
  lines.push('');

  return lines;
}
