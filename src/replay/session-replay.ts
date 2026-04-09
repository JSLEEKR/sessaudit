import chalk from 'chalk';
import {
  type ParsedSession,
  type Violation,
  type SessionReplay,
  type ReplayEntry,
  type Severity,
} from '../types/index.js';

const SEVERITY_COLORS: Record<Severity, (s: string) => string> = {
  critical: chalk.bgRed.white.bold,
  high: chalk.red.bold,
  medium: chalk.yellow,
  low: chalk.blue,
  info: chalk.gray,
};

const TYPE_COLORS: Record<string, (s: string) => string> = {
  bash: chalk.cyan,
  file_read: chalk.green,
  file_write: chalk.magenta,
  file_edit: chalk.magenta,
  network: chalk.yellow,
  tool_call: chalk.blue,
  unknown: chalk.gray,
};

/**
 * Build a session replay from a parsed session and its violations.
 */
export function replaySession(
  session: ParsedSession,
  violations: Violation[]
): SessionReplay {
  const startMs = new Date(session.startTime).getTime();
  const endMs = new Date(session.endTime).getTime();

  // Build a lookup: actionIndex → violations
  const violationMap = new Map<number, Violation[]>();
  for (const v of violations) {
    const existing = violationMap.get(v.actionIndex) ?? [];
    existing.push(v);
    violationMap.set(v.actionIndex, existing);
  }

  const entries: ReplayEntry[] = session.actions.map((action, index) => {
    const actionMs = new Date(action.timestamp).getTime();
    const relativeMs = actionMs - startMs;

    return {
      index,
      relativeTime: formatRelativeTime(relativeMs),
      action,
      violations: violationMap.get(index) ?? [],
    };
  });

  return {
    session,
    entries,
    totalDuration: formatRelativeTime(endMs - startMs),
    totalActions: session.actions.length,
    violationCount: violations.length,
  };
}

/**
 * Format a session replay as a human-readable timeline.
 */
export function formatReplay(replay: SessionReplay): string {
  const lines: string[] = [];

  // Header
  lines.push(chalk.bold('='.repeat(70)));
  lines.push(chalk.bold.cyan('  Session Replay'));
  lines.push(chalk.bold('='.repeat(70)));
  lines.push('');
  lines.push(`  Session:    ${replay.session.id}`);
  lines.push(`  Agent:      ${replay.session.agent}`);
  lines.push(`  Source:     ${replay.session.source}`);
  lines.push(`  Start:      ${replay.session.startTime}`);
  lines.push(`  Duration:   ${replay.totalDuration}`);
  lines.push(`  Actions:    ${replay.totalActions}`);
  lines.push(`  Violations: ${replay.violationCount}`);
  lines.push('');
  lines.push(chalk.bold('─'.repeat(70)));
  lines.push(chalk.bold('  TIMELINE'));
  lines.push(chalk.bold('─'.repeat(70)));
  lines.push('');

  for (const entry of replay.entries) {
    lines.push(...formatEntry(entry));
  }

  // Footer
  lines.push(chalk.bold('─'.repeat(70)));
  lines.push(`  End of session — ${replay.totalActions} actions, ${replay.violationCount} violations`);
  lines.push(chalk.bold('='.repeat(70)));

  return lines.join('\n');
}

function formatEntry(entry: ReplayEntry): string[] {
  const lines: string[] = [];
  const hasViolation = entry.violations.length > 0;
  const typeColor = TYPE_COLORS[entry.action.type] ?? chalk.gray;
  const prefix = hasViolation ? chalk.red('!') : ' ';

  // Main action line
  const timeStr = chalk.dim(padRight(entry.relativeTime, 10));
  const indexStr = chalk.dim(`#${String(entry.index).padStart(4, '0')}`);
  const typeStr = typeColor(`[${entry.action.type}]`);
  const toolStr = chalk.bold(entry.action.tool);

  lines.push(`  ${prefix} ${timeStr} ${indexStr} ${typeStr} ${toolStr}`);

  // Input (truncated)
  const input = entry.action.input;
  if (input.length > 0) {
    const truncated = input.length > 80 ? input.substring(0, 80) + '...' : input;
    lines.push(`     ${chalk.dim('>')} ${chalk.dim(truncated)}`);
  }

  // Duration if available
  if (entry.action.durationMs !== undefined) {
    lines.push(`     ${chalk.dim(`(${entry.action.durationMs}ms)`)}`);
  }

  // Violations
  for (const v of entry.violations) {
    const sevColor = SEVERITY_COLORS[v.severity];
    lines.push(`     ${sevColor(`!! ${v.severity.toUpperCase()}: ${v.message}`)}`);
  }

  lines.push('');
  return lines;
}

function formatRelativeTime(ms: number): string {
  if (isNaN(ms) || ms < 0) return '+0s';
  if (ms < 1000) return `+${ms}ms`;
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return `+${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  const remainingSeconds = seconds % 60;
  if (minutes < 60) return `+${minutes}m${remainingSeconds}s`;
  const hours = Math.floor(minutes / 60);
  const remainingMinutes = minutes % 60;
  return `+${hours}h${remainingMinutes}m`;
}

function padRight(str: string, width: number): string {
  const plainLength = str.replace(/\x1b\[[0-9;]*m/g, '').length;
  if (plainLength >= width) return str;
  return str + ' '.repeat(width - plainLength);
}
