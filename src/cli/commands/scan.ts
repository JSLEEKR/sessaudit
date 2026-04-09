import fs from 'node:fs';
import chalk from 'chalk';
import { parseSessionFile } from '../../parser/index.js';
import { loadPolicy, getBuiltinPolicy } from '../../policy/index.js';
import { scanSessions } from '../../scanner/index.js';
import { generateReport, formatReport } from '../../reporter/index.js';
import { getDefaultScoringConfig } from '../../scoring/index.js';
import {
  type OutputFormat,
  type Severity,
  type ParserFormat,
} from '../../types/index.js';

interface ScanOptions {
  policy?: string;
  format: string;
  severity?: string;
  threshold: string;
  config?: string;
  context: string;
  parser: string;
}

export function scanCommand(targetPath: string, options: ScanOptions): void {
  try {
    // Validate path exists
    if (!fs.existsSync(targetPath)) {
      console.error(chalk.red(`Error: path not found: ${targetPath}`));
      process.exit(2);
    }

    // Load policy
    const policy = options.policy
      ? loadPolicy(options.policy)
      : getBuiltinPolicy();

    // Parse sessions
    const sessions = parseSessionFile(targetPath, {
      format: options.parser as ParserFormat,
    });

    if (sessions.length === 0) {
      console.error(chalk.yellow('No session logs found at the specified path.'));
      process.exit(0);
    }

    // Configure scoring
    const scoring = getDefaultScoringConfig();
    scoring.threshold = parseInt(options.threshold, 10);
    if (isNaN(scoring.threshold) || scoring.threshold < 0 || scoring.threshold > 100) {
      console.error(chalk.red('Error: threshold must be a number between 0 and 100'));
      process.exit(2);
    }

    // Scan
    const contextLines = parseInt(options.context, 10) || 2;
    const results = scanSessions(sessions, policy, scoring, contextLines);

    // Build report
    const format = options.format as OutputFormat;
    const severityFilter = options.severity ? (options.severity as Severity) : null;

    const report = generateReport(results, policy.name, {
      riskThreshold: scoring.threshold,
      severityFilter,
      format,
    });

    // Output
    console.log(formatReport(report, format));

    // Exit code: 1 if any session failed
    const hasFailed = results.some((r) => !r.passed);
    process.exit(hasFailed ? 1 : 0);
  } catch (err) {
    console.error(chalk.red(`Error: ${(err as Error).message}`));
    process.exit(2);
  }
}
