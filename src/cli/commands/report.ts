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

interface ReportOptions {
  policy?: string;
  format: string;
  severity?: string;
  threshold: string;
  output?: string;
  parser: string;
}

export function reportCommand(targetPath: string, options: ReportOptions): void {
  try {
    if (!fs.existsSync(targetPath)) {
      console.error(chalk.red(`Error: path not found: ${targetPath}`));
      process.exit(2);
    }

    const policy = options.policy
      ? loadPolicy(options.policy)
      : getBuiltinPolicy();

    const sessions = parseSessionFile(targetPath, {
      format: options.parser as ParserFormat,
    });

    if (sessions.length === 0) {
      console.error(chalk.yellow('No session logs found.'));
      process.exit(0);
    }

    const scoring = getDefaultScoringConfig();
    scoring.threshold = parseInt(options.threshold, 10);
    if (isNaN(scoring.threshold) || scoring.threshold < 0 || scoring.threshold > 100) {
      console.error(chalk.red('Error: threshold must be a number between 0 and 100'));
      process.exit(2);
    }

    const results = scanSessions(sessions, policy, scoring);
    const format = options.format as OutputFormat;
    const severityFilter = options.severity ? (options.severity as Severity) : null;

    const report = generateReport(results, policy.name, {
      riskThreshold: scoring.threshold,
      severityFilter,
      format,
    });

    const output = formatReport(report, format);

    if (options.output) {
      fs.writeFileSync(options.output, output, 'utf-8');
      console.log(chalk.green(`Report written to: ${options.output}`));
    } else {
      console.log(output);
    }

    const hasFailed = results.some((r) => !r.passed);
    process.exit(hasFailed ? 1 : 0);
  } catch (err) {
    console.error(chalk.red(`Error: ${(err as Error).message}`));
    process.exit(2);
  }
}
