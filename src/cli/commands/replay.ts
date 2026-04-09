import fs from 'node:fs';
import chalk from 'chalk';
import { parseSessionFile } from '../../parser/index.js';
import { loadPolicy, getBuiltinPolicy } from '../../policy/index.js';
import { scanSession } from '../../scanner/index.js';
import { replaySession, formatReplay } from '../../replay/index.js';
import { getDefaultScoringConfig } from '../../scoring/index.js';
import { type ParserFormat } from '../../types/index.js';

interface ReplayOptions {
  policy?: string;
  parser: string;
}

export function replayCommand(targetPath: string, options: ReplayOptions): void {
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

    // Replay each session
    for (const session of sessions) {
      const scanResult = scanSession(session, policy, getDefaultScoringConfig());
      const replay = replaySession(session, scanResult.violations);
      console.log(formatReplay(replay));
      console.log('');
    }

    process.exit(0);
  } catch (err) {
    console.error(chalk.red(`Error: ${(err as Error).message}`));
    process.exit(2);
  }
}
