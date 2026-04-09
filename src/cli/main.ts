#!/usr/bin/env node

import { Command } from 'commander';
import { scanCommand } from './commands/scan.js';
import { policyInitCommand, policyValidateCommand } from './commands/policy.js';
import { reportCommand } from './commands/report.js';
import { replayCommand } from './commands/replay.js';

const program = new Command();

program
  .name('sessaudit')
  .description('CLI agent session log analyzer — parse, audit, and enforce security policies')
  .version('1.0.0');

// scan command
program
  .command('scan <path>')
  .description('Scan agent session logs for policy violations')
  .option('-p, --policy <path>', 'path to policy YAML file')
  .option('-f, --format <format>', 'output format: json, text, table', 'text')
  .option('-s, --severity <level>', 'minimum severity filter: critical, high, medium, low, info')
  .option('-t, --threshold <number>', 'risk score threshold (0-100)', '70')
  .option('-c, --config <path>', 'path to config file')
  .option('--context <lines>', 'context lines around violations', '2')
  .option('--parser <format>', 'parser format: auto, claude_code, generic_json', 'auto')
  .action(scanCommand);

// policy commands
const policy = program
  .command('policy')
  .description('Manage security policies');

policy
  .command('init')
  .description('Create a default policy file')
  .option('-o, --output <path>', 'output path for policy file', 'sessaudit-policy.yaml')
  .action(policyInitCommand);

policy
  .command('validate <path>')
  .description('Validate a policy YAML file')
  .action(policyValidateCommand);

// report command
program
  .command('report <path>')
  .description('Generate a compliance report from session logs')
  .option('-p, --policy <path>', 'path to policy YAML file')
  .option('-f, --format <format>', 'output format: json, text, table', 'text')
  .option('-s, --severity <level>', 'minimum severity filter')
  .option('-t, --threshold <number>', 'risk score threshold (0-100)', '70')
  .option('-o, --output <path>', 'write report to file instead of stdout')
  .option('--parser <format>', 'parser format: auto, claude_code, generic_json', 'auto')
  .action(reportCommand);

// replay command
program
  .command('replay <path>')
  .description('Replay a session timeline with violation highlights')
  .option('-p, --policy <path>', 'path to policy YAML file')
  .option('--parser <format>', 'parser format: auto, claude_code, generic_json', 'auto')
  .action(replayCommand);

program.parse();
