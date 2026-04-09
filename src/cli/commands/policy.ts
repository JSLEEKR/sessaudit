import fs from 'node:fs';
import path from 'node:path';
import chalk from 'chalk';
import { loadPolicy, validatePolicy, createDefaultPolicy, policyToYaml } from '../../policy/index.js';

interface PolicyInitOptions {
  output: string;
}

export function policyInitCommand(options: PolicyInitOptions): void {
  try {
    const outputPath = path.resolve(options.output);

    if (fs.existsSync(outputPath)) {
      console.error(chalk.yellow(`Warning: file already exists: ${outputPath}`));
      console.error(chalk.yellow('Use a different output path or delete the existing file.'));
      process.exit(2);
    }

    const policy = createDefaultPolicy();
    const yaml = policyToYaml(policy);

    fs.writeFileSync(outputPath, yaml, 'utf-8');
    console.log(chalk.green(`Default policy written to: ${outputPath}`));
    console.log(`Contains ${policy.rules.length} rules across ${new Set(policy.rules.map((r) => r.category)).size} categories.`);
    process.exit(0);
  } catch (err) {
    console.error(chalk.red(`Error: ${(err as Error).message}`));
    process.exit(2);
  }
}

export function policyValidateCommand(policyPath: string): void {
  try {
    if (!fs.existsSync(policyPath)) {
      console.error(chalk.red(`Error: policy file not found: ${policyPath}`));
      process.exit(2);
    }

    const policy = loadPolicy(policyPath);
    const errors = validatePolicy(policy);

    if (errors.length === 0) {
      console.log(chalk.green('Policy is valid.'));
      console.log(`  Name:    ${policy.name}`);
      console.log(`  Version: ${policy.version}`);
      console.log(`  Rules:   ${policy.rules.length}`);
      console.log(`  Enabled: ${policy.rules.filter((r) => r.enabled).length}`);
      process.exit(0);
    } else {
      console.error(chalk.red(`Policy has ${errors.length} error(s):`));
      for (const err of errors) {
        console.error(chalk.red(`  - ${err.path}: ${err.message}`));
      }
      process.exit(1);
    }
  } catch (err) {
    console.error(chalk.red(`Error: ${(err as Error).message}`));
    process.exit(2);
  }
}
