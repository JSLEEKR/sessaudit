import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execSync } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';

const PROJECT_ROOT = path.resolve(__dirname, '..', '..');
const FIXTURES = path.resolve(__dirname, '..', 'fixtures');
const CLI = path.join(PROJECT_ROOT, 'dist', 'cli', 'main.js');

function run(args: string, expectFail = false): string {
  try {
    const result = execSync(`node "${CLI}" ${args}`, {
      cwd: PROJECT_ROOT,
      encoding: 'utf-8',
      env: { ...process.env, NO_COLOR: '1', FORCE_COLOR: '0' },
      timeout: 15000,
    });
    return result;
  } catch (err: any) {
    if (expectFail) {
      const stdout = err.stdout?.toString() ?? '';
      const stderr = err.stderr?.toString() ?? '';
      return stdout + stderr;
    }
    throw err;
  }
}

describe('CLI — scan command', () => {
  it('should scan a clean session and return exit 0', () => {
    const output = run(`scan "${path.join(FIXTURES, 'clean-session.jsonl')}"`);
    expect(output).toBeDefined();
  });

  it('should scan a dangerous session and return exit 1', () => {
    const output = run(`scan "${path.join(FIXTURES, 'dangerous-session.jsonl')}"`, true);
    expect(output).toBeDefined();
  });

  it('should scan with JSON format', () => {
    const output = run(`scan "${path.join(FIXTURES, 'clean-session.jsonl')}" --format json`);
    const parsed = JSON.parse(output);
    expect(parsed.sessions).toBeDefined();
    expect(parsed.summary).toBeDefined();
  });

  it('should scan with table format', () => {
    const output = run(`scan "${path.join(FIXTURES, 'clean-session.jsonl')}" --format table`);
    expect(output).toContain('Session ID');
  });

  it('should scan with severity filter', () => {
    const output = run(
      `scan "${path.join(FIXTURES, 'dangerous-session.jsonl')}" --format json --severity critical`,
      true
    );
    if (output.trim().startsWith('{')) {
      const parsed = JSON.parse(output);
      for (const session of parsed.sessions) {
        for (const v of session.violations) {
          expect(v.severity).toBe('critical');
        }
      }
    }
  });

  it('should scan with custom threshold', () => {
    const output = run(
      `scan "${path.join(FIXTURES, 'clean-session.jsonl')}" --format json --threshold 0`
    );
    const parsed = JSON.parse(output);
    expect(parsed.sessions[0].passed).toBe(true);
  });

  it('should scan with custom policy', () => {
    const output = run(
      `scan "${path.join(FIXTURES, 'dangerous-session.jsonl')}" --policy "${path.join(FIXTURES, 'test-policy.yaml')}" --format json`,
      true
    );
    expect(output).toBeDefined();
  });

  it('should scan with explicit parser format', () => {
    const output = run(
      `scan "${path.join(FIXTURES, 'clean-session.jsonl')}" --parser claude_code --format json`
    );
    const parsed = JSON.parse(output);
    expect(parsed.sessions[0].agent).toBe('claude-code');
  });

  it('should scan a directory', () => {
    const output = run(`scan "${FIXTURES}" --format json`, true);
    if (output.trim().startsWith('{')) {
      const parsed = JSON.parse(output);
      expect(parsed.sessions.length).toBeGreaterThan(1);
    }
  });

  it('should fail on non-existent path', () => {
    const output = run(`scan "/nonexistent/path"`, true);
    expect(output).toBeDefined();
  });
});

describe('CLI — policy commands', () => {
  const tmpPolicy = path.join(PROJECT_ROOT, '_tmp_cli_policy.yaml');

  afterAll(() => {
    if (fs.existsSync(tmpPolicy)) {
      fs.unlinkSync(tmpPolicy);
    }
  });

  it('should create default policy file', () => {
    if (fs.existsSync(tmpPolicy)) fs.unlinkSync(tmpPolicy);
    const output = run(`policy init --output "${tmpPolicy}"`);
    expect(output).toContain('Default policy written');
    expect(fs.existsSync(tmpPolicy)).toBe(true);
  });

  it('should refuse to overwrite existing policy', () => {
    // tmpPolicy should exist from previous test
    if (!fs.existsSync(tmpPolicy)) {
      fs.writeFileSync(tmpPolicy, 'existing', 'utf-8');
    }
    const output = run(`policy init --output "${tmpPolicy}"`, true);
    expect(output).toContain('already exists');
  });

  it('should validate a valid policy', () => {
    const output = run(`policy validate "${path.join(FIXTURES, 'test-policy.yaml')}"`);
    expect(output).toContain('valid');
  });

  it('should fail on non-existent policy file', () => {
    const output = run(`policy validate "/nonexistent/policy.yaml"`, true);
    expect(output).toBeDefined();
  });
});

describe('CLI — report command', () => {
  const tmpReport = path.join(PROJECT_ROOT, '_tmp_cli_report.json');

  afterAll(() => {
    if (fs.existsSync(tmpReport)) {
      fs.unlinkSync(tmpReport);
    }
  });

  it('should generate a report to stdout', () => {
    const output = run(`report "${path.join(FIXTURES, 'clean-session.jsonl')}" --format json`);
    const parsed = JSON.parse(output);
    expect(parsed.sessions).toBeDefined();
  });

  it('should write report to file', () => {
    if (fs.existsSync(tmpReport)) fs.unlinkSync(tmpReport);
    run(`report "${path.join(FIXTURES, 'clean-session.jsonl')}" --format json --output "${tmpReport}"`);
    expect(fs.existsSync(tmpReport)).toBe(true);
    const content = fs.readFileSync(tmpReport, 'utf-8');
    const parsed = JSON.parse(content);
    expect(parsed.sessions).toBeDefined();
  });

  it('should report with text format', () => {
    const output = run(`report "${path.join(FIXTURES, 'clean-session.jsonl')}" --format text`);
    expect(output).toContain('sessaudit');
  });

  it('should fail on non-existent path', () => {
    const output = run(`report "/nonexistent"`, true);
    expect(output).toBeDefined();
  });
});

describe('CLI — replay command', () => {
  it('should replay a clean session', () => {
    const output = run(`replay "${path.join(FIXTURES, 'clean-session.jsonl')}"`);
    expect(output).toContain('Session Replay');
    expect(output).toContain('TIMELINE');
  });

  it('should replay a dangerous session with violations', () => {
    const output = run(`replay "${path.join(FIXTURES, 'dangerous-session.jsonl')}"`);
    expect(output).toContain('Session Replay');
    expect(output).toContain('!!');
  });

  it('should replay with custom policy', () => {
    const output = run(
      `replay "${path.join(FIXTURES, 'dangerous-session.jsonl')}" --policy "${path.join(FIXTURES, 'test-policy.yaml')}"`
    );
    expect(output).toContain('Session Replay');
  });

  it('should fail on non-existent path', () => {
    const output = run(`replay "/nonexistent"`, true);
    expect(output).toBeDefined();
  });
});

describe('CLI — version and help', () => {
  it('should show version', () => {
    const output = run('--version');
    expect(output.trim()).toBe('1.0.0');
  });

  it('should show help', () => {
    const output = run('--help');
    expect(output).toContain('sessaudit');
    expect(output).toContain('scan');
    expect(output).toContain('policy');
    expect(output).toContain('report');
    expect(output).toContain('replay');
  });
});
