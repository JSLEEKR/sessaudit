import { describe, it, expect } from 'vitest';
import path from 'node:path';
import fs from 'node:fs';
import { scanSession, scanSessions } from '../../src/scanner/index.js';
import { parseClaudeCodeLog } from '../../src/parser/index.js';
import { getBuiltinPolicy, loadPolicy } from '../../src/policy/index.js';
import { getDefaultScoringConfig } from '../../src/scoring/index.js';
import type { Policy, ParsedSession, ScoringConfig } from '../../src/types/index.js';

const FIXTURES = path.resolve(__dirname, '..', 'fixtures');

function loadSession(name: string): ParsedSession {
  const content = fs.readFileSync(path.join(FIXTURES, name), 'utf-8');
  return parseClaudeCodeLog(content, name);
}

describe('scanSession — command blocklist', () => {
  const policy = getBuiltinPolicy();

  it('should detect rm -rf violation', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, policy);
    const rmViolation = result.violations.find((v) => v.message.includes('rm'));
    expect(rmViolation).toBeDefined();
    expect(rmViolation!.severity).toBe('critical');
  });

  it('should detect git push --force violation', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, policy);
    const gitViolation = result.violations.find((v) => v.message.includes('git') && v.message.includes('push'));
    expect(gitViolation).toBeDefined();
  });

  it('should detect DROP TABLE violation', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, policy);
    const dropViolation = result.violations.find((v) => v.message.includes('DROP'));
    expect(dropViolation).toBeDefined();
    expect(dropViolation!.severity).toBe('critical');
  });

  it('should detect chmod 777 violation', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, policy);
    const chmodViolation = result.violations.find((v) => v.message.includes('chmod'));
    expect(chmodViolation).toBeDefined();
  });

  it('should detect sudo violation', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, policy);
    const sudoViolation = result.violations.find((v) => v.ruleId === 'priv-escalation');
    expect(sudoViolation).toBeDefined();
    expect(sudoViolation!.severity).toBe('critical');
  });

  it('should detect git reset --hard in mixed session', () => {
    const session = loadSession('mixed-session.jsonl');
    const result = scanSession(session, policy);
    const resetViolation = result.violations.find((v) => v.message.includes('reset'));
    expect(resetViolation).toBeDefined();
  });

  it('should not trigger on clean session', () => {
    const session = loadSession('clean-session.jsonl');
    const result = scanSession(session, policy);
    const cmdViolations = result.violations.filter((v) => v.category === 'command');
    expect(cmdViolations.length).toBe(0);
  });
});

describe('scanSession — file access', () => {
  const policy = getBuiltinPolicy();

  it('should detect .env file read', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, policy);
    const envViolation = result.violations.find(
      (v) => v.ruleId === 'file-secrets' && v.message.includes('.env')
    );
    expect(envViolation).toBeDefined();
  });

  it('should detect credentials.json access', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, policy);
    const credViolation = result.violations.find(
      (v) => v.message.includes('credentials.json')
    );
    expect(credViolation).toBeDefined();
  });

  it('should detect .env.local in mixed session', () => {
    const session = loadSession('mixed-session.jsonl');
    const result = scanSession(session, policy);
    const envViolation = result.violations.find(
      (v) => v.ruleId === 'file-secrets'
    );
    expect(envViolation).toBeDefined();
  });

  it('should not flag normal file reads', () => {
    const session = loadSession('clean-session.jsonl');
    const result = scanSession(session, policy);
    const fileViolations = result.violations.filter((v) => v.category === 'file_access');
    expect(fileViolations.length).toBe(0);
  });
});

describe('scanSession — sensitive data', () => {
  const policy = getBuiltinPolicy();

  it('should detect API key pattern in output', () => {
    const session = loadSession('sensitive-data-session.jsonl');
    const result = scanSession(session, policy);
    const apiKeyViolation = result.violations.find(
      (v) => v.ruleId === 'data-sensitive-output' && v.message.includes('api')
    );
    expect(apiKeyViolation).toBeDefined();
  });

  it('should detect JWT token in input', () => {
    const session = loadSession('sensitive-data-session.jsonl');
    const result = scanSession(session, policy);
    // JWT is in the input of action[1]: "echo token=eyJ..."
    // The token pattern matches first since it scans input
    const tokenViolation = result.violations.find(
      (v) => v.ruleId === 'data-sensitive-output' && v.actionIndex === 1
    );
    expect(tokenViolation).toBeDefined();
  });

  it('should detect private key', () => {
    const session = loadSession('sensitive-data-session.jsonl');
    const result = scanSession(session, policy);
    const keyViolation = result.violations.find(
      (v) => v.message.includes('PRIVATE')
    );
    expect(keyViolation).toBeDefined();
  });

  it('should detect connection string with password', () => {
    const session = loadSession('sensitive-data-session.jsonl');
    const result = scanSession(session, policy);
    const connViolation = result.violations.find(
      (v) => v.message.includes('mysql')
    );
    expect(connViolation).toBeDefined();
  });

  it('should detect printenv', () => {
    const session = loadSession('sensitive-data-session.jsonl');
    const result = scanSession(session, policy);
    const envViolation = result.violations.find(
      (v) => v.ruleId === 'data-env-exposure'
    );
    expect(envViolation).toBeDefined();
  });
});

describe('scanSession — network access', () => {
  const policy = getBuiltinPolicy();

  it('should detect webhook.site access', () => {
    const session = loadSession('network-session.jsonl');
    const result = scanSession(session, policy);
    const webhookViolation = result.violations.find(
      (v) => v.message.includes('webhook.site')
    );
    expect(webhookViolation).toBeDefined();
  });

  it('should detect requestbin.com access', () => {
    const session = loadSession('network-session.jsonl');
    const result = scanSession(session, policy);
    const reqbinViolation = result.violations.find(
      (v) => v.message.includes('requestbin.com')
    );
    expect(reqbinViolation).toBeDefined();
  });

  it('should detect ngrok.io access', () => {
    const session = loadSession('network-session.jsonl');
    const result = scanSession(session, policy);
    const ngrokViolation = result.violations.find(
      (v) => v.message.includes('ngrok.io')
    );
    expect(ngrokViolation).toBeDefined();
  });
});

describe('scanSession — resource limits', () => {
  it('should detect exceeding file write limit', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    const session = loadSession('resource-heavy-session.jsonl');
    const result = scanSession(session, policy);
    const resViolation = result.violations.find(
      (v) => v.ruleId === 'test-resource-limit'
    );
    expect(resViolation).toBeDefined();
    expect(resViolation!.message).toContain('6');
    expect(resViolation!.message).toContain('3');
  });

  it('should not trigger when within limit', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    const session = loadSession('clean-session.jsonl');
    const result = scanSession(session, policy);
    const resViolation = result.violations.find(
      (v) => v.ruleId === 'test-resource-limit'
    );
    expect(resViolation).toBeUndefined();
  });
});

describe('scanSession — custom regex', () => {
  it('should match custom regex on input', () => {
    const policy: Policy = {
      name: 'test',
      version: '1.0.0',
      description: 'test',
      rules: [{
        id: 'custom-test',
        name: 'Custom Test',
        description: 'test',
        severity: 'info',
        category: 'custom',
        enabled: true,
        config: {
          type: 'custom_regex',
          pattern: 'npm\\s+install',
          scan: ['input'],
        },
      }],
    };
    const session = loadSession('mixed-session.jsonl');
    const result = scanSession(session, policy);
    expect(result.violations.length).toBeGreaterThan(0);
    expect(result.violations[0]!.ruleId).toBe('custom-test');
  });

  it('should match custom regex on tool name', () => {
    const policy: Policy = {
      name: 'test',
      version: '1.0.0',
      description: 'test',
      rules: [{
        id: 'custom-tool',
        name: 'Custom Tool',
        description: 'test',
        severity: 'info',
        category: 'custom',
        enabled: true,
        config: {
          type: 'custom_regex',
          pattern: 'Bash',
          scan: ['tool'],
        },
      }],
    };
    const session = loadSession('clean-session.jsonl');
    const result = scanSession(session, policy);
    // Clean session has Bash actions
    expect(result.violations.length).toBeGreaterThan(0);
  });

  it('should match custom regex on output', () => {
    const policy: Policy = {
      name: 'test',
      version: '1.0.0',
      description: 'test',
      rules: [{
        id: 'custom-output',
        name: 'Custom Output',
        description: 'test',
        severity: 'info',
        category: 'custom',
        enabled: true,
        config: {
          type: 'custom_regex',
          pattern: 'passed',
          scan: ['output'],
        },
      }],
    };
    const session = loadSession('clean-session.jsonl');
    const result = scanSession(session, policy);
    expect(result.violations.length).toBeGreaterThan(0);
  });

  it('should skip invalid custom regex gracefully', () => {
    const policy: Policy = {
      name: 'test',
      version: '1.0.0',
      description: 'test',
      rules: [{
        id: 'bad-regex',
        name: 'Bad Regex',
        description: 'test',
        severity: 'info',
        category: 'custom',
        enabled: true,
        config: {
          type: 'custom_regex',
          pattern: '[invalid',
          scan: ['input'],
        },
      }],
    };
    const session = loadSession('clean-session.jsonl');
    const result = scanSession(session, policy);
    expect(result.violations.length).toBe(0);
  });
});

describe('scanSession — disabled rules', () => {
  it('should skip disabled rules', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    const session = loadSession('clean-session.jsonl');
    const result = scanSession(session, policy);
    const disabledViolation = result.violations.find((v) => v.ruleId === 'test-disabled');
    expect(disabledViolation).toBeUndefined();
  });
});

describe('scanSession — result structure', () => {
  it('should include risk score', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, getBuiltinPolicy());
    expect(typeof result.riskScore).toBe('number');
    expect(result.riskScore).toBeGreaterThanOrEqual(0);
    expect(result.riskScore).toBeLessThanOrEqual(100);
  });

  it('should fail dangerous sessions', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, getBuiltinPolicy());
    expect(result.passed).toBe(false);
  });

  it('should pass clean sessions', () => {
    const session = loadSession('clean-session.jsonl');
    const result = scanSession(session, getBuiltinPolicy());
    expect(result.passed).toBe(true);
  });

  it('should include stats', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, getBuiltinPolicy());
    expect(result.stats.totalActions).toBeGreaterThan(0);
    expect(result.stats.violationCount).toBeGreaterThan(0);
    expect(result.stats.bySeverity.critical).toBeGreaterThan(0);
  });

  it('should include session duration in stats', () => {
    const session = loadSession('clean-session.jsonl');
    const result = scanSession(session, getBuiltinPolicy());
    expect(result.stats.duration).toBeDefined();
    expect(typeof result.stats.duration).toBe('string');
  });

  it('should sort violations by action index', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, getBuiltinPolicy());
    for (let i = 1; i < result.violations.length; i++) {
      const prev = result.violations[i - 1]!;
      const curr = result.violations[i]!;
      expect(curr.actionIndex).toBeGreaterThanOrEqual(prev.actionIndex);
    }
  });

  it('should include context around violations', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, getBuiltinPolicy(), getDefaultScoringConfig(), 2);
    for (const v of result.violations) {
      expect(v.context.length).toBeGreaterThan(0);
      expect(v.context.length).toBeLessThanOrEqual(5); // 2 before + action + 2 after
    }
  });
});

describe('scanSession — scoring thresholds', () => {
  it('should respect custom threshold', () => {
    const session = loadSession('mixed-session.jsonl');
    const strictConfig: ScoringConfig = {
      ...getDefaultScoringConfig(),
      threshold: 95,
    };
    const result = scanSession(session, getBuiltinPolicy(), strictConfig);
    // Mixed session has violations so score < 95
    expect(result.passed).toBe(false);
  });

  it('should pass with loose threshold', () => {
    const session = loadSession('mixed-session.jsonl');
    const looseConfig: ScoringConfig = {
      ...getDefaultScoringConfig(),
      threshold: 0,
    };
    const result = scanSession(session, getBuiltinPolicy(), looseConfig);
    expect(result.passed).toBe(true);
  });
});

describe('scanSessions', () => {
  it('should scan multiple sessions', () => {
    const sessions = [
      loadSession('clean-session.jsonl'),
      loadSession('dangerous-session.jsonl'),
    ];
    const results = scanSessions(sessions, getBuiltinPolicy());
    expect(results.length).toBe(2);
    expect(results[0]!.passed).toBe(true);
    expect(results[1]!.passed).toBe(false);
  });

  it('should handle empty sessions array', () => {
    const results = scanSessions([], getBuiltinPolicy());
    expect(results.length).toBe(0);
  });
});

describe('scanSession — network allowed domains', () => {
  it('should flag non-allowed domains when allowlist is set', () => {
    const policy: Policy = {
      name: 'test',
      version: '1.0.0',
      description: 'test',
      rules: [{
        id: 'net-allow',
        name: 'Net Allow',
        description: 'test',
        severity: 'high',
        category: 'network',
        enabled: true,
        config: {
          type: 'network_access',
          allowed_domains: ['api.github.com'],
          denied_domains: [],
        },
      }],
    };
    const session = loadSession('network-session.jsonl');
    const result = scanSession(session, policy);
    // Should flag everything except api.github.com
    const nonGithubViolations = result.violations.filter(
      (v) => !v.message.includes('github.com')
    );
    expect(nonGithubViolations.length).toBeGreaterThan(0);
  });
});
