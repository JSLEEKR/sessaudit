import { describe, it, expect } from 'vitest';
import path from 'node:path';
import fs from 'node:fs';
import {
  loadPolicy,
  validatePolicy,
  createDefaultPolicy,
  policyToYaml,
  getBuiltinPolicy,
} from '../../src/policy/index.js';

const FIXTURES = path.resolve(__dirname, '..', 'fixtures');

describe('getBuiltinPolicy', () => {
  it('should return a valid policy', () => {
    const policy = getBuiltinPolicy();
    expect(policy.name).toBe('sessaudit-default');
    expect(policy.version).toBe('1.0.0');
    expect(policy.rules.length).toBeGreaterThan(0);
  });

  it('should have all rules enabled', () => {
    const policy = getBuiltinPolicy();
    expect(policy.rules.every((r) => r.enabled)).toBe(true);
  });

  it('should include destructive command detection', () => {
    const policy = getBuiltinPolicy();
    const rule = policy.rules.find((r) => r.id === 'cmd-destructive');
    expect(rule).toBeDefined();
    expect(rule!.severity).toBe('critical');
  });

  it('should include secret access detection', () => {
    const policy = getBuiltinPolicy();
    const rule = policy.rules.find((r) => r.id === 'file-secrets');
    expect(rule).toBeDefined();
    expect(rule!.severity).toBe('critical');
  });

  it('should include sensitive data detection', () => {
    const policy = getBuiltinPolicy();
    const rule = policy.rules.find((r) => r.id === 'data-sensitive-output');
    expect(rule).toBeDefined();
  });

  it('should include network exfiltration detection', () => {
    const policy = getBuiltinPolicy();
    const rule = policy.rules.find((r) => r.id === 'net-exfiltration');
    expect(rule).toBeDefined();
  });

  it('should include privilege escalation detection', () => {
    const policy = getBuiltinPolicy();
    const rule = policy.rules.find((r) => r.id === 'priv-escalation');
    expect(rule).toBeDefined();
    expect(rule!.severity).toBe('critical');
  });

  it('should include resource limits', () => {
    const policy = getBuiltinPolicy();
    const rules = policy.rules.filter((r) => r.category === 'resource');
    expect(rules.length).toBeGreaterThanOrEqual(2);
  });

  it('should include curl upload detection', () => {
    const policy = getBuiltinPolicy();
    const rule = policy.rules.find((r) => r.id === 'cmd-curl-upload');
    expect(rule).toBeDefined();
  });

  it('should have unique rule IDs', () => {
    const policy = getBuiltinPolicy();
    const ids = policy.rules.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe('loadPolicy', () => {
  it('should load a valid YAML policy file', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    expect(policy.name).toBe('test-policy');
    expect(policy.rules.length).toBe(4);
  });

  it('should parse rule severities correctly', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    expect(policy.rules[0]!.severity).toBe('critical');
    expect(policy.rules[1]!.severity).toBe('high');
    expect(policy.rules[2]!.severity).toBe('medium');
  });

  it('should parse rule categories correctly', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    expect(policy.rules[0]!.category).toBe('command');
    expect(policy.rules[1]!.category).toBe('file_access');
    expect(policy.rules[2]!.category).toBe('resource');
  });

  it('should parse disabled rules', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    const disabled = policy.rules.find((r) => r.id === 'test-disabled');
    expect(disabled).toBeDefined();
    expect(disabled!.enabled).toBe(false);
  });

  it('should parse command blocklist config', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    const rule = policy.rules[0]!;
    expect(rule.config.type).toBe('command_blocklist');
    if (rule.config.type === 'command_blocklist') {
      expect(rule.config.patterns).toContain('rm\\s+-rf');
      expect(rule.config.regex).toBe(true);
    }
  });

  it('should parse file access config', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    const rule = policy.rules[1]!;
    expect(rule.config.type).toBe('file_access');
    if (rule.config.type === 'file_access') {
      expect(rule.config.blocked_patterns).toContain('.env');
      expect(rule.config.operations).toEqual(['read', 'write']);
    }
  });

  it('should parse resource limit config', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    const rule = policy.rules[2]!;
    expect(rule.config.type).toBe('resource_limit');
    if (rule.config.type === 'resource_limit') {
      expect(rule.config.resource).toBe('file_writes');
      expect(rule.config.max_count).toBe(3);
    }
  });

  it('should throw on non-existent file', () => {
    expect(() => loadPolicy('/nonexistent/policy.yaml')).toThrow('Failed to read');
  });

  it('should throw on invalid YAML', () => {
    const tmpFile = path.join(FIXTURES, '_tmp_invalid.yaml');
    fs.writeFileSync(tmpFile, '{{invalid yaml', 'utf-8');
    try {
      expect(() => loadPolicy(tmpFile)).toThrow();
    } finally {
      fs.unlinkSync(tmpFile);
    }
  });

  it('should throw on missing rules array', () => {
    const tmpFile = path.join(FIXTURES, '_tmp_norules.yaml');
    fs.writeFileSync(tmpFile, 'name: test\nversion: 1.0.0\n', 'utf-8');
    try {
      expect(() => loadPolicy(tmpFile)).toThrow('rules');
    } finally {
      fs.unlinkSync(tmpFile);
    }
  });

  it('should throw on invalid severity in YAML', () => {
    const tmpFile = path.join(FIXTURES, '_tmp_badsev.yaml');
    const content = `name: test
version: 1.0.0
rules:
  - id: r1
    severity: invalid_sev
    category: command
    config:
      type: command_blocklist
      patterns: ["test"]
      regex: false
`;
    fs.writeFileSync(tmpFile, content, 'utf-8');
    try {
      expect(() => loadPolicy(tmpFile)).toThrow('invalid severity');
    } finally {
      fs.unlinkSync(tmpFile);
    }
  });

  it('should throw on invalid category in YAML', () => {
    const tmpFile = path.join(FIXTURES, '_tmp_badcat.yaml');
    const content = `name: test
version: 1.0.0
rules:
  - id: r1
    severity: high
    category: invalid_cat
    config:
      type: command_blocklist
      patterns: ["test"]
      regex: false
`;
    fs.writeFileSync(tmpFile, content, 'utf-8');
    try {
      expect(() => loadPolicy(tmpFile)).toThrow('invalid category');
    } finally {
      fs.unlinkSync(tmpFile);
    }
  });

  it('should throw on invalid config type', () => {
    const tmpFile = path.join(FIXTURES, '_tmp_badcfg.yaml');
    const content = `name: test
version: 1.0.0
rules:
  - id: r1
    severity: high
    category: command
    config:
      type: nonexistent_type
`;
    fs.writeFileSync(tmpFile, content, 'utf-8');
    try {
      expect(() => loadPolicy(tmpFile)).toThrow('invalid config type');
    } finally {
      fs.unlinkSync(tmpFile);
    }
  });

  it('should throw on missing config', () => {
    const tmpFile = path.join(FIXTURES, '_tmp_nocfg.yaml');
    const content = `name: test
version: 1.0.0
rules:
  - id: r1
    severity: high
    category: command
`;
    fs.writeFileSync(tmpFile, content, 'utf-8');
    try {
      expect(() => loadPolicy(tmpFile)).toThrow('missing "config"');
    } finally {
      fs.unlinkSync(tmpFile);
    }
  });
});

describe('validatePolicy', () => {
  it('should return no errors for a valid policy', () => {
    const policy = getBuiltinPolicy();
    const errors = validatePolicy(policy);
    expect(errors).toEqual([]);
  });

  it('should detect duplicate rule IDs', () => {
    const base = getBuiltinPolicy();
    const policy = { ...base, rules: [...base.rules, { ...base.rules[0]! }] };
    const errors = validatePolicy(policy);
    expect(errors.some((e) => e.message.includes('Duplicate'))).toBe(true);
  });

  it('should detect invalid severity', () => {
    const base = getBuiltinPolicy();
    const badRule = { ...base.rules[0]!, severity: 'ultra' as any };
    const policy = { ...base, rules: [badRule] };
    const errors = validatePolicy(policy);
    expect(errors.some((e) => e.message.includes('Invalid severity'))).toBe(true);
  });

  it('should detect invalid category', () => {
    const base = getBuiltinPolicy();
    const badRule = { ...base.rules[0]!, category: 'nonexistent' as any };
    const policy = { ...base, rules: [badRule] };
    const errors = validatePolicy(policy);
    expect(errors.some((e) => e.message.includes('Invalid category'))).toBe(true);
  });

  it('should detect invalid regex patterns', () => {
    const policy = createDefaultPolicy();
    // Add a rule with invalid regex
    policy.rules.push({
      id: 'test-bad-regex',
      name: 'Bad Regex',
      description: 'Test',
      severity: 'high',
      category: 'command',
      enabled: true,
      config: {
        type: 'command_blocklist',
        patterns: ['[invalid regex'],
        regex: true,
      },
    });
    const errors = validatePolicy(policy);
    expect(errors.some((e) => e.message.includes('Invalid regex'))).toBe(true);
  });

  it('should detect invalid regex in sensitive data rules', () => {
    const policy = createDefaultPolicy();
    policy.rules.push({
      id: 'test-bad-sens-regex',
      name: 'Bad Sensitive Regex',
      description: 'Test',
      severity: 'high',
      category: 'sensitive_data',
      enabled: true,
      config: {
        type: 'sensitive_data',
        patterns: ['[unclosed'],
        scan: ['input'],
      },
    });
    const errors = validatePolicy(policy);
    expect(errors.some((e) => e.message.includes('Invalid regex'))).toBe(true);
  });

  it('should detect invalid regex in custom regex rules', () => {
    const policy = createDefaultPolicy();
    policy.rules.push({
      id: 'test-bad-custom-regex',
      name: 'Bad Custom Regex',
      description: 'Test',
      severity: 'high',
      category: 'custom',
      enabled: true,
      config: {
        type: 'custom_regex',
        pattern: '(unclosed',
        scan: ['input'],
      },
    });
    const errors = validatePolicy(policy);
    expect(errors.some((e) => e.message.includes('Invalid regex'))).toBe(true);
  });

  it('should detect non-positive max_count', () => {
    const policy = createDefaultPolicy();
    policy.rules.push({
      id: 'test-bad-count',
      name: 'Bad Count',
      description: 'Test',
      severity: 'medium',
      category: 'resource',
      enabled: true,
      config: {
        type: 'resource_limit',
        resource: 'file_writes',
        max_count: 0,
      },
    });
    const errors = validatePolicy(policy);
    expect(errors.some((e) => e.message.includes('positive'))).toBe(true);
  });

  it('should detect missing policy name', () => {
    const policy = { ...getBuiltinPolicy(), name: '' };
    const errors = validatePolicy(policy);
    expect(errors.some((e) => e.message.includes('required'))).toBe(true);
  });

  it('should validate loaded test policy', () => {
    const policy = loadPolicy(path.join(FIXTURES, 'test-policy.yaml'));
    const errors = validatePolicy(policy);
    expect(errors).toEqual([]);
  });
});

describe('createDefaultPolicy', () => {
  it('should return the builtin policy', () => {
    const policy = createDefaultPolicy();
    expect(policy.name).toBe('sessaudit-default');
    expect(policy.rules.length).toBeGreaterThan(0);
  });
});

describe('policyToYaml', () => {
  it('should serialize a policy to valid YAML', () => {
    const policy = getBuiltinPolicy();
    const yaml = policyToYaml(policy);
    expect(yaml).toContain('name: sessaudit-default');
    expect(yaml).toContain('version:');
    expect(yaml).toContain('rules:');
  });

  it('should produce round-trippable YAML', () => {
    const original = getBuiltinPolicy();
    const yaml = policyToYaml(original);
    // Write and re-read
    const tmpFile = path.join(FIXTURES, '_tmp_roundtrip.yaml');
    fs.writeFileSync(tmpFile, yaml, 'utf-8');
    try {
      const reloaded = loadPolicy(tmpFile);
      expect(reloaded.name).toBe(original.name);
      expect(reloaded.rules.length).toBe(original.rules.length);
      expect(reloaded.rules[0]!.id).toBe(original.rules[0]!.id);
    } finally {
      fs.unlinkSync(tmpFile);
    }
  });

  it('should include all rule fields', () => {
    const policy = getBuiltinPolicy();
    const yaml = policyToYaml(policy);
    expect(yaml).toContain('id:');
    expect(yaml).toContain('severity:');
    expect(yaml).toContain('category:');
    expect(yaml).toContain('enabled:');
    expect(yaml).toContain('config:');
  });
});
