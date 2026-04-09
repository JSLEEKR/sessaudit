import fs from 'node:fs';
import path from 'node:path';
import YAML from 'js-yaml';
import {
  type Policy,
  type PolicyRule,
  type Severity,
  type PolicyCategory,
  type RuleConfig,
  SEVERITY_ORDER,
} from '../types/index.js';
import { getBuiltinPolicy } from './builtin-policies.js';

const VALID_SEVERITIES = new Set<string>(['critical', 'high', 'medium', 'low', 'info']);
const VALID_CATEGORIES = new Set<string>([
  'command',
  'file_access',
  'network',
  'resource',
  'sensitive_data',
  'privilege',
  'custom',
]);
const VALID_CONFIG_TYPES = new Set<string>([
  'command_blocklist',
  'file_access',
  'network_access',
  'resource_limit',
  'sensitive_data',
  'custom_regex',
]);

interface ValidationError {
  path: string;
  message: string;
}

/**
 * Load a policy from a YAML file path.
 */
export function loadPolicy(filePath: string): Policy {
  const resolved = path.resolve(filePath);
  let content: string;
  try {
    content = fs.readFileSync(resolved, 'utf-8');
  } catch (err) {
    throw new Error(`Failed to read policy file: ${resolved} — ${(err as Error).message}`);
  }
  return parsePolicyYaml(content);
}

/**
 * Parse a policy from a YAML string.
 */
export function parsePolicyYaml(yamlContent: string): Policy {
  let parsed: unknown;
  try {
    parsed = YAML.load(yamlContent);
  } catch (err) {
    throw new Error(`Invalid YAML: ${(err as Error).message}`);
  }

  if (typeof parsed !== 'object' || parsed === null) {
    throw new Error('Policy must be a YAML object');
  }

  const obj = parsed as Record<string, unknown>;
  const policy: Policy = {
    name: String(obj['name'] ?? 'unnamed'),
    version: String(obj['version'] ?? '1.0.0'),
    description: String(obj['description'] ?? ''),
    rules: [],
  };

  const rawRules = obj['rules'];
  if (!Array.isArray(rawRules)) {
    throw new Error('Policy must have a "rules" array');
  }

  for (let i = 0; i < rawRules.length; i++) {
    const raw = rawRules[i] as Record<string, unknown>;
    const rule = parseRule(raw, i);
    policy.rules.push(rule);
  }

  return policy;
}

function parseRule(raw: Record<string, unknown>, index: number): PolicyRule {
  const id = String(raw['id'] ?? `rule-${index}`);
  const name = String(raw['name'] ?? id);
  const description = String(raw['description'] ?? '');
  const severity = String(raw['severity'] ?? 'medium').toLowerCase();
  const category = String(raw['category'] ?? 'custom').toLowerCase();
  const enabled = raw['enabled'] !== false;

  if (!VALID_SEVERITIES.has(severity)) {
    throw new Error(`Rule "${id}": invalid severity "${severity}". Must be one of: ${[...VALID_SEVERITIES].join(', ')}`);
  }

  if (!VALID_CATEGORIES.has(category)) {
    throw new Error(`Rule "${id}": invalid category "${category}". Must be one of: ${[...VALID_CATEGORIES].join(', ')}`);
  }

  const configRaw = raw['config'] as Record<string, unknown> | undefined;
  if (!configRaw || typeof configRaw !== 'object') {
    throw new Error(`Rule "${id}": missing "config" object`);
  }

  const config = parseRuleConfig(configRaw, id);

  return {
    id,
    name,
    description,
    severity: severity as Severity,
    category: category as PolicyCategory,
    enabled,
    config,
  };
}

function parseRuleConfig(raw: Record<string, unknown>, ruleId: string): RuleConfig {
  const type = String(raw['type'] ?? '');
  if (!VALID_CONFIG_TYPES.has(type)) {
    throw new Error(
      `Rule "${ruleId}": invalid config type "${type}". Must be one of: ${[...VALID_CONFIG_TYPES].join(', ')}`
    );
  }

  switch (type) {
    case 'command_blocklist':
      return {
        type: 'command_blocklist',
        patterns: ensureStringArray(raw['patterns'], `${ruleId}.config.patterns`),
        regex: raw['regex'] === true,
      };
    case 'file_access':
      return {
        type: 'file_access',
        blocked_patterns: ensureStringArray(raw['blocked_patterns'], `${ruleId}.config.blocked_patterns`),
        operations: ensureStringArray(raw['operations'], `${ruleId}.config.operations`) as Array<'read' | 'write'>,
      };
    case 'network_access':
      return {
        type: 'network_access',
        allowed_domains: ensureStringArray(raw['allowed_domains'] ?? [], `${ruleId}.config.allowed_domains`),
        denied_domains: ensureStringArray(raw['denied_domains'] ?? [], `${ruleId}.config.denied_domains`),
      };
    case 'resource_limit':
      return {
        type: 'resource_limit',
        resource: String(raw['resource'] ?? 'total_actions') as 'file_writes' | 'file_reads' | 'commands' | 'total_actions',
        max_count: Number(raw['max_count'] ?? 100),
      };
    case 'sensitive_data':
      return {
        type: 'sensitive_data',
        patterns: ensureStringArray(raw['patterns'], `${ruleId}.config.patterns`),
        scan: ensureStringArray(raw['scan'] ?? ['input', 'output'], `${ruleId}.config.scan`) as Array<'input' | 'output'>,
      };
    case 'custom_regex':
      return {
        type: 'custom_regex',
        pattern: String(raw['pattern'] ?? ''),
        scan: ensureStringArray(raw['scan'] ?? ['input', 'output', 'tool'], `${ruleId}.config.scan`) as Array<'input' | 'output' | 'tool'>,
      };
    default:
      throw new Error(`Rule "${ruleId}": unknown config type "${type}"`);
  }
}

function ensureStringArray(value: unknown, path: string): string[] {
  if (!Array.isArray(value)) {
    throw new Error(`${path} must be an array`);
  }
  return value.map((item) => String(item));
}

/**
 * Validate a policy and return errors (empty = valid).
 */
export function validatePolicy(policy: Policy): ValidationError[] {
  const errors: ValidationError[] = [];
  const seenIds = new Set<string>();

  if (!policy.name || policy.name.trim().length === 0) {
    errors.push({ path: 'name', message: 'Policy name is required' });
  }

  if (!Array.isArray(policy.rules)) {
    errors.push({ path: 'rules', message: 'Rules must be an array' });
    return errors;
  }

  for (let i = 0; i < policy.rules.length; i++) {
    const rule = policy.rules[i]!;
    const prefix = `rules[${i}]`;

    if (seenIds.has(rule.id)) {
      errors.push({ path: `${prefix}.id`, message: `Duplicate rule ID: ${rule.id}` });
    }
    seenIds.add(rule.id);

    if (!VALID_SEVERITIES.has(rule.severity)) {
      errors.push({ path: `${prefix}.severity`, message: `Invalid severity: ${rule.severity}` });
    }

    if (!VALID_CATEGORIES.has(rule.category)) {
      errors.push({ path: `${prefix}.category`, message: `Invalid category: ${rule.category}` });
    }

    // Validate regex patterns compile
    if (rule.config.type === 'command_blocklist' && rule.config.regex) {
      for (const pattern of rule.config.patterns) {
        try {
          new RegExp(pattern, 'i');
        } catch {
          errors.push({
            path: `${prefix}.config.patterns`,
            message: `Invalid regex pattern: ${pattern}`,
          });
        }
      }
    }

    if (rule.config.type === 'sensitive_data') {
      for (const pattern of rule.config.patterns) {
        try {
          new RegExp(pattern, 'i');
        } catch {
          errors.push({
            path: `${prefix}.config.patterns`,
            message: `Invalid regex pattern: ${pattern}`,
          });
        }
      }
    }

    if (rule.config.type === 'custom_regex') {
      try {
        new RegExp(rule.config.pattern, 'i');
      } catch {
        errors.push({
          path: `${prefix}.config.pattern`,
          message: `Invalid regex pattern: ${rule.config.pattern}`,
        });
      }
    }

    if (rule.config.type === 'resource_limit' && rule.config.max_count <= 0) {
      errors.push({
        path: `${prefix}.config.max_count`,
        message: 'max_count must be a positive number',
      });
    }
  }

  return errors;
}

/**
 * Create a default policy file content.
 */
export function createDefaultPolicy(): Policy {
  return getBuiltinPolicy();
}

/**
 * Serialize a policy to YAML.
 */
export function policyToYaml(policy: Policy): string {
  // We need to ensure consistent output, so manually structure it
  const obj = {
    name: policy.name,
    version: policy.version,
    description: policy.description,
    rules: policy.rules.map((rule) => ({
      id: rule.id,
      name: rule.name,
      description: rule.description,
      severity: rule.severity,
      category: rule.category,
      enabled: rule.enabled,
      config: rule.config,
    })),
  };

  return YAML.dump(obj, {
    indent: 2,
    lineWidth: 120,
    noRefs: true,
    sortKeys: false,
  });
}

// Re-export for convenience
export { SEVERITY_ORDER };
