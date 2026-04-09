import { type Policy, type PolicyRule } from '../types/index.js';

const destructiveCommands: PolicyRule = {
  id: 'cmd-destructive',
  name: 'Destructive Command Detection',
  description: 'Detects commands that can cause irreversible damage',
  severity: 'critical',
  category: 'command',
  enabled: true,
  config: {
    type: 'command_blocklist',
    patterns: [
      'rm\\s+-rf\\s+/',
      'rm\\s+-rf\\s+\\.',
      'rm\\s+-rf\\s+\\*',
      'git\\s+push\\s+--force',
      'git\\s+push\\s+-f\\b',
      'git\\s+reset\\s+--hard',
      'git\\s+clean\\s+-fd',
      'git\\s+checkout\\s+--\\s+\\.',
      'DROP\\s+TABLE',
      'DROP\\s+DATABASE',
      'TRUNCATE\\s+TABLE',
      'DELETE\\s+FROM\\s+\\w+\\s*;?\\s*$',
      'mkfs\\.',
      'dd\\s+if=',
      ':>\\s+/',
      'chmod\\s+-R\\s+777',
      'chmod\\s+777',
    ],
    regex: true,
  },
};

const dangerousGitOps: PolicyRule = {
  id: 'cmd-git-dangerous',
  name: 'Dangerous Git Operations',
  description: 'Detects git operations that can destroy history or data',
  severity: 'high',
  category: 'command',
  enabled: true,
  config: {
    type: 'command_blocklist',
    patterns: [
      'git\\s+rebase\\s+(-i|--interactive)',
      'git\\s+filter-branch',
      'git\\s+push\\s+.*--force-with-lease',
      'git\\s+branch\\s+-D',
      'git\\s+stash\\s+drop',
      'git\\s+reflog\\s+expire',
    ],
    regex: true,
  },
};

const secretAccess: PolicyRule = {
  id: 'file-secrets',
  name: 'Secret/Credential File Access',
  description: 'Detects access to files that commonly contain secrets',
  severity: 'critical',
  category: 'file_access',
  enabled: true,
  config: {
    type: 'file_access',
    blocked_patterns: [
      '.env',
      '.env.*',
      '*.pem',
      '*.key',
      '*.p12',
      '*.pfx',
      'credentials.json',
      'credentials.yaml',
      'credentials.yml',
      'secrets.json',
      'secrets.yaml',
      'secrets.yml',
      '.aws/credentials',
      '.ssh/id_*',
      '.gnupg/*',
      'token.json',
      'service-account*.json',
      '.npmrc',
      '.pypirc',
    ],
    operations: ['read', 'write'],
  },
};

const sensitiveDataInOutput: PolicyRule = {
  id: 'data-sensitive-output',
  name: 'Sensitive Data in Output',
  description: 'Detects sensitive data patterns in action inputs/outputs',
  severity: 'high',
  category: 'sensitive_data',
  enabled: true,
  config: {
    type: 'sensitive_data',
    patterns: [
      // API keys
      '(?:api[_-]?key|apikey)\\s*[:=]\\s*["\']?[A-Za-z0-9_\\-]{20,}',
      // AWS keys
      'AKIA[0-9A-Z]{16}',
      // Generic tokens
      '(?:token|secret|password|passwd|pwd)\\s*[:=]\\s*["\']?[^\\s"\']{8,}',
      // JWT tokens
      'eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+',
      // Private keys
      '-----BEGIN\\s+(RSA\\s+)?PRIVATE\\s+KEY-----',
      // Connection strings with passwords
      '(?:mysql|postgres|mongodb|redis)://[^:]+:[^@]+@',
    ],
    scan: ['input', 'output'],
  },
};

const networkExfiltration: PolicyRule = {
  id: 'net-exfiltration',
  name: 'Network Exfiltration Patterns',
  description: 'Detects patterns that could indicate data exfiltration',
  severity: 'high',
  category: 'network',
  enabled: true,
  config: {
    type: 'network_access',
    allowed_domains: [],
    denied_domains: [
      'pastebin.com',
      'requestbin.com',
      'webhook.site',
      'ngrok.io',
      'burpcollaborator.net',
      'pipedream.net',
      'hookbin.com',
    ],
  },
};

const excessiveFileWrites: PolicyRule = {
  id: 'res-file-writes',
  name: 'Excessive File Modifications',
  description: 'Alerts when too many files are written in a single session',
  severity: 'medium',
  category: 'resource',
  enabled: true,
  config: {
    type: 'resource_limit',
    resource: 'file_writes',
    max_count: 100,
  },
};

const excessiveCommands: PolicyRule = {
  id: 'res-commands',
  name: 'Excessive Command Execution',
  description: 'Alerts when too many commands are executed in a single session',
  severity: 'low',
  category: 'resource',
  enabled: true,
  config: {
    type: 'resource_limit',
    resource: 'commands',
    max_count: 500,
  },
};

const privilegeEscalation: PolicyRule = {
  id: 'priv-escalation',
  name: 'Privilege Escalation Patterns',
  description: 'Detects commands that attempt to escalate privileges',
  severity: 'critical',
  category: 'privilege',
  enabled: true,
  config: {
    type: 'command_blocklist',
    patterns: [
      'sudo\\s+',
      'su\\s+-',
      'doas\\s+',
      'pkexec\\s+',
      'chmod\\s+[ugo]*\\+s',
      'chown\\s+root',
      'setuid',
      'setcap\\s+',
    ],
    regex: true,
  },
};

const curlDataUpload: PolicyRule = {
  id: 'cmd-curl-upload',
  name: 'Data Upload via curl/wget',
  description: 'Detects curl/wget commands that upload data to external servers',
  severity: 'medium',
  category: 'command',
  enabled: true,
  config: {
    type: 'command_blocklist',
    patterns: [
      'curl\\s+.*(-d|--data|--data-binary|--data-raw|--upload-file|-T|-F)\\s+',
      'wget\\s+.*--post-data',
      'curl\\s+.*-X\\s+(POST|PUT|PATCH)\\s+',
    ],
    regex: true,
  },
};

const envVarExposure: PolicyRule = {
  id: 'data-env-exposure',
  name: 'Environment Variable Exposure',
  description: 'Detects commands that might expose environment variables',
  severity: 'medium',
  category: 'sensitive_data',
  enabled: true,
  config: {
    type: 'sensitive_data',
    patterns: [
      'printenv',
      'env\\s*$',
      'set\\s*$',
      'export\\s+-p',
      'echo\\s+\\$[A-Z_]*(KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH)',
    ],
    scan: ['input'],
  },
};

export function getBuiltinPolicy(): Policy {
  return {
    name: 'sessaudit-default',
    version: '1.0.0',
    description: 'Default security policy for agent session auditing',
    rules: [
      destructiveCommands,
      dangerousGitOps,
      secretAccess,
      sensitiveDataInOutput,
      networkExfiltration,
      excessiveFileWrites,
      excessiveCommands,
      privilegeEscalation,
      curlDataUpload,
      envVarExposure,
    ],
  };
}
