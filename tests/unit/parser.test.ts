import { describe, it, expect } from 'vitest';
import path from 'node:path';
import fs from 'node:fs';
import {
  parseSessionFile,
  parseSessionString,
  detectFormat,
  parseClaudeCodeLog,
  parseGenericJsonLog,
} from '../../src/parser/index.js';

const FIXTURES = path.resolve(__dirname, '..', 'fixtures');

describe('detectFormat', () => {
  it('should detect Claude Code format from filename', () => {
    expect(detectFormat('{}', 'action_log.jsonl')).toBe('claude_code');
  });

  it('should detect Claude Code format from .jsonl extension', () => {
    expect(detectFormat('{"tool":"Bash"}', 'session.jsonl')).toBe('claude_code');
  });

  it('should detect generic JSON from .json extension', () => {
    expect(detectFormat('{}', 'session.json')).toBe('generic_json');
  });

  it('should detect generic JSON for files with type field in .json files', () => {
    expect(detectFormat('{"type":"command","tool":"shell"}', 'log.json')).toBe('generic_json');
  });

  it('should default JSONL to claude_code', () => {
    expect(detectFormat('invalid json', 'data.jsonl')).toBe('claude_code');
  });
});

describe('parseClaudeCodeLog', () => {
  it('should parse a valid JSONL log', () => {
    const content = fs.readFileSync(path.join(FIXTURES, 'clean-session.jsonl'), 'utf-8');
    const session = parseClaudeCodeLog(content, 'clean-session.jsonl');

    expect(session.agent).toBe('claude-code');
    expect(session.actions.length).toBe(6);
    expect(session.warnings.length).toBe(0);
  });

  it('should classify tool types correctly', () => {
    const content = fs.readFileSync(path.join(FIXTURES, 'clean-session.jsonl'), 'utf-8');
    const session = parseClaudeCodeLog(content, 'clean-session.jsonl');

    expect(session.actions[0]!.type).toBe('file_read'); // Read
    expect(session.actions[1]!.type).toBe('file_write'); // Edit
    expect(session.actions[2]!.type).toBe('bash'); // Bash
  });

  it('should handle malformed lines with warnings', () => {
    const content = fs.readFileSync(path.join(FIXTURES, 'malformed-session.jsonl'), 'utf-8');
    const session = parseClaudeCodeLog(content, 'malformed-session.jsonl');

    expect(session.actions.length).toBe(3);
    expect(session.warnings.length).toBe(2);
    expect(session.warnings[0]).toContain('Line 2');
  });

  it('should handle empty input', () => {
    const session = parseClaudeCodeLog('', 'empty.jsonl');
    expect(session.actions.length).toBe(0);
  });

  it('should sort actions by timestamp', () => {
    const content = [
      '{"timestamp":"2026-04-09T10:00:10Z","tool":"Bash","input":"second"}',
      '{"timestamp":"2026-04-09T10:00:00Z","tool":"Bash","input":"first"}',
    ].join('\n');

    const session = parseClaudeCodeLog(content, 'test.jsonl');
    expect(session.actions[0]!.input).toBe('first');
    expect(session.actions[1]!.input).toBe('second');
  });

  it('should handle entries with object input', () => {
    const content = '{"timestamp":"2026-04-09T10:00:00Z","tool":"Edit","input":{"file":"test.ts","old":"a","new":"b"}}';
    const session = parseClaudeCodeLog(content, 'test.jsonl');
    expect(session.actions[0]!.input).toContain('test.ts');
  });

  it('should handle entries with missing fields', () => {
    const content = '{"timestamp":"2026-04-09T10:00:00Z"}';
    const session = parseClaudeCodeLog(content, 'test.jsonl');
    expect(session.actions[0]!.tool).toBe('unknown');
    expect(session.actions[0]!.input).toBe('');
  });

  it('should use tool_name as fallback', () => {
    const content = '{"timestamp":"2026-04-09T10:00:00Z","tool_name":"Bash","input":"ls"}';
    const session = parseClaudeCodeLog(content, 'test.jsonl');
    expect(session.actions[0]!.tool).toBe('Bash');
  });

  it('should parse duration_ms', () => {
    const content = '{"timestamp":"2026-04-09T10:00:00Z","tool":"Bash","input":"ls","duration_ms":42}';
    const session = parseClaudeCodeLog(content, 'test.jsonl');
    expect(session.actions[0]!.durationMs).toBe(42);
  });

  it('should parse durationMs alias', () => {
    const content = '{"timestamp":"2026-04-09T10:00:00Z","tool":"Bash","input":"ls","durationMs":99}';
    const session = parseClaudeCodeLog(content, 'test.jsonl');
    expect(session.actions[0]!.durationMs).toBe(99);
  });

  it('should set session id from filename', () => {
    const session = parseClaudeCodeLog('{}', '/path/to/action_log.jsonl');
    expect(session.id).toBe('action_log');
  });

  it('should set source as resolved path', () => {
    const session = parseClaudeCodeLog('{}', 'relative/path.jsonl');
    expect(path.isAbsolute(session.source)).toBe(true);
  });
});

describe('parseGenericJsonLog', () => {
  it('should parse wrapper format with actions array', () => {
    const content = fs.readFileSync(path.join(FIXTURES, 'generic-session.json'), 'utf-8');
    const session = parseGenericJsonLog(content, 'generic-session.json');

    expect(session.id).toBe('test-generic-001');
    expect(session.agent).toBe('codex');
    expect(session.actions.length).toBe(4);
  });

  it('should classify action types from wrapper format', () => {
    const content = fs.readFileSync(path.join(FIXTURES, 'generic-session.json'), 'utf-8');
    const session = parseGenericJsonLog(content, 'generic-session.json');

    expect(session.actions[0]!.type).toBe('bash');    // command
    expect(session.actions[1]!.type).toBe('file_read');  // read
    expect(session.actions[2]!.type).toBe('file_write'); // write
    expect(session.actions[3]!.type).toBe('network');    // http
  });

  it('should use explicit start/end times', () => {
    const content = fs.readFileSync(path.join(FIXTURES, 'generic-session.json'), 'utf-8');
    const session = parseGenericJsonLog(content, 'generic-session.json');

    expect(session.startTime).toBe('2026-04-09T09:00:00Z');
    expect(session.endTime).toBe('2026-04-09T09:30:00Z');
  });

  it('should parse array of entries', () => {
    const content = JSON.stringify([
      { timestamp: '2026-04-09T10:00:00Z', type: 'command', tool: 'bash', input: 'ls' },
      { timestamp: '2026-04-09T10:00:05Z', type: 'read', tool: 'cat', input: '/file' },
    ]);
    const session = parseGenericJsonLog(content, 'test.json');
    expect(session.actions.length).toBe(2);
  });

  it('should fall back to JSONL parsing on invalid JSON', () => {
    const content = [
      '{"timestamp":"2026-04-09T10:00:00Z","type":"command","tool":"bash","input":"ls"}',
      '{"timestamp":"2026-04-09T10:00:05Z","type":"read","tool":"cat","input":"/file"}',
    ].join('\n');
    const session = parseGenericJsonLog(content, 'test.json');
    expect(session.actions.length).toBe(2);
  });

  it('should handle entries wrapper', () => {
    const content = JSON.stringify({
      entries: [
        { timestamp: '2026-04-09T10:00:00Z', type: 'command', tool: 'bash', input: 'ls' },
      ],
    });
    const session = parseGenericJsonLog(content, 'test.json');
    expect(session.actions.length).toBe(1);
  });

  it('should handle events wrapper', () => {
    const content = JSON.stringify({
      events: [
        { timestamp: '2026-04-09T10:00:00Z', type: 'command', tool: 'bash', input: 'ls' },
      ],
    });
    const session = parseGenericJsonLog(content, 'test.json');
    expect(session.actions.length).toBe(1);
  });

  it('should handle logs wrapper', () => {
    const content = JSON.stringify({
      logs: [
        { timestamp: '2026-04-09T10:00:00Z', type: 'command', tool: 'bash', input: 'ls' },
      ],
    });
    const session = parseGenericJsonLog(content, 'test.json');
    expect(session.actions.length).toBe(1);
  });

  it('should handle single entry object', () => {
    const content = JSON.stringify({
      timestamp: '2026-04-09T10:00:00Z',
      type: 'command',
      tool: 'bash',
      input: 'ls',
    });
    const session = parseGenericJsonLog(content, 'test.json');
    expect(session.actions.length).toBe(1);
  });

  it('should use args as fallback for input', () => {
    const content = JSON.stringify([
      { timestamp: '2026-04-09T10:00:00Z', tool: 'bash', args: 'ls -la' },
    ]);
    const session = parseGenericJsonLog(content, 'test.json');
    expect(session.actions[0]!.input).toBe('ls -la');
  });

  it('should use command as fallback for tool', () => {
    const content = JSON.stringify([
      { timestamp: '2026-04-09T10:00:00Z', command: 'exec', input: 'ls' },
    ]);
    const session = parseGenericJsonLog(content, 'test.json');
    expect(session.actions[0]!.tool).toBe('exec');
  });

  it('should use time as fallback for timestamp', () => {
    const content = JSON.stringify([
      { time: '2026-04-09T10:00:00Z', tool: 'bash', input: 'ls' },
    ]);
    const session = parseGenericJsonLog(content, 'test.json');
    expect(session.actions[0]!.timestamp).toBe('2026-04-09T10:00:00Z');
  });

  it('should handle JSONL with parse warnings', () => {
    const content = [
      '{"timestamp":"2026-04-09T10:00:00Z","tool":"bash","input":"ls"}',
      'not json',
      '{"timestamp":"2026-04-09T10:00:05Z","tool":"cat","input":"/file"}',
    ].join('\n');
    const session = parseGenericJsonLog(content, 'test.json');
    expect(session.actions.length).toBe(2);
    expect(session.warnings.length).toBe(1);
  });

  it('should extract agent from entries', () => {
    const content = [
      '{"timestamp":"2026-04-09T10:00:00Z","tool":"bash","input":"ls","agent":"gemini"}',
    ].join('\n');
    // Force JSONL path by having invalid overall JSON
    const session = parseGenericJsonLog(content + '\n' + content, 'test.json');
    expect(session.agent).toBe('gemini');
  });
});

describe('parseSessionString', () => {
  it('should auto-detect Claude Code format', () => {
    const content = '{"tool":"Bash","input":"ls","timestamp":"2026-04-09T10:00:00Z"}';
    const session = parseSessionString(content, 'action_log.jsonl');
    expect(session.agent).toBe('claude-code');
  });

  it('should auto-detect generic JSON format', () => {
    const content = JSON.stringify({
      session_id: 'test',
      actions: [{ timestamp: '2026-04-09T10:00:00Z', type: 'command', tool: 'bash', input: 'ls' }],
    });
    const session = parseSessionString(content, 'session.json');
    expect(session.actions.length).toBe(1);
  });

  it('should respect explicit format', () => {
    const content = '{"tool":"Bash","input":"ls","timestamp":"2026-04-09T10:00:00Z"}';
    const session = parseSessionString(content, 'test.json', { format: 'claude_code' });
    expect(session.agent).toBe('claude-code');
  });
});

describe('parseSessionFile', () => {
  it('should parse a single file', () => {
    const sessions = parseSessionFile(path.join(FIXTURES, 'clean-session.jsonl'));
    expect(sessions.length).toBe(1);
    expect(sessions[0]!.actions.length).toBe(6);
  });

  it('should parse a directory of files', () => {
    const sessions = parseSessionFile(FIXTURES);
    expect(sessions.length).toBeGreaterThan(1);
  });

  it('should handle generic JSON files', () => {
    const sessions = parseSessionFile(path.join(FIXTURES, 'generic-session.json'));
    expect(sessions.length).toBe(1);
    expect(sessions[0]!.agent).toBe('codex');
  });
});
