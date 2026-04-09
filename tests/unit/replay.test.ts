import { describe, it, expect } from 'vitest';
import path from 'node:path';
import fs from 'node:fs';
import { replaySession, formatReplay } from '../../src/replay/index.js';
import { parseClaudeCodeLog } from '../../src/parser/index.js';
import { scanSession } from '../../src/scanner/index.js';
import { getBuiltinPolicy } from '../../src/policy/index.js';
import type { Violation, ParsedSession } from '../../src/types/index.js';

const FIXTURES = path.resolve(__dirname, '..', 'fixtures');

function loadSession(name: string): ParsedSession {
  const content = fs.readFileSync(path.join(FIXTURES, name), 'utf-8');
  return parseClaudeCodeLog(content, name);
}

describe('replaySession', () => {
  it('should create a replay with correct entry count', () => {
    const session = loadSession('clean-session.jsonl');
    const replay = replaySession(session, []);
    expect(replay.entries.length).toBe(session.actions.length);
  });

  it('should set correct total actions', () => {
    const session = loadSession('clean-session.jsonl');
    const replay = replaySession(session, []);
    expect(replay.totalActions).toBe(session.actions.length);
  });

  it('should set correct violation count', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, getBuiltinPolicy());
    const replay = replaySession(session, result.violations);
    expect(replay.violationCount).toBe(result.violations.length);
  });

  it('should assign relative timestamps', () => {
    const session = loadSession('clean-session.jsonl');
    const replay = replaySession(session, []);
    expect(replay.entries[0]!.relativeTime).toContain('+');
    // First entry should be +0s or +0ms
    expect(replay.entries[0]!.relativeTime).toMatch(/^\+0/);
  });

  it('should assign violations to correct entries', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, getBuiltinPolicy());
    const replay = replaySession(session, result.violations);

    // Some entries should have violations
    const entriesWithViolations = replay.entries.filter((e) => e.violations.length > 0);
    expect(entriesWithViolations.length).toBeGreaterThan(0);
  });

  it('should maintain action order', () => {
    const session = loadSession('clean-session.jsonl');
    const replay = replaySession(session, []);
    for (let i = 0; i < replay.entries.length; i++) {
      expect(replay.entries[i]!.index).toBe(i);
    }
  });

  it('should compute total duration', () => {
    const session = loadSession('clean-session.jsonl');
    const replay = replaySession(session, []);
    expect(replay.totalDuration).toBeDefined();
    expect(typeof replay.totalDuration).toBe('string');
  });

  it('should handle empty sessions', () => {
    const session: ParsedSession = {
      id: 'empty',
      source: 'test',
      startTime: '2026-04-09T10:00:00Z',
      endTime: '2026-04-09T10:00:00Z',
      agent: 'test',
      actions: [],
      warnings: [],
    };
    const replay = replaySession(session, []);
    expect(replay.entries.length).toBe(0);
    expect(replay.totalActions).toBe(0);
  });
});

describe('formatReplay', () => {
  it('should produce formatted timeline output', () => {
    const session = loadSession('clean-session.jsonl');
    const replay = replaySession(session, []);
    const output = formatReplay(replay);

    expect(output).toContain('Session Replay');
    expect(output).toContain('TIMELINE');
    expect(output).toContain('End of session');
  });

  it('should show session metadata', () => {
    const session = loadSession('clean-session.jsonl');
    const replay = replaySession(session, []);
    const output = formatReplay(replay);

    expect(output).toContain('Session:');
    expect(output).toContain('Agent:');
    expect(output).toContain('Duration:');
    expect(output).toContain('Actions:');
  });

  it('should highlight violations', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, getBuiltinPolicy());
    const replay = replaySession(session, result.violations);
    const output = formatReplay(replay);

    // Should contain violation markers
    expect(output).toContain('!!');
  });

  it('should show action types', () => {
    const session = loadSession('clean-session.jsonl');
    const replay = replaySession(session, []);
    const output = formatReplay(replay);

    expect(output).toContain('[file_read]');
    expect(output).toContain('[bash]');
  });

  it('should truncate long inputs', () => {
    const session: ParsedSession = {
      id: 'long-input',
      source: 'test',
      startTime: '2026-04-09T10:00:00Z',
      endTime: '2026-04-09T10:00:01Z',
      agent: 'test',
      actions: [{
        timestamp: '2026-04-09T10:00:00Z',
        type: 'bash',
        tool: 'Bash',
        input: 'x'.repeat(200),
      }],
      warnings: [],
    };
    const replay = replaySession(session, []);
    const output = formatReplay(replay);

    // Should be truncated with ...
    expect(output).toContain('...');
  });

  it('should show duration for actions with durationMs', () => {
    const session: ParsedSession = {
      id: 'with-duration',
      source: 'test',
      startTime: '2026-04-09T10:00:00Z',
      endTime: '2026-04-09T10:00:01Z',
      agent: 'test',
      actions: [{
        timestamp: '2026-04-09T10:00:00Z',
        type: 'bash',
        tool: 'Bash',
        input: 'ls',
        durationMs: 42,
      }],
      warnings: [],
    };
    const replay = replaySession(session, []);
    const output = formatReplay(replay);

    expect(output).toContain('42ms');
  });

  it('should show violation count in footer', () => {
    const session = loadSession('dangerous-session.jsonl');
    const result = scanSession(session, getBuiltinPolicy());
    const replay = replaySession(session, result.violations);
    const output = formatReplay(replay);

    expect(output).toContain(`${replay.violationCount} violations`);
  });
});
