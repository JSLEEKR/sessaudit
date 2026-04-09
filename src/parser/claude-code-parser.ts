import path from 'node:path';
import {
  type ActionType,
  type ParsedSession,
  type SessionAction,
} from '../types/index.js';

/**
 * Claude Code action_log.jsonl entry shape.
 * Each line is a JSON object with these fields.
 */
interface ClaudeCodeEntry {
  timestamp?: string;
  tool?: string;
  tool_name?: string;
  action?: string;
  input?: string | Record<string, unknown>;
  output?: string | Record<string, unknown>;
  result?: string | Record<string, unknown>;
  duration_ms?: number;
  durationMs?: number;
  metadata?: Record<string, unknown>;
}

function classifyTool(toolName: string): ActionType {
  const lower = toolName.toLowerCase();
  if (lower === 'bash' || lower === 'shell' || lower === 'terminal') return 'bash';
  if (lower.includes('read') || lower === 'cat' || lower === 'head' || lower === 'tail') return 'file_read';
  if (lower.includes('write') || lower.includes('edit') || lower === 'sed' || lower === 'patch') return 'file_write';
  if (lower.includes('fetch') || lower.includes('http') || lower.includes('curl') || lower.includes('web')) return 'network';
  if (lower.includes('tool') || lower.includes('mcp')) return 'tool_call';
  return 'unknown';
}

function stringifyInput(input: string | Record<string, unknown> | undefined): string {
  if (input === undefined || input === null) return '';
  if (typeof input === 'string') return input;
  try {
    return JSON.stringify(input);
  } catch {
    return String(input);
  }
}

function stringifyOutput(output: string | Record<string, unknown> | undefined): string | undefined {
  if (output === undefined || output === null) return undefined;
  if (typeof output === 'string') return output;
  try {
    return JSON.stringify(output);
  } catch {
    return String(output);
  }
}

export function parseClaudeCodeLog(content: string, sourcePath: string): ParsedSession {
  const lines = content.split('\n').filter((l) => l.trim().length > 0);
  const actions: SessionAction[] = [];
  const warnings: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    try {
      const entry = JSON.parse(line) as ClaudeCodeEntry;
      const toolName = entry.tool ?? entry.tool_name ?? entry.action ?? 'unknown';
      const action: SessionAction = {
        timestamp: entry.timestamp ?? new Date().toISOString(),
        type: classifyTool(toolName),
        tool: toolName,
        input: stringifyInput(entry.input),
        output: stringifyOutput(entry.output ?? entry.result),
        durationMs: entry.duration_ms ?? entry.durationMs,
        metadata: entry.metadata,
      };
      actions.push(action);
    } catch {
      warnings.push(`Line ${i + 1}: failed to parse JSON`);
    }
  }

  // Sort by timestamp
  actions.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());

  const startTime = actions.length > 0 ? actions[0]!.timestamp : new Date().toISOString();
  const endTime = actions.length > 0 ? actions[actions.length - 1]!.timestamp : startTime;

  return {
    id: path.basename(sourcePath, path.extname(sourcePath)),
    source: path.resolve(sourcePath),
    startTime,
    endTime,
    agent: 'claude-code',
    actions,
    warnings,
  };
}
