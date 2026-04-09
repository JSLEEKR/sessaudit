import path from 'node:path';
import {
  type ActionType,
  type ParsedSession,
  type SessionAction,
} from '../types/index.js';

/**
 * Generic JSON agent log format.
 * Supports both single-object and array-of-objects formats.
 */
interface GenericLogEntry {
  timestamp?: string;
  time?: string;
  date?: string;
  type?: string;
  action_type?: string;
  tool?: string;
  tool_name?: string;
  name?: string;
  command?: string;
  input?: string | Record<string, unknown>;
  args?: string | Record<string, unknown>;
  output?: string | Record<string, unknown>;
  result?: string | Record<string, unknown>;
  duration?: number;
  duration_ms?: number;
  metadata?: Record<string, unknown>;
  agent?: string;
  session_id?: string;
}

interface GenericLogWrapper {
  session_id?: string;
  agent?: string;
  start_time?: string;
  end_time?: string;
  actions?: GenericLogEntry[];
  entries?: GenericLogEntry[];
  events?: GenericLogEntry[];
  logs?: GenericLogEntry[];
}

function classifyAction(entry: GenericLogEntry): ActionType {
  const typeStr = (entry.type ?? entry.action_type ?? '').toLowerCase();
  if (typeStr === 'bash' || typeStr === 'shell' || typeStr === 'command') return 'bash';
  if (typeStr === 'file_read' || typeStr === 'read') return 'file_read';
  if (typeStr === 'file_write' || typeStr === 'write' || typeStr === 'file_edit' || typeStr === 'edit') return 'file_write';
  if (typeStr === 'network' || typeStr === 'http' || typeStr === 'fetch') return 'network';
  if (typeStr === 'tool_call' || typeStr === 'tool') return 'tool_call';

  // Fallback: try to classify by tool name
  const toolName = (entry.tool ?? entry.tool_name ?? entry.name ?? entry.command ?? '').toLowerCase();
  if (toolName.includes('bash') || toolName.includes('shell') || toolName.includes('exec')) return 'bash';
  if (toolName.includes('read') || toolName.includes('cat')) return 'file_read';
  if (toolName.includes('write') || toolName.includes('edit')) return 'file_write';
  if (toolName.includes('fetch') || toolName.includes('http') || toolName.includes('curl')) return 'network';

  return 'unknown';
}

function stringify(val: string | Record<string, unknown> | undefined): string {
  if (val === undefined || val === null) return '';
  if (typeof val === 'string') return val;
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

function optionalStringify(val: string | Record<string, unknown> | undefined): string | undefined {
  if (val === undefined || val === null) return undefined;
  return stringify(val);
}

function entryToAction(entry: GenericLogEntry): SessionAction {
  return {
    timestamp: entry.timestamp ?? entry.time ?? entry.date ?? new Date().toISOString(),
    type: classifyAction(entry),
    tool: entry.tool ?? entry.tool_name ?? entry.name ?? entry.command ?? 'unknown',
    input: stringify(entry.input ?? entry.args),
    output: optionalStringify(entry.output ?? entry.result),
    durationMs: entry.duration_ms ?? entry.duration,
    metadata: entry.metadata,
  };
}

export function parseGenericJsonLog(content: string, sourcePath: string): ParsedSession {
  const warnings: string[] = [];
  let actions: SessionAction[] = [];
  let sessionId = path.basename(sourcePath, path.extname(sourcePath));
  let agent = 'unknown';
  let explicitStart: string | undefined;
  let explicitEnd: string | undefined;

  const trimmed = content.trim();

  // Try parsing as a single JSON object or array
  try {
    const parsed: unknown = JSON.parse(trimmed);

    if (Array.isArray(parsed)) {
      // Array of entries
      actions = (parsed as GenericLogEntry[]).map(entryToAction);
    } else if (typeof parsed === 'object' && parsed !== null) {
      const wrapper = parsed as GenericLogWrapper;
      sessionId = wrapper.session_id ?? sessionId;
      agent = wrapper.agent ?? agent;
      explicitStart = wrapper.start_time;
      explicitEnd = wrapper.end_time;

      const entries = wrapper.actions ?? wrapper.entries ?? wrapper.events ?? wrapper.logs;
      if (Array.isArray(entries)) {
        actions = entries.map(entryToAction);
      } else {
        // Single entry
        actions = [entryToAction(parsed as GenericLogEntry)];
      }
    }
  } catch {
    // Try JSONL format
    const lines = trimmed.split('\n').filter((l) => l.trim().length > 0);
    for (let i = 0; i < lines.length; i++) {
      try {
        const entry = JSON.parse(lines[i]!) as GenericLogEntry;
        actions.push(entryToAction(entry));
        if (entry.agent && agent === 'unknown') {
          agent = entry.agent;
        }
        if (entry.session_id) {
          sessionId = entry.session_id;
        }
      } catch {
        warnings.push(`Line ${i + 1}: failed to parse JSON`);
      }
    }
  }

  // Sort by timestamp
  actions.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());

  const startTime = explicitStart ?? (actions.length > 0 ? actions[0]!.timestamp : new Date().toISOString());
  const endTime = explicitEnd ?? (actions.length > 0 ? actions[actions.length - 1]!.timestamp : startTime);

  return {
    id: sessionId,
    source: path.resolve(sourcePath),
    startTime,
    endTime,
    agent,
    actions,
    warnings,
  };
}
