import fs from 'node:fs';
import path from 'node:path';
import { type ParsedSession, type ParserFormat, type ParserOptions } from '../types/index.js';
import { parseClaudeCodeLog } from './claude-code-parser.js';
import { parseGenericJsonLog } from './generic-json-parser.js';

/**
 * Detect the format of a session log file based on content heuristics.
 */
export function detectFormat(content: string, filePath: string): ParserFormat {
  const ext = path.extname(filePath).toLowerCase();
  const baseName = path.basename(filePath).toLowerCase();

  // Claude Code specific filenames
  if (baseName === 'action_log.jsonl' || baseName.includes('action_log')) {
    return 'claude_code';
  }

  // JSONL with Claude Code markers
  if (ext === '.jsonl') {
    const firstLine = content.split('\n').find((l) => l.trim().length > 0);
    if (firstLine) {
      try {
        const entry = JSON.parse(firstLine) as Record<string, unknown>;
        // Claude Code logs typically have 'tool' at the top level
        if ('tool' in entry && !('type' in entry) && !('action_type' in entry)) {
          return 'claude_code';
        }
      } catch {
        // Not valid JSON
      }
    }
    return 'claude_code'; // Default JSONL to Claude Code format
  }

  return 'generic_json';
}

/**
 * Parse a session log string with explicit format or auto-detection.
 */
export function parseSessionString(
  content: string,
  sourcePath: string,
  options: ParserOptions = { format: 'auto' }
): ParsedSession {
  const format = options.format === 'auto' ? detectFormat(content, sourcePath) : options.format;

  switch (format) {
    case 'claude_code':
      return parseClaudeCodeLog(content, sourcePath);
    case 'generic_json':
      return parseGenericJsonLog(content, sourcePath);
    default:
      return parseGenericJsonLog(content, sourcePath);
  }
}

/**
 * Parse a session log file. Supports single files and directories.
 * Returns an array of parsed sessions.
 */
export function parseSessionFile(
  filePath: string,
  options: ParserOptions = { format: 'auto' }
): ParsedSession[] {
  const resolved = path.resolve(filePath);
  const stat = fs.statSync(resolved);

  if (stat.isDirectory()) {
    return parseDirectory(resolved, options);
  }

  const content = fs.readFileSync(resolved, 'utf-8');
  return [parseSessionString(content, resolved, options)];
}

function parseDirectory(dirPath: string, options: ParserOptions): ParsedSession[] {
  const sessions: ParsedSession[] = [];
  const entries = fs.readdirSync(dirPath);

  for (const entry of entries) {
    // Skip temp files and hidden files
    if (entry.startsWith('_') || entry.startsWith('.')) continue;

    const fullPath = path.join(dirPath, entry);
    try {
      const stat = fs.statSync(fullPath);
      if (stat.isFile()) {
        const ext = path.extname(entry).toLowerCase();
        if (ext === '.json' || ext === '.jsonl') {
          try {
            const content = fs.readFileSync(fullPath, 'utf-8');
            sessions.push(parseSessionString(content, fullPath, options));
          } catch {
            // Skip unparseable files
          }
        }
      }
    } catch {
      // Skip files that can't be stat'd (e.g., deleted between readdir and stat)
    }
  }

  return sessions;
}
