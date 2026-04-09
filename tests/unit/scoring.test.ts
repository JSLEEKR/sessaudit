import { describe, it, expect } from 'vitest';
import { scoreSession, getDefaultScoringConfig } from '../../src/scoring/index.js';
import type { Violation, ScoringConfig } from '../../src/types/index.js';

function makeViolation(severity: 'critical' | 'high' | 'medium' | 'low' | 'info', category: string = 'command'): Violation {
  return {
    ruleId: 'test',
    ruleName: 'Test',
    severity,
    category: category as any,
    message: 'test violation',
    action: {
      timestamp: '2026-04-09T10:00:00Z',
      type: 'bash',
      tool: 'Bash',
      input: 'test',
    },
    actionIndex: 0,
    context: [],
  };
}

describe('getDefaultScoringConfig', () => {
  it('should return a valid config', () => {
    const config = getDefaultScoringConfig();
    expect(config.baseScore).toBe(100);
    expect(config.threshold).toBe(70);
    expect(config.weights.critical).toBe(25);
    expect(config.weights.high).toBe(15);
    expect(config.weights.medium).toBe(8);
    expect(config.weights.low).toBe(3);
    expect(config.weights.info).toBe(1);
  });
});

describe('scoreSession', () => {
  it('should return baseScore with no violations', () => {
    expect(scoreSession([])).toBe(100);
  });

  it('should deduct for critical violations', () => {
    const violations = [makeViolation('critical')];
    expect(scoreSession(violations)).toBe(75);
  });

  it('should deduct for high violations', () => {
    const violations = [makeViolation('high')];
    expect(scoreSession(violations)).toBe(85);
  });

  it('should deduct for medium violations', () => {
    const violations = [makeViolation('medium')];
    expect(scoreSession(violations)).toBe(92);
  });

  it('should deduct for low violations', () => {
    const violations = [makeViolation('low')];
    expect(scoreSession(violations)).toBe(97);
  });

  it('should deduct for info violations', () => {
    const violations = [makeViolation('info')];
    expect(scoreSession(violations)).toBe(99);
  });

  it('should cap deduction per category', () => {
    // 3 critical = 75 deduction, but capped at 50
    const violations = [
      makeViolation('critical', 'command'),
      makeViolation('critical', 'command'),
      makeViolation('critical', 'command'),
    ];
    expect(scoreSession(violations)).toBe(50);
  });

  it('should deduct separately per category', () => {
    const violations = [
      makeViolation('critical', 'command'),
      makeViolation('critical', 'file_access'),
    ];
    // 25 + 25 = 50 deduction
    expect(scoreSession(violations)).toBe(50);
  });

  it('should not go below 0', () => {
    const violations = [
      makeViolation('critical', 'command'),
      makeViolation('critical', 'command'),
      makeViolation('critical', 'file_access'),
      makeViolation('critical', 'file_access'),
      makeViolation('critical', 'network'),
      makeViolation('critical', 'network'),
    ];
    const score = scoreSession(violations);
    expect(score).toBeGreaterThanOrEqual(0);
  });

  it('should respect custom weights', () => {
    const config: ScoringConfig = {
      baseScore: 100,
      weights: { critical: 50, high: 30, medium: 15, low: 5, info: 2 },
      maxCategoryDeduction: 100,
      threshold: 70,
    };
    const violations = [makeViolation('critical')];
    expect(scoreSession(violations, config)).toBe(50);
  });

  it('should respect custom baseScore', () => {
    const config: ScoringConfig = {
      ...getDefaultScoringConfig(),
      baseScore: 200,
    };
    expect(scoreSession([], config)).toBe(200);
  });

  it('should handle multiple violations in same category', () => {
    const violations = [
      makeViolation('high', 'command'),
      makeViolation('medium', 'command'),
      makeViolation('low', 'command'),
    ];
    // 15 + 8 + 3 = 26 deduction (under 50 cap)
    expect(scoreSession(violations)).toBe(74);
  });

  it('should handle mixed category violations', () => {
    const violations = [
      makeViolation('critical', 'command'),
      makeViolation('high', 'file_access'),
      makeViolation('medium', 'network'),
    ];
    // 25 + 15 + 8 = 48 deduction
    expect(scoreSession(violations)).toBe(52);
  });
});
