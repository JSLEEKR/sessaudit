import { describe, it, expect } from 'vitest';
import { SEVERITY_ORDER } from '../../src/types/index.js';

describe('SEVERITY_ORDER', () => {
  it('should have correct ordering', () => {
    expect(SEVERITY_ORDER.critical).toBeGreaterThan(SEVERITY_ORDER.high);
    expect(SEVERITY_ORDER.high).toBeGreaterThan(SEVERITY_ORDER.medium);
    expect(SEVERITY_ORDER.medium).toBeGreaterThan(SEVERITY_ORDER.low);
    expect(SEVERITY_ORDER.low).toBeGreaterThan(SEVERITY_ORDER.info);
  });

  it('should have all severity levels', () => {
    expect(SEVERITY_ORDER).toHaveProperty('critical');
    expect(SEVERITY_ORDER).toHaveProperty('high');
    expect(SEVERITY_ORDER).toHaveProperty('medium');
    expect(SEVERITY_ORDER).toHaveProperty('low');
    expect(SEVERITY_ORDER).toHaveProperty('info');
  });

  it('critical should be 4', () => {
    expect(SEVERITY_ORDER.critical).toBe(4);
  });

  it('info should be 0', () => {
    expect(SEVERITY_ORDER.info).toBe(0);
  });
});
