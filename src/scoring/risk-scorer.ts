import {
  type Violation,
  type ScoringConfig,
  type PolicyCategory,
} from '../types/index.js';

/**
 * Default scoring configuration.
 */
export function getDefaultScoringConfig(): ScoringConfig {
  return {
    baseScore: 100,
    weights: {
      critical: 25,
      high: 15,
      medium: 8,
      low: 3,
      info: 1,
    },
    maxCategoryDeduction: 50,
    threshold: 70,
  };
}

/**
 * Score a session based on its violations.
 *
 * Algorithm:
 * 1. Start at baseScore (100)
 * 2. For each violation, deduct weight based on severity
 * 3. Cap deduction per category at maxCategoryDeduction
 * 4. Floor at 0, ceiling at baseScore
 *
 * Returns a score 0-100 (higher = safer).
 */
export function scoreSession(
  violations: Violation[],
  config: ScoringConfig = getDefaultScoringConfig()
): number {
  if (violations.length === 0) return config.baseScore;

  // Group violations by category
  const byCategory = new Map<PolicyCategory, Violation[]>();
  for (const v of violations) {
    const existing = byCategory.get(v.category) ?? [];
    existing.push(v);
    byCategory.set(v.category, existing);
  }

  let totalDeduction = 0;

  for (const [_category, categoryViolations] of byCategory) {
    let categoryDeduction = 0;
    for (const v of categoryViolations) {
      categoryDeduction += config.weights[v.severity];
    }
    // Cap per category
    totalDeduction += Math.min(categoryDeduction, config.maxCategoryDeduction);
  }

  const score = Math.max(0, Math.min(config.baseScore, config.baseScore - totalDeduction));
  return Math.round(score);
}
