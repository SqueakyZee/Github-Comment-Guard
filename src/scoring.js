'use strict';

// Moderation Decisions Module for GitHub Comment Guard
// Combines Behavioral Detections with Indicators to determine risk scores.

const SEVERITY_POINTS = { low: 1, medium: 3, high: 6 };
const SCORE_BANDS = Object.freeze({ mundane: 0, low: 1, medium: 3, high: 6 });
const MAX_HITS_PER_RULE = 2;

function levelForScore(score, hasHits) {
  if (!hasHits || score < SCORE_BANDS.low) return { level: 'low', band: 'mundane' };
  if (score < SCORE_BANDS.medium) return { level: 'low', band: 'low' };
  if (score < SCORE_BANDS.high) return { level: 'medium', band: 'medium' };
  return { level: 'high', band: 'high' };
}

function calculateScore(hits, contextResult, contextScoring = true) {
  let baseScore = 0;
  const contributionsByRule = new Map();
  for (const hit of hits) {
    const weight = Number.isInteger(hit.scoreWeight) ? hit.scoreWeight : (SEVERITY_POINTS[hit.severity] || 0);
    const rule = hit.rule || 'unknown-rule';
    const contribution = contributionsByRule.get(rule) || { count: 0, points: 0 };
    if (contribution.count < MAX_HITS_PER_RULE) {
      contribution.count += 1;
      contribution.points += weight;
    }
    contributionsByRule.set(rule, contribution);
  }
  for (const contribution of contributionsByRule.values()) baseScore += contribution.points;

  let finalScore = baseScore;
  const assessment = [];
  let contextAdjustment = {
    mitigation: 0,
    aggravation: 0,
    net: 0,
    hitsNearWarning: 0,
    hitsNearDiscussion: 0,
    hitsNearInstruction: 0,
    hasDiscussionContext: false
  };
  if (contextScoring && hits.length > 0 && contextResult) {
    const signals = Array.isArray(contextResult.signals) ? contextResult.signals : [];
    const uniqueRuleCount = (type) => new Set(signals.filter((signal) => signal.type === type)
      .map((signal) => signal.rule || `${signal.index}:${type}`)).size;
    const hitsNearWarning = uniqueRuleCount('hit-near-warning');
    const hitsNearInstruction = uniqueRuleCount('hit-near-instruction');
    const hitsNearDiscussion = uniqueRuleCount('hit-near-discussion');
    const hasDiscussionContext = signals.some((signal) => signal.type === 'discussion-context');
    const mitigation = Math.min(4,
      Math.min(4, hitsNearWarning * (hasDiscussionContext ? 2 : 1)) + Math.min(2, hitsNearDiscussion));
    const aggravation = Math.min(4, hitsNearInstruction * (hasDiscussionContext ? 1 : 2));
    finalScore = Math.max(0, baseScore - mitigation + aggravation);
    contextAdjustment = {
      mitigation,
      aggravation,
      net: finalScore - baseScore,
      hitsNearWarning,
      hitsNearDiscussion,
      hitsNearInstruction,
      hasDiscussionContext
    };
    if (mitigation > 0) assessment.push(`warning proximity ${hitsNearWarning} and discussion proximity ${hitsNearDiscussion} (-${mitigation})`);
    if (aggravation > 0) assessment.push(`execution proximity ${hitsNearInstruction} (+${aggravation})`);
  } else if (!contextScoring) {
    assessment.push('Context scoring is disabled.');
  }

  const { level, band } = levelForScore(finalScore, hits.length > 0);
  const contextSummary = assessment.length ? ` Context adjustment: ${assessment.join('; ')}; net ${contextAdjustment.net >= 0 ? '+' : ''}${contextAdjustment.net}.` : '';
  const logMessage = `Base score = ${baseScore}, final score = ${finalScore} (${band}).${contextSummary}${!contextScoring ? ' Context scoring is disabled.' : ''}`;

  return {
    score: finalScore,
    baseScore,
    level,
    band,
    contextScoring,
    contextAdjustment,
    assessment: logMessage,
    contextResult: contextResult || { signals: [], summary: { warnings: 0, instructions: 0, indicators: 0 } }
  };
}

module.exports = { calculateScore, levelForScore, SCORE_BANDS, MAX_HITS_PER_RULE };

