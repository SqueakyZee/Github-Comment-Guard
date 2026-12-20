'use strict';

// Moderation Decisions Module for GitHub Comment Guard
// Combines Behavioral Detections with Indicators to determine risk scores.

const SEVERITY_ORDER = { low: 0, medium: 1, high: 2 };
const SEVERITY_MULTIPLIER = { low: 0.5, medium: 1, high: 2 };

function calculateScore(hits, contextResult) {
  let baseScore = 0;
  const severities = new Set();
  
  for (const hit of hits) {
    severities.add(hit.severity);
    baseScore += (SEVERITY_ORDER[hit.severity] + 1) * (SEVERITY_MULTIPLIER[hit.severity] || 1);
  }

  let finalScore = baseScore;
  const assessment = [];

  const { signals, summary } = contextResult;

  const hitsNearWarning = signals.filter(s => s.type === 'hit-near-warning');
  const hitsNearInstruction = signals.filter(s => s.type === 'hit-near-instruction');
  const hasDiscussionContext = signals.some(s => s.type === 'discussion-context');

  if (hitsNearWarning.length > 0) {
    // Warning language mitigates the risk (e.g. security discussion)
    // If we also detected indicators of a defensive discussion, apply stronger mitigation.
    const multiplier = hasDiscussionContext ? 2.5 : 1.5;
    const reduction = hitsNearWarning.length * multiplier;
    finalScore = Math.max(0, finalScore - reduction);
    assessment.push(`Mitigated by warning language (-${reduction}).`);
  }

  if (hitsNearInstruction.length > 0) {
    // Execution instructions aggravate the risk.
    // If the comment is clearly NOT a defensive discussion (no warning language/indicator context),
    // apply stronger aggravation for execution instructions.
    const multiplier = hasDiscussionContext ? 1.0 : 2.0;
    const increase = hitsNearInstruction.length * multiplier;
    finalScore += increase;
    assessment.push(`Aggravated by execution instructions (+${increase}).`);
  }

  let level = 'low';
  for (const severity of severities) {
    if (SEVERITY_ORDER[severity] > SEVERITY_ORDER[level]) level = severity;
  }

  // Adjust level based on final score if necessary
  if (finalScore >= 6) {
    level = 'high';
  } else if (finalScore >= 3 && level === 'low') {
    level = 'medium';
  }

  const logMessage = `Base score = ${baseScore}, Final score = ${finalScore}. ${assessment.join(' ')}`.trim();

  return {
    score: finalScore,
    baseScore,
    level,
    assessment: logMessage,
    contextResult
  };
}

module.exports = { calculateScore };
