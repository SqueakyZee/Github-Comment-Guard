'use strict';

// Scoring Module for GitHub Comment Guard
// Combines detection severity with contextual evidence.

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

  if (hitsNearWarning.length > 0) {
    // Warning language mitigates the risk (e.g. security discussion)
    const reduction = hitsNearWarning.length * 1.5;
    finalScore = Math.max(0, finalScore - reduction);
    assessment.push(`Mitigated by warning language (-${reduction}).`);
  }

  if (hitsNearInstruction.length > 0) {
    // Execution instructions aggravate the risk
    const increase = hitsNearInstruction.length * 2.0;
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
