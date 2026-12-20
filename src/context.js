'use strict';

// Context Analysis Module for GitHub Comment Guard
// Identifies warning language and execution instructions to assist scoring.

const WARNING_PATTERNS = [
  /\b(be\s+)?careful\b/i,
  /\bdanger(ous)?\b/i,
  /\bharmful\b/i,
  /\bwarning\b/i,
  /\bcaution\b/i,
  /\bsuspicious\b/i,
  /\bmalicious\b/i,
  /\bunsafe\b/i,
  /\bnot\s+recommended\b/i,
  /\buse\s+at\s+your\s+own\s+risk\b/i
];

const EXECUTION_PATTERNS = [
  /\brun\s+(this|the|following)\b/i,
  /\bexecute\b/i,
  /\bcopy\s+(and|&)\s+paste\b/i,
  /\btype\s+(this|the|following)\b/i,
  /\bcommand\s+to\s+run\b/i,
  /\bterminal\b/i,
  /\bshell\b/i,
  /\bpowershell\b/i,
  /\bbash\b/i,
  /\bcmd\.exe\b/i,
  /\bin\s+your\s+console\b/i
];

const PROXIMITY_WINDOW = 150; // characters

function findMatches(text, patterns) {
  const matches = [];
  for (const re of patterns) {
    const globalRe = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
    let match;
    while ((match = globalRe.exec(text)) !== null) {
      matches.push({
        text: match[0],
        index: match.index,
        length: match[0].length
      });
    }
  }
  return matches;
}

function analyzeContext(content, hits) {
  const text = String(content || '');
  const warnings = findMatches(text, WARNING_PATTERNS);
  const instructions = findMatches(text, EXECUTION_PATTERNS);
  
  const signals = [];

  if (warnings.length > 0) {
    signals.push({ type: 'warning-language', count: warnings.length });
  }
  if (instructions.length > 0) {
    signals.push({ type: 'execution-instruction', count: instructions.length });
  }

  // Check proximity to hits (skip heuristic hits without a real position)
  for (const hit of hits) {
    if (typeof hit.index !== 'number' || hit.index < 0) continue;

    const nearWarning = warnings.some(w => 
      Math.abs(w.index - hit.index) < PROXIMITY_WINDOW || 
      Math.abs((w.index + w.length) - (hit.index + hit.length)) < PROXIMITY_WINDOW
    );
    const nearInstruction = instructions.some(i => 
      Math.abs(i.index - hit.index) < PROXIMITY_WINDOW || 
      Math.abs((i.index + i.length) - (hit.index + hit.length)) < PROXIMITY_WINDOW
    );

    if (nearWarning) {
      signals.push({ type: 'hit-near-warning', rule: hit.rule, index: hit.index });
    }
    if (nearInstruction) {
      signals.push({ type: 'hit-near-instruction', rule: hit.rule, index: hit.index });
    }
  }

  return {
    signals,
    summary: {
      warnings: warnings.length,
      instructions: instructions.length
    }
  };
}

module.exports = { analyzeContext };
