'use strict';

// Indicators Module for GitHub Comment Guard
// Identifies warning language and execution instructions to assist Moderation Decisions.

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

// Indicator terms that commonly appear in security discussions rather than
// direct malicious activity. Presence of these alongside warning language
// strongly suggests the author is discussing threats defensively.
const DISCUSSION_INDICATORS = [
  /\btrojan\b/i,
  /\brat[\s_]?(?:builder|tool)?\b/i,
  /\bmalware\b/i,
  /\bexploit\b/i,
  /\bvulnerability\b/i,
  /\bbackdoor\b/i,
  /\bphishing\b/i,
  /\bscam\b/i,
  /\bdrain(er|ing)?\b/i,
  /\battack(s|ed|ing)?\b/i,
  /\bdefense?\b/i,
  /\bsecurity\b/i,
  /\binjection\b/i,
  /\bdetection\b/i,
  /\bmaldet\b/i,
  /\bcrypter\b/i,
  /\bloader\b/i
];

let PROXIMITY_WINDOW = 150; // characters, configurable via main() input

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

function analyzeContext(content, hits, proximityWindow = 150) {
  const text = String(content || '');
  const warnings = findMatches(text, WARNING_PATTERNS);
  const instructions = findMatches(text, EXECUTION_PATTERNS);
  const indicators = findMatches(text, DISCUSSION_INDICATORS);

  const signals = [];

  if (warnings.length > 0) {
    signals.push({ type: 'warning-language', count: warnings.length });
  }
  if (instructions.length > 0) {
    signals.push({ type: 'execution-instruction', count: instructions.length });
  }

  // Discussion context: warning language combined with common security
  // indicator terms strongly suggests defensive discussion rather than
  // malicious intent. This provides strong evidence for moderation decisions.
  if (warnings.length > 0 && indicators.length > 0) {
    signals.push({ type: 'discussion-context', count: indicators.length });
  }

  // Check proximity to hits (skip heuristic hits without a real position)
  for (const hit of hits) {
    if (typeof hit.index !== 'number' || hit.index < 0) continue;

    const nearWarning = warnings.some(w =>
      Math.abs(w.index - hit.index) < proximityWindow ||
      Math.abs((w.index + w.length) - (hit.index + hit.length)) < proximityWindow
    );
    const nearInstruction = instructions.some(i =>
      Math.abs(i.index - hit.index) < proximityWindow ||
      Math.abs((i.index + i.length) - (hit.index + hit.length)) < proximityWindow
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
      instructions: instructions.length,
      indicators: indicators.length
    }
  };
}

module.exports = { analyzeContext };
