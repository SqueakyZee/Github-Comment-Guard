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
  /\buse\s+at\s+your\s+own\s+risk\b/i,
  /\b(?:never|do\s+not|don't|should\s+not|shouldn't|must\s+not|mustn't|avoid)\s+(?:run|execute|do|copy|type)\b/i
];

const EXECUTION_PATTERNS = [
  /\brun\s+(this|the|following)\b/i,
  /\bexecute\b/i,
  /\bdo\s+(this|the|following)\b/i,
  /\bcopy\s+(and|&)\s+paste\b/i,
  /\btype\s+(this|the|following)\b/i,
  /\bcommand\s+to\s+run\b/i,
  /\b(?:in|from)\s+your\s+(?:terminal|shell|powershell|bash|console)\b/i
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

const DISCUSSION_CUES = [
  /\b(?:security|incident|malware|phishing|ransomware|vulnerability)\s+(?:analysis|report|research|advisory|detection|prevention|mitigation|remediation)\b/i,
  /\b(?:detected|identified|blocked|removed|patched|mitigated|reported)\b/i,
  /\b(?:false\s+positive|proof[- ]of[- ]concept|CVE-\d{4}-\d+|for\s+research|educational)\b/i,
  /\b(?:patch\s+release|security\s+fix|incident\s+response|forensics|indicators?\s+of\s+compromise|IOC)\b/i,
  /\b(?:reported\s+to|fixed\s+in|resolved\s+by|mitigation\s+is)\b/i
];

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

function isNegatedInstruction(text, instruction) {
  const prefix = text.slice(Math.max(0, instruction.index - 60), instruction.index);
  return /\b(?:never|do\s+not|don't|should\s+not|shouldn't|must\s+not|mustn't|avoid)\b[^.!?;\n]{0,40}$/i.test(prefix);
}

function analyzeContext(content, hits, proximityWindow = 150) {
  const text = String(content || '');
  const warnings = findMatches(text, WARNING_PATTERNS);
  const instructions = findMatches(text, EXECUTION_PATTERNS).filter((instruction) => !isNegatedInstruction(text, instruction));
  const indicators = findMatches(text, DISCUSSION_INDICATORS);
  const discussionCues = findMatches(text, DISCUSSION_CUES);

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
    const nearDiscussion = discussionCues.some(cue =>
      Math.abs(cue.index - hit.index) < proximityWindow ||
      Math.abs((cue.index + cue.length) - (hit.index + hit.length)) < proximityWindow
    );

    if (nearWarning) {
      signals.push({ type: 'hit-near-warning', rule: hit.rule, index: hit.index });
    }
    if (nearInstruction) {
      signals.push({ type: 'hit-near-instruction', rule: hit.rule, index: hit.index });
    }
    if (nearDiscussion) {
      signals.push({ type: 'hit-near-discussion', rule: hit.rule, index: hit.index });
    }
  }

  return {
    signals,
    summary: {
      warnings: warnings.length,
      instructions: instructions.length,
      indicators: indicators.length,
      discussionCues: discussionCues.length
    }
  };
}

module.exports = { analyzeContext };
