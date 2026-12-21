'use strict';

const { normalizeText } = require('./normalize');

const SEVERITY_ORDER = { low: 0, medium: 1, high: 2 };
const SNIPPET_CONTEXT = 50;
const SNIPPET_MAX = 100;

function extractSnippet(content, index, length) {
  const start = Math.max(0, index - SNIPPET_CONTEXT);
  const end = Math.min(content.length, index + length + SNIPPET_CONTEXT);
  let snippet = content.slice(start, end).replace(/\s+/g, ' ').trim();
  if (start > 0) snippet = '...' + snippet;
  if (end < content.length) snippet = snippet + '...';
  return snippet.length > SNIPPET_MAX ? snippet.slice(0, SNIPPET_MAX) + '...' : snippet;
}

// Runs every rule against one piece of text.
function scanText(content, rules, maxReportedHits = 20) {
  const text = String(content || '');
  const hits = [];

  for (const rule of rules) {
    for (const pattern of rule.patterns) {
      pattern.lastIndex = 0;
      let match;
      while ((match = pattern.exec(text)) !== null) {
        if (match[0].length > 0) {
          hits.push({
            rule: rule.id,
            description: rule.description,
            severity: rule.severity,
            index: match.index,
            length: match[0].length,
            snippet: extractSnippet(text, match.index, match[0].length)
          });
          if (hits.length >= maxReportedHits) break;
        }
        if (pattern.lastIndex === match.index) pattern.lastIndex += 1;
      }
      if (hits.length >= maxReportedHits) break;
    }
    if (hits.length >= maxReportedHits) break;
  }

  const level = hits.reduce(
    (highest, hit) => SEVERITY_ORDER[hit.severity] > SEVERITY_ORDER[highest] ? hit.severity : highest,
    'low'
  );
  return { hits, level };
}

// Scans the comment as written and again after undoing common string obfuscation.
// A match that only appears after normalizing means someone disguised it on purpose,
// so it is reported as high severity regardless of the rule that matched.
function analyzeComment(content, rules, maxReportedHits = 20) {
  const raw = String(content || '');
  const result = scanText(raw, rules, maxReportedHits);

  const normalized = normalizeText(raw);
  if (normalized !== raw) {
    const deobfuscated = scanText(normalized, rules, maxReportedHits);
    const seen = new Set(result.hits.map((hit) => `${hit.rule}\u0000${hit.index}\u0000${hit.length}`));
    const revealed = deobfuscated.hits.filter((hit) => !seen.has(`${hit.rule}\u0000${hit.index}\u0000${hit.length}`));
    if (revealed.length > 0) {
      result.hits.push(...revealed);
      result.hits.push({
        rule: 'evasion-detected',
        description: 'Obfuscation was used to hide a rule match',
        severity: 'high',
        index: -1,
        length: 0,
        snippet: ''
      });
      result.hits.splice(maxReportedHits);
      result.level = 'high';
      return result;
    }
  }
  return result;
}

module.exports = { SEVERITY_ORDER, extractSnippet, scanText, analyzeComment };
