'use strict';

const { normalizeText } = require('./normalize');

const SEVERITY_ORDER = { low: 0, medium: 1, high: 2 };
const MAX_REPORTED_HITS = 20;

// Runs every rule against one piece of text.
function scanText(content, rules) {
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
            severity: rule.severity
          });
          if (hits.length >= MAX_REPORTED_HITS) break;
        }
        if (pattern.lastIndex === match.index) pattern.lastIndex += 1;
      }
      if (hits.length >= MAX_REPORTED_HITS) break;
    }
    if (hits.length >= MAX_REPORTED_HITS) break;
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
function analyzeComment(content, rules) {
  const raw = String(content || '');
  const result = scanText(raw, rules);

  const normalized = normalizeText(raw);
  if (normalized !== raw) {
    const deobfuscated = scanText(normalized, rules);
    const revealed = deobfuscated.hits.filter(
      (hit) => !result.hits.some((seen) => seen.rule === hit.rule)
    );
    if (revealed.length > 0) {
      deobfuscated.hits.push({
        rule: 'evasion-detected',
        description: 'Obfuscation was used to hide a rule match',
        severity: 'high'
      });
      deobfuscated.level = 'high';
      return deobfuscated;
    }
  }
  return result;
}

module.exports = { SEVERITY_ORDER, MAX_REPORTED_HITS, scanText, analyzeComment };