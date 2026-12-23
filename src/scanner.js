'use strict';

const { normalizeText } = require('./normalize');

const SEVERITY_ORDER = { low: 0, medium: 1, high: 2 };
const SNIPPET_CONTEXT = 50;
const SNIPPET_MAX = 100;

// ROB-02: snippet boundaries must not fall between the two halves of a UTF-16
// surrogate pair (astral characters like emoji), or the snippet would contain
// a lone surrogate. These helpers nudge slice boundaries off such splits.
function isHighSurrogate(code) {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code) {
  return code >= 0xdc00 && code <= 0xdfff;
}

function codeAt(text, index) {
  return index < 0 || index >= text.length ? NaN : text.charCodeAt(index);
}

function extractSnippet(content, index, length) {
  let start = Math.max(0, index - SNIPPET_CONTEXT);
  let end = Math.min(content.length, index + length + SNIPPET_CONTEXT);
  if (start > 0 && isLowSurrogate(codeAt(content, start))) start -= 1; // keep the pair's high half
  if (isLowSurrogate(codeAt(content, end))) end += 1; // keep the pair's low half
  let snippet = content.slice(start, end).replace(/\s+/g, ' ').trim();
  if (start > 0) snippet = '...' + snippet;
  if (end < content.length) snippet = snippet + '...';
  if (snippet.length > SNIPPET_MAX) {
    let cut = SNIPPET_MAX;
    if (isLowSurrogate(codeAt(snippet, cut))) cut -= 1; // never leave a lone high half behind
    snippet = snippet.slice(0, cut) + '...';
  }
  return snippet;
}

function isExcludedWord(text, index, length, exclusions) {
  if (!exclusions || exclusions.length === 0) return false;
  let start = index;
  let end = index + length;
  while (start > 0 && /[\p{L}\p{N}_]/u.test(text[start - 1])) start -= 1;
  while (end < text.length && /[\p{L}\p{N}_]/u.test(text[end])) end += 1;
  return exclusions.includes(text.slice(start, end).toLocaleLowerCase('en-US'));
}

function isNegatedMatch(text, index) {
  const prefix = text.slice(Math.max(0, index - 80), index);
  const clause = prefix.slice(Math.max(prefix.lastIndexOf('.'), prefix.lastIndexOf('!'), prefix.lastIndexOf('?'), prefix.lastIndexOf(';'), prefix.lastIndexOf('\n')) + 1);
  return /\b(?:never(?:\s+ever)?|do\s+not|don't|does\s+not|doesn't|should\s+not|shouldn't|must\s+not|mustn't|cannot|can't|avoid|not)\s*$/i.test(clause);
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
          if (isExcludedWord(text, match.index, match[0].length, rule.exclusions)) {
            if (pattern.lastIndex === match.index) pattern.lastIndex += 1;
            continue;
          }
          if (rule.ignoreNegatedMatches && isNegatedMatch(text, match.index)) {
            if (pattern.lastIndex === match.index) pattern.lastIndex += 1;
            continue;
          }
          hits.push({
            rule: rule.id,
            description: rule.description,
            severity: rule.severity,
            scoreWeight: rule.scoreWeight,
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
