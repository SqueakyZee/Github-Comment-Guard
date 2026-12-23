'use strict';

// Static ReDoS heuristic for user-supplied regex patterns.
//
// The goal is to reject, before compilation, the shapes of regular expression
// that are well known to trigger catastrophic backtracking, while staying
// conservative enough to accept the default detection rules. The worker timeout
// (analyzeCommentWithTimeout) remains a second line of defense for patterns
// this heuristic does not flag.

const QUANTIFIER = /([+*]|\{\d*(?:,\d*)?\})/;

// A "single atom": one literal char, a backslash escape, a "." or a whole
// character class [ ... ]. These are the only shapes that can be unambiguously
// repeated with a quantifier.
function atomText(body) {
  const t = body.trim();
  if (!t) return null;
  if (t.startsWith('[')) {
    const close = t.indexOf(']');
    if (close < 0) return null;
    return t.slice(0, close + 1);
  }
  if (t.startsWith('\\')) return t.slice(0, 2);
  return t.slice(0, 1);
}

// True when `quantifier` is unbounded (can match an unlimited number of times).
function isUnbounded(quantifier) {
  if (quantifier === '+' || quantifier === '*') return true;
  if (quantifier.startsWith('{')) {
    const inner = quantifier.slice(1, -1);
    // unbounded when there is an open upper bound: "{n,}" or "{n,m}" where m is
    // absent; a concrete "{n,m}" is bounded.
    if (inner.includes(',')) {
      const [lo, hi] = inner.split(',');
      return hi === '';
    }
    return false;
  }
  return false;
}

// Split a group body into top-level branches without descending into nested
// parens / character classes.
function topLevelSplit(body, sep) {
  const parts = [];
  let depth = 0;
  let inClass = false;
  let start = 0;
  for (let i = 0; i < body.length; i += 1) {
    const c = body[i];
    if (inClass) {
      if (c === ']') inClass = false;
      continue;
    }
    if (c === '[') inClass = true;
    else if (c === '(') depth += 1;
    else if (c === ')') depth -= 1;
    else if (depth === 0 && c === sep) {
      parts.push(body.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(body.slice(start));
  return parts;
}

// Each branch must be exactly a single quantified atom, e.g. "a+", "\s*", "x{3,}".
function isQuantifiedAtom(branch) {
  const m = branch.match(/^(?:(\\.)|(\[.*?\])|([.A-Za-z0-9_]))([+*]|\{\d*(?:,\d*)?\})$/);
  return !!m;
}

function branchesIdentical(a, b) {
  return a === b;
}
function isPrefixBranches(a, b) {
  // one branch is a non-empty prefix of the other -> ambiguous partition
  return a.length > 0 && b.startsWith(a) || b.length > 0 && a.startsWith(b);
}

// Return a short reason string when the pattern looks ReDoS-risky, else null.
function detectReDoSRisk(pattern) {
  const text = String(pattern || '');
  if (!text) return null;

  // Walk the pattern tracking paren nesting; when we hit a group close that is
  // immediately followed by a quantifier, inspect the group body.
  const stack = [];
  let inClass = false;
  let inEscape = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (inEscape) { inEscape = false; continue; }
    if (c === '\\') { inEscape = true; continue; }
    if (inClass) { if (c === ']') inClass = false; continue; }
    if (c === '[') { inClass = true; continue; }
    if (c === '(') { stack.push({ start: i + 1, quantified: false }); continue; }
    if (c === ')') {
      const top = stack.pop();
      if (!top) continue;
      const next = text[i + 1];
      const qm = next !== undefined ? next.match(QUANTIFIER) : null;
      const quantifier = qm ? qm[0] : (text[i + 1] === '{' ? '{' + (text.slice(i + 1).match(/\{\d*(?:,\d*)?\}/) || [''])[0] : null);
      const isUnb = quantifier ? isUnbounded(quantifier) : false;
      if (!isUnb) continue; // only unbounded outer quantifiers are dangerous
      const body = text.slice(top.start, i);
      const branches = topLevelSplit(body, '|');
      const allQuantified = branches.length > 0 && branches.every((b) => isQuantifiedAtom(b));
      if (allQuantified) {
        return `nested quantifier ${JSON.stringify(body + (quantifier || '') )} can backtrack catastrophically`;
      }
      // ambiguous alternation under an unbounded quantifier
      if (branches.length > 1) {
        for (let a = 0; a < branches.length; a += 1) {
          for (let b = a + 1; b < branches.length; b += 1) {
            const A = branches[a];
            const B = branches[b];
            if (branchesIdentical(A, B) || isPrefixBranches(A, B)) {
              return `ambiguous alternation ${JSON.stringify(body)} under an unbounded quantifier can backtrack catastrophically`;
            }
          }
        }
      }
    }
  }
  return null;
}

function isReDoSRisky(pattern) {
  return detectReDoSRisk(pattern) !== null;
}

module.exports = { isReDoSRisky, detectReDoSRisk };
