'use strict';

/**
 * Reverses the most common PowerShell string-obfuscation tricks so the normal
 * rules can match the text a shell would actually see. Every pattern is bounded
 * to keep matching time small on hostile input.
 */
function normalizeText(text) {
  let s = String(text || '');

  // 1. Backticks inside a word: i`ex -> iex (letter on both sides, so ordinary
  //    markdown code spans like `iex` are left alone).
  s = s.replace(/(?<=[A-Za-z])`(?=[A-Za-z])/g, '');

  // 2. Join adjacent quoted literals: 'i'+'ex' -> 'iex' (repeat for chains).
  const concat = /(["'])([^"'\n]{0,80})\1\s*\+\s*\1([^"'\n]{0,80})\1/g;
  for (let i = 0; i < 8; i++) {
    const next = s.replace(concat, (m, q, a, b) => q + a + b + q);
    if (next === s) break;
    s = next;
  }

  // 3. Resolve the format operator when every argument is a literal string:
  //    "s{0}scan.s{1}" -f "fc","bs" -> "sfcscan.sbs"
  const format = /(["'])([^"'\n]{0,200})\1\s*-f\s*((?:["'][^"'\n]{0,100}["']\s*,\s*){0,9}["'][^"'\n]{0,100}["'])/gi;
  s = s.replace(format, (m, q, fmt, argList) => {
    if (!/\{\d+\}/.test(fmt)) return m;
    const args = [...argList.matchAll(/["']([^"'\n]{0,100})["']/g)].map((x) => x[1]);
    return q + fmt.replace(/\{(\d+)\}/g, (mm, i) => (args[i] !== undefined ? args[i] : mm)) + q;
  });

  return s;
}

module.exports = { normalizeText };