'use strict';

const LINK_RE = /https?:\/\/[^\s<>"'`)\]>,!?;]+/gi;
const WORD_RE = /\b[A-Za-z]{4,}\b/g;
const STOPWORDS = new Set([
  'this','that','these','those','with','from','will','into','about','after','before','while','when','where','which',
  'should','could','might','would','there','their','them','your','have','what','then','than','only','used','uses',
  'user','file','code','line','link','comment','issue','github','things','little','better','please','hello','thanks',
  'thank','working','following','current','really','looks','sound','found','going','knows','many','some','each','also','just','here','does','been','were'
]);

function linkHosts(content) {
  const hosts = new Set();
  for (const match of String(content || '').matchAll(LINK_RE)) {
    const candidate = match[0].replace(/[).\]}>,!?;:]+$/, '');
    try { const host = new URL(candidate).hostname.toLowerCase(); if (host) hosts.add(host); } catch {}
  }
  return hosts;
}

function wordTokens(content) { return (String(content || '').match(WORD_RE) || []).map((w) => w.toLowerCase()); }

function spamSignals(content) {
  const signals = [];
  const words = wordTokens(content);
  const counts = new Map();
  for (const word of words) { if (STOPWORDS.has(word)) continue; counts.set(word, (counts.get(word) || 0) + 1); }
  let repeats = 0;
  for (const count of counts.values()) if (count >= 4) repeats += 1;
  if (repeats >= 2) signals.push(`repeated non-stopword terms (x${repeats})`);
  const hosts = linkHosts(content);
  if (hosts.size >= 4) signals.push(`many distinct link hosts (${hosts.size})`);
  const letters = String(content || '').replace(/[^A-Za-z]/g, '');
  if (letters.length >= 40) { const upper = letters.replace(/[^A-Z]/g, '').length; if (upper / letters.length > 0.7) signals.push('mostly uppercase text'); }
  return signals;
}

module.exports = { linkHosts, wordTokens, spamSignals, STOPWORDS, LINK_RE, WORD_RE };