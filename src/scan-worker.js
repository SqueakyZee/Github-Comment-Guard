'use strict';

// Runs in a worker thread so the main thread can stop it if a regular expression
// takes too long. Receives { text, rules } where each pattern is { source, flags }.
const { parentPort, workerData } = require('worker_threads');
const { analyzeComment, MAX_REPORTED_HITS } = require('./scanner');
const { analyzeContext } = require('./context');
const { calculateScore } = require('./scoring');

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

const rules = workerData.rules.map((rule) => ({
  ...rule,
  patterns: rule.patterns.map((pattern) => new RegExp(pattern.source, pattern.flags))
}));

const result = analyzeComment(workerData.text, rules);
for (const signal of spamSignals(workerData.text)) {
  result.hits.push({ rule: 'spam-heuristics', description: signal, severity: 'low', index: -1, length: 0, snippet: '' });
}
if (result.hits.length > MAX_REPORTED_HITS) result.hits.splice(MAX_REPORTED_HITS);
const context = analyzeContext(String(workerData.text || ''), result.hits);
const scored = calculateScore(result.hits, context);
parentPort.postMessage({
  hits: result.hits,
  level: scored.level,
  score: scored.score,
  baseScore: scored.baseScore,
  context,
  assessment: scored.assessment
});
