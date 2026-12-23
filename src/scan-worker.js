'use strict';

// Runs in a worker thread so the main thread can stop it if a regular expression
// takes too long. Receives { text, rules, maxReportedHits, proximityWindow } where each pattern is { source, flags }.
const { parentPort, workerData } = require('worker_threads');
const { analyzeComment } = require('./scanner');
const { analyzeContext } = require('./context');
const { calculateScore } = require('./scoring');
const { spamSignals } = require('./heuristics');

const rules = workerData.rules.map((rule) => ({
  ...rule,
  patterns: rule.patterns.map((pattern) => new RegExp(pattern.source, pattern.flags))
}));

function performScan(text) {
  const result = analyzeComment(text, rules, workerData.maxReportedHits);
  for (const signal of spamSignals(text)) {
    result.hits.push({ rule: 'spam-heuristics', description: signal, severity: 'low', index: -1, length: 0, snippet: '' });
  }
  if (result.hits.length > workerData.maxReportedHits) result.hits.splice(workerData.maxReportedHits);
  const context = analyzeContext(String(text || ''), result.hits, workerData.proximityWindow);
  const scored = calculateScore(result.hits, context, workerData.contextScoring !== false);
  return {
    hits: result.hits,
    level: scored.level,
    score: scored.score,
    baseScore: scored.baseScore,
    band: scored.band,
    context,
    assessment: scored.assessment
  };
}

if (workerData.poolMode) {
  parentPort.on('message', (msg) => {
    const result = performScan(msg.text);
    parentPort.postMessage(result);
  });
} else {
  const result = performScan(workerData.text);
  parentPort.postMessage(result);
}

