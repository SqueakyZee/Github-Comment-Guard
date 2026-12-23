'use strict';

// Runs in a worker thread so the main thread can stop it if a regular expression
// takes too long. Receives { text, rules, maxReportedHits, proximityWindow } where each pattern is { source, flags }.
const { parentPort, workerData } = require('worker_threads');
const { analyzeContext } = require('./context');
const { calculateScore } = require('./scoring');
const { analyzeWithHeuristics } = require('./heuristics');

const rules = workerData.rules.map((rule) => ({
  ...rule,
  patterns: rule.patterns.map((pattern) => new RegExp(pattern.source, pattern.flags))
}));

function performScan(text) {
  const result = analyzeWithHeuristics(text, rules, workerData.maxReportedHits);
  const context = analyzeContext(String(text || ''), result.hits, workerData.proximityWindow);
  const scored = calculateScore(result.hits, context, workerData.contextScoring !== false);
  return {
    hits: result.hits,
    level: scored.level,
    score: scored.score,
    baseScore: scored.baseScore,
    band: scored.band,
    context,
    assessment: scored.assessment,
    contextAdjustment: scored.contextAdjustment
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

