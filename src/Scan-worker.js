'use strict';

// Runs in a worker thread so the main thread can stop it if a regular expression
// takes too long. Receives { text, rules } where each pattern is { source, flags }.
const { parentPort, workerData } = require('worker_threads');
const { analyzeComment } = require('./scanner');

const rules = workerData.rules.map((rule) => ({
  ...rule,
  patterns: rule.patterns.map((pattern) => new RegExp(pattern.source, pattern.flags))
}));

parentPort.postMessage(analyzeComment(workerData.text, rules));