'use strict';

const { Worker } = require('worker_threads');

function serializeRules(rules) {
  return rules.map((rule) => ({
    id: rule.id,
    description: rule.description,
    severity: rule.severity,
    scoreWeight: rule.scoreWeight,
    ignoreNegatedMatches: rule.ignoreNegatedMatches,
    patterns: rule.patterns.map((pattern) => ({ source: pattern.source, flags: pattern.flags }))
  }));
}

function createScanWorker(workerScript, { rules, maxReportedHits, proximityWindow, contextScoring, poolMode = false }) {
  const worker = new Worker(workerScript, {
    workerData: {
      text: '',
      rules: serializeRules(rules),
      maxReportedHits,
      proximityWindow,
      contextScoring,
      poolMode
    }
  });
  worker.unref();
  return worker;
}

function runWorkerScan(worker, { text, timeoutMs, onTimeout, terminateOnSettle = false }) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (settle, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker.removeAllListeners('message');
      if (terminateOnSettle) worker.terminate().catch(() => {});
      settle(value);
    };
    const timer = setTimeout(() => finish(resolve, onTimeout()), timeoutMs);
    worker.once('message', (result) => finish(resolve, result));
    worker.once('error', (error) => finish(reject, error));
    worker.once('exit', (code) => finish(reject, new Error(`The scan worker exited unexpectedly (code ${code}).`)));
    try { worker.postMessage({ text }); } catch (error) { finish(reject, error); }
  });
}

module.exports = { serializeRules, createScanWorker, runWorkerScan };
