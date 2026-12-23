'use strict';

// A lightweight worker pool to reuse workers for comment scanning.
// PERF-01: Reuses Node.js Worker threads to avoid process initialization overhead
// during large sweeps. Worker threads are kept alive and sent tasks via IPC.

const { createScanWorker, runWorkerScan } = require('./worker-utils');

class ScanWorkerPool {
  constructor(workerScript, { size = 1, rules = [], maxReportedHits = 20, proximityWindow = 150, contextScoring = true } = {}) {
    this.workerScript = workerScript;
    this.size = Math.max(1, size);
    this.rules = rules;
    this.maxReportedHits = maxReportedHits;
    this.proximityWindow = proximityWindow;
    this.contextScoring = contextScoring;
    this.workers = [];
    this.queue = [];
    this.closed = false;
  }

  // Spawns a single worker and adds it to the pool.
  _spawn() {
    const worker = createScanWorker(this.workerScript, {
      rules: this.rules,
      maxReportedHits: this.maxReportedHits,
      proximityWindow: this.proximityWindow,
      contextScoring: this.contextScoring,
      poolMode: true
    });

    const entry = { worker, busy: false, timer: null, resolve: null, reject: null };
    this.workers.push(entry);

    worker.on('error', (error) => {
      this._handleWorkerFailure(entry, error);
    });

    worker.on('exit', (code) => {
      if (!this.closed) this._handleWorkerFailure(entry, new Error(`Worker exited unexpectedly (code ${code})`));
    });

    return entry;
  }

  _removeWorker(entry) {
    const idx = this.workers.indexOf(entry);
    if (idx === -1) return false;
    this.workers.splice(idx, 1);
    if (!this.closed && this.workers.length < this.size) {
      this._spawn();
    }
    return true;
  }

  _handleWorkerFailure(entry, error) {
    if (!this._removeWorker(entry)) return;
    if (entry.timer) clearTimeout(entry.timer);
    const reject = entry.reject;
    entry.busy = false;
    entry.resolve = null;
    entry.reject = null;
    entry.timer = null;
    if (reject) reject(error);
    this._runNext();
  }

  _runNext() {
    if (this.queue.length === 0) return;
    const available = this.workers.find((w) => !w.busy);
    if (!available) {
      if (this.workers.length < this.size) {
        this._spawn();
        this._runNext();
      }
      return;
    }

    const { text, timeoutMs, resolve, reject } = this.queue.shift();
    available.busy = true;
    available.resolve = resolve;
    available.reject = reject;

    runWorkerScan(available.worker, {
      text,
      timeoutMs,
      onTimeout: () => {
        // A timed-out worker may be stuck in a ReDoS loop, so replace it.
        available.worker.terminate().catch(() => {});
        this._removeWorker(available);
        return {
        timedOut: true,
        hits: [{
          rule: 'scan-timeout',
          description: `Scanning exceeded ${timeoutMs} ms and could not be evaluated`,
          severity: 'low',
          index: -1,
          length: 0,
          snippet: ''
        }],
        level: 'low',
        score: 0,
        baseScore: 0,
        context: { signals: [], summary: { warnings: 0, instructions: 0, indicators: 0 } },
          assessment: 'Scan timed out and could not be evaluated.'
        };
      }
    }).then((result) => {
      if (!this.workers.includes(available)) {
        resolve(result);
        this._runNext();
        return;
      }
      available.busy = false;
      available.resolve = null;
      available.reject = null;
      resolve(result);
      this._runNext();
    }, reject);
  }

  scan(text, timeoutMs) {
    if (this.closed) return Promise.reject(new Error('Pool is closed'));
    return new Promise((resolve, reject) => {
      this.queue.push({ text, timeoutMs, resolve, reject });
      this._runNext();
    });
  }

  async drain() {
    if (this.closed) return;
    this.closed = true;
    const closedError = new Error('Pool is closed');
    for (const task of this.queue.splice(0)) task.reject(closedError);
    for (const entry of this.workers) {
      if (entry.reject) {
        if (entry.timer) clearTimeout(entry.timer);
        entry.reject(closedError);
        entry.resolve = null;
        entry.reject = null;
        entry.timer = null;
      }
    }
    const terminations = this.workers.map((w) => w.worker.terminate());
    await Promise.all(terminations);
  }
}

module.exports = { ScanWorkerPool };
