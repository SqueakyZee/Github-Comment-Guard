'use strict';

const assert = require('assert');
const test = typeof globalThis.test === 'function' ? globalThis.test : require('node:test');
const path = require('path');
const { ScanWorkerPool } = require('../src/scan-worker-pool');

const rules = [
  { id: 'test-rule', description: 'Test Rule', severity: 'medium', patterns: [{ source: 'badword', flags: 'gi' }] }
];

test('ScanWorkerPool scans text and returns results', async () => {
  const pool = new ScanWorkerPool(path.join(__dirname, '..', 'src', 'scan-worker.js'), { size: 1, rules });
  const result = await pool.scan('This is a badword.', 2000);
  assert.strictEqual(result.level, 'medium');
  assert.strictEqual(result.hits.length, 1);
  assert.strictEqual(result.hits[0].rule, 'test-rule');
  await pool.drain();
});

test('ScanWorkerPool reuses workers', async () => {
  const pool = new ScanWorkerPool(path.join(__dirname, '..', 'src', 'scan-worker.js'), { size: 1, rules });
  const r1 = await pool.scan('badword one', 2000);
  const r2 = await pool.scan('badword two', 2000);
  assert.strictEqual(r1.hits.length, 1);
  assert.strictEqual(r2.hits.length, 1);
  assert.strictEqual(pool.workers.length, 1);
  await pool.drain();
});

test('ScanWorkerPool runs submitted scans across its configured worker count', async () => {
  const pool = new ScanWorkerPool(path.join(__dirname, '..', 'src', 'scan-worker.js'), { size: 3, rules });
  const results = await Promise.all([
    pool.scan('badword one', 2000),
    pool.scan('badword two', 2000),
    pool.scan('badword three', 2000)
  ]);
  assert.strictEqual(pool.workers.length, 3);
  assert.deepStrictEqual(results.map((result) => result.hits.length), [1, 1, 1]);
  await pool.drain();
});

test('ScanWorkerPool applies the context-scoring setting', async () => {
  const lowRule = [{ id: 'offer-rule', description: 'Offer', severity: 'low', patterns: [{ source: 'offer', flags: 'gi' }] }];
  const content = 'Copy and paste this offer in your terminal.';
  const contextualPool = new ScanWorkerPool(path.join(__dirname, '..', 'src', 'scan-worker.js'), { size: 1, rules: lowRule, contextScoring: true });
  const ruleOnlyPool = new ScanWorkerPool(path.join(__dirname, '..', 'src', 'scan-worker.js'), { size: 1, rules: lowRule, contextScoring: false });
  const contextual = await contextualPool.scan(content, 2000);
  const ruleOnly = await ruleOnlyPool.scan(content, 2000);
  assert.strictEqual(contextual.level, 'medium');
  assert.strictEqual(ruleOnly.level, 'low');
  await contextualPool.drain();
  await ruleOnlyPool.drain();
});

test('ScanWorkerPool handles timeouts by replacing workers', async () => {
  const pool = new ScanWorkerPool(path.join(__dirname, '..', 'src', 'scan-worker.js'), { size: 1, rules });
  // catastrophic regex built directly
  const slowRule = { id: 'slow', severity: 'high', patterns: [{ source: '(a+)+$', flags: 'gi' }] };
  const slowPool = new ScanWorkerPool(path.join(__dirname, '..', 'src', 'scan-worker.js'), { size: 1, rules: [slowRule] });
  
  const start = Date.now();
  const result = await slowPool.scan('a'.repeat(25) + '!', 200);
  assert.strictEqual(result.timedOut, true);
  assert.ok(Date.now() - start < 2000);
  
  // The worker should have been replaced
  assert.strictEqual(slowPool.workers.length, 1);
  
  const result2 = await slowPool.scan('safe text', 2000);
  assert.strictEqual(result2.level, 'low');
  
  await slowPool.drain();
  await pool.drain();
});

test('ScanWorkerPool drain rejects active and queued scans instead of leaving them pending', async () => {
  const slowRule = { id: 'slow', severity: 'high', patterns: [{ source: '(a+)+$', flags: 'gi' }] };
  const pool = new ScanWorkerPool(path.join(__dirname, '..', 'src', 'scan-worker.js'), { size: 1, rules: [slowRule] });
  const active = pool.scan('a'.repeat(25) + '!', 5000);
  const queued = pool.scan('safe text', 5000);
  const activeRejected = assert.rejects(active, /Pool is closed/);
  const queuedRejected = assert.rejects(queued, /Pool is closed/);

  await pool.drain();

  await activeRejected;
  await queuedRejected;
  await assert.rejects(pool.scan('later', 1000), /Pool is closed/);
});

for (const [failureText, failureName] of [
  ['__worker_error__', 'error'],
  ['__worker_exit__', 'exit']
]) {
  test(`ScanWorkerPool rejects a scan after an unexpected worker ${failureName} and continues queued work`, async () => {
    const workerScript = path.join(__dirname, '..', 'test-worker-fixtures', 'worker-failure.js');
    const pool = new ScanWorkerPool(workerScript, { size: 1, rules: [] });
    const failed = pool.scan(failureText, 2000);
    const failedAssertion = assert.rejects(failed, failureName === 'error' ? /intentional worker error/ : /Worker exited unexpectedly \(code 17\)/);
    const recovered = pool.scan('queued scan', 2000);

    await failedAssertion;
    assert.deepStrictEqual(await recovered, { text: 'queued scan', hits: [] });
    assert.strictEqual(pool.workers.length, 1);
    await pool.drain();
  });
}
