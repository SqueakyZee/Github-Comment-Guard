'use strict';

const assert = require('assert');
const test = typeof globalThis.test === 'function' ? globalThis.test : require('node:test');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { MAX_PATTERN_LENGTH, MAX_PATTERNS_PER_RULE, MAX_RULES_PER_SOURCE, MAX_RULES_JSON_BYTES, MAX_RULES_BASE64_CHARS } = require('../src/config');

const {
  analyzeComment,
  analyzeCommentWithTimeout,
  API_MAX_ATTEMPTS,
  apiFetch,
  apiJson,
  apiRoot,
  buildReport,
  compileRules,
  decodeBase64Rules,
  extractSnippet,
  isRetriableStatus,
  isTrustedAuthor,
  issueNumberFromComment,
  linkHosts,
  loadBundledRules,
  loadRepoConfig,
  main,
  mergeRules,
  normalizeSeverity,
  parseAssociations,
  parseCustomRules,
  parseRetryAfterHeader,
  parseScanTimeout,
  retryDelayMs,
  detectReDoSRisk,
  isReDoSRisky,
  scanText,
  shouldFlag,
  spamSignals
} = require('../src/index.js');
const { normalizeText } = require('../src/normalize.js');

async function runAction({ env = {}, event, response, fetchImpl, scanCommentImpl, rulesDir, log = () => {} } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'comment-guard-'));
  const eventPath = path.join(dir, 'event.json');
  const outputPath = path.join(dir, 'output.txt');
  fs.writeFileSync(eventPath, JSON.stringify(event));
  fs.writeFileSync(outputPath, '');

  const calls = [];
  const finalFetch = async (url, options) => {
    calls.push({ url, options: options || {} });
    if (fetchImpl) return fetchImpl(url, options);
    return response || { ok: true, status: 204, statusText: 'No Content', text: async () => '' };
  };

  await main({
    env: {
      GITHUB_REPOSITORY: 'octo/repo',
      GITHUB_EVENT_NAME: 'issue_comment',
      GITHUB_EVENT_PATH: eventPath,
      GITHUB_OUTPUT: outputPath,
      GITHUB_WORKSPACE: dir,
      INPUT_ACTION: 'flag',
      INPUT_SEVERITY: 'medium',
      ...env
    },
    fetchImpl: finalFetch,
    scanCommentImpl,
    rulesDir,
    log
  });

  const outputs = {};
  for (const line of fs.readFileSync(outputPath, 'utf8').split(/\r?\n/)) {
    const at = line.indexOf('=');
    if (at > 0) outputs[line.slice(0, at)] = line.slice(at + 1);
  }
  return { calls, outputs, dir };
}

function commentEvent(body, extra = {}, eventAction = 'created') {
  return { action: eventAction, comment: { id: 123, body, user: { login: 'someone' }, author_association: 'NONE', ...extra } };
}

test('api-url must be HTTPS', () => {
  assert.strictEqual(apiRoot(''), 'https://api.github.com');
  assert.strictEqual(apiRoot('https://ghe.example.com/api/v3/', 'https://ghe.example.com'), 'https://ghe.example.com/api/v3');
  assert.throws(() => apiRoot('http://ghe.example.com/api/v3'), /HTTPS/);
  assert.throws(() => apiRoot('https://attacker.example/api/v3', 'https://github.com'), /host must be/);
  assert.throws(() => apiRoot('https://user:pass@api.github.com'), /credentials/);
  assert.throws(() => apiRoot('https://api.github.com?redirect=elsewhere'), /query/);
  assert.throws(() => apiRoot('not a url'));
});

// ROB-01: retry / backoff helpers.
const instantSleep = () => Promise.resolve();

test('Retry-After header parsing supports seconds and HTTP dates', () => {
  assert.strictEqual(parseRetryAfterHeader('0'), 0);
  assert.strictEqual(parseRetryAfterHeader('3'), 3000);
  assert.strictEqual(parseRetryAfterHeader('garbage'), null);
  assert.strictEqual(parseRetryAfterHeader(undefined), null);
  const future = new Date(Date.now() + 5000).toUTCString();
  const delta = parseRetryAfterHeader(future);
  assert.ok(delta !== null && delta > 0 && delta <= 5000, `expected ~5000ms, got ${delta}`);
});

test('retriable status detection honors 429, 5xx, and 403 with Retry-After', () => {
  assert.strictEqual(isRetriableStatus(429, {}), true);
  for (const status of [500, 502, 503, 504]) assert.strictEqual(isRetriableStatus(status, {}), true, String(status));
  assert.strictEqual(isRetriableStatus(403, {}), false);
  assert.strictEqual(isRetriableStatus(403, { headers: { 'retry-after': '0' } }), true);
  assert.strictEqual(isRetriableStatus(404, {}), false);
  assert.strictEqual(isRetriableStatus(200, {}), false);
});

test('backoff delay doubles with jitter and is capped, honoring Retry-After', () => {
  assert.strictEqual(retryDelayMs(0, null, () => 0.5), 250);
  assert.strictEqual(retryDelayMs(1, null, () => 0.5), 500);
  assert.strictEqual(retryDelayMs(2, null, () => 0.5), 1000);
  assert.strictEqual(retryDelayMs(0, null, () => 1), 500);
  assert.strictEqual(retryDelayMs(0, null, () => 0), 0);
  assert.strictEqual(retryDelayMs(10, null, () => 1), 30000);
  assert.strictEqual(retryDelayMs(0, { headers: { 'retry-after': '2' } }, () => 0.5), 2000);
  assert.strictEqual(retryDelayMs(0, { headers: { 'retry-after': '999' } }, () => 1), 30000);
});

test('apiJson retries 429 responses and honors Retry-After', async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    if (calls === 1) return { ok: false, status: 429, statusText: 'Too Many Requests', headers: { 'retry-after': '0' }, text: async () => 'rate limited' };
    return { ok: true, status: 200, statusText: 'OK', headers: {}, text: async () => '{"a":1}' };
  };
  const payload = await apiJson(fetchImpl, 't', 'https://api.github.com', '/user', {}, { sleep: instantSleep });
  assert.deepStrictEqual(payload, { a: 1 });
  assert.strictEqual(calls, 2);
});

test('apiJson retries 5xx responses', async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    if (calls === 1) return { ok: false, status: 503, statusText: 'Service Unavailable', headers: { 'retry-after': '0' }, text: async () => '' };
    return { ok: true, status: 200, statusText: 'OK', headers: {}, text: async () => '[]' };
  };
  const payload = await apiJson(fetchImpl, 't', 'https://api.github.com', '/repos/octo/repo/issues/1/comments', {}, { sleep: instantSleep });
  assert.deepStrictEqual(payload, []);
  assert.strictEqual(calls, 2);
});

test('403 without a Retry-After header is not retried', async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    return { ok: false, status: 403, statusText: 'Forbidden', headers: {}, text: async () => 'permission denied' };
  };
  await assert.rejects(apiJson(fetchImpl, 't', 'https://api.github.com', '/user', {}, { sleep: instantSleep }), /403/);
  assert.strictEqual(calls, 1);
});

test('apiJson gives up after the final attempt and reports the failure', async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    return { ok: false, status: 429, statusText: 'Too Many Requests', headers: { 'retry-after': '0' }, text: async () => '' };
  };
  await assert.rejects(
    apiJson(fetchImpl, 't', 'https://api.github.com', '/user', {}, { sleep: instantSleep }),
    /GitHub API 429/
  );
  assert.strictEqual(calls, API_MAX_ATTEMPTS);
});

test('apiFetch applies the same retry behavior to raw responses', async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    if (calls === 1) throw new Error('EAI_AGAIN');
    if (calls === 2) return { ok: false, status: 500, statusText: 'Internal Server Error', headers: { 'retry-after': '0' }, text: async () => '' };
    return { ok: true, status: 200, statusText: 'OK', headers: {}, text: async () => '{}' };
  };
  const response = await apiFetch(fetchImpl, 't', 'https://api.github.com', '/user', {}, { sleep: instantSleep });
  assert.strictEqual(response.status, 200);
  assert.strictEqual(calls, 3);
});

test('apiFetch does not blindly retry ambiguous moderation POST failures', async () => {
  for (const failure of [
    { kind: 'server', response: { ok: false, status: 500, statusText: 'Internal Server Error', headers: {}, text: async () => '' } },
    { kind: 'network', error: new Error('ECONNRESET') }
  ]) {
    let calls = 0;
    const fetchImpl = async () => {
      calls += 1;
      if (failure.response) return failure.response;
      throw failure.error;
    };
    if (failure.response) {
      const response = await apiFetch(fetchImpl, 't', 'https://api.github.com', '/repos/o/r/issues/1/comments', { method: 'POST', body: '{}' }, { sleep: instantSleep });
      assert.strictEqual(response.status, 500);
    } else {
      await assert.rejects(apiFetch(fetchImpl, 't', 'https://api.github.com', '/repos/o/r/issues/1/comments', { method: 'POST', body: '{}' }, { sleep: instantSleep }), /ECONNRESET/);
    }
    assert.strictEqual(calls, 1, failure.kind);
  }
});
