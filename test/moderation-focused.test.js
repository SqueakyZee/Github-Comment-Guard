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
  loadDefaultRules,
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

test('trusted author associations are parsed and matched', () => {
  assert.deepStrictEqual([...parseAssociations('')].sort(), ['COLLABORATOR', 'MEMBER', 'OWNER']);
  assert.deepStrictEqual([...parseAssociations(' owner , contributor ')].sort(), ['CONTRIBUTOR', 'OWNER']);
  assert.strictEqual(parseAssociations('none').size, 0);
  const trusted = parseAssociations('');
  assert.strictEqual(isTrustedAuthor({ author_association: 'MEMBER' }, trusted), true);
  assert.strictEqual(isTrustedAuthor({ author_association: 'NONE' }, trusted), false);
});

test('flag mode reports a match without deleting', async () => {
  const { calls, outputs } = await runAction({ event: commentEvent('Buy followers today') });
  assert.strictEqual(calls.length, 0);
  assert.strictEqual(outputs.scanned, '1');
  assert.strictEqual(outputs.flagged, '1');
  assert.strictEqual(outputs.moderated, '0');
  assert.strictEqual(outputs.action, 'flag');
});

test('repository config action and severity override workflow inputs', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-config-'));
  fs.mkdirSync(path.join(workspace, '.github'), { recursive: true });
  fs.writeFileSync(path.join(workspace, '.github', 'comment-guard.config.json'), JSON.stringify({
    settings: { action: 'delete', severity: 'low' },
    rules: [{ id: 'medium-rule', severity: 'medium', patterns: ['mediumtrigger'] }]
  }));

  const { calls, outputs } = await runAction({
    env: {
      GITHUB_WORKSPACE: workspace,
      INPUT_ACTION: '',
      INPUT_SEVERITY: '',
      INPUT_TOKEN: 'test-token'
    },
    event: commentEvent('mediumtrigger')
  });
  assert.strictEqual(outputs.action, 'delete');
  assert.strictEqual(outputs.severity, 'low');
  assert.strictEqual(outputs.flagged, '1');
  const deleteCall = calls.find((c) => c.options.method === 'DELETE');
  assert.ok(deleteCall);

  const workflowInputs = await runAction({
    env: {
      GITHUB_WORKSPACE: workspace,
      INPUT_ACTION: 'flag',
      INPUT_SEVERITY: 'high',
      INPUT_TOKEN: 'test-token'
    },
    event: commentEvent('mediumtrigger')
  });
  assert.strictEqual(workflowInputs.outputs.action, 'delete');
  assert.strictEqual(workflowInputs.outputs.severity, 'low');
  assert.strictEqual(workflowInputs.outputs.flagged, '1');
  assert.ok(workflowInputs.calls.some((call) => call.options.method === 'DELETE'));
});

test('delete mode removes an issue comment with the supplied token', async () => {
  const { calls, outputs } = await runAction({ env: { INPUT_ACTION: 'delete', INPUT_TOKEN: 'test-token' }, event: commentEvent('Buy followers today') });
  const deleteCall = calls.find((c) => c.options.method === 'DELETE');
  assert.ok(deleteCall);
  assert.strictEqual(deleteCall.url, 'https://api.github.com/repos/octo/repo/issues/comments/123');
  assert.strictEqual(deleteCall.options.headers.Authorization, 'Bearer test-token');
  assert.strictEqual(outputs.moderated, '1');
});

test('delete mode uses the review-comment route for pull request review comments', async () => {
  const { calls } = await runAction({ env: { INPUT_ACTION: 'delete', INPUT_TOKEN: 't', GITHUB_EVENT_NAME: 'pull_request_review_comment' }, event: commentEvent('Buy followers today') });
  const deleteCall = calls.find((c) => c.options.method === 'DELETE');
  assert.ok(deleteCall);
  assert.strictEqual(deleteCall.url, 'https://api.github.com/repos/octo/repo/pulls/comments/123');
});

test('comment mode posts a moderation comment with marker', async () => {
  const fetchImpl = async (url) => {
    if (String(url).includes('/issues/1/comments?')) return { ok: true, status: 200, statusText: 'OK', text: async () => '[]' };
    return { ok: true, status: 201, statusText: 'Created', text: async () => '{"id":999}' };
  };
  const { calls, outputs } = await runAction({ env: { INPUT_ACTION: 'comment', INPUT_TOKEN: 't' }, event: { action: 'created', issue: { number: 1 }, comment: { id: 55, body: 'Buy followers today', user: { login: 'spammer' }, author_association: 'NONE', html_url: 'https://github.com/octo/repo/issues/1#issuecomment-55', issue_url: 'https://api.github.com/repos/octo/repo/issues/1' } }, fetchImpl });
  assert.strictEqual(outputs.flagged, '1');
  assert.strictEqual(outputs.moderated, '1');
  const post = calls.find((c) => c.options.method === 'POST' && String(c.options.body || '').includes('comment-guard-ref: 55'));
  assert.ok(post);
});

test('ambiguous comment POST is verified by marker without a duplicate retry', async () => {
  let comments = [];
  let postCount = 0;
  const fetchImpl = async (url, options = {}) => {
    const route = String(url);
    if (route.endsWith('/user')) return { ok: true, status: 200, statusText: 'OK', text: async () => '{"login":"guard[bot]"}' };
    if (route.includes('/issues/1/comments?')) return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify(comments) };
    if (options.method === 'POST') {
      postCount += 1;
      const data = JSON.parse(options.body);
      comments.push({ id: 999, body: data.body, user: { login: 'guard[bot]', type: 'Bot' } });
      return { ok: false, status: 500, statusText: 'Internal Server Error', text: async () => 'upstream error' };
    }
    throw new Error(`Unexpected request ${options.method || 'GET'} ${route}`);
  };
  const { outputs } = await runAction({
    env: { INPUT_ACTION: 'comment', INPUT_TOKEN: 't' },
    event: { action: 'created', issue: { number: 1 }, comment: { id: 56, body: 'Buy followers today', user: { login: 'spammer' }, author_association: 'NONE', issue_url: 'https://api.github.com/repos/octo/repo/issues/1' } },
    fetchImpl
  });
  assert.strictEqual(outputs.moderated, '1');
  assert.strictEqual(postCount, 1);
});

test('actual delete permission failure is surfaced without an earlier write', async () => {
  const { calls, outputs } = await runAction({
    env: { INPUT_ACTION: 'delete', INPUT_TOKEN: 't' },
    event: commentEvent('Buy followers today'),
    fetchImpl: async (url, options) => {
      if (String(url).endsWith('/issues/comments/123') && options.method === 'DELETE') {
        return { ok: false, status: 403, statusText: 'Forbidden', text: async () => 'permission denied' };
      }
      return { ok: true, status: 204, statusText: 'No Content', text: async () => '' };
    }
  });
  assert.strictEqual(outputs.flagged, '1');
  assert.strictEqual(outputs.moderated, '0');
  const deleteCall = calls.find((c) => c.options.method === 'DELETE');
  assert.ok(deleteCall, 'delete attempted directly');
  assert.strictEqual(deleteCall.url, 'https://api.github.com/repos/octo/repo/issues/comments/123');
  assert.strictEqual(calls.filter((call) => call.options.method === 'POST').length, 0);
});

test('scan timeouts default to review and skip all moderation actions', async () => {
  const logs = [];
  const { calls, outputs } = await runAction({
    env: { INPUT_ACTION: 'delete', INPUT_TOKEN: 't' },
    event: commentEvent('slow content'),
    scanCommentImpl: async () => ({
      timedOut: true,
      hits: [{ rule: 'scan-timeout', severity: 'high' }],
      level: 'low', score: 0,
      assessment: 'Scan timed out and could not be evaluated.'
    }),
    log: (line) => logs.push(line)
  });
  assert.strictEqual(outputs.flagged, '1');
  assert.strictEqual(outputs.moderated, '0');
  assert.strictEqual(outputs.level, 'low');
  assert.strictEqual(calls.filter((call) => ['POST', 'DELETE'].includes(call.options.method)).length, 0);
  assert.ok(logs.some((line) => line.includes('flagged for manual review')));
});

test('scan-timeout-action=delete respects dry-run and requires a token', async () => {
  const timeoutScanner = async () => ({ timedOut: true, hits: [{ rule: 'scan-timeout', severity: 'high' }], level: 'high', score: 999 });
  const dryRun = await runAction({
    env: { INPUT_ACTION: 'flag', 'INPUT_SCAN-TIMEOUT-ACTION': 'delete', INPUT_DRY_RUN: 'true' },
    event: commentEvent('slow content'),
    scanCommentImpl: timeoutScanner
  });
  assert.strictEqual(dryRun.outputs.flagged, '1');
  assert.strictEqual(dryRun.outputs.moderated, '0');
  await assert.rejects(runAction({
    env: { INPUT_ACTION: 'flag', 'INPUT_SCAN-TIMEOUT-ACTION': 'delete' },
    event: commentEvent('slow content'),
    scanCommentImpl: timeoutScanner
  }), /Set the token input/);
  await assert.rejects(runAction({
    env: { 'INPUT_SCAN-TIMEOUT-ACTION': 'comment' },
    event: commentEvent('x')
  }), /Unknown scan-timeout-action/);
});

test('dry-run prevents mutating actions', async () => {
  const { calls, outputs } = await runAction({ env: { INPUT_ACTION: 'delete', INPUT_TOKEN: 't', INPUT_DRY_RUN: 'true' }, event: commentEvent('Buy followers today') });
  const mutating = calls.filter((c) => c.options.method === 'DELETE' || c.options.method === 'POST');
  assert.strictEqual(mutating.length, 0);
  assert.strictEqual(outputs.flagged, '1');
  assert.strictEqual(outputs.moderated, '0');
});

test('trusted commenters are skipped by default but can be scanned with none', async () => {
  for (const association of ['OWNER', 'MEMBER', 'COLLABORATOR']) {
    const { calls, outputs } = await runAction({ env: { INPUT_ACTION: 'delete', INPUT_TOKEN: 't' }, event: commentEvent('Buy followers today', { author_association: association }) });
    const mutating = calls.filter((c) => c.options.method === 'DELETE' || c.options.method === 'POST');
    assert.strictEqual(mutating.length, 0, association);
    assert.strictEqual(outputs.scanned, '0', association);
  }
  const scanned = await runAction({ env: { INPUT_ACTION: 'delete', INPUT_TOKEN: 't', 'INPUT_TRUSTED-ASSOCIATIONS': 'none' }, event: commentEvent('Buy followers today', { author_association: 'OWNER' }) });
  const deleteCalls = scanned.calls.filter((c) => c.options.method === 'DELETE');
  assert.strictEqual(deleteCalls.length, 1);
});

test('deleted-comment events are ignored and unsupported events rejected', async () => {
  const ignored = await runAction({ event: commentEvent('Buy followers today', {}, 'deleted') });
  assert.strictEqual(ignored.outputs.scanned, '0');
  await assert.rejects(runAction({ env: { GITHUB_EVENT_NAME: 'push' }, event: commentEvent('x') }), /supports/);
});

test('a comment already gone is not an error', async () => {
  const { outputs } = await runAction({ env: { INPUT_ACTION: 'delete', INPUT_TOKEN: 't' }, event: commentEvent('Buy followers today'), fetchImpl: async () => ({ ok: false, status: 404, statusText: 'Not Found', text: async () => '' }) });
  assert.strictEqual(outputs.flagged, '1');
  assert.strictEqual(outputs.moderated, '0');
});

test('scan timeout input is validated', () => {
  assert.strictEqual(parseScanTimeout(''), 2000);
  assert.strictEqual(parseScanTimeout(' 500 '), 500);
  for (const bad of ['abc', '-5', '50', '99999', '1.5', '1e3']) assert.throws(() => parseScanTimeout(bad), /scan-timeout-ms/, bad);
});

test('the threaded scan gives the same answer as the direct scan', async () => {
  const rules = compileRules(parseCustomRules(JSON.stringify([{ id: 'blocked-word', severity: 'high', patterns: ['badword'] }])));
  for (const text of ['This contains BADWORD.', 'Buy followers today', 'Thanks, this fixed my build!', '']) {
    const threaded = await analyzeCommentWithTimeout(text, rules, 5000);
    const direct = analyzeComment(text, rules);
    assert.strictEqual(threaded.level, direct.level, text);
    assert.strictEqual(threaded.hits.length, direct.hits.length, text);
    const threadedRuleOnly = await analyzeCommentWithTimeout(text, rules, 5000, 20, 150, false);
    const directRuleOnly = analyzeComment(text, rules, 20, 150, false);
    assert.strictEqual(threadedRuleOnly.level, directRuleOnly.level, `context disabled: ${text}`);
    assert.strictEqual(threadedRuleOnly.score, directRuleOnly.score, `context disabled: ${text}`);
  }
  const weightedRules = parseCustomRules(JSON.stringify([
    { id: 'weighted-thread-rule', severity: 'high', scoreWeight: 1, patterns: ['weightedmarker'] }
  ]));
  const weightedThreaded = await analyzeCommentWithTimeout('weightedmarker', weightedRules, 5000);
  const weightedDirect = analyzeComment('weightedmarker', weightedRules);
  assert.strictEqual(weightedThreaded.score, weightedDirect.score);
  assert.strictEqual(weightedThreaded.score, 1);
});

test('a scan that runs too long is stopped and reported as indeterminate', async () => {
  const SLOW_COMMENT = 'a'.repeat(30) + '!';
  const slowRule = { id: 'slow-rule', description: 'slow-rule', severity: 'low', patterns: [new RegExp('(a+)+$', 'gi')] };
  const start = Date.now();
  const result = await analyzeCommentWithTimeout(SLOW_COMMENT, [slowRule], 300);
  assert.strictEqual(result.timedOut, true);
  assert.strictEqual(result.level, 'low');
  assert.strictEqual(result.hits[0].rule, 'scan-timeout');
  assert.match(result.hits[0].description, /could not be evaluated/);
  assert.doesNotMatch(result.hits[0].description, /hostile/);
  assert.ok(Date.now() - start < 3000);
});
