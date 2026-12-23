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

test('severity normalization uses a safe default', () => {
  assert.strictEqual(normalizeSeverity('HIGH'), 'high');
  assert.strictEqual(normalizeSeverity('invalid'), 'medium');
  assert.strictEqual(normalizeSeverity('invalid', 'high'), 'high');
});

test('custom rules accept an array or rules wrapper', () => {
  const rule = { id: 'my-rule', severity: 'high', patterns: ['custom\\s+spam'] };
  assert.strictEqual(parseCustomRules(JSON.stringify([rule])).length, 1);
  assert.strictEqual(parseCustomRules(JSON.stringify({ rules: [rule] })).length, 1);
  assert.throws(() => parseCustomRules('{invalid'), /Invalid custom rules JSON/);
  assert.throws(() => parseCustomRules(JSON.stringify([{ patterns: ['('] }])), /invalid pattern/);
  assert.throws(() => parseCustomRules(JSON.stringify([{ severity: 'urgent', patterns: ['spam'] }])), /invalid severity/);
});

test('rule exclusions suppress matches inside listed whole words only', () => {
  const rules = parseCustomRules(JSON.stringify([
    { id: 'ambiguous', severity: 'high', patterns: ['cat'], exclusions: ['Catalog'] }
  ]));
  assert.strictEqual(analyzeComment('A catalog entry', rules).hits.length, 0);
  assert.strictEqual(analyzeComment('That cat is asleep', rules).hits.length, 1);
  assert.throws(() => parseCustomRules(JSON.stringify([
    { id: 'bad-exclusions', patterns: ['trigger'], exclusions: 'allowed' }
  ])), /exclusions must be an array/);
  assert.throws(() => parseCustomRules(JSON.stringify([
    { id: 'too-many-exclusions', patterns: ['trigger'], exclusions: Array(101).fill('allowed') }
  ])), /at most 100 words/);
  assert.throws(() => parseCustomRules(JSON.stringify([
    { id: 'long-exclusion', patterns: ['trigger'], exclusions: ['x'.repeat(129)] }
  ])), /up to 128 characters/);
});

test('custom rule input limits bound JSON, rule, pattern, and pattern count sizes', () => {
  assert.throws(() => parseCustomRules(JSON.stringify({ rules: [], note: 'x'.repeat(MAX_RULES_JSON_BYTES) })), /byte limit/);
  assert.throws(() => decodeBase64Rules('A'.repeat(MAX_RULES_BASE64_CHARS + 1)), /decoded-size limit/);
  assert.throws(() => parseCustomRules(JSON.stringify(Array.from({ length: MAX_RULES_PER_SOURCE + 1 }, (_, i) => ({ id: `r${i}`, patterns: ['x'] })))), /at most/);
  assert.throws(() => parseCustomRules(JSON.stringify([{ patterns: Array(MAX_PATTERNS_PER_RULE + 1).fill('x') }])), /at most/);
  assert.throws(() => parseCustomRules(JSON.stringify([{ patterns: ['x'.repeat(MAX_PATTERN_LENGTH + 1)] }])), /character limit/);
});

test('base64 rules are decoded and validated', () => {
  const encoded = Buffer.from(JSON.stringify([{ id: 'b64', severity: 'high', patterns: ['secret'] }]), 'utf8').toString('base64');
  const rules = decodeBase64Rules(encoded);
  assert.strictEqual(rules.length, 1);
  assert.strictEqual(rules[0].id, 'b64');
  assert.deepStrictEqual(decodeBase64Rules(''), []);
});

test('compiled rules combine custom rules with default rules and keep separate rule files', () => {
  const compiled = compileRules(parseCustomRules(JSON.stringify([{ id: 'custom-rule', patterns: ['custom\\s+spam'] }])));
  for (const id of ['custom-rule','obvious-promotion-spam','malicious-command','remote-access-trojan','credential-harvesting','crypto-scam','severe-harassment','hate-speech','prompt-injection','suspicious-windows-commands','obfuscated-execution','download-and-execute']) {
    assert.ok(compiled.some((rule) => rule.id === id), `missing rule ${id}`);
  }
  const defaultRules = loadDefaultRules();
  assert.ok(defaultRules.some((r) => r.id === 'hate-speech'));
  assert.ok(defaultRules.some((r) => r.id === 'crypto-scam'));
});

test('custom rule IDs replace default rules and later custom definitions win', () => {
  const defaultRules = [{ id: 'shared', severity: 'high', patterns: [] }, { id: 'default-only', severity: 'low', patterns: [] }];
  const custom = [
    { id: 'shared', severity: 'medium', patterns: [] },
    { id: 'shared', severity: 'low', patterns: [] }
  ];
  const merged = mergeRules(custom, defaultRules);
  assert.deepStrictEqual(merged.map((rule) => [rule.id, rule.severity]), [['shared', 'low'], ['default-only', 'low']]);
});

test('same-ID custom rules fully replace default rule patterns and severity', async () => {
  const defaultRulesDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-default-rules-'));
  fs.writeFileSync(path.join(defaultRulesDir, 'rules.json'), JSON.stringify([
    { id: 'shared-rule', severity: 'high', patterns: ['override-target'] }
  ]));
  const { outputs } = await runAction({
    env: {
      INPUT_ACTION: 'flag',
      INPUT_SEVERITY: 'high',
      INPUT_RULES: JSON.stringify([{ id: 'shared-rule', severity: 'low', patterns: ['override-target'] }])
    },
    event: commentEvent('override-target'),
    rulesDir: defaultRulesDir
  });
  assert.strictEqual(outputs.flagged, '0');
  assert.strictEqual(outputs.hits, '0');
});

test('local-rules-only ignores default and action rules but uses repository-local rules', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-local-rules-'));
  fs.mkdirSync(path.join(workspace, '.github'), { recursive: true });
  fs.writeFileSync(path.join(workspace, '.github', 'comment-guard.config.json'), JSON.stringify({
    rules: [{ id: 'repo-local', severity: 'high', patterns: ['local-trigger'] }]
  }));
  const commonEnv = {
    GITHUB_WORKSPACE: workspace,
    INPUT_ACTION: 'flag',
    INPUT_SEVERITY: 'high',
    'INPUT_LOCAL-RULES-ONLY': 'true',
    INPUT_RULES: 'intentionally ignored invalid JSON'
  };
  const externalOnly = await runAction({ env: commonEnv, event: commentEvent('external-trigger') });
  assert.strictEqual(externalOnly.outputs.scanned, '1');
  assert.strictEqual(externalOnly.outputs.flagged, '0');
  const local = await runAction({ env: commonEnv, event: commentEvent('local-trigger') });
  assert.strictEqual(local.outputs.flagged, '1');
  assert.strictEqual(local.outputs.hits, '1');
});

test('local-rules-only with no valid local rules reports and skips without API calls', async () => {
  const logs = [];
  const { calls, outputs } = await runAction({
    env: {
      INPUT_ACTION: 'comment',
      'INPUT_LOCAL-RULES-ONLY': 'true',
      INPUT_RULES: 'ignored malformed JSON'
    },
    event: commentEvent('anything'),
    log: (line) => logs.push(line)
  });
  assert.strictEqual(outputs.scanned, '0');
  assert.strictEqual(outputs.flagged, '0');
  assert.strictEqual(calls.length, 0);
  assert.ok(logs.some((line) => line.includes('no rules are currently enabled')));
});

test('local-rules-only accepts only boolean input values', async () => {
  await assert.rejects(runAction({
    env: { 'INPUT_LOCAL-RULES-ONLY': 'sometimes' },
    event: commentEvent('anything')
  }), /local-rules-only must be true or false/);
});

test('custom rules reject catastrophic (ReDoS) patterns before compilation', () => {
  assert.throws(
    () => parseCustomRules(JSON.stringify([{ id: 'risky', severity: 'low', patterns: ['(a+)+$'] }])),
    /ReDoS risk/
  );
  assert.throws(
    () => parseCustomRules(JSON.stringify([{ id: 'risky', severity: 'low', patterns: ['(\\d+)+'] }])),
    /ReDoS risk/
  );
});

test('isReDoSRisk flags catastrophic shapes and accepts safe patterns', () => {
  for (const risky of ['(a+)+', '(a+)+$', '(\\d+)+', '(\\w+)+', '(.*)*', '(x|xx)+', '(a|a)+', '([a-z]+)*', '(\\s*)*', '(a+){2,}', '(a*)*']) {
    assert.strictEqual(isReDoSRisky(risky), true, `expected risky: ${risky}`);
    assert.ok(detectReDoSRisk(risky), `expected a reason: ${risky}`);
  }
  for (const safe of ['phishing', 'credential\\s*(stealer|harvester|stuffing)', '(.)\\1{20,}', '\\b(haha|lol|xd)\\b(\\s+\\b(haha|lol|xd)\\b){5,}', '("[^"\'\\n]{1,6}"\\s*\\+\\s*){2,8}', 'buy\\s+(now|cheap)', 'a{2,3}', '\\b[A-Z]{25,}\\b']) {
    assert.strictEqual(isReDoSRisky(safe), false, `expected safe: ${safe}`);
  }
});

test('lenient rule sources skip ReDoS-risky patterns with a warning instead of throwing', () => {
  const warnings = [];
  const log = (line) => warnings.push(line);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-redos-'));
  fs.mkdirSync(path.join(dir, '.github'), { recursive: true });
  fs.writeFileSync(path.join(dir, '.github', 'comment-guard.config.json'), JSON.stringify({
    rules: [
      { id: 'safe-rule', severity: 'medium', patterns: ['legitword'] },
      { id: 'risky-rule', severity: 'medium', patterns: ['(a+)+'] }
    ]
  }));
  const config = loadRepoConfig(dir, log);
  assert.strictEqual(config.rules.length, 1);
  assert.strictEqual(config.rules[0].id, 'safe-rule');
  assert.ok(warnings.some((w) => w.includes('repo-config') && w.includes('ReDoS risk')));
});

test('all default rule IDs are loaded correctly', () => {
  const rules = compileRules([]);
  const ruleIds = rules.map((r) => r.id);
  const expectedIds = [
    'obvious-promotion-spam','link-spam','suspicious-link','prompt-injection',
    'gibberish-flood','all-caps-shouting',
    'remote-access-trojan','malicious-command','malware-distribution',
    'suspicious-windows-commands','download-and-execute','obfuscated-execution',
    'string-building-near-execution','string-obfuscation-primitives',
    'bomb-making','high-fp-security-terms','high-fp-link-shorteners',
    'high-fp-hate-terms','high-fp-self-harm-terms','high-fp-violent-extremism-terms'
  ];
  for (const id of expectedIds) {
    assert.ok(ruleIds.includes(id), `missing default rule ${id}`);
  }
});

test('repository settings warn and omit invalid and unknown keys', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-settings-'));
  fs.mkdirSync(path.join(dir, '.github'));
  fs.writeFileSync(path.join(dir, '.github', 'comment-guard.config.json'), JSON.stringify({ settings: {
    action: 'delete', severity: 'high', 'pool-size': 4, 'local-rules-only': true,
    'scan-timeout-ms': 50, 'made-up-setting': 'x'
  } }));
  const warnings = [];
  const { settings } = loadRepoConfig(dir, (message) => warnings.push(message));
  assert.deepStrictEqual(settings, { action: 'delete', severity: 'high', 'pool-size': 4, 'local-rules-only': true });
  assert.ok(warnings.some((message) => message.includes('scan-timeout-ms')));
  assert.ok(warnings.some((message) => message.includes('made-up-setting')));
});
