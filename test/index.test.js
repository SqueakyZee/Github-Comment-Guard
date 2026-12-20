'use strict';

const assert = require('assert');

const {
  analyzeComment,
  compileRules,
  normalizeSeverity,
  parseCustomRules,
  shouldFlag
} = require('../src/index.js');

test('severity normalization uses a safe default', () => {
  assert.strictEqual(normalizeSeverity('HIGH'), 'high');
  assert.strictEqual(normalizeSeverity('invalid'), 'medium');
});

test('custom rules accept an array or rules wrapper', () => {
  const rule = { id: 'my-rule', severity: 'high', patterns: ['custom\\s+spam'] };
  assert.strictEqual(parseCustomRules(JSON.stringify([rule])).length, 1);
  assert.strictEqual(parseCustomRules(JSON.stringify({ rules: [rule] })).length, 1);
  assert.throws(() => parseCustomRules('{invalid'), /Invalid custom rules JSON/);
  assert.throws(() => parseCustomRules(JSON.stringify([{ patterns: ['('] }])), /invalid pattern/);
  assert.throws(() => parseCustomRules(JSON.stringify([{ severity: 'urgent', patterns: ['spam'] }])), /invalid severity/);
});

test('compiled rules combine custom rules with the small bundled defaults', () => {
  const compiled = compileRules(parseCustomRules(JSON.stringify([
    { id: 'custom-rule', patterns: ['custom\\s+spam'] }
  ])));
  assert.ok(compiled.some((rule) => rule.id === 'custom-rule'));
  assert.ok(compiled.some((rule) => rule.id === 'obvious-promotion-spam'));
  assert.ok(compiled.some((rule) => rule.id === 'malicious-commands'));
  assert.ok(compiled.length <= 4);
});

test('analysis matches configured patterns case-insensitively', () => {
  const rules = parseCustomRules(JSON.stringify([
    { id: 'blocked-word', severity: 'high', patterns: ['badword'] }
  ]));
  const result = analyzeComment('This contains BADWORD.', rules);
  assert.strictEqual(result.level, 'high');
  assert.strictEqual(result.hits[0].rule, 'blocked-word');
});

test('severity threshold controls whether a comment is flagged', () => {
  const rules = parseCustomRules(JSON.stringify([
    { id: 'medium-rule', severity: 'medium', patterns: ['match'] }
  ]));
  const result = analyzeComment('match', rules);
  assert.strictEqual(shouldFlag(result, 'medium'), true);
  assert.strictEqual(shouldFlag(result, 'high'), false);
  assert.strictEqual(shouldFlag(analyzeComment('safe text', rules), 'low'), false);
});

test('built-in defaults target obvious promotion spam, not general security terms', () => {
  const rules = compileRules([]);
  assert.strictEqual(shouldFlag(analyzeComment('Buy followers today', rules), 'medium'), true);
  assert.strictEqual(shouldFlag(analyzeComment('Metasploit is used in this tutorial', rules), 'medium'), false);
});
