'use strict';

const assert = require('assert');
const { calculateScore } = require('../src/scoring.js');
const { analyzeContext } = require('../src/context.js');
const { buildReport, issueNumberFromComment } = require('../src/index.js');

test('scoring.js calculates baseScore and applies mitigation for hits near warning', () => {
  const hits = [
    { rule: 'test-rule', severity: 'medium', index: 10, length: 5 }
  ];
  const contextResult = {
    signals: [
      { type: 'hit-near-warning', rule: 'test-rule', index: 10 }
    ],
    summary: { warnings: 1, instructions: 0, indicators: 0 }
  };
  const result = calculateScore(hits, contextResult);
  assert.ok(result.score < result.baseScore);
  assert.ok(result.assessment.includes('Mitigated'));
});

test('context.js analyzeContext identifies warning language and execution instructions', () => {
  const text = 'Be careful and run this command: rm -rf /';
  const hits = [{ rule: 'malicious-command', severity: 'high', index: 32, length: 9 }];
  const result = analyzeContext(text, hits);
  assert.ok(result.summary.warnings > 0);
  assert.ok(result.summary.instructions > 0);
  assert.ok(result.signals.some(s => s.type === 'hit-near-instruction'));
});

test('buildReport handles custom template expansion correctly', () => {
  const report = {
    title: 'Custom Test',
    repo: 'owner/repo',
    author: 'alice',
    authorUrl: 'https://github.com/alice',
    commentUrl: 'https://github.com/owner/repo/issues/1#comment-1',
    level: 'high',
    score: 10,
    hits: [{ description: 'Bad thing', rule: 'test', severity: 'high' }],
    commentId: 12345
  };
  const template = 'User {{author}} hit {{level}} score {{score}}:\n{{hits}}';
  const out = buildReport(report, template);
  assert.ok(out.includes('User alice hit high score 10'));
  assert.ok(out.includes('Bad thing'));
  assert.ok(out.includes('comment-guard-ref: 12345'));
});

test('issueNumberFromComment extracts number from issue_url or event payload', () => {
  const comment = { issue_url: 'https://api.github.com/repos/owner/repo/issues/42' };
  assert.strictEqual(issueNumberFromComment(comment, {}), '42');

  const eventIssue = { issue: { number: 99 } };
  assert.strictEqual(issueNumberFromComment({}, eventIssue), '99');
});
