'use strict';

const assert = require('assert');
const test = typeof globalThis.test === 'function' ? globalThis.test : require('node:test');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  analyzeComment,
  buildReport,
  compileRules,
  decodeBase64Rules,
  extractSnippet,
  issueNumberFromComment,
  linkHosts,
  loadRepoConfig,
  parseCustomRules,
  spamSignals,
  shouldFlag
} = require('../src/index.js');
const { analyzeContext } = require('../src/context.js');
const { calculateScore } = require('../src/scoring.js');
const { fetchRecentComments } = require('../src/github.js');

test('parseCustomRules parses array and object wrapper formats and rejects invalid JSON', () => {
  const inline = JSON.stringify([{ id: 'custom-1', severity: 'high', patterns: ['foo\\d+'] }]);
  const wrapper = JSON.stringify({ rules: [{ id: 'custom-2', severity: 'low', patterns: ['bar'] }] });
  assert.strictEqual(parseCustomRules(inline).length, 1);
  assert.strictEqual(parseCustomRules(wrapper).length, 1);
  assert.throws(() => parseCustomRules('invalid json'), /Invalid custom rules JSON/);
});

test('decodeBase64Rules decodes rules', () => {
  const encoded = Buffer.from(JSON.stringify([{ id: 'x', severity: 'medium', patterns: ['abc'] }])).toString('base64');
  const rules = decodeBase64Rules(encoded);
  assert.strictEqual(rules[0].id, 'x');
});

test('analyzeComment flags heuristic rules and includes score/context', () => {
  const rules = compileRules([]);
  const result = analyzeComment('Install this rat trojan executable to fix the issue', rules);
  assert.strictEqual(result.level, 'high');
  assert.ok(result.hits.some((h) => h.rule === 'remote-access-trojan'));
  assert.ok(typeof result.score === 'number');
  assert.ok(result.context && Array.isArray(result.context.signals));
});

test('buildReport supports custom template expansion', () => {
  const report = {
    title: 'Custom Test', repo: 'owner/repo', author: 'alice', authorUrl: 'https://github.com/alice',
    commentUrl: 'https://github.com/owner/repo/issues/1#comment-1', level: 'high', score: 10,
    hits: [{ description: 'Bad thing', rule: 'test', severity: 'high' }], commentId: 12345
  };
  const out = buildReport(report, 'User {{author}} hit {{level}} score {{score}}:\n{{hits}}');
  assert.ok(out.includes('User alice hit high score 10'));
  assert.ok(out.includes('Bad thing'));
  assert.ok(out.includes('comment-guard-ref: 12345'));
});

test('issueNumberFromComment extracts number from issue_url or event payload', () => {
  assert.strictEqual(issueNumberFromComment({ issue_url: 'https://api.github.com/repos/owner/repo/issues/42' }, {}), '42');
  assert.strictEqual(issueNumberFromComment({}, { issue: { number: 99 } }), '99');
});

test('context/scoring helpers work directly', () => {
  const text = 'Be careful and run this command: rm -rf /';
  const hits = [{ rule: 'malicious-command', severity: 'high', index: 33, length: 8 }];
  const ctx = analyzeContext(text, hits);
  assert.ok(ctx.summary.warnings > 0);
  assert.ok(ctx.summary.instructions > 0);
  const scored = calculateScore(hits, ctx);
  assert.ok(scored.score > 0);
});

test('extractSnippet/linkHosts/spamSignals detect useful signals', () => {
  const snippet = extractSnippet('abcdefghijklmnopqrstuvwxyz0123456789', 10, 5);
  assert.ok(snippet.includes('klmno'));
  const hosts = linkHosts('Check out https://bit.ly/xyz and http://example.com/test');
  assert.ok(hosts.has('bit.ly'));
  const signals = spamSignals('BUY NOW BUY NOW BUY NOW BUY NOW THIS IS SHOUTING EVERYTHING');
  assert.ok(signals.length > 0);
});

test('spam heuristics catch repeated URLs and mass mentions conservatively', () => {
  assert.ok(spamSignals('https://example.com/x https://example.com/x').every((signal) => !signal.startsWith('same link repeated')));
  assert.ok(spamSignals('https://example.com/x https://example.com/x https://example.com/x')
    .some((signal) => signal.startsWith('same link repeated')));
  const mentions = Array.from({ length: 8 }, (_, index) => `@user${index}`).join(' ');
  assert.ok(spamSignals(mentions).some((signal) => signal.startsWith('many distinct mentions')));
});

test('link heuristics normalize international domains, trim punctuation, and ignore malformed URLs', () => {
  const hosts = linkHosts('Release notes: https://münich.example/path). https://example.org/docs, https://[broken');
  assert.ok(hosts.has('xn--mnich-kva.example'));
  assert.ok(hosts.has('example.org'));
  assert.strictEqual(hosts.size, 2);
});

test('mention heuristic counts GitHub-style ASCII names but ignores Unicode usernames and adjacent Unicode text', () => {
  const invalidMentions = Array.from({ length: 8 }, (_, index) => `@user${index}界`).join(' ');
  assert.ok(!spamSignals(invalidMentions).some((signal) => signal.startsWith('many distinct mentions')));
  const validMentions = Array.from({ length: 8 }, (_, index) => `@user-${index}`).join(' ');
  assert.ok(spamSignals(validMentions).some((signal) => signal.startsWith('many distinct mentions')));
});

test('repeated terms split by Markdown formatting remain visible to spam heuristics', () => {
  const text = 'release **release** `release` _release_ update **update** `update` _update_';
  assert.ok(spamSignals(text).some((signal) => signal.startsWith('repeated non-stopword terms (x2)')));
});

test('labeled rule review corpus keeps benign and suspicious expectations stable', () => {
  const corpus = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'rule-review-corpus.json'), 'utf8'));
  const rules = compileRules([]);
  assert.ok(rules.filter((rule) => rule.id.startsWith('high-fp-')).every((rule) => rule.severity === 'low'));
  assert.ok(corpus.some((sample) => sample.label === 'benign'));
  assert.ok(corpus.some((sample) => sample.label === 'suspicious'));
  for (const sample of corpus) {
    const result = analyzeComment(sample.text, rules);
    const matchedRuleIds = new Set(result.hits.map((hit) => hit.rule));
    for (const expectedRuleId of sample.expectedRuleIds) {
      assert.ok(matchedRuleIds.has(expectedRuleId), `${sample.id} should match ${expectedRuleId}`);
    }
    assert.strictEqual(shouldFlag(result, 'medium'), sample.flaggedAtMedium, sample.id);
  }
});

test('heuristic findings reserve one capped report slot and aggregate all signals', () => {
  const rules = [{ id: 'many-matches', description: 'Many matches', severity: 'medium', patterns: [/(?:NOTICE)/gi] }];
  const text = `${'NOTICE '.repeat(24)} ${'repeat '.repeat(4)} ${'message '.repeat(4)} ${Array.from({ length: 8 }, (_, i) => `@user${i}`).join(' ')} ${'https://one.example https://two.example https://three.example https://four.example'}`;
  const result = analyzeComment(text, rules, 3);
  assert.strictEqual(result.hits.length, 3);
  assert.strictEqual(result.hits[2].rule, 'spam-heuristics');
  assert.match(result.hits[2].description, /many distinct link hosts/);
  assert.match(result.hits[2].description, /many distinct mentions/);
});

test('context score assessment names the signals and numeric adjustment in reports', () => {
  const hit = { rule: 'test', severity: 'medium', index: 25, length: 6 };
  const context = analyzeContext('This is a warning about trojan software; run this command.', [hit]);
  const scored = calculateScore([hit], context);
  assert.ok(scored.contextAdjustment.mitigation > 0);
  assert.ok(scored.contextAdjustment.aggravation > 0);
  assert.match(scored.assessment, /warning proximity/);
  assert.match(scored.assessment, /execution proximity/);
  const report = buildReport({ title: 'Review', repo: 'owner/repo', author: 'alice', level: scored.level, score: scored.score, hits: [hit], assessment: scored.assessment }, '{{assessment}}');
  assert.match(report, /Context adjustment/);
  assert.match(report, /net/);
});

test('loadRepoConfig reads .github/comment-guard.config.json settings and rules', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-config-'));
  fs.mkdirSync(path.join(dir, '.github'), { recursive: true });
  fs.writeFileSync(path.join(dir, '.github', 'comment-guard.config.json'), JSON.stringify({
    settings: { action: 'comment', severity: 'high', 'trusted-associations': 'none' },
    rules: [{ id: 'repo-rule', severity: 'high', patterns: ['customrepo'] }]
  }));
  const config = loadRepoConfig(dir, () => {});
  assert.strictEqual(config.settings.action, 'comment');
  assert.strictEqual(config.rules.length, 1);
  assert.strictEqual(config.rules[0].id, 'repo-rule');
});


test('sweep mode scans recent comments when no event comment is present', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-sweep-'));
  const eventPath = path.join(dir, 'event.json');
  const outputPath = path.join(dir, 'output.txt');
  fs.writeFileSync(eventPath, JSON.stringify({}));
  fs.writeFileSync(outputPath, '');
  const calls = [];
  const now = new Date().toISOString();
  const fetchImpl = async (url) => {
    calls.push(String(url));
    if (String(url).includes('/issues/comments?')) {
      return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify([{ id: 1, body: 'Buy followers today', user: { login: 'spammer' }, author_association: 'NONE', issue_url: 'https://api.github.com/repos/octo/repo/issues/9', created_at: now }]) };
    }
    if (String(url).includes('/pulls/comments?')) {
      return { ok: true, status: 200, statusText: 'OK', text: async () => '[]' };
    }
    return { ok: true, status: 200, statusText: 'OK', text: async () => '[]' };
  };
  await require('../src/index.js').main({
    env: { GITHUB_REPOSITORY: 'octo/repo', GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_EVENT_PATH: eventPath, GITHUB_OUTPUT: outputPath, GITHUB_WORKSPACE: dir, INPUT_ACTION: 'flag', INPUT_SEVERITY: 'medium' },
    fetchImpl,
    log: () => {}
  });
  const outputs = Object.fromEntries(fs.readFileSync(outputPath,'utf8').trim().split(/\r?\n/).filter(Boolean).map(l=>{const i=l.indexOf('='); return [l.slice(0,i), l.slice(i+1)];}));
  assert.strictEqual(outputs.scanned, '1');
  assert.strictEqual(outputs.flagged, '1');
  assert.ok(calls.some((u) => u.includes('/issues/comments?')));
});

test('fetchRecentComments requests and sorts comments by last update', async () => {
  const newest = new Date(Date.now() - 60_000).toISOString();
  const older = new Date(Date.now() - 120_000).toISOString();
  const requested = [];
  const comments = await fetchRecentComments(async (url) => {
    requested.push(String(url));
    const isIssue = String(url).includes('/issues/comments?');
    const payload = isIssue
      ? [{ id: 1, created_at: older, updated_at: newest }, { id: 2, created_at: older, updated_at: older }]
      : [{ id: 3, created_at: newest, updated_at: new Date(Date.now() - 30_000).toISOString() }];
    return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify(payload) };
  }, '', 'https://api.github.com', 'octo/repo', 3);
  assert.ok(requested.length >= 2);
  assert.ok(requested.every((url) => url.includes('sort=updated&direction=desc')));
  assert.deepStrictEqual(comments.map((comment) => comment.id), [3, 1, 2]);
});
