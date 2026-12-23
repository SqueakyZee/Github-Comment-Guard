'use strict';

const assert = require('assert');
const test = typeof globalThis.test === 'function' ? globalThis.test : require('node:test');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { main } = require('../src/index.js');

function commentEvent(body, extra = {}, eventAction = 'created') {
  return { action: eventAction, comment: { id: 123, body, user: { login: 'someone' }, author_association: 'NONE', ...extra } };
}

async function runAction({ env = {}, event, fetchImpl } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'comment-guard-'));
  const eventPath = path.join(dir, 'event.json');
  const outputPath = path.join(dir, 'output.txt');
  fs.writeFileSync(eventPath, JSON.stringify(event));
  fs.writeFileSync(outputPath, '');
  const calls = [];
  const finalFetch = async (url, options) => {
    calls.push({ url, options: options || {} });
    if (fetchImpl) return fetchImpl(url, options);
    return { ok: true, status: 204, statusText: 'No Content', text: async () => '' };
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
    log: () => {}
  });
  const outputs = {};
  for (const line of fs.readFileSync(outputPath, 'utf8').split(/\r?\n/)) {
    const at = line.indexOf('=');
    if (at > 0) outputs[line.slice(0, at)] = line.slice(at + 1);
  }
  return { calls, outputs, dir };
}

test('disable-rules disables default rules but does not disable custom rules', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-disable-'));
  fs.mkdirSync(path.join(workspace, '.github'), { recursive: true });
  fs.writeFileSync(path.join(workspace, '.github', 'comment-guard.config.json'), JSON.stringify({
    settings: { action: 'flag', severity: 'medium' },
    rules: [{ id: 'obvious-promotion-spam', severity: 'medium', patterns: ['custompromo'] }]
  }));

  // Disable the default rule id; custom rule with same id should still run.
  const { outputs } = await runAction({
    env: {
      GITHUB_WORKSPACE: workspace,
      INPUT_DISABLE_RULES: 'obvious-promotion-spam'
    },
    event: commentEvent('custompromo')
  });
  assert.strictEqual(outputs.flagged, '1');

  // Built-in pattern should be disabled when only default rule is used.
  const { outputs: outputs2 } = await runAction({
    env: {
      INPUT_DISABLE_RULES: 'obvious-promotion-spam'
    },
    event: commentEvent('Buy followers today')
  });
  assert.strictEqual(outputs2.flagged, '0');
});

test('max-reported-hits limits reported hits', async () => {
  const { outputs } = await runAction({
    env: {
      INPUT_MAX_REPORTED_HITS: '1',
      INPUT_SEVERITY: 'low'
    },
    event: commentEvent('Buy followers today https://bit.ly/a https://bit.ly/b')
  });
  assert.strictEqual(outputs.flagged, '1');
  assert.strictEqual(outputs.hits, '1');
});

test('comment-age-hours skips old comments in sweep mode', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-age-'));
  const eventPath = path.join(dir, 'event.json');
  const outputPath = path.join(dir, 'output.txt');
  fs.writeFileSync(eventPath, JSON.stringify({}));
  fs.writeFileSync(outputPath, '');
  const oldDate = new Date(Date.now() - (40 * 24 * 60 * 60 * 1000)).toISOString();
  const fetchImpl = async (url) => {
    if (String(url).includes('/issues/comments?')) {
      return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify([{ id: 1, body: 'Buy followers today', user: { login: 'spammer' }, author_association: 'NONE', issue_url: 'https://api.github.com/repos/octo/repo/issues/9', created_at: oldDate }]) };
    }
    if (String(url).includes('/pulls/comments?')) {
      return { ok: true, status: 200, statusText: 'OK', text: async () => '[]' };
    }
    return { ok: true, status: 200, statusText: 'OK', text: async () => '[]' };
  };
  await main({
    env: { GITHUB_REPOSITORY: 'octo/repo', GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_EVENT_PATH: eventPath, GITHUB_OUTPUT: outputPath, GITHUB_WORKSPACE: dir, INPUT_ACTION: 'flag', INPUT_SEVERITY: 'medium', INPUT_COMMENT_AGE_HOURS: '24' },
    fetchImpl,
    log: () => {}
  });
  const outputs = Object.fromEntries(fs.readFileSync(outputPath,'utf8').trim().split(/\r?\n/).filter(Boolean).map(l=>{const i=l.indexOf('='); return [l.slice(0,i), l.slice(i+1)];}));
  assert.strictEqual(outputs.scanned, '0');
  assert.strictEqual(outputs.flagged, '0');
});

test('comment-age-hours includes an old comment edited recently in sweep mode', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-recent-edit-'));
  const eventPath = path.join(dir, 'event.json');
  const outputPath = path.join(dir, 'output.txt');
  fs.writeFileSync(eventPath, JSON.stringify({}));
  fs.writeFileSync(outputPath, '');
  const oldDate = new Date(Date.now() - (40 * 24 * 60 * 60 * 1000)).toISOString();
  const recentlyEdited = new Date(Date.now() - (2 * 60 * 60 * 1000)).toISOString();
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(String(url));
    if (String(url).includes('/issues/comments?')) {
      return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify([{ id: 1, body: 'Buy followers today', user: { login: 'spammer' }, author_association: 'NONE', issue_url: 'https://api.github.com/repos/octo/repo/issues/9', created_at: oldDate, updated_at: recentlyEdited }]) };
    }
    return { ok: true, status: 200, statusText: 'OK', text: async () => '[]' };
  };
  await main({
    env: { GITHUB_REPOSITORY: 'octo/repo', GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_EVENT_PATH: eventPath, GITHUB_OUTPUT: outputPath, GITHUB_WORKSPACE: dir, INPUT_ACTION: 'flag', INPUT_SEVERITY: 'medium', INPUT_COMMENT_AGE_HOURS: '24' },
    fetchImpl,
    log: () => {}
  });
  const outputs = Object.fromEntries(fs.readFileSync(outputPath, 'utf8').trim().split(/\r?\n/).filter(Boolean).map((line) => {
    const index = line.indexOf('=');
    return [line.slice(0, index), line.slice(index + 1)];
  }));
  assert.strictEqual(outputs.scanned, '1');
  assert.strictEqual(outputs.flagged, '1');
  assert.ok(calls.every((url) => url.includes('sort=updated&direction=desc')));
});
