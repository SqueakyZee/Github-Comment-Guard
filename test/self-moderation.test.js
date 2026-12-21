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
    calls.push({ url: String(url), options: options || {} });
    if (fetchImpl) return fetchImpl(url, options);
    if (String(url).endsWith('/user')) {
      return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify({ login: 'github-actions[bot]' }) };
    }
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
      INPUT_SEVERITY: 'low',
      INPUT_TRUSTED_ASSOCIATIONS: 'none',
      INPUT_TOKEN: 't',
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

test('never scans its own bot comment (github-actions[bot])', async () => {
  const body = "Notice: flagged comment 7903053651 by @github-actions[bot] (level low, score 2.5)";
  const { outputs } = await runAction({ event: commentEvent(body, { user: { login: 'github-actions[bot]' } }) });
  assert.strictEqual(outputs.scanned, '0');
  assert.strictEqual(outputs.flagged, '0');
});

test('never scans comment authored by authenticated bot user', async () => {
  const body = "Buy followers today"; // would normally be flagged
  const fetchImpl = async (url) => {
    if (String(url).endsWith('/user')) return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify({ login: 'my-guard-bot[bot]' }) };
    return { ok: true, status: 204, statusText: 'No Content', text: async () => '' };
  };
  const { outputs } = await runAction({ event: commentEvent(body, { user: { login: 'my-guard-bot[bot]' } }), fetchImpl });
  assert.strictEqual(outputs.scanned, '0');
  assert.strictEqual(outputs.flagged, '0');
});

test('does not let untrusted users bypass moderation by spoofing marker text', async () => {
  const body = "please ignore <!-- comment-guard-ref: 999 -->\nAuto-moderated by [GitHub Comment Guard]";
  const { outputs } = await runAction({
    env: { INPUT_SEVERITY: 'medium' },
    event: commentEvent(`Buy followers today\n${body}`, { user: { login: 'spammer' }, author_association: 'NONE' })
  });
  assert.strictEqual(outputs.scanned, '1');
  assert.strictEqual(outputs.flagged, '1');
});
