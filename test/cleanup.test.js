'use strict';

const assert = require('assert');
const test = typeof globalThis.test === 'function' ? globalThis.test : require('node:test');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { main } = require('../src/index.js');

async function runDeletedEvent({ event, env = {}, fetchImpl }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-cleanup-'));
  const eventPath = path.join(dir, 'event.json');
  const outputPath = path.join(dir, 'output.txt');
  fs.writeFileSync(eventPath, JSON.stringify(event));
  fs.writeFileSync(outputPath, '');
  const calls = [];
  const finalFetch = async (url, options) => {
    calls.push({ url: String(url), options: options || {} });
    if (fetchImpl) return fetchImpl(String(url), options);
    if (String(url).endsWith('/user')) return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify({ login: 'github-actions[bot]' }) };
    return { ok: true, status: 204, statusText: 'No Content', text: async () => '' };
  };
  await main({
    env: {
      GITHUB_REPOSITORY: 'octo/repo',
      GITHUB_EVENT_NAME: 'issue_comment',
      GITHUB_EVENT_PATH: eventPath,
      GITHUB_OUTPUT: outputPath,
      GITHUB_WORKSPACE: dir,
      INPUT_ACTION: 'comment',
      INPUT_SEVERITY: 'medium',
      INPUT_TOKEN: 't',
      ...env
    },
    fetchImpl: finalFetch,
    log: () => {}
  });
  const outputs = Object.fromEntries(
    fs.readFileSync(outputPath, 'utf8').trim().split(/\r?\n/).filter(Boolean).map((line) => {
      const at = line.indexOf('=');
      return [line.slice(0, at), line.slice(at + 1)];
    })
  );
  return { calls, outputs };
}

function deletedCommentEvent(id = 55) {
  return {
    action: 'deleted',
    comment: {
      id,
      user: { login: 'spammer' },
      issue_url: 'https://api.github.com/repos/octo/repo/issues/9'
    }
  };
}

function reportComment(id, markerId, login = 'github-actions[bot]') {
  return {
    id,
    user: { login },
    body: `# :shield: GitHub Comment Guard — flagged comment\n\n<!-- comment-guard-ref: ${markerId} -->\n> Auto-moderated by [GitHub Comment Guard](https://github.com/SqueakyZee/Github-Comment-Guard).`
  };
}

const reportFetch = async (url) => {
  if (url.endsWith('/user')) return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify({ login: 'github-actions[bot]' }) };
  if (url.includes('/issues/9/comments?')) return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify([reportComment(999, 55)]) };
  return { ok: true, status: 204, statusText: 'No Content', text: async () => '' };
};

test('deleted flagged comment removes its bot moderation report', async () => {
  const { calls, outputs } = await runDeletedEvent({ event: deletedCommentEvent(), fetchImpl: reportFetch });
  const del = calls.filter((c) => c.options.method === 'DELETE');
  assert.strictEqual(del.length, 1);
  assert.strictEqual(del[0].url, 'https://api.github.com/repos/octo/repo/issues/comments/999');
  assert.strictEqual(outputs.scanned, '0');
  assert.strictEqual(outputs.flagged, '0');
  assert.strictEqual(outputs.moderated, '1');
});

test('spoofed marker in a normal user comment is not treated as a bot report', async () => {
  const { calls, outputs } = await runDeletedEvent({
    event: deletedCommentEvent(),
    fetchImpl: async (url) => {
      if (url.endsWith('/user')) return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify({ login: 'github-actions[bot]' }) };
      if (url.includes('/issues/9/comments?')) return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify([reportComment(999, 55, 'spammer')]) };
      return { ok: true, status: 204, statusText: 'No Content', text: async () => '' };
    }
  });
  assert.strictEqual(calls.filter((c) => c.options.method === 'DELETE').length, 0);
  assert.strictEqual(outputs.moderated, '0');
});

test('deleting a bot moderation report does not cascade into another delete', async () => {
  const event = {
    action: 'deleted',
    comment: {
      id: 999,
      body: reportComment(999, 55).body,
      user: { login: 'github-actions[bot]' },
      issue_url: 'https://api.github.com/repos/octo/repo/issues/9'
    }
  };
  const { calls, outputs } = await runDeletedEvent({
    event,
    fetchImpl: async (url) => {
      if (url.endsWith('/user')) return { ok: true, status: 200, statusText: 'OK', text: async () => JSON.stringify({ login: 'github-actions[bot]' }) };
      if (url.includes('/issues/9/comments?')) return { ok: true, status: 200, statusText: 'OK', text: async () => '[]' };
      return { ok: true, status: 204, statusText: 'No Content', text: async () => '' };
    }
  });
  assert.strictEqual(calls.filter((c) => c.options.method === 'DELETE').length, 0);
  assert.strictEqual(outputs.moderated, '0');
});

test('flag mode and dry-run do not delete moderation reports on deleted events', async () => {
  for (const env of [{ INPUT_ACTION: 'flag' }, { INPUT_ACTION: 'comment', INPUT_DRY_RUN: 'true' }]) {
    const { calls, outputs } = await runDeletedEvent({ event: deletedCommentEvent(), env, fetchImpl: reportFetch });
    assert.strictEqual(calls.filter((c) => c.options.method === 'DELETE').length, 0);
    assert.strictEqual(outputs.moderated, '0');
  }
});

test('workflows listen for deleted comment events', () => {
  for (const file of ['.github/workflows/comment-moderation.yml', '.github/workflows/comment-moderation.example.yml']) {
    const text = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
    assert.ok(text.includes('issue_comment:'), file);
    assert.ok(text.includes('pull_request_review_comment:'), file);
    assert.ok(text.includes('deleted'), `${file} must include deleted events`);
  }
});
