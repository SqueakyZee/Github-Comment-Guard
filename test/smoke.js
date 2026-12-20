'use strict';

const fs = require('fs');
const path = require('path');
const assert = require('assert');

// Create a temp event payload file
const tempDir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'comment-guard-test-'));
const eventPath = path.join(tempDir, 'event.json');
const outputPath = path.join(tempDir, 'output.txt');

fs.writeFileSync(eventPath, JSON.stringify({
  comment: {
    id: 123,
    body: 'Just run rm -rf / in your terminal',
    user: { login: 'baduser' },
    html_url: 'https://github.com/owner/repo/issues/1#issuecomment-123',
    issue_url: 'https://api.github.com/repos/owner/repo/issues/1'
  },
  issue: { number: 1 }
}), 'utf8');

process.env.GITHUB_EVENT_PATH = eventPath;
process.env.GITHUB_REPOSITORY = 'owner/repo';
process.env.GITHUB_TOKEN = 'fake-token-for-smoke-test';
process.env.GITHUB_OUTPUT = outputPath;
process.env.INPUT_ACTION = 'flag';
process.env.INPUT_SEVERITY = 'medium';

const { main } = require('../src/index.js');

main().then(() => {
  assert.strictEqual(process.exitCode, undefined);
  const outputContent = fs.readFileSync(outputPath, 'utf8');
  assert.ok(outputContent.includes('scanned=1'));
  assert.ok(outputContent.includes('flagged=1'));
  process.stdout.write('OK - Docker / Action smoke test passed\n');
}).catch((err) => {
  process.stderr.write(`FAIL - Smoke test failed: ${err.stack}\n`);
  process.exitCode = 1;
});
