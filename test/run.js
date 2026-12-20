'use strict';

// Minimal test runner: runs each test file in order, waits for async tests to finish,
// prints failures with their messages, and exits non-zero if anything failed.
// Usage: node test/run.js   (or: node test/run.js path/to/other.test.js)

const fs = require('fs');
const path = require('path');

const tests = [];
global.test = (name, fn) => { tests.push({ name, fn }); };

function loadFile(file) {
  const full = path.resolve(file);
  delete require.cache[full];
  require(full);
}

const args = process.argv.slice(2);
if (args.length > 0) {
  for (const file of args) loadFile(file);
} else {
  const dir = __dirname;
  const files = fs.readdirSync(dir)
    .filter((f) => f.endsWith('.test.js'))
    .sort()
    .map((f) => path.join(dir, f));
  for (const file of files) loadFile(file);
}

(async () => {
  let passed = 0;
  let failed = 0;
  for (const { name, fn } of tests) {
    try {
      await fn();
      passed += 1;
      console.log(`  ok   ${name}`);
    } catch (error) {
      failed += 1;
      console.log(`  FAIL ${name}`);
      console.log(`       ${String(error && (error.stack || error.message) || error).split('\n').join('\n       ')}`);
    }
  }
  console.log(`\n${passed} passed, ${failed} failed, ${tests.length} total`);
  process.exitCode = failed ? 1 : 0;
})();
