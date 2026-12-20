'use strict';

// Minimal test runner: runs each test in order, waits for async tests to finish,
// prints failures with their messages, and exits non-zero if anything failed.
// Usage: node test/run.js   (or: node test/run.js path/to/other.test.js)

const path = require('path');

const tests = [];
global.test = (name, fn) => { tests.push({ name, fn }); };

const file = process.argv[2] || path.join(__dirname, 'index.test.js');
require(path.resolve(file));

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
      console.log(`       ${String(error && error.message || error).split('\n').join('\n       ')}`);
    }
  }
  console.log(`\n${passed} passed, ${failed} failed, ${tests.length} total`);
  process.exitCode = failed ? 1 : 0;
})();