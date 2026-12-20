'use strict';

// Minimal zero-dependency test runner for Node 20+.

const path = require('path');
const fs = require('fs');

const tests = [];

global.test = function test(name, fn) {
  tests.push({ name, fn });
};

const files = fs.readdirSync(__dirname).filter((f) => f.endsWith('.test.js'));
for (const file of files) {
  require(path.join(__dirname, file));
}

let passed = 0;
let failed = 0;
for (const { name, fn } of tests) {
  try {
    fn();
    passed += 1;
    process.stdout.write(`ok   - ${name}\n`);
  } catch (error) {
    failed += 1;
    process.stdout.write(`FAIL - ${name}\n     ${error.message}\n`);
  }
}

process.stdout.write(`\n${passed} passed, ${failed} failed, ${tests.length} total\n`);
process.exitCode = failed > 0 ? 1 : 0;
