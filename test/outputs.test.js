'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const test = require('node:test');
const { writeOutputs } = require('../src/runner');

test('writeOutputs preserves single-line values', () => {
  const output = path.join(os.tmpdir(), `cg-output-${process.pid}.txt`);
  fs.writeFileSync(output, '');
  writeOutputs({ action: 'flag', severity: 'medium' }, { GITHUB_OUTPUT: output });
  assert.strictEqual(fs.readFileSync(output, 'utf8'), 'action=flag\nseverity=medium\n');
  fs.unlinkSync(output);
});

test('writeOutputs uses a delimiter for multiline values', () => {
  const output = path.join(os.tmpdir(), `cg-output-multiline-${process.pid}.txt`);
  fs.writeFileSync(output, '');
  writeOutputs({ details: 'first line\nsecond line\nthird line' }, { GITHUB_OUTPUT: output });
  const value = fs.readFileSync(output, 'utf8');
  const match = value.match(/^details<<([^\n]+)\nfirst line\nsecond line\nthird line\n\1\n$/);
  assert.ok(match, value);
  fs.unlinkSync(output);
});
