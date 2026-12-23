#!/usr/bin/env node
'use strict';

const config = require('./config');
const github = require('./github');
const scanner = require('./scanner');
const regexSafety = require('./regex-safety');
const runner = require('./runner');

module.exports = { ...config, ...github, ...scanner, ...regexSafety, ...runner };

if (require.main === module) {
  runner.main().catch((error) => {
    process.stderr.write(`[comment-guard] ERROR: ${error && error.stack ? error.stack : String(error)}\n`);
    process.exitCode = 1;
  });
}
