'use strict';

const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const action = fs.readFileSync(path.join(root, 'action.yml'), 'utf8');
const inputsBlock = action.match(/^inputs:\r?\n([\s\S]*?)(?=^outputs:)/m);
if (!inputsBlock) throw new Error('action.yml has no inputs section.');
const declaredInputs = [...inputsBlock[1].matchAll(/^  ([a-z][a-z0-9-]*):\s*$/gm)].map((match) => match[1]);
const implementedInputs = new Set([
  'token', 'action', 'severity', 'context-scoring', 'rules', 'rules-base64', 'local-rules-only',
  'comment-template', 'owner', 'max-comments', 'max-reported-hits', 'proximity-window',
  'trusted-associations', 'comment-age-hours', 'disable-rules', 'scan-timeout-ms',
  'scan-timeout-action', 'pool-size', 'api-url', 'dry-run'
]);
const missing = declaredInputs.filter((name) => !implementedInputs.has(name));
if (missing.length) throw new Error(`Action inputs without implementation: ${missing.join(', ')}`);
const inputReaders = `${fs.readFileSync(path.join(root, 'src/config.js'), 'utf8')}\n${fs.readFileSync(path.join(root, 'src/runner.js'), 'utf8')}`;
for (const name of declaredInputs) {
  if (!inputReaders.includes(`'${name}'`) && !inputReaders.includes(`"${name}"`)) {
    throw new Error(`Declared action input is not referenced by runtime code: ${name}`);
  }
}

const ids = new Set();
for (const filename of fs.readdirSync(path.join(root, 'default-rules')).filter((name) => name.endsWith('.json'))) {
  const parsed = JSON.parse(fs.readFileSync(path.join(root, 'default-rules', filename), 'utf8'));
  if (!parsed || !Array.isArray(parsed.rules)) throw new Error(`${filename} must contain a rules array.`);
  for (const rule of parsed.rules) {
    if (!rule || typeof rule.id !== 'string' || !rule.id.trim()) throw new Error(`${filename} contains a rule without an ID.`);
    if (ids.has(rule.id)) throw new Error(`Duplicate default rule ID: ${rule.id}`);
    ids.add(rule.id);
    if (!Array.isArray(rule.patterns) || !rule.patterns.length || rule.patterns.some((pattern) => typeof pattern !== 'string')) {
      throw new Error(`${filename} rule ${rule.id} must have a non-empty patterns array of strings.`);
    }
  }
}
process.stdout.write(`Validated ${ids.size} rule IDs and ${declaredInputs.length} action inputs.\n`);
