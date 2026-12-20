#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { Worker } = require('worker_threads');
const { SEVERITY_ORDER, scanText, analyzeComment } = require('./scanner');

const DEFAULT_TRUSTED_ASSOCIATIONS = 'OWNER,MEMBER,COLLABORATOR';
const DEFAULT_SCAN_TIMEOUT_MS = 2000;
const MIN_SCAN_TIMEOUT_MS = 100;
const MAX_SCAN_TIMEOUT_MS = 30000;

function trimStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

// GitHub keeps hyphens in input variable names (INPUT_API-URL), so check both spellings.
function readInput(name, env = process.env) {
  const upper = name.toUpperCase();
  for (const key of [`INPUT_${upper}`, `INPUT_${upper.replace(/-/g, '_')}`]) {
    if (env[key] !== undefined) return env[key];
  }
  return undefined;
}

function getInput(name, env = process.env) {
  return trimStr(readInput(name, env) || '');
}

function normalizeSeverity(value, fallback = 'medium') {
  const normalized = String(value || '').toLowerCase().trim();
  return SEVERITY_ORDER[normalized] !== undefined ? normalized : fallback;
}

function readRules(value, source) {
  let parsed;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    throw new Error(`Invalid ${source} rules JSON: ${error.message}`);
  }

  const items = Array.isArray(parsed)
    ? parsed
    : parsed && Array.isArray(parsed.rules) ? parsed.rules : null;
  if (!items) {
    throw new Error(`${source} rules must be a JSON array or an object with a rules array.`);
  }

  return items.map((item, index) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error(`${source} rule ${index + 1} must be an object.`);
    }
    if (!Array.isArray(item.patterns) || item.patterns.length === 0) {
      throw new Error(`${source} rule ${index + 1} must include at least one pattern.`);
    }

    const patterns = item.patterns.map((pattern) => {
      if (typeof pattern !== 'string' || pattern.length === 0) {
        throw new Error(`${source} rule ${index + 1} patterns must be non-empty strings.`);
      }
      try {
        return new RegExp(pattern, 'gi');
      } catch (error) {
        throw new Error(`${source} rule ${index + 1} has an invalid pattern ${JSON.stringify(pattern)}: ${error.message}`);
      }
    });

    const severityInput = item.severity === undefined ? 'medium' : item.severity;
    const normalizedSeverity = typeof severityInput === 'string'
      ? severityInput.toLowerCase().trim()
      : '';
    if (SEVERITY_ORDER[normalizedSeverity] === undefined) {
      throw new Error(`${source} rule ${index + 1} has invalid severity "${severityInput}".`);
    }

    return {
      id: trimStr(item.id) || `rule-${index + 1}`,
      description: trimStr(item.description) || trimStr(item.id) || `Rule ${index + 1}`,
      severity: normalizedSeverity,
      patterns
    };
  });
}

function loadBundledRules() {
  const rulesPath = path.join(__dirname, '..', 'rules', 'rules.json');
  return readRules(fs.readFileSync(rulesPath, 'utf8'), 'bundled');
}

function parseCustomRules(jsonText) {
  const trimmed = trimStr(jsonText);
  return trimmed ? readRules(trimmed, 'custom') : [];
}

function compileRules(customRules = []) {
  return [...customRules, ...loadBundledRules()];
}

function shouldFlag(result, minimumSeverity) {
  return result.hits.length > 0 &&
    SEVERITY_ORDER[result.level] >= SEVERITY_ORDER[minimumSeverity];
}

function parseScanTimeout(value) {
  const text = trimStr(value);
  if (!text) return DEFAULT_SCAN_TIMEOUT_MS;
  const milliseconds = /^\d+$/.test(text) ? Number(text) : NaN;
  if (!(milliseconds >= MIN_SCAN_TIMEOUT_MS && milliseconds <= MAX_SCAN_TIMEOUT_MS)) {
    throw new Error(`scan-timeout-ms must be a whole number from ${MIN_SCAN_TIMEOUT_MS} to ${MAX_SCAN_TIMEOUT_MS}.`);
  }
  return milliseconds;
}

// Same analysis as analyzeComment, but run in a worker thread that is stopped when
// it exceeds the time limit. A scan that cannot finish in time is treated as hostile
// input (a crafted comment can make a badly written regex backtrack forever), so it
// is reported as high severity instead of being silently skipped.
function analyzeCommentWithTimeout(content, rules, timeoutMs = DEFAULT_SCAN_TIMEOUT_MS) {
  const workerRules = rules.map((rule) => ({
    id: rule.id,
    description: rule.description,
    severity: rule.severity,
    patterns: rule.patterns.map((pattern) => ({ source: pattern.source, flags: pattern.flags }))
  }));

  return new Promise((resolve, reject) => {
    const worker = new Worker(path.join(__dirname, 'scan-worker.js'), {
      workerData: { text: String(content || ''), rules: workerRules }
    });
    worker.unref(); // a stuck worker must never keep the process alive

    let settled = false;
    const finish = (settle, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker.terminate().catch(() => {});
      settle(value);
    };
    const timer = setTimeout(() => {
      finish(resolve, {
        timedOut: true,
        level: 'high',
        hits: [{
          rule: 'scan-timeout',
          description: `Scanning exceeded ${timeoutMs} ms and was stopped; treated as hostile input`,
          severity: 'high'
        }]
      });
    }, timeoutMs);

    worker.once('message', (result) => finish(resolve, result));
    worker.once('error', (error) => finish(reject, error));
    worker.once('exit', (code) => {
      finish(reject, new Error(`The scan worker exited unexpectedly (code ${code}).`));
    });
  });
}

// Comma-separated GitHub author associations that are never scanned.
// Empty input uses the default; the word "none" scans everyone.
function parseAssociations(value) {
  const text = trimStr(value) || DEFAULT_TRUSTED_ASSOCIATIONS;
  if (text.toLowerCase() === 'none') return new Set();
  return new Set(text.split(',').map((item) => item.trim().toUpperCase()).filter(Boolean));
}

function isTrustedAuthor(comment, trusted) {
  return trusted.size > 0 &&
    trusted.has(String(comment.author_association || '').toUpperCase());
}

function apiRoot(apiUrl) {
  const root = trimStr(apiUrl) || 'https://api.github.com';
  const parsed = new URL(root);
  if (parsed.protocol !== 'https:') {
    throw new Error('api-url must use HTTPS so the token is never sent in cleartext.');
  }
  return root.replace(/\/+$/, '');
}

// Returns true when the comment was deleted and false when it was already gone.
async function deleteComment(fetchImpl, token, apiUrl, repo, comment, eventName) {
  if (!/^\d+$/.test(String(comment.id || ''))) {
    throw new Error('The comment payload is missing a valid comment ID.');
  }
  const route = eventName === 'pull_request_review_comment'
    ? 'pulls/comments'
    : 'issues/comments';
  const response = await fetchImpl(`${apiRoot(apiUrl)}/repos/${repo}/${route}/${comment.id}`, {
    method: 'DELETE',
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'User-Agent': 'github-comment-guard',
      'X-GitHub-Api-Version': '2022-11-28'
    }
  });
  if (response.status === 404) return false;
  if (!response.ok) {
    const detail = await response.text();
    throw new Error(`GitHub API ${response.status} deleting comment ${comment.id}: ${detail || response.statusText}`);
  }
  return true;
}

function writeOutputs(summary, env = process.env) {
  const lines = Object.entries(summary).map(([name, value]) => `${name}=${value}`);
  const outputFile = trimStr(env.GITHUB_OUTPUT);
  if (!outputFile) {
    throw new Error('GITHUB_OUTPUT is not set; run this action in a GitHub Actions workflow.');
  }
  fs.appendFileSync(outputFile, lines.join('\n') + '\n', 'utf8');
}

function readEvent(env = process.env) {
  const eventPath = trimStr(env.GITHUB_EVENT_PATH);
  if (!eventPath) throw new Error('GITHUB_EVENT_PATH is not set.');
  return JSON.parse(fs.readFileSync(eventPath, 'utf8'));
}

// env, fetchImpl and log default to the real process values; tests pass their own
// so that nothing global has to be changed.
async function main({
  env = process.env,
  fetchImpl = globalThis.fetch,
  log = (line) => process.stdout.write(line)
} = {}) {
  const token = getInput('token', env) || trimStr(env.GITHUB_TOKEN);
  const repo = trimStr(env.GITHUB_REPOSITORY);
  if (!/^[^/]+\/[^/]+$/.test(repo)) {
    throw new Error('GITHUB_REPOSITORY is missing or malformed.');
  }

  const eventName = trimStr(env.GITHUB_EVENT_NAME);
  if (!['issue_comment', 'pull_request_review_comment'].includes(eventName)) {
    throw new Error('This action only supports issue_comment and pull_request_review_comment events.');
  }

  const action = (getInput('action', env) || 'flag').toLowerCase();
  if (!['flag', 'delete'].includes(action)) {
    throw new Error(`Unknown action "${action}". Choose "flag" or "delete".`);
  }
  if (action === 'delete' && !token) {
    throw new Error('Set the token input to a GitHub token when action is "delete".');
  }

  const severityInput = getInput('severity', env) || 'medium';
  const severity = normalizeSeverity(severityInput);
  if (severity !== severityInput.toLowerCase()) {
    throw new Error(`Unknown severity "${severityInput}". Choose "low", "medium", or "high".`);
  }

  // Validate configuration on every run, even for comments that end up skipped.
  const rules = compileRules(parseCustomRules(getInput('rules', env)));
  const trusted = parseAssociations(getInput('trusted-associations', env));
  const scanTimeoutMs = parseScanTimeout(getInput('scan-timeout-ms', env));

  const skipped = { scanned: 0, flagged: 0, moderated: 0, action, severity, level: 'low', hits: 0 };
  const event = readEvent(env);

  if (event && event.action === 'deleted') {
    log('[comment-guard] comment was deleted; nothing to scan\n');
    writeOutputs(skipped, env);
    return;
  }

  const comment = event && event.comment;
  if (!comment || typeof comment.body !== 'string') {
    throw new Error(`The ${eventName} event payload does not contain a comment body.`);
  }

  const author = comment.user && comment.user.login ? String(comment.user.login) : 'unknown';
  if (isTrustedAuthor(comment, trusted)) {
    log(`[comment-guard] skipped @${author} (${String(comment.author_association).toUpperCase()})\n`);
    writeOutputs(skipped, env);
    return;
  }

  const result = await analyzeCommentWithTimeout(comment.body, rules, scanTimeoutMs);
  if (result.timedOut) {
    log(`::warning title=Comment Guard::scan of comment ${comment.id || '?'} exceeded ${scanTimeoutMs} ms; treated as hostile\n`);
  }
  const flagged = shouldFlag(result, severity);
  let moderated = 0;

  log(`[comment-guard] repo=${repo} event=${eventName} action=${action} rules=${rules.length}\n`);
  if (flagged) {
    log(`::notice title=Comment Guard::flagged comment ${comment.id || '?'} by @${author} (level ${result.level})\n`);
    if (action === 'delete') {
      const apiUrl = getInput('api-url', env) || trimStr(env.GITHUB_API_URL) || 'https://api.github.com';
      const deleted = await deleteComment(fetchImpl, token, apiUrl, repo, comment, eventName);
      moderated = deleted ? 1 : 0;
      log(deleted
        ? `[comment-guard] deleted comment ${comment.id} by @${author}\n`
        : `[comment-guard] comment ${comment.id} was already gone\n`);
    }
  }

  const summary = {
    scanned: 1,
    flagged: flagged ? 1 : 0,
    moderated,
    action,
    severity,
    level: flagged ? result.level : 'low',
    hits: flagged ? result.hits.length : 0
  };
  writeOutputs(summary, env);
  log(`[comment-guard] done: scanned=1 flagged=${summary.flagged} moderated=${moderated}\n`);
}

if (require.main === module) {
  main().catch((error) => {
    process.stderr.write(`[comment-guard] ERROR: ${error.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = {
  analyzeComment,
  analyzeCommentWithTimeout,
  apiRoot,
  compileRules,
  isTrustedAuthor,
  main,
  normalizeSeverity,
  parseAssociations,
  parseCustomRules,
  parseScanTimeout,
  scanText,
  shouldFlag
};