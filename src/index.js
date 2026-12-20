#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

const SEVERITY_ORDER = { low: 0, medium: 1, high: 2 };
const MAX_REPORTED_HITS = 20;

function trimStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function getInput(name) {
  const key = 'INPUT_' + name.replace(/-/g, '_').toUpperCase();
  return trimStr(process.env[key] || '');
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

function analyzeComment(content, rules) {
  const text = String(content || '');
  const hits = [];

  for (const rule of rules) {
    for (const pattern of rule.patterns) {
      pattern.lastIndex = 0;
      let match;
      while ((match = pattern.exec(text)) !== null) {
        if (match[0].length > 0) {
          hits.push({
            rule: rule.id,
            description: rule.description,
            severity: rule.severity
          });
          if (hits.length >= MAX_REPORTED_HITS) break;
        }
        if (pattern.lastIndex === match.index) pattern.lastIndex += 1;
      }
      if (hits.length >= MAX_REPORTED_HITS) break;
    }
    if (hits.length >= MAX_REPORTED_HITS) break;
  }

  const level = hits.reduce(
    (highest, hit) => SEVERITY_ORDER[hit.severity] > SEVERITY_ORDER[highest] ? hit.severity : highest,
    'low'
  );
  return { hits, level };
}

function shouldFlag(result, minimumSeverity) {
  return result.hits.length > 0 &&
    SEVERITY_ORDER[result.level] >= SEVERITY_ORDER[minimumSeverity];
}

function apiRoot(apiUrl) {
  const root = trimStr(apiUrl) || 'https://api.github.com';
  const parsed = new URL(root);
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('api-url must use HTTP or HTTPS.');
  }
  return root.replace(/\/+$/, '');
}

async function deleteComment(token, apiUrl, repo, comment, eventName) {
  if (!/^\d+$/.test(String(comment.id || ''))) {
    throw new Error('The comment payload is missing a valid comment ID.');
  }
  const route = eventName === 'pull_request_review_comment'
    ? 'pulls/comments'
    : 'issues/comments';
  const response = await fetch(`${apiRoot(apiUrl)}/repos/${repo}/${route}/${comment.id}`, {
    method: 'DELETE',
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'User-Agent': 'github-comment-guard',
      'X-GitHub-Api-Version': '2022-11-28'
    }
  });
  if (!response.ok) {
    const detail = await response.text();
    throw new Error(`GitHub API ${response.status} deleting comment ${comment.id}: ${detail || response.statusText}`);
  }
}

function writeOutputs(summary) {
  const lines = Object.entries(summary).map(([name, value]) => `${name}=${value}`);
  const outputFile = trimStr(process.env.GITHUB_OUTPUT);
  if (!outputFile) {
    throw new Error('GITHUB_OUTPUT is not set; run this action in a GitHub Actions workflow.');
  }
  fs.appendFileSync(outputFile, lines.join('\n') + '\n', 'utf8');
}

function readEvent() {
  const eventPath = trimStr(process.env.GITHUB_EVENT_PATH);
  if (!eventPath) throw new Error('GITHUB_EVENT_PATH is not set.');
  return JSON.parse(fs.readFileSync(eventPath, 'utf8'));
}

async function main() {
  const token = getInput('token') || trimStr(process.env.GITHUB_TOKEN);
  const repo = trimStr(process.env.GITHUB_REPOSITORY);
  if (!/^[^/]+\/[^/]+$/.test(repo)) {
    throw new Error('GITHUB_REPOSITORY is missing or malformed.');
  }

  const eventName = trimStr(process.env.GITHUB_EVENT_NAME);
  if (!['issue_comment', 'pull_request_review_comment'].includes(eventName)) {
    throw new Error('This action only supports issue_comment and pull_request_review_comment events.');
  }

  const action = (getInput('action') || 'flag').toLowerCase();
  if (!['flag', 'delete'].includes(action)) {
    throw new Error(`Unknown action "${action}". Choose "flag" or "delete".`);
  }
  if (action === 'delete' && !token) {
    throw new Error('Set the token input to a GitHub token when action is "delete".');
  }

  const severityInput = getInput('severity') || 'medium';
  const severity = normalizeSeverity(severityInput);
  if (severity !== severityInput.toLowerCase()) {
    throw new Error(`Unknown severity "${severityInput}". Choose "low", "medium", or "high".`);
  }

  const event = readEvent();
  const comment = event && event.comment;
  if (!comment || typeof comment.body !== 'string') {
    throw new Error(`The ${eventName} event payload does not contain a comment body.`);
  }

  const customRules = parseCustomRules(getInput('rules'));
  const rules = compileRules(customRules);
  const result = analyzeComment(comment.body, rules);
  const flagged = shouldFlag(result, severity);
  const author = comment.user && comment.user.login ? String(comment.user.login) : 'unknown';
  let moderated = 0;

  process.stdout.write(`[comment-guard] repo=${repo} event=${eventName} action=${action} rules=${rules.length}\n`);
  if (flagged) {
    process.stdout.write(`::notice title=Comment Guard::flagged comment ${comment.id || '?'} by @${author} (level ${result.level})\n`);
    if (action === 'delete') {
      const apiUrl = getInput('api-url') || trimStr(process.env.GITHUB_API_URL) || 'https://api.github.com';
      await deleteComment(token, apiUrl, repo, comment, eventName);
      moderated = 1;
      process.stdout.write(`[comment-guard] deleted comment ${comment.id} by @${author}\n`);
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
  writeOutputs(summary);
  process.stdout.write(`[comment-guard] done: scanned=1 flagged=${summary.flagged} moderated=${moderated}\n`);
}

if (require.main === module) {
  main().catch((error) => {
    process.stderr.write(`[comment-guard] ERROR: ${error.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = {
  analyzeComment,
  compileRules,
  normalizeSeverity,
  parseCustomRules,
  shouldFlag
};
