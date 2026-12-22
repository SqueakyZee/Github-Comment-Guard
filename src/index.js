#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { Worker } = require('worker_threads');
const { ScanWorkerPool } = require('./scan-worker-pool');
const { SEVERITY_ORDER, analyzeComment, extractSnippet, scanText } = require('./scanner');
const { analyzeContext } = require('./context');
const { calculateScore } = require('./scoring');
const { linkHosts, spamSignals } = require('./heuristics');
const { detectReDoSRisk, isReDoSRisky } = require('./regex-safety');

const VERSION = '2.0.0';
const DEFAULT_TRUSTED_ASSOCIATIONS = 'OWNER,MEMBER,COLLABORATOR';
const DEFAULT_SCAN_TIMEOUT_MS = 2000;
const MIN_SCAN_TIMEOUT_MS = 100;
const MAX_SCAN_TIMEOUT_MS = 30000;
const MAX_COMMENTS_DEFAULT = 100;
const MAX_REPORTED_HITS_DEFAULT = 20;
const PROXIMITY_WINDOW_DEFAULT = 150;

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

function normalizeAction(value, fallback = 'flag') {
  const normalized = String(value || '').toLowerCase().trim();
  return ['flag', 'comment', 'delete'].includes(normalized) ? normalized : fallback;
}

function asRuleItems(parsed, source) {
  const items = Array.isArray(parsed)
    ? parsed
    : parsed && Array.isArray(parsed.rules) ? parsed.rules : null;
  if (!items) {
    throw new Error(`${source} rules must be a JSON array or an object with a rules array.`);
  }
  return items;
}

function compileRuleItem(item, index, source, { strict = true, log = () => {} } = {}) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) {
    const msg = `${source} rule ${index + 1} must be an object.`;
    if (strict) throw new Error(msg);
    log(`[comment-guard] warning: ${msg}\n`);
    return null;
  }
  if (!Array.isArray(item.patterns) || item.patterns.length === 0) {
    const msg = `${source} rule ${index + 1} must include at least one pattern.`;
    if (strict) throw new Error(msg);
    log(`[comment-guard] warning: ${msg}\n`);
    return null;
  }

  const patterns = [];
  for (const pattern of item.patterns) {
    if (typeof pattern !== 'string' || pattern.length === 0) {
      const msg = `${source} rule ${index + 1} patterns must be non-empty strings.`;
      if (strict) throw new Error(msg);
      log(`[comment-guard] warning: ${msg}\n`);
      return null;
    }
    // SEC-02: reject user-supplied patterns that look like catastrophic-backtracking
    // (ReDoS) vectors before they are compiled. Static, zero-cost check; the worker
    // timeout remains a backstop for patterns this heuristic does not flag.
    const risk = detectReDoSRisk(pattern);
    if (risk) {
      const msg = `${source} rule ${index + 1} pattern ${JSON.stringify(pattern)} looks like a ReDoS risk (${risk}) and was rejected.`;
      if (strict) throw new Error(msg);
      log(`[comment-guard] warning: ${msg}\n`);
      return null;
    }
    try {
      patterns.push(new RegExp(pattern, 'gi'));
    } catch (error) {
      const msg = `${source} rule ${index + 1} has an invalid pattern ${JSON.stringify(pattern)}: ${error.message}`;
      if (strict) throw new Error(msg);
      log(`[comment-guard] warning: ${msg}\n`);
      return null;
    }
  }

  const severityInput = item.severity === undefined ? 'medium' : item.severity;
  const normalizedSeverity = typeof severityInput === 'string' ? severityInput.toLowerCase().trim() : '';
  if (SEVERITY_ORDER[normalizedSeverity] === undefined) {
    const msg = `${source} rule ${index + 1} has invalid severity "${severityInput}".`;
    if (strict) throw new Error(msg);
    log(`[comment-guard] warning: ${msg}\n`);
    return null;
  }

  return {
    id: trimStr(item.id) || `rule-${index + 1}`,
    description: trimStr(item.description) || trimStr(item.id) || `Rule ${index + 1}`,
    severity: normalizedSeverity,
    patterns
  };
}

function readRules(value, source, options) {
  let parsed;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    throw new Error(`Invalid ${source} rules JSON: ${error.message}`);
  }
  const items = asRuleItems(parsed, source);
  const rules = [];
  for (let i = 0; i < items.length; i += 1) {
    const rule = compileRuleItem(items[i], i, source, options);
    if (rule) rules.push(rule);
  }
  return rules;
}

function parseCustomRules(jsonText) {
  const trimmed = trimStr(jsonText);
  return trimmed ? readRules(trimmed, 'custom', { strict: true }) : [];
}

function decodeBase64Rules(value) {
  const trimmed = trimStr(value);
  if (!trimmed) return [];
  let decoded;
  try {
    decoded = Buffer.from(trimmed, 'base64').toString('utf8');
  } catch (error) {
    throw new Error(`Invalid rules-base64 value: ${error.message}`);
  }
  return readRules(decoded, 'custom-base64', { strict: true });
}

function loadRuleFile(filePath, source, options) {
  const raw = fs.readFileSync(filePath, 'utf8').trim();
  if (!raw) return [];
  return readRules(raw, source, options);
}

function loadBundledRules(rulesDir = path.join(__dirname, '..', 'rules')) {
  const entries = fs.readdirSync(rulesDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith('.json'))
    .map((entry) => entry.name)
    .sort();
  const rules = [];
  for (const file of entries) {
    rules.push(...loadRuleFile(path.join(rulesDir, file), `bundled:${file}`, { strict: true }));
  }
  return rules;
}

function loadRepoConfig(repoPath = process.cwd(), log = () => {}) {
  const configFile = path.join(repoPath, '.github', 'comment-guard.json');
  if (!fs.existsSync(configFile)) return { rules: [], settings: {} };
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  } catch (error) {
    log(`[comment-guard] warning: failed to parse .github/comment-guard.json: ${error.message}\n`);
    return { rules: [], settings: {} };
  }
  const items = Array.isArray(parsed)
    ? parsed
    : parsed && Array.isArray(parsed.rules) ? parsed.rules : [];
  const settings = (parsed && !Array.isArray(parsed) && parsed.settings && typeof parsed.settings === 'object')
    ? parsed.settings
    : {};
  const rules = [];
  for (let i = 0; i < items.length; i += 1) {
    const rule = compileRuleItem(items[i], i, 'repo-config', { strict: false, log });
    if (rule) rules.push(rule);
  }
  return { rules, settings };
}

function compileRules(customRules = [], rulesDir) {
  return [...customRules, ...loadBundledRules(rulesDir)];
}

function analyzeCommentFull(content, rules, maxReportedHits = 20, proximityWindow = 150) {
  const text = String(content || '');
  const result = analyzeComment(text, rules, maxReportedHits);

  for (const signal of spamSignals(text)) {
    result.hits.push({
      rule: 'spam-heuristics',
      description: signal,
      severity: 'low',
      index: -1,
      length: 0,
      snippet: ''
    });
  }
  if (result.hits.length > maxReportedHits) result.hits.splice(maxReportedHits);

  const context = analyzeContext(text, result.hits, proximityWindow);
  const scored = calculateScore(result.hits, context);
  return {
    hits: result.hits,
    level: scored.level,
    score: scored.score,
    baseScore: scored.baseScore,
    context,
    assessment: scored.assessment
  };
}

function shouldFlag(result, minimumSeverity) {
  if (!result || !Array.isArray(result.hits) || result.hits.length === 0) return false;
  // Primary decision is severity-level based (clear, predictable). Contextual scoring
  // is computed for reporting/triage and may raise the level; it does not suppress a
  // direct rule match that already meets the configured severity threshold.
  return SEVERITY_ORDER[result.level] >= SEVERITY_ORDER[minimumSeverity];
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

// Same analysis as analyzeCommentFull, but run in a worker thread that is stopped when
// it exceeds the time limit. A scan that cannot finish in time is treated as hostile
// input (a crafted comment can make a badly written regex backtrack forever), so it
// is reported as high severity instead of being silently skipped.
async function analyzeCommentWithTimeout(content, rules, timeoutMs = DEFAULT_SCAN_TIMEOUT_MS, maxReportedHits = 20, proximityWindow = 150) {
  const workerRules = rules.map((rule) => ({
    id: rule.id,
    description: rule.description,
    severity: rule.severity,
    patterns: rule.patterns.map((pattern) => ({ source: pattern.source, flags: pattern.flags }))
  }));

  const worker = new Worker(path.join(__dirname, 'scan-worker.js'), {
    workerData: { text: String(content || ''), rules: workerRules, maxReportedHits, proximityWindow }
  });
  worker.unref(); // a stuck worker must never keep the process alive

  return new Promise((resolve, reject) => {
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
        hits: [{
          rule: 'scan-timeout',
          description: `Scanning exceeded ${timeoutMs} ms and was stopped; treated as hostile input`,
          severity: 'high',
          index: -1,
          length: 0,
          snippet: ''
        }],
        level: 'high',
        score: 999,
        baseScore: 999,
        context: { signals: [], summary: { warnings: 0, instructions: 0, indicators: 0 } },
        assessment: 'Scan timed out and was treated as hostile input.'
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
  return trusted.size > 0 && trusted.has(String(comment.author_association || '').toUpperCase());
}

function apiRoot(apiUrl) {
  const root = trimStr(apiUrl) || 'https://api.github.com';
  const parsed = new URL(root);
  if (parsed.protocol !== 'https:') {
    throw new Error('api-url must use HTTPS so the token is never sent in cleartext.');
  }
  return root.replace(/\/+$/, '');
}

function buildHeaders(token, extra = {}) {
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'github-comment-guard',
    'X-GitHub-Api-Version': '2022-11-28',
    ...extra
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

// ROB-01: transient GitHub API failures (429, 5xx, secondary rate limits, network
// errors) are retried with exponential backoff and jitter, honoring Retry-After.
const API_MAX_ATTEMPTS = 4;
const API_BASE_RETRY_DELAY_MS = 500;
const API_MAX_RETRY_DELAY_MS = 30000;

function sleep(ms) {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Reads a header from a real Response (headers.get) or a plain test mock (headers object).
function headerValue(response, name) {
  const headers = response && response.headers;
  if (!headers) return undefined;
  if (typeof headers.get === 'function') return headers.get(name);
  return headers[name.toLowerCase()];
}

// Retry-After may be a delta-seconds value or an HTTP date; returns milliseconds or null.
function parseRetryAfterHeader(value) {
  if (value === undefined || value === null) return null;
  const trimmed = String(value).trim();
  if (/^\d+$/.test(trimmed)) return Number(trimmed) * 1000;
  const dateMs = Date.parse(trimmed);
  if (Number.isNaN(dateMs)) return null;
  return Math.max(0, dateMs - Date.now());
}

function isRetriableStatus(status, response) {
  if (status === 429 || status >= 500) return true;
  // 403 with a Retry-After header is GitHub's secondary-rate-limit signal.
  return status === 403 && parseRetryAfterHeader(headerValue(response, 'retry-after')) !== null;
}

function retryDelayMs(attempt, response, random) {
  const fromHeader = parseRetryAfterHeader(headerValue(response, 'retry-after'));
  if (fromHeader !== null) return Math.min(fromHeader, API_MAX_RETRY_DELAY_MS);
  const exponential = Math.min(API_BASE_RETRY_DELAY_MS * 2 ** attempt, API_MAX_RETRY_DELAY_MS);
  return Math.floor(random() * exponential);
}

async function apiFetch(fetchImpl, token, apiUrl, route, options = {}, retryOptions = {}) {
  const {
    maxAttempts = API_MAX_ATTEMPTS,
    sleep: sleepImpl = sleep,
    random = Math.random
  } = retryOptions;
  const url = `${apiRoot(apiUrl)}${route}`;
  const headers = buildHeaders(token, options.headers);
  let lastError;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    let response;
    try {
      response = await fetchImpl(url, { ...options, headers });
    } catch (error) {
      lastError = error;
      if (attempt + 1 >= maxAttempts) break;
      await sleepImpl(retryDelayMs(attempt, null, random));
      continue;
    }
    if (isRetriableStatus(response.status, response) && attempt + 1 < maxAttempts) {
      if (typeof response.text === 'function') await response.text().catch(() => {});
      await sleepImpl(retryDelayMs(attempt, response, random));
      continue;
    }
    return response;
  }
  throw lastError;
}

async function apiJson(fetchImpl, token, apiUrl, route, options = {}, retryOptions = {}) {
  const response = await apiFetch(fetchImpl, token, apiUrl, route, options, retryOptions);
  const text = await response.text();
  let payload = null;
  if (text) {
    try { payload = JSON.parse(text); } catch { payload = null; }
  }
  if (!response.ok) {
    const detail = (payload && payload.message) || text || response.statusText;
    const error = new Error(`GitHub API ${response.status} on ${route}: ${detail}`);
    error.status = response.status;
    throw error;
  }
  return payload;
}

function commentRoute(comment, eventName) {
  if (eventName === 'pull_request_review_comment') return 'pulls/comments';
  if (comment && typeof comment.pull_request_review_id === 'number') return 'pulls/comments';
  return 'issues/comments';
}

async function deleteComment(fetchImpl, token, apiUrl, repo, comment, eventName) {
  if (!/^\d+$/.test(String(comment.id || ''))) {
    throw new Error('The comment payload is missing a valid comment ID.');
  }
  const route = commentRoute(comment, eventName);
  const response = await apiFetch(fetchImpl, token, apiUrl, `/repos/${repo}/${route}/${comment.id}`, {
    method: 'DELETE'
  });
  if (response.status === 404) return false;
  if (!response.ok) {
    const detail = await response.text();
    throw new Error(`GitHub API ${response.status} deleting comment ${comment.id}: ${detail || response.statusText}`);
  }
  return true;
}

// Moderation reports are always posted as issue comments, even for PR review comments.
async function deleteIssueComment(fetchImpl, token, apiUrl, repo, commentId) {
  if (!/^\d+$/.test(String(commentId || ''))) return false;
  const response = await apiFetch(fetchImpl, token, apiUrl, `/repos/${repo}/issues/comments/${commentId}`, {
    method: 'DELETE'
  });
  if (response.status === 404) return false;
  if (!response.ok) {
    const detail = await response.text();
    throw new Error(`GitHub API ${response.status} deleting moderation comment ${commentId}: ${detail || response.statusText}`);
  }
  return true;
}

function escapeMarkdown(text) {
  return String(text).replace(/([\\`*_[\]{}()#.!|<>])/g, '\\$1');
}

function buildReport(report, customTemplate) {
  let out = '';
  if (customTemplate) {
    const map = {
      title: report.title,
      repo: report.repo,
      author: report.author,
      authorUrl: report.authorUrl,
      commentUrl: report.commentUrl,
      level: report.level,
      score: String(report.score),
      hits: report.hits
    };
    out = customTemplate.replace(/\{\{(\w+)\}\}/g, (value, key) => {
      if (key === 'hits') {
        return report.hits
          .map((h) => `- ${h.description} (${h.rule}, ${h.severity})`)
          .join('\n');
      }
      return map[key] !== undefined ? String(map[key]) : '';
    });
  } else {
    out = `# :shield: GitHub Comment Guard — ${report.title}\n\n`;
    out += `| | |\n|---|---|\n`;
    out += `| **Repo** | \`${report.repo}\` |\n`;
    out += `| **Author** | @${escapeMarkdown(report.author)} |\n`;
    out += `| **Level** | ${report.level} (score ${report.score}) |\n`;
    out += `| **Comment** | ${report.commentUrl} |\n\n`;
    out += `## Flagged patterns\n\n`;
    for (const hit of report.hits) {
      out += `- **${escapeMarkdown(hit.description || hit.rule)}** \`${hit.rule}\` · ${hit.severity}`;
      if (hit.snippet) out += `\n  > ${escapeMarkdown(hit.snippet)}`;
      out += '\n';
    }
    out += `\n> Auto-moderated by [GitHub Comment Guard](https://github.com/SqueakyZee/Github-Comment-Guard). Review and adjust rules as needed.\n`;
  }
  if (report.commentId) {
    out += `\n<!-- comment-guard-ref: ${report.commentId} -->\n`;
  }
  return out;
}

function isOwnBotAuthor(comment, selfLogin) {
  const author = comment && comment.user && comment.user.login ? String(comment.user.login).toLowerCase() : '';
  if (!author) return false;
  if (selfLogin && author === selfLogin) return true;
  // GitHub Actions bot identity (from GitHub payload identity, not comment content).
  if (author === 'github-actions[bot]') return true;
  return false;
}

function issueNumberFromComment(comment, event) {
  if (comment && comment.issue_url) {
    const number = String(comment.issue_url).split('/').pop();
    if (/^\d+$/.test(number)) return number;
  }
  if (event && event.issue && event.issue.number) return String(event.issue.number);
  if (event && event.pull_request && event.pull_request.number) return String(event.pull_request.number);
  return '';
}

async function getAuthenticatedUser(fetchImpl, token, apiUrl) {
  if (!token) return '';
  try {
    const user = await apiJson(fetchImpl, token, apiUrl, '/user');
    return user && user.login ? String(user.login).toLowerCase() : '';
  } catch {
    return '';
  }
}

async function fetchIssueComments(fetchImpl, token, apiUrl, repo, issueNumber, maxPages = 5) {
  const comments = [];
  for (let page = 1; page <= maxPages; page += 1) {
    const batch = await fetchPage(
      fetchImpl,
      token,
      apiUrl,
      repo,
      `/issues/${issueNumber}/comments`,
      page,
      100
    );
    if (!Array.isArray(batch) || batch.length === 0) break;
    comments.push(...batch);
    if (batch.length < 100) break;
  }
  return comments;
}

async function hasAlreadyModerated(fetchImpl, token, apiUrl, repo, issueNumber, commentId) {
  if (!commentId || !issueNumber) return false;
  const comments = await fetchIssueComments(fetchImpl, token, apiUrl, repo, issueNumber);
  const marker = `<!-- comment-guard-ref: ${commentId} -->`;
  return comments.some((c) => c && typeof c.body === 'string' && c.body.includes(marker));
}

// When a flagged comment is deleted, remove moderation reports that reference it.
// The marker alone is not trusted: the report must also be authored by the bot identity.
async function cleanupModerationReplyForDeletedComment({
  fetchImpl,
  token,
  apiUrl,
  repo,
  event,
  selfLogin,
  log = () => {},
  beforeDelete = () => {}
}) {
  if (!token) {
    log('[comment-guard] no token available; cannot clean up a moderation report for the deleted comment.\n');
    return 0;
  }
  const deletedComment = event && event.comment;
  if (!deletedComment || !/^\d+$/.test(String(deletedComment.id || ''))) {
    log('[comment-guard] deleted comment payload has no usable comment id; nothing to clean up.\n');
    return 0;
  }
  const issueNumber = issueNumberFromComment(deletedComment, event);
  if (!issueNumber) {
    log('[comment-guard] cannot resolve issue number for the deleted comment; nothing to clean up.\n');
    return 0;
  }

  let comments;
  try {
    comments = await fetchIssueComments(fetchImpl, token, apiUrl, repo, issueNumber);
  } catch (error) {
    log(`[comment-guard] warning: could not list comments to clean up moderation report: ${error.message}\n`);
    return 0;
  }

  const marker = `<!-- comment-guard-ref: ${deletedComment.id} -->`;
  const reports = comments.filter((comment) => (
    comment
    && typeof comment.body === 'string'
    && comment.body.includes(marker)
    && isOwnBotAuthor(comment, selfLogin)
  ));

  let cleaned = 0;
  for (const report of reports) {
    try {
      await beforeDelete();
      const deleted = await deleteIssueComment(fetchImpl, token, apiUrl, repo, report.id);
      if (deleted) {
        cleaned += 1;
        log(`[comment-guard] deleted moderation comment ${report.id} for removed comment ${deletedComment.id}\n`);
      } else {
        log(`[comment-guard] moderation comment ${report.id} was already gone\n`);
      }
    } catch (error) {
      log(`[comment-guard] warning: could not delete moderation comment ${report.id}: ${error.message}\n`);
    }
  }
  return cleaned;
}

async function postComment(fetchImpl, token, apiUrl, repo, issueNumber, body) {
  return apiJson(fetchImpl, token, apiUrl, `/repos/${repo}/issues/${issueNumber}/comments`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ body })
  });
}

// Least-privilege guard: verify the token can actually create issue comments
// (which requires issues: write) via a post-and-delete round-trip on the probe
// issue, then remove the probe so no residue is left behind.
async function checkIssueCommentPermission({ fetchImpl, token, apiUrl, repo, issueNumber, log = () => {} }) {
  const probe = `<!-- comment-guard-permission-probe: ${issueNumber} -->`;
  let created;
  try {
    created = await postComment(fetchImpl, token, apiUrl, repo, issueNumber, probe);
  } catch (error) {
    log(`[comment-guard] warning: token permission check failed to post a probe comment (${error.message}). The token may lack "issues: write" permission; restrict workflow permissions to the minimum required scopes.\n`);
    return false;
  }
  const probeId = created && created.id;
  if (!probeId) {
    log('[comment-guard] warning: token permission check created a probe comment but no comment id was returned; verify the probe was not left behind.\n');
    return true;
  }
  try {
    await deleteIssueComment(fetchImpl, token, apiUrl, repo, probeId);
    return true;
  } catch (error) {
    log(`[comment-guard] warning: token permission check could not delete its own probe comment ${probeId} (${error.message}); the probe may remain in the repository.\n`);
    return true;
  }
}

async function fetchPage(fetchImpl, token, apiUrl, repo, route, page, perPage) {
  const separator = route.includes('?') ? '&' : '?';
  return apiJson(fetchImpl, token, apiUrl, `/repos/${repo}${route}${separator}per_page=${perPage}&page=${page}`);
}

async function fetchRecentComments(fetchImpl, token, apiUrl, repo, limit) {
  const perPage = 100;
  const collected = new Map();

  async function fetchBatches(pathname) {
    let page = 1;
    while (collected.size < limit * 2 && page <= 5) {
      const batch = await fetchPage(
        fetchImpl,
        token,
        apiUrl,
        repo,
        `${pathname}${pathname.includes('?') ? '&' : '?'}sort=created&direction=desc`,
        page,
        perPage
      );
      if (!Array.isArray(batch) || batch.length === 0) break;
      for (const item of batch) {
        if (item && item.id) collected.set(String(item.id), item);
      }
      if (batch.length < perPage) break;
      page += 1;
    }
  }

  await Promise.all([
    fetchBatches('/issues/comments'),
    fetchBatches('/pulls/comments')
  ]);

  const all = Array.from(collected.values());
  all.sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0));
  return all.slice(0, limit);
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

function parsePositiveInt(value, fallback, min, max) {
  const text = trimStr(value);
  if (!text) return fallback;
  const n = Number(text);
  if (!Number.isInteger(n) || n < min || n > max) return fallback;
  return n;
}

const DEFAULT_COMMENT_AGE_HOURS = 24 * 30;

function isCommentWithinAge(comment, maxAgeHours) {
  if (!maxAgeHours || maxAgeHours <= 0) return true;
  const createdAtStr = comment.created_at;
  if (!createdAtStr) return true;
  const createdAt = new Date(createdAtStr);
  if (isNaN(createdAt.getTime())) return true;
  const ageMs = Date.now() - createdAt.getTime();
  const maxAgeMs = maxAgeHours * 60 * 60 * 1000;
  return ageMs <= maxAgeMs;
}

// env, fetchImpl and log default to the real process values; tests pass their own
// so that nothing global has to be changed.
async function main({
  env = process.env,
  fetchImpl = globalThis.fetch,
  log = (line) => process.stdout.write(line),
  rulesDir
} = {}) {
  const token = getInput('token', env) || trimStr(env.GITHUB_TOKEN);
  const repo = trimStr(env.GITHUB_REPOSITORY);
  if (!/^[^/]+\/[^/]+$/.test(repo)) {
    throw new Error('GITHUB_REPOSITORY is missing or malformed.');
  }

  const eventName = trimStr(env.GITHUB_EVENT_NAME);
  const supportedEvents = ['issue_comment', 'pull_request_review_comment', 'schedule', 'workflow_dispatch'];
  if (eventName && !supportedEvents.includes(eventName)) {
    throw new Error('This action supports issue_comment, pull_request_review_comment, schedule, and workflow_dispatch events.');
  }

  const repoConfig = loadRepoConfig(env.GITHUB_WORKSPACE || process.cwd(), log);
  const actionInput = getInput('action', env)
    || trimStr(repoConfig.settings.action)
    || (eventName ? 'comment' : 'flag');
  const action = normalizeAction(actionInput);
  if (action !== actionInput.toLowerCase()) {
    throw new Error(`Unknown action "${actionInput}". Choose "flag", "comment", or "delete".`);
  }

  const severityInput = getInput('severity', env) || trimStr(repoConfig.settings.severity) || 'medium';
  const severity = normalizeSeverity(severityInput);
  if (severity !== severityInput.toLowerCase()) {
    throw new Error(`Unknown severity "${severityInput}". Choose "low", "medium", or "high".`);
  }

  const trusted = parseAssociations(getInput('trusted-associations', env) || repoConfig.settings['trusted-associations']);
  const disabledRules = (getInput('disable-rules', env) || repoConfig.settings['disable-rules'] || '').toLowerCase().split(',').map((s) => s.trim()).filter((s) => s.length > 0);
  const scanTimeoutMs = parseScanTimeout(getInput('scan-timeout-ms', env) || repoConfig.settings['scan-timeout-ms']);
  const maxComments = parsePositiveInt(getInput('max-comments', env) || repoConfig.settings['max-comments'], MAX_COMMENTS_DEFAULT, 1, 1000);
  const maxReportedHits = parsePositiveInt(getInput('max-reported-hits', env) || repoConfig.settings['max-reported-hits'], MAX_REPORTED_HITS_DEFAULT, 1, 1000);
  const proximityWindow = parsePositiveInt(getInput('proximity-window', env) || repoConfig.settings['proximity-window'], PROXIMITY_WINDOW_DEFAULT, 1, 1000);
  const commentAgeHours = parsePositiveInt(getInput('comment-age-hours', env) || repoConfig.settings['comment-age-hours'], DEFAULT_COMMENT_AGE_HOURS, 1, 8760);
  const ownerFilter = (getInput('owner', env) || trimStr(repoConfig.settings.owner)).toLowerCase();
  const dryRun = String(getInput('dry-run', env) || '').toLowerCase() === 'true';
  const customTemplate = getInput('comment-template', env) || trimStr(repoConfig.settings['comment-template']);

  const customRules = [
    ...parseCustomRules(getInput('rules', env)),
    ...decodeBase64Rules(getInput('rules-base64', env)),
    ...repoConfig.rules
  ];
  const bundledRules = loadBundledRules(rulesDir)
    .filter((rule) => !disabledRules.includes(rule.id));
  // Custom/repo-config rules are added after disable filtering so disable-rules only affects bundled rules.
  const rules = [...customRules, ...bundledRules];

  if (action !== 'flag' && !token) {
    throw new Error(`Set the token input to a GitHub token when action is "${action}".`);
  }

  const apiUrl = getInput('api-url', env) || trimStr(env.GITHUB_API_URL) || 'https://api.github.com';
  const skipped = { scanned: 0, flagged: 0, moderated: 0, action, severity, level: 'low', hits: 0 };

  if (ownerFilter && repo.split('/')[0].toLowerCase() !== ownerFilter) {
    log(`[comment-guard] repo owner "${repo.split('/')[0]}" does not match owner filter "${ownerFilter}"; nothing to do.\n`);
    writeOutputs(skipped, env);
    return;
  }

  let event = {};
  try {
    event = readEvent(env);
  } catch (error) {
    // Scheduled/dispatch runs may not have a comment payload; only fail if event is required.
    if (eventName === 'issue_comment' || eventName === 'pull_request_review_comment') throw error;
  }

  // Look up the authenticated user when a token is available so the action can
  // skip its own comments and recognize its own moderation reports by identity.
  const selfLogin = token
    ? await getAuthenticatedUser(fetchImpl, token, apiUrl)
    : '';

  // Least-privilege verification: just before the first write of the run, confirm the
  // token can actually create issue comments via a post-and-delete probe on a single
  // issue. Failures are logged as warnings (not fatal) so the run still proceeds and
  // the misconfiguration is visible instead of surfacing later as a failed action.
  // Runs at most once per invocation, and only when a write is actually about to happen.
  let probeChecked = false;
  async function probeWritePermission() {
    if (probeChecked || action === 'flag' || !token || dryRun) return;
    probeChecked = true;
    const probeIssue = issueNumberFromComment(event && event.comment, event) || '1';
    await checkIssueCommentPermission({ fetchImpl, token, apiUrl, repo, issueNumber: probeIssue, log });
  }

  if (event && event.action === 'deleted') {
    if (dryRun) {
      log('[comment-guard] dry-run enabled; skipping moderation-report cleanup for the deleted comment\n');
      writeOutputs(skipped, env);
      return;
    }
    if (action === 'flag') {
      log('[comment-guard] flag-only mode; skipping moderation-report cleanup for the deleted comment\n');
      writeOutputs(skipped, env);
      return;
    }
    log('[comment-guard] comment was deleted; cleaning up any matching moderation report\n');
    const cleaned = await cleanupModerationReplyForDeletedComment({
      fetchImpl,
      token,
      apiUrl,
      repo,
      event,
      selfLogin,
      log,
      beforeDelete: probeWritePermission
    });
    writeOutputs({ ...skipped, moderated: cleaned }, env);
    return;
  }

  let comments;
  const eventComment = event && event.comment;
  const hasEventComment = eventComment && (typeof eventComment.body === 'string' || eventComment.html_url);
  if (hasEventComment) {
    comments = [eventComment];
    log('[comment-guard] moderating the comment from the workflow event payload.\n');
  } else if (eventName === 'issue_comment' || eventName === 'pull_request_review_comment') {
    throw new Error(`The ${eventName} event payload does not contain a comment body.`);
  } else {
    log(`[comment-guard] no event comment found; scanning up to ${maxComments} recent comments.\n`);
    comments = await fetchRecentComments(fetchImpl, token, apiUrl, repo, maxComments);
  }

  let flagged = 0;
  let moderated = 0;
  let totalHits = 0;
  let topLevel = 0;
  let scanned = 0;

  log(`[comment-guard] v${VERSION} · repo=${repo} · action=${action} · min-severity=${severity} · rules=${rules.length}\n`);

  const pool = (comments.length > 1)
    ? new ScanWorkerPool(path.join(__dirname, 'scan-worker.js'), { size: 2, rules, maxReportedHits, proximityWindow })
    : null;

  for (const comment of comments) {
    if (!comment) continue;
    if (!isCommentWithinAge(comment, commentAgeHours)) continue;
    const author = comment.user && comment.user.login ? String(comment.user.login) : 'unknown';
    // Identity-based only (not content-based) to prevent spoof bypasses.
    if (isOwnBotAuthor(comment, selfLogin)) {
      if (hasEventComment) {
        log(`[comment-guard] skipped comment ${comment.id || '?'} (own bot comment)\n`);
        if (pool) await pool.drain();
        writeOutputs(skipped, env);
        return;
      }
      continue;
    }
    if (isTrustedAuthor(comment, trusted)) {
      if (hasEventComment) {
        log(`[comment-guard] skipped @${author} (${String(comment.author_association || '').toUpperCase()})\n`);
        if (pool) await pool.drain();
        writeOutputs(skipped, env);
        return;
      }
      continue;
    }
    if (typeof comment.body !== 'string') continue;

    scanned += 1;
    const result = pool
      ? await pool.scan(comment.body, scanTimeoutMs)
      : await analyzeCommentWithTimeout(comment.body, rules, scanTimeoutMs, maxReportedHits, proximityWindow);
    if (result.timedOut) {
      log(`::warning title=Comment Guard::scan of comment ${comment.id || '?'} exceeded ${scanTimeoutMs} ms; treated as hostile\n`);
    }
    if (result.assessment) {
      log(`[comment-guard] comment ${comment.id || '?'}: ${result.assessment}\n`);
    }

    if (!shouldFlag(result, severity)) continue;

    flagged += 1;
    totalHits += result.hits.length;
    if (SEVERITY_ORDER[result.level] > topLevel) topLevel = SEVERITY_ORDER[result.level];
    log(`::notice title=Comment Guard::flagged comment ${comment.id || '?'} by @${author} (level ${result.level}, score ${result.score})\n`);

    if (action === 'flag') continue;

    if (dryRun) {
      log(`[comment-guard] dry-run enabled: skipping ${action} for comment ${comment.id || '?'}\n`);
      continue;
    }

    if (action === 'delete') {
      await probeWritePermission();
      try {
        const deleted = await deleteComment(fetchImpl, token, apiUrl, repo, comment, eventName);
        if (deleted) {
          moderated += 1;
          log(`[comment-guard] deleted comment ${comment.id} by @${author}\n`);
        } else {
          log(`[comment-guard] comment ${comment.id} was already gone\n`);
        }
        continue;
      } catch (error) {
        log(`[comment-guard] warning: could not delete comment ${comment.id}: ${error.message}. Falling back to a moderation comment.\n`);
      }
    }

    const issueNumber = issueNumberFromComment(comment, event);
    if (!issueNumber) {
      log('[comment-guard] warning: cannot resolve issue number for this comment; skipping moderation comment.\n');
      continue;
    }
    if (action === 'comment' && await hasAlreadyModerated(fetchImpl, token, apiUrl, repo, issueNumber, comment.id)) {
      log(`[comment-guard] already posted a moderation comment for ${comment.id}; skipping.\n`);
      continue;
    }

    const report = buildReport({
      title: 'flagged comment',
      repo,
      author,
      authorUrl: (comment.user && comment.user.html_url) || '',
      commentUrl: comment.html_url || '',
      level: result.level,
      score: result.score,
      hits: result.hits,
      commentId: comment.id
    }, customTemplate);

    await probeWritePermission();
    await postComment(fetchImpl, token, apiUrl, repo, issueNumber, report);
    moderated += 1;
  }

  if (pool) await pool.drain();

  const levelName = Object.keys(SEVERITY_ORDER).find((k) => SEVERITY_ORDER[k] === topLevel) || 'low';
  const summary = {
    scanned,
    flagged,
    moderated,
    action,
    severity,
    level: levelName,
    hits: totalHits
  };
  writeOutputs(summary, env);
  log(`[comment-guard] done: scanned=${summary.scanned} flagged=${flagged} moderated=${moderated}\n`);
}

if (require.main === module) {
  main().catch((error) => {
    process.stderr.write(`[comment-guard] ERROR: ${error && error.stack ? error.stack : String(error)}\n`);
    process.exitCode = 1;
  });
}

module.exports = {
  API_MAX_ATTEMPTS,
  analyzeComment: analyzeCommentFull,
  analyzeCommentWithTimeout,
  apiFetch,
  apiJson,
  apiRoot,
  buildReport,
  checkIssueCommentPermission,
  cleanupModerationReplyForDeletedComment,
  compileRules,
  decodeBase64Rules,
  deleteIssueComment,
  extractSnippet,
  fetchIssueComments,
  hasAlreadyModerated,
  isRetriableStatus,
  isTrustedAuthor,
  issueNumberFromComment,
  linkHosts,
  loadBundledRules,
  loadRepoConfig,
  main,
  normalizeAction,
  normalizeSeverity,
  parseAssociations,
  parseCustomRules,
  parseRetryAfterHeader,
  parseScanTimeout,
  retryDelayMs,
  detectReDoSRisk,
  isReDoSRisky,
  scanText,
  shouldFlag,
  spamSignals
};


