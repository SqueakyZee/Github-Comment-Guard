#!/usr/bin/env node
'use strict';

// GitHub Comment Guard
// Detects, filters, and moderates malicious, suspicious, and unwanted
// comments on GitHub issues and pull requests.
// Zero runtime dependencies. Requires Node >= 24 (uses global fetch).

const { analyzeContext: identifyIndicators } = require('./context');
const { calculateScore: makeModerationDecision } = require('./scoring');

const VERSION = '1.0.0';
const SEVERITY_ORDER = { low: 0, medium: 1, high: 2 };
const MIN_SCORE = { low: 1, medium: 3, high: 6 };
const SNIPPET_CONTEXT = 50;
const SNIPPET_MAX = 100;
const MAX_REPORTED_HITS = 20;
const MAX_COMMENTS_DEFAULT = 100;
const LINK_RE = /https?:\/\/[^\s<>"'`)\]>,!?;]+/gi;
const WORD_RE = /\b[A-Za-z]{4,}\b/g;
const STOPWORDS = new Set([
  'this', 'that', 'these', 'those', 'with', 'from', 'will', 'into',
  'about', 'after', 'before', 'while', 'when', 'where', 'which',
  'should', 'could', 'might', 'would', 'there', 'their', 'them',
  'your', 'have', 'what', 'then', 'than', 'only', 'used', 'uses',
  'user', 'file', 'code', 'line', 'link', 'comment', 'issue',
  'github', 'comment', 'things', 'little', 'better', 'please',
  'hello', 'thanks', 'thank', 'working', 'following', 'current',
  'really', 'looks', 'sound', 'found', 'going', 'knows', 'might',
  'would', 'could', 'should', 'many', 'some', 'each'
]);

function trimStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function getInput(name) {
  const key = 'INPUT_' + name.replace(/-/g, '_').toUpperCase();
  return trimStr(process.env[key] || '');
}

function normalizeSeverity(value, fallback) {
  const normalized = String(value || '').toLowerCase().trim();
  return SEVERITY_ORDER[normalized] !== undefined ? normalized : (fallback || 'medium');
}

function fail(code, message) {
  process.stderr.write(`[comment-guard] ERROR ${code}: ${message}\n`);
  return { code, message };
}

function buildRuleId(rule, index) {
  const explicit = rule && rule.id;
  return trimStr(explicit) || `rule-${index + 1}`;
}

function loadBundledRules() {
  try {
    const fs = require('fs');
    const path = require('path');
    const rulesDir = path.join(__dirname, '..', 'rules');
    const files = fs
      .readdirSync(rulesDir, { withFileTypes: true })
      .filter((entry) => entry.isFile() && entry.name.endsWith('.json'))
      .map((entry) => entry.name)
      .sort();
    const items = [];
    for (const file of files) {
      const raw = fs
        .readFileSync(path.join(rulesDir, file), 'utf8')
        .trim();
      if (!raw) continue;
      const parsed = JSON.parse(raw);
      items.push(...(Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed && parsed.rules) ? parsed.rules : []));
    }
    return items.filter((r) =>
      r && typeof r === 'object' &&
      Array.isArray(r.patterns) && r.patterns.length > 0);
  } catch (error) {
    fail('RULES', `Failed to load bundled rules: ${error.message}`);
    return [];
  }
}

function parseCustomRules(jsonText) {
  const trimmed = jsonText.trim();
  if (!trimmed) return [];
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (error) {
    fail('RULES', `Failed to parse custom rules JSON: ${error.message}`);
    return [];
  }
  const items = Array.isArray(parsed)
    ? parsed
    : Array.isArray(parsed && parsed.rules) ? parsed.rules : [];
  const rules = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const patterns = Array.isArray(item.patterns)
      ? item.patterns.filter((p) => typeof p === 'string' && p.length > 0)
      : [];
    if (patterns.length === 0) continue;
    rules.push({
      id: item.id,
      description: item.description,
      severity: normalizeSeverity(item.severity),
      patterns
    });
  }
  return rules;
}

function loadRepoConfig(repoPath) {
  try {
    const fs = require('fs');
    const path = require('path');
    const configFile = path.join(repoPath || process.cwd(), '.github', 'comment-guard.json');
    if (!fs.existsSync(configFile)) return { rules: [], settings: {} };
    const raw = fs.readFileSync(configFile, 'utf8').trim();
    if (!raw) return { rules: [], settings: {} };
    const parsed = JSON.parse(raw);
    const items = Array.isArray(parsed)
      ? parsed
      : Array.isArray(parsed && parsed.rules) ? parsed.rules : [];
    const settings = (parsed && !Array.isArray(parsed) && parsed.settings) || {};
    return { rules: items, settings };
  } catch (error) {
    process.stdout.write(`[comment-guard] warning: failed to load .github/comment-guard.json: ${error.message}\n`);
    return { rules: [], settings: {} };
  }
}

function compileRules(customRules) {
  const bundled = loadBundledRules();
  const sources = [...customRules, ...bundled];
  const compiled = [];
  for (const rule of sources) {
    const patterns = [];
    for (const pattern of rule.patterns || []) {
      let re = null;
      try {
        re = new RegExp(pattern, 'gi');
      } catch {
        fail('RULES', `Skipping invalid pattern ${JSON.stringify(pattern)}`);
      }
      if (re) patterns.push(re);
    }
    if (patterns.length === 0) continue;
    compiled.push({
      id: buildRuleId(rule, compiled.length),
      description: trimStr(rule.description),
      severity: normalizeSeverity(rule.severity),
      patterns
    });
  }
  return compiled;
}

// ---------------------------------------------------------------------------
// analysis
// ---------------------------------------------------------------------------

function extractSnippet(content, index, length) {
  const start = Math.max(0, index - SNIPPET_CONTEXT);
  const end = Math.min(content.length, index + length + SNIPPET_CONTEXT);
  let snippet = content.slice(start, end).replace(/\s+/g, ' ').trim();
  if (start > 0) snippet = '…' + snippet;
  if (end < content.length) snippet = snippet + '…';
  return snippet.length > SNIPPET_MAX ? snippet.slice(0, SNIPPET_MAX) + '…' : snippet;
}

function findHits(content, rule) {
  const hits = [];
  for (const re of rule.patterns) {
    re.lastIndex = 0;
    let match = re.exec(content);
    while (match && match[0]) {
      hits.push({
        rule: rule.id,
        description: rule.description,
        severity: rule.severity,
        index: match.index,
        length: match[0].length,
        snippet: extractSnippet(content, match.index, match[0].length)
      });
      if (hits.length >= MAX_REPORTED_HITS) return hits;
      match = re.exec(content);
    }
  }
  return hits;
}

function linkHosts(content) {
  const hosts = new Set();
  for (const match of content.matchAll(LINK_RE)) {
    const candidate = match[0].replace(/[).\]}>,!?;:]+$/, '');
    try {
      const host = new URL(candidate).hostname.toLowerCase();
      if (host) hosts.add(host);
    } catch { /* not a parseable URL */ }
  }
  return hosts;
}

function wordTokens(content) {
  return (content.match(WORD_RE) || []).map((w) => w.toLowerCase());
}

function spamSignals(content) {
  const signals = [];
  const words = wordTokens(content);
  const counts = new Map();
  for (const word of words) {
    if (STOPWORDS.has(word)) continue;
    counts.set(word, (counts.get(word) || 0) + 1);
  }
  let repeats = 0;
  for (const count of counts.values()) {
    if (count >= 4) repeats += 1;
  }
  if (repeats >= 2) signals.push(`repeated non-stopword terms (x${repeats})`);

  const hosts = linkHosts(content);
  if (hosts.size >= 4) signals.push(`many distinct link hosts (${hosts.size})`);

  const letters = content.replace(/[^A-Za-z]/g, '');
  if (letters.length >= 40) {
    const upper = letters.replace(/[^A-Z]/g, '').length;
    if (upper / letters.length > 0.7) signals.push('mostly uppercase text');
  }
  return signals;
}

function analyzeComment(content, rules) {
  const text = String(content || '');
  const hits = [];
  for (const rule of rules) {
    hits.push(...findHits(text, rule));
  }
  for (const signal of spamSignals(text)) {
    hits.push({ rule: 'spam-heuristics', description: signal, severity: 'low', snippet: '', index: -1, length: 0 });
  }

  const contextResult = identifyIndicators(text, hits);
  const { score, baseScore, level, assessment } = makeModerationDecision(hits, contextResult);

  process.stdout.write(`[comment-guard] contextual assessment: ${assessment}\n`);

  return { hits, score, baseScore, level, context: contextResult };
}

// ---------------------------------------------------------------------------
// GitHub API (zero dependency, uses global fetch)
// ---------------------------------------------------------------------------

function apiRoot(apiUrl) {
  const root = trimStr(apiUrl) || 'https://api.github.com';
  return root.replace(/\/+$/, '');
}

function apiFetch(token, apiUrl, path, options) {
  const opts = options || {};
  const headers = {
    'User-Agent': 'github-comment-guard',
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28'
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  return fetch(`${apiRoot(apiUrl)}${path}`, {
    method: opts.method || 'GET',
    headers,
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body)
  });
}

async function apiJson(token, apiUrl, path, options) {
  const response = await apiFetch(token, apiUrl, path, options);
  const text = await response.text();
  let payload = null;
  if (text) {
    try { payload = JSON.parse(text); } catch { payload = null; }
  }
  if (!response.ok) {
    const detail = (payload && payload.message) || response.statusText;
    const error = new Error(`GitHub API ${response.status} on ${path}: ${detail}`);
    error.status = response.status;
    throw error;
  }
  return payload;
}

async function fetchPage(token, apiUrl, repo, path, page, perPage) {
  const separator = path.includes('?') ? '&' : '?';
  return apiJson(token, apiUrl, `/repos/${repo}${path}${separator}per_page=${perPage}&page=${page}`);
}

async function fetchRecentComments(token, apiUrl, repo, limit) {
  const perPage = 100;
  const collected = new Map();

  async function fetchBatches(path) {
    let page = 1;
    // Limit to 5 pages per type to avoid excessive API calls in sweep mode
    while (collected.size < limit * 2 && page <= 5) {
      const batch = await fetchPage(
        token,
        apiUrl,
        repo,
        `${path}${path.includes('?') ? '&' : '?'}sort=created&direction=desc`,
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
  all.sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
  return all.slice(0, limit);
}

async function deleteComment(token, apiUrl, repo, commentId) {
  await apiJson(token, apiUrl, `/repos/${repo}/issues/comments/${commentId}`, { method: 'DELETE' });
}

async function postComment(token, apiUrl, repo, issueNumber, body) {
  return apiJson(token, apiUrl, `/repos/${repo}/issues/${issueNumber}/comments`, {
    method: 'POST',
    body: { body }
  });
}

async function getAuthenticatedUser(token, apiUrl) {
  try {
    const user = await apiJson(token, apiUrl, '/user');
    return user && user.login ? String(user.login).toLowerCase() : '';
  } catch {
    return '';
  }
}

async function hasAlreadyModerated(token, apiUrl, repo, issueNumber, commentId) {
  if (!commentId || !issueNumber) return false;
  try {
    const comments = await apiJson(token, apiUrl, `/repos/${repo}/issues/${issueNumber}/comments?per_page=100`);
    if (!Array.isArray(comments)) return false;
    const marker = `<!-- comment-guard-ref: ${commentId} -->`;
    return comments.some((c) => c && typeof c.body === 'string' && c.body.includes(marker));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------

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
          .map((h) => '- ' + h.description + ' (' + h.rule + ', ' + h.severity + ')')
          .join('\n');
      }
      return map[key] !== undefined ? String(map[key]) : '';
    });
  } else {
    out = `# :shield: GitHub Comment Guard — ${report.title}\n\n`;
    out += `| | |\n|---|---|\n`;
    out += `| **Repo** | \`${report.repo}\` |\n`;
    out += `| **Author** | @${report.author} |\n`;
    out += `| **Level** | ${report.level} (score ${report.score}) |\n`;
    out += `| **Comment** | ${report.commentUrl} |\n\n`;
    out += `## Flagged patterns\n\n`;
    for (const hit of report.hits) {
      out += `- **${hit.description}** \`${hit.rule}\` · ${hit.severity}`;
      if (hit.snippet) out += `\n  > ${escapeMarkdown(hit.snippet)}`;
      out += '\n';
    }
    out += `\n> Auto-generated by [GitHub Comment Guard](https://github.com/SqueakyZee/Github-Comment-Guard). Review and adjust [rules](https://github.com/SqueakyZee/Github-Comment-Guard#rules) as needed.\n`;
  }
  if (report.commentId) {
    out += `\n<!-- comment-guard-ref: ${report.commentId} -->\n`;
  }
  return out;
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

function readEvent() {
  const eventPath = trimStr(process.env.GITHUB_EVENT_PATH);
  if (!eventPath) return {};
  try {
    return JSON.parse(require('fs').readFileSync(eventPath, 'utf8')) || {};
  } catch (error) {
    fail('EVENT', `Failed to read event payload: ${error.message}`);
    return {};
  }
}

function decodeBase64Rules(value) {
  try {
    return Buffer.from(value, 'base64').toString('utf8');
  } catch {
    fail('RULES', 'Could not decode rules-base64 input; ignoring it.');
    return '';
  }
}

function writeOutputs(summary) {
  const lines = [
    `scanned=${summary.scanned}`,
    `flagged=${summary.flagged}`,
    `moderated=${summary.moderated}`,
    `action=${summary.action}`,
    `severity=${summary.severity}`,
    `level=${summary.level}`,
    `hits=${summary.hits}`
  ];
  const outputFile = trimStr(process.env.GITHUB_OUTPUT);
  if (outputFile) {
    try {
      require('fs').appendFileSync(outputFile, lines.join('\n') + '\n', 'utf8');
      return;
    } catch (error) {
      fail('OUTPUT', `Failed to write GITHUB_OUTPUT: ${error.message}`);
    }
  }
  // Fallback for non-Actions environments or missing GITHUB_OUTPUT
  for (const line of lines) {
    process.stdout.write(`[comment-guard] output: ${line}\n`);
  }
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

async function main() {
  const token = getInput('token') || trimStr(process.env.GITHUB_TOKEN);
  if (!token) {
    fail('CONFIG', 'Missing token: set the "token" input (secrets.GITHUB_TOKEN) or GITHUB_TOKEN.');
    process.exitCode = 1;
    return;
  }
  const repo = trimStr(process.env.GITHUB_REPOSITORY);
  if (!repo || !repo.includes('/')) {
    fail('CONFIG', 'GITHUB_REPOSITORY is missing or malformed.');
    process.exitCode = 1;
    return;
  }
  const apiUrl = getInput('api-url') ||
    trimStr(process.env.GITHUB_API_URL) || 'https://api.github.com';
  const severity = normalizeSeverity(getInput('severity'), 'medium');
  const action = (getInput('action') || 'comment').toLowerCase();
  if (!['comment', 'flag', 'delete'].includes(action)) {
    fail('CONFIG', `Unknown action "${action}". Choose one of: comment, flag, delete.`);
    process.exitCode = 1;
    return;
  }
  const customTemplate = getInput('comment-template');
  const ownerFilter = getInput('owner').toLowerCase();
  const maxCommentsRaw = parseInt(getInput('max-comments'), 10);
  const maxComments = Number.isFinite(maxCommentsRaw)
    ? Math.max(1, Math.min(1000, maxCommentsRaw))
    : MAX_COMMENTS_DEFAULT;

  if (ownerFilter && repo.split('/')[0].toLowerCase() !== ownerFilter) {
    process.stdout.write(`[comment-guard] repo owner "${repo.split('/')[0]}" does not match owner filter "${ownerFilter}"; nothing to do.\n`);
    writeOutputs({ scanned: 0, flagged: 0, moderated: 0, action, severity, level: severity, hits: 0 });
    return;
  }

  const customText = getInput('rules') || decodeBase64Rules(getInput('rules-base64'));
  const repoConfig = loadRepoConfig();
  const parsedCustom = parseCustomRules(customText);
  const repoRules = repoConfig.rules.map(item => ({
    id: item.id,
    description: item.description,
    severity: normalizeSeverity(item.severity),
    patterns: Array.isArray(item.patterns) ? item.patterns : []
  })).filter(r => r.patterns.length > 0);

  const rules = compileRules([...parsedCustom, ...repoRules]);
  if (rules.length === 0) {
    fail('CONFIG', 'No usable rules after merging custom and bundled rules.');
    process.exitCode = 1;
    return;
  }
  process.stdout.write(`[comment-guard] v${VERSION} · repo=${repo} · action=${action} · min-severity=${severity} · rules=${rules.length}\n`);

  const event = readEvent();
  let comments;
  const eventComment = event && event.comment;
  if (eventComment && (typeof eventComment.body === 'string' || eventComment.html_url)) {
    comments = [eventComment];
    process.stdout.write('[comment-guard] moderating the comment from the workflow event payload.\n');
  } else {
    process.stdout.write(`[comment-guard] no event comment found; scanning up to ${maxComments} recent comments.\n`);
    comments = await fetchRecentComments(token, apiUrl, repo, maxComments);
  }

  const selfLogin = await getAuthenticatedUser(token, apiUrl);
  let flagged = 0;
  let moderated = 0;
  let totalHits = 0;
  let topLevel = 0;

  for (const comment of comments) {
    if (!comment) continue;
    const author = comment.user && comment.user.login ? String(comment.user.login) : 'unknown';
    if (selfLogin && author.toLowerCase() === selfLogin) continue;
    const result = analyzeComment(comment.body, rules);
    const levelOk = SEVERITY_ORDER[result.level] >= SEVERITY_ORDER[severity];
    const scoreOk = result.score >= MIN_SCORE[severity];
    if (result.hits.length === 0 || !levelOk || !scoreOk) continue;

    flagged += 1;
    totalHits += result.hits.length;
    if (SEVERITY_ORDER[result.level] > topLevel) topLevel = SEVERITY_ORDER[result.level];
    process.stdout.write(`::notice title=Comment Guard::flagged comment ${comment.id || '?'} by @${author} (level ${result.level}, score ${result.score})\n`);
    if (action === 'flag') continue;

    const dryRun = String(getInput('dry-run') || process.env.INPUT_DRY_RUN || '').toLowerCase() === 'true';
    if (dryRun) {
      process.stdout.write(`[comment-guard] dry-run enabled: skipping mutating action (${action}) for comment ${comment.id || '?'}\n`);
      continue;
    }

    if (action === 'delete' && comment.id) {
      try {
        await deleteComment(token, apiUrl, repo, comment.id);
        moderated += 1;
        process.stdout.write(`[comment-guard] deleted comment ${comment.id} by @${author}\n`);
        continue;
      } catch (error) {
        process.stdout.write(`[comment-guard] warning: could not delete comment ${comment.id}: ${error.message}. Falling back to a moderation comment.\n`);
      }
    }

    const issueNumber = issueNumberFromComment(comment, event);
    if (issueNumber) {
      if (action === 'comment' && await hasAlreadyModerated(token, apiUrl, repo, issueNumber, comment.id)) {
        process.stdout.write(`[comment-guard] already posted a moderation comment for ${comment.id}; skipping.\n`);
        continue;
      }
      const report = buildReport(
        {
          title: 'flagged comment',
          repo,
          author,
          authorUrl: (comment.user && comment.user.html_url) || '',
          commentUrl: comment.html_url || '',
          level: result.level,
          score: result.score,
          hits: result.hits,
          commentId: comment.id
        },
        customTemplate
      );
      try {
        await postComment(token, apiUrl, repo, issueNumber, report);
        moderated += 1;
      } catch (error) {
        fail('API', `Failed to post moderation comment on issue #${issueNumber}: ${error.message}`);
      }
    } else {
      process.stdout.write('[comment-guard] warning: cannot resolve issue number for this comment; skipping moderation comment.\n');
    }
  }

  const levelName = Object.keys(SEVERITY_ORDER)[topLevel] || 'low';
  const summary = {
    scanned: comments.length,
    flagged,
    moderated,
    action,
    severity,
    level: levelName,
    hits: totalHits
  };
  writeOutputs(summary);
  process.stdout.write(`[comment-guard] done: scanned=${summary.scanned} flagged=${flagged} moderated=${moderated}\n`);
}

if (require.main === module) {
  main().catch((error) => {
    fail('FATAL', error && error.stack ? error.stack : String(error));
    process.exitCode = 1;
  });
}

module.exports = {
  main,
  getInput,
  normalizeSeverity,
  compileRules,
  parseCustomRules,
  analyzeComment,
  buildReport,
  linkHosts,
  spamSignals,
  extractSnippet,
  analyzeContext: identifyIndicators,
  calculateScore: makeModerationDecision,
  hasAlreadyModerated,
  issueNumberFromComment
};