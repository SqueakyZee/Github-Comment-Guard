'use strict';

const { trimStr } = require('./config');

const API_MAX_ATTEMPTS = 4;
const API_BASE_RETRY_DELAY_MS = 500;
const API_MAX_RETRY_DELAY_MS = 30000;

function sleep(ms) {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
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

function headerValue(response, name) {
  const headers = response && response.headers;
  if (!headers) return undefined;
  if (typeof headers.get === 'function') return headers.get(name);
  return headers[name.toLowerCase()];
}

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

function isOwnBotAuthor(comment, selfLogin) {
  const author = comment && comment.user && comment.user.login ? String(comment.user.login).toLowerCase() : '';
  if (!author) return false;
  if (selfLogin && author === selfLogin) return true;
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

async function fetchPage(fetchImpl, token, apiUrl, repo, route, page, perPage) {
  const separator = route.includes('?') ? '&' : '?';
  return apiJson(fetchImpl, token, apiUrl, `/repos/${repo}${route}${separator}per_page=${perPage}&page=${page}`);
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

module.exports = {
  API_MAX_ATTEMPTS,
  API_BASE_RETRY_DELAY_MS,
  API_MAX_RETRY_DELAY_MS,
  sleep,
  apiRoot,
  buildHeaders,
  headerValue,
  parseRetryAfterHeader,
  isRetriableStatus,
  retryDelayMs,
  apiFetch,
  apiJson,
  commentRoute,
  deleteComment,
  deleteIssueComment,
  isOwnBotAuthor,
  issueNumberFromComment,
  getAuthenticatedUser,
  fetchPage,
  fetchIssueComments,
  hasAlreadyModerated,
  cleanupModerationReplyForDeletedComment,
  postComment,
  checkIssueCommentPermission,
  fetchRecentComments
};
