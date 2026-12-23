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

const {
  VERSION,
  DEFAULT_SCAN_TIMEOUT_MS,
  MAX_COMMENTS_DEFAULT,
  MAX_REPORTED_HITS_DEFAULT,
  PROXIMITY_WINDOW_DEFAULT,
  DEFAULT_COMMENT_AGE_HOURS,
  trimStr,
  getInput,
  normalizeSeverity,
  normalizeAction,
  parseCustomRules,
  decodeBase64Rules,
  loadBundledRules,
  loadRepoConfig,
  compileRules,
  mergeRules,
  parseScanTimeout,
  parseAssociations,
  parsePositiveInt,
  readEvent
} = require('./config');

const {
  API_MAX_ATTEMPTS,
  apiRoot,
  parseRetryAfterHeader,
  isRetriableStatus,
  retryDelayMs,
  apiFetch,
  apiJson,
  deleteComment,
  deleteIssueComment,
  isOwnBotAuthor,
  issueNumberFromComment,
  getAuthenticatedUser,
  fetchIssueComments,
  hasAlreadyModerated,
  cleanupModerationReplyForDeletedComment,
  postComment,
  fetchRecentComments
} = require('./github');

const {
  buildReport
} = require('./reporter');

function isTrustedAuthor(comment, trusted) {
  return trusted.size > 0 && trusted.has(String(comment.author_association || '').toUpperCase());
}

function analyzeCommentFull(content, rules, maxReportedHits = 20, proximityWindow = 150, contextScoring = true) {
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
  const scored = calculateScore(result.hits, context, contextScoring);
  return {
    hits: result.hits,
    level: scored.level,
    score: scored.score,
    baseScore: scored.baseScore,
    band: scored.band,
    contextScoring: scored.contextScoring,
    context,
    assessment: scored.assessment
  };
}

function shouldFlag(result, minimumSeverity) {
  if (!result || !Array.isArray(result.hits) || result.hits.length === 0) return false;
  if (result.band === 'mundane') return false;
  return SEVERITY_ORDER[result.level] >= SEVERITY_ORDER[minimumSeverity];
}

async function analyzeCommentWithTimeout(content, rules, timeoutMs = DEFAULT_SCAN_TIMEOUT_MS, maxReportedHits = 20, proximityWindow = 150, contextScoring = true) {
  const workerRules = rules.map((rule) => ({
    id: rule.id,
    description: rule.description,
    severity: rule.severity,
    scoreWeight: rule.scoreWeight,
    ignoreNegatedMatches: rule.ignoreNegatedMatches,
    patterns: rule.patterns.map((pattern) => ({ source: pattern.source, flags: pattern.flags }))
  }));

  const worker = new Worker(path.join(__dirname, 'scan-worker.js'), {
    workerData: { text: String(content || ''), rules: workerRules, maxReportedHits, proximityWindow, contextScoring }
  });
  worker.unref();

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
          description: `Scanning exceeded ${timeoutMs} ms and could not be evaluated`,
          severity: 'low',
          index: -1,
          length: 0,
          snippet: ''
        }],
        level: 'low',
        score: 0,
        baseScore: 0,
        context: { signals: [], summary: { warnings: 0, instructions: 0, indicators: 0 } },
        assessment: 'Scan timed out and could not be evaluated.'
      });
    }, timeoutMs);

    worker.once('message', (result) => finish(resolve, result));
    worker.once('error', (error) => finish(reject, error));
    worker.once('exit', (code) => {
      finish(reject, new Error(`The scan worker exited unexpectedly (code ${code}).`));
    });
  });
}

function writeOutputs(summary, env = process.env) {
  const lines = Object.entries(summary).map(([name, value]) => `${name}=${value}`);
  const outputFile = trimStr(env.GITHUB_OUTPUT);
  if (!outputFile) {
    throw new Error('GITHUB_OUTPUT is not set; run this action in a GitHub Actions workflow.');
  }
  fs.appendFileSync(outputFile, lines.join('\n') + '\n', 'utf8');
}

function isCommentWithinAge(comment, maxAgeHours) {
  if (!maxAgeHours || maxAgeHours <= 0) return true;
  const timestamps = [comment.updated_at, comment.created_at];
  let activityTime = NaN;
  for (const timestamp of timestamps) {
    if (!timestamp) continue;
    const parsed = new Date(timestamp).getTime();
    if (Number.isFinite(parsed)) {
      activityTime = parsed;
      break;
    }
  }
  if (!Number.isFinite(activityTime)) return true;
  const ageMs = Date.now() - activityTime;
  const maxAgeMs = maxAgeHours * 60 * 60 * 1000;
  return ageMs <= maxAgeMs;
}

async function main({
  env = process.env,
  fetchImpl = globalThis.fetch,
  log = (line) => process.stdout.write(line),
  scanCommentImpl = analyzeCommentWithTimeout,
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
  const scanTimeoutAction = (getInput('scan-timeout-action', env) || trimStr(repoConfig.settings['scan-timeout-action']) || 'review').toLowerCase();
  if (!['review', 'delete'].includes(scanTimeoutAction)) {
    throw new Error(`Unknown scan-timeout-action "${scanTimeoutAction}". Choose "review" or "delete".`);
  }
  const maxComments = parsePositiveInt(getInput('max-comments', env) || repoConfig.settings['max-comments'], MAX_COMMENTS_DEFAULT, 1, 1000);
  const maxReportedHits = parsePositiveInt(getInput('max-reported-hits', env) || repoConfig.settings['max-reported-hits'], MAX_REPORTED_HITS_DEFAULT, 1, 1000);
  const proximityWindow = parsePositiveInt(getInput('proximity-window', env) || repoConfig.settings['proximity-window'], PROXIMITY_WINDOW_DEFAULT, 1, 1000);
  const contextScoringInput = getInput('context-scoring', env)
    || (typeof repoConfig.settings['context-scoring'] === 'boolean'
      ? String(repoConfig.settings['context-scoring'])
      : trimStr(repoConfig.settings['context-scoring']))
    || 'true';
  const contextScoringValue = contextScoringInput.toLowerCase();
  if (!['true', 'false'].includes(contextScoringValue)) {
    throw new Error('context-scoring must be true or false.');
  }
  const contextScoring = contextScoringValue === 'true';
  const poolSize = parsePositiveInt(getInput('pool-size', env) || repoConfig.settings['pool-size'], 2, 1, 10);
  const commentAgeHours = parsePositiveInt(getInput('comment-age-hours', env) || repoConfig.settings['comment-age-hours'], DEFAULT_COMMENT_AGE_HOURS, 1, 8760);
  const ownerFilter = (getInput('owner', env) || trimStr(repoConfig.settings.owner)).toLowerCase();
  const dryRun = String(getInput('dry-run', env) || '').toLowerCase() === 'true';
  const customTemplate = getInput('comment-template', env) || trimStr(repoConfig.settings['comment-template']);
  const localRulesOnlyInput = getInput('local-rules-only', env)
    || (typeof repoConfig.settings['local-rules-only'] === 'boolean'
      ? String(repoConfig.settings['local-rules-only'])
      : trimStr(repoConfig.settings['local-rules-only']));
  const localRulesOnlyValue = localRulesOnlyInput.toLowerCase();
  if (localRulesOnlyValue && !['true', 'false'].includes(localRulesOnlyValue)) {
    throw new Error('local-rules-only must be true or false.');
  }
  const localRulesOnly = localRulesOnlyValue === 'true';

  const actionRules = localRulesOnly ? [] : [
    ...parseCustomRules(getInput('rules', env)),
    ...decodeBase64Rules(getInput('rules-base64', env))
  ];
  const customRules = [...actionRules, ...repoConfig.rules];
  const bundledRules = localRulesOnly ? [] : loadBundledRules(rulesDir)
    .filter((rule) => !disabledRules.includes(rule.id));
  const rules = localRulesOnly ? repoConfig.rules : mergeRules(customRules, bundledRules);
  const skipped = { scanned: 0, flagged: 0, moderated: 0, action, severity, level: 'low', hits: 0 };

  if (rules.length === 0) {
    const guidance = localRulesOnly
      ? 'Add local rules in .github/comment-guard.json or set local-rules-only to false to re-enable bundled rules.'
      : 'Add rules to .github/comment-guard.json or restore the bundled rules directory.';
    log(`[comment-guard] no rules are currently enabled; skipping comment scans. ${guidance}\n`);
    writeOutputs(skipped, env);
    return;
  }

  if ((action !== 'flag' || (scanTimeoutAction === 'delete' && !dryRun)) && !token) {
    throw new Error(`Set the token input to a GitHub token for the configured moderation and scan-timeout actions.`);
  }

  const apiUrl = getInput('api-url', env) || trimStr(env.GITHUB_API_URL) || 'https://api.github.com';

  if (ownerFilter && repo.split('/')[0].toLowerCase() !== ownerFilter) {
    log(`[comment-guard] repo owner "${repo.split('/')[0]}" does not match owner filter "${ownerFilter}"; nothing to do.\n`);
    writeOutputs(skipped, env);
    return;
  }

  let event = {};
  try {
    event = readEvent(env);
  } catch (error) {
    if (eventName === 'issue_comment' || eventName === 'pull_request_review_comment') throw error;
  }

  const selfLogin = token
    ? await getAuthenticatedUser(fetchImpl, token, apiUrl)
    : '';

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
      log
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

  log(`[comment-guard] v${VERSION} · repo=${repo} · action=${action} · min-severity=${severity} · context-scoring=${contextScoring} · rules=${rules.length}\n`);

  const scanCandidates = comments.filter((comment) => comment
    && isCommentWithinAge(comment, commentAgeHours)
    && !isOwnBotAuthor(comment, selfLogin)
    && !isTrustedAuthor(comment, trusted)
    && typeof comment.body === 'string');
  const pool = (scanCandidates.length > 1)
    ? new ScanWorkerPool(path.join(__dirname, 'scan-worker.js'), { size: poolSize, rules, maxReportedHits, proximityWindow, contextScoring })
    : null;

  const scanResults = new Map();
  try {
    if (pool) {
      await Promise.all(scanCandidates.map(async (comment) => {
        scanResults.set(comment, await pool.scan(comment.body, scanTimeoutMs));
      }));
    } else if (scanCandidates.length === 1) {
      const comment = scanCandidates[0];
      scanResults.set(comment, await scanCommentImpl(comment.body, rules, scanTimeoutMs, maxReportedHits, proximityWindow, contextScoring));
    }
  } finally {
    if (pool) await pool.drain();
  }

  for (const comment of comments) {
    if (!comment) continue;
    if (!isCommentWithinAge(comment, commentAgeHours)) continue;
    const author = comment.user && comment.user.login ? String(comment.user.login) : 'unknown';
    if (isOwnBotAuthor(comment, selfLogin)) {
      if (hasEventComment) {
        log(`[comment-guard] skipped comment ${comment.id || '?'} (own bot comment)\n`);
        writeOutputs(skipped, env);
        return;
      }
      continue;
    }
    if (isTrustedAuthor(comment, trusted)) {
      if (hasEventComment) {
        log(`[comment-guard] skipped @${author} (${String(comment.author_association || '').toUpperCase()})\n`);
        writeOutputs(skipped, env);
        return;
      }
      continue;
    }
    if (typeof comment.body !== 'string') continue;

    scanned += 1;
    const result = scanResults.get(comment);
    if (result.timedOut) {
      flagged += 1;
      totalHits += result.hits.length;
      log(`::warning title=Comment Guard::scan timed out::comment ${comment.id || '?'} could not be evaluated within ${scanTimeoutMs} ms\n`);
      if (scanTimeoutAction === 'review') {
        log(`[comment-guard] comment ${comment.id || '?'} flagged for manual review; timeout policy is review and no moderation action was taken\n`);
        continue;
      }
      if (dryRun) {
        if (SEVERITY_ORDER.high > topLevel) topLevel = SEVERITY_ORDER.high;
        log(`[comment-guard] dry-run enabled: timeout policy would delete comment ${comment.id || '?'}\n`);
        continue;
      }
      if (SEVERITY_ORDER.high > topLevel) topLevel = SEVERITY_ORDER.high;
      const deleted = await deleteComment(fetchImpl, token, apiUrl, repo, comment, eventName);
      if (deleted) {
        moderated += 1;
        log(`[comment-guard] deleted timed-out comment ${comment.id || '?'} under scan-timeout-action=delete\n`);
      } else {
        log(`[comment-guard] timed-out comment ${comment.id || '?'} was already gone\n`);
      }
      continue;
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
    if (await hasAlreadyModerated(fetchImpl, token, apiUrl, repo, issueNumber, comment.id, selfLogin)) {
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

    try {
      await postComment(fetchImpl, token, apiUrl, repo, issueNumber, report);
    } catch (error) {
      // A server error can be ambiguous: GitHub may have accepted the POST
      // before the response failed. Verify the marker before surfacing failure.
      const persisted = await hasAlreadyModerated(fetchImpl, token, apiUrl, repo, issueNumber, comment.id, selfLogin);
      if (!persisted) throw error;
      log(`[comment-guard] moderation comment for ${comment.id} was created despite an API error.\n`);
    }
    moderated += 1;
  }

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

module.exports = {
  API_MAX_ATTEMPTS,
  analyzeComment: analyzeCommentFull,
  analyzeCommentWithTimeout,
  apiFetch,
  apiJson,
  apiRoot,
  buildReport,
  cleanupModerationReplyForDeletedComment,
  compileRules,
  mergeRules,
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
