#!/usr/bin/env node
'use strict';

const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const { createScanWorker, runWorkerScan } = require('./worker-utils');
const { ScanWorkerPool } = require('./scan-worker-pool');
const { SEVERITY_ORDER, extractSnippet, scanText } = require('./scanner');
const { analyzeContext } = require('./context');
const { calculateScore } = require('./scoring');
const { linkHosts, analyzeWithHeuristics, spamSignals } = require('./heuristics');
const { detectReDoSRisk, isReDoSRisky } = require('./regex-safety');

const {
  VERSION,
  DEFAULT_SCAN_TIMEOUT_MS,
  DEFAULT_TRUSTED_ASSOCIATIONS,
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
  loadDefaultRules,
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

function resolveSetting(name, settings, env, fallback = '') {
  const configured = settings[name];
  if (configured !== undefined && configured !== null && configured !== '') return String(configured);
  const input = getInput(name, env);
  return input || fallback;
}

function analyzeCommentFull(content, rules, maxReportedHits = 20, proximityWindow = 150, contextScoring = true) {
  const text = String(content || '');
  const result = analyzeWithHeuristics(text, rules, maxReportedHits);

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
    assessment: scored.assessment,
    contextAdjustment: scored.contextAdjustment
  };
}

function shouldFlag(result, minimumSeverity) {
  if (!result || !Array.isArray(result.hits) || result.hits.length === 0) return false;
  if (result.band === 'mundane') return false;
  return SEVERITY_ORDER[result.level] >= SEVERITY_ORDER[minimumSeverity];
}

async function analyzeCommentWithTimeout(content, rules, timeoutMs = DEFAULT_SCAN_TIMEOUT_MS, maxReportedHits = 20, proximityWindow = 150, contextScoring = true) {
  const worker = createScanWorker(path.join(__dirname, 'scan-worker.js'), { rules, maxReportedHits, proximityWindow, contextScoring, poolMode: true });
  try {
    return await runWorkerScan(worker, {
      text: String(content || ''),
      timeoutMs,
      terminateOnSettle: true,
      onTimeout: () => {
        worker.terminate().catch(() => {});
        return {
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
        };
      }
    });
  } finally {
    worker.terminate().catch(() => {});
  }
}

function writeOutputs(summary, env = process.env) {
  const outputFile = trimStr(env.GITHUB_OUTPUT);
  if (!outputFile) {
    throw new Error('GITHUB_OUTPUT is not set; run this action in a GitHub Actions workflow.');
  }
  const lines = Object.entries(summary).map(([name, rawValue]) => {
    const value = String(rawValue);
    if (!/[\r\n]/.test(value)) return `${name}=${value}`;
    let delimiter;
    do { delimiter = `ghadelimiter_${crypto.randomUUID()}`; } while (value.includes(delimiter));
    return `${name}<<${delimiter}\n${value}\n${delimiter}`;
  });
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
  const actionInput = String(resolveSetting('action', repoConfig.settings, env, 'flag'));
  const action = normalizeAction(actionInput);
  if (action !== actionInput.toLowerCase()) {
    throw new Error(`Unknown action "${actionInput}". Choose "flag", "comment", or "delete".`);
  }

  const severityInput = String(resolveSetting('severity', repoConfig.settings, env, 'medium'));
  const severity = normalizeSeverity(severityInput);
  if (severity !== severityInput.toLowerCase()) {
    throw new Error(`Unknown severity "${severityInput}". Choose "low", "medium", or "high".`);
  }

  const trusted = parseAssociations(resolveSetting('trusted-associations', repoConfig.settings, env, DEFAULT_TRUSTED_ASSOCIATIONS));
  const disabledRules = String(resolveSetting('disable-rules', repoConfig.settings, env, '')).toLowerCase().split(',').map((s) => s.trim()).filter((s) => s.length > 0);
  const scanTimeoutMs = parseScanTimeout(resolveSetting('scan-timeout-ms', repoConfig.settings, env, DEFAULT_SCAN_TIMEOUT_MS));
  const scanTimeoutAction = String(resolveSetting('scan-timeout-action', repoConfig.settings, env, 'review')).toLowerCase();
  if (!['review', 'delete'].includes(scanTimeoutAction)) {
    throw new Error(`Unknown scan-timeout-action "${scanTimeoutAction}". Choose "review" or "delete".`);
  }
  const maxComments = parsePositiveInt(resolveSetting('max-comments', repoConfig.settings, env, MAX_COMMENTS_DEFAULT), MAX_COMMENTS_DEFAULT, 1, 1000);
  const maxReportedHits = parsePositiveInt(resolveSetting('max-reported-hits', repoConfig.settings, env, MAX_REPORTED_HITS_DEFAULT), MAX_REPORTED_HITS_DEFAULT, 1, 1000);
  const proximityWindow = parsePositiveInt(resolveSetting('proximity-window', repoConfig.settings, env, PROXIMITY_WINDOW_DEFAULT), PROXIMITY_WINDOW_DEFAULT, 1, 1000);
  const contextScoringInput = String(resolveSetting('context-scoring', repoConfig.settings, env, 'true'));
  const contextScoringValue = contextScoringInput.toLowerCase();
  if (!['true', 'false'].includes(contextScoringValue)) {
    throw new Error('context-scoring must be true or false.');
  }
  const contextScoring = contextScoringValue === 'true';
  const poolSize = parsePositiveInt(resolveSetting('pool-size', repoConfig.settings, env, 2), 2, 1, 10);
  const commentAgeHours = parsePositiveInt(resolveSetting('comment-age-hours', repoConfig.settings, env, DEFAULT_COMMENT_AGE_HOURS), DEFAULT_COMMENT_AGE_HOURS, 1, 8760);
  const ownerFilter = String(resolveSetting('owner', repoConfig.settings, env, '')).toLowerCase();
  const dryRun = String(resolveSetting('dry-run', repoConfig.settings, env, 'false')).toLowerCase() === 'true';
  const customTemplate = String(resolveSetting('comment-template', repoConfig.settings, env, ''));
  const localRulesOnlyInput = String(resolveSetting('local-rules-only', repoConfig.settings, env, 'false'));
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
  const defaultRules = localRulesOnly ? [] : loadDefaultRules(rulesDir)
    .filter((rule) => !disabledRules.includes(rule.id));
  const rules = localRulesOnly ? repoConfig.rules : mergeRules(customRules, defaultRules);
  const skipped = { scanned: 0, flagged: 0, moderated: 0, action, severity, level: 'low', hits: 0 };

  if (rules.length === 0) {
    const guidance = localRulesOnly
      ? 'Add local rules in .github/comment-guard.config.json or set local-rules-only to false to re-enable default rules.'
      : 'Add rules to .github/comment-guard.config.json or restore the default rules directory.';
    log(`[comment-guard] no rules are currently enabled; skipping comment scans. ${guidance}\n`);
    writeOutputs(skipped, env);
    return;
  }

  if ((action !== 'flag' || (scanTimeoutAction === 'delete' && !dryRun)) && !token) {
    throw new Error(`Set the token input to a GitHub token for the configured moderation and scan-timeout actions.`);
  }

  const apiUrl = String(resolveSetting('api-url', repoConfig.settings, env, trimStr(env.GITHUB_API_URL) || 'https://api.github.com'));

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
      assessment: result.assessment,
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
  loadDefaultRules,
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
  writeOutputs,
  spamSignals
};
