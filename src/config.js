'use strict';

const fs = require('fs');
const path = require('path');
const { SEVERITY_ORDER } = require('./scanner');
const { detectReDoSRisk } = require('./regex-safety');

const VERSION = '2.0.0';
const DEFAULT_TRUSTED_ASSOCIATIONS = 'OWNER,MEMBER,COLLABORATOR';
const DEFAULT_SCAN_TIMEOUT_MS = 2000;
const MIN_SCAN_TIMEOUT_MS = 100;
const MAX_SCAN_TIMEOUT_MS = 30000;
const MAX_COMMENTS_DEFAULT = 100;
const MAX_REPORTED_HITS_DEFAULT = 20;
const PROXIMITY_WINDOW_DEFAULT = 150;
const DEFAULT_COMMENT_AGE_HOURS = 24 * 30;
const MAX_RULES_PER_SOURCE = 100;
const MAX_PATTERNS_PER_RULE = 20;
const MAX_PATTERN_LENGTH = 1024;
const MAX_RULES_JSON_BYTES = 256 * 1024;
const MAX_RULES_BASE64_CHARS = Math.ceil(MAX_RULES_JSON_BYTES / 3) * 4;

function trimStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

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
  if (items.length > MAX_RULES_PER_SOURCE) {
    throw new Error(`${source} rules may contain at most ${MAX_RULES_PER_SOURCE} rules.`);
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
  if (item.patterns.length > MAX_PATTERNS_PER_RULE) {
    const msg = `${source} rule ${index + 1} may contain at most ${MAX_PATTERNS_PER_RULE} patterns.`;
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
    if (pattern.length > MAX_PATTERN_LENGTH) {
      const msg = `${source} rule ${index + 1} pattern exceeds the ${MAX_PATTERN_LENGTH}-character limit.`;
      if (strict) throw new Error(msg);
      log(`[comment-guard] warning: ${msg}\n`);
      return null;
    }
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

  const exclusionsInput = item.exclusions === undefined ? [] : item.exclusions;
  if (!Array.isArray(exclusionsInput) || exclusionsInput.some((word) => typeof word !== 'string' || !word.trim())) {
    const msg = `${source} rule ${index + 1} exclusions must be an array of non-empty words.`;
    if (strict) throw new Error(msg);
    log(`[comment-guard] warning: ${msg}\n`);
    return null;
  }
  if (exclusionsInput.length > 100 || exclusionsInput.some((word) => word.length > 128)) {
    const msg = `${source} rule ${index + 1} exclusions may contain at most 100 words of up to 128 characters each.`;
    if (strict) throw new Error(msg);
    log(`[comment-guard] warning: ${msg}\n`);
    return null;
  }

  const severityInput = item.severity === undefined ? 'medium' : item.severity;
  const normalizedSeverity = typeof severityInput === 'string' ? severityInput.toLowerCase().trim() : '';
  if (SEVERITY_ORDER[normalizedSeverity] === undefined) {
    const msg = `${source} rule ${index + 1} has invalid severity "${severityInput}".`;
    if (strict) throw new Error(msg);
    log(`[comment-guard] warning: ${msg}\n`);
    return null;
  }

  const scoreWeight = item.scoreWeight === undefined ? undefined : item.scoreWeight;
  if (scoreWeight !== undefined && (!Number.isInteger(scoreWeight) || scoreWeight < 0 || scoreWeight > 6)) {
    const msg = `${source} rule ${index + 1} scoreWeight must be a whole number from 0 to 6.`;
    if (strict) throw new Error(msg);
    log(`[comment-guard] warning: ${msg}\n`);
    return null;
  }
  const ignoreNegatedMatches = item.ignoreNegatedMatches === undefined ? false : item.ignoreNegatedMatches;
  if (typeof ignoreNegatedMatches !== 'boolean') {
    const msg = `${source} rule ${index + 1} ignoreNegatedMatches must be true or false.`;
    if (strict) throw new Error(msg);
    log(`[comment-guard] warning: ${msg}\n`);
    return null;
  }

  return {
    id: trimStr(item.id) || `rule-${index + 1}`,
    description: trimStr(item.description) || trimStr(item.id) || `Rule ${index + 1}`,
    severity: normalizedSeverity,
    scoreWeight,
    ignoreNegatedMatches,
    patterns,
    exclusions: exclusionsInput.map((word) => word.trim().toLocaleLowerCase('en-US'))
  };
}

function readRules(value, source, options) {
  if (Buffer.byteLength(value, 'utf8') > MAX_RULES_JSON_BYTES) {
    throw new Error(`${source} rules JSON exceeds the ${MAX_RULES_JSON_BYTES}-byte limit.`);
  }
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
  if (trimmed.length > MAX_RULES_BASE64_CHARS) {
    throw new Error(`custom-base64 rules exceed the ${MAX_RULES_JSON_BYTES}-byte decoded-size limit.`);
  }
  let decoded;
  try {
    decoded = Buffer.from(trimmed, 'base64').toString('utf8');
  } catch (error) {
    throw new Error(`Invalid rules-base64 value: ${error.message}`);
  }
  return readRules(decoded, 'custom-base64', { strict: true });
}

function loadRuleFile(filePath, source, options) {
  if (fs.statSync(filePath).size > MAX_RULES_JSON_BYTES) {
    throw new Error(`${source} rules JSON exceeds the ${MAX_RULES_JSON_BYTES}-byte limit.`);
  }
  const raw = fs.readFileSync(filePath, 'utf8').trim();
  if (!raw) return [];
  return readRules(raw, source, options);
}

function loadDefaultRules(rulesDir = path.join(__dirname, '..', 'default-rules')) {
  if (!fs.existsSync(rulesDir)) return [];
  const entries = fs.readdirSync(rulesDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith('.json'))
    .map((entry) => entry.name)
    .sort();
  const rules = [];
  for (const file of entries) {
    rules.push(...loadRuleFile(path.join(rulesDir, file), `default:${file}`, { strict: true }));
  }
  return rules;
}

function loadRepoConfig(repoPath = process.cwd(), log = () => {}) {
  const configFile = path.join(repoPath, '.github', 'comment-guard.config.json');
  if (!fs.existsSync(configFile)) return { rules: [], settings: {} };
  let parsed;
  try {
    if (fs.statSync(configFile).size > MAX_RULES_JSON_BYTES) {
      log(`[comment-guard] warning: .github/comment-guard.config.json exceeds the ${MAX_RULES_JSON_BYTES}-byte limit; ignoring it.\n`);
      return { rules: [], settings: {} };
    }
    const raw = fs.readFileSync(configFile, 'utf8');
    if (Buffer.byteLength(raw, 'utf8') > MAX_RULES_JSON_BYTES) {
      log(`[comment-guard] warning: .github/comment-guard.config.json exceeds the ${MAX_RULES_JSON_BYTES}-byte limit; ignoring it.\n`);
      return { rules: [], settings: {} };
    }
    parsed = JSON.parse(raw);
  } catch (error) {
    log(`[comment-guard] warning: failed to parse .github/comment-guard.config.json: ${error.message}\n`);
    return { rules: [], settings: {} };
  }
  const items = Array.isArray(parsed)
    ? parsed
    : parsed && Array.isArray(parsed.rules) ? parsed.rules : [];
  const settings = validateRepoSettings(parsed && !Array.isArray(parsed) ? parsed.settings : undefined, log);
  const rules = [];
  if (items.length > MAX_RULES_PER_SOURCE) {
    log(`[comment-guard] warning: repo-config has more than ${MAX_RULES_PER_SOURCE} rules; ignoring the rules section.\n`);
    return { rules: [], settings };
  }
  for (let i = 0; i < items.length; i += 1) {
    const rule = compileRuleItem(items[i], i, 'repo-config', { strict: false, log });
    if (rule) rules.push(rule);
  }
  return { rules, settings };
}

function validateRepoSettings(input, log = () => {}) {
  if (input === undefined) return {};
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    log('[comment-guard] warning: repo-config settings must be an object; ignoring settings.\n');
    return {};
  }
  const definitions = {
    action: (v) => ['flag', 'comment', 'delete'].includes(String(v).toLowerCase()) ? String(v).toLowerCase() : null,
    severity: (v) => ['low', 'medium', 'high'].includes(String(v).toLowerCase()) ? String(v).toLowerCase() : null,
    'scan-timeout-action': (v) => ['review', 'delete'].includes(String(v).toLowerCase()) ? String(v).toLowerCase() : null,
    'scan-timeout-ms': (v) => Number.isInteger(Number(v)) && Number(v) >= MIN_SCAN_TIMEOUT_MS && Number(v) <= MAX_SCAN_TIMEOUT_MS ? Number(v) : null,
    'max-comments': (v) => Number.isInteger(Number(v)) && Number(v) >= 1 && Number(v) <= 1000 ? Number(v) : null,
    'max-reported-hits': (v) => Number.isInteger(Number(v)) && Number(v) >= 1 && Number(v) <= 1000 ? Number(v) : null,
    'proximity-window': (v) => Number.isInteger(Number(v)) && Number(v) >= 1 && Number(v) <= 1000 ? Number(v) : null,
    'comment-age-hours': (v) => Number.isInteger(Number(v)) && Number(v) >= 1 && Number(v) <= 8760 ? Number(v) : null,
    'pool-size': (v) => Number.isInteger(Number(v)) && Number(v) >= 1 && Number(v) <= 10 ? Number(v) : null,
    'context-scoring': (v) => v === true || v === 'true' ? true : v === false || v === 'false' ? false : null,
    'local-rules-only': (v) => v === true || v === 'true' ? true : v === false || v === 'false' ? false : null,
    'dry-run': (v) => v === true || v === 'true' ? true : v === false || v === 'false' ? false : null,
    'api-url': (v) => typeof v === 'string' ? v : null,
    owner: (v) => typeof v === 'string' && v.trim() ? v.trim() : null,
    'trusted-associations': (v) => typeof v === 'string' && (v.trim().toLowerCase() === 'none' || /^[A-Za-z_, -]+$/.test(v)) ? v.trim() : null,
    'disable-rules': (v) => typeof v === 'string' ? v : null,
    'comment-template': (v) => typeof v === 'string' ? v : null
  };
  const settings = {};
  for (const [key, value] of Object.entries(input)) {
    const validate = definitions[key];
    if (!validate) {
      log(`[comment-guard] warning: unknown repo-config setting "${key}"; ignoring it.\n`);
      continue;
    }
    const normalized = validate(value);
    if (normalized === null) {
      log(`[comment-guard] warning: invalid repo-config setting "${key}"; ignoring it.\n`);
      continue;
    }
    settings[key] = normalized;
  }
  return settings;
}

function compileRules(customRules = [], rulesDir) {
  return mergeRules(customRules, loadDefaultRules(rulesDir));
}

function mergeRules(customRules = [], defaultRules = []) {
  const customById = new Map();
  for (const rule of customRules) customById.set(rule.id, rule);
  const rules = [...customById.values()];
  const seenIds = new Set(customById.keys());
  for (const rule of defaultRules) {
    if (seenIds.has(rule.id)) continue;
    seenIds.add(rule.id);
    rules.push(rule);
  }
  return rules;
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

function parseAssociations(value) {
  const text = trimStr(value) || DEFAULT_TRUSTED_ASSOCIATIONS;
  if (text.toLowerCase() === 'none') return new Set();
  return new Set(text.split(',').map((item) => item.trim().toUpperCase()).filter(Boolean));
}

function parsePositiveInt(value, fallback, min, max) {
  const text = trimStr(value);
  if (!text) return fallback;
  const n = Number(text);
  if (!Number.isInteger(n) || n < min || n > max) return fallback;
  return n;
}

function readEvent(env = process.env) {
  const eventPath = trimStr(env.GITHUB_EVENT_PATH);
  if (!eventPath) throw new Error('GITHUB_EVENT_PATH is not set.');
  return JSON.parse(fs.readFileSync(eventPath, 'utf8'));
}

module.exports = {
  VERSION,
  DEFAULT_TRUSTED_ASSOCIATIONS,
  DEFAULT_SCAN_TIMEOUT_MS,
  MIN_SCAN_TIMEOUT_MS,
  MAX_SCAN_TIMEOUT_MS,
  MAX_RULES_PER_SOURCE,
  MAX_PATTERNS_PER_RULE,
  MAX_PATTERN_LENGTH,
  MAX_RULES_JSON_BYTES,
  MAX_RULES_BASE64_CHARS,
  MAX_COMMENTS_DEFAULT,
  MAX_REPORTED_HITS_DEFAULT,
  PROXIMITY_WINDOW_DEFAULT,
  DEFAULT_COMMENT_AGE_HOURS,
  trimStr,
  readInput,
  getInput,
  normalizeSeverity,
  normalizeAction,
  compileRuleItem,
  parseCustomRules,
  decodeBase64Rules,
  loadDefaultRules,
  loadRepoConfig,
  validateRepoSettings,
  compileRules,
  mergeRules,
  parseScanTimeout,
  parseAssociations,
  parsePositiveInt,
  readEvent
};
