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
  if (!fs.existsSync(rulesDir)) return [];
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
  return mergeRules(customRules, loadBundledRules(rulesDir));
}

function mergeRules(customRules = [], bundledRules = []) {
  const customById = new Map();
  for (const rule of customRules) customById.set(rule.id, rule);
  const rules = [...customById.values()];
  const seenIds = new Set(customById.keys());
  for (const rule of bundledRules) {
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
  loadBundledRules,
  loadRepoConfig,
  compileRules,
  mergeRules,
  parseScanTimeout,
  parseAssociations,
  parsePositiveInt,
  readEvent
};
