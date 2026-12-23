# Default Rules Reference

This file lists all default rules included with GitHub Comment Guard, organized by category file. Each rule has a unique `id`, `severity` level, and `description`.

Rules are loaded from `default-rules/*.json` files (sorted by filename) and kept as separate category files so they can be reviewed and maintained independently.

---

## Rules by Category File

### `default-rules/malware.json` — 9 rules (severity: high/medium/low)

| ID                               | Severity | Description                                                                                                        |
| -------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------------ |
| `remote-access-trojan`           | high     | RAT/malware terms, RAT, botnet references                                                                          |
| `malicious-command`              | high     | Destructive shell commands that have no place in a comment                                                         |
| `malware-distribution`           | low      | Malware distribution and cracking tools                                                                            |
| `suspicious-windows-commands`    | medium   | Windows download, persistence and execution techniques commonly used in malware                                    |
| `download-and-execute`           | medium   | Pipes downloaded or decoded content into a shell or evaluator (also a common legitimate install pattern)           |
| `obfuscated-execution`           | high     | PowerShell execution built from disguised strings (format operator, split keywords, indexed environment variables) |
| `string-building-near-execution` | medium   | Execution cmdlet next to string-assembly or decoding operators                                                     |
| `string-obfuscation-primitives`  | medium   | Format operator filled with literal strings, or long chains of tiny concatenated strings                           |
| `high-fp-security-terms`         | low      | Security tool and software terms that may appear in legitimate technical discussion                                |

---

### `default-rules/spam-and-abuse.json` — 7 rules (severity: low/medium)

| ID                        | Severity | Description                                                                       |
| ------------------------- | -------- | --------------------------------------------------------------------------------- |
| `obvious-promotion-spam`  | medium   | Unsolicited sales of followers or engagement                                      |
| `link-spam`               | medium   | Spam links and SEO manipulation                                                   |
| `suspicious-link`         | medium   | Known malicious or suspicious link shorteners and hosts                           |
| `high-fp-link-shorteners` | low      | Common link shorteners that can be used for either legitimate or suspicious links |
| `prompt-injection`        | medium   | Prompt injection attempts against AI assistants                                   |
| `gibberish-flood`         | low      | Low-effort gibberish or repetitive character spam                                 |
| `all-caps-shouting`       | low      | Excessive shouting in all caps                                                    |

---

### `default-rules/harassment.json` — 3 rules (severity: high)

| ID                      | Severity | Description                                     |
| ----------------------- | -------- | ----------------------------------------------- |
| `credential-harvesting` | high     | Phishing, credential theft, or fake login pages |
| `crypto-scam`           | high     | Cryptocurrency scams and drainer links          |
| `severe-harassment`     | high     | Severe harassment, threats, or doxxing          |

---

### `default-rules/hate-speech.json` — 3 rules (severity: high/low)

| ID                    | Severity | Description                                                           |
| --------------------- | -------- | --------------------------------------------------------------------- |
| `hate-speech`         | high     | Hate speech and targeted violent hate content                         |
| `extreme-hate-speech` | high     | Unambiguous slurs and derogatory hate speech                          |
| `high-fp-hate-terms`  | low      | Potentially high false-positive isolated terms and ambiguous language |

---

### `default-rules/illicit-goods.json` — 2 rules (severity: high)

| ID                      | Severity | Description                                                                                                    |
| ----------------------- | -------- | -------------------------------------------------------------------------------------------------------------- |
| `illicit-goods-drugs`   | high     | Sale or distribution of illegal drugs, prescription medications without prescription, or controlled substances |
| `illicit-goods-weapons` | high     | Sale or distribution of firearms, explosives, counterfeit goods, or stolen data                                |

---

### `default-rules/minor-exploitation.json` — 2 rules (severity: high)

| ID                           | Severity | Description                                                  |
| ---------------------------- | -------- | ------------------------------------------------------------ |
| `minor-exploitation`         | high     | Sexual exploitation of minors or child sexual abuse material |
| `minor-exploitation-contact` | high     | Sexualized solicitation or distribution involving minors     |

---

### `default-rules/self-harm.json` — 3 rules (severity: high/low)

| ID                        | Severity | Description                                                                                   |
| ------------------------- | -------- | --------------------------------------------------------------------------------------------- |
| `self-harm-encouragement` | high     | Encouragement of, or incitement to, suicide or self-harm                                      |
| `self-harm-explicit`      | high     | Explicit description of self-harm methods                                                     |
| `high-fp-self-harm-terms` | low      | Potentially high false-positive terms common in support, recovery, and prevention discussions |

---

### `default-rules/violent-extremism.json` — 2 rules (severity: high/low)

| ID                                | Severity | Description                                                       |
| --------------------------------- | -------- | ----------------------------------------------------------------- |
| `bomb-making`                     | high     | Bomb-making instructions and explosive materials                  |
| `high-fp-violent-extremism-terms` | low      | Terms that may appear in news, safety, and educational discussion |

---

## How to Disable Rules

Rules whose IDs begin with `high-fp-` collect potentially high false-positive terms. They remain enabled by default, but may need tuning or disabling for a particular community. Use `disable-rules` with an exact rule ID to disable one.

To disable specific default rules, use the `disable-rules` input:

```yaml
# Example: Disable promotion-spam and link-spam rules, keep everything else
disable-rules: "obvious-promotion-spam,link-spam"
```

Or via the GitHub Action inputs:

```yaml
with:
  disable-rules: "obvious-promotion-spam,link-spam"
```

**How it works:**

1. All default rules are loaded (pulls from all rule files in the repository listed in `comment-moderation.yml` at `uses: <link to external github here@branch>` (default is SqueakyZee/Github-Comment-Guard@main)
2. Rules whose `id` appears in the `disable-rules` list are **removed** from the active rule set
3. Custom rules (from action inputs and `.github/comment-guard.config.json`) are merged after filtering
4. Matching is by exact ID: a custom rule replaces a default rule with the same ID; when multiple custom definitions share an ID, the later definition wins, so repository-local config overrides action inputs

---

## Adding Custom Rules

Custom rules can be provided as:

1. **JSON array**: `rules: [{id: "my-rule", severity: "high", patterns: ["mypattern"]}]`
2. **JSON wrapper**: `rules: {rules: [{...}]}`
3. **Base64-encoded**: `rules-base64: <base64-encoded JSON>`

Custom rules are applied after default rules are filtered, so they take precedence and cannot be disabled by the `disable-rules` list. A custom rule with the same ID replaces the default rule.

Set the action input `local-rules-only: true` to ignore default rules and the action inputs `rules` and `rules-base64`. Only rules from `.github/comment-guard.config.json` are used. If that file has no valid rules, the action reports that no rules are enabled and skips scanning.

---

## Rule Format

```jsonc
{
  "id": "rule-id",
  "description": "What this rule matches",
  "severity": "medium",
  "scoreWeight": 1,
  "ignoreNegatedMatches": false,
  "patterns": ["regex-one", "regex-two"],
  "exclusions": ["allowed-complete-word"],
}
```

Rules may be provided as a JSON array or as `{ "rules": [ ... ] }`. The optional `exclusions` property is an array of complete words; matching is case-insensitive and suppresses a pattern hit only when the full surrounding word equals an entry. Each rule accepts up to 100 exclusions of at most 128 characters each. The optional `scoreWeight` is a whole number from 0 to 6 that overrides the default per-hit contribution. Scoring counts at most two hits per rule; independent rules still combine. The optional `ignoreNegatedMatches` boolean ignores a match directly preceded by a clear prohibition. The 256 KiB JSON limit covers all rule fields together. Invalid custom rule JSON, patterns, severities, score weights, exclusion lists, or negation settings fail the run (so misconfiguration is visible).

Context scoring also recognizes nearby defensive or educational report language. It reduces the score modestly and is bounded; execution instructions can still increase the score. Treat these signals as supporting evidence rather than proof of intent.
