# GitHub Comment Guard

[![CI](https://github.com/SqueakyZee/Github-Comment-Guard/actions/workflows/ci.yml/badge.svg)](https://github.com/SqueakyZee/Github-Comment-Guard/actions/workflows/ci.yml)
[![License: Unlicense](https://img.shields.io/badge/license-Unlicense-blue.svg)](http://unlicense.org/)

**GitHub Comment Guard** is a free, zero-dependency, open-source GitHub Action that automatically detects, filters, and moderates malicious, suspicious, and unwanted comments on issues and pull requests across your repositories.

---

## Key Features

- **Malware & RAT Detection**: Flags Remote Access Trojans (RATs), reverse shells, payload downloaders, and botnet references.
- **Malicious Command Detection**: Catches destructive shell commands like `rm -rf /`, fork bombs, curl-pipe-sh scripts, and suspicious PowerShell invocations.
- **Crypto & Phishing Scams**: Detects wallet drainers, seed phrase harvesters, fake airdrops, and credential-stealing attacks.
- **Harassment & Hate Speech**: Flags targeted harassment, doxxing attempts, violent threats, and abusive content.
- **Prompt Injection Defense**: Detects attempts to bypass LLM and AI assistant guardrails in comments.
- **Link Shortener & Spam Heuristics**: Analyzes high-risk link shorteners, paste sites, and repetitive bot comment floods.
- **Context-Aware Scoring**: Detections are scored in combination with surrounding context — warning language can mitigate a hit, while explicit execution instructions can aggravate it.
- **Zero Runtime Dependencies**: Written entirely in vanilla Node.js using standard library features.
- **Flexible Moderation Actions**:
  - `comment`: Automatically replies with a transparent markdown warning.
  - `delete`: Deletes the offending comment from the issue or PR.
  - `flag`: Silently logs notices and outputs summary stats for workflows to inspect.
- **Customizable Rules**: Add custom regex rules via action inputs or repository configuration files.

---

## Content Advisory Notice

This repository contains detection rules and test cases addressing potentially offensive, discriminatory, hateful, sensitive, or otherwise harmful language.

Such content is included exclusively for identification, filtering, testing, and prevention purposes.

This project does not condone, endorse, encourage, or promote the language or behavior its rules are designed to detect.

---

## Quick Start

Add the following workflow to your repository in `.github/workflows/comment-guard.yml`:

```yaml
name: "Comment Moderation"

on:
  issue_comment:
    types: [created, edited]
  pull_request_review_comment:
    types: [created, edited]

permissions:
  contents: read
  issues: write
  pull-requests: write

jobs:
  moderate:
    runs-on: ubuntu-latest
    steps:
      - name: Run GitHub Comment Guard
        uses: SqueakyZee/Github-Comment-Guard@Heuristic-Scanner
        with:
          token: ${{ secrets.GITHUB_TOKEN }}
          action: "comment" # Options: 'comment', 'delete', 'flag'
          severity: "medium" # Options: 'low', 'medium', 'high'
```

---

## Inputs

| Input              | Description                                                                                  | Default                  | Required |
| ------------------ | -------------------------------------------------------------------------------------------- | ------------------------ | :------: |
| `token`            | GitHub token for API requests (`issues:write` / `pull-requests:write` required to moderate). | `${{ github.token }}`    |    No    |
| `action`           | Action to take on flagged comments: `comment`, `delete`, or `flag`.                          | `comment`                |    No    |
| `severity`         | Minimum severity threshold to act on: `low`, `medium`, or `high`.                            | `medium`                 |    No    |
| `rules`            | Inline JSON string of custom moderation rules.                                               | `""`                     |    No    |
| `rules-base64`     | Base64-encoded JSON string of custom moderation rules.                                       | `""`                     |    No    |
| `comment-template` | Custom Markdown template for automated warning comments.                                     | `""`                     |    No    |
| `owner`            | Restrict scanning only to repositories belonging to this owner handle.                       | `""`                     |    No    |
| `max-comments`     | Maximum recent comments to scan during sweep / cron events.                                  | `100`                    |    No    |
| `api-url`          | GitHub API base URL (override for GitHub Enterprise Server).                                 | `https://api.github.com` |    No    |

---

## Outputs

| Output      | Description                                                                    |
| ----------- | ------------------------------------------------------------------------------ |
| `scanned`   | Number of comments scanned during the run.                                     |
| `flagged`   | Number of comments flagged as suspicious or unwanted.                          |
| `moderated` | Number of comments moderated (deleted or replied to).                          |
| `level`     | Highest severity level found among flagged comments (`low`, `medium`, `high`). |
| `hits`      | Total number of individual rule pattern hits.                                  |

---

## Custom Rules

You can extend or override built-in rules by passing inline JSON:

```yaml
- name: Run Comment Guard
  uses: SqueakyZee/Github-Comment-Guard@Heuristic-Scanner
  with:
    severity: "high"
    rules: |
      [
        {
          "id": "block-telegram-invite",
          "description": "Unsolicited Telegram recruitment",
          "severity": "high",
          "patterns": ["t\\.me/[a-zA-Z0-9_]+", "telegram\\.me/"]
        }
      ]
```

### Rule Object Format

```json
{
  "id": "unique-rule-id",
  "description": "Human-readable explanation",
  "severity": "low | medium | high",
  "patterns": ["regex-pattern-1", "regex-pattern-2"]
}
```

---

## Built-in Rule Categories

| Category                            | Severity | Description                                                                                      |
| ----------------------------------- | :------: | ------------------------------------------------------------------------------------------------ |
| **Remote Access Trojans & Botnets** |  `high`  | Meterpreter, Cobalt Strike, RAT builders, botnets, keyloggers, stressers.                        |
| **Malicious Shell Commands**        |  `high`  | `rm -rf /`, destructive `dd`, `mkfs`, curl/wget to bash, encoded PowerShell, certutil downloads. |
| **Credential Theft & Phishing**     |  `high`  | Token loggers, credential stealers, session hijackers, fake login portals, card dumps.           |
| **Crypto Scams & Drainers**         |  `high`  | Wallet drainers, seed phrase grabbers, giveaway bots, fake NFT mints.                            |
| **Malware Distribution**            |  `high`  | Cracked binaries, keygens, obfuscators, FUD crypters, loaders.                                   |
| **Hate Speech & Targeted Violence** |  `high`  | Dehumanizing slurs, white supremacist slogans, incitement to violence.                           |
| **Severe Harassment & Threats**     |  `high`  | Doxxing, death threats, SWAT threats, self-harm incitement (`kys`).                              |
| **Link Spam & SEO Schemes**         | `medium` | Casino/gambling spam, illegal pharmacy links, cheap backlinks, follower farms.                   |
| **Suspicious Shorteners & Hosts**   | `medium` | High-risk URL shorteners, anonymous paste sites, suspicious TLDs, raw IP URLs.                   |
| **AI Prompt Injection**             | `medium` | Jailbreak attempts, "ignore previous instructions", system prompt extractors.                    |
| **Repetitive Floods / Gibberish**   |  `low`   | Bot-like character floods, repeated phrases, excessive punctuation.                              |

---

## Context Analysis & Scoring

Regex detections are only one part of the picture. A `rm -rf /` pasted into a comment is far more suspicious when it is presented as "copy and paste this into your terminal" than when it appears inside a security discussion that warns readers to be careful. GitHub Comment Guard therefore runs a **context-analysis pass** over each comment and combines the results with detection severity in a **separate scoring step**.

### What the context analyzer looks for

- **Warning language** — phrases that signal the author is discussing security _defensively_ rather than acting maliciously:
  `be careful`, `danger`, `dangerous`, `harmful`, `warning`, `caution`, `suspicious`, `malicious`, `unsafe`, `not recommended`, `use at your own risk`.
- **Execution instructions** — phrases that invite a reader to run or copy the flagged content:
  `run this`, `execute`, `copy and paste`, `type this`, `command to run`, `terminal`, `shell`, `powershell`, `bash`, `cmd.exe`, `in your console`.

The analyzer records **where** each detection occurred in the original text (its `index` and `length`), so it can associate context with the hits it is actually near (within a 150-character window). It does **not** delete or suppress findings — it only produces contextual signals.

### How scoring combines the two

A dedicated scoring function starts from the raw severity of each detection (the _base score_) and then adjusts it based on the contextual evidence:

| Contextual evidence                | Effect on score                                  |
| ---------------------------------- | ------------------------------------------------ |
| Hit near **warning language**      | Mitigated — score is reduced (`-1.5` per hit)    |
| Hit near **execution instruction** | Aggravated — score is increased (`+2.0` per hit) |

The contextual assessment (base score, final score, and the reasons for any adjustment) is logged to the workflow output so you can see _why_ a comment was scored the way it was:

```text
[comment-guard] contextual assessment: Base score = 6, Final score = 4.5. Mitigated by warning language (-1.5).
[comment-guard] contextual assessment: Base score = 6, Final score = 8. Aggravated by execution instructions (+2).
```

The final score is what determines the comment's overall severity level and whether it meets the configured `severity` threshold. Because context only _modulates_ the score, a genuinely malicious command with execution instructions is scored higher, while a harmless security discussion of the same pattern is scored lower — without losing the detection itself.

---

## License

This software is released into the public domain under the [Unlicense](LICENSE). You are free to copy, modify, distribute, or use it for any commercial or non-commercial purpose.
