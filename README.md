# GitHub Comment Guard

[![CI](https://github.com/SqueakyZee/Github-Comment-Guard/actions/workflows/ci.yml/badge.svg)](https://github.com/SqueakyZee/Github-Comment-Guard/actions/workflows/ci.yml)
[![License: Unlicense](https://img.shields.io/badge/license-Unlicense-blue.svg)](http://unlicense.org/)

**GitHub Comment Guard** is a zero-dependency GitHub Action that detects, scores, and moderates suspicious or unwanted comments on issues and pull requests.

It combines deterministic rule matching with lightweight context scoring and deobfuscation-aware scanning. It is designed to be predictable, auditable, and safe to run in CI.

---

## What it does

- **Rule-based detection**: Regex rules catch spam, scams, malware indicators, destructive commands, harassment, and prompt-injection attempts.
- **Separated rule files**: Bundled rules live in individual JSON files under `rules/` so categories can be reviewed and maintained independently.
- **Context-aware scoring**: Warning language near a hit can reduce score; execution instructions near a hit can increase score. Rule severity remains the primary action threshold.
- **Evasion detection**: Comments are scanned as-is and again after normalizing common PowerShell string obfuscation tricks (backticks, split strings, format-operator literals). Newly revealed matches are escalated as `evasion-detected`.
- **Timeout safety**: Each comment scan runs in a worker with a configurable timeout (`scan-timeout-ms`). A timed-out scan is treated as high-severity hostile input.
- **Flexible actions**: `flag` (log only), `comment` (post a moderation comment), or `delete` (remove the comment; falls back to comment when deletion is not possible).
- **Safe defaults**: Trusted maintainers (`OWNER`, `MEMBER`, `COLLABORATOR`) are skipped by default; `dry-run` enables `flag` only mode and does not comment or delete.

---

## Content Advisory Notice

This repository contains detection rules and test cases addressing potentially offensive, discriminatory, hateful, sensitive, or otherwise harmful language.

Such content is included exclusively for identification, filtering, testing, and prevention purposes.

This project does not condone, endorse, encourage, or promote the language or behavior its rules are designed to detect.

---

## Quick start (safe, no write permission, flag only)

Create (or copy) a file named comment-guard.yml and place it into your own repository at `.github/workflows/comment-guard.yml`:

```yaml
name: Comment Guard

on:
  issue_comment:
    types: [created, edited]
  pull_request_review_comment:
    types: [created, edited]

permissions:
  contents: read

jobs:
  guard:
    runs-on: ubuntu-latest # Docker actions run on Linux runners only
    timeout-minutes: 2
    steps:
      - uses: SqueakyZee/Github-Comment-Guard@main
        with:
          action: flag
          severity: medium
```

Recommended to start in `flag` only mode. Review Action notices and ensure they are acting as desired before enabling deletion or auto-comments

## Comment / delete mode

To post moderation comments or delete comments, grant write permissions and pass a token (GitHub creates one during workflow, manual addition not needed):

```yaml
permissions:
  contents: read
  issues: write
  pull-requests: write

jobs:
  moderate:
    runs-on: ubuntu-latest
    timeout-minutes: 2
    steps:
      - uses: SqueakyZee/Github-Comment-Guard@main
        with:
          token: ${{ secrets.GITHUB_TOKEN }} # Note: NEVER provide a github token here, this is a token created by github while running, no interaction/adjustment by user needed
          action: comment # or delete or flag
          severity: medium
```

Notes:

- Deleting comments is permanent.
- `delete` falls back to posting a moderation comment if deletion fails (for example, insufficient permission on some PR review contexts).
- On fork pull requests, GitHub may provide a read-only token; `flag` still works.

## Sweep mode (scheduled / manual)

When no comment payload is present (for `schedule` or `workflow_dispatch`), the action scans recent issue/PR comments (up to `max-comments`).

```yaml
on:
  schedule:
    - cron: "0 */6 * * *"
  workflow_dispatch:
```

## Inputs

| Input                  | Default                     | Description                                                                                                                                                                |
| ---------------------- | --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `token`                | `${{ github.token }}`       | GitHub token. Required for `comment`/`delete` and sweep mode. No user token needed, Github provides automatically during runtime                                           |
| `action`               | `flag`                      | `flag`, `comment`, or `delete`.                                                                                                                                            |
| `severity`             | `medium`                    | Minimum severity to act upon: `low`, `medium`, `high`.                                                                                                                     |
| `rules`                | empty                       | Optional JSON rules (array or `{ "rules": [...] }`). Added to bundled rules.                                                                                               |
| `rules-base64`         | empty                       | Optional base64-encoded JSON rules (same formats).                                                                                                                         |
| `comment-template`     | empty                       | Custom markdown template for moderation comments. Supports `{{author}}`, `{{repo}}`, `{{commentUrl}}`, `{{level}}`, `{{score}}`, `{{hits}}`, `{{title}}`, `{{authorUrl}}`. |
| `owner`                | empty                       | Only run when repo owner matches this value.                                                                                                                               |
| `max-comments`         | `100`                       | Max recent comments to scan in sweep mode (1-1000).                                                                                                                        |
| `max-reported-hits`    | `20`                        | Max number of rule hits reported per comment (1-1000).                                                                                                                     |
| `proximity-window`     | `150`                       | Character proximity window for context analysis (near-hit warnings/instructions). Default 150.                                                                              |
| `trusted-associations` | `OWNER,MEMBER,COLLABORATOR` | Author associations to skip. Use `none` to scan everyone.                                                                                                                  |
| `comment-age-hours`    | `720`                       | Max age of comments to scan in sweep mode (hours). Default 720 (30 days). Comments older than this are skipped.                                                             |
| `disable-rules`        | empty                       | Comma-separated list of rule IDs to disable (e.g. "obvious-promotion-spam,link-spam"). Rules are still loaded but not evaluated.                                                       |
| `scan-timeout-ms`      | `2000`                      | Per-comment scan timeout (100-30000 ms). Timed-out scans are treated as high severity.                                                                                     |
| `api-url`              | GitHub API URL              | GitHub API base URL (HTTPS only). Useful for GHES. (If you don't know what that is, you most likely don't need it)                                                         |
| `dry-run`              | `false`                     | Detect/report only; does not delete or post comments.                                                                                                                      |

## Outputs

| Output      | Description                                        |
| ----------- | -------------------------------------------------- |
| `scanned`   | Number of comments scanned.                        |
| `flagged`   | Comments flagged at/above the configured severity. |
| `moderated` | Comments deleted or replied to.                    |
| `level`     | Highest flagged severity (`low` if none).          |
| `hits`      | Total hits across flagged comments.                |
| `action`    | Configured action.                                 |
| `severity`  | Configured minimum severity.                       |

## Bundled rules (separate files)

Rules are loaded from `rules/*.json` (sorted by filename) and kept as separate category files so categories can be reviewed and maintained independently. See the [bundled-rules.md](./bundled-rules.md) reference file for a complete listing of all rule IDs, severities, and descriptions.

This makes it easy to:
- **Review** which rules are active by default
- **Disable** specific rules using the `disable-rules` input (e.g. `disable-rules: "obvious-promotion-spam,link-spam"`)
- **Add** custom rules on top of the bundled set
- **Understand** the scope of detection before modifying configuration

### Rule format

```json
{
  "id": "rule-id",
  "description": "What this rule matches",
  "severity": "medium",
  "patterns": ["regex-one", "regex-two"]
}
```

Rules may be provided as a JSON array or as `{ "rules": [ ... ] }`. Invalid custom rule JSON/patterns/severities fail the run (so misconfiguration is visible). Invalid repo config rules are skipped with a warning.

### Disabling Bundled Rules

Use the `disable-rules` input to exclude specific bundled rules by their `id`. For example, to disable the `obvious-promotion-spam` and `link-spam` rules:

```yaml
with:
  disable-rules: "obvious-promotion-spam,link-spam"
```

Custom rules (provided via `rules` or `rules-base64` inputs) are **always** added after the disable filter runs, so they are never affected by the `disable-rules` list and will always execute.

For a complete list of all bundled rule IDs and descriptions, see the [bundled-rules.md](./bundled-rules.md) reference file.

## Repository config (optional)

The workflow file (`.github/workflows/comment-guard.yml`) controls when GitHub runs the guard and what inputs it passes to the action. The optional `.github/comment-guard.json` is read by the action to configure repository-specific settings and extra rules. They work together: the JSON file does not start the workflow, and the workflow can run without a JSON config.

This repository includes a working [`.github/comment-guard.json` example](./.github/comment-guard.json). To customize another repository, create the same path there and edit it. Use `settings` for repository defaults such as the action, severity threshold, and sweep limits; add `rules` for patterns specific to that repository. You do not need to copy the action's bundled rules: custom rules are added to them.

Non-empty action inputs supplied by the workflow (yml files) take precedence over the corresponding JSON settings. In the workflow in this repository, manual `workflow_dispatch` choices take precedence, while automatic runs leave `action` and `severity` empty so the JSON settings are used; if those settings are absent, they default to `comment` and `medium`.

The Quick start example explicitly sets `action: flag` and `severity: medium`, so those values override `action` and `severity` in the JSON file. To use the JSON values instead, pass empty values for those workflow inputs.

## Detection model

1. **Scan**: Apply regex rules to the original comment.
2. **Normalize & rescan**: Undo common PowerShell obfuscation tricks and rescan; newly revealed hits add an `evasion-detected` high-severity hit.
3. **Heuristics**: Add low-severity spam signals (repetition, many distinct link hosts, mostly-uppercase text).
4. **Context score**: Nearby warning/defensive language can reduce score; nearby execution instructions can increase score.
5. **Decision**: Flag when the (possibly context-adjusted) severity meets/exceeds the configured threshold.

This is pattern-based moderation, not malware execution or a full content classifier. Tune rules for your repository.

## Development

```bash
npm test
```

The test suite uses Node's built-in test runner (`node --test`).

## License

Released into the public domain under the [Unlicense](LICENSE).
