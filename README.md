# GitHub Comment Guard

[![CI](https://github.com/SqueakyZee/Github-Comment-Guard/actions/workflows/ci.yml/badge.svg)](https://github.com/SqueakyZee/Github-Comment-Guard/actions/workflows/ci.yml)
[![License: Unlicense](https://img.shields.io/badge/license-Unlicense-blue.svg)](http://unlicense.org/)

**GitHub Comment Guard** is a zero-dependency GitHub Action that detects, scores, and moderates suspicious or unwanted comments on issues and pull requests.

It combines deterministic rule matching with lightweight context scoring and deobfuscation-aware scanning. It is designed to be predictable, auditable, and safe to run in CI.

---

## What it does

- **Rule-based detection**: Regex rules catch spam, scams, malware indicators, destructive commands, harassment, and prompt-injection attempts.
- **Separated rule files**: Bundled rules live in individual JSON files under `rules/` so categories can be reviewed and maintained independently.
- **Context-aware scoring**: With `context-scoring: true` (default), nearby warning/discussion context can lower a hit's severity band and execution instructions can raise it. Set it to `false` to use rule weights alone.
- **Evasion detection**: Comments are scanned as-is and again after normalizing common PowerShell string obfuscation tricks (backticks, split strings, format-operator literals). Newly revealed matches are escalated as `evasion-detected`.
- **Timeout safety**: Each comment scan runs in a worker with a configurable timeout (`scan-timeout-ms`). By default, a timeout is flagged for manual review and does not trigger comment or delete moderation. Set `scan-timeout-action: delete` to explicitly treat timed-out content as hostile and delete it. This option requires a token with comment-delete permission; `dry-run` still prevents deletion.
- **Worker thread pool**: In sweep mode the action scans comments concurrently in a bounded worker pool while retaining a per-comment timeout. The concurrency is configurable with `pool-size` (1-10).
- **ReDoS hardening**: User-supplied rule patterns (`rules` / `rules-base64`) are screened with a static heuristic for known catastrophic-backtracking shapes before they are compiled. This heuristic is not a proof that every accepted pattern is safe. Worker isolation and per-comment timeouts limit the impact of patterns it misses; timeout behavior defaults to review and can be explicitly set to delete.
- **API resilience**: Safe API reads and deletions retry transient GitHub API failures — HTTP 429, 5xx responses, secondary rate limits (`403` with `Retry-After`), and network errors — with exponential backoff and jitter. Moderation comment creation retries only explicit rate-limit responses; network errors and server errors are treated as ambiguous and verified by checking for the bot-authored comment marker, avoiding blind duplicate posts.
- **Flexible actions**: `flag` (log only), `comment` (post a moderation comment), or `delete` (remove the comment; falls back to comment when deletion is not possible).
- **Cleanup on deletion**: When a flagged comment is deleted, the matching bot-authored moderation report is deleted too (when the workflow has write permissions and a token).
- **Safe defaults**: Trusted maintainers (`OWNER`, `MEMBER`, `COLLABORATOR`) are skipped by default; `dry-run` enables `flag` only mode and does not comment or delete.
- **No self-loops**: The action skips comments authored by its own authenticated GitHub identity (and `github-actions[bot]`) based on the comment author identity from GitHub, not by trusting text inside comment bodies.

---

## Content Advisory Notice

This repository contains detection rules and test cases addressing potentially offensive, discriminatory, hateful, sensitive, or otherwise harmful language.

Such content is included exclusively for identification, filtering, testing, and prevention purposes.

This project does not condone, endorse, encourage, or promote the language or behavior its rules are designed to detect.

---

## Setup in another repository (quick start)

1. In the repository you want to protect, create a workflow file at `.github/workflows/comment-guard.yml`.
2. Copy one of the examples below into that file.
3. Commit it to your default branch.
4. Open the **Actions** tab and confirm the workflow runs when a comment is created/edited (or when you run it manually).

> **Requirements / notes**
>
> - This is a **Docker-based GitHub Action**, so it runs on **Linux runners only** (e.g. `ubuntu-latest`).
> - Start with `action: flag` to confirm matches before enabling `comment` or `delete`.
> - No personal access token is needed. Use `${{ secrets.GITHUB_TOKEN }}` (GitHub provides it automatically).
> - Keep the workflow `permissions:` block to the minimum scope the `action` input requires (see the examples below). Write permission failures are reported by the actual moderation API request; the action does not create a probe comment.
> - The action cannot inspect or reduce a token's permissions. The calling workflow's `permissions:` block is the security boundary; avoid passing personal access tokens or other broadly scoped credentials.

### Safe mode (recommended first): flag only, no write permissions

```yaml
name: Comment Guard

on:
  issue_comment:
    types: [created, edited, deleted]
  pull_request_review_comment:
    types: [created, edited, deleted]

permissions:
  contents: read

jobs:
  guard:
    runs-on: ubuntu-latest # Docker actions run on Linux runners only
    timeout-minutes: 2
    steps:
      - name: Scan comments
        uses: SqueakyZee/Github-Comment-Guard@main
        with:
          action: flag
          severity: medium
          context-scoring: false # Use rule weights alone for severity decisions
```

Review the Action logs/notices to make sure the matches look right before enabling auto-comments or deletion.

## Comment / delete mode (moderation enabled)

To post moderation comments or delete comments, grant write permissions and pass the workflow token:

```yaml
name: Comment Guard

on:
  issue_comment:
    types: [created, edited, deleted]
  pull_request_review_comment:
    types: [created, edited, deleted]

permissions:
  contents: read
  issues: write
  pull-requests: write

jobs:
  moderate:
    runs-on: ubuntu-latest
    timeout-minutes: 2
    steps:
      - name: Moderate comments
        uses: SqueakyZee/Github-Comment-Guard@main
        with:
          token: ${{ secrets.GITHUB_TOKEN }} # GitHub-provided token (do not paste a personal token here)
          action: comment # or delete or flag
          severity: medium
          dry-run: false
```

Notes:

- Deleting comments is permanent.
- A scan timeout is indeterminate: by default it is flagged for manual review and no moderation is performed. Set `scan-timeout-action: delete` only if timed-out comments should be assumed hostile and removed. This setting requires the token to have permission to delete comments; `dry-run` overrides it and prevents deletion.
- `delete` falls back to posting a moderation comment if deletion fails (for example, insufficient permission in some PR review contexts).
- On fork pull requests, GitHub may provide a read-only token; `flag` still works, but `comment`/`delete` may be limited.
- **Token permissions**: The action makes no write request before it has moderation work to perform. The action cannot verify token scopes at runtime, so configure the workflow `permissions:` block as the boundary: `contents: read` plus `issues: write` and `pull-requests: write` cover the documented issue and review-comment paths; do not grant repository-admin or broad-read tokens.
- The action skips its own bot-authored comments by identity (`github-actions[bot]` and the authenticated token user). It does **not** trust marker text alone; spoofed markers in normal comments are still scanned. If an old moderation comment remains from a non-bot author, remove it manually or adjust detection rules.
- To clean up a moderation report when the flagged comment is deleted, include `deleted` in the workflow event types (as in the examples above), use `action: comment` or `delete`, and grant `issues: write`/`pull-requests: write`. `flag` mode and `dry-run` intentionally skip cleanup. If cleanup fails (for example, insufficient permissions), the run continues and logs a warning; the stale bot report can be removed manually.

## Sweep mode (scheduled / manual scan of recent comments)

When no comment payload is present (for `schedule` or `workflow_dispatch`), the action scans recent issue/PR comments (up to `max-comments`, limited by `comment-age-hours`). Recency uses the comment's last update time, so edits to older comments bring them back into the sweep window. If the API payload lacks `updated_at`, the creation time is used.

```yaml
name: Comment Guard (Sweep)

on:
  schedule:
    - cron: "0 */6 * * *"
  workflow_dispatch:

permissions:
  contents: read
  issues: write
  pull-requests: write

jobs:
  sweep:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: Sweep recent comments
        uses: SqueakyZee/Github-Comment-Guard@main
        with:
          token: ${{ secrets.GITHUB_TOKEN }}
          action: comment
          severity: medium
          max-comments: 100
```

This mode is useful for catching comments that existed before the workflow was added, or for periodic cleanup.

## Inputs

| Input                  | Default                     | Description                                                                                                                                                                          |
| ---------------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `token`                | `${{ github.token }}`       | GitHub token. Required for `comment`/`delete` and sweep mode. No user token needed, Github provides automatically during runtime                                                     |
| `action`               | `flag`                      | `flag`, `comment`, or `delete`.                                                                                                                                                      |
| `severity`             | `medium`                    | Minimum severity to act upon: `low`, `medium`, `high`.                                                                                                                               |
| `context-scoring`      | `true`                      | Apply nearby context to the final score and severity band. `false` uses rule weights only; context signals remain available in scan assessments.                                     |
| `rules`                | empty                       | Optional JSON rules (array or `{ "rules": [...] }`). Added to bundled rules.                                                                                                         |
| `rules-base64`         | empty                       | Optional base64-encoded JSON rules (same formats).                                                                                                                                   |
| `local-rules-only`     | `false`                     | When `true`, use only rules in `.github/comment-guard.json`; ignore `rules`, `rules-base64`, and all bundled rules. If no valid local rules exist, scans are skipped with a message. |
| `comment-template`     | empty                       | Custom markdown template for moderation comments. Supports `{{author}}`, `{{repo}}`, `{{commentUrl}}`, `{{level}}`, `{{score}}`, `{{assessment}}`, `{{hits}}`, `{{title}}`, `{{authorUrl}}`. |
| `owner`                | empty                       | Only run when repo owner matches this value.                                                                                                                                         |
| `max-comments`         | `100`                       | Max recent comments to scan in sweep mode (1-1000).                                                                                                                                  |
| `max-reported-hits`    | `20`                        | Max number of rule hits reported per comment (1-1000).                                                                                                                               |
| `proximity-window`     | `150`                       | Character proximity window for context analysis (near-hit warnings/instructions). Default 150.                                                                                       |
| `trusted-associations` | `OWNER,MEMBER,COLLABORATOR` | Author associations to skip. Use `none` to scan everyone.                                                                                                                            |
| `comment-age-hours`    | `720`                       | Max time since last update in sweep mode (hours). Recent edits to older comments are included. Falls back to creation time if `updated_at` is missing.                               |
| `disable-rules`        | empty                       | Comma-separated list of rule IDs to disable (e.g. "obvious-promotion-spam,link-spam"). Rules are still loaded but not evaluated.                                                     |
| `scan-timeout-ms`      | `2000`                      | Per-comment scan timeout (100-30000 ms).                                                                                                                                             |
| `scan-timeout-action`  | `review`                    | `review` flags a timed-out scan for manual review and skips moderation. `delete` assumes the comment is hostile and deletes it (requires a token with delete permission).            |
| `pool-size`            | `2`                         | Maximum number of comments scanned concurrently in sweep mode (1-10).                                                                                                                |
| `api-url`              | GitHub API URL              | HTTPS API base URL. Host must be `api.github.com` or match the trusted `GITHUB_SERVER_URL` host (for GitHub Enterprise Server).                                                      |
| `dry-run`              | `false`                     | Detect/report only; does not delete or post comments.                                                                                                                                |

## Outputs

| Output      | Description                                                                                |
| ----------- | ------------------------------------------------------------------------------------------ |
| `scanned`   | Number of comments scanned.                                                                |
| `flagged`   | Comments flagged at/above the configured severity, plus timed-out scans queued for review. |
| `moderated` | Comments deleted, replied to, or cleaned up.                                               |
| `level`     | Highest flagged severity (`low` if none).                                                  |
| `hits`      | Total hits across flagged comments.                                                        |
| `action`    | Configured action.                                                                         |
| `severity`  | Configured minimum severity.                                                               |

## Bundled rules (separate files)

Rules are loaded from `rules/*.json` (sorted by filename) and kept as separate category files so categories can be reviewed and maintained independently. See the [bundled-rules.md](./bundled-rules.md) reference file for a complete listing of all rule IDs, severities, and descriptions.

This makes it easy to:

- **Review** which rules are active by default
- **Disable** specific rules using the `disable-rules` input (e.g. `disable-rules: "obvious-promotion-spam,link-spam"`)
- **Add** custom rules on top of the bundled set
- **Understand** the scope of detection before modifying configuration

### Rule format

Custom rule inputs are bounded to 256 KiB of JSON, 100 rules per source, 20 patterns per rule, 1024 characters per pattern, 100 exclusions per rule, and 128 characters per exclusion. The JSON size limit applies to the complete input, including exclusions. These limits bound parsing and regex compilation work. Static ReDoS screening is heuristic, so worker isolation and per-comment timeouts remain necessary for patterns it does not recognize.

Rules may include an optional `exclusions` array of complete words. If a pattern matches inside one of those exact surrounding words, the match is ignored. Exclusions are case-insensitive and checked against the full Unicode letter/number/underscore word containing the match. Each rule accepts up to 100 exclusions of at most 128 characters each; the existing 256 KiB JSON limit also applies to the complete rule set, including exclusions.

Rules may also set an optional integer `scoreWeight` from 0 to 6. It overrides the default score contribution for each hit from that rule. Scoring counts at most two hits per rule, so repeated matches from one rule cannot dominate a comment’s score; independent rules can still combine. Bundled rules for common technical vocabulary use low weights, while action-oriented detections retain their stronger default contributions.

Rules may opt into `ignoreNegatedMatches: true` for direct harmful-action language. A match immediately preceded by a clear prohibition is ignored for those rules. This is a narrow text check, so it does not understand complex quotations or indirect phrasing.

Bundled rules whose IDs begin with `high-fp-` collect potentially high false-positive terms into separately configurable rules. They stay enabled by default and contribute low score by default. Examples include security vocabulary such as `ransomware` in a prevention advisory, a `bit.ly` link to archived release notes, or news terms such as `cyanide` in a safety report. These can be legitimate, so inspect the reported hit and context before raising severity or enabling automatic deletion.

For sensitive communities, start with `action: flag`, `severity: medium`, and `context-scoring: true`. Review a sample of flagged and unflagged comments before enabling `comment` or `delete`. If a specific vocabulary category is noisy, disable only its matching `high-fp-*` ID with `disable-rules`; keep higher-confidence action rules enabled. For communities that prefer a smaller default vocabulary set, start with `local-rules-only: true` and add reviewed rules in `.github/comment-guard.json`.

### Reviewing detections and tuning rules

Use a small labeled set of examples to make rule changes measurable. The checked-in [rule review corpus](./test/fixtures/rule-review-corpus.json) records benign and suspicious examples, expected rule IDs, and whether each should meet the medium threshold. Add a minimized, non-sensitive example whenever a report is confirmed as a false positive or a suspicious comment is missed. Do not commit private user content; paraphrase it while preserving the matching feature.

When changing a rule, update the corpus expectation in the same change and explain the intended behavior in the pull request. Run `npm test`, then compare the corpus results and inspect any newly matching benign examples. Keep the rule ID stable when adjusting a rule; use a new ID when the detection purpose changes. This provides a repeatable review loop for both false positives and missed detections.

```json
{
  "id": "rule-id",
  "description": "What this rule matches",
  "severity": "medium",
  "scoreWeight": 1,
  "ignoreNegatedMatches": false,
  "patterns": ["regex-one", "regex-two"],
  "exclusions": ["allowed-complete-word"]
}
```

Rules may be provided as a JSON array or as `{ "rules": [ ... ] }`. Invalid custom rule JSON, patterns, severities, score weights, or exclusions fail the run (so misconfiguration is visible). Invalid repo config rules are skipped with a warning. Patterns that look like catastrophic-backtracking (ReDoS) vectors — for example nested quantifiers such as `(a+)+` or ambiguous alternation under an unbounded quantifier such as `(x|xx)+` — are rejected by the same gate: in strict sources (custom `rules` / `rules-base64`) the run fails with a `ReDoS risk` error, while in lenient sources (repo config and bundled rules) the offending rule is skipped with a warning.

### Disabling Bundled Rules

Use the `disable-rules` input to exclude specific bundled rules by their `id`. For example, to disable the `obvious-promotion-spam` and `link-spam` rules:

```yaml
with:
  disable-rules: "obvious-promotion-spam,link-spam"
```

Custom rules are applied after the disable filter. A custom rule with the same ID as a bundled rule replaces it. To disable all bundled and action-provided rules while retaining only repository-local rules, set `local-rules-only: true`.

For example, configure local rules in `.github/comment-guard.json` and pass this action input:

```yaml
with:
  local-rules-only: true
```

When enabled, action-provided `rules` and `rules-base64` are ignored. If the local config is missing or contains no valid rules, the action logs that no rules are enabled and writes zero scan results without fetching comments.

For a complete list of all bundled rule IDs and descriptions, see the [bundled-rules.md](./bundled-rules.md) reference file.

## Repository config (optional, `.github/comment-guard.json`)

The workflow file (`.github/workflows/comment-guard.yml`) controls **when** GitHub runs the guard and what inputs it passes.  
The optional config file (`.github/comment-guard.json`) controls **repository defaults and extra rules** read by the action at runtime.

Settings are checked when the file is loaded. Known settings must use the documented input names and values; invalid entries are warned about and ignored, and unknown names produce a warning. This catches misspellings such as `poolsize` without silently changing the action’s defaults. Rule entries continue to be validated independently.

They work together:

- The JSON file does **not** trigger the workflow by itself.
- The workflow can run without a JSON file.
- Non-empty workflow inputs override JSON `settings`.

### Example `.github/comment-guard.json`

```json
{
  "settings": {
    "action": "comment",
    "severity": "medium",
    "scan-timeout-ms": 2000,
    "scan-timeout-action": "review",
    "max-comments": 100,
    "max-reported-hits": 20,
    "proximity-window": 150,
    "comment-age-hours": 720,
    "disable-rules": ""
  },
  "rules": [
    {
      "id": "block-telegram-invite",
      "description": "Flag Telegram invite links posted in comments",
      "severity": "high",
      "patterns": ["t\\.me/[A-Za-z0-9_]+", "telegram\\.me/[A-Za-z0-9_]+"]
    }
  ]
}
```

### Precedence (important)

1. Workflow inputs (non-empty) win.
2. Otherwise `.github/comment-guard.json` `settings` are used.
3. Otherwise the action defaults are used.

This repository's example workflow passes `action`/`severity` as empty strings for scheduled/comment-triggered runs so the JSON settings can apply. Manual `workflow_dispatch` inputs (when selected) take precedence.

## Detection model

0. **Validate patterns**: User-supplied rule patterns are screened by a static ReDoS heuristic before compilation; catastrophic shapes are rejected (or skipped with a warning in lenient sources).
1. **Scan**: Apply regex rules to the original comment.
2. **Normalize & rescan**: Undo common PowerShell obfuscation tricks and rescan; newly revealed hits add an `evasion-detected` high-severity hit.
3. **Heuristics**: Add one low-severity aggregated hit for spam signals such as repeated terms, repeated identical links, many distinct link hosts, mass mentions, and mostly-uppercase text. When `max-reported-hits` is above one, one report slot is reserved for this aggregate so rule matches cannot crowd it out. Its score contribution remains one low-weight hit, while the description lists each signal.
4. **Context score**: When `context-scoring` is enabled, nearby warning and discussion cues reduce the score, while nearby execution instructions can raise it. Logs and moderation reports show the number of nearby hit groups, the point adjustment for each category, and the net adjustment from base to final score. The adjustment is bounded and counted per rule; these signals support review but do not establish intent by themselves. Negated instructions such as prohibitions do not raise the score, and a bare mention of a tool environment does not raise it. Rules can separately opt into ignoring matches directly preceded by a prohibition.
5. **Score bands**: Scores below 1 are mundane; 1-2 are low; 3-5 are medium; 6 or more are high. At most two hits per rule contribute to the score. A mundane band is not flagged, even at the `low` threshold. With context scoring disabled, rule weights determine the band directly.
6. **Decision**: Flag when the final severity band meets/exceeds the configured threshold.

This is pattern-based moderation, not malware execution or a full content classifier. Tune rules as needed for your repository.

## Development

Run the test suite with:

```bash
npm test
```

This package script delegates to Node's built-in test runner. Running `node --test` directly is equivalent.

CI also runs `node scripts/validate-metadata.js` to validate bundled rule JSON, reject duplicate rule IDs, and check that every declared action input is recognized by the runtime.

```bash
node --test
```

## License

Released into the public domain under the [Unlicense](LICENSE).
