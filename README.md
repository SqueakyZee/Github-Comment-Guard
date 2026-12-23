# GitHub Comment Guard

[![CI](https://github.com/SqueakyZee/Github-Comment-Guard/actions/workflows/ci.yml/badge.svg)](https://github.com/SqueakyZee/Github-Comment-Guard/actions/workflows/ci.yml)
[![License: Unlicense](https://img.shields.io/badge/license-Unlicense-blue.svg)](http://unlicense.org/)

## GitHub Comment Guard is a Docker-based GitHub Action that scans issue and pull request comments for spam, scams, harmful content, and suspicious commands. It reports matches, posts a moderation comment, or deletes the source comment, depending on the `action` input.

> [!CAUTION]
>
> # **Content advisory:**
>
> ## This repository includes detection rules and test examples for potentially offensive, discriminatory, hateful, sensitive, or otherwise dangerous language. They are included only to identify, filter, test, and prevent that content. This project and its owner do not condone, endorse, or encourage the language or behavior it references within.

## To utilize this GitHub Action:

1. In the repo that you wish to protect, create a yml file named `comment-moderation.yml` at the following location within your repository: `.github/workflows/`. If those two folders do not already exist, go ahead and create them

2. Copy the text of either one of the workflow examples below into that newly created file or simply use the fully ready `comment-moderation.example.yml` within this repository's `.github/workflows` folder and remove the `.example` part from the file name so it's now `comment-moderation.yml`. If you do not wish to customize any options and are fine with default settings, that is all you need to do with files, so skip to step 5.

3. In order to have customized options that differ from the repo you're pulling info from, create a second file: `comment-guard.config.json` and put it into your `.github` folder one level above the `comment-moderation.yml` file from the previous steps (or simply use the fully ready `comment-guard.config.example.json` within this repository's .github folder, and remove the `.example` part of the file). If you wish to have the instructions pass directly to the action, use the `action-inputs.example.yml` in the same location, again removing the `.example`. If you wish to use both, you can, they'll be merged and passed to the bot if they're both in your github and either one will override the action's default settings.

4. Customize your settings in either files mentioned in step 3 based on the information below, in the "Inputs and Defaults.

5. Once settings are satisfactory, commit the workflow to your default branch.

6. Open the repository's **Actions** tab and you can find "Comment Guard Moderation" under "All Workflows" on the left side of the Actions screen. Click on "Comment Guard Moderation" and you'll be able to see the history of its scans, run manually, see the action run after someone creates or edits a comment, etc.

This action uses Docker and therefore requires a Linux runner such as `ubuntu-latest`. GitHub provides `GITHUB_TOKEN`; a personal access token is not needed. The workflow's `permissions` block controls what that token can do. The action cannot inspect or reduce token permissions.

### Start with flag-only mode

This mode reports detections in the Actions log and does not need write permissions.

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
    runs-on: ubuntu-latest
    steps:
      - name: Scan comments
        uses: SqueakyZee/Github-Comment-Guard@main
        with:
          action: flag
```

Review the logs and tune the rules before enabling moderation.

### Post moderation comments or delete comments

Grant only the permissions needed for the comment types you scan. Issue comments use `issues`; pull request review comments use `pull-requests`.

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
    steps:
      - name: Moderate comments
        uses: SqueakyZee/Github-Comment-Guard@main
        with:
          token: ${{ secrets.GITHUB_TOKEN }}
          action: comment
          severity: medium
```

`delete` permanently removes comments. If deletion fails, the action attempts to post a moderation comment instead. On fork pull requests, GitHub may provide a read-only token, which can prevent moderation writes. A deleted source comment's bot report is cleaned up only when the workflow listens for the `deleted` event, has write permission, and is not in `flag` or `dry-run` mode.

### Scan recent comments on a schedule or manually

Sweep mode requires a token with read access to issue and pull request comments. The following example also enables moderation, so it grants write access.

```yaml
name: Comment Guard Sweep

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
    steps:
      - name: Scan recent comments
        uses: SqueakyZee/Github-Comment-Guard@main
        with:
          token: ${{ secrets.GITHUB_TOKEN }}
          action: comment
          severity: medium
```

Sweep mode scans up to `max-comments` comments, limited by `comment-age-hours`. It uses the last update time, so an edit to an older comment brings it back into the sweep window. Without a comment event payload, `action` defaults to `flag`.

## Inputs and defaults

These are the action's input options and their defaults. Non-empty workflow inputs take precedence over the same setting in `.github/comment-guard.config.json`; when an input is empty or omitted, the repository setting is used, then the default below.

| Input                  | Default                     | Purpose and important limits                                                                                                                                                                     |
| ---------------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `token`                | `${{ github.token }}`       | GitHub token for API reads and moderation writes. Set workflow `permissions` for the required access.                                                                                            |
| `action`               | `flag`                      | `flag` logs detections, `comment` posts a report, and `delete` removes the source comment (then falls back to `comment` if deletion fails).                                                      |
| `severity`             | `medium`                    | Minimum severity to act on: `low`, `medium`, or `high`.                                                                                                                                          |
| `context-scoring`      | `true`                      | Nearby warning/discussion context can lower the score and execution instructions can raise it. `false` uses rule weights alone.                                                                  |
| `rules`                | empty                       | Additional custom rules as JSON (array or `{ "rules": [...] }`). Strictly validated; ReDoS-risk patterns fail the run.                                                                           |
| `rules-base64`         | empty                       | Base64-encoded JSON rules with the same format and validation as `rules`.                                                                                                                        |
| `local-rules-only`     | `false`                     | Use only rules from `.github/comment-guard.config.json`; ignore default and action-provided rules. With no valid local rules, scanning is skipped.                                               |
| `comment-template`     | built-in template           | Markdown for moderation reports. Placeholders: `{{author}}`, `{{repo}}`, `{{commentUrl}}`, `{{level}}`, `{{score}}`, `{{assessment}}`, `{{hits}}`, `{{title}}`, `{{authorUrl}}`.                 |
| `owner`                | empty                       | Run only when the repository owner matches this value.                                                                                                                                           |
| `max-comments`         | `100`                       | Maximum comments in sweep mode (1–1000).                                                                                                                                                         |
| `max-reported-hits`    | `20`                        | Maximum reported hits per comment (1–1000).                                                                                                                                                      |
| `proximity-window`     | `150`                       | Characters around a match considered for context scoring (1–1000).                                                                                                                               |
| `trusted-associations` | `OWNER,MEMBER,COLLABORATOR` | Author associations to skip. Set to `none` to scan everyone.                                                                                                                                     |
| `comment-age-hours`    | `720`                       | Maximum age in sweep mode, based on last update (1–8760 hours). Creation time is used if update time is unavailable.                                                                             |
| `disable-rules`        | empty                       | Comma-separated default rule IDs to disable. Custom rules are not disabled by this input.                                                                                                        |
| `scan-timeout-ms`      | `2000`                      | Per-comment scan limit (100–30000 ms).                                                                                                                                                           |
| `scan-timeout-action`  | `review`                    | On timeout, `review` flags for manual review and skips moderation. `delete` treats the timeout as hostile and deletes the comment; this requires delete permission. `dry-run` prevents deletion. |
| `pool-size`            | `2`                         | Maximum parallel scans in sweep mode (1–10).                                                                                                                                                     |
| `api-url`              | GitHub API URL              | Optional HTTPS API base URL. Host must be `api.github.com` or the trusted `GITHUB_SERVER_URL` host for GitHub Enterprise Server.                                                                 |
| `dry-run`              | `false`                     | Report detections but do not post or delete comments.                                                                                                                                            |

Set `action` explicitly in workflows to make the moderation behavior clear. The action metadata default is `flag`.

## Outputs

| Output      | Meaning                                                                          |
| ----------- | -------------------------------------------------------------------------------- |
| `scanned`   | Number of comments scanned.                                                      |
| `flagged`   | Comments at or above the threshold, including timed-out scans queued for review. |
| `moderated` | Comments deleted, reports posted, or reports cleaned up.                         |
| `level`     | Highest flagged severity (`low` if none).                                        |
| `hits`      | Total rule and pattern hits across flagged comments.                             |
| `action`    | Configured action.                                                               |
| `severity`  | Configured minimum severity.                                                     |

## Rules and configuration

Default rules are stored by category in [`default-rules/`](./default-rules/). See the [default rule reference](./default-rules.md) for IDs and descriptions. Use `disable-rules` to disable a default rule, or add repository-specific rules in `.github/comment-guard.config.json`.

The workflow controls when GitHub runs the action and which inputs it passes. The optional `.github/comment-guard.config.json` supplies repository settings and extra rules; it does not trigger a workflow. Copy [`.github/comment-guard.config.example.json`](./.github/comment-guard.config.example.json) to `.github/comment-guard.config.json` and edit it. A complete workflow input example is in [`.github/action-inputs.example.yml`](./.github/action-inputs.example.yml). These files are reference examples and are not loaded automatically.

Configuration precedence is: non-empty workflow input, then the matching `settings` value in `.github/comment-guard.config.json`, then the default in the table above. Use an empty workflow input when you want a repository setting to apply.

Custom rules accept an ID, description, severity, regex patterns, optional score weight (0–6), optional exclusions (up to 100 complete words, each up to 128 characters), and optional `ignoreNegatedMatches`. A rule can have up to 20 patterns of 1024 characters each; each input source can contain up to 100 rules and 256 KiB of JSON. The ReDoS check is heuristic, not a guarantee that every accepted expression is safe; worker isolation and scan timeouts provide additional limits. Invalid action-provided rule JSON fails the run; invalid repository rules are skipped with a warning.

Example rule fields:

```json
{
  "id": "example-rule",
  "description": "Describe the behavior this rule detects",
  "severity": "medium",
  "scoreWeight": 1,
  "ignoreNegatedMatches": false,
  "patterns": ["example\\.invalid/[A-Za-z0-9_]+"],
  "exclusions": ["allowed-word"]
}
```

## Detection and tuning

The action checks comments against regex rules, normalizes common PowerShell string obfuscation, and adds limited spam and context signals. Scores use bands: below 1 is mundane, 1–2 low, 3–5 medium, and 6 or more high. A mundane score is not flagged, even with `severity: low`. At most two hits per rule contribute to the score. Context signals support review; they do not establish intent.

Start with `action: flag`, inspect results, and adjust rules for your community before enabling automatic moderation.

## License

Released into the public domain under the [Unlicense](./LICENSE).
