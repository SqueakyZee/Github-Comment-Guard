# GitHub Comment Guard

#### WIP

[![CI](https://github.com/SqueakyZee/Github-Comment-Guard/actions/workflows/ci.yml/badge.svg)](https://github.com/SqueakyZee/Github-Comment-Guard/actions/workflows/ci.yml)
[![License: Unlicense](https://img.shields.io/badge/license-Unlicense-blue.svg)](http://unlicense.org/)

GitHub Comment Guard is a Docker-based GitHub Action that scans issue and pull request comments for spam, scams, harmful content, and suspicious commands. It can report detections, post a moderation comment, or delete a comment.

> [!CAUTION]
>
> # **Content advisory:**
>
> This repository includes detection rules and test examples for potentially offensive, discriminatory, hateful, sensitive, or otherwise harmful language. They are included only to identify, filter, test, and prevent that content. The project does not endorse or encourage the language or behavior it detects.

## Set up the action in your repository

The `uses:` line fetches and runs this action's code from this repository. It does not install a workflow or config file into your repository. GitHub only runs workflows stored in the repository you want to protect, so add one there:

1. Create `.github/workflows/comment-moderation.yml` in the repository you want to protect.
2. Copy the contents of [the workflow example](./.github/workflows/comment-moderation.example.yml) into that file.
3. In the workflow's `uses:` line, choose `@main`, a release tag, or a commit SHA.
4. Commit the workflow to your default branch and check its run in the **Actions** tab.

The workflow example listens for new, edited, and deleted comments, runs a scheduled sweep, and supports manual runs. The manual run form comes from that workflow's `workflow_dispatch.inputs` section. The action's own workflow does not run in your repository.

For most repositories, the workflow file is all that is required. To set repository-wide preferences or add custom rules, optionally copy [`.github/comment-guard.config.example.json`](./.github/comment-guard.config.example.json) to `.github/comment-guard.config.json` and edit it. You do not need to copy the action code or the `default-rules/` folder.

The config example lists every setting for reference. Remove any setting you want the workflow to control; a setting present in the config always takes priority.

[`.github/action-inputs.example.yml`](./.github/action-inputs.example.yml) is a reference showing every action input. It is not a required file and does not create a manual-run popup. The popup is controlled by `workflow_dispatch.inputs` in the workflow.

This action uses Docker and requires a Linux runner such as `ubuntu-latest`. GitHub provides `GITHUB_TOKEN`; a personal access token is not needed. The workflow's `permissions` block controls what that token can do, and the action cannot inspect or reduce those permissions.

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
          action: comment
          severity: medium
```

`delete` permanently removes comments. If deletion fails, the action attempts to post a moderation comment instead. On fork pull requests, GitHub may provide a read-only token, which can prevent moderation writes. A deleted source comment's bot report is cleaned up only when the workflow listens for the `deleted` event, has write permission, and is not in `flag` or `dry-run` mode.

### Scan recent comments on a schedule or manually

The workflow example includes scheduled and manual triggers. Sweep mode scans up to `max-comments` comments, limited by `comment-age-hours`. It uses the last update time, so an edit to an older comment brings it back into the sweep window.

## Settings and precedence

For each moderation or scanning setting, the action uses the first non-empty value in this order. The token is handled separately below.

1. `.github/comment-guard.config.json` in the repository being protected.
2. The input passed by that repository's workflow (including values chosen in its manual-run form).
3. The action's built-in fallback listed below.

This means a config value wins even when the workflow passes a different value. To use a workflow value for a setting, leave that setting out of the config file. Empty config strings count as unset. The config file can contain only the settings you want to customize; it does not need to repeat every default.

`action.yml` declares the action inputs for GitHub. Its configurable metadata defaults are empty so they do not override the repository config. The fallback values below are applied by the action code.

| Input                  | Built-in fallback           | Purpose and important limits                                                                                                                                                                     |
| ---------------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `token`                | `${{ github.token }}`       | GitHub token for API reads and moderation writes. Set workflow `permissions` for the required access. This is supplied by GitHub, not the config file.                                           |
| `action`               | `flag`                      | `flag` logs detections, `comment` posts a report, and `delete` removes the source comment (then falls back to `comment` if deletion fails).                                                      |
| `severity`             | `medium`                    | Minimum severity to act on: `low`, `medium`, or `high`.                                                                                                                                          |
| `context-scoring`      | `true`                      | Nearby warning/discussion context can lower the score and execution instructions can raise it. `false` uses rule weights alone.                                                                  |
| `rules`                | empty                       | Additional custom rules as JSON (array or `{ "rules": [...] }`). Strictly validated; ReDoS-risk patterns fail the run.                                                                           |
| `rules-base64`         | empty                       | Base64-encoded JSON rules with the same format and validation as `rules`.                                                                                                                        |
| `local-rules-only`     | `false`                     | Use only rules from `.github/comment-guard.config.json`; ignore default rules and action-provided rules. With no valid local rules, scanning is skipped.                                         |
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

## Default rules and custom rules

The action automatically loads its shipped rules from [`default-rules/`](./default-rules/). See the [default-rules reference](./default-rules.md) for rule IDs and descriptions. Users do not need to copy or manage that folder.

To add repository-specific rules, add them to the top-level `rules` array in `.github/comment-guard.config.json`. For example:

```json
{
  "settings": {
    "action": "flag"
  },
  "rules": [
    {
      "id": "block-example-invite",
      "description": "Flag example invite links posted in comments",
      "severity": "high",
      "scoreWeight": 2,
      "ignoreNegatedMatches": false,
      "patterns": ["example\\.invalid/invite/[A-Za-z0-9_]+"],
      "exclusions": ["allowed-word"]
    }
  ]
}
```

Rule settings shown here are examples; omit any setting you want to inherit from the workflow or built-in fallback. A rule can have up to 20 patterns of 1024 characters each; each source can contain up to 100 rules and 256 KiB of JSON. Exclusions support up to 100 complete words per rule, each up to 128 characters. `scoreWeight` is an optional integer from 0 to 6. `ignoreNegatedMatches` is an optional boolean. The ReDoS check is heuristic; worker isolation and scan timeouts provide additional limits. Invalid rules passed through workflow inputs fail the run; invalid repository rules are skipped with a warning.

Rules from the config file and the workflow's `rules` or `rules-base64` inputs are combined. If two custom rules have the same ID, the config file's rule replaces the workflow's rule. Custom rules are added alongside the shipped default rules unless `local-rules-only` is enabled.

Use `disable-rules` in the config `settings` object or as a workflow input to disable shipped default rule IDs. With `local-rules-only: true`, only custom rules from the repository config are used; if none are valid, scanning is skipped.

## Detection and tuning

The action checks comments against regex rules, normalizes common PowerShell string obfuscation, and adds spam and context signals. Scores use bands: below 1 is mundane, 1–2 low, 3–5 medium, and 6 or more high. A mundane score is not flagged, even with `severity: low`. At most two hits per rule contribute to the score. Context signals support review; they do not establish intent.

Start with `action: flag`, inspect results, and adjust rules for your community before enabling automatic moderation.

## License

Released into the public domain under the [Unlicense](./LICENSE).
