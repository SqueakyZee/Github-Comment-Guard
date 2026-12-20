# GitHub Comment Guard

A small GitHub Action that checks each new or edited issue and pull-request review comment against regular-expression rules. It can report matches in the Actions log or delete them.

It does not scan comment history, post public replies, or try to decide whether arbitrary text is malicious. The bundled rules catch a couple of obvious promotion-spam patterns; add rules for the content you want to filter.

## Quick start

Create `.github/workflows/comment-guard.yml`:

# GitHub Comment Guard

A small GitHub Action that checks each new or edited issue and pull-request review comment against regular-expression rules. It can report matches in the Actions log or delete them.

It does not scan comment history, post public replies, or try to decide whether arbitrary text is malicious. The bundled rules catch a couple of obvious promotion-spam patterns; add rules for the content you want to filter.

## Quick start

Create `.github/workflows/comment-guard.yml`:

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
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: SqueakyZee/Github-Comment-Guard@main
      - uses: SqueakyZee/Github-Comment-Guard@main
        with:
          action: flag
          rules: |
            [
              {
                "id": "telegram-invite",
                "description": "Unwanted Telegram invitations",
                "severity": "medium",
                "patterns": ["t\\.me/[A-Za-z0-9_]+"]
              }
            ]
          action: flag
          rules: |
            [
              {
                "id": "telegram-invite",
                "description": "Unwanted Telegram invitations",
                "severity": "medium",
                "patterns": ["t\\.me/[A-Za-z0-9_]+"]
              }
            ]
```

`flag` is the safe default: matching comments appear as a GitHub Actions notice and are counted in the outputs. It does not need a token or write permissions. Change it to `delete` to remove matching comments; then pass a token and grant `issues: write` and `pull-requests: write` in the workflow permissions. Review permissions carefully before enabling automatic deletion. For production workflows, pin the `uses` reference to a trusted release tag or commit.

## Inputs

| Input      | Default               | Description                                                                       |
| ---------- | --------------------- | --------------------------------------------------------------------------------- |
| `token`    | `${{ github.token }}` | Token used for the GitHub API. Required only for deletion.                        |
| `action`   | `flag`                | `flag` or `delete`.                                                               |
| `severity` | `medium`              | Minimum rule severity that triggers an action: `low`, `medium`, or `high`.        |
| `rules`    | Empty                 | Optional JSON array of custom rules. Custom rules are added to the bundled rules. |
| `api-url`  | GitHub API URL        | Optional API base URL, useful with GitHub Enterprise Server.                      |

Each rule has an optional `id` and `description`, an optional severity (defaults to `medium`), and one or more JavaScript regular expressions:

```json
{
  "id": "rule-id",
  "description": "What this rule matches",
  "severity": "medium",
  "patterns": ["pattern-one", "pattern-two"]
  "id": "rule-id",
  "description": "What this rule matches",
  "severity": "medium",
  "patterns": ["pattern-one", "pattern-two"]
}
```

Pass rules as a JSON array, or as an object containing a `rules` array. Patterns are case-insensitive. Invalid JSON, severity values, and regular expressions fail the action instead of being silently ignored.

## Outputs

| Output      | Description                                                  |
| ----------- | ------------------------------------------------------------ |
| `scanned`   | Comments checked (one per supported event).                  |
| `flagged`   | Comments matching the selected severity threshold.           |
| `moderated` | Comments deleted.                                            |
| `level`     | Highest matching severity, or `low` when there was no match. |
| `hits`      | Number of matching rule patterns.                            |
| `action`    | Configured action.                                           |
| `severity`  | Configured minimum severity.                                 |

## Notes

- The workflow triggers on `issue_comment` and `pull_request_review_comment` events when a comment is created or edited. It does not sweep through old comments or run on a schedule.
- Use `flag` first and review Actions notices before enabling `delete`.
- Rules are regular expressions, not a content-classification or malware-detection system. Avoid broad patterns that match legitimate discussion.
- The action uses Node.js 20 and has no runtime package dependencies.

## License

Released into the public domain under the [Unlicense](LICENSE).
