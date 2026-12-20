# GitHub Comment Guard

A small GitHub Action that checks each new or edited issue comment, pull-request conversation comment, and pull-request review comment against regular-expression rules. It can report matches in the Actions log or delete them.

It does not scan comment history, post public replies, or try to decide whether arbitrary text is malicious. The bundled rules catch obvious promotion spam, destructive shell commands, common Windows malware techniques, and PowerShell that has been disguised with string tricks (see [Bundled rules](#bundled-rules)). Add rules for the content you want to filter.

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
    runs-on: ubuntu-latest # Docker actions run on Linux runners only
    timeout-minutes: 2
    steps:
      # In production, pin this to a release tag or a full commit SHA instead of @main.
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
              },
              {
                "id": "repetitive-flood",
                "description": "Excessively repeated characters or punctuation",
                "severity": "medium",
                "patterns": [
                  "(.)\\1{20,}",
                  "[!?]{10,}"
                ]
              }
            ]
```

`flag` is the safe default: matching comments appear as a GitHub Actions notice and are counted in the outputs. It does not need a token or write permissions. Run in `flag` mode first and review the notices before you enable deletion.

## Deleting matching comments

Deleting a comment is permanent and cannot be undone. When you are happy with what `flag` reports, switch to `delete` and grant write permissions:

```yaml
permissions:
  issues: write # delete issue and pull-request conversation comments
  pull-requests: write # delete pull-request review (inline) comments

jobs:
  guard:
    runs-on: ubuntu-latest
    timeout-minutes: 2
    steps:
      - uses: SqueakyZee/Github-Comment-Guard@main
        with:
          action: delete
```

**You do not need to create or paste a token.** The `token` input defaults to the temporary `${{ github.token }}` that GitHub generates for every run. It is limited to the repository and expires when the job ends. Never put a token directly in a workflow file or anywhere else in the repository. If you really need a personal access token, store it as a repository secret and pass it as `token: ${{ secrets.YOUR_SECRET }}`.

Limitations to know about:

- On pull requests from forks, `pull_request_review_comment` runs may get a read-only token, so deleting review comments there can fail. `flag` still works, and `issue_comment` runs are not affected.
- Comments in GitHub Discussions are not supported.

## Inputs

| Input                  | Default                     | Description                                                                                |
| ---------------------- | --------------------------- | ------------------------------------------------------------------------------------------ |
| `token`                | `${{ github.token }}`       | Token used for the GitHub API. Required only for deletion.                                 |
| `action`               | `flag`                      | `flag` or `delete`.                                                                        |
| `severity`             | `medium`                    | Minimum rule severity that triggers an action: `low`, `medium`, or `high`.                 |
| `rules`                | Empty                       | Optional JSON array of custom rules. Custom rules are added to the bundled rules.          |
| `trusted-associations` | `OWNER,MEMBER,COLLABORATOR` | Comma-separated author associations that are never scanned. Use `none` to scan everyone.   |
| `scan-timeout-ms`      | `2000`                      | Time limit for scanning one comment, from `100` to `30000`. See [Time limit](#time-limit). |
| `api-url`              | GitHub API URL              | Optional API base URL, useful with GitHub Enterprise Server. Must use HTTPS.               |

Each rule has an optional `id` and `description`, an optional severity (defaults to `medium`), and one or more JavaScript regular expressions:

```json
{
  "id": "rule-id",
  "description": "What this rule matches",
  "severity": "medium",
  "patterns": ["pattern-one", "pattern-two"]
}
```

Pass rules as a JSON array, or as an object containing a `rules` array. Patterns are case-insensitive. Invalid JSON, severity values, and regular expressions fail the action instead of being silently ignored.

### Trusted authors

By default, comments from the repository owner, organization members, and invited collaborators are not scanned. GitHub reports each commenter's relationship to the repository as an `author_association`: `OWNER`, `MEMBER` (a member of the organization that owns the repository, not just any GitHub user), `COLLABORATOR`, `CONTRIBUTOR`, `FIRST_TIME_CONTRIBUTOR`, `FIRST_TIMER`, or `NONE`. Set `trusted-associations` to change the list, or to `none` to scan everyone.

## Bundled rules

The default severity threshold is `medium`, so `low` rules only act when you set `severity: low`.

| Rule                             | Severity | Matches                                                                                                                                        |
| -------------------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `obvious-promotion-spam`         | medium   | Offers to buy or sell followers, likes, views, or subscribers.                                                                                 |
| `malicious-commands`             | high     | Destructive commands such as `rm -rf /`, `dd` to a disk device, fork bombs, `mkfs`, and `chmod 777 /`.                                         |
| `suspicious-windows-commands`    | medium   | Techniques such as `certutil -urlcache`, `bitsadmin /transfer`, `mshta`, `regsvr32` with `scrobj.dll`, and encoded PowerShell.                 |
| `obfuscated-execution`           | high     | PowerShell execution built from disguised strings: format-operator tricks, split keywords, indexed environment variables.                      |
| `string-building-near-execution` | medium   | `iex` or `Invoke-Expression` next to `-join`, `[char]`, `FromBase64String`, or `-replace`.                                                     |
| `string-obfuscation-primitives`  | medium   | Format strings filled with literal values, or long chains of tiny concatenated strings.                                                        |
| `download-and-execute`           | low      | Piping `curl` or `wget` output into a shell, and plain `Invoke-Expression`. Also a common legitimate install pattern, so it is off by default. |

The destructive-command rules are written to avoid common harmless commands such as `rm -rf /tmp/build` or `dd ... of=/dev/null`.

## How scanning works

### Evasion detection

Each comment is scanned as written and again after common string tricks are undone: backticks inside words (``i`ex``), split strings (`'i'+'ex'`), and format strings with literal arguments (`"s{0}x" -f "fc"`). If a rule only matches after this clean-up, the comment is reported as `high` severity with an `evasion-detected` hit, because disguising a command is stronger evidence of intent than the command itself. This handles literal tricks only. Commands assembled from variables, encoded blobs, or downloaded second stages cannot be resolved by regular expressions.

### Time limit

A crafted comment can make a badly written regular expression take extremely long (catastrophic backtracking). Each comment is therefore scanned in a separate thread that is stopped after `scan-timeout-ms` (2 seconds by default; the bundled rules finish in a fraction of a second even on hostile 65,000-character comments). A scan that runs out of time is treated as hostile input: the comment is reported as `high` severity with a `scan-timeout` hit, and is deleted when `action` is `delete`. Test custom rules before enabling deletion, and keep `timeout-minutes` set on the job as a backstop.

## Outputs

| Output      | Description                                                                                                  |
| ----------- | ------------------------------------------------------------------------------------------------------------ |
| `scanned`   | `1` when a comment was checked, `0` when it was skipped (trusted author, or a deleted-comment event).        |
| `flagged`   | Comments matching the selected severity threshold.                                                           |
| `moderated` | Comments deleted (`0` if the comment was already gone).                                                      |
| `level`     | Highest matching severity of a flagged comment, otherwise `low`.                                             |
| `hits`      | Number of rule matches in a flagged comment, including `evasion-detected` and `scan-timeout`; otherwise `0`. |
| `action`    | Configured action.                                                                                           |
| `severity`  | Configured minimum severity.                                                                                 |

## Notes

- The workflow triggers on `issue_comment` and `pull_request_review_comment` events when a comment is created or edited. It does not sweep through old comments or run on a schedule.
- Rules are regular expressions, not a content-classification or malware-detection system. Avoid broad patterns that match legitimate discussion.
- The action runs in a Docker container (Node.js 24) and has no runtime package dependencies.

## Development

Run the tests with `node --test`.

## License

Released into the public domain under the [Unlicense](LICENSE).
