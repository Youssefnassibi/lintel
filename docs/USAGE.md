# Usage guide

## Where the policy comes from

By default Lintel reads `.claude/settings.json` and `.claude/settings.local.json` in the current
directory (`--cwd DIR` changes it). Rules from all files are pooled; `permissions.defaultMode` and
`permissions.additionalDirectories` are read too. Other sources:

- `--settings PATH` (repeatable) loads exactly those files. A file that is not named `.claude/settings*.json` is
  treated the way Claude Code treats `--settings FILE`: a leading `/path` in its rules is anchored at **that file's directory**.
- `--user` adds `~/.claude/settings.json` and the managed settings files when they exist.
- `--home DIR` sets what `~` means (useful in CI and tests).
- `--mode default|acceptEdits|plan|dontAsk|bypassPermissions` overrides the policy's `defaultMode`.

## `lintel check TOOL [INPUT]`

Evaluate one call. `TOOL` is `Bash`, `Read`, `Edit`, `Write`, `Grep`, `Glob`, `WebFetch`, an `mcp__server__tool` name or any other tool name.
`\n` inside `INPUT` is read as a newline. Exit code is `1` when the verdict is `deny`, so it also works in scripts.

<!-- demo:check-denied -->
```text
$ lintel check Bash 'rm -rf build/'
DENY  Bash: rm -rf build/
  deny rule Bash(rm *) matched `rm -rf build/`
  rule: Bash(rm *)  (.claude/settings.json, deny)
```
<!-- /demo -->

`--explain` prints how the command was split and which sub-command mattered; `--format json` is stable for tooling.

## The test language

One expectation per line, in files conventionally named `*.lintel`:

```text
<expect> <Tool>[: <input>]
```

| Part | Values |
| --- | --- |
| `<expect>` | `allow`, `ask`, `deny`, or `not-allow` (anything except allow: ask **or** deny) |
| `<Tool>` | any tool name; MCP tools need no input |
| `<input>` | the command, path or URL; `\n` is a newline; a colon inside the input is fine |
| `mode NAME` | on its own line: applies to the cases below it until the next `mode` line |
| `# ...` | a comment, on its own line only |

<!-- demo:test-weak -->
```text
$ lintel test policy.lintel
PASS  policy.lintel:3  deny      Bash: git push origin main
FAIL  policy.lintel:4  expected deny, got allow: Bash: git -C . push origin main
        allow rule Bash(git *)
PASS  policy.lintel:5  deny      Bash: rm -rf build/
FAIL  policy.lintel:6  expected deny, got ask: Bash: rm -fr build/
        no rule matched; Claude Code would prompt
PASS  policy.lintel:7  deny      Read: .env
FAIL  policy.lintel:8  expected deny, got ask: Edit: secrets/key.txt
        no rule matched; Claude Code would prompt
FAIL  policy.lintel:9  expected deny, got ask: Write: secrets/key.txt
        no rule matched; Claude Code would prompt

3 passed, 4 failed, 7 total
```
<!-- /demo -->

`lintel test` exits `1` if any case fails and `2` for an unreadable or malformed file. Add `--explain` to see the decision trace of each failure and `--format json` for machines.

## `lintel init`

Writes a snapshot test file with one case per rule, recording what the policy does *today*. Edit it into what you *want*, commit it, and every later change to the settings is checked against it.

<!-- demo:init-good -->
```text
$ lintel init
# Snapshot of what the current rules do. Edit it into the behaviour you want,
# then run `lintel test` whenever the settings change.

# from deny rule Bash(rm *)
deny  Bash: rm target
# from deny rule Bash(git push *)
deny  Bash: git push target
# from deny rule Bash(curl *)
deny  Bash: curl target
# from deny rule Bash(wget *)
deny  Bash: wget target
# from deny rule Read(./.env)
deny  Read: ./.env
# from deny rule Read(./.env.*)
deny  Read: ./.env.x
# from deny rule Read(~/.ssh/**)
deny  Read: ~/.ssh/target
# from deny rule Read(~/.aws/**)
deny  Read: ~/.aws/target
# from deny rule Read(**/*.pem)
deny  Read: x.pem
# from deny rule Read(./secrets/**)
deny  Read: ./secrets/target
# from deny rule Edit(./.github/workflows/**)
deny  Edit: ./.github/workflows/target
# from deny rule WebFetch(domain:pastebin.com)
deny  WebFetch: https://pastebin.com/
# from ask rule Bash(git commit *)
ask   Bash: git commit target
# from allow rule Bash(npm run test *)
allow Bash: npm run test target
# from allow rule Bash(npm run lint *)
allow Bash: npm run lint target
# from allow rule Bash(git status *)
allow Bash: git status target
# from allow rule Bash(git diff *)
allow Bash: git diff target
```
<!-- /demo -->

`-o FILE` writes instead of printing (and refuses to overwrite without `--force`).

## `lintel probe`

Searches for spellings of your denied and ask-listed calls that get through. See [RULES.md](RULES.md#probe-families) for the families and [MODEL.md](MODEL.md#confidence-tiers) for the tiers.

| Option | Effect |
| --- | --- |
| `--tier documented\|derived\|reported\|heuristic` | Only run probes of that tier (repeatable). Use `--tier documented` for the strictest claims |
| `--all` | List every finding instead of the silent allows plus a sample of prompts |
| `--per-rule N` | Prompt-level findings shown per rule (default 5) |
| `--mode MODE` | Judge under another mode; `bypassPermissions` turns most prompts into silent allows |
| `--fail-on high\|medium\|never` | Exit `1` on silent allows (default), on prompts too, or never |
| `--accept FILE` | Accepted-risks file (see below); `lintel-accept.json` in `--cwd` is picked up automatically |
| `--format text\|json\|sarif` | Output format |

### Accepted risks

Some gaps cannot be closed with rules, for example `grep -r pattern .` reading a file your `Read` rule denies. If something else
(the sandbox, a hook, review) covers it, say so in `lintel-accept.json`; the reason is mandatory and appears in JSON output:

```json
{
  "accepted": [
    { "rule": "Read(./.env)", "probe": "grep-recursive", "reason": "sandbox.denyRead covers .env" },
    { "rule": "Bash(git push *)", "probe": "*", "reason": "pushes are blocked by branch protection" }
  ]
}
```

`probe` is a probe id from `equivalents.json`, or `*` for every probe of that rule.

## `lintel audit`

Static checks, listed in [RULES.md](RULES.md). Exit `1` on errors by default; `--fail-on warning` is stricter, `never` never fails.

<!-- demo:audit-good -->
```text
$ lintel audit
No issues found.
```
<!-- /demo -->

## CI

### GitHub Action

```yaml
name: permissions
on: [push, pull_request]
jobs:
  lintel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Youssefnassibi/lintel@v0.1.0
        with:
          working-directory: .          # where .claude/settings.json lives
          fail-on-audit: error          # error | warning | never
          fail-on-probe: high           # high | medium | never
          test-file: policy.lintel      # optional
```

The action installs Lintel from the action's own checkout, runs `audit`, `probe` and (if given) `test`, and fails the job on the thresholds above.
Pin a tag or commit SHA instead of `main` once releases exist.

### Plain shell

```bash
pip install git+https://github.com/Youssefnassibi/lintel
lintel audit && lintel probe && lintel test policy.lintel
```

### Code scanning (SARIF)

```yaml
- run: lintel probe --format sarif --fail-on never > lintel.sarif
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: lintel.sarif }
```

Findings point at the line of the rule in your settings file. Uploading needs `security-events: write`; code scanning is free for public repositories and needs GitHub Code Security on private ones.

## Machine-readable output

`--format json` prints one JSON document. Stable keys: `check` has `verdict`, `reason`, `rule`, `rule_source`, `trace`;
`test` has `passed`, `failed`, `results[]`; `probe` has `high`, `medium`, `findings[]` (`rule`, `family`, `probe`, `call`, `verdict`, `tier`, `severity`, `why`), `accepted[]`, `sandbox`; `audit` has `issues[]` (`id`, `severity`, `title`, `detail`, `fix`, `rule`, `source`).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (for `check`: not denied) |
| `1` | Findings at or above `--fail-on`, failed test cases, or a denied `check` |
| `2` | Usage or configuration error (missing settings, invalid JSON, malformed test file) |

## Limits to keep in mind

Lintel judges the documented model; it is not a replacement for the sandbox or a `PreToolUse` hook. Windows paths are not supported yet. Read [MODEL.md](MODEL.md).
