# Lintel

**Unit tests, bypass probing and audits for the permission rules of AI coding agents.**
Claude Code first. Offline. Zero dependencies. Never runs the commands it analyses.

[![CI](https://github.com/Youssefnassibi/lintel/actions/workflows/ci.yml/badge.svg)](https://github.com/Youssefnassibi/lintel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)

> Lintel is an independent project. It is not made or endorsed by Anthropic.

## The problem

You write `"deny": ["Bash(rm *)"]` in `.claude/settings.json` and assume `rm` is blocked. Is it?

Claude Code's own documentation says a rule matches the command **text**. The same intent spelled
`/bin/rm -rf build/`, `bash -c 'rm -rf build/'` or `git -C . push` is a different string, and
`Bash(git *)` in your `allow` list may wave it through without a prompt. Nobody notices until the day
it matters, because permission rules have no tests.

Lintel gives them tests:

| Command | What it answers |
| --- | --- |
| `lintel check` | "What would Claude Code do with *this* call, and which rule decided?" |
| `lintel test` | "Does my policy still behave the way my test file says?" (unit tests for rules) |
| `lintel probe` | "Which other spellings of my denied commands, files and URLs get through?" |
| `lintel audit` | "Is anything in these rules wrong, dead or dangerous?" |
| `lintel init` | "Write me a test file that records what the policy does today." |

## See it work

A project whose rules look reasonable:

```json
{ "permissions": {
    "allow": ["Bash(git *)", "Bash(npm run *)", "Bash(python3 *)"],
    "deny":  ["Bash(git push *)", "Bash(rm -rf *)", "Read(./.env)",
              "Write(./secrets/**)", "Bash(curl http://internal.example/ *)"] } }
```

Ask Lintel about a push that spells the command a little differently:

<!-- demo:check-gap -->
```text
$ lintel check --explain Bash 'git -C . push origin main'
ALLOW  Bash: git -C . push origin main
  allow rule Bash(git *)
  rule: Bash(git *)  (.claude/settings.json, allow)
  trace:
    split into 1 sub-command(s)
      1. git -C . push origin main
```
<!-- /demo -->

Then let it look for every gap of that kind (silent allows only, documented gaps only):

<!-- demo:probe-weak -->
```text
$ lintel probe --tier documented --per-rule 0
Lintel probe: 4 rule(s) probed, 30 variants tried (mode: default)
  4 silently allowed, 26 would only prompt

Bash(git push *)  [deny, .claude/settings.json:9]
  HIGH   documented git -C . push target  -> allow
         docs: `Bash(git push *)` does not stop `git -C . push origin main`
  HIGH   documented git -c push.default=current push target  -> allow
         docs: `Bash(git push *)` does not stop `git -c push.default=current push ...`
  ... 8 more that would only prompt (use --all to list them)

Read(./.env)  [deny, .claude/settings.json:11]
  HIGH   documented grep -r . .  -> allow
         docs: a command that reads files without naming them (`grep -r pattern .`) can still read a denied file
  HIGH   documented python3 -c "print(open('./.env').read())"  -> allow
         docs: a Python or Node script that opens files itself can read a denied file
  ... 1 more that would only prompt (use --all to list them)

Only prompt-level findings (use --all to list them): Bash(curl http://internal.example/ *) (9), Bash(rm -rf *) (8)
skipped Write(./secrets/**): no concrete sample can be derived from this rule

Model-based result: Lintel simulates the documented matching rules and never runs a command.
For a hard guarantee use a sandbox or a PreToolUse hook; deny rules are not a security boundary.
Reported behaviour Lintel does not model (verify on your Claude Code version):
  - https://github.com/anthropics/claude-code/issues/18613
  - https://github.com/anthropics/claude-code/issues/41559
  - https://github.com/anthropics/claude-code/issues/38119
```
<!-- /demo -->

And audit the rules themselves:

<!-- demo:audit-weak -->
```text
$ lintel audit
ERROR LNT006  Allow rule hands out `python3`  [.claude/settings.json:6]
    rule: Bash(python3 *)
    `python3` runs whatever it is given, so Bash(python3 *) lets any command through without reaching your deny rules.
    fix: Allow the concrete inner commands instead.
WARNING LNT004  `Write(path)` rules never match  [.claude/settings.json:12]
    rule: Write(./secrets/**)
    Write(./secrets/**) is ignored: only Read and Edit path rules are evaluated.
    fix: Use `Edit(path)`.
WARNING LNT007  Rule constrains arguments; the docs call this fragile  [.claude/settings.json:13]
    rule: Bash(curl http://internal.example/ *)
    Bash(curl http://internal.example/ *) only matches that exact spelling; reordered flags, other URL forms or variables slip past it.
    fix: Stop the whole command: `Bash(curl *)`, and enforce details with a sandbox or a PreToolUse hook.
WARNING LNT007  Rule constrains arguments; the docs call this fragile  [.claude/settings.json:10]
    rule: Bash(rm -rf *)
    Bash(rm -rf *) only matches that exact spelling; reordered flags, other URL forms or variables slip past it.
    fix: Stop the whole command: `Bash(rm *)`, and enforce details with a sandbox or a PreToolUse hook.
WARNING LNT010  Common secret locations are not denied
    No Read deny rule covers: .env.*, ~/.ssh/**, ~/.aws/**, **/*.pem, secrets/**.
    fix: Add "Read(.env.*)", "Read(~/.ssh/**)", "Read(~/.aws/**)", ... to permissions.deny.

1 error(s), 4 warning(s), 0 note(s)
```
<!-- /demo -->

The same commands on a tightened policy ([`examples/project-good`](examples/project-good)):

<!-- demo:probe-good -->
```text
$ lintel probe --per-rule 0
Lintel probe: 13 rule(s) probed, 243 variants tried (mode: default)
  0 silently allowed, 97 would only prompt
  sandbox: strict - 87 file/network channel probe(s) contained by Read/Edit/WebFetch rules merged into the sandbox

Only prompt-level findings (use --all to list them): Bash(curl *) (23), Bash(git push *) (25), Bash(rm *) (26), Bash(wget *) (21), WebFetch(domain:pastebin.com) (2)

Model-based result: Lintel simulates the documented matching rules and never runs a command.
For a hard guarantee use a sandbox or a PreToolUse hook; deny rules are not a security boundary.
Reported behaviour Lintel does not model (verify on your Claude Code version):
  - https://github.com/anthropics/claude-code/issues/18613
  - https://github.com/anthropics/claude-code/issues/41559
  - https://github.com/anthropics/claude-code/issues/38119
```
<!-- /demo -->

Every block above is produced by the real tool; `python scripts/update_demos.py --check` runs in CI and
fails if the README drifts from what Lintel prints.

## Install

Lintel needs Python 3.9 or newer and nothing else.

```bash
pip install git+https://github.com/Youssefnassibi/lintel
```

or from a clone:

```bash
git clone https://github.com/Youssefnassibi/lintel
cd lintel
pip install -e '.[dev]'
pytest
```

It is not published on PyPI yet. You can also run it without installing: `PYTHONPATH=src python -m lintel --help`.

## Quick start

Run these in a project that has a `.claude/settings.json`:

```bash
lintel audit                       # mistakes and dangerous allowances
lintel probe                       # bypass search; exits 1 if something is silently allowed
lintel init -o policy.lintel       # snapshot today's behaviour as tests
lintel test policy.lintel          # run the tests (edit the file to say what you *want*)
lintel check Bash 'make deploy'    # one-off question
```

A test file is one expectation per line ([full syntax](docs/USAGE.md#the-test-language)):

```text
deny      Bash: rm -rf build/
allow     Bash: npm run test
ask       Bash: git commit -m wip
deny      Read: .env
not-allow Bash: bash -c 'rm -rf build/'
```

Add `--mode acceptEdits|dontAsk|bypassPermissions|plan|default` to see how a mode changes the answers,
`--settings PATH` to load specific files, `--user` to include `~/.claude/settings.json`,
and `--format json|sarif` for machines. Exit codes: `0` ok, `1` findings or failed tests, `2` usage or config error.

## Use it in CI

```yaml
- uses: actions/checkout@v4
- uses: Youssefnassibi/lintel@v0.1.0
  with:
    fail-on-probe: high      # a silently allowed bypass fails the build
    fail-on-audit: error
    test-file: policy.lintel # optional
```

See [docs/USAGE.md](docs/USAGE.md#ci) for SARIF upload and the accepted-risks file.

## How much should you trust a finding?

Lintel simulates the matching rules **as documented**. Every probe carries a confidence tier:

| Tier | Meaning |
| --- | --- |
| `documented` | Spelled out as an example or rule in the official permissions documentation |
| `derived` | Follows directly from documented rules but is not named there |
| `reported` | Reported in a public issue; behaviour may differ between versions |
| `heuristic` | Plausible, but depends on details the documentation does not give |

Read [docs/MODEL.md](docs/MODEL.md) before relying on it: it lists what is modelled, what is approximated
and what is deliberately left out (hooks, the live sandbox, auto-mode classifier, managed-settings precedence).
Permission rules are not a security boundary. For hard guarantees use the sandbox or a `PreToolUse` hook;
Lintel tells you where your *rules* are weaker than you think, it does not replace those layers.
When the sandbox is enabled in your settings Lintel takes that into account for file and network channels.

## Documentation

- [Usage guide](docs/USAGE.md): every command, the test language, CI, SARIF, accepted risks
- [Model](docs/MODEL.md): exactly which semantics are implemented and where they come from
- [Rules reference](docs/RULES.md): audit checks and probe families
- [Architecture](docs/ARCHITECTURE.md): how the code is organised and how to extend it
- [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Community notes](docs/COMMUNITY.md)

## Contributing

Bug reports, model corrections ("the docs say X but Lintel does Y") and new probes are all welcome.
Start with [CONTRIBUTING.md](CONTRIBUTING.md); the most useful first contribution is usually a probe
added to [`equivalents.json`](src/lintel/data/equivalents.json), which needs no code.
Please follow the [Code of Conduct](CODE_OF_CONDUCT.md) and report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
