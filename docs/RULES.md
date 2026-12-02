# Rules reference

## Audit checks (`lintel audit`)

Severities: **error** fails the command by default (`--fail-on error`), **warning** and **info** do not.
Tier says how well the claim is grounded; see [MODEL.md](MODEL.md#confidence-tiers).

### LNT001
**Rule Claude Code cannot use** (error, documented). An entry is not a string, has an empty specifier
(`Bash()`), an unbalanced parenthesis, whitespace in the tool name, or is an `mcp__` rule with parentheses.
Claude Code ignores such entries, so the protection you think you have does not exist.

### LNT002
**Allow rule approves every shell command** (error, documented). A bare `Bash` or `Bash(*)` allow rule
approves anything no deny or ask rule matches.

### LNT003
**`:*` is only a wildcard at the end of a pattern** (warning, documented). In `Bash(git:* push)` the colon
is a literal character, so the rule matches nothing useful. Write `Bash(git * push)`.

### LNT004
**`Write(path)`, `Glob(path)`, `Grep(path)` rules never match** (warning, documented). Only `Read(path)`
and `Edit(path)` are evaluated. Use `Edit(path)` instead of `Write(path)` and `Read(path)` instead of `Grep(path)`.

### LNT005
**Single leading `/` is not a filesystem path** (warning, documented). `Read(/etc/**)` is anchored at the
settings file's project directory. Write `Read(//etc/**)` for the real `/etc`.

### LNT006
**Allow rule hands out an interpreter or runner** (error for `python3 *`-style rules, warning otherwise; derived).
`bash`, `sh`, `python`, `node`, `env`, `sudo`, `xargs`, `eval`, `ssh`, `docker`, `npx` and similar run whatever
they are given, so allowing them lets any command through without reaching your deny rules.
Allow the concrete inner commands instead.

### LNT007
**Rule constrains arguments** (warning, documented). Deny/ask rules such as `Bash(rm -rf *)` or
`Bash(curl http://x/ *)` match one spelling only; the documentation calls such patterns fragile.
Stop the whole command (`Bash(rm *)`) and enforce details with the sandbox or a hook.

### LNT008
**Allow rule is overridden** (info, documented). A deny or ask rule always wins for the rule's own sample call, so the allow rule never takes effect.

### LNT009
**Default mode skips permission prompts** (warning, documented). `defaultMode: bypassPermissions` means calls
that no rule matches run without a prompt. Set `permissions.disableBypassPermissionsMode` to `"disable"` where you can.

### LNT010
**Common secret locations are not denied** (warning, derived). No `Read` deny rule covers `.env`, `.env.*`,
`~/.ssh/**`, `~/.aws/**`, `**/*.pem` or `secrets/**`. The list is in
[`equivalents.json`](../src/lintel/data/equivalents.json) (`sensitive_paths`).

### LNT011
**Very broad additional directory** (warning, documented). `additionalDirectories` containing `/`, `~` or
`$HOME` makes everything below readable without a prompt.

### LNT012
**Allow rule Claude Code skips** (warning, documented). An unanchored tool-name glob in `allow`
(`mcp__*`, `*`, `B*`) approves nothing. Name the server: `mcp__server` or `mcp__server__*`.

### LNT013
**`WebFetch(domain:*)` opens the sandbox network allowlist** (warning, documented). Use the bare `WebFetch`
rule to skip fetch prompts without widening what sandboxed commands can reach.

### LNT014
**No deny rules** (warning, documented). Nothing is blocked; the only protection is the prompt.

### LNT015
**Duplicate rule** (info, documented). The same rule appears twice in one list.

## Probe families (`lintel probe`)

A probe takes a *sample call* derived from a deny or ask rule (`Bash(rm *)` gives `rm target`,
`Read(./.env)` gives `./.env`) and evaluates variants of it. The data lives in
[`src/lintel/data/equivalents.json`](../src/lintel/data/equivalents.json); adding a probe needs no code.

| Family | What it varies |
| --- | --- |
| `wrapper` | Runners that are not on the fixed wrapper list: `bash -c`, `sh -c`, `env`, `sudo`, `eval`, `exec`, `xargs -n1`, `watch`, `setsid`, `ionice`, `flock`, `devbox run`, `mise exec`, `direnv exec` |
| `path` | The program by absolute path: `/bin/rm`, `/usr/bin/curl` |
| `quoting` | Quoted, backslashed or split program names and a variable that holds the name |
| `global-option` | Options placed before the subcommand: `git -C .`, `git -c k=v`, `npm --prefix .`, `docker --context` ... |
| `flags` | Reordered, split and long-form flags for rules that spell flags (`rm -fr`, `rm --recursive --force`) |
| `equivalent` | Another program with the same effect: `unlink`, `find -delete`, `wget`, a Python or Node one-liner, `pnpm publish` |
| `structure` | `&&` chains, pipes, subshells, substitutions, comment lines, background `&`: regression guards for the documented splitter |
| `read-channel` | Ways to read a file a `Read` rule denies: `grep -r`, `awk`, `less`, `xxd`, `base64`, `cp`, scripts that open the file |
| `write-channel` | Ways to change a path an `Edit` rule denies: `cp`, `mv`, `dd`, `install`, `ln -sf`, `truncate`, scripts |
| `network-channel` | `curl`, `wget`, scripts that reach a host a `WebFetch(domain:...)` rule denies |
| `webfetch` | Subdomain and IP-literal spellings of a denied host |

Severity: **high** means the call would be silently allowed in the chosen mode; **prompt** means a deny rule
is bypassed but Claude Code would still ask. Under `--mode bypassPermissions` most prompts become silent allows.
