# The model: what Lintel simulates, and what it does not

Lintel answers "what would Claude Code do with this call?" by re-implementing the permission rules
**as written in the official documentation** (<https://code.claude.com/docs/en/permissions>, read on
2026-12-02, plus the sandboxing page for the settings keys it uses). It never talks to Claude Code
and never executes anything. If Claude Code behaves differently from its documentation, Lintel will
be wrong in the same direction as the documentation, and you should [open an issue](../.github/ISSUE_TEMPLATE/model_mismatch.yml).

## Implemented from the documentation

| Area | Behaviour modelled |
| --- | --- |
| Precedence | `deny`, then `ask`, then `allow`; the first match decides. Rules from all loaded settings files are pooled. |
| Bash wildcards | `*` matches any text; a trailing ` *` also matches the bare command (only when it is the sole wildcard); the space before a trailing `*` is significant (`ls *` does not match `lsof`, `ls*` does); `:*` at the **end** equals ` *`, elsewhere the colon is literal. |
| Compound commands | Split on `&&`, `\|\|`, `;`, `\|`, `\|&`, `&` and newlines. Commands inside `$()`, backticks, `<()`, `>()`, subshells and loop bodies are checked too. Deny/ask match when **any** sub-command matches; allow needs **every** sub-command approved. A dangling `&&`/`\|\|` makes the command unparseable and disables allow matching. |
| Wrappers | `timeout`, `time`, `nice`, `nohup`, `stdbuf`, `command`, `builtin`, `noglob`, and flag-less `xargs` are stripped before matching. `command -v` is not. Environment runners (`devbox run`, `mise exec`, `direnv exec`, `npx`, `docker exec`) are **not** stripped. |
| Environment assignments | A deny/ask rule matches past any leading `VAR=value`; an allow rule only past a short list of known-safe variables (see approximations). |
| Documented non-matches | `/bin/rm`, `bash -c '...'`, `sh -c '...'`, `git -C . push`, `git -c k=v push`, `xargs -n1 ...` do not match the rule for the plain form. |
| Read / Edit paths | gitignore syntax with the four anchors `//abs`, `~/home`, `/settings-relative`, `path`/`./path`; `/path` anchors at the project for project/local settings, at `~/.claude` for user settings and at the file's directory for `--settings FILE`. Bare names match at any depth. A one-segment directory pattern such as `src/**` matches at any depth for deny/ask but only at the top for allow. |
| `!` negation | Only in deny/ask lists; carves out of earlier `path`/`./path` rules **of the same file**; read relative to the current directory; cannot reopen a directory a rule blocks as a whole. |
| Tool coverage | `Edit(path)` applies to Edit, Write, NotebookEdit. `Read(path)` applies to Read, Grep, Glob **and** also blocks Edit/Write on that path (not NotebookEdit). `Write(path)`, `Glob(path)`, `Grep(path)` rules with a specifier never match. |
| Bash and files | Read/Edit rules are applied to redirections (`>`, `>>`, `<`) and to `cat`, `head`, `tail`, `sed`, `tee`. Other commands that touch files are not checked (the documentation says so). |
| Symlinks | Deny/ask match if the requested path **or** its real path matches; allow only if **both** do. Resolved with the real filesystem when the path exists. |
| WebFetch | `domain:` rules are exact host matches; `*.example.com` matches subdomains but not the apex; `domain:*` and a bare `WebFetch` match everything. |
| MCP | `mcp__server` covers all of a server's tools; globs after `mcp__<server>__` work in allow rules; unanchored allow globs are skipped; deny/ask accept any tool-name glob. `mcp__` rules with parentheses are skipped. |
| Modes | `dontAsk` turns every would-be prompt (including `ask` rules) into a denial. `bypassPermissions` skips prompts for calls no rule matched. `acceptEdits` approves edits and `mkdir`/`touch`/`mv`/`cp` inside the working directories. |
| Sandbox | When `sandbox.enabled` is true, file and network channel probes are capped at "prompt" because Read/Edit/WebFetch rules are merged into the sandbox; with `sandbox.allowUnsandboxedCommands: false` they are treated as contained. |

## Approximations (documented gaps filled conservatively)

- **Safe environment variables.** The documentation says "certain known-safe environment variables" without listing them. Lintel uses a small set (`NODE_ENV`, `CI`, `TZ`, `LANG`, `RUST_LOG`, ...). Unknown names block allow matching, which errs toward "prompt".
- **Built-in read-only commands.** The documentation names `ls`, `cat`, `echo`, `pwd`, `head`, `tail`, `grep`, `find`, `wc`, `which`, `diff`, `stat`, `du`, `cd` and "read-only forms of git", and says the real set is larger and not configurable. Lintel models those plus `sort`, `sed` (without `-i`), `file`, and a list of read-only `git` subcommands. Anything else is treated as "needs a prompt".
- **`acceptEdits` and Edit deny rules.** The documentation does not say whether Edit deny rules apply to the targets of `mv`/`cp`. Lintel does not apply them, which is why such probes are tier `heuristic`.
- **`bypassPermissions` and `ask` rules.** The documentation says prompts are skipped but does not say an explicit `ask` rule is ignored (it does say ask rules still prompt in auto mode). Lintel keeps explicit `ask` rules in force.
- **`plan` mode** is evaluated like `default`.
- **Unmatched calls** default to "would prompt". Documentation-site `WebFetch` domains that Claude Code pre-approves are not listed in the documentation and are not modelled.
- **Shell parsing.** Lintel has its own small parser. It does not model aliases, functions, `eval`, brace/parameter expansion, `case` bodies or arithmetic beyond skipping them.

## Not modelled

Hooks (`PreToolUse` and friends), the live sandbox itself, the auto-mode classifier, managed-settings
precedence and lock-down keys, CLI flags such as `--allowedTools`/`--disallowedTools`, `permissions.blockReadsOutsideWorkingDirectories`
and its siblings, protected paths such as `.git` and `.claude`, organisation controls on connector tools,
mods, Windows path normalisation, `Agent(...)`/`Skill(...)` specifier syntax beyond plain globbing,
and anything newer than the documentation text Lintel was written from.

## Reported behaviour that differs from the documentation or from Lintel

Public issues describe cases where a deny rule did not apply. Lintel models the documented behaviour and
prints these links when you have Bash deny rules, so you know what to verify on your own Claude Code version:

- [#18613](https://github.com/anthropics/claude-code/issues/18613): deny rules that spell out flags (for example `rm -rf /`) are matched literally; reordered or long-form flags escaped. Reported as documented behaviour ("fragile"). `lintel probe` has a `flags` family for this.
- [#41559](https://github.com/anthropics/claude-code/issues/41559): a deny rule was reported not to apply inside a pipe or `&&` chain (for example after `xargs`). The current documentation describes per-sub-command matching, which Lintel implements.
- [#38119](https://github.com/anthropics/claude-code/issues/38119): a deny rule was reported not to apply to `rm` in a multi-line command that begins with comment lines. Lintel splits on newlines and ignores comments, and carries a `comment-lines` regression probe.

## Confidence tiers

| Tier | What it promises |
| --- | --- |
| `documented` | The variant is an example or explicit rule in the official documentation. |
| `derived` | The variant follows from documented matching rules (a wrapper that is not on the fixed list, a different program with the same effect) but is not named. |
| `reported` | A public issue describes it; behaviour may have changed. |
| `heuristic` | Plausible, but the documentation is silent about the detail that decides it. |

A finding means *"according to the documented model this call is weaker than your rule"*, not *"I ran it and it worked"*.
