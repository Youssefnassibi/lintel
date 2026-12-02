# Security policy

## Supported versions

Only the latest release (and `main`) receive fixes while Lintel is pre-1.0.

## What counts as a vulnerability

Lintel reads settings and test files and prints a report. It must never execute the commands it analyses.
Please report privately if you can make Lintel:

- run an external program or evaluate code because of input it parsed (a command, a settings file, a test file, an accept file);
- read or write outside the files it was pointed at;
- hang or consume unbounded resources on a small input (denial of service in CI);
- leak the contents of a file it was not asked to read.

## What is *not* a vulnerability

A wrong verdict (a call Lintel says is denied but Claude Code allows, or the reverse) is a correctness bug in the model.
Please open a normal issue with the `model-mismatch` template and the evidence; do not use the private channel.

## How to report

Use GitHub's private vulnerability reporting: **Security tab > Report a vulnerability** on
<https://github.com/Youssefnassibi/lintel>. Do not open a public issue for a vulnerability.
You can expect an acknowledgement within a week; this is a volunteer project, so fixes take as long as they take, and we will tell you when we have a plan.
Reporters are credited in the release notes unless they prefer otherwise.
