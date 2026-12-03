# Usage

## Commands

```
skill-supply-guard audit <dir> [--format json|md] [--strict] [--allow-net]
skill-supply-guard --version | --help
```

`<dir>` must be a folder that contains a `SKILL.md`. Files are walked in lexical order, `.git` is skipped and symlinks are reported (R09) but never followed.

## Flags

| Flag | Effect |
|---|---|
| `--format json` or `md` | output format, default md |
| `--strict` | low findings (for example a lone network call) count toward the verdict |
| `--allow-net` | do not report R04; use for skills that legitimately call out |

## Scoring and verdict

Each finding has a weight: low 5, medium 15, high 40. The score is the sum, capped at 100. Low findings count only with `--strict`.

- score 0: install
- score below 60: review
- score 60 or more: reject

## JSON schema

```
{"tool":"skill-supply-guard","version":"1.0.0","verdict":"install|review|reject","score":N,
 "files":[{"path","bytes","sha256"}],
 "findings":[{"rule","severity","file","line","excerpt"}]}
```

Files are sorted by path and findings by file, line and rule, so two runs are byte-identical.

## Safety properties

The tool reads bytes and compares text. It does not execute, source or import anything from the audited folder, does not read environment variables and does not open network connections. Secret-looking values are masked in excerpts: first 4 characters plus `****`.

## Exit codes

0 install, 1 review or reject, 2 usage or input error (missing folder, no SKILL.md, bad flag).

## Related repositories

- u010-prompt-injection-guard detects injection in prompts and tool output at run time; sk002 audits a skill folder before install.
- u035-redteam-suite generates attacks against your own agent; sk002 inspects third-party skills statically.
- Auditing your own skills is out of scope here (sk003).
