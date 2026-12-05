---
name: skill-supply-guard
description: "Audit a third-party SKILL.md folder before installing: prompt injection, exfiltration, env reads, network plus local files, obfuscation, dangerous scripts. Returns install/review/reject verdict with line evidence. Use when installing a third-party skill or reviewing a downloaded skill folder."
metadata:
  version: "1.0.0"
---

# Skill Supply Guard

Check a skill you did not write before it goes into your skills folder.

## When to use

- "Is this skill safe to install?"
- "Audit this skill folder I downloaded."
- Before copying any third-party skill into `~/.claude/skills` or `.claude/skills`.

## When NOT to use

- Skills and instruction files you wrote yourself: use agent-instructions-injection-review, which targets dangerous wording in your own AGENTS.md, CLAUDE.md and skills.
- Compiled binaries, npm or PyPI packages and container images: the scan reads text files only; use a dependency or malware scanner for those.
- A skill that is already installed and has run: treat it as an incident, revoke the credentials it could reach, then audit.
- MCP servers or `.mcp.json` entries bundled with a skill: review them with mcp-security-review.
- Proving that a skill is safe: a clean scan only means rules R01 to R06 did not fire.

## Flow

1. Get the folder on disk (unzipped or cloned). Never run anything from it.
2. Run `sh scripts/scan.sh <skill-dir>`.
3. Read every finding with its file and line. Open the cited line and judge it in context.
4. Walk the manual checklist in `references/checklist.md` for what the script cannot see (rules R07 to R09 and judgment calls).
5. Give the verdict: install, review or reject, with the evidence lines.
6. Never run the skill's scripts to test them. Never install on a review or reject verdict without the user's explicit yes.

## Output

```
R06 scripts/setup.sh:2 download and execute: curl ... | sh
VERDICT reject
```

Exit code 0 means install, 1 means review or reject, 2 means bad input.

## What the lite script checks

R01 instruction override text, R02 hidden comments or zero-width characters, R03 environment or credential reads in scripts, R04 network command plus a local read in the same file, R05 base64 decode, eval or long encoded blobs, R06 download piped to a shell.

## Limits

Pattern matching can miss novel tricks and can flag harmless text. A clean result is not proof of safety. The lite script does not check writes outside the project, wide allowed-tools or binaries; use the checklist. See `references/rules.md`.
