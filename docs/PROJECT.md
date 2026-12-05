# Project record

## Objective

Audit a third-party SKILL.md folder before you install it. Looks for prompt injection, hidden text, environment and credential reads, network use next to local files, obfuscation and dangerous scripts. Returns an install, review or reject verdict with file and line evidence. Deterministic, offline, no dependencies (Rust, std only).

## Scope

- In scope: the commands documented in [README.md](../README.md) and [usage.md](usage.md), tested.
- Out of scope: anything that needs dependencies, network or code execution without an accepted ADR.

## Timeline

| Date | Event |
|---|---|
| 2026 | Repository created as a skill utility. |
| 2026-12-05 | Standard gate program, library split and central CI added (ADR 0002). |

## Effort metrics

Measured values only; a value that has not been measured stays "pending measurement".

| Metric | Value |
|---|---|
| Tokens (input / output) | pending measurement |
| Hours (human) | pending measurement |
| Cost (USD) | pending measurement |
