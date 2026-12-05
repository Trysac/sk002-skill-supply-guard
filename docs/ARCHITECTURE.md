# Architecture

## Overview

`skill-supply-guard` (`sk002`) is a zero-dependency Rust command-line tool (binary `skill-supply-guard`). Audit a third-party SKILL.md folder before you install it. Looks for prompt injection, hidden text, environment and credential reads, network use next to local files, obfuscation and dangerous scripts. Returns an install, review or reject verdict with file and line evidence. Deterministic, offline, no dependencies (Rust, std only).

## Components

| Path | Role |
|---|---|
| `src/lib.rs` | Library root; declares the modules below so they are unit-tested and documented. |
| `src/main.rs` | Thin `skill-supply-guard` binary: parses arguments, calls the library and maps results to exit codes. |
| `src/scan.rs` | Static rules R01-R09. The scanner only reads bytes; it never executes or interprets content. |
| `src/sha256.rs` | Minimal SHA-256 so the tool needs no crates. |
| `tests/` | End-to-end tests that run the built binary over `testdata/` fixtures. |
| `testdata/` | Fixtures for unit and end-to-end tests. |
| `skill/` | Agent skill (`SKILL.md` and helper scripts) that wraps the CLI. |

The binary is a thin layer over the library crate, so every rule is unit-tested in process and the
end-to-end tests only check the command-line contract. Rules are identified as `SK002-Rnn`;
[rules.md](rules.md) lists them and [usage.md](usage.md) shows the commands, flags and exit codes.
