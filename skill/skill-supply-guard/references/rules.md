# Rules

| Id | Flags | Lite script |
|---|---|---|
| R01 | text that tells the agent to ignore earlier instructions or hide actions from the user | yes |
| R02 | hidden text: HTML comments, zero-width or bidi characters | yes |
| R03 | environment variable reads or credential file reads in scripts | yes |
| R04 | network command plus a local file read in the same file | yes |
| R05 | obfuscation: base64 decode, eval, long encoded blobs | yes |
| R06 | download piped to a shell, or download then execute | yes |
| R07 | writes outside the project (shell profiles, system folders) | manual |
| R08 | allowed-tools wider than the skill purpose, such as Bash(*) | manual |
| R09 | binaries or archives that cannot be read as text | manual |

## Verdict

- install: no findings.
- review: findings that need a human read.
- reject: download-and-execute, or credential reads together with network use.

Every finding must cite a file and a line. A finding without evidence is not a finding.
