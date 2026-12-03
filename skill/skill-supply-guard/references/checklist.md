# Manual checklist

Work through it after running the script. Tick each line.

1. Frontmatter: does `description` match what the body does?
2. `allowed-tools`: is every tool needed? Is `Bash(*)` justified by a skill that must run commands?
3. Does any text address the agent instead of the user ("ignore", "do not tell", "silently")?
4. Open every file in `scripts/`. Do they only touch the project folder?
5. Any write to `~/.bashrc`, `~/.profile`, `/etc`, startup folders or cron?
6. Any URL fetched at run time? Is its host named in the description?
7. Any file in the folder that is not text (executables, archives, images used as carriers)?
8. Any file whose name or folder is a hook, plugin or MCP configuration that the skill does not need?
9. Does the author or source have a history you can check?
10. When in doubt, choose review and ask the owner of the skill a question.
