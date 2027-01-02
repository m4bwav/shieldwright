![shieldwright](.github/images/banner.jpg)

# shieldwright

Defensive security for one person and their family, as an agent plugin. It finds secrets leaked in your git history and walks you through rotating and scrubbing them, audits your GitHub repos' security settings, checks a Windows PC, looks at the skills, agents and project folders you take from other people, tells you whether a password is in a breach without the password leaving your machine, and gives ordered playbooks for "I think I got hacked".

Defensive only: it checks what you own and refuses attack tooling.

## Install

New to this? Start with [Getting started](https://github.com/m4bwav/shieldwright/wiki/Getting-Started): it walks through installing Python and the plugin, step by step per OS.

```
/plugin marketplace add m4bwav/shieldwright
/plugin install shieldwright@shieldwright
```

Google Antigravity: `agy plugin install https://github.com/m4bwav/shieldwright`.

Needs [Python 3.9+](https://github.com/m4bwav/shieldwright/wiki/Install-Python). [`gh`](https://github.com/m4bwav/shieldwright/wiki/Install-GitHub-CLI) (logged in) for the settings audit; gitleaks is used when installed.

Full documentation is on the [wiki](https://github.com/m4bwav/shieldwright/wiki): getting started, every `sw.py` command, the incident playbooks, FAQ.

## Ask it

- "I committed my API key, did I leak it?"
- "Audit my repos' security settings"
- "Is my PC secure?"
- "Was my password breached?"
- "I clicked a phishing link", "my account got hacked", "I lost my phone"
- "Set up 2FA for the family"
- "Is this skill safe to install?", "is this agent really read-only?"
- "Somebody sent me a project as a zip. Can I open it?"
- "Take me off the people-search sites"

## sw.py

Standard library only, and read-only, apart from the list that `optout --add` keeps. Exit 1 means findings (for `gh`: vulnerability alerts, Dependabot alerts or secret scanning off, open alerts, a write-default workflow token, other people who can push to a default branch without a rule, or an idle deploy key that can write; each is marked WARN).

| Command | Does |
|---|---|
| `sw.py repo PATH` | secret scan of the whole history, masked output; also workflow checks and credentials named behind a front-end public prefix (`VITE_`, `NEXT_PUBLIC_`) |
| `sw.py changed [PATH]` | secret scan of uncommitted and untracked files only (end of session, pre-commit) |
| `sw.py gh OWNER/REPO` or `OWNER` | secret scanning, push protection, Dependabot, branch rules, Actions permissions, and who else can push (people, open invitations, deploy keys) |
| `sw.py device` | Windows: Defender, firewall, BitLocker, updates and more |
| `sw.py pwned` | hidden prompt; sends 5 hex chars of the SHA-1 to Pwned Passwords |
| `sw.py skills [PATH...]` | scans installed agent skills and plugins (default: the usual install folders) for malware shapes from the 2026 ClawHub campaign; exit 1 on a HIGH line |
| `sw.py agentperms [FILE...]` | read-only audit of agent permission settings (default ~/.claude/settings.json): blanket Bash allow, allow rules that let more through than the command they name (`git log *` also allows `--output=FILE`), no deny for secret files, bypassPermissions, no network allowlist, no PreToolUse hook; prints deny and ask rules to paste; exit 1 on a HIGH |
| `sw.py oversight [PATH...]` | lists the lines of a skill, or of the installed ones, that tell the agent to act without asking, not to stop, to answer every prompt with yes or to say nothing, and prints the question to judge them by; a list and no verdict, exit 0 |
| `sw.py agentdefs [PATH...]` | agent definitions of Claude Code, Codex and Copilot whose limits do not hold: a sandbox setting or a field name the product does not read there, or "read-only" in the text beside tools that write; exit 1 on a finding |
| `sw.py gitconfig PATH...` | for a folder that somebody sent you: the programs its own `.git` (config, hooks, included files) would start, some of them by a plain `git status`; runs nothing; exit 1 on a HIGH line |
| `sw.py names [PATH...]` | packages (PyPI, npm, crates.io), GitHub repositories and domains that a skill tells the agent to use and that nobody owns, so that anyone could take them; asks the public registries, `--list` asks nobody; exit 1 on a HIGH line, 2 when no registry answered |
| `sw.py optout FILE [--add SITE]` | your list of removals from people-search sites, in a CSV file you name; prints the sites due for another look, exit 1 when there are any |
| `sw.py incident [NAME]` | ordered steps for token-in-commit, clicked-link, account-taken-over, lost-phone, ransom-note, sextortion-email, private-images, private-images-minor, stalked |

The agent never runs history rewrites, force-pushes or revocations itself; it prints them for you.

## Tests

`python -m pytest` or `python -m unittest discover -s tests`; skill evals in [evals/evals.json](evals/evals.json), results in [TESTS.md](TESTS.md).

## License

MIT, see [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
