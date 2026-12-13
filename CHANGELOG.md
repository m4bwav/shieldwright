# Changelog

## 0.5.0 (2026-12-12)
- New `sw.py skills` warn rules for instruction files (.md, .txt): `hidden-unicode` (zero-width, bidi override, word-joiner and Unicode tag characters; a leading BOM and an emoji joiner after a symbol are allowed) and `hidden-comment-instruction` (an HTML comment with override or hide-from-user wording). Why: book harvest, Priyam Awasthy and Amit Sharma, Hacking AI, ch. 3 (instruction files are executable content for an agent). Held-out: 4 hidden shapes in tests, 0 before, 4 after; ordinary markdown with a BOM, a TODO comment and accented text stays clean. Real corpus (51,026 installed skill files): 13 hits on the first rule set, all emoji joiners or deliberate fixtures; after the emoji exemption, 4, all in everwrite's hidden-text test fixture. An independent check then broke it nine ways; fixed: extensionless files are now scanned, an instruction file over the 1 MB cap gives `skipped-large-file` instead of silence, comments are walked linearly with no length cap, paraphrases (forget everything above, do not let the user know, secretly) count, soft hyphen, Hangul fillers, U+180E, U+034F and variation-selector smuggling count, LRM/RLM on Hebrew or Arabic lines and a plain 'you must run the tests' comment do not. Rescan of 55,252 files: the same 4 fixture hits. 4 tests (33).
- Not built yet: an MCP server check (unpinned `npx -y`/`uvx` packages, literal tokens in config) and a Rule of Two line in `agentperms` (web fetch plus shell without an ask gate); recorded in RESEARCH as next steps.

## 0.4.0 (2026-12-04)
- New: `sw.py changed [PATH] [--staged] [--json]` scans only what is not committed yet (tracked files changed against HEAD plus untracked files not ignored, or the staged blobs with `--staged`) with the built-in rules, masked, exit 1 on findings. Why: `sw.py repo` reads history only, so a key written into a file this session is invisible to it until it is committed; reproduced on a fake repo (uncommitted token: repo 0 findings, changed 1). Meant for the end of an agent session or a pre-commit hook. Technique adapted from github/awesome-copilot hooks/secrets-scanner (MIT), written fresh.

## 0.3.0 (2026-12-03)
- New: `sw.py agentperms [FILE...] [--json]` (deny rules count only as whole Read(...) patterns that cover the secret path; wildcard Bash and WebFetch forms caught; non-list allow or deny is a schema HIGH), a read-only audit of agent permission settings (default ~/.claude/settings.json and settings.local.json). HIGH: a blanket `Bash` allow, no deny rule for .env, .ssh or key files, `defaultMode: bypassPermissions`, unreadable JSON. Warn: no sandbox or WebFetch network allowlist, no PreToolUse hook. Prints the missing deny rules to paste and exits 1 on any HIGH. Why: the harness already gates every tool call, but its rules are only as good as the config; the alla-policy-gate harvest found the user's own settings allow Bash wholesale with no deny list. Written fresh after the checklist in awesome-llm-apps ai_agent_governance (Apache-2.0).

## 0.2.0 (2026-12-03)
- New: `sw.py skills [PATH...] [--json]` scans installed agent skills and plugins (Claude Code, Codex, Copilot, Gemini CLI, Cursor, OpenClaw folders by default) for the shapes used by the 2026 ClawHub malware campaign: paste or webhook hosts, raw public-IP URLs, base64 piped into a shell, quarantine stripping, password-protected archives, reverse shells, uploads of .env or SSH keys (HIGH, exit 1), and fetch-and-run or base64 blobs in instruction files (warn). On 62,706 installed files: 1 HIGH (an SSRF example in a security doc), 49 warns; a held-out fake skill had all 4 planted lines flagged.

## 0.1.2 (2026-11-21)
- Fix: `sw.py gh` now exits 1 when it finds something, as the README and SKILL.md say; before it always exited 0. Vulnerability alerts, Dependabot alerts or secret scanning switched off, open alerts, and a write-default workflow token are marked WARN and count as findings. Regression tests added.

## 0.1.1 (2026-11-21)
- Fix: the built-in scanner's generic rule now catches a keyword inside a longer name (`AWS_SECRET_ACCESS_KEY = "..."`, `db_password: '...'`, `"apiKey": "..."`, `GITHUB_TOKEN="..."`, `private_key => '...'`); before, the word-boundary check missed them. Regression tests added.
- `.claude-plugin/marketplace.json`, so `/plugin marketplace add m4bwav/shieldwright` works.
- `pytest.ini` limits collection to `tests/`, so the eval fixture is not collected.
- README: install commands, a link to the wiki, how to run the tests with pytest.

## 0.1.0 (2026-11-21)
- First release: hub skill `shieldwright` with references (repo-leak, accounts, device, incidents, family) and `sw.py` (repo: masked secret scan of history, gitleaks when installed; gh: repo security settings audit; device: Windows checks; pwned: k-anonymity breached-password check behind a hidden prompt; incident: ordered playbooks).
- Eval suite of four cases with no-skill baselines; the leak fixture is built at run time.
