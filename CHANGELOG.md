# Changelog

## Unreleased

- `sw.py skills` compares every Python cache with its source (code in `scripts/pycache.py`). HIGH `cache-differs`: Python runs `__pycache__/x.cpython-314.pyc` instead of `x.py` when the header fits, and anybody can write a fitting header. The source is compiled again by the Python that the cache is for, and the two are compared; nothing from a cache is run. New too: HIGH `code-without-source` (a `.pyc` alone, which Python imports) and warn `native-before-source` (`x.pyd` or `x.so` beside `x.py` goes first). Why: the scan stepped over `__pycache__` without a word, as seven public scanners did in the study that showed it (arXiv 2610.10612). Measured: 100 skills of other people with a planted cache, 0 found before and 100 now; 1,243 honest caches under the installed skills and 573 of Python's own library, none called false.
- The scan says what it did not read: `node_modules`, `.venv`, `.git`, programs and archives, files over 1 MB. It now reads `dist` and `build`, where an installed plugin often keeps what it runs, and scripts in Ruby, Perl, PHP, Lua, VBScript, fish, `.pyw`, `.jsx` and `.tsx`.
- Files with the same content are scanned once. Every version of a plugin brings the same files again: of 84,611 installed files 14,193 were different.

## 0.9.1 (2026-12-22)

- `sw.py --help` explains all 9 commands in one list. `optout` was missing from the old one.

## 0.9.0 (2026-12-22)
- `sw.py skills`: a run of variation selectors no longer stops the scan. It knows more spellings of reverse shells, decoded payloads and secret uploads (HIGH) and of fetch-and-run, and has four new warn rules: `persistence`, `destructive`, `override-instruction` and `look-alike-letters`. Loopback port checks are quiet. Why: another project's labelled fixtures crashed the scan and showed that it knew one spelling of most attacks.
- `sw.py skills` also reads `.mdc` and `.prompt` files, and exits 2 on a path that is not a folder. Why: both are agent instructions the scan never opened, and a typo looked like a clean result.

## 0.8.0 (2026-12-21)
- Fix: `sw.py repo` and `changed` find GitHub's current App installation token (`ghs_APPID_JWT`, `GITHUB_TOKEN` included) as `github-app-token`. Why: the rollout finished on 2026-10-02 and the old rule stopped at the underscore after the app id, so a leaked one was missed; gitleaks 8.30.1 has the same gap and is feature complete, so the check also runs beside gitleaks.
- `sw.py device` checks Secure Boot and whether the 2023 certificates are installed. Why: the 2011 certificates began to expire in June 2026, and a PC without the new set gets no more boot-stage fixes.
- Fix: `sw.py gh` reports an unprotected branch as `none`; it said `unknown`.
- UK reports go to Report Fraud, which replaced Action Fraud in December 2025 (Scotland: 101).
- repo-leak: GitHub's advice to leave history alone once a secret is rotated, stated first; gitleaks is feature complete and Betterleaks is its successor, with the changed meaning of `-v`; Dependabot alerts switched off by inactivity; the `pull_request_target` block. accounts: short-lived `gh` sign-ins, the npm bypass-2FA end date.
- SKILL.md: a clean `sw.py skills` run is not proof that a skill is safe. Why: in a November 2026 study of six detectors on 1,477 skills, the best one a hub uses still missed 4.9% of the malicious ones (arXiv 2611.30913).

## 0.7.0 (2026-12-20)
- New reference `privacy.md` and a route for people-search removal, doxxing, a stalker who found an address, and credit freezes: a scope question that picks where to start, a six-question compartment audit (true-name mail at home, forwarding to home, carrier number given out, one inbox for everything, app camera and microphone permission, home title), the removal procedure (masked email, biggest sources first, wait a week, only the fields shown, host and registrar escalation, verify by re-search, household, every six months), and reports before freezes (verify the freeze on a report, fraud alert numbers current, prescreen opt-out, children). New `sw.py optout FILE [--add SITE --status ...]`: a removal ledger the user keeps; lists sites due for a re-search (six months, or not removed after a week), exit 1 when any are due. 1 test (45). device.md: app camera and microphone permission on phones. Why: book harvest, Bazzell, *Extreme Privacy* (5th ed.), Intro and ch. 5, 9, 10, 16, 18, 25, 26; shieldwright had no privacy route. Not carried: made-up SSNs, alias ID, generated faces for site checks, disinformation naming real buildings. Mostly US-only; no service names, since the book's list dates fast.
- family.md: a household refusal script (take name and reason, answer nothing, call back on a saved number; a caller's badge number proves nothing), small-talk elicitation as profile building, and stricter rules after disasters or a death. Why: book harvest, Hadnagy, *Social Engineering* (2011), ch. 3 and 9; the book trusts caller-given ID numbers, this keeps the callback instead.

## 0.6.0 (2026-12-16)
- `sw.py repo` gains `client-env-secret`: a credential named behind a front-end public prefix (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `VUE_APP_`, `NUXT_PUBLIC_`, `EXPO_PUBLIC_`, `GATSBY_`) in tracked source, env and workflow files. Why: the build inlines such a variable into the JavaScript every visitor downloads, so the value is public even when no commit holds it and the history scan sees nothing. Names only; one line per name with file, line, framework and file count. Measured: the source app 0 to 1 line; a held-out Next.js app with an OpenAI key behind `NEXT_PUBLIC_` 0 to 1; on 54 public-prefix names in Next.js's own examples 5 flagged, 1 a real password and 4 vendor-public keys, so treat a line as a prompt to check. Harvest of ishandutta2007/star-history-user (MIT), written fresh. 4 tests (44). An independent check agreed (0 to 1 on its own held-out app). Known limits it found, not fixed: an upper-case value glued to a name is printed as part of the name; a name holding a vendor word such as SENTRY or POSTHOG is excused even when it is a real secret; a tracked symlink to a pipe hangs the scan, as it did before this rule.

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
