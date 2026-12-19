# Research

Refresh log for the evergreen unit. First pass: [ai-docs/research/2026-11-21-research-pass.md](ai-docs/research/2026-11-21-research-pass.md).

## R-001 2026-11-21 first pass
- GitHub REST security endpoints, off vs unavailable told apart by message text; sensitive-data removal steps (git filter-repo 2.47+ `--sensitive-data-removal`, push `--force --mirror`); Pwned Passwords range API with Add-Padding; Windows device checks without admin. The BitLocker value map is from community sources, unverified.

## R-20261204-1 2026-12-04 threat-model-analyst (github/awesome-copilot, MIT): note
- skills/threat-model-analyst is a STRIDE-A (STRIDE plus abuse) threat model of a whole codebase: architecture, DFD, per-component STRIDE table, findings, assessment. Its incremental mode loads the previous report's `threat-inventory.json`, rechecks each component and threat against the current commit, finds new components, and tags threats and findings new, resolved or still present, with a heatmap and an HTML comparison.
- It is about 335 KB of prompt text across 17 markdown files and no scripts, so there is nothing to measure or run; a full pass costs a large share of a context window.
- Shieldwright has no threat modelling (grep for threat model, STRIDE, incremental: nothing) and its scope is one person's accounts, devices, family and leaked secrets, not system design review. Not taken.
- Idea worth keeping if shieldwright ever re-runs audits: save each run's findings as JSON with stable ids, and on the next run label each finding new, resolved or still present against the last file. Fits `sw.py gh` and `sw.py repo` output if Mark asks "what changed since last audit".

## R-20261204-2 2026-12-04 security-and-owasp instructions (github/awesome-copilot, MIT): note
- instructions/security-and-owasp.instructions.md lists OWASP Top 10 2025 anti-patterns for web apps (injection, XSS, SSRF, JWT, sessions, access control, headers, supply chain, LLM output) with about 50 one-line detection regexes, aimed at JS/TS, Go and Next.js servers.
- Measured on Mark's 152 local git repos (2166 tracked source files): the regexes fired on 300+ lines, every one a false positive or by design (vendored RPG Maker engine eval and innerHTML, a Discord bot invite URL flagged for missing `state`, the k-anonymity SHA-1 in `sw.py pwned`, a local CDN mock's CORS header, a style-only CSP inside a sandbox). One pattern, `(?:authorization_code|code).*(?!...)`, matches any line with the word code (11774 hits).
- Shieldwright covers secrets (`repo`, `changed`), account settings (`gh`), devices and agent skills; it has no web-app code scan, and Mark's repos are mostly stdlib CLIs with no request handlers, so the rules would print only noise. Not taken.
- Revisit if Mark ships a web server with request handlers: the JWT (`jwt.verify` without `algorithms`), mass assignment (`create(req.body)`) and hard-coded secret patterns are the precise ones; the rest need data flow, not regex.

## R-20261204-3 2026-12-04 agent-safety instructions + agent-governance-reviewer (github/awesome-copilot, MIT): note
- instructions/agent-safety.instructions.md and agents/agent-governance-reviewer.agent.md are 145 lines of prompt text: fail closed, tool allowlists, human approval for high-impact tools, rate limits, no secrets in agent config, append-only JSON Lines audit of tool calls, inner agents never wider than outer. No scripts, no measurements; framework advice is for app code (PydanticAI, CrewAI, LangChain), not agent host settings.
- Measured on Mark's configs (read only): `sw.py agentperms` already reports the allowlist items (2 HIGH: Bash allowed wholesale, no Read deny for secret files). Secrets in MCP config: 0 literal secret values in 8 MCP servers across ~/.claude.json, project .mcp.json files and 211 plugin manifests. Audit hook: PostToolUse hook present. Trust boundaries: no custom subagents with wider tools.
- No checklist item found a fault agentperms misses. Not taken. If MCP configs grow, a candidate check is `agentperms` flagging literal values under env/headers keys named key, token, secret or password (length only, never the value).

## R-20261204-4 2026-12-04 dependency-license-checker hook (github/awesome-copilot, MIT): note
- hooks/dependency-license-checker is a sessionEnd bash hook: it greps `git diff HEAD` of package.json, requirements.txt, pyproject.toml, go.mod, Gemfile and Cargo.toml for added dependencies, looks each licence up (node_modules, `pip show`, `npm view`), and warns or blocks on a 26-id copyleft list (GPL, AGPL, LGPL, SSPL, EUPL, CC-BY-SA and more). No measurements.
- Measured on Mark's 195 local git repos: 28 declare third-party dependencies (mostly npm, two Python, a few .csproj); the plugins are stdlib-only. Installed npm trees scanned (about 3,700 package.json files): 0 GPL, AGPL or SSPL. Two weak-copyleft hits, both LGPL in an MIT repo and fine as used: `@img/sharp-win32-x64` (Apache-2.0 AND LGPL-3.0-or-later, prebuilt libvips) in the sitewright astro starter, and `pynput` (LGPLv3) in desktop-tools.
- Not taken: the risk the hook guards against has 0 occurrences here, and a session-end diff adds nothing for stdlib plugins. Revisit if a repo that ships to users (an npm or NuGet package) adds a dependency; then a `sw.py deps` check that reads installed licences and flags strong copyleft only (not LGPL, which the default list over-flags) would fit beside `sw.py changed`.

## R-20261204-5 2026-12-04 governance-audit hook (github/awesome-copilot, MIT): note
- hooks/governance-audit is three bash hooks (session start, each prompt, session end) that append JSON Lines to a log. The prompt hook runs about 16 regexes in five groups (data exfiltration, privilege escalation, destructive commands, prompt injection, hard-coded credentials) over the user's prompt, logs each hit with a fixed score, and blocks at the strict or locked level. No measurements.
- Measured with fresh patterns in the same five groups over Mark's real prompts (600 newest local transcripts, 421 unique typed prompts, counts only): 0 flagged, 0 per group. The scan targets the wrong side: Mark types his own prompts, and injected text arrives through tool results and fetched pages, which a prompt hook never sees.
- Already covered: a PostToolUse audit hook runs in Mark's setup, `sw.py repo` and `sw.py changed` catch committed secrets, `sw.py agentperms` reviews what the agent may run. Not taken. Revisit if an agent reads prompts from other people (a shared bot or a team channel); then the injection and credential groups are the ones worth scanning, on that input.

## R-20261204-6 2026-12-04 audit-integrity skill (github/awesome-copilot, MIT): note
- skills/audit-integrity is seven markdown references and no scripts: a ban on rationalizing findings away, a second-pass checklist, a retry rule, and a self-scored 1 to 10 quality gate (every category at least 8, two reworks) asking for file:line references and verified taint traces before a report ships. The score is the model grading itself; nothing is measured.
- Measured on six of Mark's repos (harvestwright, shieldwright, evergreen, everkeep, tokenwright, askwright): `sw.py skills --json` gave 15 findings, each with path, line and snippet, and 15 of 15 lines hold the flagged text. `sw.py repo --json` gave 19 findings with commit and file but no line, by design: a history scan names the commit, and the match is masked.
- Already covered: findings come from regexes over the file itself, so the location is the evidence; there is no taint trace to verify because shieldwright does no data-flow analysis. Not taken. Revisit if `repo` findings need a line: gitleaks reports StartLine and the built-in scan could add the diff line number.

## R-20261204-7 2026-12-04 attester-import-check hook + attester-verify-packages instructions (github/awesome-copilot, MIT): note
- hooks/attester-import-check is a preToolUse script (240 lines, stdlib) that pulls Python and JS import names out of code an agent is about to write and POSTs each name to a third-party oracle (attester.dev, free tier 25 calls a day per IP, paid beyond); it blocks only on a confident "does not exist" and fails open otherwise. The companion instructions tell the agent to make the same POST before any install. The cited figure (5.2 to 21.7 percent of LLM-suggested names do not exist, USENIX Security 2025) is about suggestions, not installs.
- Measured in Mark's agent transcripts (965 project folders under ~/.claude/projects): 5 sessions hit a registry miss (`No matching distribution found`, npm E404), on 3 names: lineart-trace, trainwright, universe-generator. All three are his own unpublished project names, not hallucinations, and each install simply failed. No installed package name was found to be invented.
- An existence check cannot stop the real slopsquatting harm, which is a squatter publishing the hallucinated name so that it does exist; and the hook sends every imported name to an outside service. package-modernize already requires checking every name on the registry before installing. Not taken.
- Revisit if a squatted or typo name ever lands: a keyless check against the registries themselves (pypi.org/pypi/NAME/json, registry.npmjs.org/NAME) for first-publish date and download count would catch young look-alikes, which existence alone does not.

## R-20261204-8 2026-12-04 tool-guardian hook (github/awesome-copilot, MIT): note
- hooks/tool-guardian is a preToolUse bash hook that matches the tool input against about 25 regexes (rm -rf on / ~ . .., deleting .env or .git, force push to main, reset --hard, clean -fd, DROP/TRUNCATE, chmod 777, curl or wget piped to a shell, sudo, npm publish) and blocks or warns, with an allowlist and a JSON Lines log. No measurements; plain substring regexes, so quoted text and commit messages match too.
- Measured on Mark's transcripts (2627 sessions, 41615 Bash and PowerShell commands): 0 critical hits (no rm -rf of root, home or cwd, no force push to main, no DROP or TRUNCATE, no chmod 777, no curl piped to a shell). High-severity hits: git reset --hard 1, git clean -fd 2, sudo 4, npm publish 14 (approved publishes and text mentions).
- The host already gates these: the auto-mode classifier refuses destructive git operations, two PreToolUse hooks run on Bash, and `sw.py agentperms` flags a missing PreToolUse hook and blanket Bash allows. No fault to fix. Not taken; Mark's settings were not changed.
- Revisit if a destructive command ever runs unasked: a deny list in `agentperms` output (Bash(rm -rf /*), Bash(git push --force*)) is the cheaper fix than a regex hook.

## R-20261204-9 2026-12-04 agent-supply-chain skill (github/awesome-copilot, MIT): note
- skills/agent-supply-chain is prompt text with Python snippets: hash every plugin file with SHA-256 into an INTEGRITY.json (sorted paths plus a chain hash), re-hash later and report MODIFIED, MISSING and untracked files, a dependency pinning check, and a promotion gate. No measurements; the manifest has no signature, so whoever can change a file can also rewrite the manifest.
- Measured on Mark's machine (read only): 49 installed plugins under ~/.claude/plugins/cache/mark-local, 48 with a source repo, 45 of them with a tag matching the installed version. Installed copy against the tag, line endings normalized: 5 identical, 43 differ; 35 modified files in 10 plugins and 2425 untracked files, mostly gitignored build output and data copied from the working tree, plus one `.orphaned_at` cache marker per plugin. Every difference traced to the local marketplace copying a working tree that was ahead of, or dirtier than, its tag. No tampering found.
- Not taken. The drift is real but it is a release-hygiene fault (a version shipped from an untagged tree), not a security one, and `sw.py skills` already scans installed plugins for malicious shapes. An unsigned manifest adds nothing against an attacker with write access.
- Revisit if plugins are ever installed from someone else's marketplace or a signed release flow exists: then a `sw.py drift` that compares installed copies with `git show <tag>:<path>` (the measure script did this in about 60 lines) would be worth shipping, or the check belongs in releasewright as "installed equals tag".

## 2026-12-12 book harvest: Hacking AI (Awasthy and Sharma)
- Built in 0.5.0: hidden text in instruction files (ch. 3).
- Next: `sw.py mcp` or an `agentperms` extension warning on MCP servers launched from unpinned packages (`npx -y pkg` or `uvx pkg` with no version), launch commands fetching from a non-registry URL, and literal credentials under key/token/secret names (report length only) (ch. 3).
- Next: Rule of Two in `agentperms`: HIGH when web fetch or browsing and Bash or network tools are all allowed with no ask gate; warn on external URLs or override wording in memory files (ch. 3).

## R-20261215-1 2026-12-15 open-grokbot (ishandutta2007, MIT): adopt-partly
- A self-hosted multi-agent chat stack (FastAPI, Postgres, Redis, a Docker sandbox per bot). Its compose file mounts the host's Docker socket into the backend, which also runs the LLM-driven Playwright browser outside the sandbox. Anything that steers that service can start a host-mounted container: root on the machine.
- `sw.py skills` printed nothing on it. Added two warn rules: `docker-socket-mount` (Docker or Podman socket bind mounts in compose, `-v` and `--mount` forms, the Windows `docker_engine` pipe; a `:ro` mount still exposes the API) and `privileged-container` (`privileged: true`, `--privileged`). Source: OWASP Docker Security Cheat Sheet, rule 1.
- Measured: the source repo, 0 to 1 warn line. Held out, docker/awesome-compose (39 compose files) plus OpenHands and watchtower docs: socket mounts flagged 0 of 3 before, 3 of 3 after; clean files flagged 0 of 39.
- Warn, not HIGH: Portainer, Traefik and watchtower need the socket by design. The point is that the user knows what they are trusting.

## R-20261216-1 2026-12-16 star-history-user (ishandutta2007, MIT): adopt-partly
- A Vue and Vite page that charts a GitHub user's stars over time. It reads a GitHub token from `import.meta.env.VITE_GITHUB_TOKEN`, its README tells the user to put a personal access token under that name, and its deploy workflow passes a repository variable of that name into the build. Vite inlines every `VITE_` variable into the bundle, so a token set that way is published with the page. Its own published bundle holds no token (the variable is unset, the authorised branch is compiled away), so nothing leaked there; the design leaks for whoever follows the README.
- `sw.py repo` could not see it: no commit holds a value. Added `client-env-secret`: a credential named behind a front-end public prefix in tracked source, env and workflow files (names only).
- Measured: the source repo, 0 to 1 line. Held out (family Next.js, other authors): a public app that reads an OpenAI key from a `NEXT_PUBLIC_` name, 0 to 1; the env files of Next.js's own examples (78 files, 54 distinct public-prefix names), 5 flagged: 1 broker password, 4 vendor keys that are public by design but do not say so in the name. The 9 other key-looking names there (publishable, public, site, search, Firebase, Segment) stayed clean.
- So it is a prompt to check, not proof: the output line says a vendor-public key is fine. Prior art: Datadog's static analysis rule `javascript-browser-security/public-env-secret` (Vite and Create React App names; read through a summarizer). A public code search found 356 example env files naming an OpenAI key behind `NEXT_PUBLIC_` (2026-12-16).
- Next: split the sure words (secret, password, private key) from the check-the-vendor words (token, API key) into two severities; SvelteKit and Astro `PUBLIC_` once a framework config file is detected.
- Next: a pass with the token rules over a build output folder (`dist`, `.next`, `build`). Such a folder is ignored, so `repo` and `changed` both skip it: a self-made repo with a fake token in an ignored `dist/app.js` gave 0 findings from each. That pass would catch the leak this rule only predicts.

### R-20261218-1 · 2026-12-18 · HelpBench: Assessing the Ability of LLMs to Provide Privacy, Safety, and Security Advice
- Summary: On 450 real user questions (account recovery, 2FA choices, suspected scams, abuser tracking) scored with per-question rubrics, 18 LLMs averaged 82% but one in ten answers scored under 65%, including harmful advice. For shieldwright: check model security advice against vendor primary docs for account-recovery and stalkerware questions, where wrong answers do real harm; HelpBench is a ready eval set.
- Track: subject
- Sources: https://arxiv.org/abs/2606.24819
- Magnitude: minor
- Applied: none (note from the institutions backfill, technique-harvest candidates/inst-2026-backfill-b1-keepers.json)

### R-20261219-1 · 2026-12-19 · A data-driven analysis of infostealer malware victims
- Summary: Privacy-preserving dataset of 170k infostealer victim logs: what is stolen (credentials, sessions, keys) and who is hit. For shieldwright: session cookies and saved browser passwords are the main loss; advise session revocation after infection.
- Track: subject
- Sources: https://doi.org/10.1016/j.cose.2026.105176
- Magnitude: minor
- Applied: none (note from the institutions backfill, technique-harvest candidates/inst-2026-backfill-b2-keepers.json)

### R-20261219-2 · 2026-12-19 · "Am I Just Dumb?": Applicability, Action and Verification in Consumer IoT Security Advice
- Summary: 168 sessions: generic advice to update IoT devices and change default passwords often did not apply and could not be verified. For shieldwright: give device-specific steps with a way to verify.
- Track: subject
- Sources: https://arxiv.org/abs/2608.25225
- Magnitude: minor
- Applied: none (note from the institutions backfill, technique-harvest candidates/inst-2026-backfill-b2-keepers.json)
