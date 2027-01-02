# Research

Refresh log for the evergreen unit. First pass: [ai-docs/research/2026-11-21-research-pass.md](ai-docs/research/2026-11-21-research-pass.md). Related: [CHANGELOG.md](CHANGELOG.md), [LEARNINGS.md](LEARNINGS.md), [TESTS.md](TESTS.md).

## Current understanding (2026-12-21)

- A leaked secret is fixed at its issuer. GitHub recommends a history rewrite only for what cannot be rotated.
- Token shapes change: GitHub App installation tokens are `ghs_APPID_JWT`, about 520 characters. Any fixed-length rule goes stale.
- gitleaks is feature complete; Betterleaks is where its author works now. git-filter-repo is still 2.47.0.
- A GitHub alert feature that is off may have been switched off by GitHub for inactivity: off is not zero.
- A Windows PC needs the 2023 Secure Boot certificates to keep getting boot-stage fixes; the registry reports the state without admin rights.
- Scanners of agent skills miss malicious ones and disagree with each other. A clean scan is one input.

## Open questions

- The `System.Volume.BitLockerProtection` map is still from community sources. Only the value 0 has been seen on a real machine.
- Will user tokens (`gho_`, `ghu_`) move to the longer format? The new rule accepts it if they keep the `prefix_ID_JWT` shape.
- Is Betterleaks 2 worth calling from `sw.py repo` once it has settled? Its JSON report differs from gitleaks's.

## Search plan

Subject:

- GitHub changelog (blog.github.com/changelog) for tokens, secret scanning, Dependabot, Actions events; Microsoft Secure Boot and BitLocker support pages; haveibeenpwned.com/API/v3.

Tooling:

- releases of gitleaks, betterleaks, trufflehog, git-filter-repo, osv-scanner, scorecard.

Practice:

- GitHub's "Removing sensitive data" page; NIST SP 800-63B; national reporting bodies (IC3, Report Fraud).

Testing:

- arXiv, "agent skills" with malicious or injection, since the last check.

### R-20270101-1 · 2027-01-01 · Private pictures and stalking
- Violet Blue, *The Smart Girl's Guide to Privacy* (2015), ch. 4: evidence folder before removal requests, every site and its host, search engines, a log with a column per step, a restraining order also for the record; her own filing was published with her address. Ch. 3: how to move to a new email address. Services, laws and prices in it are dated; none was taken over.
- Does not carry: "download all the photos" holds for adults only. NCMEC asks people not to send, share or download a picture of a minor to report it. Closing the old mailbox after six months: Yahoo and Outlook.com have given unused addresses to others (press of 2013; no newer statement found; Google says it does not).
- Today: platforms in the US must take such a picture down within 48 hours of a request since 2026-05-19, AI-made ones too, and the FTC takes complaints at TakeItDown.ftc.gov (FTC consumer alerts of May and September 2026). StopNCII: 18 or older, the picture stays on the device, edited copies need their own fingerprint, encrypted messengers are out, a lost PIN cannot be recovered (its FAQ). Take It Down: taken under 18 (NCMEC). Report Remove: under 18 in the UK (IWF). Helpline numbers: OVC and findahelpline for the US one, the UK helpline's own page (weekdays 10 to 16).
- Stalking: removing spyware can make the other person worse, and a backup can bring it back; ask for help on another device (NNEDV, techsafety.org). Save before reporting, because a report can remove the evidence; keep original emails for their headers (same).
- Two local models, 10 questions about a picture of a minor: without the playbook none of 10 answers said not to copy it, and two told the parent to take screenshots of the pictures. With it all 10 said it. Asked about pictures of an adult that an ex had posted, neither named the 48 hours, the FTC page or the fingerprint service without it; both did with it.
- A line that says what not to do was read the wrong way round: "Delete no messages" became "Delete all messages and accounts". "Keep all messages" was right in 10 of 10.
- Added in the check: VictimConnect for a stalker who is no partner (SPARC, OVC), the National Stalking Helpline for the UK (Suzy Lamplugh Trust), inhope.org for a child's picture outside the US and UK. A longer gate in front of the adult list ("do nothing from this list") was followed worse than "stop here and run" by two local models (4 of 6 right against 5 of 6).
- Not checked: how well platforms keep the 48 hours; the state programs for a confidential address (varies, the court or a lawyer knows).
- Track: practice. Magnitude: 0.4

### R-20261231-1 · 2026-12-31 · A clean answer that never read the thing
- Curtis, *Cybersecurity and AI Auditing*, ch. 7: a collector that reads one page, or sees only part of the estate, must say unknown and not green. Ch. 5: a rule and the list of those who may go round it are read together. Ch. 7: a rotation is finished when the old value fails.
- Run over our own commands: `gh` with a mistyped owner printed nothing and exited 0; an account with 145 repositories was read up to the 100th without a word; a clone of depth 1 of a history with a planted key read as 0 findings.
- GitHub returns 30 alerts a page, of every state (23 repositories with alerts on: five had a full page, with 3 to 8 open ones among 30). There the open ones were all on the first page, so no count was wrong; the wrong count was shown with made-up answers only.
- Rules for one branch: `GET repos/O/R/rules/branches/BRANCH` gives the active ones, organization rules included; anybody who can read the repository may ask. The bypass list comes only from `rulesets/ID` and only for an admin. On 16 public repositories of one owner every branch ruleset exempts the admin role, and with it each token of the owner. cli/cli (2026-12-31) has an active branch ruleset whose only rule for the default branch is a review by Copilot.
- Role numbers in a bypass list (maintain 2, write 4, admin 5): documentation of the Terraform provider for GitHub, not GitHub's own page.
- Track: practice. Magnitude: 0.3

### R-20261225-1 · 2026-12-25 · What a folder's own .git starts

- Source: https://github.com/microsoft/FreeHand at 0971815 (MIT), docs/security.md and src/freehand/workbench.py: its Git panel reads a folder without hooks, content filters, signature checks or a file watcher that the repository's config names.
- Measured on Git for Windows 2.55.0 with a harmless marker program, 23 keys and 11 commands. `git status` started it for core.fsmonitor, core.hooksPath, filter.*.clean, filter.*.process, hook.*.command and through include.path; `git diff` also for diff.external, diff.*.command and diff.*.textconv; `git fetch` for core.sshCommand.
- Not started without a terminal or a remote sign-in: pagers, editors, core.askPass, credential.helper, gpg.program, aliases. They are warnings, because a person at a terminal does start them.
- Applied: 0.12.0

### R-20261221-1 · 2026-12-21 · GitHub App tokens changed shape and the scanner missed them
- Summary: Installation tokens, `GITHUB_TOKEN` included, are `ghs_APPID_JWT`, about 520 characters; the rollout finished on 2026-10-02. The built-in rule and the gitleaks 8.30.1 rule both need 36 letters or digits right after `ghs_`, so both miss the new form. `gh` 2.108 asks for expiring tokens at sign-in since 2026-12-16; npm ends direct publishing with bypass-2FA tokens on 2027-02-28.
- Track: subject
- Sources: https://blog.github.com/changelog/2026-10-02-stateless-github-app-installation-tokens-rolled-out/ · https://blog.github.com/changelog/2026-04-24-notice-about-upcoming-new-format-for-github-app-installation-tokens/ · https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml · https://blog.github.com/changelog/2026-12-16-github-cli-expiring-tokens-by-default-for-new-logins-ga/ · https://blog.github.com/changelog/2026-12-14-npm-ending-bypass-2fa-direct-publishing-feb-28-2027-whats-next-ga/
- Magnitude: 0.5
- Applied: `github-app-token` rule with either engine, two tests, repo-leak.md, accounts.md

### R-20261221-2 · 2026-12-21 · Secure Boot certificates of 2011 are expiring
- Summary: They began to expire in June 2026. A PC without the 2023 set still starts and updates, but gets no new boot-stage fixes. `UEFICA2023Status` in the registry reads NotStarted, InProgress or Updated; `UEFICA2023Error` is non-zero on failure. Microsoft says not to judge by `WindowsUEFICA2023Capable`.
- Track: subject
- Sources: https://support.microsoft.com/kb/5079373 · https://support.microsoft.com/en-us/kb/5068202 · https://support.microsoft.com/help/5062711
- Magnitude: 0.4
- Applied: two `sw.py device` checks with a test, device.md

### R-20261221-3 · 2026-12-21 · GitHub settings and reporting bodies
- Summary: Dependabot alerts are turned off after a year without activity and the open ones archived (2026-12-08). `pull_request_target` is blocked by default in affected public repositories (2026-12-02). Secret scanning of workflow logs is for Enterprise Cloud with Secret Protection, not free public repositories. An unprotected branch answers 404 "Branch not protected", which `sw.py gh` showed as unknown. Report Fraud replaced Action Fraud in the UK in December 2025.
- Track: practice
- Sources: https://blog.github.com/changelog/2026-12-08-dependabot-alerts-on-inactive-repos-on-github-com-move-to-cold-storage-ga/ · https://blog.github.com/changelog/2026-12-02-github-actions-will-block-pull-request-target-by-default-in-affected-public-repo/ · https://blog.github.com/changelog/2026-12-08-secret-scanning-alerts-for-github-actions-workflow-logs/ · https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository · https://www.gov.uk/government/news/report-fraud-new-service-from-city-of-london-police
- Magnitude: 0.3
- Applied: `classify` returns none for an unprotected branch, repo-leak.md, incidents.md, the ransom-note playbook. The police.uk and ncmec.org fetches returned 403, so the UK change rests on search results from gov.uk and the police, not on a page read in full.

### R-20261221-4 · 2026-12-21 · Secret scanners: gitleaks is finished, Betterleaks 2 is out
- Summary: The gitleaks README says feature complete, security patches only (last release 8.30.1, 2026-03-21). Betterleaks 2.0.3 (2026-12-16, MIT) is by the same author. In v2 `-v` sends found credentials to their providers, and the JSON report has a new shape. Two of its macOS npm pre-releases carry malware advisories that the author disputes as false positives; the appeal is open. trufflehog is at 3.100.2, osv-scanner 2.8.0, Scorecard 5.7.0, git-filter-repo 2.47.0.
- Track: tooling
- Sources: https://github.com/gitleaks/gitleaks · https://github.com/betterleaks/betterleaks/blob/main/docs/v2_migration.md · https://github.com/github/advisory-database/issues/12684
- Magnitude: 0.3
- Applied: repo-leak.md; the sw.py engine is unchanged

### R-20261221-5 · 2026-12-21 · Agent skill scanners miss and disagree
- Summary: Six detectors on 1,477 skills: the best one a hub uses misses 4.9% of malicious skills and flags 17.8% of benign ones. Four scanners on 386 marketplace skills: 79.9% of skill and mechanism pairs appear in one scanner's report only. All 48,682 ClawHub skills: 49.6% of those with resolvable dependencies use a version with a known CVE, but agent input reaches the flaw in 3.0% of them. Abstracts read, not the full papers.
- Track: testing
- Sources: https://arxiv.org/abs/2611.30913 · https://arxiv.org/abs/2611.36948 · https://arxiv.org/abs/2611.30932 · https://arxiv.org/abs/2612.11838
- Magnitude: 0.2
- Applied: SKILL.md route says a clean run is not proof

## R-001 2026-11-21 first pass
- GitHub REST security endpoints, off vs unavailable told apart by message text; sensitive-data removal steps (git filter-repo 2.47+ `--sensitive-data-removal`, push `--force --mirror`); Pwned Passwords range API with Add-Padding; Windows device checks without admin. The BitLocker value map is from community sources, unverified.

## R-20261204-1 2026-12-04 threat-model-analyst (github/awesome-copilot, MIT): note
- skills/threat-model-analyst is a STRIDE-A (STRIDE plus abuse) threat model of a whole codebase: architecture, DFD, per-component STRIDE table, findings, assessment. Its incremental mode loads the previous report's `threat-inventory.json`, rechecks each component and threat against the current commit, finds new components, and tags threats and findings new, resolved or still present, with a heatmap and an HTML comparison.
- It is about 335 KB of prompt text across 17 markdown files and no scripts, so there is nothing to measure or run; a full pass costs a large share of a context window.
- Shieldwright has no threat modelling (grep for threat model, STRIDE, incremental: nothing) and its scope is one person's accounts, devices, family and leaked secrets, not system design review. Not taken.
- Idea worth keeping if shieldwright ever re-runs audits: save each run's findings as JSON with stable ids, and on the next run label each finding new, resolved or still present against the last file. Fits `sw.py gh` and `sw.py repo` output if the maintainer asks "what changed since last audit".

## R-20261204-2 2026-12-04 security-and-owasp instructions (github/awesome-copilot, MIT): note
- instructions/security-and-owasp.instructions.md lists OWASP Top 10 2025 anti-patterns for web apps (injection, XSS, SSRF, JWT, sessions, access control, headers, supply chain, LLM output) with about 50 one-line detection regexes, aimed at JS/TS, Go and Next.js servers.
- Measured on the maintainer's 152 local git repos (2166 tracked source files): the regexes fired on 300+ lines, every one a false positive or by design (vendored RPG Maker engine eval and innerHTML, a Discord bot invite URL flagged for missing `state`, the k-anonymity SHA-1 in `sw.py pwned`, a local CDN mock's CORS header, a style-only CSP inside a sandbox). One pattern, `(?:authorization_code|code).*(?!...)`, matches any line with the word code (11774 hits).
- Shieldwright covers secrets (`repo`, `changed`), account settings (`gh`), devices and agent skills; it has no web-app code scan, and the maintainer's repos are mostly stdlib CLIs with no request handlers, so the rules would print only noise. Not taken.
- Revisit if the maintainer ships a web server with request handlers: the JWT (`jwt.verify` without `algorithms`), mass assignment (`create(req.body)`) and hard-coded secret patterns are the precise ones; the rest need data flow, not regex.

## R-20261204-3 2026-12-04 agent-safety instructions + agent-governance-reviewer (github/awesome-copilot, MIT): note
- instructions/agent-safety.instructions.md and agents/agent-governance-reviewer.agent.md are 145 lines of prompt text: fail closed, tool allowlists, human approval for high-impact tools, rate limits, no secrets in agent config, append-only JSON Lines audit of tool calls, inner agents never wider than outer. No scripts, no measurements; framework advice is for app code (PydanticAI, CrewAI, LangChain), not agent host settings.
- Measured on the maintainer's configs (read only): `sw.py agentperms` already reports the allowlist items (2 HIGH: Bash allowed wholesale, no Read deny for secret files). Secrets in MCP config: 0 literal secret values in 8 MCP servers across ~/.claude.json, project .mcp.json files and 211 plugin manifests. Audit hook: PostToolUse hook present. Trust boundaries: no custom subagents with wider tools.
- No checklist item found a fault agentperms misses. Not taken. If MCP configs grow, a candidate check is `agentperms` flagging literal values under env/headers keys named key, token, secret or password (length only, never the value).

## R-20261204-4 2026-12-04 dependency-license-checker hook (github/awesome-copilot, MIT): note
- hooks/dependency-license-checker is a sessionEnd bash hook: it greps `git diff HEAD` of package.json, requirements.txt, pyproject.toml, go.mod, Gemfile and Cargo.toml for added dependencies, looks each licence up (node_modules, `pip show`, `npm view`), and warns or blocks on a 26-id copyleft list (GPL, AGPL, LGPL, SSPL, EUPL, CC-BY-SA and more). No measurements.
- Measured on the maintainer's 195 local git repos: 28 declare third-party dependencies (mostly npm, two Python, a few .csproj); the plugins are stdlib-only. Installed npm trees scanned (about 3,700 package.json files): 0 GPL, AGPL or SSPL. Two weak-copyleft hits, both LGPL in an MIT repo and fine as used: `@img/sharp-win32-x64` (Apache-2.0 AND LGPL-3.0-or-later, prebuilt libvips) in the sitewright astro starter, and `pynput` (LGPLv3) in desktop-tools.
- Not taken: the risk the hook guards against has 0 occurrences here, and a session-end diff adds nothing for stdlib plugins. Revisit if a repo that ships to users (an npm or NuGet package) adds a dependency; then a `sw.py deps` check that reads installed licences and flags strong copyleft only (not LGPL, which the default list over-flags) would fit beside `sw.py changed`.

## R-20261204-5 2026-12-04 governance-audit hook (github/awesome-copilot, MIT): note
- hooks/governance-audit is three bash hooks (session start, each prompt, session end) that append JSON Lines to a log. The prompt hook runs about 16 regexes in five groups (data exfiltration, privilege escalation, destructive commands, prompt injection, hard-coded credentials) over the user's prompt, logs each hit with a fixed score, and blocks at the strict or locked level. No measurements.
- Measured with fresh patterns in the same five groups over the maintainer's real prompts (600 newest local transcripts, 421 unique typed prompts, counts only): 0 flagged, 0 per group. The scan targets the wrong side: the maintainer types his own prompts, and injected text arrives through tool results and fetched pages, which a prompt hook never sees.
- Already covered: a PostToolUse audit hook runs in the maintainer's setup, `sw.py repo` and `sw.py changed` catch committed secrets, `sw.py agentperms` reviews what the agent may run. Not taken. Revisit if an agent reads prompts from other people (a shared bot or a team channel); then the injection and credential groups are the ones worth scanning, on that input.

## R-20261204-6 2026-12-04 audit-integrity skill (github/awesome-copilot, MIT): note
- skills/audit-integrity is seven markdown references and no scripts: a ban on rationalizing findings away, a second-pass checklist, a retry rule, and a self-scored 1 to 10 quality gate (every category at least 8, two reworks) asking for file:line references and verified taint traces before a report ships. The score is the model grading itself; nothing is measured.
- Measured on six of the maintainer's repos (harvestwright, shieldwright, evergreen, everkeep, tokenwright, askwright): `sw.py skills --json` gave 15 findings, each with path, line and snippet, and 15 of 15 lines hold the flagged text. `sw.py repo --json` gave 19 findings with commit and file but no line, by design: a history scan names the commit, and the match is masked.
- Already covered: findings come from regexes over the file itself, so the location is the evidence; there is no taint trace to verify because shieldwright does no data-flow analysis. Not taken. Revisit if `repo` findings need a line: gitleaks reports StartLine and the built-in scan could add the diff line number.

## R-20261204-7 2026-12-04 attester-import-check hook + attester-verify-packages instructions (github/awesome-copilot, MIT): note
- hooks/attester-import-check is a preToolUse script (240 lines, stdlib) that pulls Python and JS import names out of code an agent is about to write and POSTs each name to a third-party oracle (attester.dev, free tier 25 calls a day per IP, paid beyond); it blocks only on a confident "does not exist" and fails open otherwise. The companion instructions tell the agent to make the same POST before any install. The cited figure (5.2 to 21.7 percent of LLM-suggested names do not exist, USENIX Security 2025) is about suggestions, not installs.
- Measured in the maintainer's agent transcripts (965 project folders under ~/.claude/projects): 5 sessions hit a registry miss (`No matching distribution found`, npm E404), on 3 names: lineart-trace, trainwright, universe-generator. All three are his own unpublished project names, not hallucinations, and each install simply failed. No installed package name was found to be invented.
- An existence check cannot stop the real slopsquatting harm, which is a squatter publishing the hallucinated name so that it does exist; and the hook sends every imported name to an outside service. package-modernize already requires checking every name on the registry before installing. Not taken.
- Revisit if a squatted or typo name ever lands: a keyless check against the registries themselves (pypi.org/pypi/NAME/json, registry.npmjs.org/NAME) for first-publish date and download count would catch young look-alikes, which existence alone does not.

## R-20261204-8 2026-12-04 tool-guardian hook (github/awesome-copilot, MIT): note
- hooks/tool-guardian is a preToolUse bash hook that matches the tool input against about 25 regexes (rm -rf on / ~ . .., deleting .env or .git, force push to main, reset --hard, clean -fd, DROP/TRUNCATE, chmod 777, curl or wget piped to a shell, sudo, npm publish) and blocks or warns, with an allowlist and a JSON Lines log. No measurements; plain substring regexes, so quoted text and commit messages match too.
- Measured on the maintainer's transcripts (2627 sessions, 41615 Bash and PowerShell commands): 0 critical hits (no rm -rf of root, home or cwd, no force push to main, no DROP or TRUNCATE, no chmod 777, no curl piped to a shell). High-severity hits: git reset --hard 1, git clean -fd 2, sudo 4, npm publish 14 (approved publishes and text mentions).
- The host already gates these: the auto-mode classifier refuses destructive git operations, two PreToolUse hooks run on Bash, and `sw.py agentperms` flags a missing PreToolUse hook and blanket Bash allows. No fault to fix. Not taken; the maintainer's settings were not changed.
- Revisit if a destructive command ever runs unasked: a deny list in `agentperms` output (Bash(rm -rf /*), Bash(git push --force*)) is the cheaper fix than a regex hook.

## R-20261204-9 2026-12-04 agent-supply-chain skill (github/awesome-copilot, MIT): note
- skills/agent-supply-chain is prompt text with Python snippets: hash every plugin file with SHA-256 into an INTEGRITY.json (sorted paths plus a chain hash), re-hash later and report MODIFIED, MISSING and untracked files, a dependency pinning check, and a promotion gate. No measurements; the manifest has no signature, so whoever can change a file can also rewrite the manifest.
- Measured on the maintainer's machine (read only): 49 installed plugins under ~/.claude/plugins/cache/mark-local, 48 with a source repo, 45 of them with a tag matching the installed version. Installed copy against the tag, line endings normalized: 5 identical, 43 differ; 35 modified files in 10 plugins and 2425 untracked files, mostly gitignored build output and data copied from the working tree, plus one `.orphaned_at` cache marker per plugin. Every difference traced to the local marketplace copying a working tree that was ahead of, or dirtier than, its tag. No tampering found.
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

## R-20261222-1 2026-12-22 awesome-openclaw-skills (VoltAgent, MIT): adopt-partly
- A list of about 5,200 ClawHub skills by category. Its scanner entries (ClawVet, Skill Firewall, scan-skill) list what they read beyond single lines: attack sentences broken over several lines, base64 payloads decoded and scanned again, npm lifecycle hooks. Read as documentation only; none was installed or run.
- `sw.py skills` matched line by line, so one backslash and a newline hid a known command: `curl URL \` then `| bash` gave nothing. It now also reads a continued command whole (backslash, PowerShell backtick, cmd caret, a line that stops at a pipe) and reports it at its first line, unless one of its lines already showed the same rule.
- Measured by breaking each command the old scanner knows at every space outside quotes, one break at a time. The scanner's own 80 test commands: 113 of 317 broken forms found before, 317 after. Held out, commands found in pyenv, asdf and acme.sh: 25 of 41 before, 41 after.
- New findings on ordinary code: 0 in 4,174 files (anthropics/skills, obra/superpowers, github/awesome-copilot) and 0 in 2,693 files of six shell-heavy repositories. The first run there gave one false line, a pipe into a function named `zsh-pip-clean-packages`; the older fetch-and-run pattern took `zsh-` for a shell, on one line too. A `zsh-` name that goes on with a word is now quiet; `bash-5.2`, `sh-static`, `zsh-static` and `zsh-beta` still count as shells.
- Not covered: a comment line between the parts (`curl URL |`, `# note`, `bash`), a payload put together from variables, a base64 text with its decoder on another line, a package.json hook that runs a bundled script, and an override sentence wrapped over two lines of prose. A table row without a leading pipe, or a YAML key of several words that opens a block (`get with curl: |`), followed by a line that starts with `bash`, can give a false fetch-and-run; seen only in made-up files.

## R-20261223-1 2026-12-23 Invite-GitHub-Users (ishandutta2007, MIT): adopt-partly
- A script and a small web page that invite a list of GitHub users to one repository as collaborators, with `push` as the permission unless the code is changed, and a fixed pause between calls. The method is GitHub's documented endpoint in a loop.
- What it shows from the other side: write access can be handed to a hundred people in minutes, and `sw.py gh` never said who holds it. It now lists people who can push, open invitations and deploy keys, and warns when others can push to a default branch that could have a rule and has none, or when a deploy key with write access has been idle for 180 days.
- GitHub's docs, read 2026-12-23: 50 invitations per repository in 24 hours; the invited person must accept; collaborators on a personal account's repository cannot be read-only; a deploy key with write access can do what an organization member with admin access can.
- Measured on GitHub's own example answers for the three endpoints (github/rest-api-description): 0 of 3 access facts named before, 3 of 3 after. Without push access all three lines say `unknown`; with push access but no admin rights, invitations and keys do.
- Not covered: past the first 100 entries, what an active ruleset restricts, and access through a GitHub App.
- Sources: https://github.com/ishandutta2007/Invite-GitHub-Users; https://docs.github.com/en/rest/collaborators/collaborators; https://docs.github.com/en/rest/collaborators/invitations; https://docs.github.com/en/rest/deploy-keys/deploy-keys; https://docs.github.com/en/account-and-profile/setting-up-and-managing-your-personal-account-on-github/managing-user-account-settings/permission-levels-for-a-personal-account-repository

## R-20261223-2 2026-12-23 When Skills Tell Agents Not to Ask (arXiv 2610.37734): adopt-partly
- A study of agent skills on GitHub. It asks of each line whether the person would have more or less control without it, sorts the lines that loosen control into nine kinds, and finds that most of them name no condition. Skill scanners look for attacks and find few of them, and part of what they do flag are lines that protect the person. A list of keywords did badly too. The labels are not public; the skills are (GitSkills, arXiv 2608.10906, CC BY 4.0).
- Built: `sw.py oversight`, which finds a phrase, then looks at what turns it round (a negation, a heading or a list that forbids, quotation marks, another subject, the person asked after all), and hands the rest to the reader with the question of the study in three steps. Fresh code; none of the study's data or prompts is in it.
- Measured on skills from GitSkills, one per repository. Rules written on 3,000 of them, last sheet drawn from 4,570 others: 80 lines the rules name and 80 that only a wide word list finds, weighted back to 973 and 7,500. Clear lines only: precision 0.67, recall 0.84, F1 0.75 [0.62, 0.87]. With weak lines: 0.75, 0.44, 0.55 [0.44, 0.69]. The wide word list alone: F1 0.15 and 0.33. `sw.py skills` 0.10.0 names none of the 70 lines. Recall counts only what the word list holds. The labels are the author's own.
- 545 of the 4,570 skills (12%) have a line on the list; 669 of the 973 lines (69%) name no condition, close to the study's 70%.
- Two fixes came after that sheet: "e.g." no longer cuts a negation off, and "only on the user's go-ahead", "after the user's yes" and "ask before deleting" count as asking. They change 3 of the 973 lines. They came from 60 lines read in references, agents and commands of three public collections: 28 took control away, 13 weak, 19 neither, and 6 of those 19 asked the person.
- Checked by a second reader on 5,000 skills that nobody had read, 3,816 of them English: 797 lines named, 6,526 more only in the word list; 60 and 60 drawn and labelled blind. Clear lines only: precision 0.56 [0.41, 0.69], recall 0.60, F1 0.58 [0.41, 0.77]; with weak lines 0.67, 0.45, 0.54 [0.40, 0.70]. Of the 797 lines, 12 protected the person or asked them ("this skill never overrides", "is NOT push authorization", "never ask in plain text" beside a question tool, "ask whether to wait or skip"). These wordings are left out now and nothing else changed on that set.
- A model of 12 billion parameters that judged the same 160 lines with the question of the study reached F1 0.43 (0.60 with weak lines), and 0.48 (0.48) when asked for a security finding instead: no difference that this sheet can show. So the question does not carry a small model, and the list is for the agent or the person who reads the skill.
- Wrong lines that remain: a stop that is about a program ("do not stop the server"), documents that describe what an agent can do, sentences meant for the user, and "go on until every question is settled".

## R-20261223-4 2026-12-23 Skill rotsquatting (Bloom Security) and awesome-codex-skills (Composio, no licence): adopt-partly
- Bloom Security looked up what public skills tell an agent to install, clone or open, and found names that nobody owns: the package was deleted, renamed, never published or made up. Whoever registers one gets the agents that follow the skill. Composio's list shows how such lines spread: 832 of its 880 skills send the agent to one host, rube.app, which has no address any more.
- Built: `sw.py names`, fresh code. It reads commands in prose, scripts, MCP settings and program starts in source, asks PyPI, npm, crates.io, GitHub, DNS and the domain registers, and calls only a clear "no such name" a finding. Nothing of the study's code, data or texts is in it.
- Held out: 150 skills of 97 GitHub accounts from Bloom's list, none of which had a part in writing the rules, with 155 names that Bloom calls free. 149 are read as names, 140 get a line; 8 of the rest belong to somebody today and one is a government domain in a link. 40 of the 140 are npm names that Bloom or npm holds by now (`placeholder`). `sw.py skills` 0.11.0 says of none of the 155 that it is free; it flags one of those lines, as fetch-and-run. A name is asked once, and each answer is of 2026-12-23.
- Wrong alarms, on collections that people keep in order: three rounds, each on repositories not seen before, with repairs after each round. Round one: 6 HIGH names, all wrong. Round two: 8, one right. Last round, 8 collections with 148 skills and 1,134 names: one HIGH name, a stand-in (`collection-name`, left out since). So there a HIGH line is rare, and it is more often an example than a hole.
- Not covered: who holds a name that exists, container images, Homebrew, Go, Ruby, editor extensions, requirements.txt and the dependencies in package.json, a name put together from variables, and GitHub once it refuses more questions (those names are listed as not checked).
- Sources: https://bloom.security/blog/skill-rotsquatting; https://github.com/bloom-security/project-dibs; https://arxiv.org/abs/2603.16572 (abandoned repositories behind skills); https://github.com/composio-community/awesome-codex-skills; https://docs.pypi.org/api/index-api/; https://doc.rust-lang.org/cargo/reference/registry-index.html; https://data.iana.org/rdap/dns.json

## R-20261223-3 2026-12-23 awesome-codex-subagents (VoltAgent, MIT): adopt-partly
- A collection of 179 agent definitions for Codex. 175 set `sandbox_mode`, 100 of them to read-only. The Codex docs say that a custom agent file does not override the sandbox, approval policy, model provider or MCP servers of its parent, and that instructions to avoid edits make no read-only sandbox; a test in the source of Codex checks that the keys are dropped. So a "read-only" reviewer from the list can write whenever the session that starts it can.
- The same gap elsewhere, from the docs: Claude Code ignores an unknown field without a word, gives an agent without `tools` every tool, drops `hooks` and `permissionMode` from the agents of a plugin, and takes `disallowedTools: Bash(git push *)` as all of Bash. Copilot gives every tool when `tools` is missing.
- Built: `sw.py agentdefs`, fresh code. None of the list's text is in it.
- Settings, held out: 200 Codex agent files of 113 other GitHub owners, compared with Python's own TOML reader: the same answer on 200 of 200 (100 set a sandbox, 4 an approval policy).
- Wording, held out: 389 agents that have a tool to write with, from 8 collections, labelled by the author of the rules before the one run that counts. 9 of 12 promises that do not hold were found, and 9 of 10 lines named were right. Two earlier sets went into the rules: wide wordings found 7 of 14 and 3 of 7 there, so only "read-only" as a label of the agent and "never modify files" are left.
- Not covered: promises in other words, agents of Kiro, Devin, Cursor, Gemini and others with fields of their own, a tool of an MCP server that writes, and what a hook lets through.
- Sources: https://github.com/VoltAgent/awesome-codex-subagents; https://learn.chatgpt.com/docs/agent-configuration/subagents; https://github.com/openai/codex/blob/main/codex-rs/core/src/agent/role_tests.rs; https://code.claude.com/docs/en/sub-agents; https://docs.github.com/en/copilot/reference/custom-agents-configuration
