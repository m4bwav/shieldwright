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
