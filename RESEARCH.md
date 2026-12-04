# Research

Refresh log for the evergreen unit. First pass: [ai-docs/research/2026-11-21-research-pass.md](ai-docs/research/2026-11-21-research-pass.md).

## R-001 2026-11-21 first pass
- GitHub REST security endpoints, off vs unavailable told apart by message text; sensitive-data removal steps (git filter-repo 2.47+ `--sensitive-data-removal`, push `--force --mirror`); Pwned Passwords range API with Add-Padding; Windows device checks without admin. The BitLocker value map is from community sources, unverified.

## R-20261204-1 2026-12-04 threat-model-analyst (github/awesome-copilot, MIT): note
- skills/threat-model-analyst is a STRIDE-A (STRIDE plus abuse) threat model of a whole codebase: architecture, DFD, per-component STRIDE table, findings, assessment. Its incremental mode loads the previous report's `threat-inventory.json`, rechecks each component and threat against the current commit, finds new components, and tags threats and findings new, resolved or still present, with a heatmap and an HTML comparison.
- It is about 335 KB of prompt text across 17 markdown files and no scripts, so there is nothing to measure or run; a full pass costs a large share of a context window.
- Shieldwright has no threat modelling (grep for threat model, STRIDE, incremental: nothing) and its scope is one person's accounts, devices, family and leaked secrets, not system design review. Not taken.
- Idea worth keeping if shieldwright ever re-runs audits: save each run's findings as JSON with stable ids, and on the next run label each finding new, resolved or still present against the last file. Fits `sw.py gh` and `sw.py repo` output if Mark asks "what changed since last audit".
