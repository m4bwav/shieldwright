# Repo leaks and GitHub settings

Checked 2026-11-21 against GitHub's "Removing sensitive data from a repository" page and live `gh api` calls.

## Find
- `SW repo PATH` scans every commit on every ref. With gitleaks installed (`winget install gitleaks`, MIT) it uses gitleaks with `--redact`; without it, a built-in regex floor (GitHub, AWS, OpenAI, Anthropic, Google, Slack, Stripe, npm tokens, private keys, quoted password/secret/token assignments). It also flags workflow files: unpinned third-party actions, `permissions: write-all`, `pull_request_target`.
- trufflehog (AGPL-3.0) can verify whether a found secret is still live; use it only as a separate binary the owner installs.
- `client-env-secret`: `SW repo` also reads the tracked source, env and workflow files as they are on disk for a credential named behind a front-end public prefix: `VITE_` (Vite), `NEXT_PUBLIC_` (Next.js), `REACT_APP_` (Create React App), `VUE_APP_` (Vue CLI), `NUXT_PUBLIC_`, `EXPO_PUBLIC_`, `GATSBY_`. The framework copies such a variable into the JavaScript bundle at build time, so the value is public with the site even when `.env` is ignored and no commit ever held it. The history scan cannot see that; the name can. Checked 2026-12-16 against the Vite guide ("`VITE_*` variables should not contain sensitive information") and the Next.js guide (inlined into the bundle sent to the browser).
  - Flagged whatever else the name says: `SECRET`, `PASSWORD`, `PASSWD`, `PRIVATE_KEY`, `SERVICE_ROLE`. Flagged unless the name also says the key is public by design: `TOKEN`, `PAT`, `API_KEY`, `ACCESS_KEY`, `AUTH_KEY`, `CREDENTIAL`. Public by design: anon, publishable, public, site key, Firebase, Mapbox, maps, PostHog, Sentry, captcha, analytics, search keys. Words are whole (`VITE_PASSWORDLESS` is clean), and a name that ends in a descriptor (`_URL`, `_ENDPOINT`, `_TTL`, `_HEADER`, `TOKEN_KEY`) is clean.
  - Names only: no value is read into the report. One line per name, at its first file and line, with the number of files that use it.
  - A bare `..._API_KEY` or `..._TOKEN` is flagged even when the vendor's key is meant for browsers (a CMS read key, a map embed key). Read the vendor's docs before acting; on 54 public-prefix names in Next.js's own example projects 5 were flagged and 4 of those were such keys.
  - Not checked: SvelteKit and Astro `PUBLIC_` (the bare prefix collides with ordinary constants), a custom Vite `envPrefix`, prose in README files, a bare `..._KEY`.
  - Fix: keep the credential on a server (an API route, a serverless function, a proxy) and let the page call that. If a build with the value was ever published, rotate it first: the old bundle stays in caches and on the pages branch. A workflow that passes a repository secret or variable into such a name publishes it on every deploy.

## Fix, in order
1. Rotate or revoke the secret at its issuer. Check the issuer's logs for use since the commit date. If rotation is done, rewriting history may not be needed.
2. Owner rewrites a fresh clone with git-filter-repo 2.47 or later (`pip install git-filter-repo`):
   - whole file: `git-filter-repo --sensitive-data-removal --invert-paths --path PATH` (one `--path` per old name)
   - strings: `git-filter-repo --sensitive-data-removal --replace-text ../passwords.txt`
3. Verify with `SW repo .` again.
4. Count touched PRs: `grep -c '^refs/pull/.*/head$' .git/filter-repo/changed-refs`. Stop if higher than expected: the next step cannot be undone.
5. `git push --force --mirror origin` (refs/pull failures are expected; other failures usually mean branch protection must be paused).
6. GitHub Support, with the repo, the PR count and the "First Changed Commit(s)", for cached views and PR refs.
7. Collaborators rebase, never merge, old branches. Forks and other clones cannot be cleaned: that is why step 1 matters.
8. Prevent: a gitleaks pre-commit hook, `.env` in `.gitignore`.

## Settings audit (`SW gh`)
Reports per repo: vulnerability alerts, Dependabot alerts (open count), secret scanning, branch protection, rulesets, default workflow token permission (warn on write), SHA pinning required.
- Free private repos: secret scanning and branch protection come back unavailable (need a paid plan or a public repo). Say so; do not tell the user to switch them on.
- Off but available: vulnerability alerts and Dependabot alerts (Settings, Code security), workflow token (Settings, Actions, General, read-only).
- Status code alone cannot tell off from unavailable; sw.py reads the message text.
