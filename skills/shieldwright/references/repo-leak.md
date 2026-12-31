# Repo leaks and GitHub settings

Checked 2026-11-21 against GitHub's "Removing sensitive data from a repository" page and live `gh api` calls.

## Find
- `SW repo PATH` scans every commit on every ref. With gitleaks installed (`winget install gitleaks`, MIT) it uses gitleaks with `--redact`; without it, a built-in regex floor (GitHub, AWS, OpenAI, Anthropic, Google, Slack, Stripe, npm tokens, private keys, quoted password/secret/token assignments). It also flags workflow files: unpinned third-party actions, `permissions: write-all`, `pull_request_target`. Since 2026-12-02 GitHub blocks `pull_request_target` runs in affected public repos unless an Actions event policy allows them; private repos are not covered, so the line still matters there.
- GitHub App installation tokens, the `GITHUB_TOKEN` of a workflow included, are `ghs_APPID_JWT` since the 2026 rollout: about 520 characters, with dots and underscores. A rule written for the 40-character form misses them, and gitleaks 8.30.1 has such a rule, so `SW repo` looks for the new form itself with either engine (`github-app-token`). They expire after an hour; one found in history points to a workflow or log that prints its token.
- gitleaks is feature complete: security patches only, no new features (its README). Its author moved to Betterleaks (MIT, 2.0.3 of 2026-12-16). sw.py does not call it. If the owner uses it: `betterleaks git PATH --redact`; in v2 `-v` no longer means verbose, it sends each found credential to its provider to test it.
- trufflehog (AGPL-3.0) can verify whether a found secret is still live; use it only as a separate binary the owner installs.
- `client-env-secret`: `SW repo` also reads the tracked source, env and workflow files as they are on disk for a credential named behind a front-end public prefix: `VITE_` (Vite), `NEXT_PUBLIC_` (Next.js), `REACT_APP_` (Create React App), `VUE_APP_` (Vue CLI), `NUXT_PUBLIC_`, `EXPO_PUBLIC_`, `GATSBY_`. The framework copies such a variable into the JavaScript bundle at build time, so the value is public with the site even when `.env` is ignored and no commit ever held it. The history scan cannot see that; the name can. Checked 2026-12-16 against the Vite guide ("`VITE_*` variables should not contain sensitive information") and the Next.js guide (inlined into the bundle sent to the browser).
  - Flagged whatever else the name says: `SECRET`, `PASSWORD`, `PASSWD`, `PRIVATE_KEY`, `SERVICE_ROLE`. Flagged unless the name also says the key is public by design: `TOKEN`, `PAT`, `API_KEY`, `ACCESS_KEY`, `AUTH_KEY`, `CREDENTIAL`. Public by design: anon, publishable, public, site key, Firebase, Mapbox, maps, PostHog, Sentry, captcha, analytics, search keys. Words are whole (`VITE_PASSWORDLESS` is clean), and a name that ends in a descriptor (`_URL`, `_ENDPOINT`, `_TTL`, `_HEADER`, `TOKEN_KEY`) is clean.
  - Names only: no value is read into the report. One line per name, at its first file and line, with the number of files that use it.
  - A bare `..._API_KEY` or `..._TOKEN` is flagged even when the vendor's key is meant for browsers (a CMS read key, a map embed key). Read the vendor's docs before acting; on 54 public-prefix names in Next.js's own example projects 5 were flagged and 4 of those were such keys.
  - Not checked: SvelteKit and Astro `PUBLIC_` (the bare prefix collides with ordinary constants), a custom Vite `envPrefix`, prose in README files, a bare `..._KEY`.
  - Fix: keep the credential on a server (an API route, a serverless function, a proxy) and let the page call that. If a build with the value was ever published, rotate it first: the old bundle stays in caches and on the pages branch. A workflow that passes a repository secret or variable into such a name publishes it on every deploy.

## Fix, in order
1. Rotate or revoke the secret at its issuer. It is done when the old value is refused, not when a new one exists: the owner tries the old one once, in a harmless call, typed by the owner. Check the issuer's logs for use since the commit date. Once it is rotated, GitHub's own advice is to leave history alone and mark the alert as revoked; it recommends a rewrite only for what cannot be rotated, such as personal data. Offer steps 2 to 7 for that case or when the owner still wants it.
2. Owner rewrites a fresh clone with git-filter-repo 2.47 or later (`pip install git-filter-repo`):
   - whole file: `git-filter-repo --sensitive-data-removal --invert-paths --path PATH` (one `--path` per old name)
   - strings: `git-filter-repo --sensitive-data-removal --replace-text ../passwords.txt`
3. Verify with `SW repo .` again. `NOT THE WHOLE HISTORY` in its answer means a shallow or single-branch clone: what it did not fetch it did not read, so no finding there is no clean result.
4. Count touched PRs: `grep -c '^refs/pull/.*/head$' .git/filter-repo/changed-refs`. Stop if higher than expected: the next step cannot be undone.
5. `git push --force --mirror origin` (refs/pull failures are expected; other failures usually mean branch protection must be paused).
6. GitHub Support, with the repo, the PR count and the "First Changed Commit(s)", for cached views and PR refs.
7. Collaborators rebase, never merge, old branches. Forks and other clones cannot be cleaned: that is why step 1 matters.
8. Prevent: a gitleaks pre-commit hook, `.env` in `.gitignore`.

## Settings audit (`SW gh`)
Reports per repo: vulnerability alerts, Dependabot alerts (open count), secret scanning, branch protection, rulesets, default workflow token permission (warn on write), SHA pinning required, and who besides the owner can change the repository.
- Free private repos: secret scanning and branch protection come back unavailable (need a paid plan or a public repo). Say so; do not tell the user to switch them on.
- Dependabot alerts "off" on an old repo may be GitHub's doing: since 2026-12-08 it turns them off after a year without activity and archives the open ones. Off is not zero; any push, or the setting, brings them back.
- `branch_protection none`: no classic rule on the default branch; check the `rulesets` line before calling it open.
- `rulesets on; main: deletion, non_fast_forward; may go round it: role admin`: the rules that hold for the default branch and who is exempt. Read the exempt ones out and ask whether they belong. An admin role there is usual; it also frees every token and agent that acts as the owner. `unknown`: only an admin may see that list.
- An owner's audit reads 100 repositories unless `--limit` says more, and says when it left some out. Exit 2: nothing could be read.
- Off but available: vulnerability alerts and Dependabot alerts (Settings, Code security), workflow token (Settings, Actions, General, read-only).
- Status code alone cannot tell off from unavailable; sw.py reads the message text.
- `can_push`, `open_invitations`, `deploy_keys` name the people, the invitations still waiting and the number of keys. Read them out and ask which ones still belong: only the owner knows. On a repository owned by a personal account every collaborator can push, publish releases and merge; read-only does not exist there (GitHub's permission page, 2026-12-23).
  - WARN on `can_push`: somebody else can push and the default branch, which could have a rule, has none, so they can also rewrite or delete its history. Fix: a ruleset, or remove the person (Settings, Collaborators). A disabled ruleset or one for tags or other branches does not count as a rule, nor does one that only asks a program for a review, nor one that everybody with the write role may go round.
  - WARN on `deploy_keys`: a key that can write was not used for 180 days (our threshold, not GitHub's). Such a key belongs to a machine, not to a person, and keeps working after that person is removed. Delete it under Settings, Deploy keys.
  - `unknown` is not nobody: listing people needs push access, invitations and keys need admin. The same goes for `access not known for N` (GitHub gave neither a permission nor a standard role) and for `first 100 read, there may be more` (one page is read). Look those up in Settings.
  - Cancel an invitation: `gh api -X DELETE repos/OWNER/REPO/invitations/ID` (the owner runs it).
