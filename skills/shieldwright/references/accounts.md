# Accounts, passwords, 2FA

Sources: NIST SP 800-63B-4 (final, July 2025), CISA Secure Our World, Have I Been Pwned Pwned Passwords API (checked live 2026-12-21).

## Rules to give the user
- One password manager (the browser's built-in one is fine); a unique, long password per account. Length beats symbols; no forced periodic changes; change a password when it is breached or reused.
- 2FA on every account that offers it, best first: passkey or hardware key, then authenticator app, then SMS (still better than none).
- Save recovery codes offline (printed, or in the password manager). Keep the recovery email and phone current.
- Email is the master key: it gets the strongest password and a passkey first, because every other account resets through it.

## Order of accounts
Email, password manager, phone carrier (port-out PIN), bank and payment, Apple/Google/Microsoft account, GitHub and package registries, social media, shopping.

## Doing the check
- Put one yes/no question per account on an askwright page ("2FA on?", "unique password?", "recovery codes saved?"). Never ask for the password itself.
- Breached password: the user runs `SW pwned` and types it at the hidden prompt. Only the first 5 hex chars of its SHA-1 are sent (k-anonymity, `Add-Padding` header). A hit means change it everywhere it is used.
- Moving to a new address: change it at every account first, and keep the old mailbox signed in to for years instead of closing it. Yahoo and Outlook.com have given unused addresses to new owners, who then got the password resets of the old one.
- Breached email: point to haveibeenpwned.com in the browser; the API email search needs a paid key, so sw.py does not do it.
- GitHub: `gh auth status` shows the token scopes; review Settings, Sessions, SSH keys, Personal access tokens (delete unused, set expiry), Applications.
- An invitation to a stranger's GitHub repository comes from GitHub's own address, so a genuine sender proves nothing about who invited you: anybody can send 50 a day per repository with a script. It gives nothing until you accept. List the open ones with `gh api user/repository_invitations --jq '.[] | [.id, .repository.full_name, .inviter.login, .permissions] | @tsv'`; leave or decline what you did not expect, and block the sender from their profile, which cancels their pending invitations.
- `gh` 2.108 and later signs in with short-lived tokens it refreshes itself (default since 2026-12-16). An older sign-in keeps its non-expiring token: `gh auth logout`, then `gh auth login`, then `gh auth setup-git` for HTTPS remotes. A script asks `gh auth token` each time instead of keeping a copy.
- npm: tokens that bypass 2FA stop publishing directly on 2027-02-28. Move a package to trusted publishing before then and delete the token.
