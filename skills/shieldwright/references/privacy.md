# Privacy: people-search removal, freezes and compartments

For "remove me from people-search sites", "someone posted my address", "a stalker found my house", "freeze my credit".
Distilled from Bazzell, *Extreme Privacy* (5th ed., 2024): chapter cited per rule. Most of it is US-only, and every
service name, form and price in that book dates fast, so this page names none: look the current ones up.

## Start with the scope

Ask one question first: what do you want to hide, and from whom? (Intro, Task 001.) The answer picks the start:

| Scope | Start at |
|---|---|
| Physical safety (stalker, abuser, doxxing) | Addresses, then removal, then freezes. Devices later. Also [incidents](incidents.md). |
| Digital privacy | Email and phone compartments, then [accounts](accounts.md) and [device](device.md). |
| Identity theft worry | Reports, then freezes. |
| Buying a home or asset privately | A lawyer. The book is not legal advice. |
| Casual | One step at a time. Any step helps. |

Put the yes/no audit below on an askwright page when there are more than three answers to collect.

## Compartment audit (yes is a finding)

- Does mail in your real name arrive where you sleep? (ch. 16)
- Does any mail, parcel or email rule forward to your home? A stalker found a home by asking a mailbox store where the last forward went. (ch. 16)
- Has your carrier phone number been given to anyone outside family? Give out a VoIP number instead. Port-out PIN: [accounts](accounts.md). (ch. 10)
- Is one inbox used for everything? Use forwarding aliases, one per purpose. (ch. 9)
- Do social or shopping apps hold camera or microphone permission? (ch. 5)
- Is your home titled in your own name, or in a living trust where you are the trustee? Both show your name. Ask a lawyer before changing it. (ch. 18)

## People-search removal (US)

1. Make a masked email used only for removals. (ch. 16)
2. Remove from the biggest sources first. Wait about a week; smaller sites copy them. Then do the long tail. (ch. 16)
3. Give only the fields the site already shows. Do not add a phone or email it does not list. (ch. 16)
4. A site that wants a photo ID: skip it, or send a redacted copy. Never send a made-up face or details. (ch. 16, 25)
5. A site that ignores requests: complain to its web host and its domain registrar. (ch. 16)
6. Verify by searching again, not by the confirmation email. One site left is enough to find a home. (ch. 16)
7. Do every adult in the household. Re-search every six months and after every move. (ch. 16)
8. Paid removal services do the easy sites and give false comfort; they are optional, not a substitute. (ch. 16)

Keep the ledger with `SW optout FILE` (a CSV the user keeps outside any repo): `--add SITE --status removed|pending|escalated` records today, and plain `SW optout FILE` lists sites due for a re-search (exit 1 if any).

## Reports, then freezes (US)

1. Pull the three major credit reports from the official free site **before** freezing; a freeze can block the request. Read open accounts first: one you do not know means pull the other two now. (ch. 25)
2. Also request reports from specialty agencies (banking, tenant, employment, insurance). (ch. 25)
3. Freeze the three major bureaus, then the specialty ones. Free and reversible. (ch. 26)
4. Verify: request a report after freezing; it should show the freeze. (ch. 26)
5. A freeze can be lifted with breached data. Add a fraud alert, and check that every phone number on it is current and yours. (ch. 26)
6. Opt out of prescreened offers. Freeze children who have an SSN. (ch. 26)
7. Never lift a freeze to get "free monitoring" after a breach. Redo reports yearly. (ch. 25, 26)

## Not carried from the book

Made-up SSNs, alias ID cards, fake faces for site verification and disinformation that names real buildings: legal
exposure or harm to third parties. Shieldwright stays defensive.
