# Phishing Email Analysis x5 - SOC triage of real Gmail Spam-folder messages

**Goal:** prove I can triage the #1 real-world attack vector. Five real phishing / scam / unsolicited-pitch emails were pulled from a live Gmail **Spam** folder (read via the Gmail API, raw RFC 822 view) and analysed like a SOC Tier-1/Tier-2 analyst: sender vs. claimed brand, header and authentication check, link inspection (static - never clicked), urgency tactics, IOCs, verdict and recommended actions.

| Item | Detail |
|---|---|
| Source | Real messages received 10-12 Dec 2026 (America/Chicago); nothing synthetic, no header or domain is invented |
| Method | Static analysis of raw headers + MIME parts. **0 links clicked, fetched, resolved or detonated.** No WHOIS/DNS/VirusTotal lookups were made against IOCs |
| Output | 5 case reports, 5 redacted header/link evidence files, a consolidated defanged IOC feed (CSV + JSON), and an automated redaction/defang audit |

## At a glance

| | |
|---|---|
| **Goal** | Triage the #1 real-world attack vector (phishing) the way a SOC Tier-1/Tier-2 analyst would. |
| **Method** | Static analysis of raw headers and MIME parts of 5 real Spam-folder emails: sender vs. claimed brand, SPF/DKIM/DMARC and alignment, Received-chain walk, link inspection (0 links clicked), urgency tactics mapped to MITRE ATT&CK, IOC extraction. |
| **Findings** | • 5 emails triaged: 3 **Malicious** (cases 02, 03, 04) and 2 **Suspicious** (cases 01, 05)<br>• 49 defanged indicators in the IOC feed, each verified against the raw message<br>• Authentication alone did not separate good from bad: cases 01 and 05 pass SPF/DKIM/DMARC and are still risky; alignment and hop forensics were the real signals |
| **Screenshot** | Text-based evidence (no screenshots): see the [Master summary](#master-summary) table and [evidence/](evidence/). |
| **How to run** | `python3 scripts/audit_redaction_and_defang.py` (redaction and defang audit, see [Verify it yourself](#verify-it-yourself)). |

## Master summary

| Case | Claimed brand / lure | Sender domain (defanged) | SPF / DKIM / DMARC | Verdict | Key evidence |
|---|---|---|---|---|---|
| [01](analyses/case-01-aptech-staffing-recruiter-pitch.md) | Aptech Staffing - "URGENT OPENING" recruiter pitch | `aptechstaffing[.]com` | pass / pass / pass (`p=none`) | **Suspicious** | Fully authenticated, but no job/client named and a **$600 "refundable security deposit"** ask (advance-fee pattern); Message-ID minted in Gmail UI |
| [02](analyses/case-02-cloud-storage-account-blocked-scam.md) | Generic "Cloud Storage" - account blocked, photos deleted tonight | `atkmpbbvd[.]us` | pass (envelope only, unaligned) / none / none | **Malicious** | Random domain, display name = recipient handle, Return-Path domain differs, malformed `Sender`, HELO != rDNS, RENEW NOW and Unsubscribe go to the same cloud-bucket page |
| [03](analyses/case-03-ace-hardware-yeti-giveaway.md) | Ace Hardware - free YETI bundle "2nd attempt" | `azerkamlop[.]work` | pass (unaligned) / permerror / **fail** | **Malicious** | Brand in display name only, DMARC fail, 2 Return-Paths, laundered via Postmark + attacker mailbox, `SMTPIN_ADDED_BROKEN` Message-ID, bucket landing page |
| [04](analyses/case-04-health-insurance-enrollment-forged-headers.md) | ACA health-insurance open enrollment (+ astrology and fake-recruiter templates) | `vocalgogoboys[.]com` | pass (unaligned) / neutral (bad DKIM version) / none | **Malicious** | Forged Received chain (2019 stamp, iPhone Mail + JavaMail clash), 2 Return-Paths, injected 2nd SPF line, random tumblr subdomain in DKIM, 3 buttons -> 1 bucket page |
| [05](analyses/case-05-direct-deposit-decision-lure.md) | "Direct Deposit Decision: $1,505.00" money lure | `robly[.]com` (ESP; sender `thequeuereview[@]mx[.]robly[.]com`) | pass / pass / pass | **Suspicious** | Clean auth through a real ESP, but name-in-subject payout bait, 4 rotating display names on one address, every link a tracked redirect; destination not visited |

**Pattern across the set:** authentication results alone did not separate good from bad - cases 01 and 05 pass everything and are still risky, while case 02 only passes SPF for the attacker's own envelope domain. **Alignment** (From vs. envelope vs. DKIM d=), hop forensics and landing-page hosting were the real signals. Cases 02, 03 and 04 share an infrastructure pattern (public cloud-storage bucket + per-recipient fragment token), and cases 02 and 03 share the HELO name `efianalytics[.]com`.

## Triage methodology
1. **Sender vs. claimed brand** - display name, From, Reply-To, Return-Path, Message-ID domain.
2. **Header and authentication** - SPF, DKIM, DMARC from `Authentication-Results`, alignment, Received-chain walk (HELO vs. rDNS, timestamps, injected/forged hops).
3. **Links (hover-only equivalent)** - parse every anchor in the raw HTML; compare display text to the real href; note shorteners, redirectors, abused platforms, token structure.
4. **Urgency / social engineering** - fear, greed, authority, scarcity; mapped to MITRE ATT&CK.
5. **IOCs** - sender, relay and envelope domains/IPs, URLs, mailboxes, phone numbers; tagged "block" vs. "do-not-block (shared/legitimate infrastructure)".
6. **Verdict + confidence** and concrete SOC actions (gateway rule, hunt query idea, user guidance).

Verdict scale: **Malicious** = deception proven by the evidence (forgery, impersonation, trap links). **Suspicious** = risk evident but not provable from static data. **Legit** = none of the five qualified (legitimate marketing mail was in the same folder and was deliberately left out).

## Repository layout
```
README.md
analyses/    case-01 ... case-05 SOC triage reports
evidence/    case-01 ... case-05 redacted header extracts, anchor/href extracts and body excerpts
iocs/        all_iocs_defanged.csv, all_iocs_defanged.json  (49 indicators, each verified against the raw message)
scripts/     audit_redaction_and_defang.py
```

- Case reports: [01](analyses/case-01-aptech-staffing-recruiter-pitch.md) - [02](analyses/case-02-cloud-storage-account-blocked-scam.md) - [03](analyses/case-03-ace-hardware-yeti-giveaway.md) - [04](analyses/case-04-health-insurance-enrollment-forged-headers.md) - [05](analyses/case-05-direct-deposit-decision-lure.md)
- Evidence: [01](evidence/case-01-headers-redacted.txt) - [02](evidence/case-02-headers-redacted.txt) - [03](evidence/case-03-headers-redacted.txt) - [04](evidence/case-04-headers-redacted.txt) - [05](evidence/case-05-headers-redacted.txt)
- IOC feed: [CSV](iocs/all_iocs_defanged.csv) - [JSON](iocs/all_iocs_defanged.json)

## Defanging policy
Every domain, hostname, IP address, e-mail address and URL is written in defanged form: `hxxps://example[.]com/path`, `192[.]0[.]2[.]1`, `user[@]example[.]com`. Nothing in this repository is clickable. To use an indicator, refang it deliberately in a controlled tool. Known-legitimate platforms that were abused (Postmark, Sailthru, Robly, Google Cloud Storage, Hostinger) are marked **do not block at domain level** in the IOC feed.

## PII redaction policy
All recipient-identifying data was removed from every file: mailbox address and handle, recipient name, `To` / `Delivered-To` / `Received ... for <...>` values, VERP bounce addresses, personalised greetings and subject names, and every opaque tracking or unsubscribe token (URL fragments, query values and long path tokens are replaced by `[REDACTED_TOKEN]`). One opaque `X-...-Mail-Ref` header that Base64-encodes the recipient address was dropped. Placeholders used: `[REDACTED_EMAIL]`, `[REDACTED_RECIPIENT]`, `[REDACTED_TOKEN]`, `[REDACTED_PII]`. Third-party sender data that appears in the headers/body of the scam mail itself (sender addresses, a phone number from a signature) is retained as defanged indicators because it is the evidence.

### Verify it yourself
```
python3 scripts/audit_redaction_and_defang.py                       # generic checks (any mailbox address, Base64/URL-encoded address, live URLs, bare domains/IPs)
PII_TERMS_FILE=my_terms.txt python3 scripts/audit_redaction_and_defang.py   # also checks your own private terms (+ Base64 variants)
```
The recipient's personal strings are intentionally **not** stored in the repo (that would defeat the redaction); the script reads them from a private file at run time. The audit exits non-zero on any finding.

## Safety notes
- Samples came from the Spam folder and may be hostile; only text was inspected, no attachments existed in the selected messages and nothing was rendered or opened in a browser.
- This is analysis of unsolicited mail for education and defence. Verdicts reflect static evidence available on 12 Dec 2026; reputations of the listed infrastructure may change.
