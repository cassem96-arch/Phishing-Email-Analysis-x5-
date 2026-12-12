# Case 01 - "URGENT OPENING in APTECH STAFFING" (recruiter / candidate-marketing pitch)

| Field | Value |
|---|---|
| **Verdict** | **SUSPICIOUS (leans malicious: advance-fee pattern)** |
| **Confidence** | Medium-High |
| **Evidence file** | [evidence/case-01-headers-redacted.txt](../evidence/case-01-headers-redacted.txt) |
| **IOCs** | filter `case = 01` in [iocs/all_iocs_defanged.csv](../iocs/all_iocs_defanged.csv) |
| **Handling** | Static analysis only. No link was clicked, fetched or resolved. All IOCs defanged. Recipient data redacted. |

**Executive rationale:** Fully authenticated, human-looking recruiter pitch with no actual job, no named client and a **$600 "refundable security deposit"** requested from the candidate. Technical authentication is clean, so this is a *social-engineering / advance-fee* risk rather than a spoofing or malware risk. A legitimate employer or recruiter does not charge candidates to be placed.

## 1. Sender domain vs. claimed brand
| Element | Value | Assessment |
|---|---|---|
| Display name | `Susmita Saha` ("US IT Recruiter") | Individual persona |
| Claimed brand | Aptech Staffing ("E-verified organization", "Fortune 500 clients") | Self-asserted, unverified |
| From | `susmita[@]aptechstaffing[.]com` | Domain matches the claimed brand |
| Reply-To | none | Replies go to From (no redirection trick) |
| Return-Path / envelope-from | `susmita[@]aptechstaffing[.]com` | Aligned |
| Message-ID | `...[@]mail[.]gmail[.]com` | **Mismatch**: ID minted by Gmail's web/app composer, not by the Hostinger-hosted mail server. Consistent with a human using a Gmail "send mail as" identity and relaying through Hostinger SMTP. |

No lookalike or spoofing detected: the brand domain really sent it. The risk is the *offer*, not the sender identity.

## 2. Header & authentication check
| Check | Result | Notes |
|---|---|---|
| SPF | **pass** | Connecting IP `23[.]83[.]216[.]44` (MailChannels relay) authorised for `aptechstaffing[.]com` |
| DKIM | **pass** | `d=aptechstaffing[.]com`, selector `hostingermail-a` |
| DMARC | **pass** | Policy `p=NONE` (monitoring only, no enforcement) |

**Received chain (oldest to newest):** Gmail submission server `mail-yx1-f48[.]google[.]com` (`74[.]125[.]224[.]48`) -> Hostinger `smtp[.]hostinger[.]com` -> Hostinger relay `fir7[.]relay[.]mail[.]hostinger[.]com` (`148[.]222[.]54[.]71`) -> MailChannels `relay[.]mailchannels[.]net` (`23[.]83[.]216[.]44`) -> Gmail MX. Total transit: about 4 seconds, no timestamp anomalies.

**Header findings:** the header block also carried an `X-Hostinger-Mail-Ref` header that is a Base64 blob embedding the *recipient address* - a good example of PII leaking in non-obvious headers (withheld in the evidence file).

> Key lesson: **SPF/DKIM/DMARC "pass" proves who sent a message, not that the message is safe.**

## 3. Link analysis (static, never clicked)
| # | Anchor text | Actual href (defanged) | Verdict |
|---|---|---|---|
| 1 | `www[.]aptechstaffing[.]com` | `hxxps://www[.]aptechstaffing[.]com/` | Display = destination; the sender's own site |

Also present: one signature image proxied via Google (`googleusercontent`), no tracking pixels or shorteners. Only one link, so there is no credential-harvest page in the mail; the harvest is the reply itself.

## 4. Urgency & social-engineering tactics
- **Urgency/scarcity:** subject "URGENT OPENING", but the body names no role, no client and no job description.
- **Greed / too-good-to-be-true:** "7-8 interview opportunities within one quarter", $65,000-$80,000, "no percentage deducted", H1B/OPT sponsorship, "no bonds".
- **Authority/credibility padding:** "E-verified", "Fortune 500 blue-chip clients", "W2 full-time employer".
- **The ask (red flag):** "we require a refundable security deposit of $600... fully refunded with your first month's salary" - an advance-fee / "pay-to-play" placement model.
- **Personalisation:** greeting uses the recipient name (redacted) but is a mass-mail template (no profile detail, no role match).

**MITRE ATT&CK / taxonomy:** closest is *T1598 Phishing for Information* (collecting personal/resume data and payment) with *T1656 Impersonation* only if the brand claims prove false. Advance-fee employment fraud itself sits outside ATT&CK Enterprise; classify as *BEC-adjacent / employment-scam*.

## 5. Indicators of compromise
| Type | Indicator (defanged) | Block? |
|---|---|---|
| Sender domain | `aptechstaffing[.]com` | Tag/quarantine at policy level, not malware-block |
| Sender address | `susmita[@]aptechstaffing[.]com` | Yes (user-level/spam policy) |
| Relay IPs | `23[.]83[.]216[.]44`, `148[.]222[.]54[.]71` | **No** - shared MailChannels/Hostinger infrastructure |
| Origin submission | `74[.]125[.]224[.]48` (Google) | No |
| Phone in signature | `+1 469-598-1875` | Add to fraud watch-list |
| Attachments | none | n/a |

## 6. Recommended SOC actions
1. **Gateway:** classify as *Unsolicited recruiting / advance-fee risk*; deliver to junk or add an "external recruiter" banner rather than hard-quarantine (authenticated sender, no malware).
2. **Hunt (refang IOCs first):** `sender_domain == "<aptech domain>" OR smtp_client_ip IN (<2 relay IPs>)` across 30 days; check how many mailboxes received it and whether anyone replied.
3. **Reply check:** search sent mail for replies to the sender address; if a user replied, advise them not to pay any deposit or send ID/SSN.
4. **User guidance:** never pay a placement/onboarding/"security" deposit; verify a recruiter via the company's published switchboard, not the number in the email.
5. **Report:** forward to the FTC (reportfraud) and the hosting provider abuse desk if the user decides it is fraud.
