# Case 05 - "[Name]'s Direct Deposit Decision: $1,505.00" (financial lure via a legitimate email service provider)

| Field | Value |
|---|---|
| **Verdict** | **SUSPICIOUS (high-risk lead-gen / deceptive financial lure)** |
| **Confidence** | Medium |
| **Evidence file** | [evidence/case-05-headers-redacted.txt](../evidence/case-05-headers-redacted.txt) |
| **IOCs** | filter `case = 05` in [iocs/all_iocs_defanged.csv](../iocs/all_iocs_defanged.csv) |
| **Handling** | Static analysis only. No link was clicked, fetched or resolved. All IOCs defanged. Recipient data redacted. |

**Executive rationale:** Authentication is **clean** (SPF/DKIM/DMARC pass through a real ESP), so this is not spoofing. The content, however, is a deceptive money lure - a "$1,505 direct deposit even if denied before" teaser personalised with the recipient's name, sent under rotating fake display names, with every click routed through an opaque tracking redirect. Final destination was not visited, so the verdict stays Suspicious rather than Malicious.

## 1. Sender domain vs. claimed brand
| Element | Value | Assessment |
|---|---|---|
| Display name | `Successful Documents` | Meaningless; no brand claimed |
| Claimed brand | None in the From; footer says a "job aggregation and matching resource" | Subject promises money, footer says jobs - **pretext/footer mismatch** |
| From | `thequeuereview[@]mx[.]robly[.]com` | Robly is a legitimate bulk-email platform; local part `thequeuereview` has nothing to do with "Successful Documents" |
| Display-name rotation | The same From address appears in **4 messages** in the Spam folder with different display names: `The Queue Review`, `Money`, `Successful Documents`, `Diana from ESP Chat` | Persona rotation to evade sender-reputation filters |
| Return-Path | `bounces+...-[REDACTED_EMAIL][@]mx[.]robly[.]com` | VERP bounce address embeds the recipient (redacted) |
| Reply-To | none | - |
| Message-ID | UUID at `mx[.]robly[.]com` | Matches the ESP |

## 2. Header & authentication check
| Check | Result | Notes |
|---|---|---|
| SPF | pass | `mx[.]robly[.]com`, IP `100[.]42[.]195[.]72` |
| DKIM | pass (x2) | `d=mx[.]robly[.]com`, selector `s2048` |
| DMARC | pass | `p=NONE`, From domain is the ESP's |
| Hops | 1 (ESP -> Gmail) | No anomalies |

**Takeaway:** a perfect authentication result proves the *ESP's customer* sent it, not that the offer is real. Blocking `robly[.]com` would cause large collateral damage; the correct control is **content/URL-based** (tracking domain) plus a report to the ESP's abuse team.

## 3. Link analysis (static, never clicked)
| # | Anchor text | Actual href (defanged) | Finding |
|---|---|---|---|
| 1 | `View Now` | `hxxps://track[.]thequeuereview[.]com/[REDACTED_TOKEN]` | Click-tracking redirector on a separate domain; destination hidden behind a per-recipient token |
| 2 | `$1,505.00 Direct Deposit -> Confirm Availability` | `hxxps://track[.]thequeuereview[.]com/[REDACTED_TOKEN]` | Money-bait CTA; different token |
| 3 | `site` | `hxxps://localjobmatcher[.]com/home` | Disclaimer footer link to a job-aggregator brand unrelated to the money teaser |
| 4-6 | `Preferences`, `Unsubscribe`, `Click here to view the online version.` | all `hxxps://track[.]thequeuereview[.]com/[REDACTED_TOKEN]` | Even unsubscribe is a tracked redirect (confirms a live address) |

Plus a tracking pixel image from the same tracking domain. The plain-text part also contains the bare tracked URL.

## 4. Urgency & social-engineering tactics
- **Money/greed hook:** "$1,505.00 direct deposit", "even if you've been denied before", "deposited... as soon as tomorrow".
- **Personalisation:** the recipient's full name is placed in the subject line (redacted) to mimic a bank/payroll decision notice.
- **Authority wording:** "Decision", "Confirm Availability" imitate benefits/payroll language.
- **Filler padding:** an off-topic block of generated "account security" text and zero-width characters in the HTML part (spam-filter dilution).
- **Weak/contradictory disclaimers:** a job-matching service disclaimer ("not the direct employer") under a money teaser.

**MITRE ATT&CK:** T1566.002 Spearphishing Link (suspected); T1598.003 Spearphishing for Information (suspected PII/bank-detail collection); T1656 Impersonation (implied bank/payroll authority).

## 5. Indicators of compromise
| Type | Indicator (defanged) | Block? |
|---|---|---|
| Sender address | `thequeuereview[@]mx[.]robly[.]com` | Yes (address-level) |
| Tracking domain | `track[.]thequeuereview[.]com` / `thequeuereview[.]com` | Yes (URL/web proxy) |
| Body link | `hxxps://localjobmatcher[.]com/home` | Watch-list |
| ESP IP | `100[.]42[.]195[.]72` | **No** (shared ESP) |
| ESP domain | `robly[.]com` | **No** (report instead) |

## 6. Recommended SOC actions
1. **Do not** block `robly[.]com`; block the sender address and the tracking domain at the proxy/mail-URL-rewrite layer.
2. **Detonate in a sandbox** (not a user browser) to learn the real destination; reclassify to Malicious if it collects bank/SSN data.
3. **Hunt:** subject regex `'s (Direct Deposit|Check|Interview)` (name-in-subject) and the sender address across 30 days; look for the same sender with other display names.
4. Report to the ESP's abuse desk with the 4 display-name variants as evidence.
5. **User guidance:** an unsolicited "deposit available even if denied" is never a real bank notice; banks do not use ESP-hosted tracking links.
