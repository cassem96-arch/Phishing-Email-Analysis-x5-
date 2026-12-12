# Case 02 - "We've blocked your account! Your photos and videos will be deleted" (cloud-storage fear scam)

| Field | Value |
|---|---|
| **Verdict** | **MALICIOUS** |
| **Confidence** | High |
| **Evidence file** | [evidence/case-02-headers-redacted.txt](../evidence/case-02-headers-redacted.txt) |
| **IOCs** | filter `case = 02` in [iocs/all_iocs_defanged.csv](../iocs/all_iocs_defanged.csv) |
| **Handling** | Static analysis only. No link was clicked, fetched or resolved. All IOCs defanged. Recipient data redacted. |

**Executive rationale:** Mass-mail "storage suspended / photos deleted tonight" lure with no real brand, a random sender domain, no DKIM, malformed headers, and a fake-looking RENEW NOW button that leads to an attacker-controlled page hosted on a public cloud-storage bucket. Classic payment/credential-harvest scam.

## 1. Sender domain vs. claimed brand
| Element | Value | Assessment |
|---|---|---|
| Display name | The **recipient's own mailbox handle** (redacted) | Personalisation trick to look like an account notice |
| Claimed brand | Generic "Cloud Storage" (250 GB plan) | No real brand named (so it fits any provider the victim uses) |
| From | `ptpwnxmlbou[@]atkmpbbvd[.]us` | Random 11-letter local part, random-string domain on the `.us` TLD |
| Reply-To | none | - |
| Return-Path | `Return-imlnndz[@]hexadecimal-analysis[.]cloudforge[.]org-sys[.]copravage[.]com` | **Mismatch**: different registered domain (`copravage[.]com`) with a decoy tech-sounding subdomain |
| `Sender:` header | `cgxxtnlenkd` | Malformed (no domain) |
| `To:` header | `me[@]aol[.]com` | Not the recipient; recipient is BCC'd. A forged second `Delivered-To: me[@]gmail[.]com` is also present |
| Message-ID | `<...[@]q1qei0bsk8ba71yjpl>` | No valid FQDN |

## 2. Header & authentication check
| Check | Result | Notes |
|---|---|---|
| SPF | pass | Only for the *envelope* domain `copravage[.]com` (attacker-controlled), IP `51[.]79[.]5[.]146`. Not aligned with From. |
| DKIM | **none** | No signature at all |
| DMARC | **absent / no result** | No policy for `atkmpbbvd[.]us` evaluated |

**Hops:** Gmail saw a TLS connection from HELO `lunvex[.]click` at `51[.]79[.]5[.]146` whose reverse DNS is an unrelated corporate name (HELO != rDNS). A second hop line shows HELO `efianalytics[.]com` (`216[.]244[.]76[.]116`) with no "by" clause - a hidden/forged hop. The same `efianalytics[.]com` HELO appears in **case 03** and in other spam from this mailbox, tying them to a shared sending toolkit.

**Other oddities:** `Content-Type: multipart/digest` for an HTML mailer, `List-Unsubscribe` over plain **HTTP** to the HELO domain, and the "deletion date" in the subject equals the send timestamp (templated).

## 3. Link analysis (static, never clicked)
| # | Anchor text | Actual href (defanged) | Finding |
|---|---|---|---|
| 1 | `RENEW NOW` | `hxxps://storage[.]googleapis[.]com/convention12/convention[.]html#[REDACTED_TOKEN]` | Landing page in an attacker-owned **Google Cloud Storage bucket**; recipient-specific fragment token (redacted) |
| 2 | `Unsubscribe` | `hxxps://storage[.]googleapis[.]com/convention12/convention[.]html#[REDACTED_TOKEN]` | "Unsubscribe" goes to the **same page** as the payment button - confirms it is a trap |

The trusted-looking `googleapis` domain gives the page a clean reputation and valid TLS; the only distinguishing artefact is the bucket name `convention12`.

## 4. Urgency & social-engineering tactics
- **Fear / loss:** "account disabled", "photos will be deleted tonight", "FINAL NOTICE... permanent suspension".
- **Fake deadline** auto-stamped with the send time; emojis (warning/stop) in subject and body.
- **Fake account table:** "Storage Plan 250 GB / Status Suspended / Expiration 12-12-2026".
- **"Renew your subscription for free now!"** - bait for card details ("free" trial -> billing form).
- **Generic brand** and personalised display name; no logo or legitimate footer address.

**MITRE ATT&CK:** T1566.002 Phishing: Spearphishing Link; T1656 Impersonation; T1583.006 Acquire Infrastructure: Web Services (cloud bucket); T1583.001 Domains; T1598.003 (credential/payment harvesting).

## 5. Indicators of compromise
| Type | Indicator (defanged) |
|---|---|
| From domain / address | `atkmpbbvd[.]us`, `ptpwnxmlbou[@]atkmpbbvd[.]us` |
| Envelope domain | `copravage[.]com` (Return-Path host `hexadecimal-analysis[.]cloudforge[.]org-sys[.]copravage[.]com`) |
| HELO / unsubscribe domain | `lunvex[.]click` (+ URL `hxxp://lunvex[.]click/LEAVE=To`) |
| Sending IP | `51[.]79[.]5[.]146` |
| Hidden hop | `efianalytics[.]com` / `216[.]244[.]76[.]116` |
| Landing page | `hxxps://storage[.]googleapis[.]com/convention12/convention[.]html` |

## 6. Recommended SOC actions
1. **Block/quarantine:** sender domains `atkmpbbvd[.]us`, `copravage[.]com`, `lunvex[.]click`; IP `51[.]79[.]5[.]146`.
2. **Web proxy:** block URL path prefix `storage[.]googleapis[.]com/convention12/` (do **not** block the whole Google domain).
3. **Hunt:** `Received contains "efianalytics" OR List-Unsubscribe contains "<lunvex domain>"`; proxy logs for requests to the bucket path -> identify any user who clicked and force a password/card review.
4. **Detection rule:** From-display-name equals recipient mailbox local-part + subject keywords (`blocked`, `photos`, `deleted`, `renew`).
5. **Report:** abuse report to Google Cloud (bucket takedown) and the `.click`/`.us` registrars.
6. **User guidance:** cloud providers do not delete data "tonight" by email; open the provider app directly.
