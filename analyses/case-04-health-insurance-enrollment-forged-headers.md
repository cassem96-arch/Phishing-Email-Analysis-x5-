# Case 04 - "Re: Health Insurance Open-Enrollment Period is Here" (ACA enrollment lure mixed with astrology and fake-recruiter templates)

| Field | Value |
|---|---|
| **Verdict** | **MALICIOUS** |
| **Confidence** | High |
| **Evidence file** | [evidence/case-04-headers-redacted.txt](../evidence/case-04-headers-redacted.txt) |
| **IOCs** | filter `case = 04` in [iocs/all_iocs_defanged.csv](../iocs/all_iocs_defanged.csv) |
| **Handling** | Static analysis only. No link was clicked, fetched or resolved. All IOCs defanged. Recipient data redacted. |

**Executive rationale:** A "Frankenstein" message: ACA-enrollment lure in the HTML part, an astrology love-and-money scam in the text part, and a hidden fake job-application note. Headers are visibly **forged** (spliced Sailthru/GoDaddy/iPhone hops, a Received stamp dated 2019, a DKIM key on a random Tumblr subdomain). Every button leads to an attacker-controlled cloud bucket page.

## 1. Sender domain vs. claimed brand
| Element | Value | Assessment |
|---|---|---|
| Display name | `Healthcare` | Generic, implies official health-insurance sender |
| Claimed brand | "ACA PLANS / HealthCare[.]com - A Non-government resource" | Brand not related to sender domain |
| From | `dgabnpkdsih[@]xwsd[.]pbastfu[.]sdfhkoiuouicvcv[.]vocalgogoboys[.]com` | Three random subdomain labels on `vocalgogoboys[.]com` |
| Return-Path (two values) | `Returnkonnorwhitney-AbelBeard[.]ntt[@]sdfhkoiuouicvcv[.]vocalgogoboys[.]com` and `qojbnhb5hvec_ek1s2voisghn[@]ny1mta-91[.]sailthru[.]com` | **Two envelope senders**; second is a Sailthru (ESP) address pasted into the header block |
| Message-ID | `...JavaMail[.]tomcat[@]ny1mta-91[.]sailthru[.]com` | Claims Sailthru (a real ESP) despite non-Sailthru From |
| X-Mailer | `iPhone Mail (17D50406755134)` | Contradicts a bulk JavaMail/Sailthru origin |
| Subject | starts with fake "Re:" | Fake reply thread to look like a prior conversation |
| Content-Type | `multipart/report; report-type=delivery-status` | Used for bounce messages, not marketing: evasion / template reuse |

## 2. Header & authentication check
| Check | Result | Notes |
|---|---|---|
| SPF | pass for `vocalgogoboys[.]com` envelope, IP `162[.]247[.]153[.]214` | Attacker-owned domain, **not aligned** with From |
| 2nd `Received-SPF` | pass for a Sailthru address, IP `143[.]220[.]15[.]131` | Gmail adds one SPF verdict per message; a second `google[.]com` verdict is most likely **injected by the sender** |
| DKIM | **neutral (bad version)**, `d=<random>[.]tumblr[.]com` | Random-subdomain on a real brand; signature invalid |
| DMARC | no result for From domain | Not evaluated / no policy |

**Forgery indicators in the Received chain:**
1. HELO `info[.]bringings[.]com` vs rDNS `msoid[.]school[.]faberlic[.]com` for the connecting IP (HELO != rDNS, rDNS of an unrelated brand).
2. A hop from `[192[.]168[.]1[.]4]` (`64[.]8[.]71[.]111`) via `me[.]com` (iCloud) to match the iPhone Mail claim - inconsistent with the other hops.
3. A Received line with Google-style ID `...2019.02.12...` in a mail dated **11 Dec 2026** (stale/copied hop).
4. Hops claiming GoDaddy (`secureserver[.]net`) and Sailthru (`nj11mta-152`) with no "by", "with" or timestamp - pasted fillers.
5. Message date 20:23 UTC vs Gmail receipt about 21:51 UTC (about 1h28m gap).

## 3. Link analysis (static, never clicked)
| # | Anchor text | Actual href (defanged) | Finding |
|---|---|---|---|
| 1 | `FIND MY 2027 PLAN ->` | `hxxps://storage[.]googleapis[.]com/smpldgftregjfkrdt/tfdkjdfhgoddbgsdfjsg/jisdmlkjdsqyjsd[.]html#[REDACTED_TOKEN]` | Random-named bucket/path; not the official marketplace or any insurer |
| 2 | `Shop 2027 Plans ->` | same bucket/page, different fragment token | Same page |
| 3 | `Unsubscribe` | same bucket/page | "Unsubscribe" = same trap page |
| (text part) | "view this post on the web" | `hxxps://www[.]googlevideo[.]com/cp/176960692` | Lure URL on a Google-media-sounding domain; contact `reply[@]info[.]bringings[.]com` |
| (header) | `List-Unsubscribe` | `hxxps://ny1mta-91[.]sailthru[.]com/action/disable_email/disable?token=[REDACTED_TOKEN]` | Long opaque token (redacted); points to ESP not the bucket, i.e. header data copied from another campaign |

All three HTML buttons resolve to **one** page: the three-way "choice" is cosmetic.

## 4. Urgency & social-engineering tactics
- **Deadline pressure:** "Open Enrollment ends January 15, 2027", "Last day to enroll... December 15, 2026" (dates partly wrong: "Fabruary", "Springfield" template filler).
- **Authority:** health-insurance language and a "non-government resource" disclaimer to appear compliant.
- **Fake thread:** "Re:" subject.
- **Template stacking** in one message: (a) astrology scam: "I heard your call for help... Tarot confirmed... I'll tell you which numbers to play" addressed to "Fafs" (wrong name - mail-merge from another list); (b) hidden fake-recruiter note "I am reviewing your application... add me on Teams" (name redacted); (c) invisible "Springfield welcome" word-salad to dilute spam filters (Bayesian poisoning).
- Emoji (bell, check) subject; zero-width-space padding in text part.

**MITRE ATT&CK:** T1566.002 Spearphishing Link; T1656 Impersonation; T1036 Masquerading (forged headers); T1583.001 Domains; T1583.006 Web Services; T1598.003 info-harvesting (health/PII).

## 5. Indicators of compromise
| Type | Indicator (defanged) | Block? |
|---|---|---|
| From domain | `vocalgogoboys[.]com` (incl. subdomain `xwsd[.]pbastfu[.]sdfhkoiuouicvcv`) | Yes |
| From address | `dgabnpkdsih[@]xwsd[.]pbastfu[.]sdfhkoiuouicvcv[.]vocalgogoboys[.]com` | Yes |
| HELO / lure contact | `bringings[.]com`, `reply[@]info[.]bringings[.]com` | Yes |
| Sending IP | `162[.]247[.]153[.]214` | Yes |
| Forged-hop IPs | `64[.]8[.]71[.]111`, `92[.]204[.]80[.]20`, `192[.]64[.]236[.]152` | Monitor only (could be innocent third-party IPs) |
| Landing page | `hxxps://storage[.]googleapis[.]com/smpldgftregjfkrdt/tfdkjdfhgoddbgsdfjsg/` | Block bucket prefix |
| Abused brands | `sailthru[.]com`, `tumblr[.]com`, `googlevideo[.]com` | **No** - impersonated, report only |

## 6. Recommended SOC actions
1. Quarantine on: **two Return-Path headers**, `X-Mailer: iPhone Mail` + `JavaMail` Message-ID mismatch, DKIM `d=` random-subdomain, or HELO/rDNS mismatch.
2. Block sender domains/IP above; add proxy block for the bucket prefix.
3. **Hunt (refang first):** `header.Return-Path count > 1`, `Message-ID endswith ".JavaMail.tomcat@*"` with From domain != ESP, and bucket-path hits in proxy logs. Cases 02, 03 and 04 all use a **Google Cloud Storage bucket + fragment-token landing page** - one hunt query covers all three: `url_host == storage[.]googleapis[.]com (refang) AND url_path endswith ".html" AND url_fragment length > 40`.
4. Notify the ESP (Sailthru) and Tumblr/Automattic abuse about header/DKIM forgery.
5. **User guidance:** the official ACA marketplace is reached by typing the site address yourself; no insurer emails with a "Re:" you never sent.
