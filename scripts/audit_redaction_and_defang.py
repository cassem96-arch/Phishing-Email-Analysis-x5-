#!/usr/bin/env python3
"""Audit the repo for (1) recipient PII leaks and (2) undefanged indicators.

Scans README.md, analyses/, evidence/, iocs/ (scripts/ and .git are skipped).
Generic checks need no secrets:
  * any non-defanged e-mail address
  * Base64 / URL-encoded forms of an e-mail domain marker or any "@"
  * live http:// or https:// URLs
  * bare (undefanged) domains and IPv4 addresses
  * every IOC in iocs/all_iocs_defanged.json refanged and searched for in all files
Private PII terms (name, mailbox, phone, address...) are NOT stored in this repo.
Supply them with PII_TERMS_FILE=/path/to/terms.txt (one per line); each term is
checked case-insensitively together with its Base64 (3 alignments), URL-encoded
and hex forms. Exit code 0 = PASS, 1 = FAIL.
"""
import base64, binascii, json, os, re, sys, urllib.parse
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
SCAN = ['README.md', 'analyses', 'evidence', 'iocs']
TLD = ('com|net|org|us|biz|click|work|xyz|info|email|cc|io|co|online|site|top|live|app|local|internal|id|ru|cn|tk|edu|gov|mil|'
       'me|tv|ly|de|uk|ca|school|systems|services|dev|cloud|store|shop|club|pro|mx|my|in')
HOST = re.compile(r'(?<![\w.@\[\]-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+(?:' + TLD + r')\b(?![\w\[-])', re.I)
EMAIL = re.compile(r'[\w.+\[\]=-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}')
IPV4 = re.compile(r'(?<![\d.\[])(25[0-5]|2[0-4]\d|1?\d?\d)\.(25[0-5]|2[0-4]\d|1?\d?\d)\.(25[0-5]|2[0-4]\d|1?\d?\d)\.(25[0-5]|2[0-4]\d|1?\d?\d)(?![\d\]]|\.\d)')
LIVE = re.compile(r'\b(?:https?|ftp)://', re.I)
B64TOK = re.compile(r'[A-Za-z0-9+/_-]{16,}={0,2}')

def b64_variants(s):
    out = set()
    raw = s.encode()
    for off in range(3):
        e = base64.b64encode(b'x' * off + raw).decode().rstrip('=')
        start = (off * 4 + 2) // 3
        core = e[start:]
        core = core[:-2] if len(core) > 6 else core
        if len(core) >= 6: out.add(core)
        u = base64.urlsafe_b64encode(b'x' * off + raw).decode().rstrip('=')[start:]
        u = u[:-2] if len(u) > 6 else u
        if len(u) >= 6: out.add(u)
    return out

def files():
    for item in SCAN:
        p = os.path.join(ROOT, item)
        if os.path.isfile(p): yield p
        elif os.path.isdir(p):
            for d, _, fs in os.walk(p):
                for f in fs: yield os.path.join(d, f)

def refang(v):
    v = v.replace('[.]', '.').replace('[@]', '@').replace('hxxp', 'http')
    return v

def main():
    terms = []
    tf = os.environ.get('PII_TERMS_FILE') or '/workspace/phish-work/pii_terms.txt'
    if os.path.isfile(tf):
        terms = [t.strip() for t in open(tf, encoding='utf-8') if t.strip()]
        print(f'[i] loaded {len(terms)} private PII terms from {tf} (not printed)')
    else:
        print('[!] no PII_TERMS_FILE found - only generic checks will run')
    pii_pats = []
    for t in terms:
        forms = {t, urllib.parse.quote(t), urllib.parse.quote(t, safe=''), t.encode().hex()}
        forms |= b64_variants(t)
        forms |= {f.lower() for f in list(forms)}
        pii_pats.append((t, [f for f in forms if len(f) >= 4]))
    findings = []
    texts = {}
    for p in files():
        rel = os.path.relpath(p, ROOT)
        t = open(p, encoding='utf-8', errors='replace').read()
        texts[rel] = t
    ioc_file = os.path.join(ROOT, 'iocs', 'all_iocs_defanged.json')
    iocs = json.load(open(ioc_file))['iocs'] if os.path.isfile(ioc_file) else []
    n_ioc = 0
    for rel, t in texts.items():
        low = t.lower()
        # 1. private PII terms + encodings
        for term, forms in pii_pats:
            for f in forms:
                if f in low or f in t:
                    findings.append((rel, 'PII-term', f'private term #{terms.index(term)+1} (form len {len(f)})'))
                    break
        # 2. generic PII: emails, %40, Base64 of '@', Base64 tokens that decode to an address
        for m in EMAIL.finditer(t):
            if '[@]' not in m.group(0) and '[REDACTED' not in m.group(0): findings.append((rel, 'raw-email', m.group(0)[:3] + '***'))
        if '%40' in t or '%2540' in t: findings.append((rel, 'url-encoded-@', '%40'))
        for tok in B64TOK.findall(t):
            for cand in (tok, tok + '=' * (-len(tok) % 4)):
                try:
                    dec = base64.b64decode(cand.replace('-', '+').replace('_', '/'), validate=False).decode('utf-8', 'ignore')
                except (binascii.Error, ValueError):
                    continue
                if '@' in dec and re.search(r'\w@\w', dec): findings.append((rel, 'base64-email', tok[:6] + '***'))
                for term, _ in pii_pats:
                    if len(term) >= 5 and term.lower() in dec.lower(): findings.append((rel, 'base64-PII', tok[:6] + '***'))
        # 3. defang checks (comment lines naming a header, e.g. "# Redaction" are fine)
        for m in LIVE.finditer(t): findings.append((rel, 'live-url', t[m.start():m.start()+20]))
        for m in HOST.finditer(t): findings.append((rel, 'undefanged-domain', m.group(0)))
        for m in IPV4.finditer(t): findings.append((rel, 'undefanged-ip', m.group(0)))
    # 4. refanged IOC leakage
    for i in iocs:
        v = refang(i['indicator_defanged']).lower()
        v = v if i['type'] != 'phone' else None
        if not v: continue
        n_ioc += 1
        for rel, t in texts.items():
            if v in t.lower(): findings.append((rel, 'ioc-undefanged', i['indicator_defanged']))
    print(f'[i] scanned {len(texts)} files, {n_ioc} IOCs refanged-and-searched')
    seen = set(); uniq = []
    for f in findings:
        if f not in seen: seen.add(f); uniq.append(f)
    pii_hits = [f for f in uniq if f[1] in ('PII-term', 'raw-email', 'url-encoded-@', 'base64-email', 'base64-PII')]
    def_hits = [f for f in uniq if f not in pii_hits]
    for f in uniq: print('  FINDING', f)
    print(f'PII leaks: {len(pii_hits)}   undefanged IOCs / live URLs: {len(def_hits)}')
    if uniq:
        print('RESULT: FAIL'); sys.exit(1)
    print('RESULT: PASS (0 PII leaks, 0 undefanged IOCs, 0 live URLs)')

if __name__ == '__main__':
    main()
