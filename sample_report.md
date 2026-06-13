# Phishing Email Analysis Report

> by [@dipeshxdd](https://github.com/dipeshxdd)

**Date:** 2026-06-13 18:14:07  **Risk:** 🔴 **Critical** (100/100)

---

## Headers

| Field | Value |
|-------|-------|
| From | `"PayPal Security" <security@paypa1-alert.com>` |
| Subject | `Urgent: Your PayPal account has been limited` |
| Reply-To | `collect@evil-harvest.ru` |
| Return-Path | `<bounce@spamserver.cn>` |
| X-Originating-IP | `45.89.103.12` |

---

## Routing IPs

- `45.89.103.12`
- `103.21.244.5`

---

## Authentication

| Check | Result | Notes |
|-------|--------|-------|
| SPF | `FAIL` | From domain (paypa1-alert.com) != Return-Path domain (spamserver.cn) |
| DKIM | `FAIL` | Reply-To domain (evil-harvest.ru) differs from From domain |
| DMARC | `FAIL` | — |

> ⚠️ **SPOOFING SUSPECTED**

---

## URLs (Defanged)

- `hxxp://paypal-secure-verify[.]evil-harvest[.]ru/login?ref=ABC123`

---

## Phishing Keywords

- "verify your account"
- "confirm your identity"
- "update your payment"
- "unauthorized access"
- "click here immediately"
- "your account will be closed"
- "verify now"
- "action required"
- "unusual activity"
- "security alert"
- "reset your password"
- "immediately"
- "dear customer"

---

## IOCs

### IP
- `45.89.103.12`
- `103.21.244.5`

### URL
- `hxxp://paypal-secure-verify[.]evil-harvest[.]ru/login?ref=ABC123`

### DOMAIN
- `paypal-secure-verify.evil-harvest.ru`

---

## Recommended Actions

- [ ] Block sender IPs at firewall
- [ ] Block malicious domains at DNS
- [ ] Submit to VirusTotal / PhishTank
- [ ] Alert affected users
- [ ] Check mail logs for similar emails
- [ ] Preserve .eml as evidence

---

| Factor | Result |
|--------|--------|
| Spoofing | ⚠️ Yes |
| Phishing Keywords | 13 found |
| **Risk** | **🔴 Critical (100/100)** |

*by [phishing-analyzer](https://github.com/dipeshxdd/phishing-analyzer) — @dipeshxdd*