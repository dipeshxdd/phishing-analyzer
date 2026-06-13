# Phishing Email Analyzer

> Pure Python phishing analysis tool — no AI, just real forensics.

Built by [@dipeshxdd](https://github.com/dipeshxdd) | Bug Bounty Hunter | [dipeshxd.me](https://dipeshxd.me)

## Features
- Header analysis + real sender IP extraction
- SPF / DKIM / DMARC spoofing detection
- URL extraction + defanging
- Attachment hashing (MD5 + SHA256)
- Phishing keyword scanner
- VirusTotal IP + domain lookup
- Risk scoring (0-100)
- Markdown incident report generator

## Usage
```bash
# Demo mode
python3 analyzer.py --demo

# Analyze real .eml file
python3 analyzer.py --email phish.eml

# With VirusTotal
python3 analyzer.py --email phish.eml --vt-key YOUR_KEY

# Generate incident report
python3 analyzer.py --email phish.eml --report
```

## No dependencies — pure Python stdlib

## Disclaimer
Educational purposes only.
