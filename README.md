# PhishLens

An offline phishing email triage tool. Give it `.eml` files and it scores each one from 0 to 100 and lists exactly which indicators fired.

**About this project:** a learning project, designed and built with AI help, and tested only on synthetic sample emails in `samples/`. It is not a production mail filter and makes no claim about real-world detection rates.

## What it checks

| Rule | Looks for | MITRE ATT&CK |
|---|---|---|
| reply-to-mismatch | Reply-To domain differs from From | T1566 |
| display-name-spoof | Brand name in display name, different sender domain | T1566 |
| spf / dkim / dmarc | Failing results in `Authentication-Results` | T1566.001 |
| lookalike-domain | `paypa1.com` style sender or link domains | T1566.002 |
| link-text-mismatch | Link text shows one site, href goes to another | T1566.002 |
| ip-url, punycode, shortener, plain-http, deep-subdomain | Suspicious URL traits | T1566.002 |
| urgency-language | Pressure phrases ("verify your account immediately") | T1566 |
| risky-attachment, double-extension | `.exe`, `.js`, `statement.pdf.exe`, macro files | T1566.001 |

Score: 60+ likely phishing, 30-59 suspicious, below 30 likely safe. Every finding shows its points, so the score is explainable.

## Use

```
python -m phishlens samples
python -m phishlens samples --format html --output report.html
python -m phishlens mail.eml --format json --fail-on 60
```

`--fail-on N` exits with code 1 if any email scores N or higher.

## Test

```
python -m unittest discover -s tests
```

## Limits

- Header results are read as written; it does not verify SPF/DKIM itself.
- Small built-in brand list. No URL reputation, no DNS lookups, no attachment scanning.
- Rules are simple heuristics and can give false positives and false negatives.

Python 3.9+, standard library only. MIT license.
