# Phishing Triage Analyzer — Project 3

**DecodeLabs Cyber Security Industrial Training — Batch 2026**
**Track:** Phishing Awareness Analysis
**Author:** Abdulrauf Hassan Kassim

A rule-based triage tool that inspects a raw email (headers + body) and applies
the **Pause → Verify → Report** decision tree from the Project 3 briefing. It
scores the message against 13 documented red-flag categories and returns a
clear verdict and recommended action, so a non-expert user can triage a
suspicious email in seconds.

```
SAFE        (score < 15)   -> Close
SUSPICIOUS  (score 15–44)  -> Warn User
MALICIOUS   (score ≥ 45,   -> Block Domain & Escalate
 or a critical flag fires)
```

## Features

- **Single CLI + GUI file** — one script, two interfaces, zero extra
  dependencies (Python standard library only: `argparse`, `email`, `re`,
  `tkinter`).
- **13 red-flag detectors**, mirroring the training deck's threat taxonomy:

  | # | Red Flag | What it catches |
  |---|---|---|
  | RF1 | Sender–Display Name Mismatch | "Microsoft Support" sent from a Gmail-style domain |
  | RF2 / RF2b | Typosquatted / Combosquatted Domain | `paypa1.com`, `yourcompany-secure-login.com` (Levenshtein distance ≤ 2) |
  | RF3 | Reply-To ≠ From Domain | Silent reply redirection to a harvesting address |
  | RF4 | Suspicious Forwarded Chain | Forged `FW:` urgent threads |
  | RF5 | Urgency / Time-Pressure Language | "24 hours", "account will be locked" (negation-aware, so "non-urgent" is *not* flagged) |
  | RF6 | Authority Impersonation | CEO / IT Security / law-enforcement name-dropping |
  | RF7 | Sensitive Info / Payment Request | passwords, OTPs, wire transfers, gift cards |
  | RF8 | Secrecy / Bypass-Procedure Request | "do not discuss", "strictly confidential" |
  | RF9 | Generic Greeting | "Dear Customer" mass-mail indicator |
  | RF10 | Dangerous Attachment Extension | `.exe .scr .js .iso .hta` etc. |
  | RF11a–c | Malicious Links | IP-based URLs, shorteners, nested-subdomain traps |
  | RF12 | Callback Phishing (TOAD) | Phone-only lures with no link |
  | RF13 | MFA Fatigue | Repeated authenticator "Approve" push-bombing |

- **Weighted scoring engine** — each flag carries a severity weight; critical
  flags (malware attachment, IP-link, typosquat, subdomain trap) force an
  automatic MALICIOUS verdict regardless of total score.
- **CLI** with `argparse`: analyze a single file, pipe raw text, batch-scan a
  whole folder of samples, or export JSON for downstream tooling.
- **GUI** (Tkinter, dark-themed): paste or open an email, click **Analyze**,
  and get a colour-coded verdict (green/amber/red) with the full flag
  breakdown, plus **Open File**, **Save Report**, and **Clear** actions.
- **6 realistic sample emails** included in `samples/` — 4 malicious/
  suspicious (BEC wire fraud, IT credential phish, TOAD callback scam,
  quishing/QR + ISO payload) and 1 clean legitimate email, so the tool can
  be demonstrated end-to-end immediately.

## Installation

Requires Python 3.8+. No third-party packages — `tkinter` ships with the
standard CPython installer on Windows/macOS; on Linux install it via your
package manager if missing:

```bash
# Debian/Ubuntu, only if tkinter is missing
sudo apt-get install python3-tk
```

## Usage

### GUI mode (default)

```bash
python phishing_analyzer.py
# or explicitly
python phishing_analyzer.py --gui
```

Paste a raw email into the left panel and click **Analyze Email**.

### CLI mode

Analyze a single file:
```bash
python phishing_analyzer.py analyze --file samples/sample_02_it_password_reset.txt
```

Analyze raw text directly:
```bash
python phishing_analyzer.py analyze --text "From: ...\nSubject: ...\n\nBody text"
```

Pipe an email in via stdin:
```bash
cat samples/sample_01_bec_wire_transfer.txt | python phishing_analyzer.py analyze
```

Get machine-readable JSON output and save it:
```bash
python phishing_analyzer.py analyze -f samples/sample_05_quishing_qr.txt --json --save report.json
```

Batch-scan an entire folder (prints each report plus a summary table):
```bash
python phishing_analyzer.py batch --dir samples
```

List available sample files:
```bash
python phishing_analyzer.py list-samples --dir samples
```

## How the email is parsed

The tool first attempts standard RFC 5322 parsing via Python's `email`
module (so proper `.eml` files with real headers work out of the box). If
`From:` / `Subject:` headers aren't found in that structured form, it falls
back to a simple line-based header scan, and finally treats the entire input
as body text if no headers are present at all — so a plain pasted email
still gets analyzed.

## Sample Email Verdicts (as shipped)

| File | Verdict | Score | Key Flags |
|---|---|---|---|
| `sample_01_bec_wire_transfer.txt` | MALICIOUS | 123 | Reply-To mismatch, urgency, secrecy, `.exe` attachment |
| `sample_02_it_password_reset.txt` | MALICIOUS | 144 | Display-name spoof, IP-based link, urgency |
| `sample_03_legit_project_update.txt` | SAFE | 0 | — |
| `sample_04_callback_scam_toad.txt` | SUSPICIOUS | 29 | Urgency, generic greeting |
| `sample_05_quishing_qr.txt` | MALICIOUS | 76 | Combosquatted domain, `.iso` attachment |
| `sample_06_mfa_fatigue.txt` | SUSPICIOUS | 33 | Authority impersonation, MFA fatigue |

## Project Structure

```
project3/
├── phishing_analyzer.py     # merged CLI + GUI tool
├── README.md                 # this file
├── samples/                  # 6 sample emails for demonstration
│   ├── sample_01_bec_wire_transfer.txt
│   ├── sample_02_it_password_reset.txt
│   ├── sample_03_legit_project_update.txt
│   ├── sample_04_callback_scam_toad.txt
│   ├── sample_05_quishing_qr.txt
│   └── sample_06_mfa_fatigue.txt
└── Project3_Report.docx      # structured project report
```

## Key Skills Demonstrated

Threat analysis · social-engineering pattern recognition · email header
forensics (SPF/DKIM-adjacent domain reasoning) · URL/domain heuristics
(typosquatting, homoglyphs, combosquatting, nested-subdomain traps) ·
Python CLI design with `argparse` · Tkinter GUI development · rule-based
scoring-system design.

## Disclaimer

This is an educational triage aid, not a substitute for a production
email-security gateway (SPF/DKIM/DMARC enforcement, sandboxed attachment
detonation, threat-intel feeds). Always verify a suspicious message through
a secondary, out-of-band channel before acting on it.
