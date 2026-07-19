#!/usr/bin/env python3
"""
================================================================================
 Phishing Triage Analyzer
 DecodeLabs Cyber Security Industrial Training — Batch 2026
 Project 3: Phishing Awareness Analysis
================================================================================

A non-expert triage tool that inspects a raw email (headers + body, .eml or
.txt) and applies the "Pause, Verify, Report" decision tree taught in the
Project 3 briefing. It scores the message against 11+ documented red flags
(sender-domain mismatch, lookalike/typosquatted domains, urgency & authority
language, dangerous attachments, credential-harvesting links, MFA-fatigue
patterns, callback-scam phone numbers, etc.) and returns a verdict:

    SAFE        -> Close
    SUSPICIOUS  -> Warn User
    MALICIOUS   -> Block & Escalate

Usage (CLI):
    python phishing_analyzer.py analyze --file samples/sample_02_bec.txt
    python phishing_analyzer.py analyze --text "paste raw email here"
    python phishing_analyzer.py batch --dir samples/
    python phishing_analyzer.py list-samples

Usage (GUI):
    python phishing_analyzer.py
    python phishing_analyzer.py --gui

Author: Abdulrauf Hassan Kassim
"""

import argparse
import os
import re
import sys
import json
from dataclasses import dataclass, field
from datetime import datetime
from email import message_from_string
from email.policy import default as email_default_policy

# --------------------------------------------------------------------------
# 1. KNOWLEDGE BASE  (mirrors the Project 3 slide deck red-flag taxonomy)
# --------------------------------------------------------------------------

TRUSTED_BRANDS = [
    "microsoft", "office365", "outlook", "google", "gmail", "amazon",
    "paypal", "apple", "netflix", "linkedin", "facebook", "meta",
    "chatgpt", "openai", "dhl", "fedex", "ups", "bankofamerica",
    "chase", "hsbc", "safaricom", "mpesa", "kcb", "equitybank",
]

URGENCY_WORDS = [
    "urgent", "immediately", "immediate action", "act now", "asap",
    "expires in", "final notice", "account will be locked",
    "account has been locked", "24 hours", "within 30 minutes",
    "suspended", "verify your account", "unauthorized login",
    "unusual activity", "confirm now", "response required",
]

AUTHORITY_WORDS = [
    "ceo", "chief executive", "director", "hr department",
    "it security", "it support", "law enforcement", "irs",
    "kra", "police", "legal action", "compliance team",
]

SENSITIVE_INFO_REQUESTS = [
    "password", "otp", "one-time code", "one time password", "pin number",
    "verification code", "mfa code", "authenticator code", "ssn",
    "social security", "credit card number", "cvv", "wire transfer",
    "bank details", "account number", "routing number", "update your billing",
    "confirm your payment", "gift card",
]

SECRECY_BYPASS_WORDS = [
    "do not discuss", "strictly confidential", "keep this between us",
    "bypass standard procedure", "don't tell", "without informing",
    "off the books",
]

DANGEROUS_ATTACHMENT_EXT = [
    ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".iso", ".img",
    ".bat", ".cmd", ".ps1", ".hta", ".lnk", ".jar", ".msi", ".wsf",
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly",
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear valued customer",
    "dear account holder", "dear sir/madam", "dear member",
]

IP_URL_PATTERN = re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
URL_PATTERN = re.compile(r"https?://[^\s\"'<>\)]+")
PHONE_CALLBACK_PATTERN = re.compile(
    r"\bcall\b.{0,40}\b(1-?800|0800|\+?\d{7,15})\b|\b(1-?800|\+?\d{7,15})\b.{0,40}\bcall\b",
    re.IGNORECASE,
)
COMBOSQUAT_KEYWORDS = ["secure", "login", "verify", "update", "account", "support", "confirm"]


@dataclass
class RedFlag:
    code: str
    title: str
    detail: str
    weight: int


@dataclass
class TriageResult:
    subject: str = ""
    sender: str = ""
    flags: list = field(default_factory=list)
    score: int = 0
    verdict: str = "SAFE"
    action: str = "Close"

    def to_dict(self):
        return {
            "subject": self.subject,
            "sender": self.sender,
            "score": self.score,
            "verdict": self.verdict,
            "action": self.action,
            "flags": [
                {"code": f.code, "title": f.title, "detail": f.detail, "weight": f.weight}
                for f in self.flags
            ],
        }


# --------------------------------------------------------------------------
# 2. CORE ANALYSIS ENGINE
# --------------------------------------------------------------------------

def _extract_domain(address: str) -> str:
    match = re.search(r"@([\w.-]+)", address or "")
    return match.group(1).lower() if match else ""


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(
                prev[j] + 1,
                cur[j - 1] + 1,
                prev[j - 1] + (ca != cb),
            )
        prev = cur
    return prev[-1]


def parse_email(raw: str):
    """Parse raw email text. Supports proper .eml headers or a loose
    'From/Subject/Body' plain text layout; falls back to treating the
    whole input as body text with no headers."""
    msg = message_from_string(raw, policy=email_default_policy)
    from_hdr = msg.get("From", "") or ""
    subject = msg.get("Subject", "") or ""
    reply_to = msg.get("Reply-To", "") or ""

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    body += part.get_content()
                except Exception:
                    pass
    else:
        try:
            body = msg.get_content()
        except Exception:
            body = raw

    if not from_hdr and not subject and not body.strip():
        body = raw  # totally unstructured paste

    if not from_hdr:
        m = re.search(r"^From:\s*(.+)$", raw, re.MULTILINE | re.IGNORECASE)
        if m:
            from_hdr = m.group(1).strip()
    if not subject:
        m = re.search(r"^Subject:\s*(.+)$", raw, re.MULTILINE | re.IGNORECASE)
        if m:
            subject = m.group(1).strip()
    if not body or body == raw:
        # strip header block for body-only text if headers were found separately
        stripped = re.sub(r"^(From|To|Subject|Reply-To|Date):.*$", "", raw,
                           flags=re.MULTILINE | re.IGNORECASE)
        body = stripped.strip()

    return from_hdr.strip(), subject.strip(), reply_to.strip(), body.strip()


def analyze_email(raw: str) -> TriageResult:
    from_hdr, subject, reply_to, body = parse_email(raw)
    full_text = f"{subject}\n{body}".lower()
    result = TriageResult(subject=subject or "(no subject found)",
                           sender=from_hdr or "(no sender header found)")
    flags = []

    # --- Red Flag 1: Sender / Display-name domain mismatch -----------------
    display_match = re.match(r'^"?([^"<]*)"?\s*<(.+)>$', from_hdr.strip())
    if display_match:
        display_name, address = display_match.group(1).strip(), display_match.group(2).strip()
        domain = _extract_domain(address)
        for brand in TRUSTED_BRANDS:
            if brand in display_name.lower() and brand not in domain:
                flags.append(RedFlag(
                    "RF1", "Sender-Display Name Mismatch",
                    f"Display name references '{brand.title()}' but the actual sending "
                    f"domain is '{domain}', which does not belong to {brand.title()}.",
                    25))
                break

    # --- Red Flag 2: Lookalike / typosquatted / combosquatted domain -------
    sender_domain = _extract_domain(from_hdr)
    if sender_domain:
        root = sender_domain.split(".")[-2] if "." in sender_domain else sender_domain
        for brand in TRUSTED_BRANDS:
            if brand == root:
                continue
            dist = _levenshtein(brand, root)
            if 0 < dist <= 2 and len(root) >= 4:
                flags.append(RedFlag(
                    "RF2", "Typosquatted / Lookalike Domain",
                    f"Sending domain '{sender_domain}' closely resembles trusted brand "
                    f"'{brand}.com' (edit distance {dist}) — likely typosquatting.",
                    30))
                break
        if any(kw in sender_domain for kw in COMBOSQUAT_KEYWORDS) and \
           any(brand in sender_domain for brand in TRUSTED_BRANDS):
            flags.append(RedFlag(
                "RF2b", "Combosquatted Domain",
                f"Domain '{sender_domain}' appends security-related words to a brand "
                f"name (e.g. '-secure-login') to appear legitimate.",
                20))

    # --- Red Flag 3: Reply-To differs from From domain ---------------------
    if reply_to:
        reply_domain = _extract_domain(reply_to)
        if reply_domain and sender_domain and reply_domain != sender_domain:
            flags.append(RedFlag(
                "RF3", "Reply-To / From Domain Mismatch",
                f"Replies are silently redirected from '{sender_domain}' to "
                f"'{reply_domain}', a common credential-harvesting technique.",
                20))

    # --- Red Flag 4: Fake forwarded chain / FW: subject spoofing -----------
    if subject.lower().startswith(("fw:", "fwd:")) and "urgent" in subject.lower():
        flags.append(RedFlag(
            "RF4", "Suspicious Forwarded Chain",
            "Subject is a 'FW:' urgent alert — attackers often forge forwarded "
            "threads to borrow the credibility of a real conversation.", 10))

    # --- Red Flag 5: Urgency / time-pressure language -----------------------
    def _negated(word, text):
        for m in re.finditer(re.escape(word), text):
            prefix = text[max(0, m.start() - 12):m.start()]
            if re.search(r"\b(no|non|not|without)[\s-]*$", prefix):
                continue
            return False
        return True

    hits = [w for w in URGENCY_WORDS if w in full_text and not _negated(w, full_text)]
    if hits:
        flags.append(RedFlag(
            "RF5", "Urgency / Time-Pressure Language",
            f"Message uses fight-or-flight urgency cues: {', '.join(sorted(set(hits))[:5])}.",
            15 + 3 * min(len(hits), 4)))

    # --- Red Flag 6: Authority impersonation --------------------------------
    hits = [w for w in AUTHORITY_WORDS if w in full_text]
    if hits:
        flags.append(RedFlag(
            "RF6", "Authority Impersonation",
            f"Message invokes an authority figure/department to demand compliance: "
            f"{', '.join(sorted(set(hits))[:4])}.",
            10 + 3 * min(len(hits), 3)))

    # --- Red Flag 7: Request for sensitive info / payment -------------------
    hits = [w for w in SENSITIVE_INFO_REQUESTS if w in full_text]
    if hits:
        flags.append(RedFlag(
            "RF7", "Request for Sensitive Info or Payment",
            f"Message requests credentials, codes, or financial action: "
            f"{', '.join(sorted(set(hits))[:5])}.",
            20 + 4 * min(len(hits), 4)))

    # --- Red Flag 8: Secrecy / bypass-procedure request ----------------------
    hits = [w for w in SECRECY_BYPASS_WORDS if w in full_text]
    if hits:
        flags.append(RedFlag(
            "RF8", "Secrecy or Bypass-Procedure Request",
            f"Message demands secrecy or explicitly asks to bypass normal "
            f"procedure: {', '.join(sorted(set(hits))[:3])}.",
            25))

    # --- Red Flag 9: Generic greeting (mass phishing indicator) ------------
    if any(g in full_text for g in GENERIC_GREETINGS):
        flags.append(RedFlag(
            "RF9", "Generic Greeting",
            "Message opens with a generic greeting instead of the recipient's "
            "name — typical of mass, low-personalisation phishing.", 8))

    # --- Red Flag 10: Dangerous attachment extensions ------------------------
    for ext in DANGEROUS_ATTACHMENT_EXT:
        if ext in full_text:
            flags.append(RedFlag(
                "RF10", "Dangerous Attachment Extension",
                f"Message references a file with a high-risk extension '{ext}' "
                f"commonly used to deliver malware.", 30))
            break

    # --- Red Flag 11: URLs — IP-based links, shorteners, subdomain traps ----
    urls = URL_PATTERN.findall(body)
    for url in urls:
        if IP_URL_PATTERN.match(url):
            flags.append(RedFlag(
                "RF11a", "IP-Address Based Link",
                f"Link points directly to a raw IP address ({url}) instead of a "
                f"named domain — a strong phishing indicator.", 25))
            break
    for url in urls:
        if any(short in url for short in URL_SHORTENERS):
            flags.append(RedFlag(
                "RF11b", "Shortened URL",
                f"Link uses a URL-shortening service ({url}), which conceals the "
                f"true destination domain.", 15))
            break
    for url in urls:
        host = re.sub(r"^https?://", "", url).split("/")[0]
        labels = host.split(".")
        if len(labels) >= 4:
            true_root = ".".join(labels[-2:])
            if any(brand in host for brand in TRUSTED_BRANDS) and \
               not any(brand == labels[-2] for brand in TRUSTED_BRANDS):
                flags.append(RedFlag(
                    "RF11c", "Nested Subdomain Trap",
                    f"URL buries a trusted brand name in a fake subdomain while the "
                    f"true root domain is '{true_root}' — read right to left.", 25))
                break

    # --- Red Flag 12: Callback / TOAD scam (phone number, no link) ---------
    if PHONE_CALLBACK_PATTERN.search(full_text) and not urls:
        flags.append(RedFlag(
            "RF12", "Callback Phishing (TOAD)",
            "Message contains no malicious link, only a phone number urging a "
            "callback — a Telephone-Oriented Attack Delivery pattern.", 15))

    # --- Red Flag 13: MFA fatigue --------------------------------------------
    if full_text.count("approve") >= 2 and "mfa" in full_text or "authenticator" in full_text:
        flags.append(RedFlag(
            "RF13", "MFA Fatigue Pattern",
            "Message references repeated authenticator approval prompts — "
            "consistent with an MFA-fatigue push-bombing attack.", 20))

    result.flags = flags
    result.score = sum(f.weight for f in flags)

    if result.score >= 45 or any(f.code in ("RF10", "RF2", "RF11a", "RF11c") for f in flags):
        result.verdict = "MALICIOUS"
        result.action = "Block Domain & Escalate"
    elif result.score >= 15:
        result.verdict = "SUSPICIOUS"
        result.action = "Warn User"
    else:
        result.verdict = "SAFE"
        result.action = "Close"

    return result


# --------------------------------------------------------------------------
# 3. REPORT RENDERING (shared by CLI and GUI)
# --------------------------------------------------------------------------

VERDICT_SYMBOL = {"SAFE": "[SAFE]", "SUSPICIOUS": "[SUSPICIOUS]", "MALICIOUS": "[MALICIOUS]"}


def render_text_report(result: TriageResult) -> str:
    lines = []
    lines.append("=" * 72)
    lines.append(" PHISHING TRIAGE REPORT")
    lines.append("=" * 72)
    lines.append(f" Subject : {result.subject}")
    lines.append(f" Sender  : {result.sender}")
    lines.append(f" Score   : {result.score}")
    lines.append(f" Verdict : {VERDICT_SYMBOL[result.verdict]} {result.verdict}")
    lines.append(f" Action  : {result.action}")
    lines.append("-" * 72)
    if result.flags:
        lines.append(f" Red flags detected ({len(result.flags)}):")
        for f in result.flags:
            lines.append(f"   [{f.code}] {f.title}  (+{f.weight})")
            lines.append(f"        -> {f.detail}")
    else:
        lines.append(" No red flags detected.")
    lines.append("=" * 72)
    return "\n".join(lines)


# --------------------------------------------------------------------------
# 4. CLI
# --------------------------------------------------------------------------

def cmd_analyze(args):
    if args.file:
        with open(args.file, "r", encoding="utf-8", errors="ignore") as fh:
            raw = fh.read()
    elif args.text:
        raw = args.text
    else:
        print("Reading email from stdin. End input with Ctrl+D (Ctrl+Z on Windows):")
        raw = sys.stdin.read()

    result = analyze_email(raw)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(render_text_report(result))

    if args.save:
        with open(args.save, "w", encoding="utf-8") as fh:
            if args.json:
                json.dump(result.to_dict(), fh, indent=2)
            else:
                fh.write(render_text_report(result))
        print(f"\nReport saved to {args.save}")


def cmd_batch(args):
    directory = args.dir
    if not os.path.isdir(directory):
        print(f"Directory not found: {directory}")
        sys.exit(1)
    files = sorted(f for f in os.listdir(directory) if f.endswith(".txt") or f.endswith(".eml"))
    if not files:
        print("No .txt/.eml sample files found in that directory.")
        return
    summary = []
    for fname in files:
        path = os.path.join(directory, fname)
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            result = analyze_email(fh.read())
        summary.append((fname, result))
        print(render_text_report(result))
        print()

    print("=" * 72)
    print(" BATCH SUMMARY")
    print("=" * 72)
    for fname, result in summary:
        print(f" {fname:35s}  score={result.score:<4d} "
              f"{VERDICT_SYMBOL[result.verdict]:<14s} -> {result.action}")


def cmd_list_samples(args):
    directory = args.dir
    if not os.path.isdir(directory):
        print(f"Directory not found: {directory}")
        return
    for fname in sorted(os.listdir(directory)):
        print(fname)


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="phishing_analyzer.py",
        description="DecodeLabs Project 3 — Phishing Triage Analyzer "
                     "(Pause, Verify, Report decision engine).",
    )
    parser.add_argument("--gui", action="store_true", help="Force-launch the GUI.")
    sub = parser.add_subparsers(dest="command")

    p_analyze = sub.add_parser("analyze", help="Analyze a single email.")
    src = p_analyze.add_mutually_exclusive_group()
    src.add_argument("--file", "-f", help="Path to a .txt/.eml email file.")
    src.add_argument("--text", "-t", help="Raw email text passed directly.")
    p_analyze.add_argument("--json", action="store_true", help="Output as JSON.")
    p_analyze.add_argument("--save", "-s", help="Save the report to this file.")
    p_analyze.set_defaults(func=cmd_analyze)

    p_batch = sub.add_parser("batch", help="Analyze every sample in a directory.")
    p_batch.add_argument("--dir", "-d", default="samples", help="Directory of sample emails.")
    p_batch.set_defaults(func=cmd_batch)

    p_list = sub.add_parser("list-samples", help="List available sample email files.")
    p_list.add_argument("--dir", "-d", default="samples")
    p_list.set_defaults(func=cmd_list_samples)

    return parser


# --------------------------------------------------------------------------
# 5. GUI  (Tkinter — stdlib only)
# --------------------------------------------------------------------------

def launch_gui():
    import tkinter as tk
    from tkinter import scrolledtext, filedialog, messagebox

    BG = "#0f1117"
    PANEL = "#171a23"
    ACCENT = "#5eead4"
    TEXT = "#e6e6e6"
    MUTED = "#8b91a7"
    SAFE_COLOR = "#4ade80"
    SUSPICIOUS_COLOR = "#facc15"
    MALICIOUS_COLOR = "#f87171"

    root = tk.Tk()
    root.title("DecodeLabs — Phishing Triage Analyzer (Project 3)")
    root.geometry("980x700")
    root.configure(bg=BG)

    header = tk.Frame(root, bg=BG)
    header.pack(fill="x", padx=20, pady=(16, 4))
    tk.Label(header, text="🛡  Phishing Triage Analyzer", bg=BG, fg=ACCENT,
              font=("Segoe UI", 18, "bold")).pack(anchor="w")
    tk.Label(header, text="Paste a raw email (headers + body) and click Analyze. "
                          "Pause · Verify · Report.",
              bg=BG, fg=MUTED, font=("Segoe UI", 10)).pack(anchor="w")

    body_frame = tk.Frame(root, bg=BG)
    body_frame.pack(fill="both", expand=True, padx=20, pady=10)
    body_frame.columnconfigure(0, weight=1)
    body_frame.columnconfigure(1, weight=1)
    body_frame.rowconfigure(1, weight=1)

    tk.Label(body_frame, text="RAW EMAIL INPUT", bg=BG, fg=MUTED,
              font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w")
    tk.Label(body_frame, text="TRIAGE REPORT", bg=BG, fg=MUTED,
              font=("Segoe UI", 9, "bold")).grid(row=0, column=1, sticky="w", padx=(12, 0))

    input_box = scrolledtext.ScrolledText(body_frame, bg=PANEL, fg=TEXT,
                                           insertbackground=TEXT, wrap="word",
                                           font=("Consolas", 10), relief="flat")
    input_box.grid(row=1, column=0, sticky="nsew", pady=(4, 0))
    input_box.insert("1.0",
        "From: \"Microsoft Support\" <support@logins-updates.com>\n"
        "Subject: FW: Urgent Your Account Security Alert\n\n"
        "Dear Customer,\n\n"
        "We detected unusual activity on your account. Your account will be "
        "locked in 30 minutes unless you verify your password immediately.\n\n"
        "Click here: http://185.23.44.9/verify\n\n"
        "Do not discuss this with anyone.\n")

    output_box = scrolledtext.ScrolledText(body_frame, bg=PANEL, fg=TEXT,
                                            wrap="word", font=("Consolas", 10),
                                            relief="flat", state="disabled")
    output_box.grid(row=1, column=1, sticky="nsew", padx=(12, 0), pady=(4, 0))

    verdict_var = tk.StringVar(value="")
    verdict_label = tk.Label(root, textvariable=verdict_var, bg=BG,
                              font=("Segoe UI", 13, "bold"))
    verdict_label.pack(pady=(0, 6))

    def set_output(text, tag_color=None):
        output_box.configure(state="normal")
        output_box.delete("1.0", "end")
        output_box.insert("1.0", text)
        output_box.configure(state="disabled")

    def do_analyze():
        raw = input_box.get("1.0", "end").strip()
        if not raw:
            messagebox.showwarning("No input", "Paste an email first.")
            return
        result = analyze_email(raw)
        set_output(render_text_report(result))
        color = {"SAFE": SAFE_COLOR, "SUSPICIOUS": SUSPICIOUS_COLOR,
                 "MALICIOUS": MALICIOUS_COLOR}[result.verdict]
        verdict_var.set(f"Verdict: {result.verdict}   |   Score: {result.score}   |   "
                         f"Recommended Action: {result.action}")
        verdict_label.configure(fg=color)

    def do_open_file():
        path = filedialog.askopenfilename(
            filetypes=[("Email files", "*.txt *.eml"), ("All files", "*.*")])
        if path:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                input_box.delete("1.0", "end")
                input_box.insert("1.0", fh.read())

    def do_save_report():
        text = output_box.get("1.0", "end").strip()
        if not text:
            messagebox.showwarning("Nothing to save", "Run an analysis first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt",
                                             filetypes=[("Text file", "*.txt")])
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            messagebox.showinfo("Saved", f"Report saved to {path}")

    def do_clear():
        input_box.delete("1.0", "end")
        set_output("")
        verdict_var.set("")

    btn_frame = tk.Frame(root, bg=BG)
    btn_frame.pack(pady=(0, 16))

    def styled_button(parent, text, command, bg=ACCENT, fg="#0f1117"):
        b = tk.Button(parent, text=text, command=command, bg=bg, fg=fg,
                       activebackground=bg, activeforeground=fg,
                       font=("Segoe UI", 10, "bold"), relief="flat",
                       padx=16, pady=8, cursor="hand2")
        return b

    styled_button(btn_frame, "Analyze Email", do_analyze).grid(row=0, column=0, padx=6)
    styled_button(btn_frame, "Open File...", do_open_file, bg=PANEL, fg=TEXT).grid(row=0, column=1, padx=6)
    styled_button(btn_frame, "Save Report...", do_save_report, bg=PANEL, fg=TEXT).grid(row=0, column=2, padx=6)
    styled_button(btn_frame, "Clear", do_clear, bg=PANEL, fg=TEXT).grid(row=0, column=3, padx=6)

    root.mainloop()


# --------------------------------------------------------------------------
# 6. ENTRY POINT
# --------------------------------------------------------------------------

def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.gui or not args.command:
        launch_gui()
        return

    args.func(args)


if __name__ == "__main__":
    main()
