"""
QR code check ("quishing").

Scammers put the bad link inside a QR code image:

    "Your Microsoft 365 password expires today. Scan the code with your
     phone to keep your account."

Why it works for them:
- Link checkers and spam filters read text links. A QR code is just a
  picture, so the link inside is invisible to them.
- You scan it with your PHONE, which usually has none of the protection
  your work computer has, and phone browsers hide most of the address.

How this check works:
- The Chrome extension reads QR codes from images that are INSIDE the
  email (attachments and embedded pictures), using a small QR reader
  bundled with the extension. Nothing is downloaded or uploaded.
- It passes the decoded text here, and we run the SAME link checks we use
  on normal links (lookalike domains, raw IP addresses, shorteners...).
- We also look at the wording: "scan this code to verify your account"
  is a strong sign on its own, even if we couldn't read the code.

LIMITATIONS: images loaded from the internet are never fetched (that would
tell the scammer you opened the email), so QR codes in those images can't
be read. The plain Python version (command line and local server) has no
QR reader, so only the wording part runs there.
"""

import re
from urllib.parse import urlsplit

from detector.findings import Finding
from detector.language import visible_text
from detector.parser import Link
from detector.urls import check_link, defang

MAX_CODES = 5
MAX_CODE_LEN = 2000

SCAN_ASK = re.compile(r"\bscan\b.{0,40}\b(qr|code|barcode)\b|\bqr\s?code\b", re.IGNORECASE)
ACCOUNT_WORDS = re.compile(
    r"(verify|confirm|validate|re-?activate|unlock|restore|update|secure|keep)\s+"
    r"(your\s+)?(account|password|mailbox|identity|login|access|credentials|payment|"
    r"multi.?factor|mfa|2fa|authentication)"
    r"|password\s+(expires?|expired|reset)|(mfa|2fa|two.?factor|multi.?factor)\s+"
    r"(setup|update|required|enrol+ment)|document\s+(shared|waiting)|voicemail",
    re.IGNORECASE)


def _clean_codes(codes):
    """Keep only sane, unique strings."""
    if not isinstance(codes, list):
        return []
    out = []
    for code in codes[:MAX_CODES * 2]:
        if isinstance(code, str):
            code = code.strip()[:MAX_CODE_LEN]
            if code and code not in out:
                out.append(code)
    return out[:MAX_CODES]


def analyze_qr(email, codes=None):
    """
    Takes a ParsedEmail and the text decoded from its QR codes (may be None).
    Returns findings.
    """
    findings = []
    codes = _clean_codes(codes)
    text = visible_text(email)
    asks_to_scan = bool(SCAN_ASK.search(text))
    account_bait = ACCOUNT_WORDS.search(text)

    links_in_codes = []
    for code in codes:
        scheme = code.split(":", 1)[0].lower() if ":" in code else ""
        if scheme in ("http", "https"):
            links_in_codes.append(code)
        elif re.match(r"^(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(/|$)", code, re.IGNORECASE):
            links_in_codes.append("http://" + code)  # phones open bare domains too
        elif scheme in ("javascript", "data", "file", "vbscript"):
            links_in_codes.append(code)

    for url in links_in_codes:
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            host = ""
        link_findings = check_link(Link(url=url, source="qr"))
        for f in link_findings:
            findings.append(Finding("QR code link", f.severity,
                                    f"Inside a QR code image: {f.message}"))

        if account_bait:
            findings.append(Finding(
                "QR login scam", "high",
                f"The email asks you to scan a QR code about your account "
                f"('{' '.join(account_bait.group(0).split())}'), and the code opens "
                f"{defang(url)}. Scammers use QR codes because the link is hidden from "
                "spam filters and you open it on your phone, which has fewer protections. "
                "Go to the company's website yourself instead."))
        else:
            findings.append(Finding(
                "QR code link", "info",
                f"The email has a QR code that opens {defang(url)}"
                + (f" ({host})." if host else ".")
                + " Check that address before scanning it with your phone."))

    if not links_in_codes and asks_to_scan and account_bait:
        findings.append(Finding(
            "QR login scam", "medium",
            "The email asks you to scan a QR code to do something with your account "
            f"('{' '.join(account_bait.group(0).split())}'). We couldn't read the code "
            "itself, but real companies rarely ask you to log in by scanning a code from "
            "an email. Go to their website yourself instead."))

    if codes and not links_in_codes:
        findings.append(Finding(
            "QR code", "info",
            f"Found {len(codes)} QR code(s) without a web link (for example a ticket or "
            "contact card)."))
    return findings
