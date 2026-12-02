"""
Turn a Report into plain JSON-ready data.

Shared by the local server (server.py) and the Chrome extension's
built-in detector (which runs this same Python code inside Chrome).
Leaves out the email body on purpose.
"""

import base64
import binascii
import hashlib
import json
import re
from email import policy
from email.parser import BytesParser

from detector.parser import EmailParseError, parse_email
from detector.scoring import analyze_email
from detector.sender_memory import is_free_address, normalize_name

# Pictures handed to the extension's QR reader. Limits keep a hostile email
# with hundreds of huge images from freezing the browser.
IMAGE_TYPES = ("image/png", "image/jpeg", "image/gif", "image/bmp", "image/webp")
MAX_IMAGES = 6
MAX_IMAGE_BYTES = 3 * 1024 * 1024
MAX_CONTEXT_CHARS = 20_000
DATA_URI = re.compile(
    r"src\s*=\s*[\"']?data:(image/(?:png|jpe?g|gif|bmp|webp));base64,([a-z0-9+/=\s]+)",
    re.IGNORECASE)


def report_to_dict(email, report):
    """Turn a Report into plain JSON. Leaves out the email body on purpose."""
    def finding(f):
        return {"check": f.check, "severity": f.severity, "message": f.message}

    return {
        "verdict": report.verdict,
        "score": report.score,
        "advice": report.advice,
        "email": {
            "from_name": email.from_name,
            "from_address": email.from_address,
            "subject": email.subject,
            "links": len(email.links),
            "attachments": len(email.attachments),
        },
        "auth": report.auth,
        "top_reasons": [finding(f) for f in report.top_reasons],
        "categories": [
            {"name": name, "points": report.category_points[name],
             "findings": [finding(f) for f in findings]}
            for name, findings in report.by_category.items()
        ],
        "notes": report.notes,
    }


def _to_bytes(raw):
    if isinstance(raw, str):
        return raw.encode("utf-8", errors="surrogateescape")
    return raw


def _parse_context(context_json):
    """Context comes from the extension. Treat it as untrusted: size cap, must be a dict."""
    if not context_json or not isinstance(context_json, str) or len(context_json) > MAX_CONTEXT_CHARS:
        return {}
    try:
        data = json.loads(context_json)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def analyze_raw_to_json(raw, context_json=None):
    """
    Raw email (bytes or str) in, JSON text out. Used by the extension.
    context_json (optional): JSON with "qr_codes" and/or "sender_memory".
    Returns {"error": "..."} for input that isn't a valid email.
    """
    try:
        email = parse_email(_to_bytes(raw))
    except EmailParseError as err:
        return json.dumps({"error": str(err)})
    report = analyze_email(email, _parse_context(context_json))
    return json.dumps(report_to_dict(email, report))


def email_images(raw_bytes):
    """
    Pictures inside the email (attached or embedded), as raw bytes, for the
    QR reader. Never includes pictures linked from the internet.
    """
    images = []
    msg = BytesParser(policy=policy.default).parsebytes(bytes(raw_bytes))
    html_parts = []
    for part in msg.walk():
        if len(images) >= MAX_IMAGES:
            break
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        if ctype in IMAGE_TYPES:
            data = part.get_payload(decode=True) or b""
            if 0 < len(data) <= MAX_IMAGE_BYTES:
                images.append((ctype, data))
        elif ctype == "text/html":
            try:
                html_parts.append(part.get_content())
            except (LookupError, ValueError):
                pass
    for html_text in html_parts:
        for match in DATA_URI.finditer(html_text):
            if len(images) >= MAX_IMAGES:
                break
            try:
                data = base64.b64decode("".join(match.group(2).split()), validate=False)
            except (binascii.Error, ValueError):
                continue
            if 0 < len(data) <= MAX_IMAGE_BYTES:
                images.append((match.group(1).lower().replace("jpg", "jpeg"), data))
    return images


def prepare_raw_to_json(raw):
    """
    Quick first pass for the extension, before the real analysis:
    - who sent it (for sender memory), and
    - the pictures inside it (for the QR reader), base64-encoded.
    Returns {"error": "..."} for input that isn't a valid email.
    """
    raw = _to_bytes(raw)
    try:
        email = parse_email(raw)
    except EmailParseError as err:
        return json.dumps({"error": str(err)})
    return json.dumps({
        "sender": {
            "name": normalize_name(email.from_name),
            "address": email.from_address,
            "free_mail": is_free_address(email.from_address),
            # A fingerprint of the Message-ID, so re-opening one email isn't counted twice.
            "message": hashlib.sha256(email.message_id.encode("utf-8", "replace")).hexdigest()[:32]
                       if email.message_id else "",
        },
        "images": [{"type": t, "b64": base64.b64encode(d).decode("ascii")}
                   for t, d in email_images(raw)],
    })
