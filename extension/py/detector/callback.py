"""
Call-back scam check ("call this number" phishing).

Security teams call this TOAD: telephone-oriented attack delivery.
The email looks like a receipt or renewal notice:

    "Your Norton 360 renewal of $399.99 was charged today.
     If you did not authorize this, call 1-888-555-0147 to cancel."

There's no bad link and no attachment, so link and attachment checks see
nothing wrong. The scam happens on the phone: a fake "support agent" asks
you to install remote-control software or "refund" you into sending money.

What this check looks for, all together:
- a phone number
- a push to call it ("call", "contact our billing team", "toll-free")
- a charge or bill (a money amount, "invoice", "renewal", "subscription")
- and, for the strongest warning, a dispute hook: "if you didn't
  authorize this", "to cancel", "not you?"

Real receipts mention phone numbers too, so one signal alone is never
flagged. Real stores also send many links (track order, manage account),
while call-back scams usually have almost none, so that's a factor too.

LIMITATION: many of these scams put the number in a PDF or an image.
We don't read inside PDFs or images, so those can slip past.
"""

import re

from detector.findings import Finding
from detector.language import visible_text

# North American numbers (1-800-555-0199, (800) 555 0199, +1.800.555.0199)
# and international ones (+44 20 7946 0958).
PHONE = re.compile(
    r"(?<![\w/=.-])(?:\+?1[\s.\-]?)?\(?\b[2-9]\d{2}\)?[\s.\-]\d{3}[\s.\-]\d{4}\b"
    r"|(?<![\w/=])\+\d{1,3}(?:[\s.\-]?\d{2,4}){3,5}\b")

CALL = re.compile(
    r"\b(call|dial|phone|ring|contact|reach|speak (with|to))\b.{0,50}"
    r"(us|our|support|billing|helpline|help desk|team|department|agent|representative|"
    r"number|toll.?free|immediately|now|at|on)\b"
    r"|\b(call|dial|phone|text|ring)\b\s*(us\s*)?(at|on)?\s*[:\-]?\s*[(+]?\d"
    r"|toll.?free|helpline|customer (care|support) (number|line)|call (us|now|immediately)",
    re.IGNORECASE)

MONEY = re.compile(r"(\$|usd|us\$|€|£|eur|gbp)\s?\d[\d,]*(\.\d{2})?|\d[\d,]*(\.\d{2})\s?(usd|eur|gbp|dollars)",
                   re.IGNORECASE)
BILLING = re.compile(
    r"\b(invoice|receipt|order (number|no|#|id)|renew(al|ed)?|subscription|auto.?renew|charged?|"
    r"debited|billed|billing|purchase|transaction|payment of|membership)\b", re.IGNORECASE)

DISPUTE = re.compile(
    r"if (you|this) (did not|didn'?t|do not|don'?t|was not|wasn'?t)\s+"
    r"(authori[sz]e|make|place|order|request|recogni[sz]e|initiate|approve)"
    r"|to cancel|cancel (your|this|the) (order|subscription|renewal|payment|transaction|plan)"
    r"|not you\?|didn'?t (make|order|authori[sz]e) (this|it)|(dispute|stop) (this|the) (charge|payment)"
    r"|for (a )?refund|unauthori[sz]ed (charge|purchase|transaction)",
    re.IGNORECASE)

# Brands these scams copy again and again.
COMMON_BRANDS = re.compile(
    r"\b(norton|mcafee|geek ?squad|best ?buy|paypal|amazon|microsoft|windows defender|"
    r"apple|coinbase|avast|kaspersky|ebay|walmart|netflix)\b", re.IGNORECASE)

FEW_LINKS = 2


def analyze_callback(email):
    """Takes a ParsedEmail. Returns findings about call-back (phone) scams."""
    text = visible_text(email)
    phones = PHONE.findall(text)
    phone_match = PHONE.search(text)
    if not phone_match:
        return []

    has_call = bool(CALL.search(text))
    money = MONEY.search(text)
    has_bill = bool(money or BILLING.search(text))
    dispute = DISPUTE.search(text)
    if not (has_call and has_bill):
        return []

    number = " ".join(phone_match.group(0).split())
    amount = f" ({money.group(0)})" if money else ""
    brand = COMMON_BRANDS.search(text)
    few_links = len(email.links) <= FEW_LINKS
    bulk = bool(email.list_unsubscribe)

    if dispute and few_links and not bulk:
        brand_note = (f" It mentions {brand.group(0).title()}, a name these scams copy "
                      "often." if brand else "")
        return [Finding(
            "Call-back scam", "high",
            f"Describes a charge{amount} and tells you to call {number} if you didn't make "
            "it or want to cancel, with almost no links. This is the 'fake renewal, call to "
            "cancel' scam. The person who answers will try to get remote access to your "
            f"computer or your bank details.{brand_note} Check your real account yourself "
            "instead of calling.")]

    if dispute:
        return [Finding(
            "Call-back scam", "medium",
            f"Describes a charge{amount} and asks you to call {number} to dispute or cancel "
            "it. Scammers send fake bills so you'll call them. If you're unsure, look up the "
            "company's real number yourself.")]

    if few_links and len(set(phones)) <= 2 and not bulk:
        return [Finding(
            "Call-back scam", "low",
            f"Describes a bill or charge and asks you to call {number}. That can be normal, "
            "but fake bills use a phone number instead of a link.")]
    return []
