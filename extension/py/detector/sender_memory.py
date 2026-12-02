"""
Sender memory check.

Every other check judges an email on its own. But some scams are only
obvious if you remember who normally writes to you:

    You've had 40 emails from "Mom" <mom.smith@gmail.com>.
    Today "Mom" <mom.smith.help@gmail.com> asks for gift cards.

The new email has a real-looking name, passes SPF/DKIM/DMARC (it's a
real Gmail account), and has no links. Only memory catches it.

How it works (the memory itself lives in the Chrome extension):
- After an email scores "Low risk", the extension remembers the pair
  (sender name, sender address) on THIS computer only.
- It never stores the name or address themselves, only salted SHA-256
  fingerprints. Someone reading the browser's storage sees random
  letters, not your contacts. Nothing is uploaded.
- Before each scan, the extension looks the sender up and passes what it
  found here as "sender_memory". This file turns that into findings, so
  the scoring rules stay in one place.

LIMITATIONS: memory starts empty. It only knows senders whose emails were
scanned in Low risk. And a name used by two different real people (two
"John Smith"s) can cause a warning; the message says so.
"""

from detector.brands import FREE_PROVIDERS
from detector.findings import Finding
from detector.headers import base_domain

MIN_NAME_LETTERS = 3      # ignore empty or tiny names like "A"
QUIET_UNTIL = 25          # don't announce "first email" until memory knows this many senders
REGULAR_AFTER = 3         # emails from an address before we call it a regular sender


def normalize_name(name):
    """'  Mom  ' and '"mom"' should match. Returns '' for names too short to trust."""
    name = " ".join((name or "").replace('"', " ").replace("'", " ").split()).lower()
    letters = sum(ch.isalpha() for ch in name)
    return name if letters >= MIN_NAME_LETTERS else ""


def is_free_address(address):
    domain = (address or "").rsplit("@", 1)[-1].lower()
    return bool(domain) and base_domain(domain) in FREE_PROVIDERS


def _int(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def analyze_sender_memory(email, memory=None):
    """
    Takes a ParsedEmail and the extension's lookup result (may be None):
      {"enabled": true,
       "learned_senders": 120,          # how many addresses memory knows
       "address_seen": 0,               # earlier emails from THIS address
       "name_known": true,              # this display name was seen before
       "other_addresses_for_name": 2,   # ...with this many OTHER addresses
       "name_used_free_mail": false}    # were those other addresses free webmail?
    """
    if not isinstance(memory, dict) or memory.get("enabled") is not True:
        return []

    learned = _int(memory.get("learned_senders"))
    seen = _int(memory.get("address_seen"))
    others = _int(memory.get("other_addresses_for_name"))
    name_known = memory.get("name_known") is True
    name = normalize_name(email.from_name)
    shown = email.from_name.strip() or email.from_address

    if seen == 0 and name and name_known and others > 0:
        switched = (is_free_address(email.from_address)
                    and memory.get("name_used_free_mail") is False)
        extra = (" It's also a free email account, while earlier emails under this name came "
                 "from a company or organization address." if switched else "")
        return [Finding(
            "New address for a known name", "medium",
            f"You've had email from '{shown}' before, but never from {email.from_address}. "
            f"Scammers copy the names of people you know and write from a new address.{extra} "
            "If this email asks for money, passwords, or anything urgent, check with the "
            "person another way (call or text them). It may also be someone else with the "
            "same name, or their new address.")]

    if seen >= REGULAR_AFTER:
        return [Finding(
            "Known sender", "info",
            f"You've had {seen} earlier emails from this address on this computer. "
            "That doesn't prove it's safe (accounts get hacked), so other checks still apply.")]

    if seen == 0 and learned >= QUIET_UNTIL:
        return [Finding(
            "First email from this sender", "info",
            "This is the first email from this address that has been checked on this computer.")]
    return []
