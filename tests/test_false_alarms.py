"""
Real-world false alarms found by testing on real Gmail (Nov 2026), and the
guard rails that keep the fixes from opening holes.

1. A word-of-the-day newsletter sent through an email service scored 90
   ("Likely phishing"): every plain-http tracking link was counted
   separately, plus a different reply address and hidden preview text.
2. A crypto price alert scored 35 ("Suspicious") just for saying "bitcoin".

Run with:
    python3 -m unittest discover tests
"""

import unittest
from pathlib import Path

from detector.language import analyze_language
from detector.parser import parse_email
from detector.scoring import analyze_email, score_findings, verdict_for
from detector.findings import Finding

SAMPLES = Path(__file__).parent.parent / "samples"


def report_for(name, extra_headers=""):
    raw = (SAMPLES / name).read_bytes()
    if extra_headers:
        raw = extra_headers.encode() + raw
    return analyze_email(parse_email(raw))


def email_with(body, subject="hello"):
    raw = (f"From: <a@b.example>\nSubject: {subject}\nMessage-ID: <x@b.example>\n"
           f"Content-Type: text/plain; charset=utf-8\n\n{body}\n")
    return parse_email(raw.encode())


class TestRealWorldFalseAlarms(unittest.TestCase):

    def test_newsletter_is_low_risk(self):
        self.assertEqual(report_for("sample_newsletter.eml").verdict, "Low risk")

    def test_price_alert_is_low_risk(self):
        self.assertEqual(report_for("sample_price_alert.eml").verdict, "Low risk")

    def test_plain_http_counted_once(self):
        r = report_for("sample_newsletter.eml")
        http = [f for f in r.by_category["Links"] if "plain http" in f.message]
        self.assertEqual(len(http), 1)
        self.assertIn("15 links", http[0].message)


class TestMoneyNeedsAnAsk(unittest.TestCase):

    def found(self, body):
        return {f.check for f in analyze_language(email_with(body))}

    def test_mention_alone_is_fine(self):
        self.assertNotIn("Money request", self.found("Bitcoin is up 4.79% today."))
        self.assertNotIn("Money request", self.found("Our gift cards make great presents."))

    def test_asking_still_flagged(self):
        self.assertIn("Money request", self.found("Please buy 3 gift cards and send me the codes."))
        self.assertIn("Money request", self.found("Invest in Bitcoin now and double your money."))
        self.assertIn("Money request", self.found("Send the payment to this bitcoin wallet address."))


class TestScammersCantHideBehindNewsletterHeaders(unittest.TestCase):
    """Adding an unsubscribe header must not rescue a real scam."""

    UNSUB = "List-Unsubscribe: <mailto:unsub@evil.example>\n"

    def test_bank_phish_with_unsubscribe_header(self):
        self.assertEqual(report_for("sample_phish.eml", self.UNSUB).verdict, "Likely phishing")

    def test_link_phish_with_unsubscribe_header(self):
        self.assertEqual(report_for("sample_phish_links.eml", self.UNSUB).verdict, "Likely phishing")

    def test_ceo_fraud_with_unsubscribe_header(self):
        self.assertEqual(report_for("sample_ceo_fraud.eml", self.UNSUB).verdict, "Likely phishing")

    def test_free_email_reply_to_stays_medium_in_bulk_mail(self):
        raw = (b"From: <news@shop.example>\nReply-To: <claims.dept@gmail.com>\n"
               b"List-Unsubscribe: <mailto:u@shop.example>\nSubject: hi\nMessage-ID: <m@shop.example>\n\nhi\n")
        r = analyze_email(parse_email(raw))
        reply = [f for f in r.by_category["Headers"] if f.check == "Reply-To"]
        self.assertEqual(reply[0].severity, "medium")


class TestWeakSignalsAlone(unittest.TestCase):

    def test_many_lows_stay_low_risk(self):
        low = Finding("Test", "low", "small thing")
        score, _ = score_findings({"A": [low] * 3, "B": [low] * 3, "C": [low] * 3})
        self.assertEqual(verdict_for(score), "Low risk")

    def test_one_medium_plus_lows_can_be_suspicious(self):
        low, med = Finding("T", "low", "x"), Finding("T", "medium", "y")
        score, _ = score_findings({"A": [med], "B": [low] * 2})
        self.assertEqual(verdict_for(score), "Suspicious")


if __name__ == "__main__":
    unittest.main()
