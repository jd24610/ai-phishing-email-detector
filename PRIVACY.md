# Privacy Policy: Phishing Email Detector

Effective: December 2, 2026

This policy covers the Phishing Email Detector Chrome extension and the open-source project it comes from (https://github.com/jd24610/ai-phishing-email-detector).

## The short version

The extension checks your emails on your own computer. It doesn't send your emails, or anything about them, to me or to anyone else. It has no servers, no accounts, no analytics, and no ads.

## What the extension reads

When you open an email in Gmail, the extension reads that email so it can check it for signs of phishing. It reads:

- the email's raw source, the same text Gmail shows under "Show original" (headers, body, links, and attachment names)
- a few parts of the Gmail page it needs to find the open email and place its warning banner

It does this only on `mail.google.com`, and only for emails you open.

## Where your data goes

Nowhere. The detector runs inside your browser, using code that ships with the extension. Your email is checked in memory and the result is shown as a banner above the message. The email text is not saved to disk and is not sent over the internet.

There is one optional exception that you have to turn on yourself. Under **Advanced**, you can switch to "local server" mode. That sends the email to a program running on your own computer at `127.0.0.1` (it never leaves your machine). Chrome asks for your permission before this mode can be used.

## Ask AI (optional, off by default)

If you turn on **Ask AI**, you can ask questions about a scan, like "Why was this flagged?". The answers come from Chrome's built-in AI model (Gemini Nano), which runs on your own computer.

- What the AI sees: the scan results (the verdict, the score, and the list of findings), the sender's name and address, the subject line, and your question. It does not get the full email.
- Where it goes: nowhere. The model runs inside Chrome on your computer. The extension doesn't send any of this over the internet.
- The model download: the first time you turn Ask AI on, Chrome itself downloads its AI model from Google. That download is Chrome's, and the extension doesn't send any of your email data with it.
- The AI only explains. It can't change the verdict, and it can't click, send, or change anything.

## QR codes

If an email contains pictures (attached or embedded in the email), the extension looks for QR codes in them, using a QR reader that ships with the extension. This happens on your computer. Pictures that the email loads from the internet are never downloaded, because downloading them would tell the sender you opened the email.

## What the extension stores

The extension saves four settings in Chrome's local extension storage:

- whether automatic scanning is on or off
- whether you use the built-in detector or the optional local server
- whether Ask AI is turned on
- whether sender memory is turned on

**Sender memory (on by default, you can turn it off).** To warn you when a name you know suddenly writes from a new address, the extension remembers which sender names and addresses it has seen in emails that scored "Low risk". It does not store the names or addresses themselves. It stores one-way fingerprints (salted SHA-256 hashes), made with a random value created on your computer, plus a count and a date for each sender. These stay in Chrome's local storage on your computer and are never sent anywhere. The popup shows how many senders it knows, and the "Forget remembered senders" button erases all of it.

It doesn't store your emails, the results of scans, your questions, the AI's answers, or any other personal information. Scan results are kept in memory only while the Gmail tab is open, so the same email isn't checked twice.

## What the extension does not do

- It does not collect, sell, or share any user data.
- It does not use your data for advertising, credit decisions, or any purpose other than showing you the phishing check.
- It does not track your browsing. It only runs on Gmail.
- It does not download or run code from the internet. Everything it runs is included in the extension package.
- It does not click links or open attachments in your emails.

## Permissions

| Permission | Why |
|---|---|
| Access to `mail.google.com` | To read the email you open and show the warning banner |
| `storage` | To remember your four settings and, if sender memory is on, the sender fingerprints |
| `offscreen` | To run the built-in detector in a background page, so Gmail doesn't slow down |
| Optional access to `127.0.0.1:8765` | Only if you turn on local server mode |

## Children

The extension isn't directed at children and doesn't knowingly collect data from anyone.

## Changes

If this policy changes, the new version will be posted at this same address with a new effective date. Because the extension doesn't collect data, any change would most likely be about new features.

## Contact

Questions or concerns: open an issue at https://github.com/jd24610/ai-phishing-email-detector/issues
