"""Read-only, tightly-scoped inbox access for OTP/link retrieval.

Prefer a DEDICATED test mailbox (not personal Gmail). Credentials come from env:
  JANUS_MAIL_HOST, JANUS_MAIL_USER, JANUS_MAIL_PASS
Never sends, never deletes, only reads recent mail matching the allowlist/patterns.
Every read is audited.
"""
from __future__ import annotations

import email
import imaplib
import os
import time
from email.header import decode_header

from mailbox.otp_extract import extract_otp, extract_link, extract_token


class Mailbox:
    def __init__(self, ctx, sender_allowlist=None, subject_patterns=None, lookback_minutes=10):
        self.ctx = ctx
        self.sender_allowlist = [s.lower() for s in (sender_allowlist or [])]
        self.subject_patterns = [p.lower() for p in (subject_patterns or [])]
        self.lookback = lookback_minutes * 60
        self.host = os.environ.get("JANUS_MAIL_HOST", "")
        self.user = os.environ.get("JANUS_MAIL_USER", "")
        self.password = os.environ.get("JANUS_MAIL_PASS", "")

    def _match(self, sender: str, subject: str) -> bool:
        s = (sender or "").lower()
        subj = (subject or "").lower()
        if self.sender_allowlist and not any(a in s for a in self.sender_allowlist):
            return False
        if self.subject_patterns and not any(p in subj for p in self.subject_patterns):
            return False
        return True

    def fetch_latest(self) -> dict | None:
        """Return {'otp','link','token','subject','from'} from the most recent matching mail."""
        if not (self.host and self.user and self.password):
            raise RuntimeError("Mailbox creds missing (JANUS_MAIL_* env vars)")
        self.ctx.audit.record("mail_read", self.user, reason="otp fetch (read-only)")
        imap = imaplib.IMAP4_SSL(self.host)
        try:
            imap.login(self.user, self.password)
            imap.select("INBOX", readonly=True)        # readonly: never modifies
            since = time.strftime("%d-%b-%Y", time.gmtime(time.time() - self.lookback))
            _, data = imap.search(None, f'(SINCE "{since}")')
            ids = data[0].split()
            for mid in reversed(ids[-20:]):            # newest first, cap scan
                _, msg_data = imap.fetch(mid, "(RFC822)")
                msg = email.message_from_bytes(msg_data[0][1])
                subject = self._dec(msg.get("Subject"))
                sender = self._dec(msg.get("From"))
                if not self._match(sender, subject):
                    continue
                body = self._body(msg)
                return {"from": sender, "subject": subject,
                        "otp": extract_otp(body), "link": extract_link(body),
                        "token": extract_token(body)}
            return None
        finally:
            try:
                imap.logout()
            except Exception:
                pass

    @staticmethod
    def _dec(raw) -> str:
        if not raw:
            return ""
        parts = decode_header(raw)
        out = ""
        for txt, enc in parts:
            out += txt.decode(enc or "utf-8", "ignore") if isinstance(txt, bytes) else txt
        return out

    @staticmethod
    def _body(msg) -> str:
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    try:
                        return part.get_payload(decode=True).decode("utf-8", "ignore")
                    except Exception:
                        continue
        try:
            return msg.get_payload(decode=True).decode("utf-8", "ignore")
        except Exception:
            return str(msg.get_payload())
