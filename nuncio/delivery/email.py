"""Email delivery adapter, stdlib only (`smtplib`/`email.message`).

`cfg`: `smtp_host`, `smtp_port`, `user`, `password`, `from_addr`, `to`
(comma-separated), `tls` (`starttls` (default) | `ssl` | `none`).

At-least-once, same as every other adapter: a timeout AFTER the SMTP server
has accepted the message (but before this call returns) can cause the
Retrying wrapper to treat it as a failure and resend -- accepted, not a bug.
"""
import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import make_msgid

from nuncio.delivery import DeliveryAdapter, register

_SUBJECT_MAX = 120


def _header(value):
    """A header-safe scalar: no CR/LF, collapsed whitespace."""
    return " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split())


def _cap_subject(value):
    text = _header(value)
    if len(text) <= _SUBJECT_MAX:
        return text
    cut = text.rfind(" ", 0, _SUBJECT_MAX)
    return text[:cut if cut > 0 else _SUBJECT_MAX].rstrip() + "…"


def _default_smtp_factory(host, port, timeout, tls):
    context = ssl.create_default_context()
    if tls == "ssl":
        return smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
    smtp = smtplib.SMTP(host, port, timeout=timeout)
    if tls == "starttls":
        smtp.starttls(context=context)
    return smtp


@register
class Email(DeliveryAdapter):
    name = "email"

    def __init__(self, cfg=None, smtp_factory=None, timeout=15):
        cfg = cfg or {}
        self.smtp_host = cfg.get("smtp_host") or None
        self.smtp_port = int(cfg.get("smtp_port") or 587)
        self.user = cfg.get("user") or None
        self.password = cfg.get("password") or None
        self.from_addr = cfg.get("from_addr") or None
        self.from_name = _header(cfg.get("from_name"))
        to_raw = cfg.get("to") or ""
        self.to = [a.strip() for a in to_raw.split(",") if a.strip()]
        self.tls = (cfg.get("tls") or "starttls").strip().lower()
        self.subject_prefix = _header(cfg.get("subject_prefix"))
        self.reply_to = _header(cfg.get("reply_to"))
        self.max_bytes = int(cfg.get("max_bytes") or 100000)
        self._smtp_factory = smtp_factory or _default_smtp_factory
        self.timeout = timeout

    def _subject(self, title, tier, severity):
        base = _header(title or "Nuncio alert")
        # Strip a leading severity emoji, but preserve an existing bracket
        # prefix: Dispatch passes `email_subject`, already `[TIER] …`, and a
        # blind `^[^\w]+` strip would leave `P1M]` and add a second `[P1M]`.
        base = re.sub(r"^[^\w\[]+", "", base, count=1).strip() or "Nuncio alert"
        if base.startswith("["):
            pass  # already tier/OK-prefixed by build_email_subject
        elif tier:
            base = f"[{str(tier).upper()}] {base}"
        elif str(severity).lower() == "ok":
            base = f"[OK] {base}"
        if self.subject_prefix:
            base = f"{self.subject_prefix} {base}"
        return _cap_subject(base)

    def send(self, title, body, severity="unknown", **kw):
        if not self.smtp_host or not self.to:
            return False
        tier = str(kw.get("tier") or "")
        alert_id = _header(kw.get("alert_id"))
        msg = EmailMessage()
        # Header-injection guard: each header value is CR/LF-free and capped.
        msg["Subject"] = self._subject(title, tier, severity)
        if self.from_addr:
            from_addr = _header(self.from_addr)
            msg["From"] = f"{self.from_name} <{from_addr}>" if self.from_name else from_addr
        msg["To"] = ", ".join(_header(a) for a in self.to)
        reply_to = self.reply_to or self.from_addr
        if reply_to:
            msg["Reply-To"] = _header(reply_to)
        if tier:
            msg["X-Nuncio-Tier"] = _header(tier)
        if alert_id:
            msg["X-Nuncio-Alert-Id"] = alert_id
        msg["X-Nuncio-Severity"] = _header(severity or "unknown")
        msg["Auto-Submitted"] = "auto-generated"
        from_addr = _header(self.from_addr)
        if "@" in from_addr:
            msg["Message-ID"] = make_msgid(domain=from_addr.rsplit("@", 1)[1])
        else:
            msg["Message-ID"] = make_msgid()
        msg.set_content(body or "")
        html = kw.get("html")
        if html:
            if self.max_bytes:
                raw_html = html.encode("utf-8", errors="ignore")
                if len(raw_html) > self.max_bytes:
                    html = raw_html[:self.max_bytes].decode("utf-8", errors="ignore")
            msg.add_alternative(html, subtype="html")
        try:
            smtp = self._smtp_factory(self.smtp_host, self.smtp_port, self.timeout, self.tls)
            with smtp:
                if self.user and self.password:
                    smtp.login(self.user, self.password)
                smtp.send_message(msg)
            return True
        except Exception:
            return False
