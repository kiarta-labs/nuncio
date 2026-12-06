"""Email presentation (Phase 3): subject tiers, HTML/plain twin, headers,
escaping, size cap, and Dispatch selection."""
from nuncio.delivery import BRIEF, FULL, Dispatch
from nuncio.delivery.email import Email
from nuncio.envelope import (
    Envelope,
    build_email_subject,
    build_email_text,
    build_email_html,
)
from nuncio.render import build_envelope


ENRICH = (
    "nginx is timing out upstream.\n\n"
    "Likely caused by an exhausted worker pool.\n"
    "Next: check worker count; restart nginx"
)
RAW = "web-1 / nginx / CRIT / upstream timed out"
HOSTILE = "<script>alert('x')</script>"


def envelope(**overrides):
    kwargs = dict(
        enrichment_text=ENRICH, red_raw=RAW, severity="critical",
        host="web-1", service="nginx", tier="p0", state="firing",
        source="grafana", link="https://nuncio.example.com/abc",
        alert_id="abc123", sections_red={"recent_logs": HOSTILE},
    )
    kwargs.update(overrides)
    return build_envelope(
        kwargs.pop("enrichment_text"), kwargs.pop("red_raw"),
        **kwargs,
    )


def test_subject_has_tier_and_no_severity_emoji():
    assert build_email_subject("critical", "p0", "❗ web-1 — DOWN") == "[P0] web-1 — DOWN"
    assert build_email_subject("ok", "", "✅ web-1 — recovered") == "[OK] web-1 — recovered"
    assert build_email_subject("warning", "", "🟡 web-1 — hot") == "web-1 — hot"


def test_html_has_the_expected_blocks_and_escapes_hostile_content():
    html = envelope().email_html
    assert html.startswith("<!doctype html>")
    assert "max-width:640px" in html
    assert "Issue:" in html
    assert "Likely cause:" in html
    assert "Next:" in html
    assert "Open alert" in html
    assert "<details" in html
    assert "Raw alert" in html
    assert "&lt;script&gt;alert" in html
    assert "<script>alert" not in html
    # The headline leads the header band so Mail notification previews start
    # with the alert, not the tier/severity chips.
    assert html.index("<h1") < html.index(">P0</span>")


def test_html_omits_non_http_links():
    env = envelope(link="javascript:alert(1)")
    assert "Open alert" not in env.email_html
    assert "javascript:" not in env.email_html


def test_html_respects_the_byte_cap():
    env = envelope(sections_red={"recent_logs": "x" * 20000})
    html = build_email_html(
        env, sections_red={"recent_logs": "x" * 20000}, cap_bytes=2000)
    assert len(html.encode("utf-8")) <= 2000


def test_plain_text_twin_has_the_same_facts():
    text = envelope().email_text
    assert "Issue: nginx is timing out upstream." in text
    assert "Likely cause: an exhausted worker pool." in text
    assert "Next: check worker count; restart nginx" in text
    assert "Host: web-1" in text
    assert "Open alert: https://nuncio.example.com/abc" in text
    assert "--- Raw alert:" in text


def test_build_envelope_populates_all_email_fields():
    env = envelope()
    assert env.email_subject.startswith("[P0] ")
    assert env.email_html.startswith("<!doctype html>")
    assert env.email_text.startswith("❗ web-1 — nginx") or "web-1" in env.email_text


def test_recovery_display_tier_sets_ok_subject_and_issue_preview():
    env = envelope(severity="ok", tier="p0", display_tier="ok")
    assert env.email_subject.startswith("[OK] ")
    assert env.email_text.startswith("Issue: ")
    assert "display:none" in env.email_html
    assert ">OK</span>" in env.email_html


class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout, tls):
        self.sent = []
        FakeSMTP.instances.append(self)

    def login(self, user, password):
        pass

    def send_message(self, msg):
        self.sent.append(msg)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def email_adapter(**overrides):
    FakeSMTP.instances = []
    cfg = {
        "smtp_host": "smtp.example.com", "smtp_port": 587,
        "user": "", "password": "", "from_addr": "nuncio@example.com",
        "to": "you@example.com", "tls": "starttls",
        "subject_prefix": "[Nuncio]", "reply_to": "reply@example.com",
        "max_bytes": 100000,
    }
    cfg.update(overrides)
    return Email(cfg, smtp_factory=FakeSMTP)


def test_email_adapter_subject_headers_and_multipart():
    a = email_adapter()
    assert a.send("❗ web-1 — DOWN", "plain", "critical", tier="p1m",
                  alert_id="abc123", html="<p>hi</p>") is True
    msg = FakeSMTP.instances[0].sent[0]
    assert msg["Subject"] == "[Nuncio] [P1M] web-1 — DOWN"
    assert msg["Reply-To"] == "reply@example.com"
    assert msg["X-Nuncio-Tier"] == "p1m"
    assert msg["X-Nuncio-Alert-Id"] == "abc123"
    assert msg["X-Nuncio-Severity"] == "critical"
    assert msg["Auto-Submitted"] == "auto-generated"
    assert "@example.com" in msg["Message-ID"]
    assert [p for p in msg.walk() if p.get_content_type() == "text/html"]


def test_email_adapter_ok_subject_and_crlf_guard():
    a = email_adapter()
    a.send("web-1 — recovered", "plain", "ok", tier="")
    msg = FakeSMTP.instances[0].sent[0]
    assert msg["Subject"] == "[Nuncio] [OK] web-1 — recovered"
    a.send("evil\r\nBcc: x@example.com", "body", "warning")
    msg = FakeSMTP.instances[1].sent[0]
    assert "\r" not in msg["Subject"] and "\n" not in msg["Subject"]
    assert not msg["Bcc"]


def test_email_adapter_does_not_double_a_tier_prefix():
    a = email_adapter()
    a.send("[P1M] svr/nuncio — GPU hot", "plain", "warning", tier="p1m")
    assert FakeSMTP.instances[0].sent[0]["Subject"] == "[Nuncio] [P1M] svr/nuncio — GPU hot"


class Rec:
    def __init__(self, name):
        self.name, self.supports_markdown, self.calls = name, False, []

    def send(self, title, body, severity="unknown", **kw):
        self.calls.append({"title": title, "body": body, "severity": severity, **kw})
        return True


def test_dispatch_email_uses_the_email_fields_only():
    env = envelope()
    email = Rec("email")
    Dispatch([("email", email, FULL)]).send(env)
    call = email.calls[0]
    assert call["title"] == env.email_subject
    assert call["body"] == env.email_text
    assert call["html"] == env.email_html
    assert call["tier"] == "p0" and call["alert_id"] == "abc123"


def test_dispatch_non_email_full_uses_headline_and_detail():
    env = envelope()
    slack = Rec("slack")
    Dispatch([("slack", slack, FULL)]).send(env)
    call = slack.calls[0]
    assert call["title"] == env.headline
    assert call["body"] == env.detail
    assert call["html"] == env.detail_html


# --- `---` separator and the cause regex in the email blocks ---

def _blocks(enrichment):
    from nuncio.envelope import _email_blocks
    return _email_blocks(envelope(enrichment_text=enrichment))


def test_email_blocks_stop_at_separator():
    issue, cause, nxt = _blocks(
        "Pool exhausted.\nLikely cause: a leak.\nNext: restart.\n\n---\n"
        "General guidance (knowledge plane):\nLikely cause: generic.\nNext: generic.")
    assert (issue, cause, nxt) == ("Pool exhausted.", "a leak.", "restart.")


def test_email_blocks_likely_causes_include_is_not_a_cause():
    issue, cause, nxt = _blocks("Pool exhausted.\nLikely causes include a leak.")
    assert cause is None


def test_email_blocks_likely_cause_colon_and_by():
    assert _blocks("Issue.\nLikely cause: X")[1] == "X"
    assert _blocks("Issue.\nLikely caused by Y")[1] == "Y"
