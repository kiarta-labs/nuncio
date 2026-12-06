"""Pushover delivery adapter -- native emergency/ack support, stdlib only.

Unlike Apprise's `pover://` (one-shot, no acknowledgement), this adapter talks
to Pushover's own JSON API so a P0 can use priority 2 (repeat until
acknowledged) and be cancelled on resolve:

- firing P0: `priority=2`, `retry=60`, `expire=3600`, `sound=siren`; the
  returned `receipt` is stored so a resolve can cancel THAT message rather
  than every message sharing the tag.
- any other firing: `priority=1` (high) -- never emergency.
- recovery (`severity=ok` / a resolved state): priority 0, and the stored
  receipt is cancelled first so a two-minute outage does not ring for an hour.

Receipts live in a small JSON file under the data dir (`state_path`) so they
survive a restart; `maintain()` polls them (never faster than 5 s apart) and
drops them once acknowledged or expired. `cancel_by_tag` is used only when no
receipt is stored -- it could cancel a newer firing of the same episode.

The tag is an episode identity (`source|host|service`), deliberately NOT the
alert fingerprint: the fingerprint includes the lifecycle state, so a firing
and its resolve hash apart.
"""
import hashlib
import json
import logging
import os
import re
import tempfile
import threading
import time
import urllib.parse
import urllib.request

from nuncio.delivery import DeliveryAdapter, register, require_http_url

log = logging.getLogger("nuncio.delivery.pushover")

_API = "https://api.pushover.net/1"
_TITLE_MAX = 250
_MESSAGE_MAX = 1024
_URL_MAX = 512
_POLL_MIN_S = 5.0
_RECEIPT_KEEP_S = 86400
_RECOVERY_STATES = {"ok", "resolved", "recovery", "up", "clear", "normal"}


def _clean(value):
    """A single-line scalar: no CR/LF, collapsed whitespace."""
    return " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split())


def _cap(text, limit):
    text = text or ""
    if len(text) <= limit:
        return text
    cut = text.rfind(" ", 0, limit)
    return text[: cut if cut > 0 else limit].rstrip() + "\u2026"


def _html(text):
    """Escape a plain-text body for Pushover's small HTML subset."""
    out = (str(text or "")
           .replace("&", "&amp;")
           .replace("<", "&lt;")
           .replace(">", "&gt;"))
    return re.sub(r"\r?\n", "<br>", out)


def _cap_html(text, limit):
    """Cap already-escaped HTML without leaving a half-written entity."""
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    amp = cut.rfind("&")
    if amp > cut.rfind(";"):
        cut = cut[:amp]
    return cut.rstrip() + "\u2026"


def _episode_tag(source, host, service, fallback="", episode=""):
    episode = _clean(episode)
    if episode:
        # An explicit episode identity (set at ingest) wins: a firing and its
        # resolve share it even when their host/service fields differ.
        basis = f"{_clean(source).lower()}|{episode.lower()}"
        return "nuncio-" + hashlib.sha1(basis.encode("utf-8", "ignore")).hexdigest()[:16]
    basis = "|".join(_clean(v).lower() for v in (source, host, service))
    if not basis.strip("|"):
        basis = _clean(fallback) or "alert"
    return "nuncio-" + hashlib.sha1(basis.encode("utf-8", "ignore")).hexdigest()[:16]


def _urllib_transport(method, url, fields, timeout=10.0):
    """(status, body-text) for a form-encoded Pushover call."""
    require_http_url(url)
    data = urllib.parse.urlencode(fields or {}).encode()
    if method == "GET":
        sep = "&" if "?" in url else "?"
        req = urllib.request.Request(url + sep + data.decode(), method="GET")
    else:
        req = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


@register
class Pushover(DeliveryAdapter):
    name = "pushover"

    def __init__(self, cfg=None, transport=None, clock=time.time):
        cfg = cfg or {}
        self.token = str(cfg.get("token") or "")
        self.user = str(cfg.get("user") or "")
        self.device = _clean(cfg.get("device"))
        self.sound = _clean(cfg.get("sound")) or "siren"
        self.retry = max(30, int(cfg.get("retry") or 60))
        self.expire = min(10800, max(1, int(cfg.get("expire") or 3600)))
        self.state_path = str(cfg.get("state_path") or "")
        self.timeout = float(cfg.get("timeout") or 10.0)
        self.on_ack = cfg.get("on_ack")
        self._transport = transport or _urllib_transport
        self._clock = clock
        self._lock = threading.RLock()
        self._receipts = self._load()

    # --- receipt bookkeeping -------------------------------------------

    def _load(self):
        if not self.state_path:
            return {}
        try:
            with open(self.state_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self):
        if not self.state_path:
            return
        with self._lock:
            snapshot = dict(self._receipts)
        try:
            directory = os.path.dirname(self.state_path) or "."
            fd, tmp = tempfile.mkstemp(dir=directory, prefix=".pushover-receipts-")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(snapshot, fh, sort_keys=True)
                os.chmod(tmp, 0o600)
                os.replace(tmp, self.state_path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
        except OSError as exc:
            log.warning("could not persist Pushover receipts: %s", exc)

    def _forget(self, tag):
        with self._lock:
            entry = self._receipts.pop(tag, None)
            if entry is not None:
                # Persist the removal: send()/maintain() would otherwise leave
                # the old receipt in the JSON file and reload it on restart.
                self._save()
            return entry

    def _peek(self, tag):
        with self._lock:
            entry = self._receipts.get(tag)
            return dict(entry) if entry else None

    def _remember(self, tag, receipt, alert_id):
        with self._lock:
            self._receipts[tag] = {
                "receipt": receipt,
                "alert_id": alert_id,
                "created_at": self._clock(),
                "checked_at": 0.0,
            }
            self._save()

    def _mark_cancel(self, tag):
        with self._lock:
            if tag in self._receipts:
                self._receipts[tag]["cancel"] = True
                self._save()

    def _cancel_receipt(self, entry, tag, tag_fallback):
        """Cancel a stored receipt; tag fallback only when asked and absent.
        True = the request was accepted (or there was nothing to cancel)."""
        if entry and entry.get("receipt"):
            receipt = urllib.parse.quote(str(entry["receipt"]), safe="")
            url = f"{_API}/receipts/{receipt}/cancel.json"
            try:
                status, text = self._transport(
                    "POST", url, {"token": self.token}, self.timeout)
            except Exception as exc:
                log.warning("Pushover receipt cancel failed (tag %s): %s", tag, exc)
                return False
            if not (200 <= int(status) < 300):
                log.warning("Pushover receipt cancel returned HTTP %s (tag %s)",
                            status, tag)
                return False
            return True
        if not tag_fallback:
            return True
        try:
            status, text = self._transport(
                "POST", f"{_API}/receipts/cancel_by_tag/{urllib.parse.quote(tag, safe='')}.json",
                {"token": self.token}, self.timeout)
        except Exception as exc:
            log.warning("Pushover cancel_by_tag failed (tag %s): %s", tag, exc)
            return False
        if not (200 <= int(status) < 300):
            log.debug("Pushover cancel_by_tag returned HTTP %s (tag %s)", status, tag)
            return False
        return True

    # --- send ----------------------------------------------------------

    def _post_message(self, fields):
        try:
            status, text = self._transport(
                "POST", f"{_API}/messages.json", fields, self.timeout)
        except Exception as exc:
            log.warning("Pushover send failed: %s", exc)
            return None
        if not (200 <= int(status) < 300):
            log.warning("Pushover send returned HTTP %s: %s", status, str(text)[:200])
            return None
        try:
            data = json.loads(text)
        except ValueError:
            # Accepted by HTTP but opaque: never retry (a retry would ring
            # twice); treat as delivered and rely on the tag-cancel fallback.
            log.warning("Pushover send returned unparseable JSON; treating as delivered")
            return {}
        if data.get("status") != 1:
            log.warning("Pushover rejected the message: %s", str(text)[:200])
            return None
        return data

    def send(self, title, body, severity="unknown", **kw):
        if not self.token or not self.user:
            return False
        state = str(kw.get("state") or "").strip().lower()
        severity = str(severity or "unknown").strip().lower()
        recovery = severity == "ok" or state in _RECOVERY_STATES
        tier = str(kw.get("tier") or "").strip().lower()
        alert_id = _clean(kw.get("alert_id"))
        tag = _episode_tag(kw.get("source"), kw.get("host"), kw.get("service"), alert_id,
                           episode=kw.get("episode"))

        # A resolve (or a re-fire) supersedes any receipt currently ringing.
        entry = self._peek(tag)
        if entry or recovery:
            cancelled = self._cancel_receipt(
                entry, tag, tag_fallback=bool(recovery and not entry))
            if entry and cancelled:
                self._forget(tag)
            elif entry and recovery:
                # Keep the receipt so maintain() can retry the cancel; the
                # emergency must not keep ringing after a transient failure.
                self._mark_cancel(tag)

        fields = {
            "token": self.token,
            "user": self.user,
            "title": _cap(_clean(title) or "Nuncio alert", _TITLE_MAX),
            "message": _cap_html(_html(str(body or "").strip()), _MESSAGE_MAX),
            "html": "1",
            "tags": tag,
        }
        if self.device:
            fields["device"] = self.device
        link = _clean(kw.get("link"))
        if link:
            try:
                require_http_url(link)
            except ValueError:
                link = ""
            if link:
                fields["url"] = link[:_URL_MAX]
                fields["url_title"] = "Open alert"

        if recovery:
            fields["priority"] = "0"
        elif tier == "p0":
            fields["priority"] = "2"
            fields["retry"] = str(self.retry)
            fields["expire"] = str(self.expire)
            fields["sound"] = self.sound
        else:
            fields["priority"] = "1"

        data = self._post_message(fields)
        if data is None:
            return False
        receipt = str(data.get("receipt") or "") if fields["priority"] == "2" else ""
        if receipt:
            self._remember(tag, receipt, alert_id)
        return True

    # --- receipt polling ----------------------------------------------

    def _poll_one(self, tag, entry):
        receipt = urllib.parse.quote(str(entry.get("receipt") or ""), safe="")
        url = f"{_API}/receipts/{receipt}.json"
        try:
            status, text = self._transport(
                "GET", url, {"token": self.token}, self.timeout)
        except Exception as exc:
            log.debug("Pushover receipt poll failed (tag %s): %s", tag, exc)
            return "retry"
        if not (200 <= int(status) < 300):
            # 404 = the receipt no longer exists; nothing left to cancel.
            return "gone" if int(status) == 404 else "retry"
        try:
            data = json.loads(text)
        except ValueError:
            return "retry"
        if data.get("acknowledged") == 1:
            return "acknowledged"
        if data.get("expired") == 1:
            return "expired"
        return "pending"

    def maintain(self):
        """Poll stored receipts and prune old ones. Never raises."""
        try:
            now = self._clock()
            due = []
            with self._lock:
                for tag, entry in list(self._receipts.items()):
                    age = now - float(entry.get("created_at") or 0)
                    if age > self.expire + 120 or age > _RECEIPT_KEEP_S:
                        self._receipts.pop(tag, None)
                        continue
                    if now - float(entry.get("checked_at") or 0) < _POLL_MIN_S:
                        continue
                    due.append((tag, dict(entry)))
            changed = False
            for tag, entry in due[:10]:
                if entry.get("cancel"):
                    if self._cancel_receipt(entry, tag, False):
                        self._forget(tag)
                        changed = True
                        log.info("Pushover receipt cancelled on retry for tag %s", tag)
                        if self.on_ack:
                            try:
                                self.on_ack("cancelled")
                            except Exception:
                                pass
                    continue
                result = self._poll_one(tag, entry)
                if result == "pending":
                    with self._lock:
                        if tag in self._receipts:
                            self._receipts[tag]["checked_at"] = now
                            changed = True
                    continue
                if result == "retry":
                    continue
                self._forget(tag)
                changed = True
                log.info("Pushover receipt %s for tag %s", result, tag)
                if self.on_ack:
                    try:
                        self.on_ack(result)
                    except Exception:
                        pass
            if changed:
                self._save()
        except Exception as exc:  # the maintenance loop must never die here
            log.warning("Pushover receipt maintenance failed: %s", exc)
