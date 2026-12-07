"""Configuration + composition root — the ONLY module (besides `__main__.py`)
that reads `os.environ`. Parses the full `NUNCIO_*` contract (+ optional
`NUNCIO_CONFIG` file), validates it, and constructs every collaborator the
server needs — wiring the pluggable source/delivery/client rings without the
core ever importing an adapter module directly.

Fail loud at startup: unknown `NUNCIO_*` vars are logged as warnings (typo
detection); the one missing required var (`NUNCIO_LLM_URL`) raises
`ConfigError` with a clear, example-bearing message. The full effective
config is logged (secrets masked BY THE REDACTOR ITSELF — dogfooding) and
served at `GET /config.json`.
"""
import importlib
import ipaddress
import json
import logging
import os
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from nuncio import delivery as delivery_ring
from nuncio import sources
from nuncio import topology
from nuncio.clients import CollectorHealth, NullClient
from nuncio.clients.containers import DockerClient
from nuncio.clients.logs import LokiClient, OpenObserveClient
from nuncio.clients.metrics import CheckmkClient, PrometheusClient
from nuncio.collectors import (
    collect_changes,
    collect_container_state,
    collect_correlated,
    collect_history,
    collect_kernel,
    collect_metrics,
    collect_past_incidents,
    collect_recent_logs,
    collect_recurrence,
)
from nuncio.assist import AssistClient, AssistTrack
from nuncio.circuit import CircuitBreaker
from nuncio.model import normalize_tier
from nuncio.clients.logs import parse_host_aliases, parse_routes, parse_unit_list
from nuncio.engine import Engine, _FULL_POST_GATHER_RESERVE_S
from nuncio.gatherer import Gatherer
from nuncio.llm import RESERVED_BODY_KEYS, LLMClient, _chat_completions_url
from nuncio.redactor import (
    compile_allow_keywords,
    compile_extra_rules,
    load_extra_rules,
    redact,
    set_allow_keywords,
    set_ui_extra_rules,
)
from nuncio.router import DEFAULT_CLASSIFICATION_TABLE, Router
from nuncio.server import App, Metrics
from nuncio.store import Store

log = logging.getLogger("nuncio.config")

# The dashboard's committed logo/favicon assets, shipped inside the package
# itself so a container build doesn't need the repo-root `assets/` directory.
_ASSETS_DIR = Path(__file__).resolve().parent / "web" / "static"

# name -> (default, caster). The complete NUNCIO_* contract.
# NUNCIO_LLM_URL has no usable default -- its absence is a fatal startup error,
# checked explicitly below (it is the ONLY required setting).
_SCHEMA = {
    "NUNCIO_LLM_URL": (None, str),
    "NUNCIO_LLM_KEY": ("", str),
    "NUNCIO_LLM_MODEL": ("default", str),
    "NUNCIO_LLM_TIMEOUT_S": (10.0, float),
    "NUNCIO_LLM_MAX_TOKENS": (400, int),
    "NUNCIO_LLM_CB_FAILS": (3, int),
    "NUNCIO_LLM_CB_WINDOW_S": (300, int),
    "NUNCIO_LLM_CB_COOLDOWN_S": (60, int),
    "NUNCIO_LLM_HEADERS": ("{}", str),
    "NUNCIO_LLM_EXTRA_BODY": ("", str),  # JSON object merged into chat-completion requests
    "NUNCIO_PROVIDERS_JSON": ("{}", str),
    "NUNCIO_LLM_PROVIDER": ("", str),
    "NUNCIO_ENRICH_FORMAT": ("auto", str),
    "NUNCIO_KNOWLEDGE_ENABLED": ("true", str),
    "NUNCIO_KNOWLEDGE_URL": ("", str),
    "NUNCIO_KNOWLEDGE_KEY": ("", str),
    "NUNCIO_KNOWLEDGE_MODEL": ("", str),
    "NUNCIO_KNOWLEDGE_PROVIDER": ("", str),
    "NUNCIO_ASSIST_ENABLED": ("false", str),
    "NUNCIO_ASSIST_URL": ("", str),
    "NUNCIO_ASSIST_KEY": ("", str),
    "NUNCIO_ASSIST_MODEL": ("", str),
    "NUNCIO_ASSIST_DATA_POSTURE": ("generic", str),
    "NUNCIO_ASSIST_CONFIRM_EXTERNAL_OK": ("false", str),
    "NUNCIO_ASSIST_SEVERITIES": ("critical", str),
    "NUNCIO_ASSIST_TIMEOUT_S": (60.0, float),
    "NUNCIO_ASSIST_PROVIDER": ("", str),
    "NUNCIO_DELIVERY": ("stdout", str),
    "NUNCIO_APPRISE_URL": ("", str),
    "NUNCIO_APPRISE_USER": ("", str),
    "NUNCIO_APPRISE_PASSWORD": ("", str),
    # Routing tiers + presentation (all off by default; env-only).
    "NUNCIO_APPRISE_FORMAT": ("", str),         # text|markdown|html; "" = omit
    "NUNCIO_APPRISE_TIER_TAG": ("false", str),  # send the tier as the Apprise tag
    "NUNCIO_APPRISE_FALLBACK_TAG": ("", str),   # tag for the never-lose retry
    "NUNCIO_APPRISE_TEMPLATE": ("false", str),  # send group/subtitle/click/id
    "NUNCIO_BRIEF_TITLE_CLAUSE": ("false", str),  # generic brief title: append the model's issue clause
    "NUNCIO_BRIEF_DETAIL": ("off", str),  # brief body: off|summary|issue|both
    "NUNCIO_BRIEF_TITLE_MIN_CONFIDENCE": (0.5, float),
    "NUNCIO_BRIEF_TITLE_ENTITY": ("true", str),
    "NUNCIO_BRIEF_TITLE_MAX_CHARS": (42, int),
    "NUNCIO_BRIEF_TITLE_MAX_WORDS": (0, int),
    "NUNCIO_BRIEF_TITLE_STRIP_BEFORE": ("", str),
    "NUNCIO_BRIEF_TITLE_STRIP_AFTER": ("", str),
    "NUNCIO_BRIEF_RECOVERY_REUSE": ("true", str),
    "NUNCIO_BRIEF_BODY_MAX_CHARS": (240, int),
    "NUNCIO_BRIEF_BODY_MAX_WORDS": (0, int),
    "NUNCIO_BRIEF_BODY_STRIP_BEFORE": ("", str),
    "NUNCIO_BRIEF_BODY_STRIP_AFTER": ("", str),
    "NUNCIO_TIER_DEFAULT": ("", str),
    "NUNCIO_TIER_RECOVERY": ("", str),
    "NUNCIO_TIER_CHANNELS": ("", str),          # JSON {tier: [channel, ...]}
    "NUNCIO_PUBLIC_URL": ("", str),             # base URL for alert links
    "NUNCIO_CANARY_INTERVAL_S": (0, int),       # 0 = enrichment canary off
    "NUNCIO_NTFY_URL": ("", str),
    "NUNCIO_NTFY_TOPIC": ("", str),
    "NUNCIO_NTFY_TOKEN": ("", str),
    "NUNCIO_TELEGRAM_BOT_TOKEN": ("", str),
    "NUNCIO_TELEGRAM_CHAT_ID": ("", str),
    "NUNCIO_SLACK_WEBHOOK_URL": ("", str),
    "NUNCIO_WEBHOOK_URL": ("", str),
    "NUNCIO_WEBHOOK_HEADERS": ("{}", str),
    "NUNCIO_WEBHOOK_TEMPLATE": ("", str),
    "NUNCIO_DELIVERY_TITLE": ("Nuncio alert", str),
    "NUNCIO_EMAIL_SMTP_HOST": ("", str),
    "NUNCIO_EMAIL_SMTP_PORT": (587, int),
    "NUNCIO_EMAIL_USER": ("", str),
    "NUNCIO_EMAIL_PASSWORD": ("", str),
    "NUNCIO_EMAIL_FROM": ("", str),
    "NUNCIO_EMAIL_TO": ("", str),
    "NUNCIO_EMAIL_TLS": ("starttls", str),
    "NUNCIO_EMAIL_SUBJECT_PREFIX": ("", str),
    "NUNCIO_EMAIL_FROM_NAME": ("", str),
    "NUNCIO_EMAIL_REPLY_TO": ("", str),
    "NUNCIO_EMAIL_MAX_BYTES": (100000, int),
    "NUNCIO_PUSHOVER_TOKEN": ("", str),
    "NUNCIO_PUSHOVER_USER": ("", str),
    "NUNCIO_PUSHOVER_DEVICE": ("", str),
    "NUNCIO_PUSHOVER_SOUND": ("siren", str),
    "NUNCIO_PUSHOVER_RETRY": (60, int),
    "NUNCIO_PUSHOVER_EXPIRE": (3600, int),
    "NUNCIO_DELIVERY_VERBOSITY": ("{}", str),
    "NUNCIO_DELIVERY_TIMEOUT_S": (30.0, float),
    "NUNCIO_DELIVERY_RETRIES": (3, int),
    "NUNCIO_FLAP_THRESHOLD": (0, int),
    "NUNCIO_FLAP_WINDOW_S": (10800, int),
    "NUNCIO_FLAP_COOLDOWN_S": (3600, int),
    # Repeat cooldown: unlike the flap/digest knobs above this defaults ON --
    # see the UI_EDITABLE help. 0 disables.
    "NUNCIO_COOLDOWN_S": (1800, int),
    "NUNCIO_MODE": ("enriched", str),
    "NUNCIO_DATA_DIR": ("/data", str),
    "NUNCIO_PORT": (8095, int),
    "NUNCIO_BIND": ("0.0.0.0", str),
    "NUNCIO_INGEST_TOKEN": ("", str),
    "NUNCIO_DEFAULT_SOURCE": ("generic", str),
    "NUNCIO_EXTRA_SOURCES": ("", str),
    "NUNCIO_DIGEST_WINDOW_S": (0, int),
    "NUNCIO_FANOUT_WINDOW_S": (0, int),
    "NUNCIO_FANOUT_K": (3, int),
    "NUNCIO_BUDGET_S": (30.0, float),
    "NUNCIO_ENRICH_DEPTH": ("full", str),
    "NUNCIO_FULL_BUDGET_S": (60.0, float),
    "NUNCIO_CONCURRENCY": (1, int),
    "NUNCIO_QUEUE_MAX": (20, int),
    "NUNCIO_RETENTION_DAYS": (30, int),
    "NUNCIO_GATHER_TIMEOUT_S": (5.0, float),
    "NUNCIO_BUNDLE_MAX_BYTES": (16000, int),
    "NUNCIO_CORRELATION_WINDOW_S": (600, int),
    "NUNCIO_FINGERPRINT_WINDOW_S": (172800, int),
    "NUNCIO_HOST_DOMAINS": ("", str),
    "NUNCIO_EVIDENCE_MAX_BYTES": (32000, int),
    "NUNCIO_LOGS": ("null", str),
    "NUNCIO_LOGS_URL": ("", str),
    "NUNCIO_LOGS_USER": ("", str),
    "NUNCIO_LOGS_TOKEN": ("", str),
    "NUNCIO_LOGS_INDEX": ("", str),
    "NUNCIO_LOGS_FIELD": ("message", str),
    "NUNCIO_LOGS_UNIT_FIELD": ("container_name", str),
    # Subject-targeted log evidence (all off by default; env-only).
    "NUNCIO_LOGS_ROUTES": ("", str),          # JSON list of route objects
    "NUNCIO_HOST_ALIASES": ("", str),         # JSON object host -> log host name
    "NUNCIO_LOGS_EXCLUDE_UNITS": ("", str),   # comma list of units to leave out
    "NUNCIO_CONTAINERS": ("null", str),
    "NUNCIO_DOCKER_HOST": ("unix:///var/run/docker.sock", str),
    "NUNCIO_METRICS": ("null", str),
    "NUNCIO_METRICS_URL": ("", str),
    "NUNCIO_METRICS_USER": ("", str),
    "NUNCIO_METRICS_TOKEN": ("", str),
    "NUNCIO_REDACT_EXTRA": ("", str),
    "NUNCIO_LOG_LEVEL": ("info", str),
    "NUNCIO_CONFIG": ("", str),
    "NUNCIO_ADMIN_TOKEN": ("", str),
}

_TRUTHY = ("1", "true", "yes", "on")

# The built-in delivery-safety modes.
_VALID_MODES = ("enriched", "bypass")

_OVERRIDES_FILENAME = "settings-overrides.json"
_EMPTY_OVERRIDES_DOC = {"version": 1, "updated_at": None, "overrides": {}, "audit": []}


class ConfigError(Exception):
    """Raised for a fatal startup config problem — `__main__.py` prints this
    and exits(1) rather than dumping a traceback."""


# --- the settings-screen editability contract ---
#
# UI_EDITABLE is the single source of truth for: the POST /settings
# allowlist, the settings-overrides.json load-time filter, and the
# GET /settings.json per-key metadata. A key absent from this table cannot be
# set via the HTTP API or a hand-edited overrides file, period -- that
# absence is itself the security boundary for the NEVER-category keys (see
# NEVER_REASONS below), not a branch that has to remember to reject them.

@dataclass(frozen=True)
class KeySpec:
    category: str            # "live" | "restart"
    type: str                # "str" | "int" | "float" | "bool" | "enum" | "json"
    default: object = None
    allowed: tuple = None    # for type == "enum"
    min: object = None       # for type in ("int", "float")
    max: object = None
    secret: bool = False     # write-only in the UI; GET renders «set»/«unset»
    confirm: bool = False    # UI shows an inline confirm dialog before apply
    group: str = "misc"
    label: str = ""
    help: str = ""


def _default(name):
    return _SCHEMA[name][0]


def _spec(name, **kw):
    kw.setdefault("default", _default(name) if name in _SCHEMA else None)
    return KeySpec(**kw)


UI_EDITABLE = {
    # --- LLM (private plane): only the model ALIAS + call-shaping knobs are
    # editable; the wire target (_URL/_KEY/_HEADERS) is a NEVER-key below. ---
    "NUNCIO_LLM_MODEL": _spec("NUNCIO_LLM_MODEL", category="live", type="str", group="llm",
                              label="Model", help="Model/alias name sent to the private-plane endpoint."),
    "NUNCIO_LLM_TIMEOUT_S": _spec("NUNCIO_LLM_TIMEOUT_S", category="live", type="float", min=1, max=600,
                                  group="llm", label="Per-attempt timeout (s)",
                                  help="Must not exceed the overall alert budget."),
    "NUNCIO_LLM_MAX_TOKENS": _spec("NUNCIO_LLM_MAX_TOKENS", category="live", type="int", min=16, max=4096,
                                   group="llm", label="Max completion tokens"),
    "NUNCIO_LLM_CB_FAILS": _spec("NUNCIO_LLM_CB_FAILS", category="live", type="int", min=0, max=100,
                                 group="llm", label="Circuit-breaker failures",
                                 help="Retryable LLM failures (5xx/429/transport) within the window "
                                      "that trip the enrichment circuit breaker; 0 disables it."),
    "NUNCIO_LLM_CB_WINDOW_S": _spec("NUNCIO_LLM_CB_WINDOW_S", category="live", type="int", min=10, max=86400,
                                    group="llm", label="Circuit-breaker window (s)",
                                    help="Sliding window over which retryable LLM failures are counted."),
    "NUNCIO_LLM_CB_COOLDOWN_S": _spec("NUNCIO_LLM_CB_COOLDOWN_S", category="live", type="int", min=1, max=86400,
                                     group="llm", label="Circuit-breaker cooldown (s)",
                                     help="Time the circuit stays open (enrichment fails fast to raw) "
                                          "before one half-open probe call is allowed."),
    "NUNCIO_LLM_PROVIDER": _spec("NUNCIO_LLM_PROVIDER", category="live", type="str", group="llm",
                                 label="Provider",
                                 help="Provider id from NUNCIO_PROVIDERS_JSON for the private plane. "
                                      "Empty = the legacy NUNCIO_LLM_URL/_KEY/_MODEL trio."),

    # --- Knowledge plane: on/off + alias only; the endpoint is a NEVER-key.
    # Enabled by default (Phase C) -- inherits the enrichment (private) plane's
    # endpoint/model/key whenever NUNCIO_KNOWLEDGE_URL/_MODEL/_KEY are empty, so
    # a default install has a working knowledge plane with zero extra config. ---
    "NUNCIO_KNOWLEDGE_ENABLED": _spec("NUNCIO_KNOWLEDGE_ENABLED", category="live", type="bool", confirm=True,
                                      group="knowledge", label="Knowledge plane enabled",
                                      help="Enabled by default: appends brief general guidance from a "
                                           "knowledge-plane LLM call after enrichment. Knowledge-plane calls are "
                                           "anonymised: only a generic, identifier-free problem-class description "
                                           "is ever sent — never alert text, hostnames, or any identifier. "
                                           "Defaults to the enrichment plane's endpoint/model; disabling is "
                                           "always allowed. At the homelab default (full depth, shared "
                                           "endpoint/model) the garnish is skipped as redundant with the deep RCA "
                                           "call already run on the same model -- it meaningfully fires only in "
                                           "low depth, or when pointed at a distinct knowledge endpoint/model."),
    "NUNCIO_KNOWLEDGE_MODEL": _spec("NUNCIO_KNOWLEDGE_MODEL", category="live", type="str", group="knowledge",
                                     label="Model",
                                     help="Alias sent to the knowledge-plane endpoint. Empty = inherit the "
                                          "enrichment model (NUNCIO_LLM_MODEL). Knowledge-plane calls are "
                                          "anonymised: only a generic, identifier-free problem-class description "
                                          "is ever sent — never alert text, hostnames, or any identifier."),
    "NUNCIO_KNOWLEDGE_PROVIDER": _spec("NUNCIO_KNOWLEDGE_PROVIDER", category="live", type="str", group="knowledge",
                                       label="Provider",
                                       help="Provider id from NUNCIO_PROVIDERS_JSON for the knowledge plane. "
                                            "Empty = inherit the private plane (endpoint/model/key)."),

    # --- Assist plane: an optional, out-of-band, single hosted-LLM call made
    # STRICTLY AFTER the primary alert has already been delivered (own 60s
    # budget, never inside the 30s alert deadline). Only on/off + model alias
    # + severities + timeout are editable here; the wire target
    # (_URL/_KEY) and the data-exposure posture/attestation are NEVER-keys
    # below -- see NEVER_REASONS. ---
    "NUNCIO_ASSIST_ENABLED": _spec("NUNCIO_ASSIST_ENABLED", category="live", type="bool", confirm=True,
                                   group="assist", label="Assist plane enabled",
                                   help="Requires NUNCIO_ASSIST_URL to already be set in the environment; "
                                        "disabling is always allowed. Runs out-of-band, after the primary "
                                        "alert has already been delivered -- never inside the 30s alert budget."),
    "NUNCIO_ASSIST_MODEL": _spec("NUNCIO_ASSIST_MODEL", category="live", type="str", group="assist",
                                 label="Model",
                                 help="Alias sent to the assist endpoint. Recommend a Flash-tier/fast alias: a "
                                      "Pro-tier alias commonly returns 429 on a free-tier key (billing removes "
                                      "the limit but also flips the provider's terms to no-training); a "
                                      "Flash-tier alias measured ~19s average / ~32s worst case round trip, "
                                      "comfortably inside the 60s assist timeout."),
    "NUNCIO_ASSIST_SEVERITIES": _spec("NUNCIO_ASSIST_SEVERITIES", category="live", type="str", group="assist",
                                      label="Eligible severities (csv)",
                                      help="Comma-separated subset of critical|warning|info|ok|unknown -- only "
                                           "alerts at one of these severities are ever deferred to the assist "
                                           "plane."),
    "NUNCIO_ASSIST_TIMEOUT_S": _spec("NUNCIO_ASSIST_TIMEOUT_S", category="live", type="float", min=5, max=600,
                                      group="assist", label="Assist call budget (s)",
                                      help="The assist plane's OWN post-delivery budget -- entirely separate "
                                           "from the 30s alert deadline, which the assist call never runs inside."),
    "NUNCIO_ASSIST_PROVIDER": _spec("NUNCIO_ASSIST_PROVIDER", category="live", type="str", group="assist",
                                    label="Provider",
                                    help="Provider id from NUNCIO_PROVIDERS_JSON for the assist plane. "
                                         "Empty = the legacy NUNCIO_ASSIST_URL/_KEY/_MODEL trio."),

    # --- Delivery ---
    "NUNCIO_DELIVERY": _spec("NUNCIO_DELIVERY", category="live", type="str", confirm=True, group="delivery",
                             label="Delivery channels", help="Comma-separated adapter names."),
    # NUNCIO_APPRISE_URL, NUNCIO_SLACK_WEBHOOK_URL, NUNCIO_WEBHOOK_URL, and
    # NUNCIO_NTFY_TOPIC are all `secret=True`: a delivery target URL/topic IS
    # a credential (it grants "send a message as Nuncio" to whoever has it,
    # and several of these embed a bearer token directly in the path/query),
    # and GET /settings.json (like GET /config.json) is unauthenticated --
    # see the settings-screen security posture note at the top of this file.
    "NUNCIO_APPRISE_URL": _spec("NUNCIO_APPRISE_URL", category="live", type="str", secret=True, group="delivery",
                                label="Apprise URL"),
    "NUNCIO_APPRISE_USER": _spec("NUNCIO_APPRISE_USER", category="live", type="str", secret=True, group="delivery",
                                 label="Apprise login user",
                                 help="HTTP Basic auth, for an Apprise API that requires a login."),
    "NUNCIO_APPRISE_PASSWORD": _spec("NUNCIO_APPRISE_PASSWORD", category="live", type="str", secret=True,
                                     group="delivery", label="Apprise login password"),
    "NUNCIO_NTFY_URL": _spec("NUNCIO_NTFY_URL", category="live", type="str", group="delivery", label="ntfy server URL"),
    "NUNCIO_NTFY_TOPIC": _spec("NUNCIO_NTFY_TOPIC", category="live", type="str", secret=True, group="delivery",
                               label="ntfy topic"),
    "NUNCIO_NTFY_TOKEN": _spec("NUNCIO_NTFY_TOKEN", category="live", type="str", secret=True, group="delivery",
                               label="ntfy token"),
    "NUNCIO_TELEGRAM_BOT_TOKEN": _spec("NUNCIO_TELEGRAM_BOT_TOKEN", category="live", type="str", secret=True,
                                       group="delivery", label="Telegram bot token"),
    "NUNCIO_TELEGRAM_CHAT_ID": _spec("NUNCIO_TELEGRAM_CHAT_ID", category="live", type="str", group="delivery",
                                     label="Telegram chat id"),
    "NUNCIO_SLACK_WEBHOOK_URL": _spec("NUNCIO_SLACK_WEBHOOK_URL", category="live", type="str", secret=True,
                                      group="delivery", label="Slack webhook URL"),
    "NUNCIO_WEBHOOK_URL": _spec("NUNCIO_WEBHOOK_URL", category="live", type="str", secret=True, group="delivery",
                                label="Generic webhook URL"),
    "NUNCIO_WEBHOOK_HEADERS": _spec("NUNCIO_WEBHOOK_HEADERS", category="live", type="json", secret=True,
                                    group="delivery", label="Generic webhook headers (JSON)"),
    "NUNCIO_WEBHOOK_TEMPLATE": _spec("NUNCIO_WEBHOOK_TEMPLATE", category="live", type="str", group="delivery",
                                     label="Generic webhook body template"),
    "NUNCIO_DELIVERY_TITLE": _spec("NUNCIO_DELIVERY_TITLE", category="live", type="str", group="delivery",
                                   label="Notification title prefix"),
    "NUNCIO_BRIEF_TITLE_CLAUSE": _spec("NUNCIO_BRIEF_TITLE_CLAUSE", category="config", type="bool",
                                       group="delivery", label="Brief title issue clause",
                                       help="Append the model's issue clause to the brief title for a confident problem alert from a non-rule source. Off by default; the rule-role title always uses the clause."),
    "NUNCIO_BRIEF_DETAIL": _spec("NUNCIO_BRIEF_DETAIL", category="config", type="enum",
                                 allowed=("off", "summary", "issue", "both"), group="delivery",
                                 label="Brief body detail",
                                 help="What precedes the model's Likely/Next lines in the plain-text brief: off (legacy), summary (the model's first line), issue (the raw alert's first line), or both. Off by default."),
    "NUNCIO_BRIEF_TITLE_MIN_CONFIDENCE": _spec("NUNCIO_BRIEF_TITLE_MIN_CONFIDENCE", category="config",
                                               type="float", min=0.0, max=1.0, group="delivery",
                                               label="Brief title minimum confidence",
                                               help="Minimum model confidence for the brief title's issue clause; 0.0 uses the model summary even on the text rung (no confidence)."),
    "NUNCIO_BRIEF_TITLE_ENTITY": _spec("NUNCIO_BRIEF_TITLE_ENTITY", category="config", type="bool",
                                       group="delivery", label="Brief title entity",
                                       help="Prefix the brief title with the fixed entity (host/service/rule). Off = the model summary alone, which fits the Bark preview; the entity stays in the group/subtitle/body. Default on."),
    "NUNCIO_BRIEF_TITLE_MAX_CHARS": _spec("NUNCIO_BRIEF_TITLE_MAX_CHARS", category="config",
                                          type="int", min=0, max=500, group="delivery",
                                          label="Brief title max characters",
                                          help="Character cap for the brief title (word boundary); 0 = no cap. The Bark preview is about 42 characters."),
    "NUNCIO_BRIEF_TITLE_MAX_WORDS": _spec("NUNCIO_BRIEF_TITLE_MAX_WORDS", category="config",
                                          type="int", min=0, max=100, group="delivery",
                                          label="Brief title max words",
                                          help="Word cap for the brief title (excluding the severity glyph and the entity dash); 0 = no cap."),
    "NUNCIO_BRIEF_TITLE_STRIP_BEFORE": _spec("NUNCIO_BRIEF_TITLE_STRIP_BEFORE", category="config",
                                             type="str", group="delivery",
                                             label="Brief title strip before",
                                             help="Comma-separated literal prefixes (case-insensitive) removed from the brief title, e.g. a provider tag."),
    "NUNCIO_BRIEF_TITLE_STRIP_AFTER": _spec("NUNCIO_BRIEF_TITLE_STRIP_AFTER", category="config",
                                            type="str", group="delivery",
                                            label="Brief title strip after",
                                            help="Comma-separated literal suffixes (case-insensitive) removed from the brief title."),
    "NUNCIO_BRIEF_RECOVERY_REUSE": _spec("NUNCIO_BRIEF_RECOVERY_REUSE", category="config",
                                         type="bool", group="delivery",
                                         label="Reuse the problem title on recovery",
                                         help="Give a recovery the same issue phrase as the problem it resolves (matched by the source's episode identity, 48h window); off falls back to the model title/seed. Default on."),
    "NUNCIO_BRIEF_BODY_MAX_CHARS": _spec("NUNCIO_BRIEF_BODY_MAX_CHARS", category="config",
                                         type="int", min=0, max=4000, group="delivery",
                                         label="Brief body max characters",
                                         help="Character cap for the plain-text brief body; 0 = no cap. The default 240 keeps the Bark body short."),
    "NUNCIO_BRIEF_BODY_MAX_WORDS": _spec("NUNCIO_BRIEF_BODY_MAX_WORDS", category="config",
                                         type="int", min=0, max=500, group="delivery",
                                         label="Brief body max words",
                                         help="Per-line word cap for the plain-text brief body; 0 = no cap."),
    "NUNCIO_BRIEF_BODY_STRIP_BEFORE": _spec("NUNCIO_BRIEF_BODY_STRIP_BEFORE", category="config",
                                            type="str", group="delivery",
                                            label="Brief body strip before",
                                            help="Comma-separated literal prefixes (case-insensitive) removed from each brief body line."),
    "NUNCIO_BRIEF_BODY_STRIP_AFTER": _spec("NUNCIO_BRIEF_BODY_STRIP_AFTER", category="config",
                                           type="str", group="delivery",
                                           label="Brief body strip after",
                                           help="Comma-separated literal suffixes (case-insensitive) removed from each brief body line."),
    "NUNCIO_EMAIL_SMTP_HOST": _spec("NUNCIO_EMAIL_SMTP_HOST", category="live", type="str", group="delivery",
                                    label="Email SMTP host"),
    "NUNCIO_EMAIL_SMTP_PORT": _spec("NUNCIO_EMAIL_SMTP_PORT", category="live", type="int", min=1, max=65535,
                                    group="delivery", label="Email SMTP port"),
    "NUNCIO_EMAIL_USER": _spec("NUNCIO_EMAIL_USER", category="live", type="str", secret=True, group="delivery",
                               label="Email SMTP user"),
    "NUNCIO_EMAIL_PASSWORD": _spec("NUNCIO_EMAIL_PASSWORD", category="live", type="str", secret=True,
                                   group="delivery", label="Email SMTP password"),
    "NUNCIO_EMAIL_FROM": _spec("NUNCIO_EMAIL_FROM", category="live", type="str", group="delivery",
                               label="Email From address"),
    "NUNCIO_EMAIL_TO": _spec("NUNCIO_EMAIL_TO", category="live", type="str", secret=True, group="delivery",
                             label="Email To address(es)", help="Comma-separated; a delivery target is a credential."),
    "NUNCIO_EMAIL_TLS": _spec("NUNCIO_EMAIL_TLS", category="live", type="enum",
                              allowed=("starttls", "ssl", "none"), group="delivery", label="Email TLS mode"),
    "NUNCIO_EMAIL_SUBJECT_PREFIX": _spec("NUNCIO_EMAIL_SUBJECT_PREFIX", category="config", type="str",
                                         group="delivery", label="Email subject prefix"),
    "NUNCIO_EMAIL_FROM_NAME": _spec("NUNCIO_EMAIL_FROM_NAME", category="config", type="str",
                                    group="delivery", label="Email From display name",
                                    help="Display name for the From header, e.g. Nuncio; the address stays NUNCIO_EMAIL_FROM."),
    "NUNCIO_EMAIL_REPLY_TO": _spec("NUNCIO_EMAIL_REPLY_TO", category="config", type="str",
                                   group="delivery", label="Email Reply-To"),
    "NUNCIO_EMAIL_MAX_BYTES": _spec("NUNCIO_EMAIL_MAX_BYTES", category="config", type="int", min=10000,
                                    max=500000, group="delivery", label="Email HTML cap (bytes)"),
    "NUNCIO_PUSHOVER_TOKEN": _spec("NUNCIO_PUSHOVER_TOKEN", category="live", type="str", secret=True,
                                   group="delivery", label="Pushover application token"),
    "NUNCIO_PUSHOVER_USER": _spec("NUNCIO_PUSHOVER_USER", category="live", type="str", secret=True,
                                  group="delivery", label="Pushover user key"),
    "NUNCIO_PUSHOVER_DEVICE": _spec("NUNCIO_PUSHOVER_DEVICE", category="config", type="str",
                                    group="delivery", label="Pushover device name",
                                    help="Optional device name; empty sends to every device on the account."),
    "NUNCIO_PUSHOVER_SOUND": _spec("NUNCIO_PUSHOVER_SOUND", category="config", type="str",
                                   group="delivery", label="Pushover emergency sound"),
    "NUNCIO_PUSHOVER_RETRY": _spec("NUNCIO_PUSHOVER_RETRY", category="config", type="int", min=30, max=900,
                                   group="delivery", label="Pushover emergency retry (seconds)",
                                   help="How often an unacknowledged P0 repeats. Pushover's minimum is 30."),
    "NUNCIO_PUSHOVER_EXPIRE": _spec("NUNCIO_PUSHOVER_EXPIRE", category="config", type="int", min=60, max=10800,
                                    group="delivery", label="Pushover emergency expiry (seconds)",
                                    help="How long an unacknowledged P0 may repeat. Pushover's maximum is 10800."),
    "NUNCIO_DELIVERY_VERBOSITY": _spec("NUNCIO_DELIVERY_VERBOSITY", category="live", type="json", group="delivery",
                                       label="Per-adapter verbosity override (JSON)",
                                       help='JSON map of adapter name -> "brief" | "full", overlaying the built-in '
                                            "default per-adapter verbosity."),
    "NUNCIO_DELIVERY_TIMEOUT_S": _spec("NUNCIO_DELIVERY_TIMEOUT_S", category="live", type="float", min=1, max=300,
                                       group="delivery", label="Delivery HTTP timeout (seconds)",
                                       help="Socket timeout for the HTTP-based delivery adapters (apprise, ntfy, "
                                            "telegram, slack, webhook); not used by email or stdout."),
    "NUNCIO_DELIVERY_RETRIES": _spec("NUNCIO_DELIVERY_RETRIES", category="live", type="int", min=0, max=10,
                                     group="delivery", label="Delivery retry attempts",
                                     help="Extra attempts after the first, with exponential backoff. A timeout "
                                          "is never retried regardless of this value -- see SendTimeout."),
    "NUNCIO_FLAP_THRESHOLD": _spec("NUNCIO_FLAP_THRESHOLD", category="live", type="int", min=0, max=100,
                                   group="delivery", label="Flap-suppression cycle threshold",
                                   help="Number of alternating problem/ok deliveries for the same alert "
                                        "fingerprint within the flap window before suppression kicks in. "
                                        "0 disables flap suppression entirely (default)."),
    "NUNCIO_FLAP_WINDOW_S": _spec("NUNCIO_FLAP_WINDOW_S", category="live", type="int", min=60, max=604800,
                                  group="delivery", label="Flap-suppression window (seconds)",
                                  help="Backward window the flap threshold is counted over."),
    "NUNCIO_FLAP_COOLDOWN_S": _spec("NUNCIO_FLAP_COOLDOWN_S", category="live", type="int", min=0, max=604800,
                                    group="delivery", label="Flap-suppression cooldown (seconds)",
                                    help="Once flapping is detected, subsequent same-fingerprint alerts are "
                                         "persisted with outcome=suppressed_flap (never delivered) for this "
                                         "long."),
    "NUNCIO_COOLDOWN_S": _spec("NUNCIO_COOLDOWN_S", category="live", type="int", min=0, max=604800,
                               group="delivery", label="Repeat-suppression cooldown (seconds)",
                               help="Repeats of ONE alert identity -- the source's own alert name plus "
                                    "stream (OpenObserve is the only source that declares one today) -- "
                                    "inside this window are persisted as delivered_suppressed_cooldown "
                                    "and never delivered, so one unresolved episode pages at most once "
                                    "per window. 0 disables. UNLIKE flap/digest this defaults ON (1800): "
                                    "it exists because OpenObserve recomputes its query-window start on "
                                    "every evaluation, so its repeat pages can never be collapsed by the "
                                    "idempotency key. Enabling it changes delivery semantics, and only "
                                    "for sources that declare an identity."),
    "NUNCIO_EVIDENCE_MAX_BYTES": _spec("NUNCIO_EVIDENCE_MAX_BYTES", category="live", type="int", min=1000, max=500000,
                                       group="delivery", label="Evidence section cap (bytes)",
                                       help="Cap on the labeled evidence sections (logs/metrics/container state/"
                                            "kernel/correlated/recurrence) rendered into the HTML detail and the "
                                            "plain-text evidence appendix."),

    # --- Pipeline & timing ---
    "NUNCIO_MODE": _spec("NUNCIO_MODE", category="live", type="enum", allowed=_VALID_MODES, confirm=True,
                         group="pipeline", label="Delivery mode",
                         help="enriched enriches via the LLM and falls back to the raw alert on any failure "
                              "or timeout (exactly one message, never lost); bypass skips enrichment and "
                              "delivers the raw alert as-is."),
    "NUNCIO_BUDGET_S": _spec("NUNCIO_BUDGET_S", category="live", type="float", min=10, max=600, group="pipeline",
                             label="Hard alert budget (s)"),
    "NUNCIO_ENRICH_DEPTH": _spec("NUNCIO_ENRICH_DEPTH", category="live", type="enum", allowed=("full", "low"),
                                 confirm=True, group="pipeline", label="Enrichment depth",
                                 help='"full" (default) adds recent-alert-history correlation and a bounded, '
                                      'up-to-2-call pipeline (fast triage + a deeper analysis) for richer context '
                                      '-- up to ~60s delivery latency. "low" is the single-call Phase-A path '
                                      '(faster, ~5-15s typical).'),
    "NUNCIO_FULL_BUDGET_S": _spec("NUNCIO_FULL_BUDGET_S", category="live", type="float", min=30, max=600,
                                  group="pipeline", label="Full-depth alert budget (s)",
                                  help="The hard budget a full-depth alert runs under (separate from, and always "
                                       "at least as large as, the standard NUNCIO_BUDGET_S -- a lower value here "
                                       "is used as a floor, never shrinks below NUNCIO_BUDGET_S, see the startup "
                                       "warning if this happens)."),
    "NUNCIO_GATHER_TIMEOUT_S": _spec("NUNCIO_GATHER_TIMEOUT_S", category="live", type="float", min=1, max=600,
                                     group="pipeline", label="Context-gather budget (s)"),
    "NUNCIO_BUNDLE_MAX_BYTES": _spec("NUNCIO_BUNDLE_MAX_BYTES", category="live", type="int", min=1000, max=100000,
                                     group="pipeline", label="Context bundle cap (bytes)"),
    "NUNCIO_CORRELATION_WINDOW_S": _spec("NUNCIO_CORRELATION_WINDOW_S", category="live", type="int", min=0, max=86400,
                                         group="pipeline", label="Correlation window (s)"),
    "NUNCIO_FINGERPRINT_WINDOW_S": _spec("NUNCIO_FINGERPRINT_WINDOW_S", category="live", type="int", min=0,
                                         max=2592000, group="pipeline", label="Recurrence window (s)",
                                         help="How far back to look when counting how many times this alert's "
                                              "signature has recurred (headline suffix + the recurrence "
                                              "collector section)."),
    "NUNCIO_HOST_DOMAINS": _spec("NUNCIO_HOST_DOMAINS", category="live", type="str", group="pipeline",
                                 label="Host domain suffixes",
                                 help="CSV of DNS suffixes stripped when comparing hosts for correlation "
                                      "(svr == svr.<suffix>). Empty = exact match only. Not DNS resolution -- "
                                      "correlation never resolves hostnames or IPs, it only strips a configured "
                                      "textual suffix before comparing."),
    "NUNCIO_ENRICH_FORMAT": _spec("NUNCIO_ENRICH_FORMAT", category="live", type="enum",
                                  allowed=("auto", "text"), group="pipeline", label="Enrichment output format",
                                  help='"auto" requests structured JSON output (with per-endpoint capability '
                                       'detection and an automatic fallback to plain text) for a clean, '
                                       'heading-free delivered message; "text" never attempts it.'),

    # --- Context sources (collector clients) ---
    "NUNCIO_LOGS": _spec("NUNCIO_LOGS", category="live", type="enum",
                         allowed=("null", "openobserve", "loki"),
                         group="sources", label="Log backend"),
    "NUNCIO_LOGS_URL": _spec("NUNCIO_LOGS_URL", category="live", type="str", group="sources", label="Log store URL"),
    "NUNCIO_LOGS_USER": _spec("NUNCIO_LOGS_USER", category="live", type="str", group="sources", label="Log store user"),
    "NUNCIO_LOGS_TOKEN": _spec("NUNCIO_LOGS_TOKEN", category="live", type="str", secret=True, group="sources",
                               label="Log store token"),
    "NUNCIO_LOGS_INDEX": _spec("NUNCIO_LOGS_INDEX", category="live", type="str", group="sources",
                               label="Log store index/stream"),
    "NUNCIO_LOGS_FIELD": _spec("NUNCIO_LOGS_FIELD", category="live", type="str", group="sources",
                               label="Log store text field (openobserve only)"),
    "NUNCIO_LOGS_UNIT_FIELD": _spec("NUNCIO_LOGS_UNIT_FIELD", category="live", type="str", group="sources",
                                    label="Log store unit/label column (openobserve only)",
                                    help="Structured column to filter the alert's unit/service against directly "
                                         "(e.g. container_name), in addition to the message-text match. Empty "
                                         "disables it."),
    "NUNCIO_CONTAINERS": _spec("NUNCIO_CONTAINERS", category="live", type="enum", allowed=("null", "docker"),
                               group="sources", label="Container backend"),
    "NUNCIO_DOCKER_HOST": _spec("NUNCIO_DOCKER_HOST", category="live", type="str", group="sources",
                                label="Docker/Podman socket or URL"),
    "NUNCIO_METRICS": _spec("NUNCIO_METRICS", category="live", type="enum", allowed=("null", "checkmk", "prometheus"),
                            group="sources", label="Metrics backend"),
    "NUNCIO_METRICS_URL": _spec("NUNCIO_METRICS_URL", category="live", type="str", group="sources", label="Metrics URL"),
    "NUNCIO_METRICS_USER": _spec("NUNCIO_METRICS_USER", category="live", type="str", group="sources",
                                 label="Metrics user"),
    "NUNCIO_METRICS_TOKEN": _spec("NUNCIO_METRICS_TOKEN", category="live", type="str", secret=True, group="sources",
                                  label="Metrics token"),

    # --- Redaction: additive-only inline rules; the built-in catalog and any
    # env-loaded NUNCIO_REDACT_EXTRA rules can never be disabled or removed
    # via this key -- see redactor.set_ui_extra_rules. ---
    "NUNCIO_REDACT_EXTRA_RULES": KeySpec(category="live", type="json", default=[], group="redaction",
                                         label="Extra redaction rules",
                                         help="JSON list of {\"type\", \"regex\"}, additive over the built-in "
                                              "catalog and any env-configured rules -- neither can be disabled here."),
    "NUNCIO_REDACT_ALLOW_KEYWORDS": KeySpec(category="live", type="json", default=[], group="redaction", confirm=True,
                                            label="Entropy-backstop allow-keywords",
                                            help="JSON list of case-sensitive keywords. A token the entropy "
                                                 "backstop would redact is spared if any of its -/./_-delimited "
                                                 "segments exactly equals a keyword. Exempts ONLY the high-entropy "
                                                 "heuristic -- never a named-pattern secret (API keys, JWTs, "
                                                 "key=value secrets). This is the only setting that WEAKENS "
                                                 "redaction."),

    # --- Ingest ---
    "NUNCIO_INGEST_TOKEN": _spec("NUNCIO_INGEST_TOKEN", category="live", type="str", secret=True, group="ingest",
                                 label="Ingest shared token",
                                 help="May be set or rotated here, but never cleared -- clearing it must be an "
                                      "explicit environment-variable decision."),
    "NUNCIO_DEFAULT_SOURCE": _spec("NUNCIO_DEFAULT_SOURCE", category="live", type="str", group="ingest",
                                   label="Default source adapter"),
    "NUNCIO_DIGEST_WINDOW_S": _spec("NUNCIO_DIGEST_WINDOW_S", category="live", type="int", min=0, max=86400,
                                    group="ingest", label="Digest window (s)",
                                    help="Generic info/ok notices sharing a (source, severity, host) "
                                         "group inside this window collapse into one enriched digest "
                                         "instead of N enrichments; 0 (default) disables. The first "
                                         "notice always goes out immediately. Opt-in: enabling changes "
                                         "delivery semantics (repeats become one digest)."),
    "NUNCIO_FANOUT_WINDOW_S": _spec("NUNCIO_FANOUT_WINDOW_S", category="live", type="int", min=0, max=86400,
                                    group="ingest", label="Fan-out digest window (s)",
                                    help="Alerts sharing a (source, rule, lifecycle state, severity) "
                                         "group inside this window: the first NUNCIO_FANOUT_K go out "
                                         "individually, everything after is folded into ONE summary "
                                         "when the window closes. Groups by RULE identity, not host, "
                                         "so one rule alarming across many objects (a per-container "
                                         "restart sweep) collapses instead of paging per instance. "
                                         "0 (default) disables; criticals are never held."),
    "NUNCIO_FANOUT_K": _spec("NUNCIO_FANOUT_K", category="live", type="int", min=1, max=100,
                             group="ingest", label="Fan-out digest first-K",
                             help="How many alerts of a fan-out group inside the window are sent "
                                  "individually before the rest are coalesced into the window's "
                                  "summary. Only used when NUNCIO_FANOUT_WINDOW_S is above 0."),

    # --- Storage & retention ---
    "NUNCIO_RETENTION_DAYS": _spec("NUNCIO_RETENTION_DAYS", category="live", type="int", min=1, max=3650,
                                   confirm=True, group="storage", label="Retention (days)",
                                   help="Lowering this destroys audit history for alerts older than the new "
                                        "window at the next maintenance sweep."),

    # --- Server (restart-required) ---
    "NUNCIO_CONCURRENCY": _spec("NUNCIO_CONCURRENCY", category="restart", type="int", min=1, max=64, group="server",
                                label="Worker concurrency"),
    "NUNCIO_QUEUE_MAX": _spec("NUNCIO_QUEUE_MAX", category="restart", type="int", min=1, max=100000, group="server",
                              label="Queue depth before load-shed"),
    "NUNCIO_PORT": _spec("NUNCIO_PORT", category="restart", type="int", min=1, max=65535, group="server",
                         label="Listen port"),
    "NUNCIO_BIND": _spec("NUNCIO_BIND", category="restart", type="str", group="server", label="Bind address"),

    # --- Misc ---
    "NUNCIO_LOG_LEVEL": _spec("NUNCIO_LOG_LEVEL", category="live", type="enum",
                              allowed=("debug", "info", "warning", "error"), group="misc", label="Log level"),
}

# The 14 NEVER-keys: genuine RCE/bootstrap/self-elevation primitives, not
# mere wiring. Deliberately absent from UI_EDITABLE (the absence IS the
# guard); listed here only for GET-side transparency (rendered read-only
# with a lock glyph and this reason).
NEVER_REASONS = {
    "NUNCIO_LLM_URL": "Env-only: a settable URL could repoint the private plane.",
    "NUNCIO_LLM_KEY": "Env-only: private-plane credential.",
    "NUNCIO_LLM_HEADERS": "Env-only: free-form headers could re-route the private plane.",
    "NUNCIO_PROVIDERS_JSON": "Env-only: endpoints, headers, key refs. Selectors are live-editable; the registry is not.",
    "NUNCIO_KNOWLEDGE_URL": "Env-only endpoint. Only anonymised problem-class strings are ever sent to it "
                            "— never alert text or identifiers.",
    "NUNCIO_KNOWLEDGE_KEY": "Env-only: knowledge-plane credential.",
    "NUNCIO_ASSIST_URL": "Env-only: a settable URL could repoint the assist plane.",
    "NUNCIO_ASSIST_KEY": "Env-only: assist-plane credential.",
    "NUNCIO_ASSIST_DATA_POSTURE": "Env-only: what data may leave for assist is a boot decision, not a runtime "
                                  "toggle.",
    "NUNCIO_ASSIST_CONFIRM_EXTERNAL_OK": "Env-only: this attestation can't be granted by the API it gates.",
    "NUNCIO_REDACT_EXTRA": "Env-only: a settable file path is a file-read primitive. Use NUNCIO_REDACT_EXTRA_RULES "
                           "instead.",
    "NUNCIO_EXTRA_SOURCES": "Env-only: importing modules by name is code execution.",
    "NUNCIO_DATA_DIR": "Set at boot: the store and this overrides file live here.",
    "NUNCIO_CONFIG": "Read once at boot.",
    "NUNCIO_ADMIN_TOKEN": "Env-only: the token that gates this API can't set itself.",
}


# --- structural secret masking: the single source of truth for "is this
# NUNCIO_* name a credential", used by BOTH masked_config_dict (below) and
# nuncio.web.settings's GET renderers. Anything in here is masked by
# IDENTITY (the key name), never by dogfooding the redactor's value-shape
# heuristics -- a credential nested in a low-entropy shape (e.g. a bearer
# token inside a JSON headers blob) can slip past redact()'s line-anchored
# rules, but can never slip past a key-name check. Built from every
# UI_EDITABLE key already marked secret=True, plus the handful of NEVER-key
# credentials that have no KeySpec at all (so no `.secret` flag to read).
SECRET_KEYS = frozenset(
    k for k, s in UI_EDITABLE.items() if getattr(s, "secret", False)
) | {
    "NUNCIO_LLM_KEY", "NUNCIO_KNOWLEDGE_KEY", "NUNCIO_ASSIST_KEY",
    "NUNCIO_ADMIN_TOKEN", "NUNCIO_LLM_HEADERS", "NUNCIO_WEBHOOK_HEADERS",
}


# --- provider registry (P0): named LLM endpoints selectable per plane ---
#
# NUNCIO_PROVIDERS_JSON maps a short provider id to its wire target. Secrets
# NEVER live in this blob: `api_key_ref` names an environment variable whose
# VALUE is resolved from the boot environment into memory only (never into
# settings-overrides.json, never into any GET payload -- see
# _masked_providers_view). An absent ref is legal (unauthenticated endpoint,
# the local-model default); a PRESENT-but-unresolvable ref against a
# non-local endpoint is a ConfigError (a typo must never silently downgrade
# to unauthenticated calls at a hosted endpoint).
#
# P1: `trusted` is parsed and honored (see the dual-track pipeline in
# nuncio.engine + the per-alert capture in nuncio.server). Trust is
# env-only/restart (the registry is NEVER): there is deliberately no
# settings-screen toggle -- flipping trust redefines the data boundary.

_PROVIDER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_API_KEY_REF_RE = re.compile(r"^[A-Z0-9_]{1,128}$")
_MAX_PROVIDERS = 16  # metric-cardinality bound, enforced at config time
_PROVIDER_FIELDS = frozenset({"base_url", "model", "timeout_s", "headers", "api_key_ref", "trusted",
                              "extra_body"})
_EXTRA_BODY_MAX_BYTES = 4096


def _validate_extra_body(value, where):
    """`value` as a validated `extra_body` dict: a JSON object with string
    keys, at most 4 KB serialized, and no key the pipeline owns (see
    nuncio.llm.RESERVED_BODY_KEYS). Raises ConfigError naming `where` (and the
    reserved key, when that is the problem)."""
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: extra_body must be a JSON object")
    for k in value:
        if not isinstance(k, str):
            raise ConfigError(f"{where}: extra_body keys must be strings")
    reserved = sorted(k for k in value if k in RESERVED_BODY_KEYS)
    if reserved:
        raise ConfigError(
            f"{where}: extra_body may not set reserved key(s) {', '.join(reserved)} "
            f"(owned by the request pipeline)"
        )
    try:
        size = len(json.dumps(value, separators=(",", ":")).encode("utf-8"))
    except (TypeError, ValueError) as e:
        raise ConfigError(f"{where}: extra_body is not JSON-serializable: {e}")
    if size > _EXTRA_BODY_MAX_BYTES:
        raise ConfigError(
            f"{where}: extra_body is too large ({size} bytes serialized; at most "
            f"{_EXTRA_BODY_MAX_BYTES} = 4 KB)"
        )
    return dict(value)


def _redact_nested(value):
    """`value` with every string redacted through the shared redactor,
    recursively -- for config views of free-form nested JSON."""
    if isinstance(value, str):
        return redact(value)[0]
    if isinstance(value, dict):
        return {k: _redact_nested(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_nested(v) for v in value]
    return value


def _is_local_base_url(url):
    """True for loopback/private-literal and localhost URLs. DNS names that
    do not parse as IPs are NOT local -- a named service could resolve
    anywhere, so fail-closed treats it as remote for key validation."""
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").strip().lower().rstrip(".")
    except Exception:
        return False
    if host in ("localhost",):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private


def _parse_providers_registry(raw):
    """Parse NUNCIO_PROVIDERS_JSON into {id: {base_url, model, timeout_s,
    headers, api_key_ref, trusted}}. Raises ConfigError on any problem --
    unknown fields included (typo catch). No secret values are read here,
    only the reference NAMES (resolution happens in Settings.__init__
    against the boot environment)."""
    if not (raw or "").strip():
        return {}
    try:
        doc = json.loads(raw)
    except ValueError as e:
        raise ConfigError(f"NUNCIO_PROVIDERS_JSON is not valid JSON: {e}")
    if not isinstance(doc, dict):
        raise ConfigError("NUNCIO_PROVIDERS_JSON must be a JSON object of provider-id -> settings")
    if len(doc) > _MAX_PROVIDERS:
        raise ConfigError(
            f"NUNCIO_PROVIDERS_JSON holds {len(doc)} providers; at most {_MAX_PROVIDERS} "
            "are allowed (per-provider metric cardinality)"
        )
    out = {}
    for pid, entry in doc.items():
        where = f"NUNCIO_PROVIDERS_JSON[{pid!r}]"
        if not isinstance(pid, str) or not _PROVIDER_ID_RE.match(pid):
            raise ConfigError(f"{where}: provider id must match [A-Za-z0-9][A-Za-z0-9_-]{{0,63}}")
        if not isinstance(entry, dict):
            raise ConfigError(f"{where} must be an object")
        unknown = set(entry) - _PROVIDER_FIELDS
        if unknown:
            raise ConfigError(f"{where} has unknown field(s) {sorted(unknown)} (typo?)")
        base_url = str(entry.get("base_url") or "").strip()
        if not base_url:
            raise ConfigError(f"{where} requires base_url")
        try:
            parts = urllib.parse.urlsplit(base_url)
        except Exception:
            parts = None
        if parts is None or parts.scheme not in ("http", "https") or not parts.hostname:
            raise ConfigError(f"{where}: base_url must be an http(s) URL with a host")
        timeout_s = entry.get("timeout_s")
        if timeout_s is not None:
            try:
                timeout_s = float(timeout_s)
            except (TypeError, ValueError):
                raise ConfigError(f"{where}: timeout_s must be a number of seconds")
            if timeout_s <= 0:
                raise ConfigError(f"{where}: timeout_s must be positive")
        headers = entry.get("headers", {})
        if not isinstance(headers, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items()
        ):
            raise ConfigError(f"{where}: headers must be an object of string -> string")
        ref = str(entry.get("api_key_ref") or "").strip()
        if ref and not _API_KEY_REF_RE.match(ref):
            raise ConfigError(f"{where}: api_key_ref must match [A-Z0-9_]{{1,128}}")
        trusted = entry.get("trusted", False)
        if not isinstance(trusted, bool):
            raise ConfigError(f"{where}: trusted must be true/false, not {trusted!r}")
        extra_body = _validate_extra_body(entry["extra_body"], where) if "extra_body" in entry else {}
        out[pid] = {
            "base_url": base_url,
            "model": str(entry.get("model") or ""),
            "timeout_s": timeout_s,
            "headers": dict(headers),
            "api_key_ref": ref,
            "trusted": trusted,
            "extra_body": extra_body,
        }
    return out

def _resolve_plane(settings, selector, legacy_url, legacy_key, legacy_model, legacy_timeout, legacy_headers):
    """Resolve one plane's effective (url, key, model, timeout, headers).
    Empty selector = the legacy env trio, verbatim. A set selector must name
    a registry entry (validated in Settings.__init__); entry fields win, with
    the legacy model/timeout/headers as fallback for fields the entry leaves
    empty (so a registry entry only needs base_url to be useful)."""
    if not selector:
        return legacy_url, legacy_key, legacy_model, legacy_timeout, legacy_headers
    pentry = settings.provider_registry[selector]
    # Headers deliberately do NOT fall back to the legacy value: extra
    # headers can carry credentials (e.g. a gateway-specific auth header),
    # and silently sending the legacy endpoint's headers to a different
    # endpoint would leak and/or break. An entry that needs headers states
    # them explicitly. (Model/timeout fall back safely -- neither is a
    # credential.)
    return (
        pentry["base_url"],
        settings.provider_secrets.get(selector, ""),
        pentry["model"] or legacy_model,
        pentry["timeout_s"] or legacy_timeout,
        pentry["headers"] or {},
    )


def _masked_providers_view(settings):
    """Structured masked view of the registry for /config.json and
    GET /providers.json: ids, redacted base URLs, models, ref NAMES, and key
    presence -- never secret values (they live only in provider_secrets, in
    memory, and are never serialized here)."""
    view = {}
    for pid, pentry in (getattr(settings, "provider_registry", None) or {}).items():
        view[pid] = {
            "base_url": redact(pentry["base_url"])[0],
            "model": pentry["model"],
            "api_key_ref": pentry["api_key_ref"] or None,
            "key": "«set»" if getattr(settings, "provider_secrets", {}).get(pid) else "«unset»",
            "trusted": bool(pentry.get("trusted", False)),
            "extra_body": _redact_nested(pentry.get("extra_body") or {}),
            "source": "registry",
        }
    return view


def providers_list_view(settings):
    """Public registry listing: the masked registry view, or -- when no
    registry is configured -- pseudo-entries seeded from the legacy env
    trio(s) so the providers pane is useful on legacy installs with zero
    migration. Same masking discipline as _masked_providers_view."""
    if settings is None:
        return []
    registry = getattr(settings, "provider_registry", None) or {}
    if registry:
        return [{"id": pid, **info} for pid, info in _masked_providers_view(settings).items()]
    seeded = [{
        "id": "private",
        "base_url": redact(settings.NUNCIO_LLM_URL or "")[0],
        "model": settings.NUNCIO_LLM_MODEL,
        "api_key_ref": None,
        "key": "«set»" if settings.NUNCIO_LLM_KEY else "«unset»",
        "trusted": False,
        "extra_body": _redact_nested(getattr(settings, "llm_extra_body", {}) or {}),
        "source": "legacy",
    }]
    if settings.NUNCIO_KNOWLEDGE_URL:
        seeded.append({
            "id": "knowledge",
            "base_url": redact(settings.NUNCIO_KNOWLEDGE_URL)[0],
            "model": settings.NUNCIO_KNOWLEDGE_MODEL,
            "api_key_ref": None,
            "key": "«set»" if settings.NUNCIO_KNOWLEDGE_KEY else "«unset»",
            "trusted": False,
            "source": "legacy",
        })
    if settings.NUNCIO_ASSIST_URL:
        seeded.append({
            "id": "assist",
            "base_url": redact(settings.NUNCIO_ASSIST_URL)[0],
            "model": settings.NUNCIO_ASSIST_MODEL,
            "api_key_ref": None,
            "key": "«set»" if settings.NUNCIO_ASSIST_KEY else "«unset»",
            "trusted": False,
            "source": "legacy",
        })
    return seeded


def provider_extra_body_for_test(settings, pid):
    """The `extra_body` the provider probe (GET /providers/{id}/test) must
    send so it exercises the same request shape the pipeline does: the
    registry entry's, or the plane's effective one for the private/knowledge/
    assist pseudo-ids. {} for an unknown id."""
    if settings is None:
        return {}
    registry = getattr(settings, "provider_registry", None) or {}
    if pid in registry:
        return dict(registry[pid].get("extra_body") or {})
    attr = {"private": "private_extra_body", "knowledge": "knowledge_extra_body",
            "assist": "assist_extra_body"}.get(pid)
    return dict(getattr(settings, attr, {}) or {}) if attr else {}


def resolve_provider_for_test(settings, pid):
    """(base_url, key, model, timeout_s, headers) for
    GET /providers/{id}/test, or None for an unknown id. Accepts registry
    ids and -- on any install -- the plane pseudo-ids private/knowledge/
    assist, resolved from the planes' already-computed effective triples
    (single source of truth, same values the engine actually calls),
    INCLUDING entry headers (a provider whose auth lives in a header must
    probe the same way it runs). Secrets stay in memory; callers must never
    serialize the key."""
    if settings is None:
        return None
    registry = getattr(settings, "provider_registry", None) or {}
    if pid in registry:
        pentry = registry[pid]
        return (
            pentry["base_url"],
            getattr(settings, "provider_secrets", {}).get(pid, ""),
            pentry["model"] or settings.private_model,
            pentry["timeout_s"] or settings.NUNCIO_LLM_TIMEOUT_S,
            dict(pentry["headers"] or {}),
        )
    if pid == "private":
        return (settings.private_url, settings.private_key,
                settings.private_model, settings.private_timeout_s,
                settings.private_headers)
    if pid == "knowledge" and settings.NUNCIO_KNOWLEDGE_ENABLED:
        return (settings.knowledge_url, settings.knowledge_key,
                settings.knowledge_model, settings.knowledge_timeout_s,
                getattr(settings, "_knowledge_headers", {}))
    if pid == "assist" and settings.assist_url:
        return (settings.assist_url, settings.assist_key,
                settings.assist_model, settings.assist_timeout_s,
                getattr(settings, "_assist_headers", {}))
    return None


# --- pipeline stage: which of the five interactive-pipeline stages owns each
# setting (intake -> context -> enrich -> deliver, plus global/cross-cutting).
# Purely descriptive metadata for the (future) pipeline UI -- resolved at
# GET /settings.json emit time via stage_for() rather than baked onto each
# frozen KeySpec at construction, so this stays one obvious lookup table and
# NEVER-keys (which have no KeySpec/group at all) are handled the same way. ---

_GROUP_STAGE = {
    "llm": "enrich",
    "knowledge": "enrich",
    "assist": "enrich",
    "sources": "context",   # settings group "sources" = enrichment collectors
                             # (logs/metrics/containers), NOT ingest adapters
    "ingest": "intake",
    "delivery": "deliver",
    "pipeline": "global",
    "redaction": "global",
    "storage": "global",
    "misc": "global",
    "server": "global",
}

# Explicit per-key overrides for keys whose "pipeline" group name doesn't
# match the stage the key actually belongs to.
_KEY_STAGE_OVERRIDES = {
    "NUNCIO_ENRICH_FORMAT": "enrich",
    "NUNCIO_ENRICH_DEPTH": "enrich",
    "NUNCIO_GATHER_TIMEOUT_S": "context",
    "NUNCIO_BUNDLE_MAX_BYTES": "context",
    "NUNCIO_CORRELATION_WINDOW_S": "context",
    "NUNCIO_FINGERPRINT_WINDOW_S": "context",
    "NUNCIO_HOST_DOMAINS": "context",
}

# NEVER_REASONS keys have no KeySpec/group to derive a stage from -- mapped
# by hand instead. NUNCIO_ASSIST_DATA_POSTURE/_CONFIRM_EXTERNAL_OK are
# arguably global attestation flags rather than plane config, but are bucketed
# "enrich" here so they sit in the UI beside the assist controls they gate.
_NEVER_STAGE = {
    "NUNCIO_LLM_URL": "enrich",
    "NUNCIO_LLM_KEY": "enrich",
    "NUNCIO_LLM_HEADERS": "enrich",
    "NUNCIO_PROVIDERS_JSON": "enrich",
    "NUNCIO_KNOWLEDGE_URL": "enrich",
    "NUNCIO_KNOWLEDGE_KEY": "enrich",
    "NUNCIO_ASSIST_URL": "enrich",
    "NUNCIO_ASSIST_KEY": "enrich",
    "NUNCIO_ASSIST_DATA_POSTURE": "enrich",
    "NUNCIO_ASSIST_CONFIRM_EXTERNAL_OK": "enrich",
    "NUNCIO_EXTRA_SOURCES": "intake",
    "NUNCIO_REDACT_EXTRA": "global",
    "NUNCIO_DATA_DIR": "global",
    "NUNCIO_CONFIG": "global",
    "NUNCIO_ADMIN_TOKEN": "global",
}


def stage_for(name, spec):
    """Resolve the pipeline stage ("intake"|"context"|"enrich"|"deliver"|
    "global") for a setting `name`. `spec` is the key's KeySpec (from
    UI_EDITABLE) when it has one, or None for a NEVER_REASONS key. A per-key
    override wins; otherwise an editable key's group maps to a stage via
    _GROUP_STAGE, falling back to "global" for anything unrecognized."""
    if name in _KEY_STAGE_OVERRIDES:
        return _KEY_STAGE_OVERRIDES[name]
    if spec is None:
        return _NEVER_STAGE.get(name, "global")
    return _GROUP_STAGE.get(spec.group, "global")


def _overrides_path(data_dir):
    return os.path.join(data_dir, _OVERRIDES_FILENAME) if data_dir else None


def load_overrides_file(path):
    """Read `settings-overrides.json`. Returns (doc, warnings). A missing
    file is the normal first-boot state (no warning); a present-but-corrupt
    or malformed file degrades to empty overrides WITH a warning -- never
    fatal, same fail-loud-but-degrade posture as the rest of config."""
    if not path or not os.path.exists(path):
        return dict(_EMPTY_OVERRIDES_DOC), []
    warnings = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        return dict(_EMPTY_OVERRIDES_DOC), [f"{path}: could not be read/parsed ({e}); ignoring overrides"]
    if not isinstance(doc, dict) or not isinstance(doc.get("overrides"), dict):
        return dict(_EMPTY_OVERRIDES_DOC), [f"{path}: unexpected shape; ignoring overrides"]
    doc.setdefault("version", 1)
    doc.setdefault("updated_at", None)
    if not isinstance(doc.get("audit"), list):
        doc["audit"] = []
    return doc, warnings


def write_overrides_file(path, doc):
    """Atomic write: serialize -> tmp file -> flush+fsync -> os.replace. A
    crash mid-write leaves the previous file intact (same discipline as the
    store's persist-before-ACK, applied to config)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    data = json.dumps(doc, indent=2, sort_keys=True).encode("utf-8")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _cast_value(name, value, spec):
    """Cast+validate one incoming JSON value against its KeySpec. Raises
    ValueError (message is safe to surface to the operator) on any failure.
    Used both when loading settings-overrides.json (a bad entry there is
    logged and dropped, never fatal) and when validating a POST /settings
    body (a bad entry there is a 400, nothing applied)."""
    t = spec.type
    if t == "str":
        if not isinstance(value, str):
            raise ValueError("expected a string")
        return value
    if t in ("int", "float"):
        if isinstance(value, bool) or not isinstance(value, (int, float, str)):
            raise ValueError("expected a number")
        try:
            cast = int(value) if t == "int" else float(value)
        except (TypeError, ValueError):
            raise ValueError(f"{value!r} is not a valid {t}")
        if spec.min is not None and cast < spec.min:
            raise ValueError(f"must be >= {spec.min}")
        if spec.max is not None and cast > spec.max:
            raise ValueError(f"must be <= {spec.max}")
        return cast
    if t == "bool":
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in _TRUTHY + ("false", "0", "no", "off", ""):
            return value.strip().lower() in _TRUTHY
        raise ValueError("expected a boolean")
    if t == "enum":
        sval = str(value)
        if spec.allowed and sval not in spec.allowed:
            raise ValueError(f"must be one of {list(spec.allowed)}")
        return sval
    if t == "json":
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                raise ValueError("not valid JSON")
        return value
    raise ValueError(f"unsupported type {t!r}")  # pragma: no cover -- defensive


def _load_json_config_file(path):
    """NUNCIO_CONFIG loader. The zero-dependency constraint (no pip installs,
    portability-critical) means no real YAML parser is available. Valid JSON
    is valid YAML 1.2 flow style, so this reads the file as JSON — a
    deliberate, documented subset of YAML, not full YAML support. A `.yml`
    extension is fine; the CONTENT must be JSON."""
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    try:
        return json.loads(text)
    except ValueError as e:
        raise ConfigError(
            f"NUNCIO_CONFIG={path!r}: only JSON-compatible YAML (flow style) is "
            f"supported without a YAML library; failed to parse as JSON: {e}"
        )


class Settings:
    """Parsed + validated NUNCIO_* settings (values only — building
    collaborators from them happens in the build_*() functions below)."""

    def __init__(self, env, overrides=None):
        """`overrides`, when given, is a pre-loaded overrides document
        (`{"version", "updated_at", "overrides", "audit"}`) to lay on top of
        `env` instead of reading `settings-overrides.json` off disk -- used
        by `apply_changes` to validate a CANDIDATE settings object (env plus
        a proposed change) through this exact same code path, so there is
        one validation story, not two. Normal boot (`overrides=None`) reads
        the file from `${NUNCIO_DATA_DIR}/settings-overrides.json`."""
        self._env = dict(env)
        for name, (default, caster) in _SCHEMA.items():
            raw = env.get(name)
            if raw is None:
                value = default
            elif caster is int:
                try:
                    value = int(raw)
                except ValueError:
                    raise ConfigError(f"{name}={raw!r} is not a valid integer")
            elif caster is float:
                try:
                    value = float(raw)
                except ValueError:
                    raise ConfigError(f"{name}={raw!r} is not a valid number")
            else:
                value = raw
            setattr(self, name, value)

        self.source = {name: ("env" if env.get(name) is not None else "default") for name in _SCHEMA}

        # --- overrides layer: the overrides file wins over env for editable
        # keys (S.1) -- an operator who edited a value in the settings screen
        # expects it to take effect, not be silently shadowed by an env var
        # set at container-build time. ---
        self._overrides_path = _overrides_path(self.NUNCIO_DATA_DIR)
        if overrides is None:
            doc, warnings = load_overrides_file(self._overrides_path)
        else:
            doc, warnings = overrides, []
        for w in warnings:
            log.warning("settings-overrides.json: %s", w)
        self.overrides_doc = doc
        self.NUNCIO_REDACT_EXTRA_RULES = list(UI_EDITABLE["NUNCIO_REDACT_EXTRA_RULES"].default)
        self.source["NUNCIO_REDACT_EXTRA_RULES"] = "default"
        self.NUNCIO_REDACT_ALLOW_KEYWORDS = list(UI_EDITABLE["NUNCIO_REDACT_ALLOW_KEYWORDS"].default)
        self.source["NUNCIO_REDACT_ALLOW_KEYWORDS"] = "default"
        for key, value in (doc.get("overrides") or {}).items():
            spec = UI_EDITABLE.get(key)
            if spec is None:
                log.warning(
                    "settings-overrides.json: %r is not a UI-editable key -- ignored "
                    "(env value, if any, applies)", key,
                )
                continue
            try:
                cast_value = _cast_value(key, value, spec)
            except ValueError as e:
                log.warning("settings-overrides.json: %r: %s -- ignored", key, e)
                continue
            setattr(self, key, cast_value)
            was_env = self.source.get(key) == "env"
            self.source[key] = "override"
            if was_env:
                log.info("%s: override %r shadows env value", key, cast_value)

        if not self.NUNCIO_LLM_URL:
            raise ConfigError(
                "NUNCIO_LLM_URL is required and is the ONLY mandatory Nuncio "
                "setting (example: NUNCIO_LLM_URL=http://ollama:11434)"
            )
        # --- provider registry (P0), part 1: parse + secrets + selector
        # validation. Runs this early (before the assist-enabled gate below)
        # so a plane whose URL comes from a registry entry -- rather than
        # its legacy env var -- passes the "URL required" gates. Per-plane
        # triple resolution happens later (it needs llm_headers, parsed
        # further down); see the second block before `self.yaml`.
        self.provider_registry = _parse_providers_registry(self.NUNCIO_PROVIDERS_JSON or "{}")
        self.provider_secrets = {}
        for pid, pentry in self.provider_registry.items():
            ref = pentry["api_key_ref"]
            secret = ""
            if ref:
                secret = str(self._env.get(ref) or "")
                if not secret and not _is_local_base_url(pentry["base_url"]):
                    raise ConfigError(
                        f"provider {pid!r}: api_key_ref {ref!r} is set but empty/missing in the "
                        "environment while the endpoint is not local -- refusing to run "
                        "unauthenticated against a remote endpoint (typo in the ref name?)"
                    )
                if not secret:
                    log.warning(
                        "provider %r: api_key_ref %r is empty -- using unauthenticated access "
                        "(local endpoint only)", pid, ref,
                    )
            self.provider_secrets[pid] = secret
            # P1: a trusted flag on a non-local endpoint means raw alert text
            # will leave the network. That is an allowed, explicit operator
            # choice -- but it must be impossible to do accidentally, so it
            # gets a startup WARNING naming the provider (not a ConfigError:
            # blocking it would forbid deliberately trusting a hosted model).
            if pentry.get("trusted") and not _is_local_base_url(pentry["base_url"]):
                # The URL is redacted before logging: base URLs may embed
                # basic-auth credentials, which must never reach the log.
                log.warning(
                    "provider %r is flagged trusted but its endpoint %r is not local -- "
                    "raw (unredacted) alert text will be sent there",
                    pid, redact(pentry["base_url"])[0],
                )
        for sel_name in ("NUNCIO_LLM_PROVIDER", "NUNCIO_KNOWLEDGE_PROVIDER", "NUNCIO_ASSIST_PROVIDER"):
            sel = str(getattr(self, sel_name) or "").strip()
            if sel and sel not in self.provider_registry:
                raise ConfigError(
                    f"{sel_name}={sel!r} names no provider in NUNCIO_PROVIDERS_JSON "
                    f"(available: {sorted(self.provider_registry) or 'none -- registry is empty'})"
                )
            setattr(self, sel_name, sel)
        self.NUNCIO_KNOWLEDGE_ENABLED = str(self.NUNCIO_KNOWLEDGE_ENABLED).strip().lower() in _TRUTHY
        # Phase C: the knowledge plane INHERITS the enrichment (private)
        # plane's endpoint/model/key whenever the corresponding
        # NUNCIO_KNOWLEDGE_* var is empty -- so NUNCIO_KNOWLEDGE_ENABLED=true
        # (the default) is never unsatisfiable: there is no longer a
        # "requires NUNCIO_KNOWLEDGE_URL" startup error to raise, because an
        # empty NUNCIO_KNOWLEDGE_URL always resolves to a usable value (the
        # already-validated, required NUNCIO_LLM_URL). NUNCIO_KNOWLEDGE_URL/
        # _KEY stay env-only NEVER-keys; NUNCIO_KNOWLEDGE_MODEL stays
        # UI-editable -- see UI_EDITABLE/NEVER_REASONS above.
        # MUST-FIX 2: the private-plane KEY/MODEL must never be inherited to
        # a DISTINCT knowledge endpoint -- only inherit them when the URL
        # itself is ALSO inherited (i.e. NUNCIO_KNOWLEDGE_URL is empty, so the
        # knowledge plane shares the exact endpoint the key was already
        # authorized against). An operator who set a distinct
        # NUNCIO_KNOWLEDGE_URL but left NUNCIO_KNOWLEDGE_KEY empty must get an
        # empty knowledge_key, NEVER the private plane's credential sent to a
        # foreign host as a Bearer token.
        _knowledge_url_inherited = not self.NUNCIO_KNOWLEDGE_URL
        self.knowledge_url = self.NUNCIO_KNOWLEDGE_URL or self.NUNCIO_LLM_URL
        self.knowledge_model = self.NUNCIO_KNOWLEDGE_MODEL or (
            self.NUNCIO_LLM_MODEL if _knowledge_url_inherited else "")
        self.knowledge_key = self.NUNCIO_KNOWLEDGE_KEY or (
            self.NUNCIO_LLM_KEY if _knowledge_url_inherited else "")
        if (
            self.NUNCIO_KNOWLEDGE_ENABLED and not _knowledge_url_inherited
            and not self.NUNCIO_KNOWLEDGE_KEY
        ):
            log.warning(
                "knowledge plane targets a distinct endpoint with no NUNCIO_KNOWLEDGE_KEY; the private "
                "key is not inherited to a foreign endpoint -- set NUNCIO_KNOWLEDGE_KEY if it requires auth"
            )

        # --- Assist plane (Batch C) -- an optional, out-of-band, single
        # hosted-LLM call. Two independent flags gate anything leaving the
        # private planes for it: NUNCIO_ASSIST_ENABLED (turns the plane on at
        # all) and, separately, NUNCIO_ASSIST_CONFIRM_EXTERNAL_OK (an explicit
        # attestation required ONLY when NUNCIO_ASSIST_DATA_POSTURE is the
        # riskier "scrubbed-real" setting) -- deliberately two flags, not
        # one, so a single typo can never leak scrubbed-real alert content to
        # an external endpoint. ---
        self.NUNCIO_ASSIST_ENABLED = str(self.NUNCIO_ASSIST_ENABLED).strip().lower() in _TRUTHY
        if self.NUNCIO_ASSIST_ENABLED and not self.NUNCIO_ASSIST_URL and not self.NUNCIO_ASSIST_PROVIDER:
            raise ConfigError("NUNCIO_ASSIST_ENABLED=true requires NUNCIO_ASSIST_URL (or NUNCIO_ASSIST_PROVIDER)")
        self.NUNCIO_ASSIST_CONFIRM_EXTERNAL_OK = str(self.NUNCIO_ASSIST_CONFIRM_EXTERNAL_OK).strip().lower() in _TRUTHY
        _valid_postures = ("generic", "scrubbed-real")
        if self.NUNCIO_ASSIST_DATA_POSTURE not in _valid_postures:
            raise ConfigError(
                f"NUNCIO_ASSIST_DATA_POSTURE={self.NUNCIO_ASSIST_DATA_POSTURE!r} must be one of {_valid_postures}"
            )
        if self.NUNCIO_ASSIST_DATA_POSTURE == "scrubbed-real" and not self.NUNCIO_ASSIST_CONFIRM_EXTERNAL_OK:
            raise ConfigError(
                "NUNCIO_ASSIST_DATA_POSTURE=scrubbed-real requires NUNCIO_ASSIST_CONFIRM_EXTERNAL_OK=true -- "
                "both flags must be set explicitly: DATA_POSTURE picks what may leave the process, "
                "CONFIRM_EXTERNAL_OK is a separate attestation that an operator actually intended that, so a "
                "single typo'd flag can never leak scrubbed-real alert content to an external endpoint"
            )
        _valid_severities = ("critical", "warning", "info", "ok", "unknown")
        self.assist_severities = tuple(
            s.strip() for s in str(self.NUNCIO_ASSIST_SEVERITIES).split(",") if s.strip()
        )
        for s in self.assist_severities:
            if s not in _valid_severities:
                raise ConfigError(
                    f"NUNCIO_ASSIST_SEVERITIES contains {s!r}; must be a comma-separated subset of "
                    f"{_valid_severities}"
                )

        if self.NUNCIO_MODE not in _VALID_MODES:
            raise ConfigError(
                f"NUNCIO_MODE={self.NUNCIO_MODE!r} must be one of {_VALID_MODES}"
            )

        # --- Phase B: NUNCIO_ENRICH_DEPTH + NUNCIO_FULL_BUDGET_S ---
        _valid_depths = ("full", "low")
        if self.NUNCIO_ENRICH_DEPTH not in _valid_depths:
            raise ConfigError(
                f"NUNCIO_ENRICH_DEPTH={self.NUNCIO_ENRICH_DEPTH!r} must be one of {_valid_depths}"
            )
        # BLOCKER 4: deliberately NOT a ConfigError. NUNCIO_FULL_BUDGET_S <
        # NUNCIO_BUDGET_S must never brick a running install on upgrade (e.g.
        # an operator who raised NUNCIO_BUDGET_S above the 60s
        # NUNCIO_FULL_BUDGET_S default) -- take the larger of the two as the
        # effective full-depth budget (a full-depth alert must never get
        # LESS time than a standard one) and just warn. Every consumer
        # (Engine.full_budget_s, App.full_budget_s, the maintenance cutoff)
        # uses `effective_full_budget_s`, never the raw NUNCIO_FULL_BUDGET_S.
        self.effective_full_budget_s = max(self.NUNCIO_FULL_BUDGET_S, self.NUNCIO_BUDGET_S)
        if self.NUNCIO_FULL_BUDGET_S < self.NUNCIO_BUDGET_S:
            log.warning(
                "NUNCIO_FULL_BUDGET_S=%s is less than NUNCIO_BUDGET_S=%s -- using %s (the larger) as the "
                "effective full-depth budget so a full-depth alert is never given LESS time than a standard "
                "one; raise NUNCIO_FULL_BUDGET_S (or lower NUNCIO_BUDGET_S) to silence this warning",
                self.NUNCIO_FULL_BUDGET_S, self.NUNCIO_BUDGET_S, self.effective_full_budget_s,
            )

        # FIX 4: warn (never fatal) when NUNCIO_ENRICH_DEPTH=full can never
        # actually run the 2-call pipeline because the effective full-depth
        # budget is below the ladder's own post-gather reserve (see
        # Engine._enrich_full's gather gate, `_FULL_POST_GATHER_RESERVE_S`) --
        # at that budget every full-depth alert silently degrades to a single
        # standard call, which an operator who deliberately raised
        # NUNCIO_ENRICH_DEPTH=full for the 2-call pipeline should know about.
        _full_pipeline_floor_s = _FULL_POST_GATHER_RESERVE_S + 1.0
        if self.NUNCIO_ENRICH_DEPTH == "full" and self.effective_full_budget_s < _full_pipeline_floor_s:
            log.warning(
                "NUNCIO_ENRICH_DEPTH=full but the effective full-depth budget (%.1fs) is below the "
                "minimum the 2-call pipeline needs (%.1fs = the %.1fs post-gather reserve + 1s) -- "
                "full-depth alerts will behave as a single standard call until NUNCIO_FULL_BUDGET_S is "
                "raised (or NUNCIO_ENRICH_DEPTH is lowered to low)",
                self.effective_full_budget_s, _full_pipeline_floor_s, _FULL_POST_GATHER_RESERVE_S,
            )

        try:
            self.llm_headers = json.loads(self.NUNCIO_LLM_HEADERS or "{}")
        except ValueError:
            raise ConfigError(f"NUNCIO_LLM_HEADERS is not valid JSON: {self.NUNCIO_LLM_HEADERS!r}")
        # NUNCIO_LLM_EXTRA_BODY: the legacy single-provider counterpart of a
        # registry entry's `extra_body`, treated like NUNCIO_LLM_HEADERS --
        # it belongs to the private plane's legacy endpoint only and is
        # never inherited by a registry provider or the other planes.
        _raw_eb = str(self.NUNCIO_LLM_EXTRA_BODY or "").strip()
        if _raw_eb:
            try:
                _eb = json.loads(_raw_eb)
            except ValueError:
                raise ConfigError(f"NUNCIO_LLM_EXTRA_BODY is not valid JSON: {self.NUNCIO_LLM_EXTRA_BODY!r}")
            self.llm_extra_body = _validate_extra_body(_eb, "NUNCIO_LLM_EXTRA_BODY")
        else:
            self.llm_extra_body = {}
        # NUNCIO_WEBHOOK_HEADERS is UI-editable (type "json") -- once an
        # override has been applied its value is already a parsed dict, not
        # the raw env string, so both shapes are accepted here.
        if isinstance(self.NUNCIO_WEBHOOK_HEADERS, dict):
            self.webhook_headers = self.NUNCIO_WEBHOOK_HEADERS
        else:
            try:
                self.webhook_headers = json.loads(self.NUNCIO_WEBHOOK_HEADERS or "{}")
            except ValueError:
                raise ConfigError(f"NUNCIO_WEBHOOK_HEADERS is not valid JSON: {self.NUNCIO_WEBHOOK_HEADERS!r}")

        self.delivery_names = [n.strip() for n in self.NUNCIO_DELIVERY.split(",") if n.strip()]
        if not self.delivery_names:
            self.delivery_names = ["stdout"]

        # --- routing tiers + presentation ---
        for _name in ("NUNCIO_TIER_DEFAULT", "NUNCIO_TIER_RECOVERY"):
            _raw = str(getattr(self, _name) or "").strip()
            if _raw and normalize_tier(_raw) is None:
                raise ConfigError(
                    f"{_name}={_raw!r} is not a valid tier (lowercase letters, digits, '-' and '_', "
                    f"1-16 characters, starting with a letter or digit)"
                )
            setattr(self, _name, normalize_tier(_raw) or "")
        _fmt = str(self.NUNCIO_APPRISE_FORMAT or "").strip().lower()
        if _fmt and _fmt not in ("text", "markdown", "html"):
            raise ConfigError(f"NUNCIO_APPRISE_FORMAT={self.NUNCIO_APPRISE_FORMAT!r} must be text, markdown or html")
        self.apprise_format = _fmt
        self.apprise_tier_tag = str(self.NUNCIO_APPRISE_TIER_TAG).strip().lower() in _TRUTHY
        self.apprise_template = str(self.NUNCIO_APPRISE_TEMPLATE).strip().lower() in _TRUTHY
        self.brief_title_clause = str(self.NUNCIO_BRIEF_TITLE_CLAUSE).strip().lower() in _TRUTHY
        self.brief_detail = str(self.NUNCIO_BRIEF_DETAIL or "off").strip().lower()
        if self.brief_detail not in ("off", "summary", "issue", "both"):
            raise ConfigError(
                f"NUNCIO_BRIEF_DETAIL={self.NUNCIO_BRIEF_DETAIL!r} must be off, summary, issue or both")
        self.brief_title_min_confidence = min(1.0, max(0.0, float(self.NUNCIO_BRIEF_TITLE_MIN_CONFIDENCE)))
        self.brief_title_entity = str(self.NUNCIO_BRIEF_TITLE_ENTITY).strip().lower() in _TRUTHY
        self.brief_title_max_chars = max(0, min(500, int(self.NUNCIO_BRIEF_TITLE_MAX_CHARS)))
        self.brief_title_max_words = max(0, min(100, int(self.NUNCIO_BRIEF_TITLE_MAX_WORDS)))
        self.brief_title_strip_before = str(self.NUNCIO_BRIEF_TITLE_STRIP_BEFORE or "")
        self.brief_title_strip_after = str(self.NUNCIO_BRIEF_TITLE_STRIP_AFTER or "")
        self.brief_recovery_reuse = str(self.NUNCIO_BRIEF_RECOVERY_REUSE).strip().lower() in _TRUTHY
        self.brief_body_max_chars = max(0, min(4000, int(self.NUNCIO_BRIEF_BODY_MAX_CHARS)))
        self.brief_body_max_words = max(0, min(500, int(self.NUNCIO_BRIEF_BODY_MAX_WORDS)))
        self.brief_body_strip_before = str(self.NUNCIO_BRIEF_BODY_STRIP_BEFORE or "")
        self.brief_body_strip_after = str(self.NUNCIO_BRIEF_BODY_STRIP_AFTER or "")
        self.public_url = str(self.NUNCIO_PUBLIC_URL or "").strip().rstrip("/")
        if self.public_url and not self.public_url.lower().startswith(("http://", "https://")):
            raise ConfigError(f"NUNCIO_PUBLIC_URL={self.NUNCIO_PUBLIC_URL!r} must be an http(s) URL")
        # --- subject-targeted log evidence ---
        self.logs_routes, self.host_aliases = [], {}
        for _name, _parse, _attr in (
                ("NUNCIO_LOGS_ROUTES", lambda d: parse_routes(d, self.NUNCIO_LOGS_INDEX or "default"),
                 "logs_routes"),
                ("NUNCIO_HOST_ALIASES", parse_host_aliases, "host_aliases")):
            _raw_doc = str(getattr(self, _name) or "").strip()
            if not _raw_doc:
                continue
            try:
                _doc = json.loads(_raw_doc)
            except ValueError:
                raise ConfigError(f"{_name} is not valid JSON: {_raw_doc[:80]!r}")
            try:
                setattr(self, _attr, _parse(_doc))
            except ValueError as e:
                raise ConfigError(f"{_name}: {e}")
        self.logs_exclude_units = parse_unit_list(self.NUNCIO_LOGS_EXCLUDE_UNITS)
        self.tier_channels = None
        _raw_policy = str(self.NUNCIO_TIER_CHANNELS or "").strip()
        if _raw_policy:
            try:
                _doc = json.loads(_raw_policy)
            except ValueError:
                raise ConfigError(f"NUNCIO_TIER_CHANNELS is not valid JSON: {self.NUNCIO_TIER_CHANNELS!r}")
            if not isinstance(_doc, dict) or not all(
                    isinstance(v, list) and all(isinstance(c, str) for c in v) for v in _doc.values()):
                raise ConfigError("NUNCIO_TIER_CHANNELS must be a JSON object of tier -> [channel, ...]")
            policy = {}
            for _tier, _chans in _doc.items():
                _t = "*" if _tier == "*" else normalize_tier(_tier)
                if _t is None:
                    raise ConfigError(f"NUNCIO_TIER_CHANNELS names an invalid tier {_tier!r}")
                policy[_t] = [c.strip() for c in _chans if c.strip()]
            self.tier_channels = policy
        if self.NUNCIO_CANARY_INTERVAL_S < 0:
            raise ConfigError("NUNCIO_CANARY_INTERVAL_S must be 0 (off) or a positive number of seconds")

        # Phase 3.2: NUNCIO_HOST_DOMAINS -- CSV of DNS suffixes stripped when
        # comparing hosts for correlation (nuncio.model.canonical_host).
        # Default "" -> empty tuple -> canonical_host is a no-op beyond
        # lowercase/trailing-dot, i.e. exact match only -- nothing homelab-
        # specific baked into code. Each entry is stripped of whitespace and
        # leading dots and lowercased HERE (once) so canonical_host doesn't
        # have to re-normalize the config on every comparison; empties are
        # dropped.
        self.host_domains = tuple(
            d.strip().lstrip(".").lower()
            for d in str(self.NUNCIO_HOST_DOMAINS or "").split(",")
            if d.strip().lstrip(".")
        )

        # NUNCIO_DELIVERY_TITLE predates the Envelope/Dispatch rendering path
        # (nuncio/envelope.py's build_headline is now the sole source of a
        # delivered message's title) -- kept as a published, still-settable
        # key (never remove a published key out from under an operator) but
        # no longer consulted; a non-default value gets a one-line startup
        # notice rather than silently doing nothing.
        if self.NUNCIO_DELIVERY_TITLE != _default("NUNCIO_DELIVERY_TITLE"):
            log.info(
                "NUNCIO_DELIVERY_TITLE=%r is set but no longer used -- delivered titles are now built "
                "from each alert's headline (see nuncio.envelope.build_headline)",
                self.NUNCIO_DELIVERY_TITLE,
            )

        # NUNCIO_DELIVERY_VERBOSITY is UI-editable (type "json") -- once an
        # override has been applied its value is already a parsed dict, not
        # the raw env string, same dual-shape handling as webhook_headers
        # above.
        if isinstance(self.NUNCIO_DELIVERY_VERBOSITY, dict):
            raw_verbosity = self.NUNCIO_DELIVERY_VERBOSITY
        else:
            try:
                raw_verbosity = json.loads(self.NUNCIO_DELIVERY_VERBOSITY or "{}")
            except ValueError:
                raise ConfigError(
                    f"NUNCIO_DELIVERY_VERBOSITY is not valid JSON: {self.NUNCIO_DELIVERY_VERBOSITY!r}"
                )
        if not isinstance(raw_verbosity, dict):
            raise ConfigError("NUNCIO_DELIVERY_VERBOSITY must be a JSON object of adapter name -> verbosity")
        for adapter_name, v in raw_verbosity.items():
            if v not in (delivery_ring.BRIEF, delivery_ring.FULL):
                raise ConfigError(
                    f"NUNCIO_DELIVERY_VERBOSITY[{adapter_name!r}]={v!r} must be "
                    f"{delivery_ring.BRIEF!r} or {delivery_ring.FULL!r}"
                )
            if delivery_ring.get(adapter_name) is None:
                log.warning(
                    "NUNCIO_DELIVERY_VERBOSITY names %r, which is not a registered delivery "
                    "adapter (typo?)", adapter_name,
                )
        self.delivery_verbosity = raw_verbosity

        # --- provider registry (P0), part 2: per-plane triple resolution.
        # Empty registry + empty selectors = the legacy env trios, verbatim,
        # so a registry-unaware install behaves byte-identically to before. ---
        (self.private_url, self.private_key, self.private_model,
         self.private_timeout_s, self.private_headers) = _resolve_plane(
            self, self.NUNCIO_LLM_PROVIDER,
            self.NUNCIO_LLM_URL, self.NUNCIO_LLM_KEY, self.NUNCIO_LLM_MODEL,
            self.NUNCIO_LLM_TIMEOUT_S, self.llm_headers,
        )
        self.private_extra_body = (
            dict(self.provider_registry[self.NUNCIO_LLM_PROVIDER].get("extra_body") or {})
            if self.NUNCIO_LLM_PROVIDER else dict(self.llm_extra_body)
        )
        # P1: per-alert trust is captured at ingest from this flag (see
        # nuncio.server.App.ingest) -- never re-resolved mid-pipeline.
        self.private_trusted = bool(
            self.NUNCIO_LLM_PROVIDER
            and self.provider_registry.get(self.NUNCIO_LLM_PROVIDER, {}).get("trusted", False)
        )
        if self.NUNCIO_KNOWLEDGE_PROVIDER:
            _kp = self.provider_registry[self.NUNCIO_KNOWLEDGE_PROVIDER]
            self.knowledge_url = _kp["base_url"]
            self.knowledge_key = self.provider_secrets.get(self.NUNCIO_KNOWLEDGE_PROVIDER, "")
            # An explicit provider with an empty model falls back to the
            # private plane's effective model (an empty alias would be sent
            # verbatim to the endpoint, which no backend accepts).
            self.knowledge_model = _kp["model"] or self.private_model
            self.knowledge_timeout_s = _kp["timeout_s"] or self.NUNCIO_LLM_TIMEOUT_S
            self._knowledge_headers = dict(_kp["headers"])
            self.knowledge_extra_body = dict(_kp.get("extra_body") or {})
        else:
            self.knowledge_timeout_s = self.NUNCIO_LLM_TIMEOUT_S
            self._knowledge_headers = {}
            self.knowledge_extra_body = {}
        if self.NUNCIO_ASSIST_PROVIDER:
            _ap = self.provider_registry[self.NUNCIO_ASSIST_PROVIDER]
            self.assist_url = _ap["base_url"]
            self.assist_key = self.provider_secrets.get(self.NUNCIO_ASSIST_PROVIDER, "")
            self.assist_model = _ap["model"] or self.NUNCIO_ASSIST_MODEL
            self.assist_timeout_s = _ap["timeout_s"] or self.NUNCIO_ASSIST_TIMEOUT_S
            self._assist_headers = dict(_ap["headers"])
            self.assist_extra_body = dict(_ap.get("extra_body") or {})
        else:
            self.assist_url = self.NUNCIO_ASSIST_URL
            self.assist_key = self.NUNCIO_ASSIST_KEY
            self.assist_model = self.NUNCIO_ASSIST_MODEL
            self.assist_timeout_s = self.NUNCIO_ASSIST_TIMEOUT_S
            self._assist_headers = {}
            self.assist_extra_body = {}

        self.yaml = {}
        if self.NUNCIO_CONFIG:
            doc = _load_json_config_file(self.NUNCIO_CONFIG)
            self.yaml = doc if isinstance(doc, dict) else {}

    def as_dict(self):
        return {name: getattr(self, name) for name in _SCHEMA}


def load_settings(env=None):
    env = os.environ if env is None else env
    unknown = sorted(k for k in env if k.startswith("NUNCIO_") and k not in _SCHEMA)
    for k in unknown:
        log.warning("unknown env var %s (typo? not a recognized NUNCIO_* setting)", k)
    return Settings(env)


# --- live settings reconfiguration (settings screen backend) ---
#
# Design summary:
# rebuild the affected component(s) from a freshly VALIDATED candidate
# Settings, persist the overrides file, THEN swap the new object(s) into the
# running app with single attribute assignments. Order (validate -> build ->
# persist -> swap) means a rejected change leaves zero trace, and a crash
# between persist and swap merely means the change applies at next boot.

_APPLY_LOCK = threading.Lock()  # serializes concurrent POST /settings


class SettingsValidationError(Exception):
    """Raised for any rejected settings change -- caller (the HTTP layer)
    maps this to 400 with `.errors` as the per-key error map. Nothing is
    written or swapped when this is raised."""

    def __init__(self, errors):
        super().__init__("settings validation failed: " + ", ".join(sorted(errors)))
        self.errors = dict(errors)


# Which rebuild(s) a changed key triggers -- used by apply_changes to decide
# what to pre-build. Grouped generously (e.g. any LLM-affecting key rebuilds
# both the LLM client and the router together) because the builders are
# cheap and it removes any chance of a stale cross-reference between two
# components that are supposed to agree (e.g. the router's model alias vs.
# the LLM client's).
_LLM_ROUTER_KEYS = frozenset({
    "NUNCIO_LLM_MODEL", "NUNCIO_LLM_TIMEOUT_S", "NUNCIO_LLM_MAX_TOKENS",
    "NUNCIO_LLM_PROVIDER", "NUNCIO_KNOWLEDGE_ENABLED", "NUNCIO_KNOWLEDGE_MODEL",
    "NUNCIO_KNOWLEDGE_PROVIDER",
    # NUNCIO_ENRICH_FORMAT: a text<->auto flip must rebuild the LLMClient so
    # a stale `_json_object_supported` capability-cache value (learned
    # against a previous endpoint/mode) can never leak into the new one --
    # see nuncio.llm.LLMClient.__init__ and nuncio.engine's format ladder.
    "NUNCIO_ENRICH_FORMAT",
})
_ASSIST_KEYS = frozenset({
    "NUNCIO_ASSIST_ENABLED", "NUNCIO_ASSIST_MODEL", "NUNCIO_ASSIST_SEVERITIES", "NUNCIO_ASSIST_TIMEOUT_S",
    "NUNCIO_ASSIST_PROVIDER",
})
_DELIVERY_KEYS = frozenset({
    "NUNCIO_DELIVERY", "NUNCIO_APPRISE_URL", "NUNCIO_APPRISE_USER", "NUNCIO_APPRISE_PASSWORD",
    "NUNCIO_NTFY_URL", "NUNCIO_NTFY_TOPIC", "NUNCIO_NTFY_TOKEN",
    "NUNCIO_TELEGRAM_BOT_TOKEN", "NUNCIO_TELEGRAM_CHAT_ID", "NUNCIO_SLACK_WEBHOOK_URL",
    "NUNCIO_WEBHOOK_URL", "NUNCIO_WEBHOOK_HEADERS", "NUNCIO_WEBHOOK_TEMPLATE", "NUNCIO_DELIVERY_TITLE",
    "NUNCIO_EMAIL_SMTP_HOST", "NUNCIO_EMAIL_SMTP_PORT", "NUNCIO_EMAIL_USER", "NUNCIO_EMAIL_PASSWORD",
    "NUNCIO_EMAIL_FROM", "NUNCIO_EMAIL_TO", "NUNCIO_EMAIL_TLS", "NUNCIO_DELIVERY_VERBOSITY",
    "NUNCIO_EMAIL_FROM_NAME",
    "NUNCIO_PUSHOVER_TOKEN", "NUNCIO_PUSHOVER_USER", "NUNCIO_PUSHOVER_DEVICE",
    "NUNCIO_PUSHOVER_SOUND", "NUNCIO_PUSHOVER_RETRY", "NUNCIO_PUSHOVER_EXPIRE",
    "NUNCIO_DELIVERY_TIMEOUT_S", "NUNCIO_DELIVERY_RETRIES",
})
_GATHERER_KEYS = frozenset({
    "NUNCIO_GATHER_TIMEOUT_S", "NUNCIO_BUNDLE_MAX_BYTES", "NUNCIO_CORRELATION_WINDOW_S",
    "NUNCIO_FINGERPRINT_WINDOW_S", "NUNCIO_HOST_DOMAINS",
    "NUNCIO_LOGS", "NUNCIO_LOGS_URL", "NUNCIO_LOGS_USER", "NUNCIO_LOGS_TOKEN", "NUNCIO_LOGS_INDEX",
    "NUNCIO_LOGS_FIELD", "NUNCIO_LOGS_UNIT_FIELD",
    "NUNCIO_CONTAINERS", "NUNCIO_DOCKER_HOST",
    "NUNCIO_METRICS", "NUNCIO_METRICS_URL", "NUNCIO_METRICS_USER", "NUNCIO_METRICS_TOKEN",
})


def _touches(changed, group):
    return not changed.isdisjoint(group)


def restart_pending(app):
    """RESTART-category keys whose current effective value (post any
    settings apply) differs from the value captured at boot
    (`app.boot_effective`) -- the source of the persistent "restart to
    apply" banner. A RESTART key IS written to the overrides file and DOES
    show up in `Settings` immediately (so the settings screen honestly shows
    what will happen at next boot); nothing about the running process reads
    it again until then."""
    settings = app.settings
    boot = app.boot_effective or {}
    pending = []
    for name, spec in UI_EDITABLE.items():
        if spec.category != "restart":
            continue
        current = getattr(settings, name, spec.default)
        if boot.get(name, spec.default) != current:
            pending.append(name)
    return sorted(pending)


def _utcnow_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def apply_changes(app, set_map, reset_list=None):
    """Validate, persist, and live-apply a settings change against a running
    `App`. `set_map` is `{NUNCIO_KEY: json_value}`; `reset_list` drops a key's
    override so it falls back to its env/default value. Returns
    `{"applied": [...], "restart_required": [...]}` on success. Raises
    `SettingsValidationError` (-> HTTP 400) on any invalid key/value -- the
    request is atomic, nothing is written or swapped on a partial failure.
    An `OSError` from the file write (-> HTTP 500) also leaves the running
    config completely unchanged."""
    reset_list = list(reset_list or [])
    set_map = dict(set_map or {})

    with _APPLY_LOCK:
        errors = {}
        for k in list(set_map) + reset_list:
            if k not in UI_EDITABLE:
                errors[k] = NEVER_REASONS.get(k, "unknown setting")
        if errors:
            raise SettingsValidationError(errors)

        settings = app.settings
        candidate_values = {}
        for k, v in set_map.items():
            try:
                candidate_values[k] = _cast_value(k, v, UI_EDITABLE[k])
            except ValueError as e:
                errors[k] = str(e)
        if errors:
            raise SettingsValidationError(errors)

        # Hard guard: NUNCIO_INGEST_TOKEN may be rotated but never cleared via
        # this API -- going set -> empty must be an explicit env decision.
        if candidate_values.get("NUNCIO_INGEST_TOKEN") == "" and settings.NUNCIO_INGEST_TOKEN:
            raise SettingsValidationError({
                "NUNCIO_INGEST_TOKEN": "cannot be cleared via the settings API "
                                       "(would weaken ingest auth) -- unset NUNCIO_INGEST_TOKEN in the environment instead",
            })

        merged = dict(settings.overrides_doc.get("overrides") or {})
        for k in reset_list:
            merged.pop(k, None)
        merged.update(candidate_values)

        # The candidate's overrides_doc carries the REAL (post-this-change)
        # audit trail from the start -- so app.settings.overrides_doc is
        # correct immediately after the swap below, with no separate
        # "which doc did we actually persist" bookkeeping to keep in sync.
        doc = dict(settings.overrides_doc)
        doc["overrides"] = merged
        doc["version"] = 1
        doc["updated_at"] = _utcnow_iso()
        new_entries = []
        if set_map:
            new_entries.append({"ts": doc["updated_at"], "keys": sorted(set_map), "action": "set"})
        if reset_list:
            new_entries.append({"ts": doc["updated_at"], "keys": sorted(reset_list), "action": "reset"})
        doc["audit"] = (new_entries + list(doc.get("audit") or []))[:100]  # capped ring, newest first

        try:
            candidate = Settings(settings._env, overrides=doc)
        except ConfigError as e:
            # Settings.__init__ already enforces every remaining cross-field
            # rule (e.g. NUNCIO_ASSIST_ENABLED=true requires NUNCIO_ASSIST_URL)
            # -- reuse that ONE validation story rather than duplicating it
            # here. (Phase C removed the one cross-field rule that used to
            # need re-attribution to a specific key -- NUNCIO_KNOWLEDGE_ENABLED
            # can no longer fail this way, since an empty NUNCIO_KNOWLEDGE_URL
            # now always inherits NUNCIO_LLM_URL -- so this is a generic "_"
            # error for whatever startup rule remains.)
            raise SettingsValidationError({"_": str(e)})

        # Structural checks the per-key KeySpec bounds can't express alone.
        if candidate.NUNCIO_LLM_TIMEOUT_S > candidate.NUNCIO_BUDGET_S:
            raise SettingsValidationError({"NUNCIO_LLM_TIMEOUT_S": "must not exceed NUNCIO_BUDGET_S"})
        if candidate.NUNCIO_GATHER_TIMEOUT_S > candidate.NUNCIO_BUDGET_S:
            raise SettingsValidationError({"NUNCIO_GATHER_TIMEOUT_S": "must not exceed NUNCIO_BUDGET_S"})
        try:
            validate_default_source(candidate)
        except ConfigError as e:
            raise SettingsValidationError({"NUNCIO_DEFAULT_SOURCE": str(e)})

        changed = set(set_map) | set(reset_list)
        live_changed = {k for k in changed if UI_EDITABLE[k].category == "live"}

        # --- PRE-BUILD: any failure here still leaves everything untouched. ---
        rebuilt = {}
        try:
            if _touches(live_changed, _LLM_ROUTER_KEYS):
                rebuilt["llm"] = LLMClient(
                    candidate.private_url, candidate.private_key, candidate.private_model,
                    timeout=candidate.private_timeout_s, extra_headers=candidate.private_headers,
                    extra_body=candidate.private_extra_body,
                )
                rebuilt["router"] = build_router(candidate)
                rebuilt["knowledge_llm"] = build_knowledge_llm(candidate)
            if _touches(live_changed, _DELIVERY_KEYS):
                rebuilt["delivery"] = build_delivery(candidate, metrics=app.metrics)
            if _touches(live_changed, _ASSIST_KEYS) or _touches(live_changed, _DELIVERY_KEYS):
                # Rebuilt on a delivery-only change too, not just assist keys
                # -- the assist plane holds a `dispatch` reference captured
                # at construction time; a delivery-ring swap without this
                # would leave it pointed at the stale, pre-change Dispatch.
                rebuilt["assist"] = build_assist(
                    candidate, rebuilt.get("delivery", app.engine.delivery), app.store, metrics=app.metrics,
                )
            if _touches(live_changed, _GATHERER_KEYS):
                logs_client = build_log_client(candidate, metrics=app.metrics)
                container_client = build_container_client(candidate)
                metrics_client = build_metrics_client(candidate)
                rebuilt["gatherer"] = build_gatherer(
                    candidate, app.store, health=app.collector_health,
                    logs_client=logs_client, container_client=container_client, metrics_client=metrics_client,
                )
                rebuilt["collector_impls"] = collector_impl_names(logs_client, container_client, metrics_client)
        except (ConfigError, ValueError) as e:
            raise SettingsValidationError({"_": str(e)})
        if "NUNCIO_REDACT_EXTRA_RULES" in live_changed:
            # Attributed to its own key (not the "_" placeholder) so the
            # settings UI can highlight the offending row -- "_" matches no
            # row and would leave the toast pointing at nothing.
            try:
                rebuilt["extra_rules"] = compile_extra_rules(candidate.NUNCIO_REDACT_EXTRA_RULES)
            except (ConfigError, ValueError) as e:
                raise SettingsValidationError({"NUNCIO_REDACT_EXTRA_RULES": str(e)})
        if "NUNCIO_REDACT_ALLOW_KEYWORDS" in live_changed:
            try:
                rebuilt["allow_keywords"] = compile_allow_keywords(candidate.NUNCIO_REDACT_ALLOW_KEYWORDS)
            except (ConfigError, ValueError) as e:
                raise SettingsValidationError({"NUNCIO_REDACT_ALLOW_KEYWORDS": str(e)})

        # --- PERSIST: durable intent, before anything is swapped. ---
        write_overrides_file(settings._overrides_path, doc)

        # --- SWAP: single-assignment installs; never mutate a live object. ---
        engine = app.engine
        if "llm" in rebuilt:
            engine.llm = rebuilt["llm"]
        if "router" in rebuilt:
            app.router = rebuilt["router"]
            engine.router = rebuilt["router"]
        if "knowledge_llm" in rebuilt:
            engine.knowledge_llm = rebuilt["knowledge_llm"]
        if "delivery" in rebuilt:
            engine.delivery = rebuilt["delivery"]
            app.delivery_adapters = list(candidate.delivery_names)
        if "assist" in rebuilt:
            engine.assist = rebuilt["assist"]
        if "gatherer" in rebuilt:
            engine.gatherer = rebuilt["gatherer"]
            app.collector_impls = rebuilt["collector_impls"]
        if "extra_rules" in rebuilt:
            set_ui_extra_rules(candidate.NUNCIO_REDACT_EXTRA_RULES)
        if "allow_keywords" in rebuilt:
            set_allow_keywords(candidate.NUNCIO_REDACT_ALLOW_KEYWORDS)
        if "NUNCIO_LLM_TIMEOUT_S" in live_changed or "NUNCIO_LLM_PROVIDER" in live_changed:
            # per_attempt_s tracks the RESOLVED private-plane timeout (a
            # registry entry may carry its own timeout_s).
            engine.per_attempt_s = candidate.private_timeout_s
        if "NUNCIO_LLM_PROVIDER" in live_changed:
            # P1: selectors are live even though the registry is env-only --
            # a selector flip can move a plane between trusted/untrusted
            # providers, so the capture-time flags refresh here too.
            # P2: the funnel follows via engine.provider_id (see
            # Engine._active_breaker); the legacy metrics series follows the
            # active breaker so existing rules keep working.
            app.private_trusted = bool(
                candidate.NUNCIO_LLM_PROVIDER
                and candidate.provider_registry.get(
                    candidate.NUNCIO_LLM_PROVIDER, {}).get("trusted", False)
            )
            engine.provider_id = candidate.NUNCIO_LLM_PROVIDER or None
            if hasattr(app.metrics, "breaker"):
                app.metrics.breaker = engine._active_breaker()
        if "NUNCIO_KNOWLEDGE_PROVIDER" in live_changed:
            engine.knowledge_trusted = bool(
                candidate.NUNCIO_KNOWLEDGE_PROVIDER
                and candidate.provider_registry.get(
                    candidate.NUNCIO_KNOWLEDGE_PROVIDER, {}).get("trusted", False)
            )
        if "NUNCIO_ASSIST_PROVIDER" in live_changed:
            engine.assist_trusted = bool(
                candidate.NUNCIO_ASSIST_PROVIDER
                and candidate.provider_registry.get(
                    candidate.NUNCIO_ASSIST_PROVIDER, {}).get("trusted", False)
            )
        if any(k in live_changed for k in
               ("NUNCIO_LLM_CB_FAILS", "NUNCIO_LLM_CB_WINDOW_S", "NUNCIO_LLM_CB_COOLDOWN_S")):
            # P2: knobs stay plane-global -- reconfigure every breaker
            # object (default + per-provider map), deduplicated by identity
            # since the active one may alias a map entry.
            seen = set()
            for br in [engine.breaker, *engine.provider_breakers.values()]:
                if id(br) in seen:
                    continue
                seen.add(id(br))
                br.reconfigure(
                    candidate.NUNCIO_LLM_CB_FAILS,
                    candidate.NUNCIO_LLM_CB_WINDOW_S,
                    candidate.NUNCIO_LLM_CB_COOLDOWN_S,
                )
        if "NUNCIO_MODE" in live_changed:
            engine.mode = candidate.NUNCIO_MODE
        if "NUNCIO_ENRICH_FORMAT" in live_changed:
            engine.enrich_format = candidate.NUNCIO_ENRICH_FORMAT
        if "NUNCIO_ENRICH_DEPTH" in live_changed:
            engine.depth = candidate.NUNCIO_ENRICH_DEPTH
        if "NUNCIO_FULL_BUDGET_S" in live_changed:
            engine.full_budget_s = candidate.effective_full_budget_s
            app.full_budget_s = candidate.effective_full_budget_s
        if "NUNCIO_BUDGET_S" in live_changed:
            engine.budget_s = candidate.NUNCIO_BUDGET_S
            app.budget_s = candidate.NUNCIO_BUDGET_S
            # NUNCIO_BUDGET_S feeds effective_full_budget_s's max() too -- a
            # BUDGET_S raise that now exceeds the current FULL_BUDGET_S must
            # push the effective full budget up right along with it (see
            # Settings.__init__'s BLOCKER 4 computation, re-run here via the
            # candidate that already went through it).
            engine.full_budget_s = candidate.effective_full_budget_s
            app.full_budget_s = candidate.effective_full_budget_s
        if "NUNCIO_FINGERPRINT_WINDOW_S" in live_changed:
            engine.fingerprint_window_s = candidate.NUNCIO_FINGERPRINT_WINDOW_S
        if "NUNCIO_EVIDENCE_MAX_BYTES" in live_changed:
            engine.evidence_max_bytes = candidate.NUNCIO_EVIDENCE_MAX_BYTES
        if "NUNCIO_FLAP_THRESHOLD" in live_changed:
            engine.flap_threshold = candidate.NUNCIO_FLAP_THRESHOLD
        if "NUNCIO_FLAP_WINDOW_S" in live_changed:
            engine.flap_window_s = candidate.NUNCIO_FLAP_WINDOW_S
        if "NUNCIO_FLAP_COOLDOWN_S" in live_changed:
            engine.flap_cooldown_s = candidate.NUNCIO_FLAP_COOLDOWN_S
        if "NUNCIO_COOLDOWN_S" in live_changed:
            # Read per-ingest from the App attribute (no component rebuild) --
            # same shape as NUNCIO_DIGEST_WINDOW_S below, NOT the engine-side
            # flap keys above (this gate lives on App.ingest).
            app.cooldown_s = float(candidate.NUNCIO_COOLDOWN_S)
        if "NUNCIO_RETENTION_DAYS" in live_changed:
            app.retention_s = candidate.NUNCIO_RETENTION_DAYS * 86400
        if "NUNCIO_INGEST_TOKEN" in live_changed:
            app.token = candidate.NUNCIO_INGEST_TOKEN or None
        if "NUNCIO_DEFAULT_SOURCE" in live_changed:
            app.default_source = candidate.NUNCIO_DEFAULT_SOURCE
        if "NUNCIO_DIGEST_WINDOW_S" in live_changed:
            # Read per-ingest from the App attribute (no component rebuild:
            # the window only gates the digest decision in App.ingest).
            app.digest_window_s = float(candidate.NUNCIO_DIGEST_WINDOW_S)
        if "NUNCIO_FANOUT_WINDOW_S" in live_changed:
            # Same shape as NUNCIO_DIGEST_WINDOW_S above: gates App.ingest's
            # fan-out decision only, so a live flip needs no rebuild.
            app.fanout_window_s = float(candidate.NUNCIO_FANOUT_WINDOW_S)
        if "NUNCIO_FANOUT_K" in live_changed:
            app.fanout_k = max(1, int(candidate.NUNCIO_FANOUT_K))
        if "NUNCIO_LOG_LEVEL" in live_changed:
            logging.getLogger().setLevel(getattr(logging, candidate.NUNCIO_LOG_LEVEL.upper(), logging.INFO))

        app.settings = candidate
        app.plane_info = build_plane_info(candidate)
        app.config_json = json.dumps(masked_config_dict(candidate), sort_keys=True, default=str).encode()

        return {
            "applied": sorted(live_changed),
            "restart_required": restart_pending(app),
        }


# --- masked effective-config transparency (dogfoods nuncio's own redactor) ---

def masked_config_dict(settings):
    """The effective config, masked for `/config.json` (unauthenticated) and
    the startup log. Two independent layers, deliberately not one:

    - SECRET_KEYS (a known-credential NAME) is masked STRUCTURALLY -- always
      the literal `«set»`/`«unset»`, never the value, never passed through
      the redactor. A key-name check can't be fooled by a value shape the
      redactor's heuristics happen to miss (e.g. a bearer token nested in a
      low-entropy JSON headers blob).
    - every OTHER key is still redacted by nuncio.redactor.redact() itself --
      the same function that protects every outbound alert payload, so a
      non-secret-flagged value that still embeds a credential (e.g. basic-auth
      creds in a collector URL) is caught the same way it would be in normal
      traffic.
    """
    # Each "KEY = value" pair is redacted INDIVIDUALLY, with spaces around
    # "=" (not one joined multi-line "KEY=value" blob). Two independent
    # redactor edge cases otherwise bite here: (1) the kv/env value patterns
    # are whitespace-terminated but not newline-anchored, so an empty value
    # immediately followed by a newline can let a match's trailing \s*
    # swallow the newline and bleed into the next line's key; (2) a tight
    # "KEY=value" token with no separating space reads as ONE high-entropy
    # candidate to the entropy backstop (mixed-case + digits + "="/"_" is
    # exactly its trigger shape) even for an ordinary, non-secret setting
    # name. Spacing the "=" and redacting one line at a time avoids both.
    d = settings.as_dict()
    masked = {}
    for k, v in d.items():
        if k == "NUNCIO_PROVIDERS_JSON":
            # Structured masked view (ids, redacted URLs, ref names, key
            # presence) -- never secret values; see _masked_providers_view.
            # NOT in SECRET_KEYS: whole-blob «set»/«unset» would hide which
            # providers exist from the operators reading /config.json.
            masked[k] = _masked_providers_view(settings)
            continue
        if k in SECRET_KEYS:
            default = _SCHEMA[k][0] if k in _SCHEMA else None
            masked[k] = "«set»" if (v and v != default) else "«unset»"
            continue
        line = redact(f"{k} = {v}")[0]
        # A matched rule's replacement re-glues "KEY=value" WITHOUT the
        # spacing (its own hardcoded "="), so split on the first "=" and
        # strip rather than assuming " = " survives.
        _, _, mv = line.partition("=")
        masked[k] = mv.strip()
    return masked


def log_startup_config(settings):
    log.info("nuncio effective config: %s", json.dumps(masked_config_dict(settings), sort_keys=True))


# --- delivery ring wiring ---

def _delivery_cfg_by_name(settings):
    # NUNCIO_DELIVERY_TIMEOUT_S is threaded only into the HTTP-based adapters
    # (they all share the same `cfg.get("timeout", <default>)` constructor
    # pattern) -- email has its own SMTP timeout concept and stdout has no
    # transport at all, so neither carries a "timeout" key here.
    http_timeout = settings.NUNCIO_DELIVERY_TIMEOUT_S
    return {
        "apprise": {"url": settings.NUNCIO_APPRISE_URL, "user": settings.NUNCIO_APPRISE_USER,
                    "password": settings.NUNCIO_APPRISE_PASSWORD, "timeout": http_timeout,
                    "format": getattr(settings, "apprise_format", ""),
                    "tier_tag": getattr(settings, "apprise_tier_tag", False),
                    "template": getattr(settings, "apprise_template", False),
                    "fallback_tag": getattr(settings, "NUNCIO_APPRISE_FALLBACK_TAG", "")},
        "ntfy": {"url": settings.NUNCIO_NTFY_URL, "topic": settings.NUNCIO_NTFY_TOPIC,
                 "token": settings.NUNCIO_NTFY_TOKEN or None, "timeout": http_timeout},
        "telegram": {"bot_token": settings.NUNCIO_TELEGRAM_BOT_TOKEN,
                     "chat_id": settings.NUNCIO_TELEGRAM_CHAT_ID, "timeout": http_timeout},
        "slack": {"webhook_url": settings.NUNCIO_SLACK_WEBHOOK_URL, "timeout": http_timeout},
        "webhook": {"url": settings.NUNCIO_WEBHOOK_URL, "headers": settings.webhook_headers,
                    "template": settings.NUNCIO_WEBHOOK_TEMPLATE or None, "timeout": http_timeout},
        "email": {"smtp_host": settings.NUNCIO_EMAIL_SMTP_HOST, "smtp_port": settings.NUNCIO_EMAIL_SMTP_PORT,
                  "user": settings.NUNCIO_EMAIL_USER, "password": settings.NUNCIO_EMAIL_PASSWORD,
                  "from_addr": settings.NUNCIO_EMAIL_FROM, "to": settings.NUNCIO_EMAIL_TO,
                  "from_name": settings.NUNCIO_EMAIL_FROM_NAME,
                  "tls": settings.NUNCIO_EMAIL_TLS,
                  "subject_prefix": settings.NUNCIO_EMAIL_SUBJECT_PREFIX,
                  "reply_to": settings.NUNCIO_EMAIL_REPLY_TO,
                  "max_bytes": settings.NUNCIO_EMAIL_MAX_BYTES},
        "pushover": {"token": settings.NUNCIO_PUSHOVER_TOKEN,
                     "user": settings.NUNCIO_PUSHOVER_USER,
                     "device": settings.NUNCIO_PUSHOVER_DEVICE,
                     "sound": settings.NUNCIO_PUSHOVER_SOUND,
                     "retry": settings.NUNCIO_PUSHOVER_RETRY,
                     "expire": settings.NUNCIO_PUSHOVER_EXPIRE,
                     "timeout": http_timeout,
                     "state_path": os.path.join(settings.NUNCIO_DATA_DIR, "pushover-receipts.json")},
        "stdout": {},
    }


def _verbosity_for(name, settings):
    return getattr(settings, "delivery_verbosity", {}).get(name, delivery_ring.DEFAULT_VERBOSITY.get(name, delivery_ring.FULL))


def build_delivery(settings, metrics=None):
    """NUNCIO_DELIVERY=a,b,c -> a `Dispatch` of `[(name, Retrying(adapter),
    verbosity), ...]`, one per configured channel -- the sole thing the
    engine calls (`Dispatch.send(envelope)`). `metrics`, when given, receives
    the per-channel result, tier-fallback and empty-policy counts."""
    cfg_by_name = _delivery_cfg_by_name(settings)
    if metrics is not None:
        cfg_by_name["apprise"]["on_fallback"] = lambda: metrics.inc("tier_fallback")
        cfg_by_name["pushover"]["on_ack"] = lambda state: metrics.inc("pushover_ack", state)
    channels = []
    for name in settings.delivery_names:
        if delivery_ring.get(name) is None:
            raise ConfigError(
                f"NUNCIO_DELIVERY names unknown adapter {name!r}; available: "
                f"{', '.join(delivery_ring.names())}"
            )
        adapter = delivery_ring.build(name, cfg_by_name.get(name, {}))
        channels.append((name, delivery_ring.Retrying(adapter, retries=settings.NUNCIO_DELIVERY_RETRIES),
                          _verbosity_for(name, settings)))
    policy = getattr(settings, "tier_channels", None)
    if policy:
        known = set(settings.delivery_names)
        for tier, names in policy.items():
            for n in names:
                if n not in known:
                    log.warning(
                        "NUNCIO_TIER_CHANNELS[%r] names channel %r, which is not in NUNCIO_DELIVERY "
                        "(%s); it is ignored", tier, n, ",".join(settings.delivery_names),
                    )
    kw = {}
    if metrics is not None:
        kw = {
            "on_result": metrics.record_delivery,
            "on_policy_empty": lambda tier: metrics.inc("tier_policy_empty"),
        }
    return delivery_ring.Dispatch(channels, tier_channels=policy, **kw)


# --- collector-client ring wiring (protocols + NullClient default; real
# read-only implementations live in nuncio/clients/{logs,containers,metrics}.py
# and are selected here by NUNCIO_LOGS/NUNCIO_CONTAINERS/NUNCIO_METRICS. An
# unrecognized or not-yet-implemented backend name falls back to the null
# client with a warning rather than failing startup -- Level A must always
# keep working.) ---

def _client_impl_warning(env_name, value):
    log.warning(
        "%s=%s has no client implementation in this build — falling back to "
        "the null client",
        env_name, value,
    )


def _client_timeout(settings):
    """Every real client's socket timeout must sit strictly below the
    gather timeout passed to the collector (see the contract in
    nuncio/clients/__init__.py) -- otherwise a client's own I/O can hang
    past the budget the gatherer thinks it's enforcing. One second of
    headroom, floored at 1s so a very tight NUNCIO_GATHER_TIMEOUT_S doesn't
    produce a zero/negative timeout."""
    return max(1.0, settings.NUNCIO_GATHER_TIMEOUT_S - 1.0)


def build_log_client(settings, metrics=None):
    backend = settings.NUNCIO_LOGS
    timeout = _client_timeout(settings)
    if backend == "openobserve":
        return OpenObserveClient(
            settings.NUNCIO_LOGS_URL, user=settings.NUNCIO_LOGS_USER,
            token=settings.NUNCIO_LOGS_TOKEN, stream=settings.NUNCIO_LOGS_INDEX,
            field=settings.NUNCIO_LOGS_FIELD, unit_field=settings.NUNCIO_LOGS_UNIT_FIELD,
            timeout=timeout,
            # Subject-targeted routes are OpenObserve-only; Loki ignores them.
            routes=getattr(settings, "logs_routes", None),
            host_aliases=getattr(settings, "host_aliases", None),
            exclude_units=getattr(settings, "logs_exclude_units", ()),
            host_domains=getattr(settings, "host_domains", ()),
            budget_s=timeout,
            on_route=metrics.record_logs_route if metrics is not None else None,
        )
    if backend == "loki":
        return LokiClient(
            settings.NUNCIO_LOGS_URL, user=settings.NUNCIO_LOGS_USER,
            token=settings.NUNCIO_LOGS_TOKEN, timeout=timeout,
        )
    if backend not in ("null", "", None):
        _client_impl_warning("NUNCIO_LOGS", backend)
    return NullClient()


def build_container_client(settings):
    backend = settings.NUNCIO_CONTAINERS
    if backend == "docker":
        return DockerClient(settings.NUNCIO_DOCKER_HOST, timeout=_client_timeout(settings))
    if backend not in ("null", "", None):
        _client_impl_warning("NUNCIO_CONTAINERS", backend)
    return NullClient()


def build_metrics_client(settings):
    backend = settings.NUNCIO_METRICS
    timeout = _client_timeout(settings)
    if backend == "prometheus":
        return PrometheusClient(settings.NUNCIO_METRICS_URL, timeout=timeout)
    if backend == "checkmk":
        return CheckmkClient(
            settings.NUNCIO_METRICS_URL, user=settings.NUNCIO_METRICS_USER,
            token=settings.NUNCIO_METRICS_TOKEN, timeout=timeout,
        )
    if backend not in ("null", "", None):
        _client_impl_warning("NUNCIO_METRICS", backend)
    return NullClient()


def build_gatherer(settings, store, health=None,
                    logs_client=None, container_client=None, metrics_client=None):
    """Wires up the context gatherer. `correlated`/`recurrence` need only the
    store, so even a bare install (all-null clients) gets cross-alert
    correlation and recurrence for free — useful signal on a clean install
    with no other backends configured.

    `health` is an optional `CollectorHealth` tracker; when given, every
    collector-client call is wrapped so success/failure feeds the dashboard's
    plumbing-health strip. The `*_client` kwargs let `build_app` construct
    each client exactly once and reuse it for both this gatherer and the
    dashboard's impl-name reporting (`collector_impl_names`) — building fresh
    ones here too would double the unimplemented-backend warning log line.
    All still default to a fresh `build_*_client(settings)` call so this
    function also works standalone with just `(settings, store)`."""
    logs = logs_client if logs_client is not None else build_log_client(settings)
    cont = container_client if container_client is not None else build_container_client(settings)
    mets = metrics_client if metrics_client is not None else build_metrics_client(settings)
    logs_query = health.wrap("logs", logs.query) if health else logs.query
    # Subject-targeted routes: only a client that has routes configured gets
    # the routed hook, so every other install runs the plain query path.
    _routed = getattr(logs, "query_routed", None) if getattr(logs, "has_routes", False) else None
    logs_routed = (health.wrap("logs", _routed) if health else _routed) if _routed else None
    cont_inspect = health.wrap("containers", cont.inspect) if health else cont.inspect
    mets_query = health.wrap("metrics", mets.query) if health else mets.query
    deps = settings.yaml.get("dependency_hints") if isinstance(settings.yaml, dict) else None
    if not isinstance(deps, dict):
        deps = None
    # Store-only sections (no network client involved) -- shared, unchanged
    # regardless of profile, so "full" and "low" always see the exact same
    # recurrence/history data; only correlated's own params (limit/top_n)
    # differ deep vs. standard (see full_collectors below).
    recurrence_fn = lambda a, k, now: collect_recurrence(  # noqa: E731
        store, a, now, window_s=settings.NUNCIO_FINGERPRINT_WINDOW_S
    )
    # Phase 3.5: `history_fn` used to omit `deps` entirely -- a pre-existing
    # inconsistency with `correlated` (below) that silently meant the
    # dependency-edge causal gate never fired in the 24h History section.
    # Both closures also take `host_domains=settings.host_domains` -- read
    # off THIS `settings` object at build time (not inside the lambda body),
    # which is still "live" because a NUNCIO_HOST_DOMAINS change is in
    # `_GATHERER_KEYS`, so `apply_changes` rebuilds this whole gatherer
    # (a fresh `build_gatherer` call with the new candidate Settings) rather
    # than mutating one in place -- see config.py's apply_changes.
    # C3: learned-edge cache, per-gatherer lifetime (rebuilt with the
    # gatherer on config change). Hourly recompute max; the store query is
    # bounded (see nuncio.topology). Static `deps` keep sole gate authority
    # -- learned edges are rank-only by construction. Defined before the
    # closures that capture it (they resolve it at call time).
    topo_state = {"at": 0.0, "edges": {}}
    # C6: operator-feedback corrections (store.feedback_corrections), same
    # hourly-TTL cache discipline as topology. Rank-only by construction
    # (pre-clamped ±1.0 bumps on already-gated rows only -- see correlate's
    # `corrections` param).
    feedback_state = {"at": 0.0, "corrections": None}

    def _feedback_corr(now):
        try:
            if now - float(feedback_state.get("at", 0.0)) >= 3600.0:
                feedback_state["corrections"] = store.feedback_corrections(now=now)
                feedback_state["at"] = now
            return feedback_state.get("corrections") or {}
        except Exception:
            return {}

    history_fn = lambda a, k, now: collect_history(  # noqa: E731
        store, k, now, a, back_edge_s=settings.NUNCIO_CORRELATION_WINDOW_S,
        deps=deps, host_domains=settings.host_domains,
        learned=topology.learn_edges(store, topo_state, now),
        corrections=_feedback_corr(now),
    )
    # C2: store-only like recurrence/history (shared across profiles, no
    # deep variant -- a 1h change window needs no widening at full depth).
    changes_fn = lambda a, k, now: collect_changes(  # noqa: E731
        store, a, k, now,
    )
    # C5: past-incident RAG source (store-only, redacted-first-lines only).
    past_incidents_fn = lambda a, k, now: collect_past_incidents(  # noqa: E731
        store, a, now,
    )
    collectors = {
        "recent_logs": lambda a, k, now: collect_recent_logs(logs_query, a, log_routed=logs_routed, now=now),
        "container_state": lambda a, k, now: collect_container_state(cont_inspect, a),
        "metrics": lambda a, k, now: collect_metrics(mets_query, a),
        "kernel": lambda a, k, now: collect_kernel(logs_query, a, now=now),
        "correlated": lambda a, k, now: collect_correlated(
            store, k, now, window_s=settings.NUNCIO_CORRELATION_WINDOW_S, alert=a, deps=deps,
            host_domains=settings.host_domains,
            learned=topology.learn_edges(store, topo_state, now),
            corrections=_feedback_corr(now),
        ),
        "recurrence": recurrence_fn,
        "history": history_fn,
        "changes": changes_fn,
        "past_incidents": past_incidents_fn,
    }
    # Deep collector profile (Phase B, NUNCIO_ENRICH_DEPTH=full) -- constants,
    # not settings-screen knobs (see the Phase B spec's "constants, not
    # knobs" note): wider log/kernel windows, more correlation candidates.
    # recurrence/history are identical to the standard profile (store-only,
    # nothing "deeper" to ask for) -- included here anyway so
    # Gatherer.select(profile="full") can find them without a per-name
    # degrade to `collectors` (harmless either way, but explicit is clearer).
    full_collectors = {
        "recent_logs": lambda a, k, now: collect_recent_logs(logs_query, a, max_lines=300, max_bytes=24000,
                                                         log_routed=logs_routed, now=now),
        "container_state": lambda a, k, now: collect_container_state(cont_inspect, a, max_log_lines=150),
        "metrics": lambda a, k, now: collect_metrics(mets_query, a, limit=80),
        "kernel": lambda a, k, now: collect_kernel(logs_query, a, max_lines=150, now=now),
        "correlated": lambda a, k, now: collect_correlated(
            store, k, now, window_s=settings.NUNCIO_CORRELATION_WINDOW_S, alert=a, deps=deps,
            host_domains=settings.host_domains, limit=50, top_n=12,
            learned=topology.learn_edges(store, topo_state, now),
            corrections=_feedback_corr(now),
        ),
        "recurrence": recurrence_fn,
        "history": history_fn,
        "changes": changes_fn,
        "past_incidents": past_incidents_fn,
    }
    return Gatherer(collectors, timeout_s=settings.NUNCIO_GATHER_TIMEOUT_S,
                     max_bytes=settings.NUNCIO_BUNDLE_MAX_BYTES, full_collectors=full_collectors)


def _impl_name(client):
    """The dashboard's honest "impl" label for a collector-client ring slot —
    derived from the constructed object's own class name (e.g. a future
    `LokiClient` reports "loki") rather than from the configured env value,
    so a typo'd/unimplemented `NUNCIO_LOGS` setting that silently fell back to
    `NullClient` (see `_client_impl_warning`) honestly shows "null" on the
    dashboard too, not the misleading configured name."""
    if isinstance(client, NullClient):
        return "null"
    name = type(client).__name__
    if name.endswith("Client"):
        name = name[: -len("Client")]
    return name.lower() or "null"


def collector_impl_names(logs_client, container_client, metrics_client):
    return {
        "logs": _impl_name(logs_client),
        "containers": _impl_name(container_client),
        "metrics": _impl_name(metrics_client),
    }


# --- router (knowledge-plane classification table; consumed by the engine's
# best-effort knowledge-plane garnish -- see Engine._garnish_with_knowledge) ---

def _knowledge_redundant_with_private(settings):
    """True when the knowledge plane's EFFECTIVE endpoint+model (after
    inheritance, see Settings.__init__) is the same as the private plane's --
    computed by normalizing both base URLs through the exact same
    chat-completions-URL rule the real LLMClient uses (`_chat_completions_url`),
    so an operator who wrote NUNCIO_LLM_URL with/without a trailing `/v1` still
    compares equal to a knowledge URL spelled differently but resolving to the
    same resource. At the homelab default (knowledge inherits everything),
    this is always True -- see Engine._garnish_with_knowledge's redundancy
    skip, which combines this static, settings-time fact with the per-alert
    depth."""
    private_endpoint = _chat_completions_url((settings.private_url or "").rstrip("/"))
    knowledge_endpoint = _chat_completions_url((settings.knowledge_url or "").rstrip("/"))
    return private_endpoint == knowledge_endpoint and settings.knowledge_model == settings.private_model


def build_router(settings):
    operator_table = settings.yaml.get("classification_table") if isinstance(settings.yaml, dict) else None
    # DEFAULT_CLASSIFICATION_TABLE is merged UNDER any operator-supplied
    # table (operator entries win per-key) -- see the module docstring in
    # nuncio/router.py for why: without this, a fresh install's table
    # defaults to `{}` and enabling the knowledge plane would silently do
    # nothing (every route_knowledge() call misses).
    merged_table = {**DEFAULT_CLASSIFICATION_TABLE, **(operator_table or {})}
    return Router(
        private_alias=settings.private_model,
        knowledge_alias=settings.knowledge_model,
        classification_table=merged_table,
        knowledge_enabled=settings.NUNCIO_KNOWLEDGE_ENABLED,
        knowledge_redundant_with_private=_knowledge_redundant_with_private(settings),
    )


def build_knowledge_llm(settings):
    """The second, optional LLMClient for the knowledge plane -- built
    whenever the plane is ENABLED (Phase C: the URL/model/key always resolve
    to a usable value via inheritance, see Settings.__init__, so ENABLED is
    the only gate now). Returns None when disabled, which is the engine's own
    signal to never attempt a knowledge-plane call (see
    Engine._garnish_with_knowledge)."""
    if settings.NUNCIO_KNOWLEDGE_ENABLED:
        return LLMClient(
            settings.knowledge_url, settings.knowledge_key, settings.knowledge_model,
            timeout=settings.knowledge_timeout_s,
            extra_headers=settings._knowledge_headers,
            extra_body=settings.knowledge_extra_body,
        )
    return None


def build_assist(settings, dispatch, store, metrics=None):
    """The optional Batch-C out-of-band assist plane -- a SINGLE post-
    delivery LLM call per eligible alert, made on its own worker thread with
    its own budget, NEVER inside the 30s alert deadline (see
    nuncio.assist's module docstring). Returns None when disabled (both
    `NUNCIO_ASSIST_ENABLED` and `NUNCIO_ASSIST_URL` are required, exactly like
    the knowledge plane's ENABLED+URL pairing) -- `Engine.assist is None` is
    itself the "disabled" signal everywhere downstream, so a disabled assist
    plane behaves exactly like pre-Batch-C Nuncio."""
    if not settings.NUNCIO_ASSIST_ENABLED or not settings.assist_url:
        return None
    llm = LLMClient(
        settings.assist_url, settings.assist_key, settings.assist_model,
        timeout=settings.assist_timeout_s,
        extra_headers=settings._assist_headers,
        extra_body=settings.assist_extra_body,
    )
    client = AssistClient(llm)
    table = settings.yaml.get("classification_table") if isinstance(settings.yaml, dict) else None
    return AssistTrack(
        client, dispatch, store, metrics=metrics,
        timeout_s=settings.assist_timeout_s,
        severities=settings.assist_severities,
        posture=settings.NUNCIO_ASSIST_DATA_POSTURE,
        classification_table=table or {},
    )


# --- source ring wiring ---

def load_extra_sources(settings):
    for mod in [m.strip() for m in settings.NUNCIO_EXTRA_SOURCES.split(",") if m.strip()]:
        importlib.import_module(mod)


def validate_default_source(settings):
    if sources.get(settings.NUNCIO_DEFAULT_SOURCE) is None:
        raise ConfigError(
            f"NUNCIO_DEFAULT_SOURCE={settings.NUNCIO_DEFAULT_SOURCE!r} is not a "
            f"registered source adapter; available: {', '.join(sources.names())}"
        )


# --- dashboard context wiring ---

def _load_dashboard_assets():
    """The dashboard's logo/favicon, read once at startup so `GET /logo.png`
    never touches the filesystem per-request. A missing asset degrades to
    empty (the dashboard's `<img>` tag has an `onerror` fallback and
    `_page_shell` omits the favicon `<link>` entirely when empty) rather than
    failing startup — the dashboard is a transparency nicety, never a reason
    Nuncio refuses to run."""
    logo_bytes = b""
    favicon_data_uri = ""
    try:
        logo_bytes = (_ASSETS_DIR / "nuncio-logo-mark.png").read_bytes()
    except OSError:
        log.warning("dashboard logo asset not found: %s", _ASSETS_DIR / "nuncio-logo-mark.png")
    try:
        favicon_data_uri = (_ASSETS_DIR / "favicon-32.b64.txt").read_text(encoding="utf-8").strip()
    except OSError:
        log.warning("dashboard favicon asset not found: %s", _ASSETS_DIR / "favicon-32.b64.txt")
    return logo_bytes, favicon_data_uri


def _knowledge_status(settings):
    """Human-facing status string for the settings/dashboard payload --
    `enabled` stays a plain bool (existing consumers depend on that), but a
    bare "enabled: true" is misleading in the common (homelab-default)
    configuration where the knowledge plane inherits the private plane's
    endpoint+model AND full depth is the configured default: in that exact
    combination Engine._garnish_with_knowledge's redundancy skip means the
    garnish never actually fires, so "enabled" alone reads as active when
    it is not. See that method's docstring for the full reasoning."""
    if not settings.NUNCIO_KNOWLEDGE_ENABLED:
        return "disabled"
    if settings.NUNCIO_ENRICH_DEPTH == "full" and _knowledge_redundant_with_private(settings):
        return ("enabled but redundant with private plane — garnish skipped at full depth "
                "(same endpoint/model as the private plane; only fires at low depth, or "
                "with a genuinely distinct knowledge endpoint/model)")
    return "enabled"


def build_plane_info(settings):
    def _plane_trusted(selector):
        return bool(
            selector and settings.provider_registry.get(selector, {}).get("trusted", False)
        )

    return {
        "private": {
            "model": settings.private_model,
            "provider": settings.NUNCIO_LLM_PROVIDER or None,
            "trusted": _plane_trusted(settings.NUNCIO_LLM_PROVIDER),
        },
        "knowledge": {
            "enabled": settings.NUNCIO_KNOWLEDGE_ENABLED,
            "status": _knowledge_status(settings),
            "model": settings.knowledge_model if settings.NUNCIO_KNOWLEDGE_ENABLED else None,
            "provider": settings.NUNCIO_KNOWLEDGE_PROVIDER or None,
            "trusted": _plane_trusted(settings.NUNCIO_KNOWLEDGE_PROVIDER),
            "data": "anonymised problem-class only",
            "active_when": "low depth, or a distinct knowledge endpoint/model",
        },
        "assist": {
            "enabled": settings.NUNCIO_ASSIST_ENABLED,
            "model": settings.assist_model if settings.NUNCIO_ASSIST_ENABLED else None,
            "provider": settings.NUNCIO_ASSIST_PROVIDER or None,
            "trusted": _plane_trusted(settings.NUNCIO_ASSIST_PROVIDER),
            "posture": settings.NUNCIO_ASSIST_DATA_POSTURE,
        },
    }


# --- top-level composition root ---

def build_app(settings=None, clock=None):
    settings = settings or load_settings()
    clock = clock or time.monotonic
    logging.basicConfig(level=getattr(logging, settings.NUNCIO_LOG_LEVEL.upper(), logging.INFO))

    load_extra_sources(settings)
    validate_default_source(settings)
    if settings.NUNCIO_REDACT_EXTRA:
        load_extra_rules(settings.NUNCIO_REDACT_EXTRA)
    # UI-managed extra rules persisted in settings-overrides.json (if any)
    # apply at boot too, same as any other override.
    set_ui_extra_rules(settings.NUNCIO_REDACT_EXTRA_RULES)
    set_allow_keywords(settings.NUNCIO_REDACT_ALLOW_KEYWORDS)

    os.makedirs(settings.NUNCIO_DATA_DIR, exist_ok=True)
    store = Store(os.path.join(settings.NUNCIO_DATA_DIR, "alerts.db"))
    llm = LLMClient(
        settings.private_url, settings.private_key, settings.private_model,
        timeout=settings.private_timeout_s, extra_headers=settings.private_headers,
        extra_body=settings.private_extra_body,
    )
    metrics = Metrics()
    delivery = build_delivery(settings, metrics=metrics)
    # Construct each collector client exactly once, wrap it for health
    # tracking, and reuse the SAME instances for both the gatherer and the
    # dashboard's impl-name reporting (a second construction would double
    # the unimplemented-backend warning log line -- see build_gatherer's
    # docstring).
    collector_health = CollectorHealth()
    logs_client = build_log_client(settings, metrics=metrics)
    container_client = build_container_client(settings)
    metrics_client = build_metrics_client(settings)
    gatherer = build_gatherer(
        settings, store, health=collector_health,
        logs_client=logs_client, container_client=container_client, metrics_client=metrics_client,
    )
    router = build_router(settings)
    knowledge_llm = build_knowledge_llm(settings)
    assist = build_assist(settings, delivery, store, metrics=metrics)
    # P1: plane-level trust flags. The PRIVATE flag is per-alert (captured
    # at ingest into app.private_trusted); knowledge/assist flags gate
    # whether a trusted alert may use those planes at all.
    knowledge_trusted = bool(
        settings.NUNCIO_KNOWLEDGE_PROVIDER
        and settings.provider_registry.get(settings.NUNCIO_KNOWLEDGE_PROVIDER, {}).get("trusted", False)
    )
    assist_trusted = bool(
        settings.NUNCIO_ASSIST_PROVIDER
        and settings.provider_registry.get(settings.NUNCIO_ASSIST_PROVIDER, {}).get("trusted", False)
    )
    # P2: one breaker per registry provider (same cb_* knobs for all --
    # knobs stay plane-global; isolation is per-endpoint). The engine's
    # funnel always uses the ACTIVE provider's breaker (see
    # Engine._active_breaker); trips/cooldowns therefore survive selector
    # flips instead of resetting, and a flapping endpoint can't trip the
    # breaker out from under a healthy one.
    provider_breakers = {
        pid: CircuitBreaker(settings.NUNCIO_LLM_CB_FAILS,
                            settings.NUNCIO_LLM_CB_WINDOW_S,
                            settings.NUNCIO_LLM_CB_COOLDOWN_S)
        for pid in settings.provider_registry
    }
    engine = Engine(
        store, llm, delivery, gatherer=gatherer,
        budget_s=settings.NUNCIO_BUDGET_S, per_attempt_s=settings.private_timeout_s,
        cb_fails=settings.NUNCIO_LLM_CB_FAILS, cb_window_s=settings.NUNCIO_LLM_CB_WINDOW_S,
        cb_cooldown_s=settings.NUNCIO_LLM_CB_COOLDOWN_S,
        mode=settings.NUNCIO_MODE,
        clock=clock,
        router=router, knowledge_llm=knowledge_llm,
        knowledge_trusted=knowledge_trusted, assist_trusted=assist_trusted,
        provider_breakers=provider_breakers,
        provider_id=settings.NUNCIO_LLM_PROVIDER or None,
        fingerprint_window_s=settings.NUNCIO_FINGERPRINT_WINDOW_S,
        evidence_max_bytes=settings.NUNCIO_EVIDENCE_MAX_BYTES,
    email_max_bytes=settings.NUNCIO_EMAIL_MAX_BYTES,
        assist=assist,
        enrich_format=settings.NUNCIO_ENRICH_FORMAT,
        brief_title_clause=settings.brief_title_clause,
        brief_detail=settings.brief_detail,
        brief_title_min_confidence=settings.brief_title_min_confidence,
        brief_title_entity=settings.brief_title_entity,
        brief_title_max_chars=settings.brief_title_max_chars,
        brief_title_max_words=settings.brief_title_max_words,
        brief_title_strip_before=settings.brief_title_strip_before,
        brief_title_strip_after=settings.brief_title_strip_after,
        brief_recovery_reuse=settings.brief_recovery_reuse,
        brief_body_max_chars=settings.brief_body_max_chars,
        brief_body_max_words=settings.brief_body_max_words,
        brief_body_strip_before=settings.brief_body_strip_before,
        brief_body_strip_after=settings.brief_body_strip_after,
        depth=settings.NUNCIO_ENRICH_DEPTH, full_budget_s=settings.effective_full_budget_s,
        flap_threshold=settings.NUNCIO_FLAP_THRESHOLD,
        flap_window_s=settings.NUNCIO_FLAP_WINDOW_S,
        flap_cooldown_s=settings.NUNCIO_FLAP_COOLDOWN_S,
        metrics=metrics,
        public_url=settings.public_url,
    )
    logo_bytes, favicon_data_uri = _load_dashboard_assets()
    app = App(
        engine, store, metrics, budget_s=settings.NUNCIO_BUDGET_S,
        concurrency=settings.NUNCIO_CONCURRENCY, queue_max=settings.NUNCIO_QUEUE_MAX,
        clock=clock, retention_s=settings.NUNCIO_RETENTION_DAYS * 86400,
        full_budget_s=settings.effective_full_budget_s,
        digest_window_s=float(settings.NUNCIO_DIGEST_WINDOW_S),
        cooldown_s=float(settings.NUNCIO_COOLDOWN_S),
        fanout_window_s=float(settings.NUNCIO_FANOUT_WINDOW_S),
        fanout_k=int(settings.NUNCIO_FANOUT_K),
        tier_default=settings.NUNCIO_TIER_DEFAULT, tier_recovery=settings.NUNCIO_TIER_RECOVERY,
        canary_interval_s=float(settings.NUNCIO_CANARY_INTERVAL_S),
        private_trusted=settings.private_trusted,
        token=settings.NUNCIO_INGEST_TOKEN or None,
        default_source=settings.NUNCIO_DEFAULT_SOURCE,
        config_json=json.dumps(masked_config_dict(settings), sort_keys=True).encode(),
        collector_impls=collector_impl_names(logs_client, container_client, metrics_client),
        collector_health=collector_health,
        plane_info=build_plane_info(settings),
        delivery_adapters=settings.delivery_names,
        logo_bytes=logo_bytes,
        favicon_data_uri=favicon_data_uri,
        admin_token=settings.NUNCIO_ADMIN_TOKEN or None,
    )
    app.router = router
    # Settings-screen bookkeeping: the current effective Settings (apply_changes
    # reads/replaces this), and a snapshot of every RESTART-category key's
    # boot-time value (restart_pending() diffs against this to drive the
    # "restart to apply" banner).
    app.settings = settings
    app.boot_effective = {
        name: getattr(settings, name, spec.default)
        for name, spec in UI_EDITABLE.items() if spec.category == "restart"
    }
    # P2: the legacy unlabelled breaker series tracks the ACTIVE breaker so
    # pre-existing rules keep working after a provider is selected (the
    # labelled per-provider series in Metrics.render cover the map).
    if hasattr(app.metrics, "breaker"):
        app.metrics.breaker = engine._active_breaker()
    log_startup_config(settings)
    return app, settings
